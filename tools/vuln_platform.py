"""Platform (BOM) upgrades for BOM-managed Maven dependency findings (issue #1497).

A Maven module that imports a platform bill of materials (scope import,
type pom), such as the Quarkus BOM, gets most of its versions from it. A
vulnerable package that the module does not declare with its own version is
fixed by moving the BOM to a release that manages a fixed version, not by a
per-package pin. This module computes that release deterministically, with
no model:

- prepare() reads each module's pom.xml (from a file or the repository at the
  indexed commit) and, for each BOM import whose version is a literal or a
  property defined in the pom, reads the BOM's maven-metadata.xml and POMs
  from one configured Maven repository: HTTPS only, no redirects, bounded
  size, count and time (or a local repository directory for air-gapped
  installations and tests). Any read or parse failure drops the module from
  the platform path with a warning: its findings keep the per-package path.
- select() picks, among the BOM's releases in the installed major line that
  are newer than the installed one (pre-releases excluded), the release that
  fixes the most findings, and the lowest such release.

Rendering and arming live in vuln_issues (render_platform_upgrade, plan).
"""
import functools
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET

import vuln_schema as schema

DEFAULT_REPOSITORY = 'https://repo1.maven.org/maven2'
REPOSITORY_URL = re.compile(r'https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%+-]{1,200}){0,8}/?')
COORDINATE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}')
PROPERTY_REF = re.compile(r'\$\{([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})\}')
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_POM_BYTES = 4 * 1024 * 1024
MAX_METADATA_BYTES = 1024 * 1024
MAX_IMPORTS = 8
DEFAULT_MAX_CANDIDATES = 64
FETCH_SECONDS = 30
# Build flavors of one release line (Guava publishes 33.7.2-jre and 33.7.2-android).
FLAVOR = re.compile(r'(.*[0-9])-(jre|android)')


class PlatformError(ValueError):
    """A manifest, BOM or metadata read failed or is outside the supported shape. Messages carry
    coordinates and paths only, never response bodies."""


# ---------------------------------------------------------------- versions

def compare(left, right):
    """Maven order, flavor-aware: 33.7.2-jre and 33.7.2-android are the same release."""
    a, b = FLAVOR.fullmatch(left), FLAVOR.fullmatch(right)
    if a and b:
        return schema.maven_compare(a.group(1), b.group(1))
    return schema.maven_compare(left, right)


def major(version):
    match = re.match(r'[0-9]+', version)
    return int(match.group()) if match else None


def candidates(versions, installed):
    """Releases of the installed major line newer than the installed one, ascending. Pre-releases
    (Alpha, Beta, milestones, CR, RC) and snapshots are not releases (schema.maven_release)."""
    line = major(installed)
    found = {v for v in versions if schema.maven_release(v) and major(v) == line and compare(v, installed) > 0}
    return sorted(found, key=functools.cmp_to_key(schema.maven_compare))


# ---------------------------------------------------------------- XML

def _parse_xml(raw, limit, what):
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > limit:
        raise PlatformError(f'{what} exceeds the size bound')
    # No DTD at all: refuses entity expansion and external entities before parsing.
    if b'<!DOCTYPE' in raw or b'<!ENTITY' in raw:
        raise PlatformError(f'{what} declares a DTD')
    try:
        return ET.fromstring(bytes(raw))
    except (ET.ParseError, ValueError):
        raise PlatformError(f'{what} is not well-formed XML') from None


def _local(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''


def _child(node, name):
    found = [c for c in node if _local(c.tag) == name]
    return found[0] if len(found) == 1 else None


def _children(node, name):
    return [c for c in node if _local(c.tag) == name]


def _path(node, *names):
    for name in names:
        if node is None:
            return None
        node = _child(node, name)
    return node


def _text(node):
    if node is None or len(node):
        return None
    return (node.text or '').strip()


def _leaf(node, name):
    return _text(_child(node, name))


# ---------------------------------------------------------------- module pom

def analyze_pom(raw):
    """The BOM imports and the dependencies declared with a version in one pom.xml.

    Returns {'imports': [...], 'declared': {'group:artifact', ...}, 'unusable': [reason, ...]}.
    An import is usable when no unusable import precedes it, its groupId and artifactId resolve
    to literals and its version is a literal release or exactly "${name}", where name is defined once in project/properties
    with a literal release and is read nowhere else but as the version of this import or of a
    build plugin of the BOM's own groupId (the platform's Maven plugin moves with it)."""
    root = _parse_xml(raw, MAX_MANIFEST_BYTES, 'The manifest')
    if _local(root.tag) != 'project':
        raise PlatformError('The manifest is not a Maven project')
    properties, counts = {}, {}
    for node in _children(root, 'properties'):
        for prop in node:
            if not isinstance(prop.tag, str):
                continue
            name = _local(prop.tag)
            counts[name] = counts.get(name, 0) + 1
            properties[name] = _text(prop)

    def resolve(text):
        if text is None:
            return None
        match = PROPERTY_REF.fullmatch(text)
        if match:
            name = match.group(1)
            text = properties.get(name) if counts.get(name) == 1 else None
        return text if text is not None and COORDINATE.fullmatch(text) else None

    declared = set()
    for dependency in root.iter():
        if _local(dependency.tag) != 'dependency' or _child(dependency, 'version') is None:
            continue
        group, artifact = resolve(_leaf(dependency, 'groupId')), resolve(_leaf(dependency, 'artifactId'))
        declared.add(f'{group or _leaf(dependency, "groupId")}:{artifact or _leaf(dependency, "artifactId")}')

    imports, unusable = [], []
    managed = _path(root, 'dependencyManagement', 'dependencies')
    for dependency in _children(managed, 'dependency') if managed is not None else []:
        if _leaf(dependency, 'scope') != 'import' or _leaf(dependency, 'type') != 'pom':
            continue
        group, artifact = resolve(_leaf(dependency, 'groupId')), resolve(_leaf(dependency, 'artifactId'))
        text = _leaf(dependency, 'version')
        name = f'{group or "?"}:{artifact or "?"}'
        if unusable:
            # The first import that manages a package wins: what an unusable import manages is unknown,
            # so no later import can be assumed to control a package.
            unusable.append(f'the BOM import {name} follows an unusable import')
            continue
        if not group or not artifact or text is None:
            unusable.append(f'the BOM import {name} has no literal coordinates or version')
            continue
        entry = {'groupId': group, 'artifactId': artifact, 'version': None, 'property': None, 'plugins': [],
                 'element': dependency}
        reference = PROPERTY_REF.fullmatch(text)
        if reference is None:
            if not schema.maven_release(text):
                unusable.append(f'the BOM import {name} version is not a literal release')
                continue
            entry['version'] = text
        else:
            prop = reference.group(1)
            value = properties.get(prop) if counts.get(prop) == 1 else None
            if value is None or not schema.maven_release(value):
                unusable.append(f'the BOM import {name} version property {prop} is not defined once in the pom '
                                'with a literal release')
                continue
            plugins = _property_readers(root, prop, dependency, group, resolve)
            if plugins is None:
                unusable.append(f'the BOM import {name} version property {prop} is also read outside the import')
                continue
            entry.update(version=value, property=prop, plugins=plugins)
        imports.append(entry)
    if len(imports) > MAX_IMPORTS:
        raise PlatformError('The manifest imports too many BOMs')
    for entry in imports:
        del entry['element']
    return {'imports': imports, 'declared': declared, 'unusable': unusable}


def _property_readers(root, prop, bom, group, resolve):
    """The build plugins (group:artifact) that read prop as their version, or None when any text,
    attribute or element name other than the definition, the import's version and those plugin
    versions mentions it."""
    ref, plugins = '${' + prop + '}', set()
    plugin_parents = (['project', 'build', 'plugins', 'plugin'],
                      ['project', 'build', 'pluginManagement', 'plugins', 'plugin'])

    def walk(node, parent, chain):
        names = chain + [_local(node.tag)]
        if prop in node.tag and names != ['project', 'properties', prop]:
            return False
        if any(prop in k or prop in v for k, v in node.attrib.items()) or prop in (node.tail or ''):
            return False
        if prop in (node.text or ''):
            if (node.text or '').strip() != ref or len(node) or names[-1] != 'version':
                return False
            if parent is bom:
                pass
            elif (names[:-1] in plugin_parents
                  and resolve(_leaf(parent, 'groupId') or 'org.apache.maven.plugins') == group):
                plugins.add(f'{group}:{_leaf(parent, "artifactId")}')
            else:
                return False
        return all(walk(c, node, names) for c in node)

    return sorted(plugins) if walk(root, None, []) else None


# ---------------------------------------------------------------- BOM and metadata

def managed_versions(raw, what):
    """group:artifact -> literal version from a BOM's own dependencyManagement. Entries with a
    classifier or a non-jar type are skipped; ${name} resolves against the BOM's properties only."""
    root = _parse_xml(raw, MAX_POM_BYTES, what)
    if _local(root.tag) != 'project':
        raise PlatformError(f'{what} is not a Maven project')
    properties = {}
    for node in _children(root, 'properties'):
        for prop in node:
            if isinstance(prop.tag, str):
                properties[_local(prop.tag)] = _text(prop)
    managed = {}
    section = _path(root, 'dependencyManagement', 'dependencies')
    for dependency in _children(section, 'dependency') if section is not None else []:
        if _leaf(dependency, 'classifier') or (_leaf(dependency, 'type') or 'jar') != 'jar':
            continue
        group, artifact, version = (_leaf(dependency, 'groupId'), _leaf(dependency, 'artifactId'),
                                    _leaf(dependency, 'version'))
        reference = PROPERTY_REF.fullmatch(version or '')
        if reference:
            version = properties.get(reference.group(1))
        if (group and artifact and version and COORDINATE.fullmatch(group) and COORDINATE.fullmatch(artifact)
                and schema.VERSION.fullmatch(version)):
            managed.setdefault(f'{group}:{artifact}', version)
    return managed


def metadata_versions(raw, group, artifact):
    root = _parse_xml(raw, MAX_METADATA_BYTES, f'The metadata of {group}:{artifact}')
    if _local(root.tag) != 'metadata':
        raise PlatformError(f'The metadata of {group}:{artifact} is malformed')
    versions = _path(root, 'versioning', 'versions')
    found = [_text(v) for v in _children(versions, 'version')] if versions is not None else []
    if not found or len(found) > 5000:
        raise PlatformError(f'The metadata of {group}:{artifact} lists no versions')
    return [v for v in found if v and schema.VERSION.fullmatch(v)]


class MavenRepository:
    """Bounded reads of one Maven repository: an HTTPS base URL (no redirects; see
    vuln_fetch.download_report) or a local directory in repository layout."""

    def __init__(self, base=DEFAULT_REPOSITORY, directory=None, max_reads=DEFAULT_MAX_CANDIDATES + 2 * MAX_IMPORTS,
                 download=None):
        if directory is None and not (isinstance(base, str) and REPOSITORY_URL.fullmatch(base)):
            raise PlatformError('The Maven repository must be an https:// URL without query or credentials')
        self.base, self.directory, self.reads, self.max_reads = base.rstrip('/'), directory, 0, max_reads
        self._download = download

    def _read(self, parts, limit, what):
        self.reads += 1
        if self.reads > self.max_reads:
            raise PlatformError('Maven repository reads exceeded the bound')
        if any(not COORDINATE.fullmatch(p) or '..' in p for p in parts):
            raise PlatformError(f'Invalid Maven coordinate in {what}')
        relative = '/'.join(parts)
        if self.directory is not None:
            base = os.path.realpath(self.directory)
            target = os.path.realpath(os.path.join(base, relative))
            if not target.startswith(base + os.sep):
                raise PlatformError(f'{what} is outside the Maven repository directory')
            try:
                if os.path.getsize(target) > limit:
                    raise PlatformError(f'{what} exceeds the size bound')
                return Path(target).read_bytes()[:limit + 1]
            except OSError:
                raise PlatformError(f'{what} is not readable from the Maven repository directory') from None
        download = self._download
        if download is None:
            import vuln_fetch
            download = vuln_fetch.download_report
        try:
            return download(f'{self.base}/{relative}', what=what, max_bytes=limit, accept='application/xml',
                            seconds=FETCH_SECONDS)
        except Exception as error:  # FetchError: host and status only
            raise PlatformError(str(error)) from None

    def versions(self, group, artifact):
        raw = self._read(group.split('.') + [artifact, 'maven-metadata.xml'], MAX_METADATA_BYTES,
                         f'The metadata of {group}:{artifact}')
        return metadata_versions(raw, group, artifact)

    def managed(self, group, artifact, version):
        if not schema.maven_release(version):
            raise PlatformError(f'{group}:{artifact}:{version} is not a release')
        what = f'The POM of {group}:{artifact}:{version}'
        raw = self._read(group.split('.') + [artifact, version, f'{artifact}-{version}.pom'], MAX_POM_BYTES, what)
        return managed_versions(raw, what)


# ---------------------------------------------------------------- findings

def module_dir(manifest):
    return manifest.rsplit('/', 1)[0] if '/' in manifest else '.'


def eligible(finding):
    """Whether a finding can be fixed by a platform upgrade of its manifest at all: a parsed Maven
    dependency of an existing pom.xml that is the root of the finding's module, with one installed
    version and a fixed release above it."""
    if finding['category'] != 'dependency' or finding['triage']['method'] != 'deterministic':
        return False
    c = finding['component']
    manifest, fixed, versions = c['manifest'], c['fixedVersion'], c['versions']
    if (c['ecosystem'] != 'maven' or not manifest or manifest.rsplit('/', 1)[-1] != 'pom.xml'
            or finding['correlation']['pathExists'] is not True or len(versions) != 1
            or fixed is None or not schema.maven_release(fixed) or compare(fixed, versions[0]) <= 0):
        return False
    directory = manifest.rsplit('/', 1)[0] if '/' in manifest else None
    return finding['module'] == directory


def manifests_needed(findings):
    return sorted({f['component']['manifest'] for f in findings if eligible(f)})


def prepare(findings, read_manifest, repository, max_candidates=DEFAULT_MAX_CANDIDATES):
    """The platform context of each manifest with eligible findings:
    {manifest: {'declared': set, 'boms': [{groupId, artifactId, installed, property, plugins,
    installedManaged, candidates: [[version, managed], ...]}]}}, and warnings. A manifest whose
    pom, BOM or metadata cannot be read gets no context (its findings keep today's path)."""
    context, warnings = {}, []
    by_manifest = {}
    for finding in findings:
        if eligible(finding):
            by_manifest.setdefault(finding['component']['manifest'], []).append(finding)
    for manifest, members in sorted(by_manifest.items()):
        names = {f['component']['name'] for f in members}
        try:
            pom = analyze_pom(read_manifest(manifest))
            boms = []
            for entry in pom['imports']:
                installed = repository.managed(entry['groupId'], entry['artifactId'], entry['version'])
                relevant = names - pom['declared']
                if not relevant & set(installed):
                    continue
                releases = candidates(repository.versions(entry['groupId'], entry['artifactId']), entry['version'])
                if len(releases) > max_candidates:
                    raise PlatformError(f'{entry["groupId"]}:{entry["artifactId"]} has {len(releases)} newer releases '
                                        f'in its major line, above the bound of {max_candidates}')
                boms.append({'groupId': entry['groupId'], 'artifactId': entry['artifactId'],
                             'installed': entry['version'], 'property': entry['property'], 'plugins': entry['plugins'],
                             'installedManaged': {n: installed[n] for n in sorted(names & set(installed))},
                             'candidates': [[v, {n: m for n, m in sorted(repository.managed(
                                 entry['groupId'], entry['artifactId'], v).items()) if n in names}]
                                 for v in releases]})
            context[manifest] = {'declared': pom['declared'], 'boms': boms, 'unusable': pom['unusable']}
        except PlatformError as error:
            warnings.append(f'{manifest}: platform upgrade not planned, {error}; its findings keep the per-package path')
    return {'manifests': context, 'warnings': warnings}


def assign(finding, manifest_context):
    """(BOM index, None) for a finding the manifest's first managing BOM import controls, or
    (None, reason) when it stays on the per-package path."""
    c = finding['component']
    name, installed = c['name'], c['versions'][0]
    if name in manifest_context['declared']:
        return None, f'{name} is declared with its own version in {c["manifest"]}'
    for index, bom in enumerate(manifest_context['boms']):
        managed = bom['installedManaged'].get(name)
        if managed is None:
            continue
        if compare(managed, installed) != 0:
            return None, (f'{bom["artifactId"]} {bom["installed"]} manages {name} {managed}, not the installed '
                          f'{installed}, so another declaration selects it')
        return index, None
    return None, f'no usable BOM import of {c["manifest"]} manages {name}'


def select(bom, findings):
    """The lowest candidate release that fixes the most findings: (version, fixed fingerprints),
    or (None, empty) when no candidate fixes any."""
    best, chosen = 0, (None, frozenset())
    for version, managed in bom['candidates']:
        fixed = frozenset(f['fingerprint'] for f in findings
                          if managed.get(f['component']['name'])
                          and compare(managed[f['component']['name']], f['component']['fixedVersion']) >= 0)
        if len(fixed) > best:
            best, chosen = len(fixed), (version, fixed)
    return chosen


def managed_at(bom, version, name):
    if version == bom['installed']:
        return bom['installedManaged'].get(name)
    for candidate, managed in bom['candidates']:
        if candidate == version:
            return managed.get(name)
    return None
