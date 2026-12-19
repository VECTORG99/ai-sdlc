"""Platform (BOM) upgrades of BOM-managed Maven findings (issue #1497).

Fixtures (tools/fixtures/vulnerability-intake/platform/) are recorded, trimmed data: the Dependabot
alerts of os-santiago/otel-example-quarkus at Quarkus 3.32.1 (advisory descriptions removed), its
pom.xml, and a Maven repository directory with io.quarkus.platform:quarkus-bom's metadata (trimmed
to the recorded releases plus pre-releases and 4.x releases) and five of its POMs (trimmed to the
entries these tests read). No test touches the network.
"""
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import vuln_fetch as fetch
import vuln_issues as issues
import vuln_parsers as parsers
import vuln_platform as platform
import vuln_triage as triage
import vulnerability_intake as cli

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'vulnerability-intake' / 'platform'
MAVEN = FIXTURES / 'maven'
REPO = 'os-santiago/otel-example-quarkus'
SHA = '0123456789abcdef0123456789abcdef01234567'
BOM = 'io.quarkus.platform:quarkus-bom'
OTEL = 'io.opentelemetry:opentelemetry-api'
POLICY = {'schema': issues.POLICY_SCHEMA, 'intakeLogin': 'intake-bot',
          'dependencyTrigger': {'enabled': True, 'ecosystems': ['maven'], 'allowedSources': ['dependabot/dependabot']},
          'platformUpgrade': {'enabled': True}}
# The fork's contract: the root pom.xml is a dependency key file that may carry a version-only change.
CONTRACT = {'version': 'ai-sdlc.project/v1',
            'verification': {'testGlobs': ['src/test/**'], 'harnessGlobs': ['.mvn/**', '**/src/test/resources/**'],
                             'dependencies': {'cachePath': '/deps', 'keyGlobs': ['**/pom.xml', '.mvn/**']}},
            'publication': {'allow': ['src/main/java/**', 'src/test/java/**', 'pom.xml']}}


def pom():
    return (FIXTURES / 'otel-pom.xml').read_bytes()


def document():
    alerts = json.loads((FIXTURES / 'otel-dependabot-alerts.json').read_text())
    index = fetch.build_index(REPO, SHA, {'tree': [{'type': 'blob', 'path': 'pom.xml'},
                                                   {'type': 'blob', 'path': 'src/main/java/App.java'}]})
    return triage.deterministic(REPO, SHA, parsers.parse_dependabot_alerts(alerts), index)


def context(doc, manifest=None, repository=None):
    raw = pom() if manifest is None else manifest
    return platform.prepare(doc['findings'], lambda path: raw, repository or platform.MavenRepository(directory=MAVEN))


def run_plan(manifest=None, policy=None, project=CONTRACT, repository=None, doc=None):
    doc = doc or document()
    policy = issues.load_policy(policy or POLICY)
    return issues.plan(doc, [], policy, project, context(doc, manifest, repository)), doc


def by_name(doc, name):
    return next(f for f in doc['findings'] if f['component']['name'] == name)


def platform_issues(result):
    return [i for i in result['issues'] if i['kind'] == 'platform-upgrade']


class OtelAcceptanceTests(unittest.TestCase):
    def test_one_armed_upgrade_to_the_lowest_release_fixing_the_most(self):
        result, doc = run_plan()
        upgrades = platform_issues(result)
        self.assertEqual(len(upgrades), 1)
        upgrade = upgrades[0]
        self.assertTrue(upgrade['armed'])
        self.assertIn(issues.load_policy(POLICY)['triggerLabel'], upgrade['labels'])
        self.assertEqual(upgrade['title'], 'chore(deps): upgrade quarkus-bom from 3.32.1 to 3.40.2.1 (fixes 62 advisories)')
        self.assertLessEqual(len(upgrade['title']), 90)
        # Every finding at or above the policy minimum except OpenTelemetry (3.x manages at most 1.62.0).
        expected = {f['fingerprint'] for f in doc['findings']
                    if f['severity'] != 'low' and f['component']['name'] != OTEL}
        self.assertEqual(set(upgrade['findings']), expected)
        self.assertEqual(len(expected), 13)
        for fingerprint in expected:
            self.assertIn(f'<!-- ai-sdlc-finding: {fingerprint} -->', upgrade['body'])
        body = upgrade['body']
        self.assertIn('set the value of the property `quarkus.version` in `<properties>` from 3.32.1 to 3.40.2.1', body)
        self.assertIn('`io.quarkus.platform:quarkus-maven-plugin`', body)
        self.assertIn('- In `pom.xml`, the property `quarkus.version` is 3.40.2.1', body)
        self.assertIn('| `io.netty:netty-handler` | critical | 4.1.130.Final | 4.1.137.Final | 4.1.130.Final | '
                      '4.1.140.Final |', body)
        # Guava's fix is stated for the android flavor; the BOM's -jre build of the same release fixes it.
        self.assertIn('| `com.google.guava:guava` | high | 33.5.0-jre | 33.7.2-android | 33.5.0-jre | 33.7.2-jre |', body)
        self.assertNotIn('Google Guava:', body)  # advisory summaries (provider prose) never reach the issue
        summary = result['platform'][0]
        self.assertEqual((summary['bom'], summary['from'], summary['to'], summary['armed']),
                         (BOM, '3.32.1', '3.40.2.1', True))

    def test_the_opentelemetry_finding_stays_unarmed_with_a_reason(self):
        result, doc = run_plan()
        otel = by_name(doc, OTEL)
        holder = [i for i in result['issues'] if otel['fingerprint'] in i['findings']]
        self.assertEqual(len(holder), 1)
        self.assertFalse(holder[0]['armed'])
        self.assertEqual(holder[0]['kind'], 'dependency-update')
        reason = result['platform'][0]['notFixed'][0]
        self.assertEqual(reason['package'], OTEL)
        self.assertIn('no 3.x release of quarkus-bom after 3.32.1 manages', reason['reason'])
        self.assertIn('the newest, 3.40.2.1, manages 1.62.0', reason['reason'])
        self.assertTrue(any(OTEL in w and 'not fixed by a platform upgrade' in w for w in result['warnings']))
        self.assertIn('Not fixed by this upgrade', platform_issues(result)[0]['body'])

    def test_without_the_platform_context_the_plan_is_unchanged(self):
        doc = document()
        policy = issues.load_policy(POLICY)
        before = issues.plan(doc, [], policy, CONTRACT)
        self.assertEqual([i['kind'] for i in before['issues']], ['dependency-update'])
        self.assertEqual(before['platform'], [])

    def test_already_filed_findings_are_not_filed_again(self):
        result, doc = run_plan()
        existing = [{'number': 7, 'state': 'open', 'user': {'login': 'intake-bot'},
                     'body': platform_issues(result)[0]['body']}]
        again = issues.plan(doc, existing, issues.load_policy(POLICY), CONTRACT, context(doc))
        self.assertEqual(platform_issues(again), [])


class SelectionTests(unittest.TestCase):
    def test_pre_releases_and_snapshots_are_not_candidates(self):
        versions = ['3.33.0.Alpha1', '3.33.0.Beta2', '3.33.0.CR1', '3.34.0-RC1', '3.33.0-SNAPSHOT', '3.33.0.M1',
                    '3.33.1', '3.32.1', '3.31.9', '3.33.1.Final-redhat-00001']
        self.assertEqual(platform.candidates(versions, '3.32.1'), ['3.33.1', '3.33.1.Final-redhat-00001'])

    def test_only_the_installed_major_line(self):
        self.assertEqual(platform.candidates(['3.40.2.1', '4.0.2', '4.0.2.1', '2.16.12.Final'], '3.32.1'), ['3.40.2.1'])
        repository = platform.MavenRepository(directory=MAVEN)
        # The recorded metadata lists 3.32.0.CR1, 3.33.0.CR1, 3.40.0.CR1, 4.0.0.Beta1, 4.0.2 and 4.0.2.1, for which no
        # POM is recorded: reading one would fail the plan closed, so the armed upgrade proves none was read.
        self.assertEqual(platform.candidates(repository.versions('io.quarkus.platform', 'quarkus-bom'), '3.32.1'),
                         ['3.33.2.1', '3.36.3', '3.39.4', '3.40.2.1'])

    def test_lowest_release_among_those_fixing_the_most(self):
        findings = [{'fingerprint': n, 'component': {'name': n, 'fixedVersion': fixed}}
                    for n, fixed in (('a', '2.0'), ('b', '5.0'), ('c', '9.0'))]
        bom = {'installed': '1.0', 'installedManaged': {}, 'candidates': [
            ['1.1', {'a': '2.0'}],
            ['1.2', {'a': '2.0', 'b': '5.1'}],
            ['1.3', {'a': '1.9', 'b': '5.1'}],  # a maintenance line can manage an older version
            ['1.4', {'a': '2.1', 'b': '5.0'}],
            ['1.5', {'a': '3.0', 'b': '6.0'}]]}
        self.assertEqual(platform.select(bom, findings), ('1.2', frozenset({'a', 'b'})))
        self.assertEqual(platform.select(dict(bom, candidates=[['1.1', {'a': '1.0'}]]), findings), (None, frozenset()))

    def test_flavor_aware_comparison(self):
        self.assertEqual(platform.compare('33.7.2-jre', '33.7.2-android'), 0)
        self.assertEqual(platform.compare('33.7.2-android', '33.7.2-jre'), 0)
        self.assertLess(platform.compare('33.6.0-jre', '33.7.2-android'), 0)
        self.assertGreater(platform.compare('4.1.140.Final', '4.1.137.Final'), 0)


class PomTests(unittest.TestCase):
    def test_the_fork_pom(self):
        analysis = platform.analyze_pom(pom())
        self.assertEqual(analysis['imports'], [{'groupId': 'io.quarkus.platform', 'artifactId': 'quarkus-bom',
                                                'version': '3.32.1', 'property': 'quarkus.version',
                                                'plugins': ['io.quarkus.platform:quarkus-maven-plugin']}])
        self.assertIn('org.assertj:assertj-core', analysis['declared'])

    def test_a_property_read_elsewhere_is_not_usable(self):
        text = pom().decode().replace('<artifactId>assertj-core</artifactId>\n            <version>3.27.7</version>',
                                      '<artifactId>assertj-core</artifactId>\n            <version>${quarkus.version}</version>')
        self.assertNotEqual(text, pom().decode())
        analysis = platform.analyze_pom(text.encode())
        self.assertEqual(analysis['imports'], [])
        self.assertIn('also read outside the import', analysis['unusable'][0])
        result, _ = run_plan(manifest=text.encode())
        self.assertEqual(platform_issues(result), [])
        self.assertEqual(result['platform'][0]['bom'], None)

    def test_imports_after_an_unusable_import_are_not_usable(self):
        text = pom().decode().replace(
            '<dependencyManagement>\n        <dependencies>',
            '<dependencyManagement>\n        <dependencies>\n            <dependency>\n'
            '                <groupId>org.example</groupId>\n                <artifactId>other-bom</artifactId>\n'
            '                <version>${other.version}</version>\n                <type>pom</type>\n'
            '                <scope>import</scope>\n            </dependency>')
        self.assertNotEqual(text, pom().decode())
        analysis = platform.analyze_pom(text.encode())
        self.assertEqual(analysis['imports'], [])
        self.assertIn('follows an unusable import', analysis['unusable'][1])
        self.assertEqual(platform_issues(run_plan(manifest=text.encode())[0]), [])

    def test_a_literal_bom_version(self):
        text = pom().decode().replace('<artifactId>quarkus-bom</artifactId>\n                <version>${quarkus.version}</version>',
                                      '<artifactId>quarkus-bom</artifactId>\n                <version>3.32.1</version>')
        self.assertNotEqual(text, pom().decode())
        result, _ = run_plan(manifest=text.encode())
        body = platform_issues(result)[0]['body']
        self.assertIn('set the literal `<version>` of the `io.quarkus.platform:quarkus-bom` import in '
                      '`<dependencyManagement>` from 3.32.1 to 3.40.2.1', body)
        self.assertIn('- In `pom.xml`, the literal import `<version>` is 3.40.2.1', body)

    def test_a_dtd_is_refused(self):
        with self.assertRaises(platform.PlatformError):
            platform.analyze_pom(b'<?xml version="1.0"?><!DOCTYPE project [<!ENTITY x "y">]><project/>')


class LiteralVersionTests(unittest.TestCase):
    def test_a_package_declared_with_a_literal_version_keeps_the_per_package_path(self):
        text = pom().decode().replace(
            '<dependencies>\n        <!-- Quarkus Core -->',
            '<dependencies>\n        <dependency>\n            <groupId>io.netty</groupId>\n'
            '            <artifactId>netty-handler</artifactId>\n            <version>4.1.130.Final</version>\n'
            '        </dependency>\n        <!-- Quarkus Core -->')
        self.assertNotEqual(text, pom().decode())
        result, doc = run_plan(manifest=text.encode())
        netty = by_name(doc, 'io.netty:netty-handler')
        upgrade = platform_issues(result)[0]
        self.assertNotIn(netty['fingerprint'], upgrade['findings'])
        holder = [i for i in result['issues'] if netty['fingerprint'] in i['findings']]
        self.assertEqual([i['kind'] for i in holder], ['dependency-update'])
        skipped = next(p for p in result['platform'] if p['bom'] is None)['notCovered']
        self.assertEqual(skipped, [{'finding': netty['id'],
                                    'reason': 'io.netty:netty-handler is declared with its own version in pom.xml'}])
        # Still the lowest release fixing the rest; the highest covered severity is now high.
        self.assertEqual((upgrade['severity'], upgrade['armed']), ('high', True))


class FailClosedTests(unittest.TestCase):
    def assert_closed(self, result, doc):
        self.assertEqual(platform_issues(result), [])
        self.assertFalse(any(i['armed'] for i in result['issues']))
        baseline = issues.plan(doc, [], issues.load_policy(POLICY), CONTRACT)
        self.assertEqual([i['findings'] for i in result['issues']], [i['findings'] for i in baseline['issues']])
        self.assertTrue(any('platform upgrade not planned' in w for w in result['warnings']))

    def test_a_download_failure(self):
        def download(url, **kwargs):
            raise fetch.FetchError('The POM of io.quarkus.platform:quarkus-bom:3.40.2.1 from repo.example returned HTTP 404')
        repository = platform.MavenRepository('https://repo.example/maven2', download=download)
        result, doc = run_plan(repository=repository)
        self.assert_closed(result, doc)
        self.assertIn('HTTP 404', result['warnings'][-1])

    def test_a_missing_candidate_pom(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'maven'
            import shutil
            shutil.copytree(MAVEN, target)
            (target / 'io/quarkus/platform/quarkus-bom/3.39.4/quarkus-bom-3.39.4.pom').unlink()
            result, doc = run_plan(repository=platform.MavenRepository(directory=str(target)))
        self.assert_closed(result, doc)

    def test_malformed_metadata(self):
        def download(url, **kwargs):
            if url.endswith('maven-metadata.xml'):
                return b'<metadata><versioning><versions><version>3.40'
            return (MAVEN / url.split('/maven2/', 1)[1]).read_bytes()
        result, doc = run_plan(repository=platform.MavenRepository('https://repo.example/maven2', download=download))
        self.assert_closed(result, doc)

    def test_an_unreadable_manifest(self):
        doc = document()

        def unreadable(path):
            raise platform.PlatformError('GitHub GET /repos/o/r/contents/pom.xml failed with HTTP 404')
        ctx = platform.prepare(doc['findings'], unreadable, platform.MavenRepository(directory=MAVEN))
        self.assert_closed(issues.plan(doc, [], issues.load_policy(POLICY), CONTRACT, ctx), doc)

    def test_the_read_bound(self):
        repository = platform.MavenRepository(directory=MAVEN, max_reads=3)
        result, doc = run_plan(repository=repository)
        self.assert_closed(result, doc)
        self.assertIn('reads exceeded the bound', ' '.join(result['warnings']))

    def test_too_many_candidates(self):
        doc = document()
        ctx = platform.prepare(doc['findings'], lambda path: pom(), platform.MavenRepository(directory=MAVEN),
                               max_candidates=3)
        self.assert_closed(issues.plan(doc, [], issues.load_policy(POLICY), CONTRACT, ctx), doc)

    def test_https_only_and_bounded_downloads(self):
        for base in ('http://repo1.maven.org/maven2', 'https://user:pw@repo.example/m2', 'https://repo.example/m2?x=1'):
            with self.assertRaises(platform.PlatformError):
                platform.MavenRepository(base)
        seen = []

        def download(url, **kwargs):
            seen.append((url, kwargs))
            return (MAVEN / url.split('/maven2/', 1)[1]).read_bytes()
        run_plan(repository=platform.MavenRepository('https://repo1.maven.org/maven2/', download=download))
        self.assertEqual(seen[0][0], 'https://repo1.maven.org/maven2/io/quarkus/platform/quarkus-bom/3.32.1/'
                                     'quarkus-bom-3.32.1.pom')
        self.assertTrue(all(k['max_bytes'] <= platform.MAX_POM_BYTES and k['seconds'] == platform.FETCH_SECONDS
                            for _, k in seen))
        self.assertEqual(len(seen), 6)  # installed POM, metadata, four candidates

    def test_download_report_refuses_redirects_and_bounds_size(self):
        class Opener:
            def open(self, request, timeout=None):
                raise fetch.urllib.error.HTTPError(request.full_url, 302, 'Found', {}, io.BytesIO())
        with self.assertRaisesRegex(fetch.FetchError, 'HTTP 302'):
            fetch.download_report('https://repo.example/m2/a.pom', opener=Opener(), what='The POM', max_bytes=10,
                                  accept='application/xml')

        class Big(io.BytesIO):
            status, headers = 200, {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class BigOpener:
            def open(self, request, timeout=None):
                self.accept = request.headers.get('Accept')
                return Big(b'x' * 11)
        opener = BigOpener()
        with self.assertRaisesRegex(fetch.FetchError, 'size bound'):
            fetch.download_report('https://repo.example/m2/a.pom', opener=opener, what='The POM', max_bytes=10,
                                  accept='application/xml')
        self.assertEqual(opener.accept, 'application/xml')


class GatingTests(unittest.TestCase):
    def assert_unarmed(self, result):
        upgrade = platform_issues(result)[0]
        self.assertFalse(upgrade['armed'])
        self.assertNotIn(issues.load_policy(POLICY)['triggerLabel'], upgrade['labels'])
        self.assertIn('dependency-update', upgrade['labels'])

    def test_dependency_trigger_disabled(self):
        policy = copy.deepcopy(POLICY)
        policy['dependencyTrigger']['enabled'] = False
        self.assert_unarmed(run_plan(policy=policy)[0])

    def test_source_not_allowed(self):
        policy = copy.deepcopy(POLICY)
        policy['dependencyTrigger']['allowedSources'] = ['lightwell/csaf-vex']
        self.assert_unarmed(run_plan(policy=policy)[0])

    def test_min_severity_uses_the_highest_covered_severity(self):
        policy = copy.deepcopy(POLICY)
        policy['dependencyTrigger']['minSeverity'] = 'critical'
        self.assertTrue(platform_issues(run_plan(policy=policy)[0])[0]['armed'])  # netty-handler is critical
        doc = document()
        doc['findings'] = [f for f in doc['findings'] if f['severity'] != 'critical']
        self.assert_unarmed(run_plan(policy=policy, doc=doc)[0])

    def test_project_contract_deliverability(self):
        result, _ = run_plan(project=None)
        self.assert_unarmed(result)
        self.assertTrue(any('platform upgrade not armed, no project contract' in w for w in result['warnings']))
        protected = copy.deepcopy(CONTRACT)
        protected['verification']['harnessGlobs'].append('pom.xml')
        self.assert_unarmed(run_plan(project=protected)[0])

    def test_platform_upgrade_counts_as_one_issue_against_the_cap(self):
        policy = dict(POLICY, maxIssuesPerRun=1)
        result, _ = run_plan(policy=policy)
        self.assertEqual([i['kind'] for i in result['issues']], ['platform-upgrade'])
        self.assertEqual(len(result['deferred']), 1)

    def test_policy_validation(self):
        for value in ({'enabled': 'yes'}, {'repository': 'http://repo.example/m2'}, {'maxCandidates': 0},
                      {'mirror': 'x'}):
            with self.assertRaises(issues.PolicyError):
                issues.load_policy({'schema': issues.POLICY_SCHEMA, 'platformUpgrade': value})
        self.assertFalse(issues.load_policy()['platformUpgrade']['enabled'])


class CliTests(unittest.TestCase):
    def test_issues_dry_run_offline_against_recorded_fixtures(self):
        doc = document()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / 'findings.json').write_text(json.dumps(doc))
            (tmp / 'policy.json').write_text(json.dumps(POLICY))
            (tmp / 'project.json').write_text(json.dumps(CONTRACT))
            err = io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                code = cli.main(['issues', '--findings', str(tmp / 'findings.json'), '--policy', str(tmp / 'policy.json'),
                                 '--offline', '--project-manifest', str(tmp / 'project.json'),
                                 '--manifest-file', f'pom.xml={FIXTURES / "otel-pom.xml"}',
                                 '--maven-repository-dir', str(MAVEN),
                                 '--output', str(tmp / 'plan.json'), '--summary', str(tmp / 'summary.json')])
            self.assertEqual(code, 0, err.getvalue())
            summary = json.loads((tmp / 'summary.json').read_text())
        self.assertEqual(summary['armed'], 1)
        self.assertEqual(summary['platformUpgrades'], [{'manifest': 'pom.xml', 'bom': BOM, 'from': '3.32.1',
                                                        'to': '3.40.2.1', 'armed': True, 'covers': 13,
                                                        'notFixed': [OTEL]}])

    def test_the_manifest_is_read_from_the_indexed_commit(self):
        class Client:
            def __init__(self):
                self.paths = []

            def get_raw(self, path, max_bytes):
                self.paths.append((path, max_bytes))
                return pom()
        client = Client()
        self.assertEqual(fetch.read_repository_file(client, REPO, SHA, 'pom.xml', platform.MAX_MANIFEST_BYTES), pom())
        self.assertEqual(client.paths, [(f'/repos/{REPO}/contents/pom.xml?ref={SHA}', platform.MAX_MANIFEST_BYTES)])
        for path in ('../pom.xml', 'a/../pom.xml', '/pom.xml'):
            with self.assertRaises(fetch.FetchError):
                fetch.read_repository_file(client, REPO, SHA, path, 10)
        with self.assertRaises(fetch.FetchError):
            fetch.read_repository_file(client, REPO, None, 'pom.xml', 10)


if __name__ == '__main__':
    unittest.main()
