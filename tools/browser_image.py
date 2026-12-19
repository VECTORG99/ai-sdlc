"""Bind a fixture reference and CRI runtime digest to one hash-verified image."""
import hashlib
import json
import re

from oci_platform import host_arch


def verify(reference, runtime, read, arch=None):
    if arch is None:
        arch = host_arch()
    if not arch:
        raise ValueError('Browser host platform unsupported')
    cache = {}
    def blob(digest, size=None):
        if not isinstance(digest, str) or not re.fullmatch('sha256:[a-f0-9]{64}', digest):
            raise ValueError('Invalid browser descriptor')
        if size is not None and (type(size) is not int or not 0 < size <= 131072):
            raise ValueError('Browser metadata exceeds bound')
        if digest not in cache:
            raw = read(digest, size or 131072)
            if not isinstance(raw, bytes) or not 0 < len(raw) <= 131072 or 'sha256:'+hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError('Browser metadata digest differs')
            cache[digest] = raw
        if size is not None and len(cache[digest]) != size:
            raise ValueError('Browser descriptor size differs')
        return json.loads(cache[digest])
    def manifest(digest):
        document = blob(digest)
        if document.get('schemaVersion') != 2:
            raise ValueError('Browser schema differs')
        if 'manifests' in document:
            entries = document['manifests']
            if not isinstance(entries, list) or not 1 <= len(entries) <= 8 or any(not isinstance(item, dict) for item in entries):
                raise ValueError('Browser index entries exceed bound')
            # Classification is annotation-first: anything marked as an
            # attestation is validated by the strict attestation shape below,
            # so a hybrid entry (runnable platform, attestation annotations)
            # is never selectable as an image on any architecture.
            def marked(item):
                return item.get('annotations', {}).get('vnd.docker.reference.type') == 'attestation-manifest'
            images = []
            attestations = []
            for entry in entries:
                if marked(entry):
                    attestations.append(entry)
                elif entry.get('platform') == {'os': 'unknown', 'architecture': 'unknown'}:
                    # Non-image content that is not a marked attestation is not
                    # an understood shape; ignoring it would hide junk in the index.
                    raise ValueError('Browser non-image entry is not a bound attestation')
                else:
                    images.append(entry)
            for item in images:
                if (not re.fullmatch('sha256:[a-f0-9]{64}', item.get('digest', ''))
                        or type(item.get('size')) is not int or not 0 < item['size'] <= 131072):
                    raise ValueError('Browser image descriptor differs')
            if len(images) == 1 and 'platform' not in images[0]:
                # Legacy single-platform form: the descriptor carries no
                # platform and the image configuration decides compatibility.
                item = images[0]
            else:
                matches = [candidate for candidate in images
                           if candidate.get('platform', {}).get('os') == 'linux'
                           and candidate['platform'].get('architecture') == arch]
                if len(matches) != 1:
                    raise ValueError('Browser index carries no single image of this host platform')
                item = matches[0]
            # BuildKit's publication index also binds non-runnable
            # attestation descriptors. They are not alternative runtime images
            # or verification of the attestations' claims.
            for other in attestations:
                annotations = other.get('annotations', {})
                if (other.get('platform') != {'os': 'unknown', 'architecture': 'unknown'}
                        or other.get('mediaType') != 'application/vnd.oci.image.manifest.v1+json'
                        or annotations.get('vnd.docker.reference.type') != 'attestation-manifest'
                        or annotations.get('vnd.docker.reference.digest') not in {image['digest'] for image in images}
                        or not re.fullmatch('sha256:[a-f0-9]{64}', other.get('digest', ''))
                        or type(other.get('size')) is not int or not 0 < other['size'] <= 131072):
                    raise ValueError('Browser attestation descriptor differs')
            digest = item['digest']
            document = blob(digest, item['size'])
            if document.get('schemaVersion') != 2 or 'manifests' in document:
                raise ValueError('Nested browser index rejected')
        return digest, document
    selected, document = manifest(reference)
    actual, actual_document = manifest(runtime)
    if actual != selected or actual_document != document:
        raise ValueError('Browser runtime is not the selected manifest')
    config = document['config']
    platform = blob(config['digest'], config['size'])
    if platform.get('os') != 'linux' or platform.get('architecture') != arch:
        raise ValueError('Browser image platform differs')
    return {'referenceDigest': reference, 'runtimeDigest': runtime, 'manifestDigest': selected,
            'configurationDigest': config['digest'], 'metadataHashesVerified': True}
