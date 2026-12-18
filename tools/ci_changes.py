"""Select expensive PR checks. Only proven exclusions may remove a job."""
import os
import re
import subprocess
import sys

ALL = frozenset({'runtime', 'fixtures', 'validation', 'installer', 'images'})
# These lint tools have independent coverage in actionlint.yml.
LINT = {'tools/' + prefix + name + '.py'
        for prefix in ('', 'test_')
        for name in ('check_apt_retries', 'check_docker_hub_refs')}
# Markdown read by runtime or installer tests is a test input.
INSTALLER_DOCS = {'docs/quickstart.md', 'docs/operations/openshift.md'}


def required(path):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*', path):
        return ALL
    if any(part in ('.', '..') or part.startswith('Containerfile') for part in path.split('/')):
        return ALL
    if path == 'docs/operations/review-model-guard.md':
        return ALL
    if path in INSTALLER_DOCS:
        return {'installer'}
    if path in LINT or path in {'.github/docker-hub-allowlist.txt', 'AGENTS.md',
                                'README.md', 'CONTRIBUTING.md'}:
        return set()
    if path.startswith('docs/') and path.endswith('.md'):
        return set()
    if path in {'tools/validate_runtime.py', 'tools/test_validate_runtime.py'}:
        return {'validation'}
    if (re.fullmatch(r'tools/(test_)?(install(_[a-z0-9_]+)?|[a-z0-9_]+_install)\.py', path)
            or path in {'tools/host_resources.py', 'tools/kind_nodes.py', 'tools/openshift_up.py'}):
        return {'installer', 'fixtures'}
    if path.startswith(('runtime/k8s/deploy/', 'deploy/ansible/')):
        return {'runtime', 'installer', 'fixtures', 'images'}
    if path.startswith('runtime/k8s/internal/store/migrations/') and path.endswith('.sql'):
        return {'runtime', 'installer', 'fixtures', 'images'}
    if path in {'runtime/k8s/internal/checkretry/signatures.json',
                'runtime/k8s/internal/flowconsole/web/package.json',
                'runtime/k8s/internal/flowconsole/web/package-lock.json'}:
        return {'runtime', 'fixtures', 'images'}
    if path.startswith('runtime/k8s/components/') and path.endswith('_test.go'):
        return {'runtime', 'installer'}
    if path == 'runtime/k8s/internal/store/review_feedback_upgrade_planner_test.go':
        return ALL
    if path.startswith('runtime/k8s/internal/') and path.endswith('.go'):
        # The Docker matrix tests the local validation harness. The contract
        # matrix already runs every Go package for ordinary source changes.
        jobs = {'runtime'}
        if not path.endswith('_test.go'):
            jobs.update({'images', 'fixtures'})
        package = path.split('/')[3]
        if package in {'artifact', 'reviewresult', 'execution', 'candidate', 'verification',
                       'verificationflow', 'podtransport', 'modelbroker', 'store', 'executor',
                       'engine', 'workspacebundle', 'modelmailbox', 'mergegate', 'platform'}:
            jobs.add('installer')
        return jobs
    return ALL


def classify(paths):
    if not paths:
        return ALL
    jobs = set()
    for path in paths:
        jobs.update(required(path))
        if jobs == ALL:
            break
    return jobs


def git(*args):
    return subprocess.check_output(['git', *args], timeout=30)


def select(event, base, head):
    # Keep the previous publication scope on trusted build branches.
    if event == 'push' and os.getenv('GITHUB_REF', '').startswith('refs/heads/build/'):
        before = os.getenv('BEFORE_SHA', '')
        if not re.fullmatch('[0-9a-f]{40}', before) or before == '0' * 40:
            return ALL
        try:
            changed = git('diff', '--no-renames', '--name-only', '-z', before, 'HEAD', '--',
                          'runtime/k8s/', 'tools/', 'install.sh', '.github/workflows/containers.yml')
            return ALL if changed else ALL - {'images'}
        except (OSError, subprocess.SubprocessError):
            return ALL
    if event != 'pull_request':
        return ALL
    try:
        # Checkout is the synthetic merge. Verify both parents before using
        # its first-parent delta. Disabling rename detection keeps both paths.
        parents = git('rev-parse', 'HEAD^1', 'HEAD^2').decode().splitlines()
        if parents != [base, head]:
            return ALL
        raw = git('diff', '--no-renames', '--name-only', '-z', 'HEAD^1', 'HEAD', '--')
        if not raw.endswith(b'\0'):
            return ALL
        return classify(raw[:-1].decode().split('\0'))
    except (OSError, UnicodeError, subprocess.SubprocessError):
        print('Cannot establish PR delta. Running all checks.', file=sys.stderr)
        return ALL


if __name__ == '__main__':
    selected = select(*(os.getenv(key) for key in ('GITHUB_EVENT_NAME', 'BASE_SHA', 'HEAD_SHA')))
    for job in sorted(ALL):
        print(f'{job}={"run" if job in selected else "skip"}')
