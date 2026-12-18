"""Select expensive PR checks. Only proven exclusions may remove a job."""
from fnmatch import fnmatchcase
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

ALL = frozenset({'runtime', 'fixtures', 'validation', 'installer', 'images'})
# Only reviewed standalone entry points can qualify. New names are unknown.
CANDIDATES = {'verify_build_admission', 'verify_build_compiler_api',
              'verify_build_workspace_guard', 'test_real_controller'}
DOC_INPUTS = {'docs/operations/review-model-guard.md', 'docs/quickstart.md',
              'docs/operations/openshift.md'}


def standalone_tools():
    # Look for references even in scripts outside the workflow call graph.
    # This catches imports, subprocess calls, image COPY and Go test inputs.
    raw = git('ls-files', '-z', '--', '*.py', '*.go', '*.sh', '*.js',
              '*.yml', '*.yaml', '*Containerfile*', '*Dockerfile*', '*Makefile*',
              '.github/**', 'install.sh')
    if not raw.endswith(b'\0'):
        return set()
    sources = raw[:-1].decode().split('\0')
    if 'tools/validate_runtime.py' not in sources or '.github/workflows/quality.yml' not in sources:
        return set()
    candidates = {name for name in CANDIDATES if f'tools/{name}.py' in sources}
    for source in sources:
        if source in ('tools/ci_changes.py', 'tools/test_ci_changes.py'):
            continue
        path = Path(source)
        if path.is_symlink():
            return set()
        text = path.read_text(encoding='utf-8')
        candidates = {name for name in candidates if name not in text}
        if not source.startswith('.github/workflows/'):
            continue
        for line in text.splitlines():
            if not re.search(r'\bunittest\s+discover\b', line):
                continue
            # Accept only the discovery forms reviewed in this repository.
            try:
                args = shlex.split(line.split('discover', 1)[1])
            except ValueError:
                return set()
            if args == ['-s', 'tests', '-v']:
                continue
            if (len(args) < 4 or args[0] != '-s' or args[2] != '-p'
                    or not re.fullmatch(r'[\w.*-]+', args[3])):
                return set()
            if args[1] in ('tools/local_model_service', 'tools/evaluation', 'runtime/k8s/tools'):
                continue
            if args[1] != 'tools':
                return set()
            candidates = {name for name in candidates
                          if not fnmatchcase(name + '.py', args[3])}
    return {f'tools/{name}.py' for name in candidates}


def classify(paths):
    if not paths:
        return ALL
    for path in paths:
        if not re.fullmatch(r'[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*', path):
            return ALL
        if any(part in ('.', '..', 'testdata', 'deploy', 'runtime', 'spec')
               or part.startswith('Containerfile') for part in path.split('/')):
            return ALL
        if path.startswith('.github/') or path in DOC_INPUTS:
            return ALL
    if all(path.endswith('.md') for path in paths):
        return set()
    if set(paths) <= {f'tools/{name}.py' for name in CANDIDATES}:
        if set(paths) <= standalone_tools():
            return set()
    return ALL


def git(*args):
    return subprocess.check_output(['git', *args], timeout=30)


def select(event, base, head):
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
