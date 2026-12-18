"""Exercise the workflow entry point with only git stubbed."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import ci_changes as ci

ROOT = Path(__file__).resolve().parents[1]


class ChangesTest(unittest.TestCase):
    def run_selector(self, delta=b'README.md\0', event='pull_request', **env):
        with tempfile.TemporaryDirectory() as directory:
            git = Path(directory) / 'git'
            git.write_text("""#!/bin/sh
set -eu
case "$*" in
  'rev-parse HEAD^1 HEAD^2') printf '%s\\n' base head ;;
  'diff --no-renames --name-only -z HEAD^1 HEAD --') cat delta ;;
  'diff --no-renames --name-only -z aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HEAD -- runtime/k8s/ tools/ install.sh .github/workflows/containers.yml') cat delta ;;
  *) exit 2 ;;
esac
""")
            git.chmod(0o755)
            if delta is not None:
                (git.parent / 'delta').write_bytes(delta)
            settings = dict(os.environ, PATH=directory + ':' + os.environ['PATH'],
                            GITHUB_EVENT_NAME=event, HEAD_SHA='head', BASE_SHA='base')
            settings.update(env)
            output = subprocess.check_output(
                [sys.executable, '-I', ci.__file__], cwd=directory, env=settings, timeout=5)
            rows = dict(line.split('=') for line in output.decode().splitlines())
            self.assertEqual(set(rows), ci.ALL)
            self.assertLessEqual(set(rows.values()), {'run', 'skip'})
            return {job for job in rows if rows[job] == 'run'}

    def test_pr_inputs(self):
        for path, expected in {
            'AGENTS.md': set(),
            'docs/guide.md': set(),
            'docs/operations/openshift.md': {'installer'},
            'tools/kind_nodes.py': {'installer', 'fixtures'},
            'tools/test_check_apt_retries.py': set(),
            'tools/install_init_manifest.py': {'installer', 'fixtures'},
            'tools/validate_runtime.py': {'validation'},
            'runtime/k8s/internal/forge/client_test.go': {'runtime'},
            'runtime/k8s/internal/store/store.go': ci.ALL - {'validation'},
            'runtime/k8s/deploy/chart.yaml': ci.ALL - {'validation'},
        }.items():
            with self.subTest(path=path):
                self.assertEqual(self.run_selector(path.encode() + b'\0'), expected)

    def test_build_branch_publication_scope(self):
        env = dict(event='push', GITHUB_REF='refs/heads/build/demo', BEFORE_SHA='a' * 40)
        self.assertEqual(self.run_selector(b'', **env), ci.ALL - {'images'})
        self.assertEqual(self.run_selector(b'tools/install.py\0', **env), ci.ALL)
        self.assertEqual(self.run_selector(None, **env), ci.ALL)
        env['GITHUB_REF'] = 'refs/heads/main'
        self.assertEqual(self.run_selector(b'', **env), ci.ALL)

    def test_full_matrix(self):
        for event in ('push', 'merge_group', 'workflow_dispatch', 'unknown'):
            self.assertEqual(self.run_selector(event=event), ci.ALL)
        self.assertEqual(self.run_selector(BASE_SHA='stale'), ci.ALL)
        for raw in (None, b'', b'README.md', b'docs/\xff.md\0', b'docs/a\nb.md\0'):
            self.assertEqual(self.run_selector(raw), ci.ALL)
        for path in ('.github/workflows/quality.yml', 'runtime/k8s/go.mod', 'runtime/k8s/go.sum',
                     'runtime/k8s/components/worker/Containerfile', 'tools/ci_docker_hub_mirror.py',
                     'tools/unknown.py', 'docs/operations/review-model-guard.md', 'unknown'):
            with self.subTest(path=path):
                self.assertEqual(self.run_selector(b'AGENTS.md\0' + path.encode() + b'\0'), ci.ALL)

    def test_aggregates_only_allow_success_or_an_explicit_skip(self):
        for workflow in ('quality', 'local-validation'):
            source = (ROOT / '.github/workflows' / (workflow + '.yml')).read_text()
            script = source.split('          test "$CHANGES"', 1)[1].split('esac', 1)[0]
            for plan in ('run', 'skip', ''):
                for result in ('success', 'skipped', 'failure', 'cancelled'):
                    for changes in ('success', 'failure'):
                        status = subprocess.run(
                            ['bash', '-ec', 'test "$CHANGES"' + script + 'esac'],
                            env=dict(PLAN=plan, RESULT=result, CHANGES=changes), timeout=5)
                        expected = changes == 'success' and (plan, result) in {
                            ('run', 'success'), ('skip', 'skipped')}
                        self.assertEqual(status.returncode == 0, expected)
