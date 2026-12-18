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
    def run_selector(self, delta=b'README.md\0', event='pull_request', sources=None, **env):
        with tempfile.TemporaryDirectory() as directory:
            git = Path(directory) / 'git'
            git.write_text("""#!/bin/sh
set -eu
case "$*" in
  'ls-files -z -- '*) cat sources ;;
  'rev-parse HEAD^1 HEAD^2') printf '%s\\n' base head ;;
  'diff --no-renames --name-only -z HEAD^1 HEAD --') cat delta ;;
  *) exit 2 ;;
esac
""")
            git.chmod(0o755)
            if delta is not None:
                (git.parent / 'delta').write_bytes(delta)
            if sources:
                for name, content in sources.items():
                    target = git.parent / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content)
                (git.parent / 'sources').write_bytes(b''.join(
                    name.encode() + b'\0' for name in sources))
            settings = dict(os.environ, PATH=directory + ':' + os.environ['PATH'],
                            GITHUB_EVENT_NAME=event, HEAD_SHA='head', BASE_SHA='base')
            settings.update(env)
            output = subprocess.check_output(
                [sys.executable, '-I', ci.__file__], cwd=directory, env=settings, timeout=5)
            rows = dict(line.split('=') for line in output.decode().splitlines())
            self.assertEqual(set(rows), ci.ALL)
            self.assertLessEqual(set(rows.values()), {'run', 'skip'})
            return {job for job in rows if rows[job] == 'run'}

    def test_only_homogeneous_safe_changes_skip(self):
        self.assertEqual(self.run_selector(b'README.md\0docs/guide.md\0'), set())
        for delta in (
            b'runtime/k8s/internal/store/deleted_test.go\0',
            b'runtime/k8s/internal/store/a_test.go\0runtime/k8s/internal/store/b_test.go\0',
            b'runtime/k8s/internal/store/a_test.go\0docs/a.md\0',
            b'runtime/k8s/internal/store/migrations/001.sql\0',
            b'tools/unknown.py\0', b'tools/validate_runtime.py\0',
            b'tools/execution_shards.py\0',
            b'tools/test_check_apt_retries.py\0',
            b'docs/quickstart.md\0', b'docs/operations/openshift.md\0',
            b'docs/testdata/example.md\0', b'docs/a.go\0', b'spec/a.md\0',
            b'deploy/a.md\0', b'runtime/a.md\0', b'.github/workflows/a.md\0',
        ):
            with self.subTest(delta=delta):
                self.assertEqual(self.run_selector(delta), ci.ALL)

    def test_tools_require_positive_evidence(self):
        tool = 'tools/test_real_controller.py'
        delta = tool.encode() + b'\0'
        workflow = '.github/workflows/quality.yml'
        sources = {workflow: 'run: python3 tools/validate_runtime.py',
                   'tools/validate_runtime.py': 'from execution_shards import discover',
                   tool: 'pass'}
        self.assertEqual(self.run_selector(delta, sources=sources), set())
        self.assertEqual(self.run_selector(delta), ci.ALL)
        self.assertEqual(self.run_selector(b'README.md\0' + delta, sources=sources), ci.ALL)
        for path, call in (
            (workflow, 'python3 -m unittest discover -s tools -p "test_real*.py"'),
            (workflow, 'python3 -m unittest discover -s tools -p "$PATTERN"'),
            (workflow, 'python3 -m unittest   discover -s tools -p "test_*.py"'),
            (workflow, 'python3 -m unittest discover -s tools -p "test_*.py'),
            ('tools/validate_runtime.py', 'import test_real_controller'),
            ('runtime/check_test.go', 'exec.Command("python3", "tools/test_real_controller.py")'),
            ('Containerfile', 'COPY tools/test_real_controller.py /app/'),
        ):
            with self.subTest(call=call):
                self.assertEqual(self.run_selector(delta, sources={**sources, path: call}), ci.ALL)

    def test_repository_inputs(self):
        self.assertEqual(ci.standalone_tools(), {f'tools/{name}.py' for name in ci.CANDIDATES})
        for path in ('tools/execution_shards.py', 'tools/validate_runtime.py',
                     'tools/test_install_images.py', 'tools/check_apt_retries.py'):
            self.assertEqual(ci.classify([path]), ci.ALL)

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
