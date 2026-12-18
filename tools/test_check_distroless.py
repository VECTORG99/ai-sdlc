import unittest

from check_distroless import violations


class DistrolessTest(unittest.TestCase):
    def test_pins(self):
        digest = '@sha256:' + 'a' * 64
        for name in ('static', 'static-debian12'):
            base = 'gcr.io/distroless/' + name
            for suffix in ('', digest, ':latest' + digest, ':debug-nonroot' + digest,
                           ':nonroot', ':nonroot' + digest[:-1], ':nonroot' + digest + 'f'):
                with self.subTest(suffix=suffix):
                    self.assertEqual([2], list(violations(
                        f'FROM scratch\n  fRoM --platform=linux/amd64 {base}{suffix} AS runtime')))
            self.assertEqual([], list(violations(f'FROM {base}:nonroot{digest} AS final')))

    def test_continuations_and_comments(self):
        self.assertEqual([2], list(violations(
            '# FROM gcr.io/distroless/static\nFROM \\\n# ignored\n  gcr.io/distroless/static')))
        self.assertEqual([], list(violations('FROM example.org/distroless/static\nFROM build')))

    def test_base_argument(self):
        self.assertEqual([1], list(violations('ARG BASE=gcr.io/distroless/static\nFROM ${BASE}')))
        self.assertEqual([1], list(violations('ARG BASE="gcr.io/distroless/static"')))
