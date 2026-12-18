"""Require explicit nonroot tags and SHA-256 pins on distroless bases."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r'gcr\.io/distroless/[a-z0-9._/-]+:nonroot@sha256:[0-9a-f]{64}')


def violations(text):
    """Yield the first line of each unsafe FROM or literal ARG default."""
    pending = ''
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not line or line.lstrip().startswith('#'):
            continue
        if not pending:
            start = number
        if line.endswith('\\'):
            pending += line[:-1]
            continue
        line = pending + line
        fields = line.split()
        pending = ''
        if not fields:
            continue
        instruction = fields[0].upper()
        if instruction == 'FROM':
            image = next((word for word in fields[1:] if not word.startswith('--')), '')
        elif instruction == 'ARG':
            image = line.partition('=')[2].strip()
        else:
            continue
        if image[:1] in ('"', "'") and image.endswith(image[0]):
            image = image[1:-1]
        if image.lower().startswith('gcr.io/distroless/') and not PIN.fullmatch(image):
            yield start


def main():
    failed = False
    for path in ROOT.rglob('*'):
        name = path.name.lower()
        if not (name.startswith(('containerfile', 'dockerfile')) or
                name.endswith(('.dockerfile', '.containerfile'))):
            continue
        if path.is_file():
            for number in violations(path.read_text()):
                print(f'{path.relative_to(ROOT)}:{number}: distroless requires :nonroot@sha256:<digest>',
                      file=sys.stderr)
                failed = True
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
