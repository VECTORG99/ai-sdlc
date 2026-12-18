"""Require explicit nonroot tags and SHA-256 pins on distroless bases."""
from pathlib import Path
import re
import shlex
import sys

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r'gcr\.io/distroless/[a-z0-9._/-]+:nonroot@sha256:[0-9a-f]{64}')
# Same stage grammar as check_apt_retries.STAGE. Keep this CLI standalone.
STAGE = re.compile(r'(?i)FROM(?:\s+--\S+)*\s+(\S+)(?:\s+AS\s+\S+)?')
DIRECTIVE = re.compile(r'(?i)\s*#\s*(syntax|check|escape)\s*=\s*(.+?)\s*')


def escape_character(lines):
    for line in lines:
        directive = DIRECTIVE.fullmatch(line)
        if not directive:
            break
        if directive[1].lower() == 'escape':
            return directive[2] if directive[2] == '`' else '\\'
    return '\\'


def defaults(line, escape):
    lexer = shlex.shlex(line, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ''
    lexer.escape = escape
    for field in lexer:
        yield field.partition('=')[2]


def violations(text):
    """Yield the first line of each unsafe FROM or literal ARG default."""
    pending = ''
    lines = text.lstrip('\ufeff').splitlines()
    escape = escape_character(lines)
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip()
        if not line or line.lstrip().startswith('#'):
            continue
        if not pending:
            start = number
        if line.endswith(escape) and not line.endswith(escape * 2):
            pending += line[:-1]
            continue
        line = pending + line
        pending = ''
        stage = STAGE.fullmatch(line.strip())
        if stage:
            image = stage[1]
            if image[0] in ('"', "'") and image.endswith(image[0]):
                image = image[1:-1]
            images = [image]
        elif re.match(r'(?i)\s*ARG\s', line):
            images = defaults(line, escape)
        else:
            continue
        try:
            if any(image.lower().startswith('gcr.io/distroless/') and not PIN.fullmatch(image)
                   for image in images):
                yield start
        except ValueError:
            # An unterminated quote could hide a default. Fail closed.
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
