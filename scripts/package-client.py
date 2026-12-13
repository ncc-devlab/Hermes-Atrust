#!/usr/bin/env python3
"""Bundle the Python desktop UI with native Rust binaries on the current OS."""
import argparse
from pathlib import Path
import platform
import shutil

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--bin-dir', type=Path, default=Path('target/release'))
parser.add_argument('--output', type=Path, default=Path('dist'))
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
name = f'hermes-client-{platform.system().lower()}-{platform.machine().lower()}'
bundle = args.output / name
suffix = '.exe' if platform.system() == 'Windows' else ''
# Check before touching the output so missing build artifacts cannot create a partial bundle.
binaries = [args.bin_dir / (binary + suffix) for binary in ('hermes-core', 'atrust-probe')]
for binary in binaries:
    if not binary.is_file():
        parser.error(f'Build the native binaries first: missing {binary}')
if bundle.exists():
    parser.error(f'Output already exists: {bundle}; use a new --output directory')
bundle.mkdir(parents=True)
for source in (root / 'apps/hermes-client').glob('*.py'):
    shutil.copy2(source, bundle / source.name)
for binary in binaries:
    shutil.copy2(binary, bundle / binary.name)
shutil.copy2(root / 'docs/desktop-client.md', bundle / 'README.md')
shutil.copy2(root / 'docs/core-integration.md', bundle / 'core-integration.md')
shutil.copy2(root / 'LICENSE', bundle / 'LICENSE')
if platform.system() == 'Windows':
    (bundle / 'start.cmd').write_text('@echo off\r\ncd /d "%~dp0"\r\npy -3 main.py %*\r\n', encoding='utf-8')
else:
    launcher = bundle / ('start.command' if platform.system() == 'Darwin' else 'start.sh')
    launcher.write_text('#!/bin/sh\ncd "$(dirname "$0")" || exit 1\nexec python3 main.py "$@"\n', encoding='utf-8')
    launcher.chmod(0o755)
archive = shutil.make_archive(str(bundle), 'zip', bundle.parent, bundle.name)
print(archive)
