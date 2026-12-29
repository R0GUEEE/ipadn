"""Run a local verification step with a UTF-8 log and reliable exit status."""
import os
import re
import subprocess
import sys
from pathlib import Path

if len(sys.argv) < 3:
    raise SystemExit('usage: run_ui_pipeline.py <name> <script> [args...]')
root = Path(__file__).resolve().parents[1]
name, *command = sys.argv[1:]
if not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or name in ('.', '..'):
    raise SystemExit('invalid log name: ' + name)
log = root / 'artifacts' / 'uiux' / (name + '.log')
log.parent.mkdir(parents=True, exist_ok=True)
with log.open('w', encoding='utf-8') as stream:
    environment = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
    result = subprocess.run([sys.executable, '-X', 'utf8', *command], cwd=root, stdout=stream, stderr=subprocess.STDOUT, env=environment)
print(f'{name}: exit={result.returncode}; log={log.relative_to(root)}', flush=True)
if result.returncode:
    lines = log.read_text(encoding='utf-8').splitlines()
    for i, line in enumerate(lines):
        if 'error:' in line.lower() and len(line) < 500:
            print('\n'.join(lines[max(0, i-1):i+4]))
sys.exit(result.returncode)
