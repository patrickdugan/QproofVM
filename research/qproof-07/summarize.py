"""Keep machine-readable summaries only. Never archive any wallet or RPC state."""
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

out = Path(sys.argv[1])
upstream = Path(os.environ['UPSTREAM'])
core = upstream / 'core'


def version(*args):
    return subprocess.check_output(args, text=True).splitlines()[0]


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def counts(name, expected):
    log = (out / (name + '.log')).read_text()
    result = {k: int(re.search(r'\b' + k + r' (\d+)\s*$', log, re.M)[1])
              for k in ('tests', 'pass', 'fail', 'skipped')}
    if result != dict(tests=expected, fail=0, skipped=0, **{'pass': expected}):
        raise ValueError(result)
    return result


replay = json.loads((out / 'replay.json').read_text())
summary = {
    'upstream': version('git', '-C', str(upstream), 'rev-parse', 'HEAD'),
    'locks_sha256': {d: digest(upstream / d / 'package-lock.json') for d in ('core', 'cloud')},
    'python': platform.python_version(), 'node': version('node', '-v'), 'npm': version('npm', '-v'),
    'tsc': version(str(core / 'node_modules/.bin/tsc'), '--version'),
    'lean': version('lean', '--version'), 'core_version': json.loads((out / 'smoke.json').read_text())['core_version'],
    'bitcoind_sha256': digest(os.environ['BITCOIND']),
    'upstream_tests': counts('upstream', 52), 'qproof_04_05_06': counts('fixtures', 3),
    'strict_ts': True, 'trace_rows': len(replay['accounting']),
    'lean_reports': [s for s in (out / 'lean.log').read_text().splitlines() if 'axiom' in s],
    'sha256': {name: digest(out / name) for name in ('smoke.json', 'replay.json')},
}
(out / 'suite.json').write_text(json.dumps(summary, indent=2) + '\n')
print(json.dumps(summary, indent=2))
print(replay['status'], len(replay['faults']), 'faults checked')
