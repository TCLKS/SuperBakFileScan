#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Accuracy matrix harness for SuperBakFileScan (Python / Go / Rust).

Usage:
  python tests/run_matrix.py --cmd "python SuperBakFileScan.py" -t 80
  python tests/run_matrix.py --cmd "go\\sbfs.exe" -t 80
  python tests/run_matrix.py --cmd "rust\\target\\release\\superbakfilescan.exe" -t 80
"""
from __future__ import annotations

import argparse
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = str(Path(__file__).resolve().parent / 'fake_sites.py')

MODES = ['clean', 'catchall_bin', 'catchall_text', 'gzip_waf', 'spa', 'tiny_head',
         'mislabel_zip', 'soft404_text', 'catchall_dynbin', 'head_liar',
         'sql_mariadb', 'chunked_zip']
ALL_HITS = {'www.zip', 'backup.sql', 'db.tar.gz', 'data.sqlite', 'wp.7z', 'old.bak', 'site.tar'}
EXPECTED = {
    'clean': ALL_HITS,
    'catchall_bin': set(), 'catchall_text': set(), 'gzip_waf': set(),
    'spa': set(), 'tiny_head': set(),
    'mislabel_zip': ALL_HITS - {'www.zip'},
    'soft404_text': set(),
    'catchall_dynbin': set(),
    'head_liar': set(),
    'sql_mariadb': {'db.sql'},
    'chunked_zip': {'www.zip'},
}


def free_port() -> int:
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start_site(mode: str):
    port = free_port()
    env = dict(os.environ, MODE=mode, FAKE_LATENCY='0.002')
    proc = subprocess.Popen([sys.executable, SITE, str(port)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
            return proc, port
        except OSError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError('site failed to start: ' + mode)


def run_scan(cmd, port, out, threads, extra):
    if out.exists():
        out.unlink()
    argv = shlex.split(cmd, posix=False) if os.name == 'nt' else shlex.split(cmd)
    argv += ['-u', f'http://127.0.0.1:{port}/', '-t', str(threads), '-o', str(out)]
    argv += list(extra)
    t0 = time.time()
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=180)
    elapsed = time.time() - t0
    hits = []
    if out.exists():
        hits = [line.strip() for line in out.read_text(encoding='utf-8', errors='replace').splitlines() if line.strip()]
    return elapsed, hits, proc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--cmd', required=True, help='scanner command line')
    ap.add_argument('-t', '--threads', type=int, default=80)
    ap.add_argument('--only', default=None)
    ap.add_argument('--extra', nargs='*', default=[])
    ap.add_argument('--verbose', action='store_true')
    args = ap.parse_args()

    failures = 0
    with tempfile.TemporaryDirectory(prefix='sbfs-matrix-') as tmp:
        out = Path(tmp) / 'result.txt'
        for mode in MODES:
            if args.only and args.only != mode:
                continue
            proc, port = start_site(mode)
            try:
                elapsed, hits, res = run_scan(args.cmd, port, out, args.threads, args.extra)
                names = sorted({h.split(' size:')[0].rsplit('/', 1)[-1] for h in hits})
                exp = EXPECTED[mode]
                fp = sorted(set(names) - exp)
                fn = sorted(exp - set(names))
                ok = not fp and not fn
                verdict = f'OK (exact {len(exp)})' if ok else f'FP={fp} FN={fn}'
                print(f'{mode:16s} {elapsed:6.2f}s hits={len(names):3d} {verdict}', flush=True)
                if not ok:
                    failures += 1
                    if res.stderr:
                        print('   stderr: ' + res.stderr.strip()[-400:].replace('\n', ' | '), flush=True)
                if args.verbose:
                    print('   stdout: ' + res.stdout.strip()[-500:].replace('\n', ' | '), flush=True)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
