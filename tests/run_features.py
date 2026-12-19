#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Feature / parity harness for SuperBakFileScan (Python / Go / Rust).

Usage:
  python tests/run_features.py --cmd "python SuperBakFileScan.py"
  python tests/run_features.py --cmd "go\\sbfs.exe" --ref-cmd "python SuperBakFileScan.py"
  python tests/run_features.py --cmd "rust\\target\\release\\superbakfilescan.exe" --ref-cmd "python SuperBakFileScan.py"
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
SITE = str(Path(__file__).resolve().parent / 'feature_sites.py')

CUSTOM_DICT = """# feature test dictionary
secretprefix
big/archive.zip
attachment/notes.dmp
redirect/backup.zip
"""

STRICT_PATHS = {
    '/WEB-INF.zip',
    '/web-inf.tar.gz',
    '/WEB-INF/web.xml',
    '/WEB-INF/classes/application.properties.bak',
    '/config.php.bak',
    '/index.html.bak',
    '/.env',
    '/backup.sql',
    '/dump.sql',
    '/db.sql.gz',
    '/backup/backup.zip',
    '/big/archive.zip',
    '/secretprefix.zip',
}
LOOSE_PATHS = STRICT_PATHS | {'/attachment/notes.dmp'}
BIG_PATH = '/big/archive.zip'
BIG_SIZE = 1048576


def free_port() -> int:
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def split_cmd(cmd: str):
    return shlex.split(cmd, posix=False) if os.name == 'nt' else shlex.split(cmd)


def start_site():
    port = free_port()
    env = dict(os.environ, MODE='features', FAKE_LATENCY='0.002')
    proc = subprocess.Popen([sys.executable, SITE, str(port)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
            return proc, port, f'http://127.0.0.1:{port}/'
        except OSError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError('feature site failed to start')


def stop_site(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def run(argv, timeout=120):
    t0 = time.time()
    res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return time.time() - t0, res


def read_hits(path: Path):
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text(encoding='utf-8', errors='replace').splitlines()
            if line.strip()]


def hit_paths(lines):
    out = set()
    for line in lines:
        url = line.split(' size:', 1)[0].strip()
        out.add(urlsplit(url).path)
    return out


def describe_missing_extra(got, exp):
    extra = sorted(got - exp)
    missing = sorted(exp - got)
    parts = []
    if extra:
        parts.append(f'FP={extra}')
    if missing:
        parts.append(f'FN={missing}')
    return ' '.join(parts)


class Checker:
    def __init__(self):
        self.failures = 0
        self.checks = 0

    def check(self, name, cond, detail=''):
        self.checks += 1
        status = 'OK' if cond else 'FAIL'
        suffix = f' ({detail})' if detail and not cond else ''
        print(f'[{status}] {name}{suffix}', flush=True)
        if not cond:
            self.failures += 1
        return cond


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--cmd', required=True, help='scanner command line')
    ap.add_argument('--ref-cmd', default=None, help='reference scanner command for candidate parity')
    ap.add_argument('-t', '--threads', type=int, default=80)
    args = ap.parse_args()

    base_argv = split_cmd(args.cmd)
    ref_argv = split_cmd(args.ref_cmd) if args.ref_cmd else None
    chk = Checker()

    with tempfile.TemporaryDirectory(prefix='sbfs-features-') as tmp:
        tmpdir = Path(tmp)
        dict_path = tmpdir / 'custom.txt'
        dict_path.write_text(CUSTOM_DICT, encoding='utf-8')

        proc, port, base = start_site()
        try:
            # 1. Strict full scan with jsonl + reject log + state file.
            out = tmpdir / 'result.txt'
            jsonl = tmpdir / 'result.jsonl'
            reject_log = tmpdir / 'rejects.log'
            argv = base_argv + [
                '-u', base, '-t', str(args.threads), '-d', str(dict_path),
                '-o', str(out), '--jsonl', str(jsonl), '--reject-log', str(reject_log),
            ]
            elapsed, res = run(argv)
            lines = read_hits(out)
            got = hit_paths(lines)
            chk.check('features strict hits', got == STRICT_PATHS,
                      describe_missing_extra(got, STRICT_PATHS) + f' rc={res.returncode} err={res.stderr[-300:]!r}')
            chk.check('strict exit code', res.returncode == 0, f'rc={res.returncode}')

            # Output line format: "<url> size:<human>"
            format_ok = bool(lines) and all(' size:' in ln for ln in lines)
            chk.check('result.txt line format', format_ok, f'{len(lines)} lines')
            big_line = next((ln for ln in lines if BIG_PATH in ln), '')
            chk.check('Content-Range total size', 'size:1.0 MiB' in big_line, big_line)

            # JSONL schema and values.
            jlines = [ln for ln in jsonl.read_text(encoding='utf-8').splitlines() if ln.strip()] if jsonl.exists() else []
            chk.check('jsonl line count', len(jlines) == len(lines), f'jsonl={len(jlines)} txt={len(lines)}')
            schema_ok = True
            big_size = None
            expected_keys = ['url', 'size', 'size_human', 'verify', 'content_type']
            for ln in jlines:
                try:
                    obj = json.loads(ln)
                except Exception:
                    schema_ok = False
                    break
                if list(obj.keys()) != expected_keys:
                    schema_ok = False
                    break
                if type(obj.get('size')) is not int or not isinstance(obj.get('size_human'), str) \
                        or not isinstance(obj.get('verify'), str) or not isinstance(obj.get('content_type'), str) \
                        or not isinstance(obj.get('url'), str):
                    schema_ok = False
                    break
                if obj['url'].endswith(BIG_PATH):
                    big_size = obj['size']
            chk.check('jsonl schema/types/order', schema_ok)
            chk.check('jsonl Content-Range size', big_size == BIG_SIZE, f'size={big_size}')

            # Reject log should capture the redirect trap.
            rtext = reject_log.read_text(encoding='utf-8', errors='replace') if reject_log.exists() else ''
            rlines = [ln for ln in rtext.splitlines() if '/redirect/backup.zip' in ln]
            chk.check('reject-log redirect trap', bool(rlines) and 'redirect' in rlines[0].lower(),
                      rlines[0] if rlines else 'missing redirect reject line')

            # State file after a completed single-site run.
            state = Path(str(out) + '.state')
            stext = state.read_text(encoding='utf-8') if state.exists() else ''
            chk.check('resume state written', base in stext, f'state={stext!r}')

            # 2. --no-head + quiet.
            out_nh = tmpdir / 'nohead.txt'
            argv_nh = base_argv + [
                '-u', base, '-t', str(args.threads), '-d', str(dict_path),
                '-o', str(out_nh), '--no-head', '-q',
            ]
            elapsed_nh, res_nh = run(argv_nh)
            got_nh = hit_paths(read_hits(out_nh))
            chk.check('--no-head hits', got_nh == STRICT_PATHS,
                      describe_missing_extra(got_nh, STRICT_PATHS) + f' err={res_nh.stderr[-300:]!r}')
            chk.check('--no-head quiet stdout', res_nh.stdout.strip() == '',
                      f'stdout={res_nh.stdout[-200:]!r}')

            # 3. --loose accepts attachment text dump.
            out_loose = tmpdir / 'loose.txt'
            argv_loose = base_argv + [
                '-u', base, '-t', str(args.threads), '-d', str(dict_path),
                '-o', str(out_loose), '--loose',
            ]
            elapsed_l, res_l = run(argv_loose)
            got_l = hit_paths(read_hits(out_loose))
            chk.check('--loose hits', got_l == LOOSE_PATHS,
                      describe_missing_extra(got_l, LOOSE_PATHS) + f' err={res_l.stderr[-300:]!r}')

            # 4. --resume skips completed site and does not append duplicates.
            before_out = out.read_bytes() if out.exists() else b''
            before_jsonl = jsonl.read_bytes() if jsonl.exists() else b''
            argv_resume = base_argv + [
                '-u', base, '-t', str(args.threads), '-d', str(dict_path),
                '-o', str(out), '--jsonl', str(jsonl), '--reject-log', str(reject_log),
                '--resume',
            ]
            _, res_resume = run(argv_resume)
            combined = res_resume.stdout + res_resume.stderr
            chk.check('--resume skipped log', 'resume_skipped' in combined,
                      f'out={combined[-300:]!r}')
            chk.check('--resume output unchanged', out.read_bytes() == before_out)
            chk.check('--resume jsonl unchanged', jsonl.read_bytes() == before_jsonl)

            # 5. --version and candidate generation parity.
            _, ver = run(base_argv + ['--version'])
            ver_text = ver.stdout + ver.stderr
            chk.check('--version', ver.returncode == 0 and '2.1.0' in ver_text, ver_text.strip())

            cand_args = ['--list-candidates', '-u', 'https://www.example.com/']
            _, c_default = run(base_argv + cand_args)
            default_list = c_default.stdout.splitlines()
            expected_candidates = {
                'https://www.example.com/WEB-INF.zip',
                'https://www.example.com/web-inf.tar.gz',
                'https://www.example.com/WEB-INF/web.xml',
                'https://www.example.com/.env',
                'https://www.example.com/config.php.bak',
                'https://www.example.com/index.html.bak',
            }
            chk.check('candidate list has WEB-INF/.env rules',
                      c_default.returncode == 0 and expected_candidates.issubset(set(default_list)),
                      f'rc={c_default.returncode} n={len(default_list)}')
            chk.check('candidate list deterministic',
                      run(base_argv + cand_args)[1].stdout.splitlines() == default_list)

            _, c_custom = run(base_argv + cand_args + ['-d', str(dict_path)])
            custom_list = c_custom.stdout.splitlines()
            chk.check('custom dictionary candidates',
                      'https://www.example.com/secretprefix.zip' in custom_list
                      and 'https://www.example.com/big/archive.zip' in custom_list
                      and 'https://www.example.com/attachment/notes.dmp' in custom_list,
                      f'n={len(custom_list)}')

            if ref_argv:
                _, r_default = run(ref_argv + cand_args)
                ref_list = r_default.stdout.splitlines()
                chk.check('candidate parity (default)',
                          ref_list == default_list,
                          f'ref={len(ref_list)} cur={len(default_list)}')
                _, r_custom = run(ref_argv + cand_args + ['-d', str(dict_path)])
                ref_custom = r_custom.stdout.splitlines()
                chk.check('candidate parity (custom dict)',
                          ref_custom == custom_list,
                          f'ref={len(ref_custom)} cur={len(custom_list)}')

            # 6. Batch / concurrent multi-site scan with target file.
            proc2, port2, base2 = start_site()
            try:
                tfile = tmpdir / 'targets.txt'
                tfile.write_text(base + '\n' + base2 + '\n', encoding='utf-8')
                out_multi = tmpdir / 'multi.txt'
                argv_multi = base_argv + [
                    '-f', str(tfile), '-t', str(args.threads), '--site-workers', '2',
                    '-d', str(dict_path), '-o', str(out_multi), '-q',
                ]
                elapsed_m, res_m = run(argv_multi)
                multi_lines = read_hits(out_multi)
                by_host = {}
                for ln in multi_lines:
                    url = ln.split(' size:', 1)[0].strip()
                    p = urlsplit(url)
                    by_host.setdefault(p.netloc, set()).add(p.path)
                hosts_ok = len(by_host) == 2 and all(v == STRICT_PATHS for v in by_host.values())
                chk.check('multi-site batch hits', hosts_ok,
                          f'hosts={ {k: len(v) for k, v in by_host.items()} } err={res_m.stderr[-300:]!r}')
                chk.check('multi-site state', all(
                    h in Path(str(out_multi) + '.state').read_text(encoding='utf-8')
                    for h in [base, base2]
                ) if Path(str(out_multi) + '.state').exists() else False)
            finally:
                stop_site(proc2)
        finally:
            stop_site(proc)

    print(f'\nSummary: {chk.checks - chk.failures}/{chk.checks} checks passed, {chk.failures} failed', flush=True)
    return 1 if chk.failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
