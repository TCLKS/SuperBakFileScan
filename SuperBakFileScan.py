#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SuperBakFileScan - high-concurrency website backup file scanner.

Scans one or many websites for leaked backup/archive/database/config files.
The rule engine, classifier and scheduler in this file are mirrored 1:1 by
the Go and Rust implementations in this repository (go/, rust/).

Use only against systems you are authorised to test.
"""

from __future__ import annotations

import argparse
import gzip
import logging
import random
import re
import sys
import threading
import time
import uuid
import zlib
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote, urlsplit, urlunsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings()

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

DEFAULT_PREFIXES: Tuple[str, ...] = tuple(dict.fromkeys([
    # Original ihoneyBakFileScan dictionary
    '1', '127.0.0.1', '2010', '2011', '2012', '2013', '2014', '2015', '2016',
    '2017', '2018', '2019', '2020', '2021', '2022', '2023', '2024', '2025',
    '2026', 'admin', 'archive', 'asp', 'aspx', 'auth', 'back', 'backup',
    'backups', 'bak', 'bbs', 'bin', 'clients', 'code', 'com', 'customers',
    'dat', 'data', 'database', 'db', 'dump', 'engine', 'error_log', 'files',
    'forum', 'home', 'html', 'index', 'joomla', 'js', 'jsp', 'local',
    'localhost', 'master', 'media', 'members', 'my', 'mysql', 'new', 'old',
    'orders', 'php', 'sales', 'site', 'sql', 'store', 'tar', 'test', 'user',
    'users', 'vb', 'web', 'website', 'wordpress', 'wp', 'www', 'wwwroot',
    'root', 'log',
    # Gap-fill additions (common backup names / deployment directories / CN)
    'app', 'application', 'assets', 'backup1', 'bak1', 'build', 'db1', 'demo',
    'dist', 'full', 'htdocs', 'latest', 'prod', 'production', 'public_html',
    'release', 'site1', 'source', 'sql1', 'src', 'static', 'test1', 'test2',
    'upload', 'uploads', 'web1', 'webroot', 'www1', '数据库备份', '网站备份',
]))

HIGH_PRIORITY_PREFIXES: Tuple[str, ...] = (
    'www', 'web', 'backup', 'bak', 'db', 'data', 'sql', 'database', 'dump',
    'admin', 'wwwroot', 'root', 'test', 'index', 'home', 'site', 'html',
    'htdocs', 'public_html', 'webroot', 'app', 'application', 'src', 'source',
    'dist', 'build', 'release', 'latest', 'full', '2024', '2025', '2026',
)

CORE_SUFFIXES: Tuple[str, ...] = (
    # Original 29 suffixes
    '.7z', '.backup', '.bak', '.bak.sql', '.bz2', '.db', '.dmp', '.dump',
    '.dump.sql', '.gz', '.jar', '.rar', '.sql', '.sql.bak', '.sql.gz',
    '.sqlite', '.sqlite3', '.tar', '.tar.bz2', '.tar.gz', '.tar.tgz',
    '.tar.xz', '.tbz', '.tbz2', '.tgz', '.txz', '.war', '.xz', '.zip',
    # Gap-fill suffixes
    '.accdb', '.bak.zip', '.ear', '.lz4', '.lzma', '.mdb', '.old',
    '.old.zip', '.orig', '.phar', '.save', '.sql.7z', '.sql.bz2',
    '.sql.old', '.sql.rar', '.sql.tar.gz', '.sql.xz', '.sql.zip',
    '.tar.zst', '.wpress', '.zip.bak', '.zst',
)
SUFFIX_FORMAT = CORE_SUFFIXES
SUFFIX_FORMAT_SORTED: Tuple[str, ...] = tuple(sorted(CORE_SUFFIXES, key=len, reverse=True))

# Explicit high-value rules that a plain prefix x suffix cross-product misses.
EXPLICIT_RULES: Tuple[str, ...] = tuple(dict.fromkeys([
    # WEB-INF (Java/Servlet/Tomcat) - uppercase is the canonical directory name.
    *[f"{b}{e}" for b in ('WEB-INF', 'web-inf') for e in (
        '.zip', '.rar', '.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tar.xz',
        '.tar.zst', '.7z', '.war', '.jar', '.ear', '.bak', '.backup', '.old',
        '.orig', '.save', '.sql', '.sql.gz', '.sql.zip', '.db', '.zip.bak',
        '.bak.zip', '~',
    )],
    'WEB-INF/classes.zip', 'WEB-INF/lib.zip',
    *[f"WEB-INF/web.xml{e}" for e in (
        '', '.bak', '.old', '.orig', '.save', '~', '.swp', '.swo', '.zip',
        '.tar.gz', '.bak.zip',
    )],
    *[f"WEB-INF/classes/{n}{e}" for n in (
        'application.properties', 'application.yml', 'application.yaml',
        'config.properties', 'database.properties', 'jdbc.properties',
        'log4j.properties',
    ) for e in ('.bak', '.old', '.orig', '.save', '~', '.swp', '.zip')],

    # Tomcat / app root archives
    *[f"ROOT{e}" for e in (
        '.zip', '.rar', '.7z', '.tar', '.tar.gz', '.war', '.ear', '.jar',
        '.bak', '.backup', '.old', '.sql', '.sql.gz', '.zip.bak',
    )],

    # Multi-word archive/database names
    'www_backup.zip', 'www_backup.tar.gz', 'www_backup.rar', 'www-backup.zip',
    'site_backup.zip', 'site_backup.tar.gz', 'site_backup.sql',
    'site-backup.zip', 'web_backup.zip', 'web_backup.sql', 'web-backup.zip',
    'db_backup.sql', 'db_backup.sql.gz', 'db_backup.zip', 'db-backup.sql',
    'database_backup.sql', 'database_backup.sql.gz', 'database_backup.zip',
    'database-backup.sql', 'mysql_backup.sql', 'full_backup.zip',
    'full_backup.sql', 'backup_www.zip', 'backup_site.zip', 'backup_db.sql',
    'backup_database.sql', 'backup_wwwroot.zip', 'backup_web.zip',

    # Web.config / PHP app config backups
    *[f"web.config{e}" for e in ('.bak', '.old', '.orig', '.save', '~', '.swp', '.swo')],
    *[f"config.php{e}" for e in ('.bak', '.old', '.orig', '.save', '~', '.swp', '.swo', '.txt', '.zip')],
    *[f"wp-config.php{e}" for e in ('.bak', '.old', '.orig', '.save', '~', '.swp', '.swo', '.txt', '.zip')],
    *[f"wp-config{e}" for e in ('.bak', '.old', '.zip')],
    *[f"configuration.php{e}" for e in ('.bak', '.old', '.orig', '.save', '~', '.txt')],
    *[f"settings.php{e}" for e in ('.bak', '.old', '.orig', '.save', '~', '.txt')],
    *[f"config.inc.php{e}" for e in ('.bak', '.old', '.orig', '.save', '~', '.swp', '.swo', '.txt')],
    *[f"database.php{e}" for e in ('.bak', '.old', '~', '.save')],
    *[f"db.php{e}" for e in ('.bak', '.old', '~', '.save')],
    'conn.php.bak', 'connect.php.bak', 'connection.php.bak', 'config.inc.bak',

    # Generic config file backups
    *[f"{n}{e}" for n in (
        'config.yml', 'config.yaml', 'config.json', 'config.ini', 'config.xml',
        'config.conf', 'config.properties', 'config.txt',
        'application.properties', 'application.yml', 'application.yaml',
        'bootstrap.properties', 'bootstrap.yml', 'settings.py',
        'settings.json', 'database.yml', 'db.yml', 'database.json',
    ) for e in ('.bak', '.old')],
    'database.yml',
    'composer.json.bak', 'composer.lock.bak', 'package.json.bak',
    'package-lock.json.bak', 'Dockerfile.bak', 'Dockerfile.old',
    'docker-compose.yml.bak',

    # Environment / server config backups
    '.env', '.env.local', '.env.production', '.env.development', '.env.dev',
    '.env.test', '.env.dist',
    *[f".env{e}" for e in ('.bak', '.old', '.orig', '.save', '.backup', '.swp', '~', '.zip', '.tar.gz', '.txt')],
    'env.bak', 'env.old', 'env.zip', 'env.txt',
    *[f".htaccess{e}" for e in ('.bak', '.old', '~', '.save')],
    'htaccess.bak', '.htpasswd.bak',
    *[f"nginx.conf{e}" for e in ('.bak', '.old', '~', '.save')],
    'httpd.conf.bak', 'apache2.conf.bak',
    *[f"php.ini{e}" for e in ('.bak', '.old', '~', '.save')],
    'my.cnf.bak', 'my.ini.bak',

    # Entry-point source backups
    *[f"index.php{e}" for e in ('.bak', '.old', '.orig', '.save', '~', '.swp', '.swo', '.txt', '.zip', '.bak.zip')],
    *[f"index.html{e}" for e in ('.bak', '.old', '.orig', '.save', '~', '.swp', '.zip')],
    *[f"index.htm{e}" for e in ('.bak', '.old', '~')],
    'index.asp.bak', 'index.asp.old', 'index.aspx.bak', 'index.aspx.old',
    'index.jsp.bak', 'index.jsp.old', 'default.asp.bak', 'default.aspx.bak',
    'default.aspx.old', 'default.html.bak', 'login.aspx.bak',
    'admin.aspx.bak', 'home.aspx.bak',
]))

# Backup directories on common web stacks.
PATH_RULES: Tuple[str, ...] = tuple(dict.fromkeys([
    'backup/backup.zip', 'backup/backup.sql', 'backup/backup.sql.gz',
    'backup/backup.tar.gz', 'backup/backup.rar', 'backup/db.sql',
    'backup/database.sql', 'backup/site.zip', 'backup/www.zip',
    'backup/web.zip', 'backup/dump.sql', 'backup/index.zip', 'backup/1.zip',
    'backup/2024.zip', 'backup/2025.zip', 'backup/2026.zip',
    'backup/2024.sql', 'backup/2025.sql', 'backup/2026.sql',
    'backup/www.tar.gz', 'backup/site.tar.gz', 'backup/web.tar.gz',
    'backup/db.sql.gz', 'backup/database.sql.gz',
    'bak/backup.zip', 'bak/backup.sql', 'bak/site.zip', 'bak/www.zip',
    'bak/db.sql', 'bak/database.sql',
    'db/backup.sql', 'db/database.sql', 'db/db.sql', 'db/dump.sql',
    'db/backup.zip', 'db/site.zip',
    'sql/backup.sql', 'sql/database.sql', 'sql/db.sql', 'sql/dump.sql',
    'sql/site.sql', 'sql/www.sql',
    'dump/backup.sql', 'dump/database.sql', 'dump/dump.sql', 'dump/db.sql',
    'dump/site.zip',
    'data/backup.zip', 'data/backup.sql', 'data/db.sql', 'data/database.sql',
    'temp/temp.zip', 'temp/backup.zip', 'tmp/backup.zip', 'tmp/temp.zip',
    'old/backup.zip', 'old/site.zip', 'old/www.zip', 'old/backup.sql',
    'new/site.zip', 'new/backup.zip',
    'upload/backup.zip', 'uploads/backup.zip', 'files/backup.zip',
    'site/backup.zip', 'www/backup.zip', 'web/backup.zip',
]))

# ---------------------------------------------------------------------------
# Detection constants (mirrored in Go / Rust)
# ---------------------------------------------------------------------------

ZIP_MAGICS = (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')
GZIP_MAGICS = (b'\x1f\x8b\x08',)
BZ2_MAGICS = (b'BZh',)
XZ_MAGICS = (b'\xfd7zXZ\x00',)
ZSTD_MAGICS = (b'\x28\xb5\x2f\xfd',)
LZ4_MAGICS = (b'\x04\x22\x4d\x18',)
SEVENZ_MAGICS = (b"7z\xbc\xaf'\x1c",)
RAR_MAGICS = (b'Rar!\x1a\x07\x00', b'Rar!\x1a\x07\x01\x00')
SQLITE_MAGICS = (b'SQLite format 3\x00',)
ACCESS_MAGICS = (b'Standard Jet DB', b'Standard ACE DB')

ZIP_SUFFIXES = frozenset((
    '.zip', '.jar', '.war', '.ear', '.bak.zip', '.sql.zip', '.old.zip',
    '.zip.bak',
))
GZIP_SUFFIXES = frozenset((
    '.gz', '.sql.gz', '.tar.gz', '.tgz', '.tar.tgz', '.sql.tar.gz',
))
BZ2_SUFFIXES = frozenset(('.bz2', '.sql.bz2', '.tar.bz2', '.tbz', '.tbz2'))
XZ_SUFFIXES = frozenset(('.xz', '.txz', '.tar.xz', '.sql.xz'))
ZSTD_SUFFIXES = frozenset(('.zst', '.tar.zst'))
LZ4_SUFFIXES = frozenset(('.lz4',))
SEVENZ_SUFFIXES = frozenset(('.7z', '.sql.7z'))
RAR_SUFFIXES = frozenset(('.rar', '.sql.rar'))
SQLITE_SUFFIXES = frozenset(('.sqlite', '.sqlite3', '.db'))
ACCESS_SUFFIXES = frozenset(('.mdb', '.accdb'))
TAR_SUFFIXES = frozenset(('.tar',))

MAGIC_SUFFIXES = frozenset(
    ZIP_SUFFIXES | GZIP_SUFFIXES | BZ2_SUFFIXES | XZ_SUFFIXES | ZSTD_SUFFIXES
    | LZ4_SUFFIXES | SEVENZ_SUFFIXES | RAR_SUFFIXES | SQLITE_SUFFIXES
    | ACCESS_SUFFIXES | TAR_SUFFIXES
)

SQL_TEXT_SUFFIXES = frozenset((
    '.sql', '.bak.sql', '.dump', '.dump.sql', '.sql.bak', '.sql.old',
))

HTML_BACKUP_SUFFIXES = frozenset((
    '.html.bak', '.htm.bak', '.html.old', '.htm.old', '.html.orig',
    '.htm.orig', '.html~', '.htm~', '.html.save', '.htm.save',
))

BACKUP_MARKERS = ('.bak', '.old', '.orig', '.save', '.backup', '.swp', '.swo')

TEXT_SOURCE_EXTS = (
    '.php', '.phtml', '.php5', '.php7', '.asp', '.aspx', '.jsp', '.jspx',
    '.py', '.rb', '.java', '.js', '.ts', '.properties', '.yml', '.yaml',
    '.json', '.xml', '.ini', '.conf', '.config', '.cfg', '.inc', '.txt',
    '.log', '.toml', '.lock', '.md', '.sh', '.bat',
)
TEXT_SPECIAL_NAMES = frozenset((
    '.env', '.htaccess', '.htpasswd', 'web.config', 'nginx.conf',
    'httpd.conf', 'apache2.conf', 'php.ini', 'my.cnf', 'my.ini',
    'dockerfile', 'docker-compose.yml',
))

HTML_TOKENS = (
    b'<!doctype', b'<html', b'<head', b'<body', b'<title', b'<script',
    b'<form', b'<div', b'<meta', b'<table',
)
ERROR_TOKENS = (
    b'404', b'not found', b'access denied', b'forbidden', b'403',
    b'rate limit', b'too many requests', b'bad gateway', b'service unavailable',
    b'upstream', b'just a moment', b'attention required', b'request blocked',
    b'cloudflare', b'incapsula', b'sucuri', b'page not found',
    b'file not found', b'does not exist', b'<title>404',
    '访问被拒绝'.encode('utf-8'), '非法请求'.encode('utf-8'),
    '您的请求'.encode('utf-8'), '请求被拦截'.encode('utf-8'),
    '安全狗'.encode('utf-8'), '拒绝访问'.encode('utf-8'),
    '页面不存在'.encode('utf-8'), '页面未找到'.encode('utf-8'),
)
STRONG_ERROR_TOKENS = ERROR_TOKENS

WEAK_CONTENT_TOKENS = (
    'html', 'xml', 'json', 'javascript', 'ecmascript', 'image/', 'css',
    'font', 'audio', 'video', 'pdf',
)
STRONG_BINARY_TOKENS = (
    'application/zip', 'application/x-zip', 'application/gzip', 'application/x-gzip',
    'application/x-tar', 'application/x-bzip', 'application/x-xz', 'application/x-7z',
    'application/x-rar', 'application/vnd.rar', 'application/x-sqlite3',
    'application/octet-stream', 'application/sql', 'application/x-download',
    'application/force-download', 'binary/octet-stream', 'application/x-compressed',
    'application/x-lz4', 'application/zstd', 'application/x-zstd',
)

# Hits without a verifiable magic signature are re-checked against a
# same-suffix negative control response for the site.
HEURISTIC_NOTES = frozenset((
    'sql_signature', 'text_sql', 'binary_heuristic', 'binary_loose',
    'attachment_text_loose', 'ctype_loose', 'text_heuristic', 'html_heuristic',
))

RANGE_HEADER = 'bytes=0-1023'
SAMPLE_LIMIT = 1024
SQL_SAMPLE_LIMIT = 8192
DRAIN_LIMIT = 65536
DEFAULT_SITE_WORKERS = 32
HEAD_MISS_LIMIT = 30
MIN_TEXT_BYTES = 64
MIN_ENV_BYTES = 16
MIN_HTML_BYTES = 32

CONTENT_RANGE_RE = re.compile(r'bytes\s+\d+-\d+/(\d+|\*)', re.I)
SQL_SIGNATURE_RE = re.compile(
    br'(?i)(create\s+table|insert\s+into|drop\s+table|alter\s+table|lock\s+tables'
    br'|--\s*(mysql|mariadb|postgresql|dump|host:)|/\*!\d|/\*m!|set\s+names'
    br'|begin\s+transaction|pg_dump|delimiter\s*;|copy\s+.*\s+from\s+stdin)'
)


def _build_ua_pool() -> Tuple[str, ...]:
    versions = ('120.0.0.0', '121.0.0.0', '122.0.0.0', '123.0.0.0',
                '124.0.0.0', '125.0.0.0', '126.0.0.0', '127.0.0.0')
    platforms = (
        'Windows NT 10.0; Win64; x64',
        'Macintosh; Intel Mac OS X 10_15_7',
        'X11; Linux x86_64',
        'Windows NT 10.0; WOW64',
        'X11; Ubuntu; Linux x86_64',
        'Macintosh; Intel Mac OS X 14_5',
    )
    pool: List[str] = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7; rv:127.0) Gecko/20100101 Firefox/127.0',
        'Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0',
    ]
    for platform in platforms:
        for version in versions:
            pool.append(
                f'Mozilla/5.0 ({platform}) AppleWebKit/537.36 '
                f'(KHTML, like Gecko) Chrome/{version} Safari/537.36'
            )
    return tuple(pool)


UA_POOL: Tuple[str, ...] = _build_ua_pool()


# ---------------------------------------------------------------------------
# Pure helpers (mirrored in Go / Rust)
# ---------------------------------------------------------------------------

def normalize_base_url(raw: str) -> str:
    s = (raw or '').strip()
    if not s:
        return ''
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', s):
        s = 'http://' + s.lstrip('/')
    p = urlsplit(s)
    path = p.path or '/'
    if not path.endswith('/'):
        path += '/'
    return urlunsplit((p.scheme.lower(), p.netloc, path, '', ''))


def alt_scheme_base(base: str) -> Optional[str]:
    if base.startswith('http://'):
        return 'https://' + base[len('http://'):]
    if base.startswith('https://'):
        return 'http://' + base[len('https://'):]
    return None


def get_candidate_suffix(url: str) -> str:
    path = urlsplit(url).path.lower()
    base = path.rsplit('/', 1)[-1]
    for suffix in SUFFIX_FORMAT_SORTED:
        if base.endswith(suffix):
            return suffix
    return ''


def generate_domain_variants(domain: str) -> List[str]:
    domain = (domain or '').lower().rstrip('.')
    variants: List[str] = []
    if not domain:
        return variants
    parts = domain.split('.')
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        candidates = [domain, ''.join(parts), '_'.join(parts)]
    else:
        candidates = [domain]
        if len(parts) >= 1:
            candidates.append(parts[0])
            candidates.append(''.join(parts))
            if len(parts) > 1:
                candidates.append('.'.join(parts[1:]))
                candidates.append('_'.join(parts[1:]))
        if len(parts) > 2:
            candidates.append('.'.join(parts[:-1]))
            candidates.append(''.join(parts[:-1]))
            candidates.append('_'.join(parts[:-1]))
    for item in candidates:
        if item and item not in variants:
            variants.append(item)
    return variants


def parse_custom_dict(custom_dict: str) -> Tuple[List[str], List[str]]:
    prefixes: List[str] = []
    paths: List[str] = []
    for raw_line in (custom_dict or '').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        line = line.lstrip('/')
        if not line:
            continue
        if '://' in line:
            paths.append(line)
        elif '/' in line or line.endswith('~') or re.search(r'\.[A-Za-z0-9_]{1,10}(\.[A-Za-z0-9_]{1,10})*$', line):
            paths.append(line)
        else:
            if line not in prefixes:
                prefixes.append(line)
    return prefixes, paths


def generate_candidates(base_url: str, custom_dict: str = '') -> List[str]:
    base = normalize_base_url(base_url)
    parsed = urlsplit(base)
    host = (parsed.hostname or '').lower()
    variants = generate_domain_variants(host)
    variant_set = set(variants)
    high_set = set(HIGH_PRIORITY_PREFIXES)

    custom_prefixes, custom_paths = parse_custom_dict(custom_dict)

    all_prefixes: List[str] = []
    seen_prefix: Set[str] = set()
    for p in list(DEFAULT_PREFIXES) + custom_prefixes:
        if p and p not in seen_prefix:
            seen_prefix.add(p)
            all_prefixes.append(p)

    # url -> priority. Lower wins.
    ranked: Dict[str, int] = {}

    def add(path: str, priority: int) -> None:
        if not path:
            return
        if '://' in path:
            url = path
        else:
            url = base + quote(path.lstrip('/'), safe="/-._~")
        old = ranked.get(url)
        if old is None or priority < old:
            ranked[url] = priority

    for variant in variants:
        for suffix in CORE_SUFFIXES:
            add(variant + suffix, 0)
    for rule in EXPLICIT_RULES:
        add(rule, 1)
    for path in PATH_RULES:
        add(path, 2)
    for path in custom_paths:
        add(path, 1)
    for prefix in all_prefixes:
        priority = 3 if prefix in variant_set else (4 if prefix in high_set else 5)
        for suffix in CORE_SUFFIXES:
            add(prefix + suffix, priority)

    return [u for u, _ in sorted(ranked.items(), key=lambda item: (item[1], item[0]))]


def safe_int(value: Any, default: int = 0) -> int:
    """Tolerant int parser: '123' / '123, 123' / ' 123 ' / None / 'abc'."""
    if value is None:
        return default
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    text = str(value).strip().split(',', 1)[0].strip()
    if not text:
        return default
    try:
        return int(text)
    except (TypeError, ValueError):
        return default


def parse_content_range_total(value: str) -> int:
    m = CONTENT_RANGE_RE.search(value or '')
    if m and m.group(1) != b'*' and m.group(1) != '*':
        return safe_int(m.group(1), 0)
    return 0


def parse_content_type(value: str) -> str:
    return (value or '').split(';', 1)[0].strip().lower()


def normalize_header_value(value: str) -> str:
    return (value or '').strip().lower()


def has_download_disposition(value: str) -> bool:
    v = (value or '').lower()
    return 'attachment' in v or 'filename=' in v


def total_size_from_headers(headers: Any) -> int:
    cr = headers.get('Content-Range', '') or ''
    if cr:
        t = parse_content_range_total(cr)
        if t > 0:
            return t
    cl = safe_int(headers.get('Content-Length'), 0)
    return cl if cl > 0 else 0


def decode_encoded_sample(raw: bytes, encoding: str) -> bytes:
    if not raw:
        return b''
    enc = (encoding or '').strip().lower()
    if enc in ('gzip', 'x-gzip'):
        try:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw)
        except zlib.error:
            try:
                return gzip.decompress(raw)
            except Exception:
                return b''
    if enc == 'deflate':
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompressobj(wbits).decompress(raw)
            except zlib.error:
                continue
        return b''
    return b''


def looks_like_html(sample: bytes) -> bool:
    probe = sample[:512].lower()
    return any(token in probe for token in HTML_TOKENS)


def looks_like_error_page(sample: bytes) -> bool:
    if not sample:
        return False
    probe = sample[:512].lower()
    return any(token in probe for token in ERROR_TOKENS)


def text_like(sample: bytes) -> bool:
    if not sample:
        return False
    probe = sample[:1024]
    if b'\x00' in probe:
        return False
    printable = sum(1 for b in probe if 32 <= b < 127 or b >= 128 or b in (9, 10, 13))
    return printable / len(probe) >= 0.90


def binary_like(sample: bytes) -> bool:
    return bool(sample) and not text_like(sample)


def has_sql_signature(sample: bytes) -> bool:
    if not sample:
        return False
    probe = sample[:SQL_SAMPLE_LIMIT]
    if looks_like_html(probe):
        return False
    return bool(SQL_SIGNATURE_RE.search(probe))


def is_weak_content_type(ct: str) -> bool:
    if not ct:
        return False
    return any(tok in ct for tok in WEAK_CONTENT_TOKENS)


def is_strong_binary_content_type(ct: str) -> bool:
    if not ct:
        return False
    return any(tok in ct for tok in STRONG_BINARY_TOKENS)


def _lower_base(path: str) -> str:
    return path.rsplit('/', 1)[-1].lower()


def _strip_backup_marker(base: str) -> Tuple[str, bool]:
    stem = base
    changed_any = False
    while True:
        changed = False
        if stem.endswith('~') and len(stem) > 1:
            stem = stem[:-1]
            changed = True
        for marker in BACKUP_MARKERS:
            if stem.endswith(marker) and len(stem) > len(marker):
                stem = stem[:-len(marker)]
                changed = True
        if not changed:
            break
        changed_any = True
    return stem, changed_any


def is_html_backup_path(path: str) -> bool:
    base = _lower_base(path)
    if not base:
        return False
    if base.endswith('.html') or base.endswith('.htm'):
        return True
    return any(base.endswith(s) for s in HTML_BACKUP_SUFFIXES)


def _text_name_match(name: str) -> bool:
    if not name:
        return False
    if name == '.env' or name.startswith('.env.'):
        return True
    if name in TEXT_SPECIAL_NAMES:
        return True
    return any(name.endswith(ext) for ext in TEXT_SOURCE_EXTS)


def is_text_backup_path(path: str) -> bool:
    base = _lower_base(path)
    if not base or is_html_backup_path(path):
        return False
    stem, stripped = _strip_backup_marker(base)
    if stripped and _text_name_match(stem):
        return True
    return _text_name_match(base)


def weak_type_allowed(path: str, ct: str) -> bool:
    if not is_weak_content_type(ct):
        return True
    base = _lower_base(path)
    if is_html_backup_path(path):
        return 'text/html' in ct or 'application/xhtml' in ct or 'xml' in ct
    stem, _ = _strip_backup_marker(base)
    for name in (base, stem):
        if name.endswith('.json') and 'json' in ct:
            return True
        if name.endswith('.xml') and 'xml' in ct:
            return True
        if name.endswith('.js') and ('javascript' in ct or 'ecmascript' in ct):
            return True
        if name.endswith('.css') and 'css' in ct:
            return True
    return False


def has_known_magic(path: str, sample: bytes) -> bool:
    if not sample:
        return False
    suffix = get_candidate_suffix(path)
    if suffix in ZIP_SUFFIXES:
        return any(sample.startswith(m) for m in ZIP_MAGICS)
    if suffix in GZIP_SUFFIXES:
        return any(sample.startswith(m) for m in GZIP_MAGICS)
    if suffix in BZ2_SUFFIXES:
        return any(sample.startswith(m) for m in BZ2_MAGICS)
    if suffix in XZ_SUFFIXES:
        return any(sample.startswith(m) for m in XZ_MAGICS)
    if suffix in ZSTD_SUFFIXES:
        return any(sample.startswith(m) for m in ZSTD_MAGICS)
    if suffix in LZ4_SUFFIXES:
        return any(sample.startswith(m) for m in LZ4_MAGICS)
    if suffix in SEVENZ_SUFFIXES:
        return any(sample.startswith(m) for m in SEVENZ_MAGICS)
    if suffix in RAR_SUFFIXES:
        return any(sample.startswith(m) for m in RAR_MAGICS)
    if suffix in SQLITE_SUFFIXES:
        return any(sample.startswith(m) for m in SQLITE_MAGICS)
    if suffix in ACCESS_SUFFIXES:
        head = sample[:64]
        return any(m in head for m in ACCESS_MAGICS)
    if suffix in TAR_SUFFIXES:
        return len(sample) >= 262 and sample[257:262] == b'ustar'
    return False


def is_sql_text_path(path: str) -> bool:
    return get_candidate_suffix(path) in SQL_TEXT_SUFFIXES


def human_size(num: int) -> str:
    n = int(num)
    if n < 0:
        n = 0
    if n < 1024:
        return f"{n} Byte" if n == 1 else f"{n} Bytes"
    units = ('KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB', 'ZiB', 'YiB')
    value = float(n)
    for unit in units:
        value /= 1024.0
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.1f} {unit}"
    return f"{n} Bytes"


@dataclass(frozen=True)
class Fingerprint:
    status: int = 0
    ct: str = ''
    cl: int = -1
    location: str = ''
    etag: str = ''
    last_modified: str = ''
    sample: bytes = b''


def make_fingerprint(status: int, content_type: str, content_length: int,
                     sample: bytes, location: str = '', etag: str = '',
                     last_modified: str = '') -> Fingerprint:
    cl = content_length if content_length is not None else -1
    return Fingerprint(
        status=int(status or 0),
        ct=parse_content_type(content_type),
        cl=int(cl),
        location=normalize_header_value(location),
        etag=normalize_header_value(etag),
        last_modified=normalize_header_value(last_modified),
        sample=(sample or b'')[:64],
    )


def fingerprint_matches(fp: Fingerprint, status: int, content_type: str,
                        content_length: int, sample: bytes,
                        location: str = '', etag: str = '',
                        last_modified: str = '') -> bool:
    if fp is None or fp.status <= 0:
        return False
    if status != fp.status:
        return False
    loc = normalize_header_value(location)
    if fp.location and loc and loc == fp.location:
        return True
    et = normalize_header_value(etag)
    if fp.etag and et and et == fp.etag:
        return True
    lm = normalize_header_value(last_modified)
    if fp.last_modified and lm and lm == fp.last_modified:
        if fp.cl >= 0 and content_length == fp.cl:
            return True
    ct = parse_content_type(content_type)
    same_type = ct == fp.ct
    same_cl = fp.cl > 0 and content_length == fp.cl
    cur_sample = (sample or b'')[:64]
    same_sample = bool(fp.sample) and bool(cur_sample) and fp.sample[:64] == cur_sample
    if same_type and (same_cl or same_sample):
        return True
    if same_sample:
        return True
    return False


def classify_body(path: str, sample: bytes, content_type: str,
                  disposition: bool, total: int, strict: bool,
                  catchall: bool) -> Tuple[bool, str]:
    """Classify a decoded response sample; returns (is_hit, note)."""
    if not sample:
        return False, 'empty_body'
    suffix = get_candidate_suffix(path)
    ct = parse_content_type(content_type)
    total_eff = total if total > 0 else len(sample)

    if suffix in MAGIC_SUFFIXES:
        if has_known_magic(path, sample):
            return True, 'magic'
        if not strict and total_eff > 64 and is_strong_binary_content_type(ct) \
                and not looks_like_html(sample):
            return True, 'ctype_loose'
        return False, 'magic_mismatch'

    if suffix in SQL_TEXT_SUFFIXES:
        if not has_sql_signature(sample):
            return False, 'no_sql_signature'
        if total_eff < 64:
            return False, 'too_small'
        return True, 'sql_signature'

    if is_html_backup_path(path):
        if not (text_like(sample) or looks_like_html(sample)):
            return False, 'html_not_text'
        if total_eff < MIN_HTML_BYTES:
            return False, 'too_small'
        return True, 'html_heuristic'

    if is_text_backup_path(path):
        if not text_like(sample):
            return False, 'not_text'
        base = _lower_base(path)
        min_bytes = MIN_ENV_BYTES if base.startswith('.env') else MIN_TEXT_BYTES
        if total_eff < min_bytes:
            return False, 'too_small'
        return True, 'text_heuristic'

    # Ambiguous suffix (.bak / .backup / .dmp / .old / ...): heuristic only.
    if catchall:
        return False, 'ambiguous_on_catchall'
    if text_like(sample):
        if has_sql_signature(sample):
            return True, 'text_sql'
        if not strict and disposition and total_eff > 64:
            return True, 'attachment_text_loose'
        return False, 'ambiguous_text'
    if binary_like(sample):
        if disposition or is_strong_binary_content_type(ct):
            if total_eff > 64:
                return True, 'binary_heuristic'
        if not strict and total_eff > 64:
            return True, 'binary_loose'
        return False, 'ambiguous_binary'
    return False, 'unknown_body'


def is_probably_redirect_trap(status: int, location: str) -> bool:
    if status not in (301, 302, 303, 307, 308):
        return False
    loc = (location or '').lower()
    keywords = ('login', 'signin', 'sign-in', 'auth', 'index.', 'home',
                'default', 'error', '404', 'denied')
    return any(k in loc for k in keywords)


# ---------------------------------------------------------------------------
# HTTP scanning engine
# ---------------------------------------------------------------------------

OUTPUT_LOCK = threading.Lock()
log = logging.getLogger('superbakfilescan')


@dataclass
class ScanConfig:
    threads: int = 250
    connect_timeout: float = 3.0
    read_timeout: float = 10.0
    max_timeouts: int = 10
    output_file: Path = field(default_factory=lambda: Path('result.txt'))
    jsonl_file: Optional[Path] = None
    reject_log: Optional[Path] = None
    state_file: Optional[Path] = None
    resume: bool = False
    proxy: Optional[str] = None
    custom_dict: str = ''
    no_head: bool = False
    strict: bool = True
    retries: bool = True
    delay: float = 0.0
    site_workers: int = DEFAULT_SITE_WORKERS
    quiet: bool = False


@dataclass
class SiteState:
    base_url: str
    fingerprints: List[Fingerprint] = field(default_factory=list)
    catchall: bool = False
    skip_head: bool = False
    head_misses: int = 0
    head_miss_limit: int = HEAD_MISS_LIMIT
    candidates: List[str] = field(default_factory=list)
    timeouts: int = 0
    canceled: bool = False
    aborted: bool = False
    cancel_lock: threading.Lock = field(default_factory=threading.Lock)
    control_lock: threading.Lock = field(default_factory=threading.Lock)
    control_cache: Dict[str, Optional[Fingerprint]] = field(default_factory=dict)


class ResultWriter:
    def __init__(self, output_path: Path, jsonl_path: Optional[Path] = None):
        self.lock = threading.Lock()
        self.output_path = output_path
        self.handle = open(output_path, 'a', encoding='utf-8')
        self.jsonl = open(jsonl_path, 'a', encoding='utf-8') if jsonl_path else None

    def write(self, url: str, size: int, size_str: str, note: str, content_type: str = '') -> None:
        with self.lock:
            try:
                self.handle.write(f"{url} size:{size_str}\n")
                self.handle.flush()
            except OSError as exc:
                log.warning("Failed to write result file %s: %s", self.output_path, exc)
            if self.jsonl is not None:
                try:
                    import json
                    self.jsonl.write(json.dumps({
                        'url': url,
                        'size': int(size),
                        'size_human': size_str,
                        'verify': note,
                        'content_type': content_type,
                    }, ensure_ascii=False) + '\n')
                    self.jsonl.flush()
                except OSError as exc:
                    log.warning("Failed to write jsonl file: %s", exc)

    def close(self) -> None:
        for handle in (self.handle, self.jsonl):
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass


class Scanner:
    def __init__(self, config: ScanConfig, targets: Sequence[str]):
        self.config = config
        self.targets: List[str] = []
        seen_targets: Set[str] = set()
        for raw in targets:
            base = normalize_base_url(raw)
            if base and base not in seen_targets:
                seen_targets.add(base)
                self.targets.append(base)
        self.output_path = config.output_file
        self.seen_results: Set[str] = self._load_existing_results()
        self._local = threading.local()
        self._sessions: List[requests.Session] = []
        self._sessions_lock = threading.Lock()
        self.hits = 0
        self.total_candidates = 0
        self.total_scanned = 0
        self.total_timeouts = 0
        self.accessible_sites = 0
        self.interrupted = False
        self.completed: Set[str] = set()
        self._state_lock = threading.Lock()
        self._writer: Optional[ResultWriter] = None
        self._reject_handle: Optional[Any] = None
        if config.resume and config.state_file and config.state_file.exists():
            try:
                with open(config.state_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        v = line.strip()
                        if v:
                            self.completed.add(v)
            except OSError as exc:
                log.warning("Failed to read state file %s: %s", config.state_file, exc)

    def _load_existing_results(self) -> Set[str]:
        seen: Set[str] = set()
        try:
            if self.output_path.exists():
                with open(self.output_path, 'r', encoding='utf-8', errors='replace') as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        url = line.rsplit(' size:', 1)[0].strip()
                        if url:
                            seen.add(url)
        except OSError:
            pass
        return seen

    def _session(self) -> requests.Session:
        session = getattr(self._local, 'session', None)
        if session is None:
            session = requests.Session()
            session.verify = False
            session.trust_env = False
            session.max_redirects = 3
            retries = 1 if self.config.retries else 0
            retry = Retry(
                total=retries,
                connect=retries,
                read=0,
                redirect=0,
                status=0,
                backoff_factor=0.05,
                raise_on_status=False,
                allowed_methods=frozenset(('GET', 'HEAD')),
            )
            adapter = HTTPAdapter(pool_connections=1, pool_maxsize=1, max_retries=retry)
            session.mount('http://', adapter)
            session.mount('https://', adapter)
            if self.config.proxy:
                session.proxies = {'http': self.config.proxy, 'https': self.config.proxy}
            self._local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    def _headers(self, with_range: bool) -> Dict[str, str]:
        h = {
            'User-Agent': random.choice(UA_POOL),
            'Accept': '*/*',
            'Accept-Encoding': 'identity',
            'Connection': 'keep-alive',
        }
        if with_range:
            h['Range'] = RANGE_HEADER
        return h

    def _timeout(self) -> Tuple[float, float]:
        return (self.config.connect_timeout, self.config.read_timeout)

    def _read_sample(self, resp: requests.Response, limit: int = SAMPLE_LIMIT) -> bytes:
        data = b''
        try:
            chunks: List[bytes] = []
            total = 0
            while total < limit:
                part = resp.raw.read(min(65536, limit - total), decode_content=False)
                if not part:
                    break
                chunks.append(part)
                total += len(part)
            data = b''.join(chunks)[:limit]
        except Exception:
            data = b''
        try:
            cl = safe_int(resp.headers.get('Content-Length'), 0)
            if 0 < cl <= DRAIN_LIMIT:
                remaining = cl - len(data)
                if remaining > 0:
                    resp.raw.read(remaining, decode_content=False)
        except Exception:
            pass
        return data

    def _sample_from_response(self, resp: requests.Response,
                              limit: int = SAMPLE_LIMIT) -> Tuple[bytes, bytes]:
        raw = self._read_sample(resp, limit)
        enc = resp.headers.get('Content-Encoding', '') or ''
        if enc:
            return raw, decode_encoded_sample(raw, enc)
        return raw, raw

    def _make_response_fp(self, status: int, headers: Any, sample: bytes) -> Fingerprint:
        return make_fingerprint(
            status,
            headers.get('Content-Type', ''),
            safe_int(headers.get('Content-Length'), -1),
            sample,
            headers.get('Location', ''),
            headers.get('ETag', ''),
            headers.get('Last-Modified', ''),
        )

    def _fp_matches(self, state: SiteState, status: int, headers: Any, sample: bytes) -> bool:
        cl = safe_int(headers.get('Content-Length'), -1)
        for fp in state.fingerprints:
            if fingerprint_matches(
                fp, status, headers.get('Content-Type', ''), cl, sample,
                headers.get('Location', ''), headers.get('ETag', ''),
                headers.get('Last-Modified', ''),
            ):
                return True
        return False

    def _reject(self, state: SiteState, url: str, reason: str) -> str:
        handle = self._reject_handle
        if handle is not None:
            with OUTPUT_LOCK:
                try:
                    handle.write(f"{url}\t{reason}\n")
                    handle.flush()
                except OSError:
                    pass
        return 'miss'

    def _probe_base(self, base: str) -> Tuple[List[Fingerprint], bool, int, Optional[str], Optional[str]]:
        fingerprints: List[Fingerprint] = []
        catchall = False
        responses = 0
        last_error: Optional[str] = None
        upgrade_to: Optional[str] = None
        marker = uuid.uuid4().hex
        session = self._session()
        for ext in ('.txt', '.zip', '.sql'):
            probe_url = f"{base}__sbfs_probe_{marker}{ext}"
            try:
                with session.get(
                    probe_url, headers=self._headers(True), timeout=self._timeout(),
                    verify=False, allow_redirects=False, stream=True,
                ) as resp:
                    raw, sample = self._sample_from_response(resp)
                    fp = self._make_response_fp(resp.status_code, resp.headers, sample)
                    fingerprints.append(fp)
                    responses += 1
                    loc = resp.headers.get('Location', '') or ''
                    if resp.status_code in (301, 302, 303, 307, 308) \
                            and loc.strip().lower().startswith('https://') \
                            and base.startswith('http://') and upgrade_to is None:
                        upgrade_to = alt_scheme_base(base)
                    if resp.status_code in (200, 206):
                        ct = parse_content_type(resp.headers.get('Content-Type', ''))
                        total = total_size_from_headers(resp.headers)
                        body_len = total if total > 0 else len(sample)
                        if body_len > 0 and not is_weak_content_type(ct):
                            catchall = True
            except requests.exceptions.SSLError:
                last_error = 'ssl_error'
            except requests.exceptions.Timeout:
                last_error = 'timeout'
            except requests.exceptions.ConnectionError:
                last_error = 'connection_error'
            except requests.RequestException:
                last_error = 'request_error'
        unique: List[Fingerprint] = []
        for fp in fingerprints:
            if fp not in unique:
                unique.append(fp)
        return unique, catchall, responses, last_error, upgrade_to

    def prepare_site(self, base_url: str) -> Optional[SiteState]:
        candidates_bases = [base_url]
        alt = alt_scheme_base(base_url)
        if alt:
            candidates_bases.append(alt)
        last_error = 'unreachable'
        tried: Set[str] = set()
        while candidates_bases:
            base = candidates_bases.pop(0)
            if base in tried:
                continue
            tried.add(base)
            fps, catchall, responses, error, upgrade = self._probe_base(base)
            if error:
                last_error = error
            if responses > 0:
                if upgrade and upgrade not in tried:
                    candidates_bases.insert(0, upgrade)
                    continue
                if self.config.resume and base in self.completed:
                    log.warning("[-] %s (resume_skipped)", base)
                    return None
                state = SiteState(base_url=base, fingerprints=fps, catchall=catchall)
                state.skip_head = bool(self.config.no_head)
                state.candidates = generate_candidates(base, self.config.custom_dict)
                if not state.candidates:
                    log.warning("[-] %s (no_candidates)", base)
                    return None
                self.accessible_sites += 1
                self.total_candidates += len(state.candidates)
                return state
            if alt and base == base_url and alt not in tried:
                candidates_bases.append(alt)
        log.warning("[-] %s (%s)", base_url, last_error)
        return None

    def _same_suffix_control(self, state: SiteState, suffix: str) -> Optional[Fingerprint]:
        if not suffix:
            return None
        with state.control_lock:
            if suffix in state.control_cache:
                return state.control_cache[suffix]
        probe_url = f"{state.base_url}__sbfs_ctl_{uuid.uuid4().hex}{suffix}"
        fp: Optional[Fingerprint] = None
        try:
            with self._session().get(
                probe_url, headers=self._headers(True), timeout=self._timeout(),
                verify=False, allow_redirects=False, stream=True,
            ) as resp:
                raw, sample = self._sample_from_response(resp)
                fp = self._make_response_fp(resp.status_code, resp.headers, sample)
        except requests.RequestException:
            fp = None
        with state.control_lock:
            state.control_cache[suffix] = fp
        return fp

    def _is_catchall_control(self, control: Optional[Fingerprint], state: SiteState,
                             status: int, headers: Any, sample: bytes) -> bool:
        if control is None or control.status not in (200, 206):
            return False
        cl = safe_int(headers.get('Content-Length'), -1)
        if fingerprint_matches(
            control, status, headers.get('Content-Type', ''), cl, sample,
            headers.get('Location', ''), headers.get('ETag', ''),
            headers.get('Last-Modified', ''),
        ):
            return True
        ct = parse_content_type(headers.get('Content-Type', ''))
        has_body = control.cl > 0 or bool(control.sample)
        if control.ct == ct and has_body and not is_weak_content_type(control.ct):
            return True
        return False

    def record_hit(self, url: str, size: int, note: str = '', content_type: str = '') -> None:
        human = human_size(size) if size > 0 else 'unknown'
        with OUTPUT_LOCK:
            if url in self.seen_results:
                return
            self.seen_results.add(url)
            self.hits += 1
            if not self.config.quiet:
                print(f"[+] {url} size: {human}", flush=True)
            if self._writer is not None:
                self._writer.write(url, size, human, note, content_type)

    def _note_head_miss(self, state: SiteState) -> None:
        if not state.catchall or state.skip_head:
            return
        with state.cancel_lock:
            state.head_misses += 1
            if state.head_misses >= state.head_miss_limit:
                state.skip_head = True

    def _verify_via_get(self, state: SiteState, url: str, suffix: str,
                        head_size: int = 0) -> str:
        cfg = self.config
        path = urlsplit(url).path
        session = self._session()
        limit = SQL_SAMPLE_LIMIT if suffix in SQL_TEXT_SUFFIXES else SAMPLE_LIMIT
        try:
            with session.get(
                url, headers=self._headers(True), timeout=self._timeout(),
                verify=False, allow_redirects=False, stream=True,
            ) as resp:
                status = resp.status_code
                if status in (404, 410):
                    return self._reject(state, url, f'get_status_{status}')
                if is_probably_redirect_trap(status, resp.headers.get('Location', '')):
                    return self._reject(state, url, 'get_redirect_trap')
                if status not in (200, 206):
                    return self._reject(state, url, f'get_status_{status}')

                ct_header = resp.headers.get('Content-Type', '')
                ct = parse_content_type(ct_header)
                if is_weak_content_type(ct) and not weak_type_allowed(path, ct):
                    return self._reject(state, url, f'get_weak_ctype:{ct}')

                raw, sample = self._sample_from_response(resp, limit)
                if not sample:
                    return self._reject(state, url, 'get_empty_body')

                if self._fp_matches(state, status, resp.headers, sample):
                    return self._reject(state, url, 'get_fingerprint')

                if looks_like_html(sample) and not is_html_backup_path(path):
                    return self._reject(state, url, 'get_html_body')

                has_magic = has_known_magic(path, sample)
                if text_like(sample) and looks_like_error_page(sample) \
                        and not has_magic and not has_sql_signature(sample):
                    return self._reject(state, url, 'get_error_page')

                total = total_size_from_headers(resp.headers)
                disposition = has_download_disposition(resp.headers.get('Content-Disposition', ''))
                hit, note = classify_body(
                    path, sample, ct_header, disposition, total, cfg.strict, state.catchall,
                )
                if not hit:
                    return self._reject(state, url, f'get_{note}')

                if note in HEURISTIC_NOTES:
                    if not suffix:
                        if state.catchall:
                            return self._reject(state, url, 'catchall_same_suffix')
                    else:
                        control = self._same_suffix_control(state, suffix)
                        if self._is_catchall_control(control, state, status, resp.headers, sample):
                            return self._reject(state, url, 'catchall_same_suffix')

                size = total if total > 0 else (head_size if head_size > 0 else 0)
                self.record_hit(url, size, note, ct)
                return 'hit'
        except requests.exceptions.Timeout:
            return 'timeout'
        except requests.exceptions.ConnectionError as exc:
            if 'timed out' in str(exc).lower():
                return 'timeout'
            return 'miss'
        except requests.RequestException:
            return 'miss'

    def check_candidate(self, state: SiteState, url: str) -> str:
        if state.canceled:
            return 'canceled'
        cfg = self.config
        if cfg.delay > 0:
            time.sleep(cfg.delay)
        path = urlsplit(url).path
        suffix = get_candidate_suffix(path)
        session = self._session()

        if not state.skip_head:
            try:
                with session.head(
                    url, headers=self._headers(False), timeout=self._timeout(),
                    verify=False, allow_redirects=False,
                ) as head:
                    status = head.status_code
                    if status in (404, 410):
                        return self._reject(state, url, f'head_status_{status}')
                    if self._fp_matches(state, status, head.headers, b''):
                        return self._reject(state, url, 'head_fingerprint')
                    if is_probably_redirect_trap(status, head.headers.get('Location', '')):
                        return self._reject(state, url, 'head_redirect_trap')
                    ct = parse_content_type(head.headers.get('Content-Type', ''))
                    length = safe_int(head.headers.get('Content-Length'), 0)
                    weak = is_weak_content_type(ct)
                    if status in (200, 206):
                        if weak and suffix in MAGIC_SUFFIXES and length > 0:
                            if cfg.strict:
                                return self._reject(state, url, f'head_weak_ctype:{ct}')
                            return self._verify_via_get(state, url, suffix, length)
                        self._note_head_miss(state)
                        return self._verify_via_get(state, url, suffix, length)
                    if status in (301, 302, 303, 307, 308, 403, 405, 501) or length == 0:
                        return self._verify_via_get(state, url, suffix, length)
                    return self._reject(state, url, f'head_status_{status}')
            except requests.exceptions.Timeout:
                return 'timeout'
            except requests.exceptions.ConnectionError as exc:
                if 'timed out' in str(exc).lower():
                    return 'timeout'
                # fall through to GET like upstream
            except requests.RequestException:
                pass
        return self._verify_via_get(state, url, suffix)

    def scan_batch(self, executor: ThreadPoolExecutor, states: List[SiteState]) -> None:
        cfg = self.config
        max_in_flight = max(1, cfg.threads)
        iters = [iter(s.candidates) for s in states]
        active = list(range(len(states)))

        def next_task() -> Optional[Tuple[SiteState, str]]:
            while active:
                idx = active.pop(0)
                state = states[idx]
                if state.canceled:
                    continue
                try:
                    url = next(iters[idx])
                except StopIteration:
                    continue
                active.append(idx)
                return state, url
            return None

        in_flight: Dict[Any, Tuple[SiteState, str]] = {}
        exhausted = False
        while True:
            while len(in_flight) < max_in_flight and not exhausted:
                task = next_task()
                if task is None:
                    exhausted = True
                    break
                state, url = task
                fut = executor.submit(self.check_candidate, state, url)
                in_flight[fut] = (state, url)
            if not in_flight:
                break
            try:
                done, _ = wait(in_flight, timeout=0.5, return_when=FIRST_COMPLETED)
            except KeyboardInterrupt:
                self.interrupted = True
                for fut in in_flight:
                    fut.cancel()
                if in_flight:
                    try:
                        wait(in_flight)
                    except KeyboardInterrupt:
                        pass
                for state in states:
                    if not state.aborted:
                        state.aborted = True
                break
            for fut in done:
                state, _url = in_flight.pop(fut)
                try:
                    result = fut.result()
                except Exception:
                    result = 'miss'
                if result == 'canceled':
                    continue
                self.total_scanned += 1
                if result == 'timeout':
                    self.total_timeouts += 1
                    with state.cancel_lock:
                        state.timeouts += 1
                        exceeded = state.timeouts > cfg.max_timeouts
                        if exceeded and not state.canceled:
                            state.canceled = True
                            state.aborted = True
                    if exceeded:
                        log.warning("[-] %s (too_many_timeouts)", state.base_url)

    def _mark_done(self, base_url: str) -> None:
        if not self.config.state_file:
            return
        with self._state_lock:
            try:
                self.config.state_file.parent.mkdir(parents=True, exist_ok=True)
                with open(self.config.state_file, 'a', encoding='utf-8') as f:
                    f.write(base_url + '\n')
                    f.flush()
            except OSError as exc:
                log.warning("Failed to write state file %s: %s", self.config.state_file, exc)

    def run(self) -> None:
        started = time.time()
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self.output_path.touch(exist_ok=True)
        if self.config.jsonl_file is not None:
            self.config.jsonl_file.parent.mkdir(parents=True, exist_ok=True)
        if self.config.reject_log is not None:
            try:
                self.config.reject_log.parent.mkdir(parents=True, exist_ok=True)
                self._reject_handle = open(self.config.reject_log, 'a', encoding='utf-8')
            except OSError as exc:
                log.warning("Cannot open reject log %s: %s", self.config.reject_log, exc)
        self._writer = ResultWriter(self.output_path, self.config.jsonl_file)
        if not self.targets:
            log.warning("[!] No targets provided")
            return
        batch_size = max(1, self.config.site_workers)
        executor = ThreadPoolExecutor(max_workers=max(1, self.config.threads),
                                      thread_name_prefix='sbfs')
        try:
            todo: List[str] = []
            for base in self.targets:
                if self.config.resume and base in self.completed:
                    log.warning("[-] %s (resume_skipped)", base)
                    continue
                todo.append(base)
            for start in range(0, len(todo), batch_size):
                if self.interrupted:
                    break
                batch = todo[start:start + batch_size]
                states: List[SiteState] = []
                futures = [executor.submit(self.prepare_site, base) for base in batch]
                try:
                    for fut in futures:
                        try:
                            state = fut.result()
                        except Exception:
                            state = None
                        if state is not None:
                            states.append(state)
                except KeyboardInterrupt:
                    self.interrupted = True
                    for fut in futures:
                        fut.cancel()
                    break
                if states and not self.interrupted:
                    try:
                        self.scan_batch(executor, states)
                    except KeyboardInterrupt:
                        self.interrupted = True
                if not self.interrupted:
                    for state in states:
                        if not state.aborted and state.base_url not in self.completed:
                            self.completed.add(state.base_url)
                            self._mark_done(state.base_url)
        finally:
            try:
                executor.shutdown(wait=True, cancel_futures=True)
            except TypeError:
                executor.shutdown(wait=True)
            if self._writer is not None:
                self._writer.close()
            if self._reject_handle is not None:
                try:
                    self._reject_handle.close()
                except Exception:
                    pass
            with self._sessions_lock:
                sessions = list(self._sessions)
            for session in sessions:
                try:
                    session.close()
                except Exception:
                    pass
        if not self.config.quiet:
            elapsed = max(time.time() - started, 1e-6)
            rate = self.total_scanned / elapsed
            interrupted = ' | INTERRUPTED' if self.interrupted else ''
            print(
                f"[*] Done | sites: {self.accessible_sites}/{len(self.targets)} | "
                f"candidates: {self.total_candidates} | scanned: {self.total_scanned} | "
                f"hits: {self.hits} | timeouts: {self.total_timeouts} | "
                f"rate: {rate:.1f} req/s | {elapsed:.1f}s{interrupted}",
                flush=True,
            )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='SuperBakFileScan',
        description='High-concurrency website backup file scanner (Python / Go / Rust parity implementation)',
    )
    parser.add_argument('-u', '--url', help='Single target URL')
    parser.add_argument('-f', '--url-file', help='Target URL list file (one per line)')
    parser.add_argument('-t', '--thread', dest='threads', type=int, default=250,
                        help='Max concurrent requests (default: 250)')
    parser.add_argument('-d', '--dict-file', help='Custom dictionary file: prefixes or explicit relative paths per line')
    parser.add_argument('-o', '--output-file', default='result.txt', help='Result file (default: result.txt)')
    parser.add_argument('-p', '--proxy', help='HTTP/SOCKS proxy, e.g. http://127.0.0.1:8080 or socks5h://127.0.0.1:1080')
    parser.add_argument('--connect-timeout', type=float, default=3.0, help='Connect timeout seconds (default: 3)')
    parser.add_argument('--read-timeout', type=float, default=10.0, help='Response/read timeout seconds (default: 10)')
    parser.add_argument('--max-timeouts', type=int, default=10, help='Skip a site after this many candidate timeouts (default: 10)')
    parser.add_argument('--head-first', action='store_true', help='Compatibility alias; HEAD pre-check is enabled by default')
    parser.add_argument('--no-head', action='store_true', help='Skip HEAD pre-check and probe with GET Range directly')
    parser.add_argument('--delay', type=float, default=0.0, help='Delay in seconds before each candidate request (default: 0)')
    parser.add_argument('--site-workers', dest='site_workers', type=int, default=DEFAULT_SITE_WORKERS,
                        help='Number of sites scanned concurrently (default: 32)')
    parser.add_argument('--resume', action='store_true', help='Skip targets already completed in <output>.state')
    parser.add_argument('--loose', dest='strict', action='store_false', default=True,
                        help='Loosen verification (more hits, more false positives)')
    parser.add_argument('--reject-log', dest='reject_log', help='Write every rejected candidate with reason to this file')
    parser.add_argument('--jsonl', dest='jsonl', help='Also write hits as JSON lines to this file')
    parser.add_argument('--no-retry', dest='retries', action='store_false', default=True,
                        help='Disable the single connect-level retry')
    parser.add_argument('--list-candidates', action='store_true', help='Print generated candidate URLs and exit')
    parser.add_argument('-q', '--quiet', action='store_true', help='Suppress hit lines and the summary')
    parser.add_argument('--version', action='version', version='SuperBakFileScan 2.1.0')
    return parser


def load_targets(args: argparse.Namespace) -> List[str]:
    targets: List[str] = []
    if args.url:
        targets.append(args.url)
    if args.url_file:
        with open(args.url_file, 'r', encoding='utf-8-sig') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                targets.append(line)
    return targets


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.WARNING,
        format='%(message)s',
        stream=sys.stderr,
    )

    custom_dict = ''
    if args.dict_file:
        try:
            custom_dict = Path(args.dict_file).read_text(encoding='utf-8-sig')
        except OSError as exc:
            print(f"[!] Failed to read dictionary file: {exc}", file=sys.stderr)
            return 1

    try:
        targets = load_targets(args)
    except OSError as exc:
        print(f"[!] Failed to read target file: {exc}", file=sys.stderr)
        return 1

    if args.list_candidates:
        for target in targets:
            for url in generate_candidates(target, custom_dict):
                print(url)
        return 0

    if not targets:
        print("[!] No targets provided: use -u URL or -f URL_FILE", file=sys.stderr)
        return 1

    if args.threads < 1:
        args.threads = 1
    if args.max_timeouts < 1:
        args.max_timeouts = 1
    if args.site_workers < 1:
        args.site_workers = 1
    if args.connect_timeout <= 0:
        args.connect_timeout = 1.0
    if args.read_timeout <= 0:
        args.read_timeout = 1.0
    if args.delay < 0:
        args.delay = 0.0

    output_path = Path(args.output_file)
    state_path = Path(str(output_path) + '.state')
    config = ScanConfig(
        threads=args.threads,
        connect_timeout=args.connect_timeout,
        read_timeout=args.read_timeout,
        max_timeouts=args.max_timeouts,
        output_file=output_path,
        jsonl_file=Path(args.jsonl) if args.jsonl else None,
        reject_log=Path(args.reject_log) if args.reject_log else None,
        state_file=state_path,
        resume=bool(args.resume),
        proxy=args.proxy,
        custom_dict=custom_dict,
        no_head=bool(args.no_head),
        strict=bool(args.strict),
        retries=bool(args.retries),
        delay=float(args.delay),
        site_workers=args.site_workers,
        quiet=bool(args.quiet),
    )
    scanner = Scanner(config, targets)
    try:
        scanner.run()
    except KeyboardInterrupt:
        scanner.interrupted = True
        print('\nInterrupted, shutting down...', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
