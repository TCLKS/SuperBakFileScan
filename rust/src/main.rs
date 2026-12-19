//! SuperBakFileScan - high-concurrency website backup file scanner (Rust).
//!
//! Rust parity implementation of `SuperBakFileScan.py`:
//! - identical rule engine / candidate generation
//! - identical fingerprint + body classifier
//! - high-concurrency async HTTP engine (tokio + reqwest)
//!
//! Use only against systems you are authorised to test.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::future::join_all;
use regex::Regex;
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, ACCEPT_ENCODING, CONNECTION,
    CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    LAST_MODIFIED, LOCATION, RANGE, USER_AGENT,
};
use reqwest::{Client, Method, Response};

const VERSION: &str = "SuperBakFileScan 2.1.0";

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

const DEFAULT_PREFIXES: &[&str] = &[
    // Original ihoneyBakFileScan dictionary
    "1", "127.0.0.1", "2010", "2011", "2012", "2013", "2014", "2015", "2016", "2017", "2018",
    "2019", "2020", "2021", "2022", "2023", "2024", "2025", "2026", "admin", "archive", "asp",
    "aspx", "auth", "back", "backup", "backups", "bak", "bbs", "bin", "clients", "code", "com",
    "customers", "dat", "data", "database", "db", "dump", "engine", "error_log", "files", "forum",
    "home", "html", "index", "joomla", "js", "jsp", "local", "localhost", "master", "media",
    "members", "my", "mysql", "new", "old", "orders", "php", "sales", "site", "sql", "store",
    "tar", "test", "user", "users", "vb", "web", "website", "wordpress", "wp", "www", "wwwroot",
    "root", "log",
    // Gap-fill additions (common backup names / deployment directories / CN)
    "app", "application", "assets", "backup1", "bak1", "build", "db1", "demo", "dist", "full",
    "htdocs", "latest", "prod", "production", "public_html", "release", "site1", "source", "sql1",
    "src", "static", "test1", "test2", "upload", "uploads", "web1", "webroot", "www1", "数据库备份",
    "网站备份",
];

const HIGH_PRIORITY_PREFIXES: &[&str] = &[
    "www", "web", "backup", "bak", "db", "data", "sql", "database", "dump", "admin", "wwwroot",
    "root", "test", "index", "home", "site", "html", "htdocs", "public_html", "webroot", "app",
    "application", "src", "source", "dist", "build", "release", "latest", "full", "2024", "2025",
    "2026",
];

const CORE_SUFFIXES: &[&str] = &[
    // Original 29 suffixes
    ".7z", ".backup", ".bak", ".bak.sql", ".bz2", ".db", ".dmp", ".dump", ".dump.sql", ".gz",
    ".jar", ".rar", ".sql", ".sql.bak", ".sql.gz", ".sqlite", ".sqlite3", ".tar", ".tar.bz2",
    ".tar.gz", ".tar.tgz", ".tar.xz", ".tbz", ".tbz2", ".tgz", ".txz", ".war", ".xz", ".zip",
    // Gap-fill suffixes
    ".accdb", ".bak.zip", ".ear", ".lz4", ".lzma", ".mdb", ".old", ".old.zip", ".orig", ".phar",
    ".save", ".sql.7z", ".sql.bz2", ".sql.old", ".sql.rar", ".sql.tar.gz", ".sql.xz", ".sql.zip",
    ".tar.zst", ".wpress", ".zip.bak", ".zst",
];

const PATH_RULES: &[&str] = &[
    "backup/backup.zip", "backup/backup.sql", "backup/backup.sql.gz", "backup/backup.tar.gz",
    "backup/backup.rar", "backup/db.sql", "backup/database.sql", "backup/site.zip",
    "backup/www.zip", "backup/web.zip", "backup/dump.sql", "backup/index.zip", "backup/1.zip",
    "backup/2024.zip", "backup/2025.zip", "backup/2026.zip", "backup/2024.sql", "backup/2025.sql",
    "backup/2026.sql", "backup/www.tar.gz", "backup/site.tar.gz", "backup/web.tar.gz",
    "backup/db.sql.gz", "backup/database.sql.gz", "bak/backup.zip", "bak/backup.sql",
    "bak/site.zip", "bak/www.zip", "bak/db.sql", "bak/database.sql", "db/backup.sql",
    "db/database.sql", "db/db.sql", "db/dump.sql", "db/backup.zip", "db/site.zip",
    "sql/backup.sql", "sql/database.sql", "sql/db.sql", "sql/dump.sql", "sql/site.sql",
    "sql/www.sql", "dump/backup.sql", "dump/database.sql", "dump/dump.sql", "dump/db.sql",
    "dump/site.zip", "data/backup.zip", "data/backup.sql", "data/db.sql", "data/database.sql",
    "temp/temp.zip", "temp/backup.zip", "tmp/backup.zip", "tmp/temp.zip", "old/backup.zip",
    "old/site.zip", "old/www.zip", "old/backup.sql", "new/site.zip", "new/backup.zip",
    "upload/backup.zip", "uploads/backup.zip", "files/backup.zip", "site/backup.zip",
    "www/backup.zip", "web/backup.zip",
];

fn explicit_rules() -> &'static Vec<String> {
    static RULES: OnceLock<Vec<String>> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut r: Vec<String> = Vec::new();
        // WEB-INF (Java/Servlet/Tomcat) - uppercase is the canonical directory name.
        for base in ["WEB-INF", "web-inf"] {
            for ext in [
                ".zip", ".rar", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar.zst",
                ".7z", ".war", ".jar", ".ear", ".bak", ".backup", ".old", ".orig", ".save", ".sql",
                ".sql.gz", ".sql.zip", ".db", ".zip.bak", ".bak.zip", "~",
            ] {
                r.push(format!("{}{}", base, ext));
            }
        }
        r.push("WEB-INF/classes.zip".to_string());
        r.push("WEB-INF/lib.zip".to_string());
        for ext in [
            "", ".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".zip", ".tar.gz",
            ".bak.zip",
        ] {
            r.push(format!("WEB-INF/web.xml{}", ext));
        }
        for name in [
            "application.properties",
            "application.yml",
            "application.yaml",
            "config.properties",
            "database.properties",
            "jdbc.properties",
            "log4j.properties",
        ] {
            for ext in [".bak", ".old", ".orig", ".save", "~", ".swp", ".zip"] {
                r.push(format!("WEB-INF/classes/{}{}", name, ext));
            }
        }

        // Tomcat / app root archives
        for ext in [
            ".zip", ".rar", ".7z", ".tar", ".tar.gz", ".war", ".ear", ".jar", ".bak", ".backup",
            ".old", ".sql", ".sql.gz", ".zip.bak",
        ] {
            r.push(format!("ROOT{}", ext));
        }

        // Multi-word archive/database names
        for fixed in [
            "www_backup.zip", "www_backup.tar.gz", "www_backup.rar", "www-backup.zip",
            "site_backup.zip", "site_backup.tar.gz", "site_backup.sql", "site-backup.zip",
            "web_backup.zip", "web_backup.sql", "web-backup.zip", "db_backup.sql",
            "db_backup.sql.gz", "db_backup.zip", "db-backup.sql", "database_backup.sql",
            "database_backup.sql.gz", "database_backup.zip", "database-backup.sql",
            "mysql_backup.sql", "full_backup.zip", "full_backup.sql", "backup_www.zip",
            "backup_site.zip", "backup_db.sql", "backup_database.sql", "backup_wwwroot.zip",
            "backup_web.zip",
        ] {
            r.push(fixed.to_string());
        }

        // Web.config / PHP app config backups
        for ext in [".bak", ".old", ".orig", ".save", "~", ".swp", ".swo"] {
            r.push(format!("web.config{}", ext));
        }
        for ext in [".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".txt", ".zip"] {
            r.push(format!("config.php{}", ext));
        }
        for ext in [".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".txt", ".zip"] {
            r.push(format!("wp-config.php{}", ext));
        }
        for ext in [".bak", ".old", ".zip"] {
            r.push(format!("wp-config{}", ext));
        }
        for ext in [".bak", ".old", ".orig", ".save", "~", ".txt"] {
            r.push(format!("configuration.php{}", ext));
            r.push(format!("settings.php{}", ext));
        }
        for ext in [".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".txt"] {
            r.push(format!("config.inc.php{}", ext));
        }
        for ext in [".bak", ".old", "~", ".save"] {
            r.push(format!("database.php{}", ext));
            r.push(format!("db.php{}", ext));
        }
        for fixed in [
            "conn.php.bak",
            "connect.php.bak",
            "connection.php.bak",
            "config.inc.bak",
        ] {
            r.push(fixed.to_string());
        }

        // Generic config file backups
        for name in [
            "config.yml",
            "config.yaml",
            "config.json",
            "config.ini",
            "config.xml",
            "config.conf",
            "config.properties",
            "config.txt",
            "application.properties",
            "application.yml",
            "application.yaml",
            "bootstrap.properties",
            "bootstrap.yml",
            "settings.py",
            "settings.json",
            "database.yml",
            "db.yml",
            "database.json",
        ] {
            for ext in [".bak", ".old"] {
                r.push(format!("{}{}", name, ext));
            }
        }
        for fixed in [
            "database.yml",
            "composer.json.bak",
            "composer.lock.bak",
            "package.json.bak",
            "package-lock.json.bak",
            "Dockerfile.bak",
            "Dockerfile.old",
            "docker-compose.yml.bak",
        ] {
            r.push(fixed.to_string());
        }

        // Environment / server config backups
        for fixed in [
            ".env",
            ".env.local",
            ".env.production",
            ".env.development",
            ".env.dev",
            ".env.test",
            ".env.dist",
        ] {
            r.push(fixed.to_string());
        }
        for ext in [
            ".bak", ".old", ".orig", ".save", ".backup", ".swp", "~", ".zip", ".tar.gz", ".txt",
        ] {
            r.push(format!(".env{}", ext));
        }
        for fixed in ["env.bak", "env.old", "env.zip", "env.txt"] {
            r.push(fixed.to_string());
        }
        for ext in [".bak", ".old", "~", ".save"] {
            r.push(format!(".htaccess{}", ext));
        }
        for fixed in ["htaccess.bak", ".htpasswd.bak"] {
            r.push(fixed.to_string());
        }
        for ext in [".bak", ".old", "~", ".save"] {
            r.push(format!("nginx.conf{}", ext));
        }
        for fixed in ["httpd.conf.bak", "apache2.conf.bak"] {
            r.push(fixed.to_string());
        }
        for ext in [".bak", ".old", "~", ".save"] {
            r.push(format!("php.ini{}", ext));
        }
        for fixed in ["my.cnf.bak", "my.ini.bak"] {
            r.push(fixed.to_string());
        }

        // Entry-point source backups
        for ext in [".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".txt", ".zip", ".bak.zip"]
        {
            r.push(format!("index.php{}", ext));
        }
        for ext in [".bak", ".old", ".orig", ".save", "~", ".swp", ".zip"] {
            r.push(format!("index.html{}", ext));
        }
        for ext in [".bak", ".old", "~"] {
            r.push(format!("index.htm{}", ext));
        }
        for fixed in [
            "index.asp.bak",
            "index.asp.old",
            "index.aspx.bak",
            "index.aspx.old",
            "index.jsp.bak",
            "index.jsp.old",
            "default.asp.bak",
            "default.aspx.bak",
            "default.aspx.old",
            "default.html.bak",
            "login.aspx.bak",
            "admin.aspx.bak",
            "home.aspx.bak",
        ] {
            r.push(fixed.to_string());
        }
        r
    })
}

// ---------------------------------------------------------------------------
// Detection constants
// ---------------------------------------------------------------------------

const ZIP_MAGICS: &[&[u8]] = &[b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"];
const GZIP_MAGICS: &[&[u8]] = &[b"\x1f\x8b\x08"];
const BZ2_MAGICS: &[&[u8]] = &[b"BZh"];
const XZ_MAGICS: &[&[u8]] = &[b"\xfd7zXZ\x00"];
const ZSTD_MAGICS: &[&[u8]] = &[b"\x28\xb5\x2f\xfd"];
const LZ4_MAGICS: &[&[u8]] = &[b"\x04\x22\x4d\x18"];
const SEVENZ_MAGICS: &[&[u8]] = &[b"7z\xbc\xaf'\x1c"];
const RAR_MAGICS: &[&[u8]] = &[b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"];
const SQLITE_MAGICS: &[&[u8]] = &[b"SQLite format 3\x00"];
const ACCESS_MAGICS: &[&[u8]] = &[b"Standard Jet DB", b"Standard ACE DB"];

const ZIP_SUFFIXES: &[&str] = &[
    ".zip", ".jar", ".war", ".ear", ".bak.zip", ".sql.zip", ".old.zip", ".zip.bak",
];
const GZIP_SUFFIXES: &[&str] = &[".gz", ".sql.gz", ".tar.gz", ".tgz", ".tar.tgz", ".sql.tar.gz"];
const BZ2_SUFFIXES: &[&str] = &[".bz2", ".sql.bz2", ".tar.bz2", ".tbz", ".tbz2"];
const XZ_SUFFIXES: &[&str] = &[".xz", ".txz", ".tar.xz", ".sql.xz"];
const ZSTD_SUFFIXES: &[&str] = &[".zst", ".tar.zst"];
const LZ4_SUFFIXES: &[&str] = &[".lz4"];
const SEVENZ_SUFFIXES: &[&str] = &[".7z", ".sql.7z"];
const RAR_SUFFIXES: &[&str] = &[".rar", ".sql.rar"];
const SQLITE_SUFFIXES: &[&str] = &[".sqlite", ".sqlite3", ".db"];
const ACCESS_SUFFIXES: &[&str] = &[".mdb", ".accdb"];
const TAR_SUFFIXES: &[&str] = &[".tar"];

const SQL_TEXT_SUFFIXES: &[&str] = &[".sql", ".bak.sql", ".dump", ".dump.sql", ".sql.bak", ".sql.old"];

const HTML_BACKUP_SUFFIXES: &[&str] = &[
    ".html.bak", ".htm.bak", ".html.old", ".htm.old", ".html.orig", ".htm.orig", ".html~",
    ".htm~", ".html.save", ".htm.save",
];

const BACKUP_MARKERS: &[&str] = &[".bak", ".old", ".orig", ".save", ".backup", ".swp", ".swo"];

const TEXT_SOURCE_EXTS: &[&str] = &[
    ".php", ".phtml", ".php5", ".php7", ".asp", ".aspx", ".jsp", ".jspx", ".py", ".rb", ".java",
    ".js", ".ts", ".properties", ".yml", ".yaml", ".json", ".xml", ".ini", ".conf", ".config",
    ".cfg", ".inc", ".txt", ".log", ".toml", ".lock", ".md", ".sh", ".bat",
];

const TEXT_SPECIAL_NAMES: &[&str] = &[
    ".env",
    ".htaccess",
    ".htpasswd",
    "web.config",
    "nginx.conf",
    "httpd.conf",
    "apache2.conf",
    "php.ini",
    "my.cnf",
    "my.ini",
    "dockerfile",
    "docker-compose.yml",
];

const HTML_TOKENS: &[&[u8]] = &[
    b"<!doctype",
    b"<html",
    b"<head",
    b"<body",
    b"<title",
    b"<script",
    b"<form",
    b"<div",
    b"<meta",
    b"<table",
];

const ERROR_TOKENS: &[&[u8]] = &[
    b"404",
    b"not found",
    b"access denied",
    b"forbidden",
    b"403",
    b"rate limit",
    b"too many requests",
    b"bad gateway",
    b"service unavailable",
    b"upstream",
    b"just a moment",
    b"attention required",
    b"request blocked",
    b"cloudflare",
    b"incapsula",
    b"sucuri",
    b"page not found",
    b"file not found",
    b"does not exist",
    b"<title>404",
    "访问被拒绝".as_bytes(),
    "非法请求".as_bytes(),
    "您的请求".as_bytes(),
    "请求被拦截".as_bytes(),
    "安全狗".as_bytes(),
    "拒绝访问".as_bytes(),
    "页面不存在".as_bytes(),
    "页面未找到".as_bytes(),
];

const WEAK_CONTENT_TOKENS: &[&str] = &[
    "html",
    "xml",
    "json",
    "javascript",
    "ecmascript",
    "image/",
    "css",
    "font",
    "audio",
    "video",
    "pdf",
];

const STRONG_BINARY_TOKENS: &[&str] = &[
    "application/zip",
    "application/x-zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-bzip",
    "application/x-xz",
    "application/x-7z",
    "application/x-rar",
    "application/vnd.rar",
    "application/x-sqlite3",
    "application/octet-stream",
    "application/sql",
    "application/x-download",
    "application/force-download",
    "binary/octet-stream",
    "application/x-compressed",
    "application/x-lz4",
    "application/zstd",
    "application/x-zstd",
];

const HEURISTIC_NOTES: &[&str] = &[
    "sql_signature",
    "text_sql",
    "binary_heuristic",
    "binary_loose",
    "attachment_text_loose",
    "ctype_loose",
    "text_heuristic",
    "html_heuristic",
];

const RANGE_HEADER: &str = "bytes=0-1023";
const SAMPLE_LIMIT: usize = 1024;
const SQL_SAMPLE_LIMIT: usize = 8192;
const DRAIN_LIMIT: i64 = 65536;
const DEFAULT_SITE_WORKERS: i64 = 32;
const HEAD_MISS_LIMIT: usize = 30;
const MIN_TEXT_BYTES: i64 = 64;
const MIN_ENV_BYTES: i64 = 16;
const MIN_HTML_BYTES: i64 = 32;

fn content_range_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)bytes\s+\d+-\d+/(\d+|\*)").unwrap())
}

fn sql_signature_re() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::Regex::new(
            r"(?i)(create\s+table|insert\s+into|drop\s+table|alter\s+table|lock\s+tables|--\s*(mysql|mariadb|postgresql|dump|host:)|/\*!\d|/\*m!|set\s+names|begin\s+transaction|pg_dump|delimiter\s*;|copy\s+.*\s+from\s+stdin)",
        )
        .unwrap()
    })
}

fn dict_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\.[A-Za-z0-9_]{1,10}(\.[A-Za-z0-9_]{1,10})*$").unwrap())
}

fn ua_pool() -> &'static Vec<String> {
    static POOL: OnceLock<Vec<String>> = OnceLock::new();
    POOL.get_or_init(|| {
        let versions = [
            "120.0.0.0", "121.0.0.0", "122.0.0.0", "123.0.0.0", "124.0.0.0", "125.0.0.0",
            "126.0.0.0", "127.0.0.0",
        ];
        let platforms = [
            "Windows NT 10.0; Win64; x64",
            "Macintosh; Intel Mac OS X 10_15_7",
            "X11; Linux x86_64",
            "Windows NT 10.0; WOW64",
            "X11; Ubuntu; Linux x86_64",
            "Macintosh; Intel Mac OS X 14_5",
        ];
        let mut pool: Vec<String> = vec![
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0"
                .to_string(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7; rv:127.0) Gecko/20100101 Firefox/127.0"
                .to_string(),
            "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0".to_string(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15".to_string(),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0".to_string(),
        ];
        for platform in platforms {
            for version in versions {
                pool.push(format!(
                    "Mozilla/5.0 ({}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{} Safari/537.36",
                    platform, version
                ));
            }
        }
        pool
    })
}

static UA_COUNTER: AtomicU64 = AtomicU64::new(0);

fn pick_ua() -> &'static str {
    let mut x = UA_COUNTER.fetch_add(0x9E3779B97F4A7C15, Ordering::Relaxed)
        ^ seed_now();
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    &ua_pool()[(x as usize) % ua_pool().len()]
}

fn seed_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ ((std::process::id() as u64) << 32)
}

fn random_hex(n: usize) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut state = COUNTER.fetch_add(0x9E3779B97F4A7C15, Ordering::Relaxed) ^ seed_now();
    let mut out = String::with_capacity(n);
    while out.len() < n {
        state = state.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^= z >> 31;
        for ch in format!("{:016x}", z).chars() {
            if out.len() < n {
                out.push(ch);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Pure helpers (mirrored in Python / Go)
// ---------------------------------------------------------------------------

fn has_scheme(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphabetic() {
        return false;
    }
    for i in 1..b.len() {
        let c = b[i];
        if c == b':' {
            return b.get(i + 1) == Some(&b'/') && b.get(i + 2) == Some(&b'/');
        }
        if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.') {
            return false;
        }
    }
    false
}

fn cut_qf(s: &str) -> &str {
    match s.find(|c| c == '?' || c == '#') {
        Some(i) => &s[..i],
        None => s,
    }
}

fn split_scheme_and_rest(url: &str) -> Option<(&str, &str)> {
    let pos = url.find("://")?;
    let scheme = &url[..pos];
    let sb = scheme.as_bytes();
    if sb.is_empty() || !sb[0].is_ascii_alphabetic() {
        return None;
    }
    if !sb[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.')
    {
        return None;
    }
    Some((scheme, &url[pos + 3..]))
}

fn url_path(url: &str) -> String {
    if let Some((_scheme, rest)) = split_scheme_and_rest(url) {
        let end = rest
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(rest.len());
        let after = &rest[end..];
        if after.starts_with('/') {
            cut_qf(after).to_string()
        } else {
            String::new()
        }
    } else {
        cut_qf(url).to_string()
    }
}

fn normalize_base_url(raw: &str) -> String {
    let s0 = raw.trim();
    if s0.is_empty() {
        return String::new();
    }
    let owned;
    let s: &str = if !has_scheme(s0) {
        owned = format!("http://{}", s0.trim_start_matches('/'));
        &owned
    } else {
        s0
    };
    let (scheme, rest) = match split_scheme_and_rest(s) {
        Some(pair) => pair,
        None => return String::new(),
    };
    let netloc_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let netloc = &rest[..netloc_end];
    let path_part = if netloc_end < rest.len() && rest.as_bytes()[netloc_end] == b'/' {
        let after = &rest[netloc_end..];
        cut_qf(after)
    } else {
        ""
    };
    let mut path = if path_part.is_empty() {
        "/".to_string()
    } else {
        path_part.to_string()
    };
    if !path.ends_with('/') {
        path.push('/');
    }
    format!("{}://{}{}", scheme.to_ascii_lowercase(), netloc, path)
}

fn alt_scheme_base(base: &str) -> Option<String> {
    if let Some(rest) = base.strip_prefix("http://") {
        Some(format!("https://{}", rest))
    } else if let Some(rest) = base.strip_prefix("https://") {
        Some(format!("http://{}", rest))
    } else {
        None
    }
}

fn url_hostname(url: &str) -> String {
    let rest = match split_scheme_and_rest(url) {
        Some((_s, r)) => r,
        None => return String::new(),
    };
    let end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    let hostport = match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    };
    let host = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(i) => &hostport[1..i],
            None => hostport,
        }
    } else {
        match hostport.rfind(':') {
            Some(i) => &hostport[..i],
            None => hostport,
        }
    };
    host.to_lowercase()
}

fn suffix_format_sorted() -> &'static Vec<&'static str> {
    static SORTED: OnceLock<Vec<&'static str>> = OnceLock::new();
    SORTED.get_or_init(|| {
        let mut v: Vec<&'static str> = CORE_SUFFIXES.to_vec();
        v.sort_by(|a, b| b.len().cmp(&a.len()));
        v
    })
}

fn get_candidate_suffix(url: &str) -> String {
    let path_lower = url_path(url).to_lowercase();
    let base = path_lower.rsplit('/').next().unwrap_or("");
    for suffix in suffix_format_sorted() {
        if base.ends_with(suffix) {
            return (*suffix).to_string();
        }
    }
    String::new()
}

fn generate_domain_variants(domain: &str) -> Vec<String> {
    let domain = domain.to_lowercase();
    let domain = domain.trim_end_matches('.').to_string();
    if domain.is_empty() {
        return Vec::new();
    }
    let parts: Vec<&str> = domain.split('.').collect();
    let is_ipv4 = parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u64>().map(|v| v <= 255).unwrap_or(false)
        });
    let mut candidates: Vec<String> = Vec::new();
    if is_ipv4 {
        candidates.push(domain.clone());
        candidates.push(parts.join(""));
        candidates.push(parts.join("_"));
    } else {
        candidates.push(domain.clone());
        candidates.push(parts[0].to_string());
        candidates.push(parts.join(""));
        if parts.len() > 1 {
            candidates.push(parts[1..].join("."));
            candidates.push(parts[1..].join("_"));
        }
        if parts.len() > 2 {
            let upto = parts.len() - 1;
            candidates.push(parts[..upto].join("."));
            candidates.push(parts[..upto].join(""));
            candidates.push(parts[..upto].join("_"));
        }
    }
    let mut variants: Vec<String> = Vec::new();
    for item in candidates {
        if !item.is_empty() && !variants.contains(&item) {
            variants.push(item);
        }
    }
    variants
}

fn parse_custom_dict(custom_dict: &str) -> (Vec<String>, Vec<String>) {
    let mut prefixes: Vec<String> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    for raw_line in custom_dict.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.trim_start_matches('/');
        if line.is_empty() {
            continue;
        }
        if line.contains("://") {
            paths.push(line.to_string());
        } else if line.contains('/')
            || line.ends_with('~')
            || dict_ext_re().is_match(line)
        {
            paths.push(line.to_string());
        } else if !prefixes.iter().any(|p| p == line) {
            prefixes.push(line.to_string());
        }
    }
    (prefixes, paths)
}

fn quote_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len() + 8);
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn generate_candidates(base_url: &str, custom_dict: &str) -> Vec<String> {
    let base = normalize_base_url(base_url);
    let host = url_hostname(&base);
    let variants = generate_domain_variants(&host);
    let variant_set: HashSet<String> = variants.iter().cloned().collect();
    let high_set: HashSet<&str> = HIGH_PRIORITY_PREFIXES.iter().copied().collect();

    let (custom_prefixes, custom_paths) = parse_custom_dict(custom_dict);

    let mut all_prefixes: Vec<String> = Vec::new();
    let mut seen_prefix: HashSet<String> = HashSet::new();
    for p in DEFAULT_PREFIXES
        .iter()
        .map(|s| s.to_string())
        .chain(custom_prefixes.into_iter())
    {
        if !p.is_empty() && !seen_prefix.contains(&p) {
            seen_prefix.insert(p.clone());
            all_prefixes.push(p);
        }
    }

    let mut ranked: HashMap<String, u8> = HashMap::new();
    let mut add = |ranked: &mut HashMap<String, u8>, path: &str, priority: u8| {
        if path.is_empty() {
            return;
        }
        let url = if path.contains("://") {
            path.to_string()
        } else {
            format!("{}{}", base, quote_path(path.trim_start_matches('/')))
        };
        let entry = ranked.entry(url);
        match entry {
            std::collections::hash_map::Entry::Occupied(mut o) => {
                if priority < *o.get() {
                    *o.get_mut() = priority;
                }
            }
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(priority);
            }
        }
    };

    for variant in &variants {
        for suffix in CORE_SUFFIXES {
            add(&mut ranked, &format!("{}{}", variant, suffix), 0);
        }
    }
    for rule in explicit_rules() {
        add(&mut ranked, rule, 1);
    }
    for path in PATH_RULES {
        add(&mut ranked, path, 2);
    }
    for path in &custom_paths {
        add(&mut ranked, path, 1);
    }
    for prefix in &all_prefixes {
        let priority = if variant_set.contains(prefix) {
            3
        } else if high_set.contains(prefix.as_str()) {
            4
        } else {
            5
        };
        for suffix in CORE_SUFFIXES {
            add(&mut ranked, &format!("{}{}", prefix, suffix), priority);
        }
    }

    let mut items: Vec<(String, u8)> = ranked.into_iter().collect();
    items.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    items.into_iter().map(|(u, _)| u).collect()
}

fn py_int(value: &str) -> Option<i64> {
    let t = value.trim();
    if t.is_empty() {
        return None;
    }
    let cleaned: String = t.chars().filter(|&c| c != '_').collect();
    cleaned.parse::<i64>().ok()
}

fn py_float(value: &str) -> Option<f64> {
    let t = value.trim();
    if t.is_empty() {
        return None;
    }
    let cleaned: String = t.chars().filter(|&c| c != '_').collect();
    cleaned.parse::<f64>().ok()
}

fn safe_int_str(value: &str, default: i64) -> i64 {
    let first = value.split(',').next().unwrap_or("").trim();
    if first.is_empty() {
        return default;
    }
    py_int(first).unwrap_or(default)
}

fn parse_content_range_total(value: &str) -> i64 {
    if let Some(caps) = content_range_re().captures(value) {
        if let Some(m) = caps.get(1) {
            if m.as_str() != "*" {
                return safe_int_str(m.as_str(), 0);
            }
        }
    }
    0
}

fn parse_content_type(value: &str) -> String {
    value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase()
}

fn normalize_header_value(value: &str) -> String {
    value.trim().to_lowercase()
}

fn has_download_disposition(value: &str) -> bool {
    let v = value.to_lowercase();
    v.contains("attachment") || v.contains("filename=")
}

fn total_size_from_headers(headers: &HeaderMap) -> i64 {
    let cr = hstr(headers, CONTENT_RANGE);
    if !cr.is_empty() {
        let t = parse_content_range_total(&cr);
        if t > 0 {
            return t;
        }
    }
    let cl = safe_int_str(&hstr(headers, CONTENT_LENGTH), 0);
    if cl > 0 {
        cl
    } else {
        0
    }
}

fn partial_decode<R: Read>(mut reader: R) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    out
}

fn decode_encoded_sample(raw: &[u8], encoding: &str) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let enc = encoding.trim().to_lowercase();
    if enc == "gzip" || enc == "x-gzip" {
        return partial_decode(flate2::read::GzDecoder::new(raw));
    }
    if enc == "deflate" {
        let v = partial_decode(flate2::read::ZlibDecoder::new(raw));
        if !v.is_empty() {
            return v;
        }
        return partial_decode(flate2::read::DeflateDecoder::new(raw));
    }
    Vec::new()
}

fn contains_token(haystack: &[u8], token: &[u8]) -> bool {
    if token.is_empty() || token.len() > haystack.len() {
        return false;
    }
    haystack.windows(token.len()).any(|w| w == token)
}

fn ascii_lower_prefix(sample: &[u8], n: usize) -> Vec<u8> {
    let take = sample.len().min(n);
    let mut probe = sample[..take].to_vec();
    probe.make_ascii_lowercase();
    probe
}

fn looks_like_html(sample: &[u8]) -> bool {
    let probe = ascii_lower_prefix(sample, 512);
    HTML_TOKENS.iter().any(|t| contains_token(&probe, t))
}

fn looks_like_error_page(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    let probe = ascii_lower_prefix(sample, 512);
    ERROR_TOKENS.iter().any(|t| contains_token(&probe, t))
}

fn text_like(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    let probe = &sample[..sample.len().min(1024)];
    if probe.contains(&0u8) {
        return false;
    }
    let printable = probe
        .iter()
        .filter(|&&b| (32..127).contains(&b) || b >= 128 || b == 9 || b == 10 || b == 13)
        .count();
    (printable as f64) / (probe.len() as f64) >= 0.90
}

fn binary_like(sample: &[u8]) -> bool {
    !sample.is_empty() && !text_like(sample)
}

fn has_sql_signature(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    let probe = &sample[..sample.len().min(SQL_SAMPLE_LIMIT)];
    if looks_like_html(probe) {
        return false;
    }
    sql_signature_re().is_match(probe)
}

fn is_weak_content_type(ct: &str) -> bool {
    if ct.is_empty() {
        return false;
    }
    WEAK_CONTENT_TOKENS.iter().any(|t| ct.contains(t))
}

fn is_strong_binary_content_type(ct: &str) -> bool {
    if ct.is_empty() {
        return false;
    }
    STRONG_BINARY_TOKENS.iter().any(|t| ct.contains(t))
}

fn is_magic_suffix(suffix: &str) -> bool {
    ZIP_SUFFIXES.contains(&suffix)
        || GZIP_SUFFIXES.contains(&suffix)
        || BZ2_SUFFIXES.contains(&suffix)
        || XZ_SUFFIXES.contains(&suffix)
        || ZSTD_SUFFIXES.contains(&suffix)
        || LZ4_SUFFIXES.contains(&suffix)
        || SEVENZ_SUFFIXES.contains(&suffix)
        || RAR_SUFFIXES.contains(&suffix)
        || SQLITE_SUFFIXES.contains(&suffix)
        || ACCESS_SUFFIXES.contains(&suffix)
        || TAR_SUFFIXES.contains(&suffix)
}

fn lower_base(path: &str) -> String {
    path.rsplit('/').next().unwrap_or("").to_lowercase()
}

fn strip_backup_marker(base: &str) -> (String, bool) {
    let mut stem = base.to_string();
    let mut changed_any = false;
    loop {
        let mut changed = false;
        if stem.ends_with('~') && stem.len() > 1 {
            stem.pop();
            changed = true;
        }
        for marker in BACKUP_MARKERS {
            if stem.ends_with(marker) && stem.len() > marker.len() {
                let new_len = stem.len() - marker.len();
                stem.truncate(new_len);
                changed = true;
            }
        }
        if !changed {
            break;
        }
        changed_any = true;
    }
    (stem, changed_any)
}

fn is_html_backup_path(path: &str) -> bool {
    let base = lower_base(path);
    if base.is_empty() {
        return false;
    }
    if base.ends_with(".html") || base.ends_with(".htm") {
        return true;
    }
    HTML_BACKUP_SUFFIXES.iter().any(|s| base.ends_with(s))
}

fn text_name_match(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if name == ".env" || name.starts_with(".env.") {
        return true;
    }
    if TEXT_SPECIAL_NAMES.contains(&name) {
        return true;
    }
    TEXT_SOURCE_EXTS.iter().any(|ext| name.ends_with(ext))
}

fn is_text_backup_path(path: &str) -> bool {
    let base = lower_base(path);
    if base.is_empty() || is_html_backup_path(path) {
        return false;
    }
    let (stem, stripped) = strip_backup_marker(&base);
    if stripped && text_name_match(&stem) {
        return true;
    }
    text_name_match(&base)
}

fn weak_type_allowed(path: &str, ct: &str) -> bool {
    if !is_weak_content_type(ct) {
        return true;
    }
    let base = lower_base(path);
    if is_html_backup_path(path) {
        return ct.contains("text/html") || ct.contains("application/xhtml") || ct.contains("xml");
    }
    let (stem, _) = strip_backup_marker(&base);
    for name in [&base, &stem] {
        if name.ends_with(".json") && ct.contains("json") {
            return true;
        }
        if name.ends_with(".xml") && ct.contains("xml") {
            return true;
        }
        if name.ends_with(".js") && (ct.contains("javascript") || ct.contains("ecmascript")) {
            return true;
        }
        if name.ends_with(".css") && ct.contains("css") {
            return true;
        }
    }
    false
}

fn any_starts(sample: &[u8], magics: &[&[u8]]) -> bool {
    magics.iter().any(|m| sample.starts_with(m))
}

fn any_contains(haystack: &[u8], needles: &[&[u8]]) -> bool {
    needles.iter().any(|m| contains_token(haystack, m))
}

fn has_known_magic(path: &str, sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    let suffix = get_candidate_suffix(path);
    let s = suffix.as_str();
    if ZIP_SUFFIXES.contains(&s) {
        return any_starts(sample, ZIP_MAGICS);
    }
    if GZIP_SUFFIXES.contains(&s) {
        return any_starts(sample, GZIP_MAGICS);
    }
    if BZ2_SUFFIXES.contains(&s) {
        return any_starts(sample, BZ2_MAGICS);
    }
    if XZ_SUFFIXES.contains(&s) {
        return any_starts(sample, XZ_MAGICS);
    }
    if ZSTD_SUFFIXES.contains(&s) {
        return any_starts(sample, ZSTD_MAGICS);
    }
    if LZ4_SUFFIXES.contains(&s) {
        return any_starts(sample, LZ4_MAGICS);
    }
    if SEVENZ_SUFFIXES.contains(&s) {
        return any_starts(sample, SEVENZ_MAGICS);
    }
    if RAR_SUFFIXES.contains(&s) {
        return any_starts(sample, RAR_MAGICS);
    }
    if SQLITE_SUFFIXES.contains(&s) {
        return any_starts(sample, SQLITE_MAGICS);
    }
    if ACCESS_SUFFIXES.contains(&s) {
        let head = &sample[..sample.len().min(64)];
        return any_contains(head, ACCESS_MAGICS);
    }
    if TAR_SUFFIXES.contains(&s) {
        return sample.len() >= 262 && &sample[257..262] == b"ustar";
    }
    false
}

fn is_sql_text_path(path: &str) -> bool {
    SQL_TEXT_SUFFIXES.contains(&get_candidate_suffix(path).as_str())
}

fn human_size(num: i64) -> String {
    let mut n = num;
    if n < 0 {
        n = 0;
    }
    if n < 1024 {
        return if n == 1 {
            format!("{} Byte", n)
        } else {
            format!("{} Bytes", n)
        };
    }
    let units = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"];
    let mut value = n as f64;
    for (i, unit) in units.iter().enumerate() {
        value /= 1024.0;
        if value < 1024.0 || i == units.len() - 1 {
            return format!("{:.1} {}", value, unit);
        }
    }
    format!("{} Bytes", n)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fingerprint {
    status: i64,
    ct: String,
    cl: i64,
    location: String,
    etag: String,
    last_modified: String,
    sample: Vec<u8>,
}

fn make_fingerprint(
    status: u16,
    content_type: &str,
    content_length: i64,
    sample: &[u8],
    location: &str,
    etag: &str,
    last_modified: &str,
) -> Fingerprint {
    Fingerprint {
        status: status as i64,
        ct: parse_content_type(content_type),
        cl: content_length,
        location: normalize_header_value(location),
        etag: normalize_header_value(etag),
        last_modified: normalize_header_value(last_modified),
        sample: sample[..sample.len().min(64)].to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
fn fingerprint_matches(
    fp: &Fingerprint,
    status: u16,
    content_type: &str,
    content_length: i64,
    sample: &[u8],
    location: &str,
    etag: &str,
    last_modified: &str,
) -> bool {
    if fp.status <= 0 {
        return false;
    }
    if status as i64 != fp.status {
        return false;
    }
    let loc = normalize_header_value(location);
    if !fp.location.is_empty() && !loc.is_empty() && loc == fp.location {
        return true;
    }
    let et = normalize_header_value(etag);
    if !fp.etag.is_empty() && !et.is_empty() && et == fp.etag {
        return true;
    }
    let lm = normalize_header_value(last_modified);
    if !fp.last_modified.is_empty()
        && !lm.is_empty()
        && lm == fp.last_modified
        && fp.cl >= 0
        && content_length == fp.cl
    {
        return true;
    }
    let ct = parse_content_type(content_type);
    let same_type = ct == fp.ct;
    let same_cl = fp.cl > 0 && content_length == fp.cl;
    let cur = &sample[..sample.len().min(64)];
    let same_sample = !fp.sample.is_empty() && !cur.is_empty() && fp.sample[..] == cur[..];
    if same_type && (same_cl || same_sample) {
        return true;
    }
    if same_sample {
        return true;
    }
    false
}

fn classify_body(
    path: &str,
    sample: &[u8],
    content_type: &str,
    disposition: bool,
    total: i64,
    strict: bool,
    catchall: bool,
) -> (bool, &'static str) {
    if sample.is_empty() {
        return (false, "empty_body");
    }
    let suffix = get_candidate_suffix(path);
    let s = suffix.as_str();
    let ct = parse_content_type(content_type);
    let total_eff: i64 = if total > 0 {
        total
    } else {
        sample.len() as i64
    };

    if is_magic_suffix(s) {
        if has_known_magic(path, sample) {
            return (true, "magic");
        }
        if !strict
            && total_eff > 64
            && is_strong_binary_content_type(&ct)
            && !looks_like_html(sample)
        {
            return (true, "ctype_loose");
        }
        return (false, "magic_mismatch");
    }

    if SQL_TEXT_SUFFIXES.contains(&s) {
        if !has_sql_signature(sample) {
            return (false, "no_sql_signature");
        }
        if total_eff < 64 {
            return (false, "too_small");
        }
        return (true, "sql_signature");
    }

    if is_html_backup_path(path) {
        if !(text_like(sample) || looks_like_html(sample)) {
            return (false, "html_not_text");
        }
        if total_eff < MIN_HTML_BYTES {
            return (false, "too_small");
        }
        return (true, "html_heuristic");
    }

    if is_text_backup_path(path) {
        if !text_like(sample) {
            return (false, "not_text");
        }
        let base = lower_base(path);
        let min_bytes = if base.starts_with(".env") {
            MIN_ENV_BYTES
        } else {
            MIN_TEXT_BYTES
        };
        if total_eff < min_bytes {
            return (false, "too_small");
        }
        return (true, "text_heuristic");
    }

    if catchall {
        return (false, "ambiguous_on_catchall");
    }
    if text_like(sample) {
        if has_sql_signature(sample) {
            return (true, "text_sql");
        }
        if !strict && disposition && total_eff > 64 {
            return (true, "attachment_text_loose");
        }
        return (false, "ambiguous_text");
    }
    if binary_like(sample) {
        if disposition || is_strong_binary_content_type(&ct) {
            if total_eff > 64 {
                return (true, "binary_heuristic");
            }
        }
        if !strict && total_eff > 64 {
            return (true, "binary_loose");
        }
        return (false, "ambiguous_binary");
    }
    (false, "unknown_body")
}

fn is_probably_redirect_trap(status: u16, location: &str) -> bool {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return false;
    }
    let loc = location.to_lowercase();
    const KEYWORDS: &[&str] = &[
        "login", "signin", "sign-in", "auth", "index.", "home", "default", "error", "404", "denied",
    ];
    KEYWORDS.iter().any(|k| loc.contains(k))
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

fn nl() -> &'static str {
    if cfg!(windows) {
        "\r\n"
    } else {
        "\n"
    }
}

fn write_stdout_line(s: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.write_all(nl().as_bytes());
    let _ = out.flush();
}

fn write_stderr_line(s: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(s.as_bytes());
    let _ = err.write_all(nl().as_bytes());
    let _ = err.flush();
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// HTTP engine
// ---------------------------------------------------------------------------

fn hstr(headers: &HeaderMap, name: HeaderName) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn build_headers(with_range: bool) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(USER_AGENT, HeaderValue::from_static(pick_ua()));
    h.insert(ACCEPT, HeaderValue::from_static("*/*"));
    h.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    h.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
    if with_range {
        h.insert(RANGE, HeaderValue::from_static(RANGE_HEADER));
    }
    h
}

enum SendErr {
    Req(reqwest::Error),
    Url(String),
}

fn err_is_timeout(e: &SendErr) -> bool {
    match e {
        SendErr::Req(x) => {
            x.is_timeout() || x.to_string().to_lowercase().contains("timed out")
        }
        SendErr::Url(_) => false,
    }
}

fn err_kind(e: &SendErr) -> &'static str {
    match e {
        SendErr::Url(_) => "request_error",
        SendErr::Req(x) => {
            if x.is_timeout() {
                return "timeout";
            }
            let text = format!("{:?}", x).to_lowercase();
            if text.contains("certificate")
                || text.contains("tls")
                || text.contains("ssl")
                || text.contains("rustls")
                || text.contains("webpki")
                || text.contains("handshake")
            {
                return "ssl_error";
            }
            if x.is_connect() {
                return "connection_error";
            }
            "request_error"
        }
    }
}

struct RespData {
    status: u16,
    headers: HeaderMap,
    sample: Vec<u8>,
}

async fn read_sample_limited(resp: &mut Response, headers: &HeaderMap, limit: usize) -> Vec<u8> {
    let mut data: Vec<u8> = Vec::with_capacity(limit.min(65536));
    let mut failed = false;
    while data.len() < limit {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let need = limit - data.len();
                if chunk.len() > need {
                    data.extend_from_slice(&chunk[..need]);
                } else {
                    data.extend_from_slice(&chunk);
                }
            }
            Ok(None) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    if failed {
        return Vec::new();
    }
    let cl = safe_int_str(&hstr(headers, CONTENT_LENGTH), 0);
    if cl > 0 && cl <= DRAIN_LIMIT {
        let mut remaining = cl - data.len() as i64;
        while remaining > 0 {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let n = chunk.len() as i64;
                    if n > remaining {
                        break;
                    }
                    remaining -= n;
                }
                _ => break,
            }
        }
    }
    data
}

fn response_fp(status: u16, headers: &HeaderMap, sample: &[u8]) -> Fingerprint {
    make_fingerprint(
        status,
        &hstr(headers, CONTENT_TYPE),
        safe_int_str(&hstr(headers, CONTENT_LENGTH), -1),
        sample,
        &hstr(headers, LOCATION),
        &hstr(headers, ETAG),
        &hstr(headers, LAST_MODIFIED),
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CheckResult {
    Hit,
    Miss,
    Timeout,
    Canceled,
}

struct Config {
    threads: usize,
    connect_timeout: f64,
    read_timeout: f64,
    max_timeouts: usize,
    output_file: PathBuf,
    jsonl_file: Option<PathBuf>,
    reject_log: Option<PathBuf>,
    state_file: Option<PathBuf>,
    resume: bool,
    proxy: Option<String>,
    custom_dict: String,
    no_head: bool,
    strict: bool,
    retries: bool,
    delay: f64,
    site_workers: usize,
    quiet: bool,
}

struct SiteState {
    base_url: String,
    fingerprints: Vec<Fingerprint>,
    catchall: bool,
    skip_head: AtomicBool,
    head_misses: AtomicUsize,
    head_miss_limit: usize,
    candidates: Vec<String>,
    timeouts: AtomicUsize,
    canceled: AtomicBool,
    aborted: AtomicBool,
    control_cache: Mutex<HashMap<String, Option<Fingerprint>>>,
}

struct ResultWriter {
    output: File,
    jsonl: Option<File>,
    output_path: PathBuf,
}

impl ResultWriter {
    fn new(output_path: &Path, jsonl_path: Option<&Path>) -> Result<Self, std::io::Error> {
        let output = OpenOptions::new()
            .create(true)
            .append(true)
            .open(output_path)?;
        let jsonl = match jsonl_path {
            Some(p) => Some(OpenOptions::new().create(true).append(true).open(p)?),
            None => None,
        };
        Ok(ResultWriter {
            output,
            jsonl,
            output_path: output_path.to_path_buf(),
        })
    }

    fn write(&mut self, url: &str, size: i64, size_str: &str, note: &str, content_type: &str) {
        let line = format!("{} size:{}{}", url, size_str, nl());
        if let Err(exc) = self.output.write_all(line.as_bytes()) {
            write_stderr_line(&format!(
                "Failed to write result file {}: {}",
                self.output_path.display(),
                exc
            ));
        } else {
            let _ = self.output.flush();
        }
        if let Some(j) = self.jsonl.as_mut() {
            let json = format!(
                "{{\"url\": \"{}\", \"size\": {}, \"size_human\": \"{}\", \"verify\": \"{}\", \"content_type\": \"{}\"}}{}",
                json_escape(url),
                size,
                json_escape(size_str),
                json_escape(note),
                json_escape(content_type),
                nl()
            );
            if let Err(exc) = j.write_all(json.as_bytes()) {
                write_stderr_line(&format!("Failed to write jsonl file: {}", exc));
            } else {
                let _ = j.flush();
            }
        }
    }
}

struct OutputState {
    seen: HashSet<String>,
    writer: Option<ResultWriter>,
    hits: usize,
}

struct Scanner {
    config: Config,
    targets: Vec<String>,
    output_path: PathBuf,
    client: Client,
    output: Mutex<OutputState>,
    reject_handle: Mutex<Option<File>>,
    total_candidates: AtomicUsize,
    total_scanned: AtomicUsize,
    total_timeouts: AtomicUsize,
    accessible_sites: AtomicUsize,
    interrupted: AtomicBool,
    completed: Mutex<HashSet<String>>,
    state_lock: Mutex<()>,
}

impl Scanner {
    fn new(config: Config, targets: &[String]) -> Arc<Scanner> {
        let mut unique_targets: Vec<String> = Vec::new();
        let mut seen_targets: HashSet<String> = HashSet::new();
        for raw in targets {
            let base = normalize_base_url(raw);
            if !base.is_empty() && !seen_targets.contains(&base) {
                seen_targets.insert(base.clone());
                unique_targets.push(base);
            }
        }
        let output_path = config.output_file.clone();

        // Load existing results
        let mut seen: HashSet<String> = HashSet::new();
        if let Ok(bytes) = std::fs::read(&output_path) {
            let text = String::from_utf8_lossy(&bytes);
            for raw_line in text.lines() {
                let line = raw_line.trim();
                if line.is_empty() {
                    continue;
                }
                let url = match line.rsplit_once(" size:") {
                    Some((left, _)) => left.trim(),
                    None => line,
                };
                if !url.is_empty() {
                    seen.insert(url.to_string());
                }
            }
        }

        let mut completed: HashSet<String> = HashSet::new();
        if config.resume {
            if let Some(state_file) = &config.state_file {
                if state_file.exists() {
                    match std::fs::read(state_file) {
                        Ok(bytes) => {
                            let text = String::from_utf8_lossy(&bytes);
                            for line in text.lines() {
                                let v = line.trim();
                                if !v.is_empty() {
                                    completed.insert(v.to_string());
                                }
                            }
                        }
                        Err(exc) => {
                            write_stderr_line(&format!(
                                "Failed to read state file {}: {}",
                                state_file.display(),
                                exc
                            ));
                        }
                    }
                }
            }
        }

        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .connect_timeout(Duration::from_secs_f64(config.connect_timeout))
            .pool_max_idle_per_host(256);
        let proxy = config.proxy.clone().filter(|p| !p.is_empty());
        if let Some(p) = proxy {
            match reqwest::Proxy::all(&p) {
                Ok(px) => builder = builder.proxy(px),
                Err(exc) => {
                    write_stderr_line(&format!("[!] Invalid proxy {}: {}", p, exc));
                    builder = builder.no_proxy();
                }
            }
        } else {
            builder = builder.no_proxy();
        }
        let client = match builder.build() {
            Ok(c) => c,
            Err(_) => Client::new(),
        };

        Arc::new(Scanner {
            config,
            targets: unique_targets,
            output_path,
            client,
            output: Mutex::new(OutputState {
                seen,
                writer: None,
                hits: 0,
            }),
            reject_handle: Mutex::new(None),
            total_candidates: AtomicUsize::new(0),
            total_scanned: AtomicUsize::new(0),
            total_timeouts: AtomicUsize::new(0),
            accessible_sites: AtomicUsize::new(0),
            interrupted: AtomicBool::new(false),
            completed: Mutex::new(completed),
            state_lock: Mutex::new(()),
        })
    }

    async fn send_request(
        &self,
        method: Method,
        url_str: &str,
        with_range: bool,
    ) -> Result<Response, SendErr> {
        let url = reqwest::Url::parse(url_str).map_err(|e| SendErr::Url(e.to_string()))?;
        let attempts = if self.config.retries { 2 } else { 1 };
        let mut attempt = 0;
        loop {
            let req = self
                .client
                .request(method.clone(), url.clone())
                .headers(build_headers(with_range))
                .timeout(Duration::from_secs_f64(self.config.read_timeout));
            match req.send().await {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    let retryable = e.is_connect();
                    if retryable && attempt + 1 < attempts {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    return Err(SendErr::Req(e));
                }
            }
        }
    }

    async fn get_response(
        &self,
        url: &str,
        with_range: bool,
        limit: usize,
    ) -> Result<RespData, SendErr> {
        let mut resp = self.send_request(Method::GET, url, with_range).await?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let raw = read_sample_limited(&mut resp, &headers, limit).await;
        let enc = hstr(&headers, CONTENT_ENCODING);
        let sample = if !enc.is_empty() {
            decode_encoded_sample(&raw, &enc)
        } else {
            raw
        };
        Ok(RespData {
            status,
            headers,
            sample,
        })
    }

    fn fp_matches(
        &self,
        state: &SiteState,
        status: u16,
        headers: &HeaderMap,
        sample: &[u8],
    ) -> bool {
        let cl = safe_int_str(&hstr(headers, CONTENT_LENGTH), -1);
        let ct = hstr(headers, CONTENT_TYPE);
        let loc = hstr(headers, LOCATION);
        let et = hstr(headers, ETAG);
        let lm = hstr(headers, LAST_MODIFIED);
        state.fingerprints.iter().any(|fp| {
            fingerprint_matches(fp, status, &ct, cl, sample, &loc, &et, &lm)
        })
    }

    fn reject(&self, url: &str, reason: &str) -> CheckResult {
        let mut guard = self.reject_handle.lock().unwrap();
        if let Some(handle) = guard.as_mut() {
            let line = format!("{}\t{}{}", url, reason, nl());
            let _ = handle.write_all(line.as_bytes());
            let _ = handle.flush();
        }
        CheckResult::Miss
    }

    fn record_hit(&self, url: &str, size: i64, note: &str, content_type: &str) {
        let human = if size > 0 {
            human_size(size)
        } else {
            "unknown".to_string()
        };
        let mut out = self.output.lock().unwrap();
        if out.seen.contains(url) {
            return;
        }
        out.seen.insert(url.to_string());
        out.hits += 1;
        if !self.config.quiet {
            write_stdout_line(&format!("[+] {} size: {}", url, human));
        }
        if let Some(writer) = out.writer.as_mut() {
            writer.write(url, size, &human, note, content_type);
        }
    }

    fn note_head_miss(&self, state: &SiteState) {
        if !state.catchall || state.skip_head.load(Ordering::Relaxed) {
            return;
        }
        let count = state.head_misses.fetch_add(1, Ordering::Relaxed) + 1;
        if count >= state.head_miss_limit {
            state.skip_head.store(true, Ordering::Relaxed);
        }
    }

    async fn probe_base(&self, base: &str) -> ProbeResult {
        let mut fingerprints: Vec<Fingerprint> = Vec::new();
        let mut catchall = false;
        let mut responses = 0usize;
        let mut last_error: Option<&'static str> = None;
        let mut upgrade_to: Option<String> = None;
        let marker = random_hex(32);
        for ext in [".txt", ".zip", ".sql"] {
            let probe_url = format!("{}__sbfs_probe_{}{}", base, marker, ext);
            match self
                .get_response(&probe_url, true, SAMPLE_LIMIT)
                .await
            {
                Ok(resp) => {
                    let fp = response_fp(resp.status, &resp.headers, &resp.sample);
                    fingerprints.push(fp);
                    responses += 1;
                    let loc = hstr(&resp.headers, LOCATION);
                    if matches!(resp.status, 301 | 302 | 303 | 307 | 308)
                        && loc.trim().to_lowercase().starts_with("https://")
                        && base.starts_with("http://")
                        && upgrade_to.is_none()
                    {
                        upgrade_to = alt_scheme_base(base);
                    }
                    if resp.status == 200 || resp.status == 206 {
                        let ct = parse_content_type(&hstr(&resp.headers, CONTENT_TYPE));
                        let total = total_size_from_headers(&resp.headers);
                        let body_len = if total > 0 {
                            total
                        } else {
                            resp.sample.len() as i64
                        };
                        if body_len > 0 && !is_weak_content_type(&ct) {
                            catchall = true;
                        }
                    }
                }
                Err(e) => {
                    last_error = Some(err_kind(&e));
                }
            }
        }
        let mut unique: Vec<Fingerprint> = Vec::new();
        for fp in fingerprints {
            if !unique.contains(&fp) {
                unique.push(fp);
            }
        }
        ProbeResult {
            fingerprints: unique,
            catchall,
            responses,
            last_error,
            upgrade_to,
        }
    }

    async fn prepare_site(&self, base_url: &str) -> Option<Arc<SiteState>> {
        let mut candidates_bases: Vec<String> = vec![base_url.to_string()];
        let alt = alt_scheme_base(base_url);
        if let Some(a) = &alt {
            candidates_bases.push(a.clone());
        }
        let mut last_error = "unreachable".to_string();
        let mut tried: HashSet<String> = HashSet::new();
        while !candidates_bases.is_empty() {
            let base = candidates_bases.remove(0);
            if tried.contains(&base) {
                continue;
            }
            tried.insert(base.clone());
            let pr = self.probe_base(&base).await;
            if let Some(e) = pr.last_error {
                last_error = e.to_string();
            }
            if pr.responses > 0 {
                if let Some(upgrade) = pr.upgrade_to.clone() {
                    if !tried.contains(&upgrade) {
                        candidates_bases.insert(0, upgrade);
                        continue;
                    }
                }
                if self.config.resume && self.completed.lock().unwrap().contains(&base) {
                    write_stderr_line(&format!("[-] {} (resume_skipped)", base));
                    return None;
                }
                let candidates = generate_candidates(&base, &self.config.custom_dict);
                if candidates.is_empty() {
                    write_stderr_line(&format!("[-] {} (no_candidates)", base));
                    return None;
                }
                let state = Arc::new(SiteState {
                    base_url: base,
                    fingerprints: pr.fingerprints,
                    catchall: pr.catchall,
                    skip_head: AtomicBool::new(self.config.no_head),
                    head_misses: AtomicUsize::new(0),
                    head_miss_limit: HEAD_MISS_LIMIT,
                    candidates,
                    timeouts: AtomicUsize::new(0),
                    canceled: AtomicBool::new(false),
                    aborted: AtomicBool::new(false),
                    control_cache: Mutex::new(HashMap::new()),
                });
                self.accessible_sites.fetch_add(1, Ordering::Relaxed);
                self.total_candidates
                    .fetch_add(state.candidates.len(), Ordering::Relaxed);
                return Some(state);
            }
            if alt.is_some()
                && base == *base_url
                && !tried.contains(alt.as_ref().unwrap())
            {
                candidates_bases.push(alt.clone().unwrap());
            }
        }
        write_stderr_line(&format!("[-] {} ({})", base_url, last_error));
        None
    }

    async fn same_suffix_control(
        &self,
        state: &Arc<SiteState>,
        suffix: &str,
    ) -> Option<Fingerprint> {
        if suffix.is_empty() {
            return None;
        }
        {
            let cache = state.control_cache.lock().unwrap();
            if let Some(existing) = cache.get(suffix) {
                return existing.clone();
            }
        }
        let probe_url = format!(
            "{}__sbfs_ctl_{}{}",
            state.base_url,
            random_hex(32),
            suffix
        );
        let fp = match self.get_response(&probe_url, true, SAMPLE_LIMIT).await {
            Ok(resp) => Some(response_fp(resp.status, &resp.headers, &resp.sample)),
            Err(_) => None,
        };
        {
            let mut cache = state.control_cache.lock().unwrap();
            cache.insert(suffix.to_string(), fp.clone());
        }
        fp
    }

    fn is_catchall_control(
        &self,
        control: Option<&Fingerprint>,
        status: u16,
        headers: &HeaderMap,
        sample: &[u8],
    ) -> bool {
        let control = match control {
            Some(c) => c,
            None => return false,
        };
        if control.status != 200 && control.status != 206 {
            return false;
        }
        let cl = safe_int_str(&hstr(headers, CONTENT_LENGTH), -1);
        let ct_raw = hstr(headers, CONTENT_TYPE);
        if fingerprint_matches(
            control,
            status,
            &ct_raw,
            cl,
            sample,
            &hstr(headers, LOCATION),
            &hstr(headers, ETAG),
            &hstr(headers, LAST_MODIFIED),
        ) {
            return true;
        }
        let ct = parse_content_type(&ct_raw);
        let has_body = control.cl > 0 || !control.sample.is_empty();
        if control.ct == ct && has_body && !is_weak_content_type(&control.ct) {
            return true;
        }
        false
    }

    async fn verify_via_get(
        &self,
        state: &Arc<SiteState>,
        url: &str,
        suffix: &str,
        head_size: i64,
    ) -> CheckResult {
        let cfg = &self.config;
        let path = url_path(url);
        let limit = if SQL_TEXT_SUFFIXES.contains(&suffix) {
            SQL_SAMPLE_LIMIT
        } else {
            SAMPLE_LIMIT
        };
        let resp = match self.get_response(url, true, limit).await {
            Ok(r) => r,
            Err(e) => {
                if err_is_timeout(&e) {
                    return CheckResult::Timeout;
                }
                return CheckResult::Miss;
            }
        };
        let status = resp.status;
        let headers = &resp.headers;
        let sample = &resp.sample;

        if status == 404 || status == 410 {
            return self.reject(url, &format!("get_status_{}", status));
        }
        if is_probably_redirect_trap(status, &hstr(headers, LOCATION)) {
            return self.reject(url, "get_redirect_trap");
        }
        if status != 200 && status != 206 {
            return self.reject(url, &format!("get_status_{}", status));
        }

        let ct_header = hstr(headers, CONTENT_TYPE);
        let ct = parse_content_type(&ct_header);
        if is_weak_content_type(&ct) && !weak_type_allowed(&path, &ct) {
            return self.reject(url, &format!("get_weak_ctype:{}", ct));
        }

        if sample.is_empty() {
            return self.reject(url, "get_empty_body");
        }
        if self.fp_matches(state, status, headers, sample) {
            return self.reject(url, "get_fingerprint");
        }
        if looks_like_html(sample) && !is_html_backup_path(&path) {
            return self.reject(url, "get_html_body");
        }
        let has_magic = has_known_magic(&path, sample);
        if text_like(sample)
            && looks_like_error_page(sample)
            && !has_magic
            && !has_sql_signature(sample)
        {
            return self.reject(url, "get_error_page");
        }

        let total = total_size_from_headers(headers);
        let disposition = has_download_disposition(&hstr(headers, CONTENT_DISPOSITION));
        let (hit, note) = classify_body(
            &path,
            sample,
            &ct_header,
            disposition,
            total,
            cfg.strict,
            state.catchall,
        );
        if !hit {
            return self.reject(url, &format!("get_{}", note));
        }

        if HEURISTIC_NOTES.contains(&note) {
            if suffix.is_empty() {
                if state.catchall {
                    return self.reject(url, "catchall_same_suffix");
                }
            } else {
                let control = self.same_suffix_control(state, &suffix).await;
                if self.is_catchall_control(control.as_ref(), status, headers, sample) {
                    return self.reject(url, "catchall_same_suffix");
                }
            }
        }

        let size = if total > 0 {
            total
        } else if head_size > 0 {
            head_size
        } else {
            0
        };
        self.record_hit(url, size, note, &ct);
        CheckResult::Hit
    }

    async fn check_candidate(&self, state: &Arc<SiteState>, url: &str) -> CheckResult {
        if state.canceled.load(Ordering::Relaxed) {
            return CheckResult::Canceled;
        }
        if self.config.delay > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(self.config.delay)).await;
        }
        let path = url_path(url);
        let suffix = get_candidate_suffix(&path);

        if !state.skip_head.load(Ordering::Relaxed) {
            match self.send_request(Method::HEAD, url, false).await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let hdr = resp.headers().clone();
                    drop(resp);
                    if status == 404 || status == 410 {
                        return self.reject(url, &format!("head_status_{}", status));
                    }
                    if self.fp_matches(state, status, &hdr, &[]) {
                        return self.reject(url, "head_fingerprint");
                    }
                    if is_probably_redirect_trap(status, &hstr(&hdr, LOCATION)) {
                        return self.reject(url, "head_redirect_trap");
                    }
                    let ct = parse_content_type(&hstr(&hdr, CONTENT_TYPE));
                    let length = safe_int_str(&hstr(&hdr, CONTENT_LENGTH), 0);
                    let weak = is_weak_content_type(&ct);
                    if status == 200 || status == 206 {
                        if weak && is_magic_suffix(&suffix) && length > 0 {
                            if self.config.strict {
                                return self
                                    .reject(url, &format!("head_weak_ctype:{}", ct));
                            }
                            return self.verify_via_get(state, url, &suffix, length).await;
                        }
                        self.note_head_miss(state);
                        return self.verify_via_get(state, url, &suffix, length).await;
                    }
                    if matches!(status, 301 | 302 | 303 | 307 | 308 | 403 | 405 | 501)
                        || length == 0
                    {
                        return self.verify_via_get(state, url, &suffix, length).await;
                    }
                    return self.reject(url, &format!("head_status_{}", status));
                }
                Err(e) => {
                    if err_is_timeout(&e) {
                        return CheckResult::Timeout;
                    }
                    // Non-timeout connection/request errors fall through to GET.
                }
            }
        }
        self.verify_via_get(state, url, &suffix, 0).await
    }

    fn mark_done(&self, base_url: &str) {
        let state_file = match &self.config.state_file {
            Some(p) => p.clone(),
            None => return,
        };
        let _guard = self.state_lock.lock().unwrap();
        if let Some(parent) = state_file.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&state_file)
        {
            Ok(mut f) => {
                let line = format!("{}{}", base_url, nl());
                if f.write_all(line.as_bytes()).is_err() {
                    write_stderr_line(&format!(
                        "Failed to write state file {}: write error",
                        state_file.display()
                    ));
                } else {
                    let _ = f.flush();
                }
            }
            Err(exc) => {
                write_stderr_line(&format!(
                    "Failed to write state file {}: {}",
                    state_file.display(),
                    exc
                ));
            }
        }
    }
}

struct ProbeResult {
    fingerprints: Vec<Fingerprint>,
    catchall: bool,
    responses: usize,
    last_error: Option<&'static str>,
    upgrade_to: Option<String>,
}

struct Scheduler {
    states: Vec<Arc<SiteState>>,
    positions: Vec<usize>,
    active: VecDeque<usize>,
}

impl Scheduler {
    fn new(states: &[Arc<SiteState>]) -> Scheduler {
        let mut active = VecDeque::new();
        for i in 0..states.len() {
            active.push_back(i);
        }
        Scheduler {
            states: states.to_vec(),
            positions: vec![0; states.len()],
            active,
        }
    }

    fn next(&mut self) -> Option<(Arc<SiteState>, String)> {
        while let Some(idx) = self.active.pop_front() {
            let state = &self.states[idx];
            if state.canceled.load(Ordering::Relaxed) {
                continue;
            }
            let pos = self.positions[idx];
            if pos >= state.candidates.len() {
                continue;
            }
            self.positions[idx] = pos + 1;
            let url = state.candidates[pos].clone();
            let state_clone = state.clone();
            self.active.push_back(idx);
            return Some((state_clone, url));
        }
        None
    }
}

async fn scan_batch(scanner: Arc<Scanner>, states: Vec<Arc<SiteState>>) {
    if states.is_empty() {
        return;
    }
    let remaining: usize = states.iter().map(|s| s.candidates.len()).sum();
    if remaining == 0 {
        return;
    }
    let scheduler = Arc::new(Mutex::new(Scheduler::new(&states)));
    let worker_count = scanner.config.threads.min(remaining).max(1);
    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let scanner = scanner.clone();
        let scheduler = scheduler.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if scanner.interrupted.load(Ordering::Relaxed) {
                    break;
                }
                let task = {
                    let mut sched = scheduler.lock().unwrap();
                    sched.next()
                };
                let (state, url) = match task {
                    Some(t) => t,
                    None => break,
                };
                let result = scanner.check_candidate(&state, &url).await;
                match result {
                    CheckResult::Canceled => {}
                    CheckResult::Timeout => {
                        scanner.total_scanned.fetch_add(1, Ordering::Relaxed);
                        scanner.total_timeouts.fetch_add(1, Ordering::Relaxed);
                        let count = state.timeouts.fetch_add(1, Ordering::Relaxed) + 1;
                        let exceeded = count > scanner.config.max_timeouts;
                        if exceeded && !state.canceled.swap(true, Ordering::Relaxed) {
                            state.aborted.store(true, Ordering::Relaxed);
                        }
                        if exceeded {
                            write_stderr_line(&format!(
                                "[-] {} (too_many_timeouts)",
                                state.base_url
                            ));
                        }
                    }
                    CheckResult::Hit | CheckResult::Miss => {
                        scanner.total_scanned.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
}

async fn run_scanner(scanner: Arc<Scanner>) {
    let started = Instant::now();

    if let Some(parent) = scanner.output_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let _ = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&scanner.output_path);
    if let Some(jsonl) = &scanner.config.jsonl_file {
        if let Some(parent) = jsonl.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
    }
    if let Some(reject_log) = &scanner.config.reject_log {
        let parent_ok = match reject_log.parent() {
            Some(p) if !p.as_os_str().is_empty() => std::fs::create_dir_all(p).is_ok(),
            _ => true,
        };
        if parent_ok {
            match OpenOptions::new()
                .create(true)
                .append(true)
                .open(reject_log)
            {
                Ok(f) => {
                    *scanner.reject_handle.lock().unwrap() = Some(f);
                }
                Err(exc) => {
                    write_stderr_line(&format!(
                        "Cannot open reject log {}: {}",
                        reject_log.display(),
                        exc
                    ));
                }
            }
        } else {
            write_stderr_line(&format!(
                "Cannot open reject log {}: parent directory error",
                reject_log.display()
            ));
        }
    }
    match ResultWriter::new(
        &scanner.output_path,
        scanner.config.jsonl_file.as_deref(),
    ) {
        Ok(writer) => {
            scanner.output.lock().unwrap().writer = Some(writer);
        }
        Err(exc) => {
            write_stderr_line(&format!(
                "[!] Failed to open output file {}: {}",
                scanner.output_path.display(),
                exc
            ));
            return;
        }
    }

    if scanner.targets.is_empty() {
        write_stderr_line("[!] No targets provided");
        return;
    }

    let watcher_scanner = scanner.clone();
    let watcher = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            watcher_scanner.interrupted.store(true, Ordering::SeqCst);
        }
    });

    let mut todo: Vec<String> = Vec::new();
    {
        let completed = scanner.completed.lock().unwrap();
        for base in &scanner.targets {
            if scanner.config.resume && completed.contains(base) {
                write_stderr_line(&format!("[-] {} (resume_skipped)", base));
                continue;
            }
            todo.push(base.clone());
        }
    }

    let batch_size = scanner.config.site_workers.max(1);
    let mut start = 0usize;
    while start < todo.len() {
        if scanner.interrupted.load(Ordering::Relaxed) {
            break;
        }
        let end = (start + batch_size).min(todo.len());
        let batch: Vec<String> = todo[start..end].to_vec();

        let futures: Vec<_> = batch
            .iter()
            .map(|base| {
                let sc = scanner.clone();
                let b = base.clone();
                async move { sc.prepare_site(&b).await }
            })
            .collect();
        let results = join_all(futures).await;
        let mut states: Vec<Arc<SiteState>> = Vec::new();
        for r in results {
            if let Some(st) = r {
                states.push(st);
            }
        }

        if !states.is_empty() && !scanner.interrupted.load(Ordering::Relaxed) {
            scan_batch(scanner.clone(), states.clone()).await;
        }
        if !scanner.interrupted.load(Ordering::Relaxed) {
            for state in &states {
                if !state.aborted.load(Ordering::Relaxed) {
                    let mut completed = scanner.completed.lock().unwrap();
                    if !completed.contains(&state.base_url) {
                        completed.insert(state.base_url.clone());
                        drop(completed);
                        scanner.mark_done(&state.base_url);
                    }
                }
            }
        }
        start = end;
    }

    watcher.abort();

    if !scanner.config.quiet {
        let elapsed = (started.elapsed().as_secs_f64()).max(1e-6);
        let scanned = scanner.total_scanned.load(Ordering::Relaxed);
        let rate = (scanned as f64) / elapsed;
        let hits = scanner.output.lock().unwrap().hits;
        let interrupted = if scanner.interrupted.load(Ordering::Relaxed) {
            " | INTERRUPTED"
        } else {
            ""
        };
        write_stdout_line(&format!(
            "[*] Done | sites: {}/{} | candidates: {} | scanned: {} | hits: {} | timeouts: {} | rate: {:.1} req/s | {:.1}s{}",
            scanner.accessible_sites.load(Ordering::Relaxed),
            scanner.targets.len(),
            scanner.total_candidates.load(Ordering::Relaxed),
            scanned,
            hits,
            scanner.total_timeouts.load(Ordering::Relaxed),
            rate,
            elapsed,
            interrupted
        ));
    }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const HELP_TEXT: &str = "usage: SuperBakFileScan [-h] [-u URL] [-f URL_FILE] [-t THREADS]
                        [-d DICT_FILE] [-o OUTPUT_FILE] [-p PROXY]
                        [--connect-timeout CONNECT_TIMEOUT]
                        [--read-timeout READ_TIMEOUT]
                        [--max-timeouts MAX_TIMEOUTS] [--head-first]
                        [--no-head] [--delay DELAY]
                        [--site-workers SITE_WORKERS] [--resume] [--loose]
                        [--reject-log REJECT_LOG] [--jsonl JSONL] [--no-retry]
                        [--list-candidates] [-q] [--version]

High-concurrency website backup file scanner (Python / Go / Rust parity
implementation)

options:
  -h, --help            show this help message and exit
  -u, --url URL         Single target URL
  -f, --url-file URL_FILE
                        Target URL list file (one per line)
  -t, --thread THREADS  Max concurrent requests (default: 250)
  -d, --dict-file DICT_FILE
                        Custom dictionary file: prefixes or explicit relative
                        paths per line
  -o, --output-file OUTPUT_FILE
                        Result file (default: result.txt)
  -p, --proxy PROXY     HTTP/SOCKS proxy, e.g. http://127.0.0.1:8080 or
                        socks5h://127.0.0.1:1080
  --connect-timeout CONNECT_TIMEOUT
                        Connect timeout seconds (default: 3)
  --read-timeout READ_TIMEOUT
                        Response/read timeout seconds (default: 10)
  --max-timeouts MAX_TIMEOUTS
                        Skip a site after this many candidate timeouts
                        (default: 10)
  --head-first          Compatibility alias; HEAD pre-check is enabled by
                        default
  --no-head             Skip HEAD pre-check and probe with GET Range directly
  --delay DELAY         Delay in seconds before each candidate request
                        (default: 0)
  --site-workers SITE_WORKERS
                        Number of sites scanned concurrently (default: 32)
  --resume              Skip targets already completed in <output>.state
  --loose               Loosen verification (more hits, more false positives)
  --reject-log REJECT_LOG
                        Write every rejected candidate with reason to this
                        file
  --jsonl JSONL         Also write hits as JSON lines to this file
  --no-retry            Disable the single connect-level retry
  --list-candidates     Print generated candidate URLs and exit
  -q, --quiet           Suppress hit lines and the summary
  --version             show program's version number and exit
";

fn usage_text() -> &'static str {
    match HELP_TEXT.find("\n\n") {
        Some(i) => &HELP_TEXT[..i],
        None => HELP_TEXT,
    }
}

struct Cli {
    url: Option<String>,
    url_file: Option<String>,
    threads: i64,
    dict_file: Option<String>,
    output_file: String,
    proxy: Option<String>,
    connect_timeout: f64,
    read_timeout: f64,
    max_timeouts: i64,
    head_first: bool,
    no_head: bool,
    delay: f64,
    site_workers: i64,
    resume: bool,
    strict: bool,
    reject_log: Option<String>,
    jsonl: Option<String>,
    retries: bool,
    list_candidates: bool,
    quiet: bool,
}

impl Default for Cli {
    fn default() -> Self {
        Cli {
            url: None,
            url_file: None,
            threads: 250,
            dict_file: None,
            output_file: "result.txt".to_string(),
            proxy: None,
            connect_timeout: 3.0,
            read_timeout: 10.0,
            max_timeouts: 10,
            head_first: false,
            no_head: false,
            delay: 0.0,
            site_workers: DEFAULT_SITE_WORKERS,
            resume: false,
            strict: true,
            reject_log: None,
            jsonl: None,
            retries: true,
            list_candidates: false,
            quiet: false,
        }
    }
}

enum ArgExit {
    Help,
    Version,
    Error(String),
}

fn value_opt_display(name: &str) -> &'static str {
    match name {
        "url" => "-u/--url",
        "url-file" => "-f/--url-file",
        "thread" => "-t/--thread",
        "dict-file" => "-d/--dict-file",
        "output-file" => "-o/--output-file",
        "proxy" => "-p/--proxy",
        "connect-timeout" => "--connect-timeout",
        "read-timeout" => "--read-timeout",
        "max-timeouts" => "--max-timeouts",
        "delay" => "--delay",
        "site-workers" => "--site-workers",
        "reject-log" => "--reject-log",
        "jsonl" => "--jsonl",
        _ => "",
    }
}

fn short_to_long(c: char) -> Option<&'static str> {
    match c {
        'u' => Some("url"),
        'f' => Some("url-file"),
        't' => Some("thread"),
        'd' => Some("dict-file"),
        'o' => Some("output-file"),
        'p' => Some("proxy"),
        _ => None,
    }
}

fn parse_args(args: &[String]) -> Result<Cli, ArgExit> {
    let mut cli = Cli::default();
    let mut extras: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut end_opts = false;

    let parse_value = |name: &str, value: &str, cli: &mut Cli| -> Result<(), String> {
        match name {
            "url" => cli.url = Some(value.to_string()),
            "url-file" => cli.url_file = Some(value.to_string()),
            "thread" => {
                cli.threads = py_int(value).ok_or_else(|| {
                    format!(
                        "argument {}: invalid int value: '{}'",
                        value_opt_display(name),
                        value
                    )
                })?;
            }
            "dict-file" => cli.dict_file = Some(value.to_string()),
            "output-file" => cli.output_file = value.to_string(),
            "proxy" => cli.proxy = Some(value.to_string()),
            "connect-timeout" => {
                cli.connect_timeout = py_float(value).ok_or_else(|| {
                    format!(
                        "argument {}: invalid float value: '{}'",
                        value_opt_display(name),
                        value
                    )
                })?;
            }
            "read-timeout" => {
                cli.read_timeout = py_float(value).ok_or_else(|| {
                    format!(
                        "argument {}: invalid float value: '{}'",
                        value_opt_display(name),
                        value
                    )
                })?;
            }
            "max-timeouts" => {
                cli.max_timeouts = py_int(value).ok_or_else(|| {
                    format!(
                        "argument {}: invalid int value: '{}'",
                        value_opt_display(name),
                        value
                    )
                })?;
            }
            "delay" => {
                cli.delay = py_float(value).ok_or_else(|| {
                    format!(
                        "argument {}: invalid float value: '{}'",
                        value_opt_display(name),
                        value
                    )
                })?;
            }
            "site-workers" => {
                cli.site_workers = py_int(value).ok_or_else(|| {
                    format!(
                        "argument {}: invalid int value: '{}'",
                        value_opt_display(name),
                        value
                    )
                })?;
            }
            "reject-log" => cli.reject_log = Some(value.to_string()),
            "jsonl" => cli.jsonl = Some(value.to_string()),
            _ => {}
        }
        Ok(())
    };

    let is_flag = |name: &str| -> bool {
        matches!(
            name,
            "head-first"
                | "no-head"
                | "resume"
                | "loose"
                | "no-retry"
                | "list-candidates"
                | "quiet"
                | "help"
                | "version"
        )
    };

    while i < args.len() {
        let tok = args[i].clone();
        if end_opts {
            extras.push(tok);
            i += 1;
            continue;
        }
        if tok == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if tok == "-h" || tok == "--help" {
            return Err(ArgExit::Help);
        }
        if tok == "--version" {
            return Err(ArgExit::Version);
        }
        if tok.starts_with("--") {
            let body = &tok[2..];
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            if is_flag(name) {
                if let Some(v) = inline {
                    return Err(ArgExit::Error(format!(
                        "argument --{}: ignored explicit argument '{}'",
                        name, v
                    )));
                }
                match name {
                    "head-first" => cli.head_first = true,
                    "no-head" => cli.no_head = true,
                    "resume" => cli.resume = true,
                    "loose" => cli.strict = false,
                    "no-retry" => cli.retries = false,
                    "list-candidates" => cli.list_candidates = true,
                    "quiet" => cli.quiet = true,
                    _ => {}
                }
                i += 1;
                continue;
            }
            if value_opt_display(name).is_empty() {
                extras.push(tok);
                i += 1;
                continue;
            }
            let value = if let Some(v) = inline {
                i += 1;
                v
            } else {
                let next = match args.get(i + 1) {
                    Some(n) => n.clone(),
                    None => {
                        return Err(ArgExit::Error(format!(
                            "argument {}: expected one argument",
                            value_opt_display(name)
                        )))
                    }
                };
                let looks_negative_number = next.starts_with('-')
                    && next.len() > 1
                    && next[1..].parse::<f64>().is_ok();
                if next.starts_with('-') && next != "-" && !looks_negative_number {
                    return Err(ArgExit::Error(format!(
                        "argument {}: expected one argument",
                        value_opt_display(name)
                    )));
                }
                i += 2;
                next
            };
            if let Err(msg) = parse_value(name, &value, &mut cli) {
                return Err(ArgExit::Error(msg));
            }
            continue;
        }
        if tok.starts_with('-') && tok.len() > 1 {
            let chars: Vec<char> = tok[1..].chars().collect();
            let c = chars[0];
            if c == 'q' {
                if chars.len() > 1 {
                    return Err(ArgExit::Error(format!(
                        "argument -q/--quiet: ignored explicit argument '{}'",
                        tok[2..].to_string()
                    )));
                }
                cli.quiet = true;
                i += 1;
                continue;
            }
            if let Some(name) = short_to_long(c) {
                let attached: String = chars[1..].iter().collect();
                let value = if !attached.is_empty() {
                    i += 1;
                    attached
                } else {
                    let next = match args.get(i + 1) {
                        Some(n) => n.clone(),
                        None => {
                            return Err(ArgExit::Error(format!(
                                "argument {}: expected one argument",
                                value_opt_display(name)
                            )))
                        }
                    };
                    let looks_negative_number = next.starts_with('-')
                        && next.len() > 1
                        && next[1..].parse::<f64>().is_ok();
                    if next.starts_with('-') && next != "-" && !looks_negative_number {
                        return Err(ArgExit::Error(format!(
                            "argument {}: expected one argument",
                            value_opt_display(name)
                        )));
                    }
                    i += 2;
                    next
                };
                if let Err(msg) = parse_value(name, &value, &mut cli) {
                    return Err(ArgExit::Error(msg));
                }
                continue;
            }
            extras.push(tok);
            i += 1;
            continue;
        }
        extras.push(tok);
        i += 1;
    }
    if !extras.is_empty() {
        return Err(ArgExit::Error(format!(
            "unrecognized arguments: {}",
            extras.join(" ")
        )));
    }
    Ok(cli)
}

fn read_text_sig(path: &str) -> Result<String, std::io::Error> {
    let bytes = std::fs::read(path)?;
    let bytes = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &bytes[3..]
    } else {
        &bytes[..]
    };
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn py_os_error(exc: &std::io::Error, path: &str) -> String {
    match exc.kind() {
        std::io::ErrorKind::NotFound => {
            format!("[Errno 2] No such file or directory: '{}'", path)
        }
        std::io::ErrorKind::PermissionDenied => {
            format!("[Errno 13] Permission denied: '{}'", path)
        }
        _ => format!("{}", exc),
    }
}

fn load_targets(url: &Option<String>, url_file: &Option<String>) -> Result<Vec<String>, std::io::Error> {
    let mut targets: Vec<String> = Vec::new();
    if let Some(u) = url {
        if !u.is_empty() {
            targets.push(u.clone());
        }
    }
    if let Some(file) = url_file {
        if !file.is_empty() {
            let text = read_text_sig(file)?;
            for line in text.lines() {
                let v = line.trim();
                if v.is_empty() || v.starts_with('#') {
                    continue;
                }
                targets.push(v.to_string());
            }
        }
    }
    Ok(targets)
}

async fn real_main() -> i32 {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(ArgExit::Help) => {
            let mut out = std::io::stdout().lock();
            let text = HELP_TEXT.replace('\n', nl());
            let _ = out.write_all(text.as_bytes());
            let _ = out.flush();
            return 0;
        }
        Err(ArgExit::Version) => {
            write_stdout_line(VERSION);
            return 0;
        }
        Err(ArgExit::Error(msg)) => {
            write_stderr_line(&usage_text().replace('\n', nl()));
            write_stderr_line(&format!("SuperBakFileScan: error: {}", msg));
            return 2;
        }
    };

    let mut custom_dict = String::new();
    if let Some(dict_file) = &args.dict_file {
        if !dict_file.is_empty() {
            match read_text_sig(dict_file) {
                Ok(text) => custom_dict = text,
                Err(exc) => {
                    write_stderr_line(&format!(
                        "[!] Failed to read dictionary file: {}",
                        py_os_error(&exc, dict_file)
                    ));
                    return 1;
                }
            }
        }
    }

    let targets = match load_targets(&args.url, &args.url_file) {
        Ok(t) => t,
        Err(exc) => {
            let path = args.url_file.clone().unwrap_or_default();
            write_stderr_line(&format!(
                "[!] Failed to read target file: {}",
                py_os_error(&exc, &path)
            ));
            return 1;
        }
    };

    if args.list_candidates {
        let mut out = std::io::stdout().lock();
        for target in &targets {
            for url in generate_candidates(target, &custom_dict) {
                let _ = out.write_all(url.as_bytes());
                let _ = out.write_all(nl().as_bytes());
            }
        }
        let _ = out.flush();
        return 0;
    }

    if targets.is_empty() {
        write_stderr_line("[!] No targets provided: use -u URL or -f URL_FILE");
        return 1;
    }

    let threads = args.threads.max(1) as usize;
    let max_timeouts = args.max_timeouts.max(1) as usize;
    let site_workers = args.site_workers.max(1) as usize;
    let connect_timeout = if args.connect_timeout <= 0.0 {
        1.0
    } else {
        args.connect_timeout
    };
    let read_timeout = if args.read_timeout <= 0.0 {
        1.0
    } else {
        args.read_timeout
    };
    let delay = if args.delay < 0.0 { 0.0 } else { args.delay };

    let output_path = PathBuf::from(&args.output_file);
    let mut state_os = output_path.as_os_str().to_os_string();
    state_os.push(".state");
    let state_path = PathBuf::from(state_os);
    let jsonl_file = args
        .jsonl
        .clone()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let reject_log = args
        .reject_log
        .clone()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let config = Config {
        threads,
        connect_timeout,
        read_timeout,
        max_timeouts,
        output_file: output_path,
        jsonl_file,
        reject_log,
        state_file: Some(state_path),
        resume: args.resume,
        proxy: args.proxy.clone(),
        custom_dict,
        no_head: args.no_head,
        strict: args.strict,
        retries: args.retries,
        delay,
        site_workers,
        quiet: args.quiet,
    };
    let scanner = Scanner::new(config, &targets);
    run_scanner(scanner).await;
    0
}

#[tokio::main]
async fn main() {
    let code = real_main().await;
    std::process::exit(code);
}
