package main

import (
	"regexp"
	"sort"
	"strings"
)

var defaultPrefixes = buildDefaultPrefixes()

func buildDefaultPrefixes() []string {
	raw := []string{
		// Original ihoneyBakFileScan dictionary
		"1", "127.0.0.1", "2010", "2011", "2012", "2013", "2014", "2015", "2016",
		"2017", "2018", "2019", "2020", "2021", "2022", "2023", "2024", "2025",
		"2026", "admin", "archive", "asp", "aspx", "auth", "back", "backup",
		"backups", "bak", "bbs", "bin", "clients", "code", "com", "customers",
		"dat", "data", "database", "db", "dump", "engine", "error_log", "files",
		"forum", "home", "html", "index", "joomla", "js", "jsp", "local",
		"localhost", "master", "media", "members", "my", "mysql", "new", "old",
		"orders", "php", "sales", "site", "sql", "store", "tar", "test", "user",
		"users", "vb", "web", "website", "wordpress", "wp", "www", "wwwroot",
		"root", "log",
		// Gap-fill additions (common backup names / deployment directories / CN)
		"app", "application", "assets", "backup1", "bak1", "build", "db1", "demo",
		"dist", "full", "htdocs", "latest", "prod", "production", "public_html",
		"release", "site1", "source", "sql1", "src", "static", "test1", "test2",
		"upload", "uploads", "web1", "webroot", "www1", "数据库备份", "网站备份",
	}
	return dedupeStrings(raw)
}

var highPriorityPrefixes = map[string]bool{}

func init() {
	for _, p := range []string{
		"www", "web", "backup", "bak", "db", "data", "sql", "database", "dump",
		"admin", "wwwroot", "root", "test", "index", "home", "site", "html",
		"htdocs", "public_html", "webroot", "app", "application", "src", "source",
		"dist", "build", "release", "latest", "full", "2024", "2025", "2026",
	} {
		highPriorityPrefixes[p] = true
	}
}

var coreSuffixes = []string{
	// Original 29 suffixes
	".7z", ".backup", ".bak", ".bak.sql", ".bz2", ".db", ".dmp", ".dump",
	".dump.sql", ".gz", ".jar", ".rar", ".sql", ".sql.bak", ".sql.gz",
	".sqlite", ".sqlite3", ".tar", ".tar.bz2", ".tar.gz", ".tar.tgz",
	".tar.xz", ".tbz", ".tbz2", ".tgz", ".txz", ".war", ".xz", ".zip",
	// Gap-fill suffixes
	".accdb", ".bak.zip", ".ear", ".lz4", ".lzma", ".mdb", ".old",
	".old.zip", ".orig", ".phar", ".save", ".sql.7z", ".sql.bz2",
	".sql.old", ".sql.rar", ".sql.tar.gz", ".sql.xz", ".sql.zip",
	".tar.zst", ".wpress", ".zip.bak", ".zst",
}

var suffixFormatSorted = func() []string {
	out := append([]string(nil), coreSuffixes...)
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}()

var explicitRules = buildExplicitRules()

func buildExplicitRules() []string {
	var rules []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			rules = append(rules, s)
		}
	}
	addAll := func(items []string) {
		for _, s := range items {
			add(s)
		}
	}
	expand := func(names, exts []string) []string {
		var out []string
		for _, n := range names {
			for _, e := range exts {
				out = append(out, n+e)
			}
		}
		return out
	}

	// WEB-INF (Java/Servlet/Tomcat) - uppercase is the canonical directory name.
	webInfExts := []string{
		".zip", ".rar", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz",
		".tar.zst", ".7z", ".war", ".jar", ".ear", ".bak", ".backup", ".old",
		".orig", ".save", ".sql", ".sql.gz", ".sql.zip", ".db", ".zip.bak",
		".bak.zip", "~",
	}
	addAll(expand([]string{"WEB-INF", "web-inf"}, webInfExts))
	add("WEB-INF/classes.zip")
	add("WEB-INF/lib.zip")
	addAll(expand([]string{"WEB-INF/web.xml"}, []string{
		"", ".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".zip",
		".tar.gz", ".bak.zip",
	}))
	addAll(expand([]string{
		"WEB-INF/classes/application.properties", "WEB-INF/classes/application.yml",
		"WEB-INF/classes/application.yaml", "WEB-INF/classes/config.properties",
		"WEB-INF/classes/database.properties", "WEB-INF/classes/jdbc.properties",
		"WEB-INF/classes/log4j.properties",
	}, []string{".bak", ".old", ".orig", ".save", "~", ".swp", ".zip"}))

	// Tomcat / app root archives
	addAll(expand([]string{"ROOT"}, []string{
		".zip", ".rar", ".7z", ".tar", ".tar.gz", ".war", ".ear", ".jar",
		".bak", ".backup", ".old", ".sql", ".sql.gz", ".zip.bak",
	}))

	// Multi-word archive/database names
	addAll([]string{
		"www_backup.zip", "www_backup.tar.gz", "www_backup.rar", "www-backup.zip",
		"site_backup.zip", "site_backup.tar.gz", "site_backup.sql",
		"site-backup.zip", "web_backup.zip", "web_backup.sql", "web-backup.zip",
		"db_backup.sql", "db_backup.sql.gz", "db_backup.zip", "db-backup.sql",
		"database_backup.sql", "database_backup.sql.gz", "database_backup.zip",
		"database-backup.sql", "mysql_backup.sql", "full_backup.zip",
		"full_backup.sql", "backup_www.zip", "backup_site.zip", "backup_db.sql",
		"backup_database.sql", "backup_wwwroot.zip", "backup_web.zip",
	})

	// Web.config / PHP app config backups
	addAll(expand([]string{"web.config"}, []string{".bak", ".old", ".orig", ".save", "~", ".swp", ".swo"}))
	addAll(expand([]string{"config.php"}, []string{".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".txt", ".zip"}))
	addAll(expand([]string{"wp-config.php"}, []string{".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".txt", ".zip"}))
	addAll(expand([]string{"wp-config"}, []string{".bak", ".old", ".zip"}))
	addAll(expand([]string{"configuration.php"}, []string{".bak", ".old", ".orig", ".save", "~", ".txt"}))
	addAll(expand([]string{"settings.php"}, []string{".bak", ".old", ".orig", ".save", "~", ".txt"}))
	addAll(expand([]string{"config.inc.php"}, []string{".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".txt"}))
	addAll(expand([]string{"database.php"}, []string{".bak", ".old", "~", ".save"}))
	addAll(expand([]string{"db.php"}, []string{".bak", ".old", "~", ".save"}))
	addAll([]string{"conn.php.bak", "connect.php.bak", "connection.php.bak", "config.inc.bak"})

	// Generic config file backups
	addAll(expand([]string{
		"config.yml", "config.yaml", "config.json", "config.ini", "config.xml",
		"config.conf", "config.properties", "config.txt",
		"application.properties", "application.yml", "application.yaml",
		"bootstrap.properties", "bootstrap.yml", "settings.py",
		"settings.json", "database.yml", "db.yml", "database.json",
	}, []string{".bak", ".old"}))
	add("database.yml")
	addAll([]string{
		"composer.json.bak", "composer.lock.bak", "package.json.bak",
		"package-lock.json.bak", "Dockerfile.bak", "Dockerfile.old",
		"docker-compose.yml.bak",
	})

	// Environment / server config backups
	addAll([]string{
		".env", ".env.local", ".env.production", ".env.development", ".env.dev",
		".env.test", ".env.dist",
	})
	addAll(expand([]string{".env"}, []string{".bak", ".old", ".orig", ".save", ".backup", ".swp", "~", ".zip", ".tar.gz", ".txt"}))
	addAll([]string{"env.bak", "env.old", "env.zip", "env.txt"})
	addAll(expand([]string{".htaccess"}, []string{".bak", ".old", "~", ".save"}))
	addAll([]string{"htaccess.bak", ".htpasswd.bak"})
	addAll(expand([]string{"nginx.conf"}, []string{".bak", ".old", "~", ".save"}))
	addAll([]string{"httpd.conf.bak", "apache2.conf.bak"})
	addAll(expand([]string{"php.ini"}, []string{".bak", ".old", "~", ".save"}))
	addAll([]string{"my.cnf.bak", "my.ini.bak"})

	// Entry-point source backups
	addAll(expand([]string{"index.php"}, []string{".bak", ".old", ".orig", ".save", "~", ".swp", ".swo", ".txt", ".zip", ".bak.zip"}))
	addAll(expand([]string{"index.html"}, []string{".bak", ".old", ".orig", ".save", "~", ".swp", ".zip"}))
	addAll(expand([]string{"index.htm"}, []string{".bak", ".old", "~"}))
	addAll([]string{
		"index.asp.bak", "index.asp.old", "index.aspx.bak", "index.aspx.old",
		"index.jsp.bak", "index.jsp.old", "default.asp.bak", "default.aspx.bak",
		"default.aspx.old", "default.html.bak", "login.aspx.bak",
		"admin.aspx.bak", "home.aspx.bak",
	})
	return rules
}

var pathRules = []string{
	"backup/backup.zip", "backup/backup.sql", "backup/backup.sql.gz",
	"backup/backup.tar.gz", "backup/backup.rar", "backup/db.sql",
	"backup/database.sql", "backup/site.zip", "backup/www.zip",
	"backup/web.zip", "backup/dump.sql", "backup/index.zip", "backup/1.zip",
	"backup/2024.zip", "backup/2025.zip", "backup/2026.zip",
	"backup/2024.sql", "backup/2025.sql", "backup/2026.sql",
	"backup/www.tar.gz", "backup/site.tar.gz", "backup/web.tar.gz",
	"backup/db.sql.gz", "backup/database.sql.gz",
	"bak/backup.zip", "bak/backup.sql", "bak/site.zip", "bak/www.zip",
	"bak/db.sql", "bak/database.sql",
	"db/backup.sql", "db/database.sql", "db/db.sql", "db/dump.sql",
	"db/backup.zip", "db/site.zip",
	"sql/backup.sql", "sql/database.sql", "sql/db.sql", "sql/dump.sql",
	"sql/site.sql", "sql/www.sql",
	"dump/backup.sql", "dump/database.sql", "dump/dump.sql", "dump/db.sql",
	"dump/site.zip",
	"data/backup.zip", "data/backup.sql", "data/db.sql", "data/database.sql",
	"temp/temp.zip", "temp/backup.zip", "tmp/backup.zip", "tmp/temp.zip",
	"old/backup.zip", "old/site.zip", "old/www.zip", "old/backup.sql",
	"new/site.zip", "new/backup.zip",
	"upload/backup.zip", "uploads/backup.zip", "files/backup.zip",
	"site/backup.zip", "www/backup.zip", "web/backup.zip",
}

// ---------------------------------------------------------------------------
// URL helpers (mirroring Python urllib.parse behaviour used by the scanner)
// ---------------------------------------------------------------------------

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func isAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isAlphaNum(b byte) bool {
	return isAlpha(b) || (b >= '0' && b <= '9')
}

func validScheme(s string) bool {
	if s == "" || !isAlpha(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isAlphaNum(c) && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func hasNetScheme(s string) bool {
	i := strings.Index(s, "://")
	return i > 0 && validScheme(s[:i])
}

// splitURL mirrors the parts of urllib.parse.urlsplit used by the scanner:
// scheme, netloc, path (query and fragment are dropped).
func splitURL(raw string) (scheme, netloc, path string) {
	if i := strings.Index(raw, "://"); i > 0 && validScheme(raw[:i]) {
		scheme = raw[:i]
		rest := raw[i+3:]
		j := strings.IndexAny(rest, "/?#")
		if j < 0 {
			return scheme, rest, ""
		}
		if rest[j] == '/' {
			netloc = rest[:j]
			p := rest[j:]
			if k := strings.IndexAny(p, "?#"); k >= 0 {
				p = p[:k]
			}
			return scheme, netloc, p
		}
		return scheme, rest[:j], ""
	}
	p := raw
	if k := strings.IndexAny(p, "?#"); k >= 0 {
		p = p[:k]
	}
	return "", "", p
}

func hostnameOf(netloc string) string {
	n := netloc
	if at := strings.LastIndex(n, "@"); at >= 0 {
		n = n[at+1:]
	}
	if strings.HasPrefix(n, "[") {
		if end := strings.Index(n, "]"); end >= 0 {
			return strings.ToLower(n[1:end])
		}
		return strings.ToLower(n)
	}
	if colon := strings.LastIndex(n, ":"); colon >= 0 {
		n = n[:colon]
	}
	return strings.ToLower(n)
}

func normalizeBaseURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !hasNetScheme(s) {
		s = "http://" + strings.TrimLeft(s, "/")
	}
	scheme, netloc, path := splitURL(s)
	scheme = strings.ToLower(scheme)
	if path == "" {
		path = "/"
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return scheme + "://" + netloc + path
}

func altSchemeBase(base string) string {
	if strings.HasPrefix(base, "http://") {
		return "https://" + base[len("http://"):]
	}
	if strings.HasPrefix(base, "https://") {
		return "http://" + base[len("https://"):]
	}
	return ""
}

func getCandidateSuffix(raw string) string {
	_, _, p := splitURL(raw)
	path := strings.ToLower(p)
	base := path
	if idx := strings.LastIndexByte(path, '/'); idx >= 0 {
		base = path[idx+1:]
	}
	for _, suffix := range suffixFormatSorted {
		if strings.HasSuffix(base, suffix) {
			return suffix
		}
	}
	return ""
}

func allASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSmallOctet(s string) (int, bool) {
	if !allASCIIDigits(s) || len(s) > 4 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n, n <= 255
}

func generateDomainVariants(domain string) []string {
	domain = strings.TrimRight(strings.ToLower(domain), ".")
	if domain == "" {
		return nil
	}
	parts := strings.Split(domain, ".")
	var candidates []string
	isIPv4 := len(parts) == 4
	if isIPv4 {
		for _, p := range parts {
			if _, ok := parseSmallOctet(p); !ok {
				isIPv4 = false
				break
			}
		}
	}
	if isIPv4 {
		candidates = []string{domain, strings.Join(parts, ""), strings.Join(parts, "_")}
	} else {
		candidates = []string{domain, parts[0], strings.Join(parts, "")}
		if len(parts) > 1 {
			candidates = append(candidates, strings.Join(parts[1:], "."), strings.Join(parts[1:], "_"))
		}
		if len(parts) > 2 {
			last := parts[:len(parts)-1]
			candidates = append(candidates, strings.Join(last, "."), strings.Join(last, ""), strings.Join(last, "_"))
		}
	}
	out := make([]string, 0, len(candidates))
	seen := map[string]bool{}
	for _, item := range candidates {
		if item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

var customDictSuffixRe = regexp.MustCompile(`\.[A-Za-z0-9_]{1,10}(\.[A-Za-z0-9_]{1,10})*$`)

func splitLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

func parseCustomDict(customDict string) (prefixes []string, paths []string) {
	seenPrefix := map[string]bool{}
	for _, rawLine := range splitLines(customDict) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimLeft(line, "/")
		if line == "" {
			continue
		}
		if strings.Contains(line, "://") {
			paths = append(paths, line)
		} else if strings.Contains(line, "/") || strings.HasSuffix(line, "~") || customDictSuffixRe.MatchString(line) {
			paths = append(paths, line)
		} else if !seenPrefix[line] {
			seenPrefix[line] = true
			prefixes = append(prefixes, line)
		}
	}
	return prefixes, paths
}

// percentQuotePath matches Python quote(path, safe="/-._~").
func percentQuotePath(path string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); i++ {
		c := path[i]
		if isAlphaNum(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '/' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0F])
		}
	}
	return b.String()
}

type rankedURL struct {
	url      string
	priority int
}

func generateCandidates(baseURL, customDict string) []string {
	base := normalizeBaseURL(baseURL)
	_, netloc, _ := splitURL(base)
	host := hostnameOf(netloc)
	variants := generateDomainVariants(host)
	variantSet := make(map[string]bool, len(variants))
	for _, v := range variants {
		variantSet[v] = true
	}

	customPrefixes, customPaths := parseCustomDict(customDict)

	seenPrefix := make(map[string]bool)
	allPrefixes := make([]string, 0, len(defaultPrefixes)+len(customPrefixes))
	for _, p := range append(append([]string(nil), defaultPrefixes...), customPrefixes...) {
		if p != "" && !seenPrefix[p] {
			seenPrefix[p] = true
			allPrefixes = append(allPrefixes, p)
		}
	}

	ranked := map[string]int{}
	add := func(path string, priority int) {
		if path == "" {
			return
		}
		var u string
		if strings.Contains(path, "://") {
			u = path
		} else {
			u = base + percentQuotePath(strings.TrimLeft(path, "/"))
		}
		if old, ok := ranked[u]; !ok || priority < old {
			ranked[u] = priority
		}
	}

	for _, variant := range variants {
		for _, suffix := range coreSuffixes {
			add(variant+suffix, 0)
		}
	}
	for _, rule := range explicitRules {
		add(rule, 1)
	}
	for _, path := range pathRules {
		add(path, 2)
	}
	for _, path := range customPaths {
		add(path, 1)
	}
	for _, prefix := range allPrefixes {
		priority := 5
		if variantSet[prefix] {
			priority = 3
		} else if highPriorityPrefixes[prefix] {
			priority = 4
		}
		for _, suffix := range coreSuffixes {
			add(prefix+suffix, priority)
		}
	}

	items := make([]rankedURL, 0, len(ranked))
	for u, p := range ranked {
		items = append(items, rankedURL{u, p})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].priority != items[j].priority {
			return items[i].priority < items[j].priority
		}
		return items[i].url < items[j].url
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.url
	}
	return out
}
