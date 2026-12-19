package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Detection constants (mirrored from SuperBakFileScan.py)
// ---------------------------------------------------------------------------

var (
	zipMagics      = [][]byte{[]byte("PK\x03\x04"), []byte("PK\x05\x06"), []byte("PK\x07\x08")}
	gzipMagics     = [][]byte{{0x1f, 0x8b, 0x08}}
	bz2Magics      = [][]byte{[]byte("BZh")}
	xzMagics       = [][]byte{{0xfd, '7', 'z', 'X', 'Z', 0x00}}
	zstdMagics     = [][]byte{{0x28, 0xb5, 0x2f, 0xfd}}
	lz4Magics      = [][]byte{{0x04, 0x22, 0x4d, 0x18}}
	sevenZMagics   = [][]byte{{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}}
	rarMagics      = [][]byte{[]byte("Rar!\x1a\x07\x00"), []byte("Rar!\x1a\x07\x01\x00")}
	sqliteMagics   = [][]byte{[]byte("SQLite format 3\x00")}
	accessMagics   = [][]byte{[]byte("Standard Jet DB"), []byte("Standard ACE DB")}
	zipSuffixes    = stringSet(".zip", ".jar", ".war", ".ear", ".bak.zip", ".sql.zip", ".old.zip", ".zip.bak")
	gzipSuffixes   = stringSet(".gz", ".sql.gz", ".tar.gz", ".tgz", ".tar.tgz", ".sql.tar.gz")
	bz2Suffixes    = stringSet(".bz2", ".sql.bz2", ".tar.bz2", ".tbz", ".tbz2")
	xzSuffixes     = stringSet(".xz", ".txz", ".tar.xz", ".sql.xz")
	zstdSuffixes   = stringSet(".zst", ".tar.zst")
	lz4Suffixes    = stringSet(".lz4")
	sevenZSuffixes = stringSet(".7z", ".sql.7z")
	rarSuffixes    = stringSet(".rar", ".sql.rar")
	sqliteSuffixes = stringSet(".sqlite", ".sqlite3", ".db")
	accessSuffixes = stringSet(".mdb", ".accdb")
	tarSuffixes    = stringSet(".tar")
	magicSuffixes  = func() map[string]bool {
		m := map[string]bool{}
		for _, s := range []map[string]bool{
			zipSuffixes, gzipSuffixes, bz2Suffixes, xzSuffixes, zstdSuffixes,
			lz4Suffixes, sevenZSuffixes, rarSuffixes, sqliteSuffixes,
			accessSuffixes, tarSuffixes,
		} {
			for k := range s {
				m[k] = true
			}
		}
		return m
	}()
	sqlTextSuffixes    = stringSet(".sql", ".bak.sql", ".dump", ".dump.sql", ".sql.bak", ".sql.old")
	htmlBackupSuffixes = stringSet(
		".html.bak", ".htm.bak", ".html.old", ".htm.old", ".html.orig",
		".htm.orig", ".html~", ".htm~", ".html.save", ".htm.save",
	)
	backupMarkers  = []string{".bak", ".old", ".orig", ".save", ".backup", ".swp", ".swo"}
	textSourceExts = []string{
		".php", ".phtml", ".php5", ".php7", ".asp", ".aspx", ".jsp", ".jspx",
		".py", ".rb", ".java", ".js", ".ts", ".properties", ".yml", ".yaml",
		".json", ".xml", ".ini", ".conf", ".config", ".cfg", ".inc", ".txt",
		".log", ".toml", ".lock", ".md", ".sh", ".bat",
	}
	textSpecialNames = stringSet(
		".env", ".htaccess", ".htpasswd", "web.config", "nginx.conf",
		"httpd.conf", "apache2.conf", "php.ini", "my.cnf", "my.ini",
		"dockerfile", "docker-compose.yml",
	)
	htmlTokens = [][]byte{
		[]byte("<!doctype"), []byte("<html"), []byte("<head"), []byte("<body"),
		[]byte("<title"), []byte("<script"), []byte("<form"),
		[]byte("<div"), []byte("<meta"), []byte("<table"),
	}
	errorTokens = [][]byte{
		[]byte("404"), []byte("not found"), []byte("access denied"),
		[]byte("forbidden"), []byte("403"), []byte("rate limit"),
		[]byte("too many requests"), []byte("bad gateway"),
		[]byte("service unavailable"), []byte("upstream"), []byte("just a moment"),
		[]byte("attention required"), []byte("request blocked"),
		[]byte("cloudflare"), []byte("incapsula"), []byte("sucuri"),
		[]byte("page not found"), []byte("file not found"),
		[]byte("does not exist"), []byte("<title>404"),
		[]byte("访问被拒绝"), []byte("非法请求"), []byte("您的请求"),
		[]byte("请求被拦截"), []byte("安全狗"), []byte("拒绝访问"),
		[]byte("页面不存在"), []byte("页面未找到"),
	}
	strongErrorTokens = errorTokens
	weakContentTokens = []string{
		"html", "xml", "json", "javascript", "ecmascript", "image/", "css",
		"font", "audio", "video", "pdf",
	}
	strongBinaryTokens = []string{
		"application/zip", "application/x-zip", "application/gzip", "application/x-gzip",
		"application/x-tar", "application/x-bzip", "application/x-xz", "application/x-7z",
		"application/x-rar", "application/vnd.rar", "application/x-sqlite3",
		"application/octet-stream", "application/sql", "application/x-download",
		"application/force-download", "binary/octet-stream", "application/x-compressed",
		"application/x-lz4", "application/zstd", "application/x-zstd",
	}
	heuristicNotes = stringSet(
		"sql_signature", "text_sql", "binary_heuristic", "binary_loose",
		"attachment_text_loose", "ctype_loose", "text_heuristic", "html_heuristic",
	)
)

const (
	rangeHeader        = "bytes=0-1023"
	sampleLimit        = 1024
	sqlSampleLimit     = 8192
	drainLimit         = 65536
	defaultSiteWorkers = 32
	headMissLimit      = 30
	minTextBytes       = 64
	minEnvBytes        = 16
	minHTMLBytes       = 32
)

func stringSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

var (
	contentRangeRe = regexp.MustCompile(`(?i)bytes\s+\d+-\d+/(\d+|\*)`)
	sqlSignatureRe = regexp.MustCompile(`(?i)(create\s+table|insert\s+into|drop\s+table|alter\s+table|lock\s+tables|--\s*(mysql|mariadb|postgresql|dump|host:)|/\*!\d|/\*m!|set\s+names|begin\s+transaction|pg_dump|delimiter\s*;|copy\s+.*\s+from\s+stdin)`)
)

func buildUAPool() []string {
	versions := []string{
		"120.0.0.0", "121.0.0.0", "122.0.0.0", "123.0.0.0",
		"124.0.0.0", "125.0.0.0", "126.0.0.0", "127.0.0.0",
	}
	platforms := []string{
		"Windows NT 10.0; Win64; x64",
		"Macintosh; Intel Mac OS X 10_15_7",
		"X11; Linux x86_64",
		"Windows NT 10.0; WOW64",
		"X11; Ubuntu; Linux x86_64",
		"Macintosh; Intel Mac OS X 14_5",
	}
	pool := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7; rv:127.0) Gecko/20100101 Firefox/127.0",
		"Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
	}
	for _, platform := range platforms {
		for _, version := range versions {
			pool = append(pool, fmt.Sprintf(
				"Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s Safari/537.36",
				platform, version))
		}
	}
	return pool
}

var uaPool = buildUAPool()

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

// safeInt mirrors the tolerant int parser: "123", "123, 123", " 123 ",
// empty or invalid -> default.
func safeInt(value string, def int) int {
	text := strings.TrimSpace(value)
	if i := strings.IndexByte(text, ','); i >= 0 {
		text = strings.TrimSpace(text[:i])
	}
	if text == "" {
		return def
	}
	n, err := strconv.Atoi(text)
	if err != nil {
		return def
	}
	return n
}

func parseContentRangeTotal(value string) int {
	m := contentRangeRe.FindStringSubmatch(value)
	if len(m) >= 2 && m[1] != "" && m[1] != "*" {
		return safeInt(m[1], 0)
	}
	return 0
}

func parseContentType(value string) string {
	if i := strings.IndexByte(value, ';'); i >= 0 {
		value = value[:i]
	}
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeHeaderValue(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func hasDownloadDisposition(value string) bool {
	v := strings.ToLower(value)
	return strings.Contains(v, "attachment") || strings.Contains(v, "filename=")
}

func totalSizeFromHeaders(get func(string) string) int {
	cr := get("Content-Range")
	if cr != "" {
		if t := parseContentRangeTotal(cr); t > 0 {
			return t
		}
	}
	cl := safeInt(get("Content-Length"), 0)
	if cl > 0 {
		return cl
	}
	return 0
}

func readGzipPartial(raw []byte) []byte {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	defer zr.Close()
	out, _ := io.ReadAll(zr)
	return out
}

func readZlibPartial(raw []byte) ([]byte, bool) {
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	out, rerr := io.ReadAll(zr)
	if rerr != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}

func readFlatePartial(raw []byte) ([]byte, bool) {
	fr := flate.NewReader(bytes.NewReader(raw))
	defer fr.Close()
	out, rerr := io.ReadAll(fr)
	if rerr != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}

func decodeEncodedSample(raw []byte, encoding string) []byte {
	if len(raw) == 0 {
		return []byte{}
	}
	enc := strings.ToLower(strings.TrimSpace(encoding))
	if enc == "gzip" || enc == "x-gzip" {
		if out := readGzipPartial(raw); out != nil {
			return out
		}
		return []byte{}
	}
	if enc == "deflate" {
		if out, ok := readZlibPartial(raw); ok {
			return out
		}
		if out, ok := readFlatePartial(raw); ok {
			return out
		}
		return []byte{}
	}
	return []byte{}
}

func asciiLowerCopy(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

func firstN(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

func containsAnyBytes(haystack []byte, needles [][]byte) bool {
	for _, n := range needles {
		if bytes.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func looksLikeHTML(sample []byte) bool {
	probe := asciiLowerCopy(firstN(sample, 512))
	return containsAnyBytes(probe, htmlTokens)
}

func looksLikeErrorPage(sample []byte) bool {
	if len(sample) == 0 {
		return false
	}
	probe := asciiLowerCopy(firstN(sample, 512))
	return containsAnyBytes(probe, errorTokens)
}

func textLike(sample []byte) bool {
	if len(sample) == 0 {
		return false
	}
	probe := firstN(sample, 1024)
	printable := 0
	for _, b := range probe {
		if b == 0 {
			return false
		}
		if (b >= 32 && b < 127) || b >= 128 || b == 9 || b == 10 || b == 13 {
			printable++
		}
	}
	return float64(printable)/float64(len(probe)) >= 0.90
}

func binaryLike(sample []byte) bool {
	return len(sample) > 0 && !textLike(sample)
}

func hasSQLSignature(sample []byte) bool {
	if len(sample) == 0 {
		return false
	}
	probe := firstN(sample, sqlSampleLimit)
	if looksLikeHTML(probe) {
		return false
	}
	return sqlSignatureRe.FindIndex(probe) != nil
}

func isWeakContentType(ct string) bool {
	if ct == "" {
		return false
	}
	for _, tok := range weakContentTokens {
		if strings.Contains(ct, tok) {
			return true
		}
	}
	return false
}

func isStrongBinaryContentType(ct string) bool {
	if ct == "" {
		return false
	}
	for _, tok := range strongBinaryTokens {
		if strings.Contains(ct, tok) {
			return true
		}
	}
	return false
}

func lowerBase(path string) string {
	if idx := strings.LastIndexByte(path, '/'); idx >= 0 {
		return strings.ToLower(path[idx+1:])
	}
	return strings.ToLower(path)
}

func stripBackupMarker(base string) (string, bool) {
	stem := base
	changedAny := false
	for {
		changed := false
		if strings.HasSuffix(stem, "~") && len(stem) > 1 {
			stem = stem[:len(stem)-1]
			changed = true
		}
		for _, marker := range backupMarkers {
			if strings.HasSuffix(stem, marker) && len(stem) > len(marker) {
				stem = stem[:len(stem)-len(marker)]
				changed = true
			}
		}
		if !changed {
			break
		}
		changedAny = true
	}
	return stem, changedAny
}

func isHTMLBackupPath(path string) bool {
	base := lowerBase(path)
	if base == "" {
		return false
	}
	if strings.HasSuffix(base, ".html") || strings.HasSuffix(base, ".htm") {
		return true
	}
	for s := range htmlBackupSuffixes {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}

func textNameMatch(name string) bool {
	if name == "" {
		return false
	}
	if name == ".env" || strings.HasPrefix(name, ".env.") {
		return true
	}
	if textSpecialNames[name] {
		return true
	}
	for _, ext := range textSourceExts {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

func isTextBackupPath(path string) bool {
	base := lowerBase(path)
	if base == "" || isHTMLBackupPath(path) {
		return false
	}
	stem, stripped := stripBackupMarker(base)
	if stripped && textNameMatch(stem) {
		return true
	}
	return textNameMatch(base)
}

func weakTypeAllowed(path, ct string) bool {
	if !isWeakContentType(ct) {
		return true
	}
	base := lowerBase(path)
	if isHTMLBackupPath(path) {
		return strings.Contains(ct, "text/html") ||
			strings.Contains(ct, "application/xhtml") ||
			strings.Contains(ct, "xml")
	}
	stem, _ := stripBackupMarker(base)
	for _, name := range []string{base, stem} {
		if strings.HasSuffix(name, ".json") && strings.Contains(ct, "json") {
			return true
		}
		if strings.HasSuffix(name, ".xml") && strings.Contains(ct, "xml") {
			return true
		}
		if strings.HasSuffix(name, ".js") && (strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript")) {
			return true
		}
		if strings.HasSuffix(name, ".css") && strings.Contains(ct, "css") {
			return true
		}
	}
	return false
}

func startsWithAny(sample []byte, magics [][]byte) bool {
	for _, m := range magics {
		if bytes.HasPrefix(sample, m) {
			return true
		}
	}
	return false
}

func hasKnownMagic(path string, sample []byte) bool {
	if len(sample) == 0 {
		return false
	}
	suffix := getCandidateSuffix(path)
	switch {
	case zipSuffixes[suffix]:
		return startsWithAny(sample, zipMagics)
	case gzipSuffixes[suffix]:
		return startsWithAny(sample, gzipMagics)
	case bz2Suffixes[suffix]:
		return startsWithAny(sample, bz2Magics)
	case xzSuffixes[suffix]:
		return startsWithAny(sample, xzMagics)
	case zstdSuffixes[suffix]:
		return startsWithAny(sample, zstdMagics)
	case lz4Suffixes[suffix]:
		return startsWithAny(sample, lz4Magics)
	case sevenZSuffixes[suffix]:
		return startsWithAny(sample, sevenZMagics)
	case rarSuffixes[suffix]:
		return startsWithAny(sample, rarMagics)
	case sqliteSuffixes[suffix]:
		return startsWithAny(sample, sqliteMagics)
	case accessSuffixes[suffix]:
		head := firstN(sample, 64)
		return containsAnyBytes(head, accessMagics)
	case tarSuffixes[suffix]:
		return len(sample) >= 262 && bytes.Equal(sample[257:262], []byte("ustar"))
	}
	return false
}

func isSQLTextPath(path string) bool {
	return sqlTextSuffixes[getCandidateSuffix(path)]
}

func humanSize(num int) string {
	n := num
	if n < 0 {
		n = 0
	}
	if n < 1024 {
		if n == 1 {
			return "1 Byte"
		}
		return fmt.Sprintf("%d Bytes", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"}
	value := float64(n)
	for i, unit := range units {
		value /= 1024.0
		if value < 1024.0 || i == len(units)-1 {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
	}
	return fmt.Sprintf("%d Bytes", n)
}

// ---------------------------------------------------------------------------
// Fingerprints and body classification
// ---------------------------------------------------------------------------

type Fingerprint struct {
	Status       int
	CT           string
	CL           int
	Location     string
	ETag         string
	LastModified string
	Sample       []byte
}

func makeFingerprint(status int, contentType string, contentLength int, sample []byte, location, etag, lastModified string) Fingerprint {
	s := firstN(sample, 64)
	cp := append([]byte(nil), s...)
	if cp == nil {
		cp = []byte{}
	}
	return Fingerprint{
		Status:       status,
		CT:           parseContentType(contentType),
		CL:           contentLength,
		Location:     normalizeHeaderValue(location),
		ETag:         normalizeHeaderValue(etag),
		LastModified: normalizeHeaderValue(lastModified),
		Sample:       cp,
	}
}

func fingerprintEqual(a, b Fingerprint) bool {
	return a.Status == b.Status && a.CT == b.CT && a.CL == b.CL &&
		a.Location == b.Location && a.ETag == b.ETag &&
		a.LastModified == b.LastModified && bytes.Equal(a.Sample, b.Sample)
}

func fingerprintMatches(fp *Fingerprint, status int, contentType string, contentLength int, sample []byte, location, etag, lastModified string) bool {
	if fp == nil || fp.Status <= 0 {
		return false
	}
	if status != fp.Status {
		return false
	}
	loc := normalizeHeaderValue(location)
	if fp.Location != "" && loc != "" && loc == fp.Location {
		return true
	}
	et := normalizeHeaderValue(etag)
	if fp.ETag != "" && et != "" && et == fp.ETag {
		return true
	}
	lm := normalizeHeaderValue(lastModified)
	if fp.LastModified != "" && lm != "" && lm == fp.LastModified {
		if fp.CL >= 0 && contentLength == fp.CL {
			return true
		}
	}
	ct := parseContentType(contentType)
	sameType := ct == fp.CT
	sameCL := fp.CL > 0 && contentLength == fp.CL
	curSample := firstN(sample, 64)
	sameSample := len(fp.Sample) > 0 && len(curSample) > 0 && bytes.Equal(firstN(fp.Sample, 64), curSample)
	if sameType && (sameCL || sameSample) {
		return true
	}
	if sameSample {
		return true
	}
	return false
}

func classifyBody(path string, sample []byte, contentType string, disposition bool, total int, strict bool, catchall bool) (bool, string) {
	if len(sample) == 0 {
		return false, "empty_body"
	}
	suffix := getCandidateSuffix(path)
	ct := parseContentType(contentType)
	totalEff := total
	if totalEff <= 0 {
		totalEff = len(sample)
	}

	if magicSuffixes[suffix] {
		if hasKnownMagic(path, sample) {
			return true, "magic"
		}
		if !strict && totalEff > 64 && isStrongBinaryContentType(ct) && !looksLikeHTML(sample) {
			return true, "ctype_loose"
		}
		return false, "magic_mismatch"
	}

	if sqlTextSuffixes[suffix] {
		if !hasSQLSignature(sample) {
			return false, "no_sql_signature"
		}
		if totalEff < 64 {
			return false, "too_small"
		}
		return true, "sql_signature"
	}

	if isHTMLBackupPath(path) {
		if !(textLike(sample) || looksLikeHTML(sample)) {
			return false, "html_not_text"
		}
		if totalEff < minHTMLBytes {
			return false, "too_small"
		}
		return true, "html_heuristic"
	}

	if isTextBackupPath(path) {
		if !textLike(sample) {
			return false, "not_text"
		}
		base := lowerBase(path)
		minBytes := minTextBytes
		if strings.HasPrefix(base, ".env") {
			minBytes = minEnvBytes
		}
		if totalEff < minBytes {
			return false, "too_small"
		}
		return true, "text_heuristic"
	}

	// Ambiguous suffix (.bak / .backup / .dmp / .old / ...): heuristic only.
	if catchall {
		return false, "ambiguous_on_catchall"
	}
	if textLike(sample) {
		if hasSQLSignature(sample) {
			return true, "text_sql"
		}
		if !strict && disposition && totalEff > 64 {
			return true, "attachment_text_loose"
		}
		return false, "ambiguous_text"
	}
	if binaryLike(sample) {
		if disposition || isStrongBinaryContentType(ct) {
			if totalEff > 64 {
				return true, "binary_heuristic"
			}
		}
		if !strict && totalEff > 64 {
			return true, "binary_loose"
		}
		return false, "ambiguous_binary"
	}
	return false, "unknown_body"
}

func isProbablyRedirectTrap(status int, location string) bool {
	switch status {
	case 301, 302, 303, 307, 308:
	default:
		return false
	}
	loc := strings.ToLower(location)
	for _, k := range []string{"login", "signin", "sign-in", "auth", "index.", "home", "default", "error", "404", "denied"} {
		if strings.Contains(loc, k) {
			return true
		}
	}
	return false
}
