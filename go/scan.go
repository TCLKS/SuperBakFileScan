package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ScanConfig struct {
	threads        int
	connectTimeout float64
	readTimeout    float64
	maxTimeouts    int
	outputFile     string
	jsonlFile      string
	rejectLog      string
	stateFile      string
	resume         bool
	proxy          string
	customDict     string
	noHead         bool
	strict         bool
	retries        bool
	delay          float64
	siteWorkers    int
	quiet          bool
}

var logMu sync.Mutex

func logWarn(format string, args ...any) {
	logMu.Lock()
	fmt.Fprintf(os.Stderr, format+lineEnding, args...)
	logMu.Unlock()
}

func logInfo(format string, args ...any) {
	logMu.Lock()
	fmt.Fprintf(os.Stdout, format+lineEnding, args...)
	logMu.Unlock()
}

type SiteState struct {
	baseURL      string
	fingerprints []Fingerprint
	catchall     bool

	mu            sync.Mutex
	skipHead      bool
	headMisses    int
	headMissLimit int
	candidates    []string
	timeouts      int
	canceled      bool
	aborted       bool

	controlMu      sync.Mutex
	controlCache   map[string]*Fingerprint
	controlFetched map[string]bool
}

func (st *SiteState) isCanceled() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.canceled
}

func (st *SiteState) getSkipHead() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.skipHead
}

func (st *SiteState) noteHeadMiss() {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.catchall || st.skipHead {
		return
	}
	st.headMisses++
	if st.headMisses >= st.headMissLimit {
		st.skipHead = true
	}
}

func (st *SiteState) setAborted() {
	st.mu.Lock()
	if !st.aborted {
		st.aborted = true
	}
	st.mu.Unlock()
}

func (st *SiteState) isAborted() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.aborted
}

type ResultWriter struct {
	outputPath string
	handle     *os.File
	jsonl      *os.File
}

func newResultWriter(outputPath, jsonlPath string) *ResultWriter {
	w := &ResultWriter{outputPath: outputPath}
	if f, err := os.OpenFile(outputPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		w.handle = f
	} else {
		logWarn("Failed to open result file %s: %s", outputPath, err)
	}
	if jsonlPath != "" {
		if f, err := os.OpenFile(jsonlPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			w.jsonl = f
		} else {
			logWarn("Failed to open jsonl file %s: %s", jsonlPath, err)
		}
	}
	return w
}

func jsonString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return string(b)
}

func (w *ResultWriter) write(url string, size int, sizeStr, note, contentType string) {
	if w.handle != nil {
		if _, err := w.handle.WriteString(fmt.Sprintf("%s size:%s%s", url, sizeStr, lineEnding)); err != nil {
			logWarn("Failed to write result file %s: %s", w.outputPath, err)
		}
	}
	if w.jsonl != nil {
		line := fmt.Sprintf(
			`{"url": %s, "size": %d, "size_human": %s, "verify": %s, "content_type": %s}`+lineEnding,
			jsonString(url), size, jsonString(sizeStr), jsonString(note), jsonString(contentType),
		)
		if _, err := w.jsonl.WriteString(line); err != nil {
			logWarn("Failed to write jsonl file: %s", err)
		}
	}
}

func (w *ResultWriter) close() {
	if w.handle != nil {
		_ = w.handle.Close()
		w.handle = nil
	}
	if w.jsonl != nil {
		_ = w.jsonl.Close()
		w.jsonl = nil
	}
}

type httpResp struct {
	*http.Response
	cancel context.CancelFunc
}

func (r *httpResp) close() {
	if r == nil {
		return
	}
	if r.Body != nil {
		_ = r.Body.Close()
	}
	if r.cancel != nil {
		r.cancel()
	}
}

func headerGet(r *httpResp, name string) string {
	if strings.EqualFold(name, "Content-Length") {
		if v := r.Header.Get("Content-Length"); v != "" {
			return v
		}
		if r.ContentLength >= 0 {
			return strconv.FormatInt(r.ContentLength, 10)
		}
		return ""
	}
	return r.Header.Get(name)
}

func totalSizeFromResponse(r *httpResp) int {
	return totalSizeFromHeaders(func(name string) string { return headerGet(r, name) })
}

// ---------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------

const (
	errKindTimeout = iota
	errKindSSL
	errKindConnection
	errKindRequest
)

func containsAnyLower(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func classifyErr(err error) int {
	if err == nil {
		return errKindRequest
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errKindTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errKindTimeout
	}
	msg := strings.ToLower(err.Error())
	if containsAnyLower(msg, "timeout", "timed out", "deadline exceeded") {
		return errKindTimeout
	}
	if containsAnyLower(msg, "tls:", "x509:") {
		return errKindSSL
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return errKindConnection
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return errKindConnection
	}
	if containsAnyLower(msg, "connection refused", "connection reset", "eof", "no such host", "connect:") {
		return errKindConnection
	}
	return errKindRequest
}

func errReason(err error) string {
	switch classifyErr(err) {
	case errKindTimeout:
		return "timeout"
	case errKindSSL:
		return "ssl_error"
	case errKindConnection:
		return "connection_error"
	default:
		return "request_error"
	}
}

func isConnectRetryable(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return containsAnyLower(msg, "connect:", "connection refused", "no such host", "tls:", "handshake")
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

type Scanner struct {
	cfg             ScanConfig
	targets         []string
	outputPath      string
	seenResults     map[string]bool
	outMu           sync.Mutex
	rejectFile      *os.File
	writer          *ResultWriter
	client          *http.Client
	hits            int
	totalCandidates int
	totalScanned    int
	totalTimeouts   int
	accessibleSites int
	interrupted     bool
	stateMu         sync.Mutex
	completed       map[string]bool
	scanMu          sync.Mutex
}

func newHTTPClient(cfg ScanConfig) *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(cfg.connectTimeout * float64(time.Second)),
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		TLSHandshakeTimeout:   time.Duration(cfg.connectTimeout * float64(time.Second)),
		ResponseHeaderTimeout: time.Duration(cfg.readTimeout * float64(time.Second)),
		DisableCompression:    true,
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          10000,
		MaxIdleConnsPerHost:   10000,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       90 * time.Second,
	}
	if cfg.proxy != "" {
		if pu, err := url.Parse(cfg.proxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		} else {
			logWarn("Invalid proxy URL %s: %s", cfg.proxy, err)
		}
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func loadExistingResults(outputPath string) map[string]bool {
	seen := map[string]bool{}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		return seen
	}
	for _, line := range splitLines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		u := line
		if idx := strings.LastIndex(line, " size:"); idx >= 0 {
			u = strings.TrimSpace(line[:idx])
		}
		if u != "" {
			seen[u] = true
		}
	}
	return seen
}

func newScanner(cfg ScanConfig, targets []string) *Scanner {
	s := &Scanner{
		cfg:         cfg,
		outputPath:  cfg.outputFile,
		seenResults: loadExistingResults(cfg.outputFile),
		completed:   map[string]bool{},
	}
	seenTargets := map[string]bool{}
	for _, raw := range targets {
		base := normalizeBaseURL(raw)
		if base != "" && !seenTargets[base] {
			seenTargets[base] = true
			s.targets = append(s.targets, base)
		}
	}
	if cfg.resume && cfg.stateFile != "" {
		if data, err := os.ReadFile(cfg.stateFile); err == nil {
			for _, line := range splitLines(string(data)) {
				v := strings.TrimSpace(line)
				if v != "" {
					s.completed[v] = true
				}
			}
		} else if !os.IsNotExist(err) {
			logWarn("Failed to read state file %s: %s", cfg.stateFile, err)
		}
	}
	s.client = newHTTPClient(cfg)
	return s
}

func (s *Scanner) isCompleted(base string) bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.completed[base]
}

func (s *Scanner) addCompleted(base string) {
	s.stateMu.Lock()
	s.completed[base] = true
	s.stateMu.Unlock()
}

func randomHex32() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func (s *Scanner) headers(withRange bool) map[string]string {
	h := map[string]string{
		"User-Agent":      uaPool[mathrand.Intn(len(uaPool))],
		"Accept":          "*/*",
		"Accept-Encoding": "identity",
		"Connection":      "keep-alive",
	}
	if withRange {
		h["Range"] = rangeHeader
	}
	return h
}

func (s *Scanner) do(method, rawURL string, withRange bool) (*httpResp, error) {
	attempts := 1
	if s.cfg.retries {
		attempts = 2
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		timeoutSec := s.cfg.connectTimeout + s.cfg.readTimeout
		if timeoutSec <= 0 {
			timeoutSec = 1.0
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec*float64(time.Second)))
		req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		for k, v := range s.headers(withRange) {
			req.Header.Set(k, v)
		}
		resp, err := s.client.Do(req)
		if err == nil {
			return &httpResp{Response: resp, cancel: cancel}, nil
		}
		cancel()
		lastErr = err
		if attempt+1 < attempts && isConnectRetryable(err) {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		return nil, err
	}
	return nil, lastErr
}

func (s *Scanner) readSample(r *httpResp, limit int) []byte {
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)))
	if err != nil {
		data = nil
	}
	if len(data) > limit {
		data = data[:limit]
	}
	cl := safeInt(headerGet(r, "Content-Length"), 0)
	if cl > 0 && cl <= drainLimit {
		remaining := cl - len(data)
		if remaining > 0 {
			_, _ = io.CopyN(io.Discard, r.Body, int64(remaining))
		}
	}
	if data == nil {
		return []byte{}
	}
	return data
}

func (s *Scanner) sampleFromResponse(r *httpResp, limit int) (raw, sample []byte) {
	raw = s.readSample(r, limit)
	enc := headerGet(r, "Content-Encoding")
	if enc != "" {
		return raw, decodeEncodedSample(raw, enc)
	}
	return raw, raw
}

func (s *Scanner) makeResponseFP(r *httpResp, sample []byte) Fingerprint {
	return makeFingerprint(
		r.StatusCode,
		headerGet(r, "Content-Type"),
		safeInt(headerGet(r, "Content-Length"), -1),
		sample,
		headerGet(r, "Location"),
		headerGet(r, "ETag"),
		headerGet(r, "Last-Modified"),
	)
}

func (s *Scanner) fpMatches(state *SiteState, r *httpResp, sample []byte) bool {
	cl := safeInt(headerGet(r, "Content-Length"), -1)
	ct := headerGet(r, "Content-Type")
	loc := headerGet(r, "Location")
	etag := headerGet(r, "ETag")
	lm := headerGet(r, "Last-Modified")
	for i := range state.fingerprints {
		fp := &state.fingerprints[i]
		if fingerprintMatches(fp, r.StatusCode, ct, cl, sample, loc, etag, lm) {
			return true
		}
	}
	return false
}

func (s *Scanner) reject(state *SiteState, urlStr, reason string) string {
	if s.rejectFile != nil {
		s.outMu.Lock()
		_, _ = fmt.Fprintf(s.rejectFile, "%s\t%s%s", urlStr, reason, lineEnding)
		s.outMu.Unlock()
	}
	return "miss"
}

func (s *Scanner) probeBase(base string) ([]Fingerprint, bool, int, string, string) {
	var fingerprints []Fingerprint
	catchall := false
	responses := 0
	lastError := ""
	upgradeTo := ""
	marker := randomHex32()
	for _, ext := range []string{".txt", ".zip", ".sql"} {
		probeURL := base + "__sbfs_probe_" + marker + ext
		resp, err := s.do("GET", probeURL, true)
		if err != nil {
			lastError = errReason(err)
			continue
		}
		_, sample := s.sampleFromResponse(resp, sampleLimit)
		fp := s.makeResponseFP(resp, sample)
		fingerprints = append(fingerprints, fp)
		responses++
		status := resp.StatusCode
		loc := headerGet(resp, "Location")
		if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) &&
			strings.HasPrefix(strings.ToLower(strings.TrimSpace(loc)), "https://") &&
			strings.HasPrefix(base, "http://") && upgradeTo == "" {
			upgradeTo = altSchemeBase(base)
		}
		if status == 200 || status == 206 {
			ct := parseContentType(headerGet(resp, "Content-Type"))
			total := totalSizeFromResponse(resp)
			bodyLen := total
			if bodyLen <= 0 {
				bodyLen = len(sample)
			}
			if bodyLen > 0 && !isWeakContentType(ct) {
				catchall = true
			}
		}
		resp.close()
	}
	unique := make([]Fingerprint, 0, len(fingerprints))
	for _, fp := range fingerprints {
		dup := false
		for _, u := range unique {
			if fingerprintEqual(fp, u) {
				dup = true
				break
			}
		}
		if !dup {
			unique = append(unique, fp)
		}
	}
	return unique, catchall, responses, lastError, upgradeTo
}

func (s *Scanner) prepareSite(baseURL string) *SiteState {
	candidatesBases := []string{baseURL}
	alt := altSchemeBase(baseURL)
	if alt != "" {
		candidatesBases = append(candidatesBases, alt)
	}
	lastError := "unreachable"
	tried := map[string]bool{}
	for len(candidatesBases) > 0 {
		base := candidatesBases[0]
		candidatesBases = candidatesBases[1:]
		if tried[base] {
			continue
		}
		tried[base] = true
		fps, catchall, responses, errStr, upgrade := s.probeBase(base)
		if errStr != "" {
			lastError = errStr
		}
		if responses > 0 {
			if upgrade != "" && !tried[upgrade] {
				candidatesBases = append([]string{upgrade}, candidatesBases...)
				continue
			}
			if s.cfg.resume && s.isCompleted(base) {
				logWarn("[-] %s (resume_skipped)", base)
				return nil
			}
			state := &SiteState{
				baseURL:        base,
				fingerprints:   fps,
				catchall:       catchall,
				skipHead:       s.cfg.noHead,
				headMissLimit:  headMissLimit,
				controlCache:   map[string]*Fingerprint{},
				controlFetched: map[string]bool{},
			}
			state.candidates = generateCandidates(base, s.cfg.customDict)
			if len(state.candidates) == 0 {
				logWarn("[-] %s (no_candidates)", base)
				return nil
			}
			s.scanMu.Lock()
			s.accessibleSites++
			s.totalCandidates += len(state.candidates)
			s.scanMu.Unlock()
			return state
		}
		if alt != "" && base == baseURL && !tried[alt] {
			candidatesBases = append(candidatesBases, alt)
		}
	}
	logWarn("[-] %s (%s)", baseURL, lastError)
	return nil
}

func (s *Scanner) sameSuffixControl(state *SiteState, suffix string) *Fingerprint {
	if suffix == "" {
		return nil
	}
	state.controlMu.Lock()
	if state.controlFetched[suffix] {
		fp := state.controlCache[suffix]
		state.controlMu.Unlock()
		return fp
	}
	state.controlMu.Unlock()
	probeURL := state.baseURL + "__sbfs_ctl_" + randomHex32() + suffix
	var fp *Fingerprint
	resp, err := s.do("GET", probeURL, true)
	if err == nil {
		_, sample := s.sampleFromResponse(resp, sampleLimit)
		f := s.makeResponseFP(resp, sample)
		fp = &f
		resp.close()
	}
	state.controlMu.Lock()
	state.controlCache[suffix] = fp
	state.controlFetched[suffix] = true
	state.controlMu.Unlock()
	return fp
}

func (s *Scanner) isCatchallControl(control *Fingerprint, state *SiteState, r *httpResp, sample []byte) bool {
	if control == nil || (control.Status != 200 && control.Status != 206) {
		return false
	}
	cl := safeInt(headerGet(r, "Content-Length"), -1)
	if fingerprintMatches(
		control, r.StatusCode, headerGet(r, "Content-Type"), cl, sample,
		headerGet(r, "Location"), headerGet(r, "ETag"), headerGet(r, "Last-Modified"),
	) {
		return true
	}
	ct := parseContentType(headerGet(r, "Content-Type"))
	hasBody := control.CL > 0 || len(control.Sample) > 0
	if control.CT == ct && hasBody && !isWeakContentType(control.CT) {
		return true
	}
	return false
}

func (s *Scanner) recordHit(urlStr string, size int, note, contentType string) {
	human := "unknown"
	if size > 0 {
		human = humanSize(size)
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if s.seenResults[urlStr] {
		return
	}
	s.seenResults[urlStr] = true
	s.hits++
	if !s.cfg.quiet {
		fmt.Printf("[+] %s size: %s%s", urlStr, human, lineEnding)
	}
	if s.writer != nil {
		s.writer.write(urlStr, size, human, note, contentType)
	}
}

func (s *Scanner) verifyViaGet(state *SiteState, urlStr, suffix string, headSize int) string {
	limit := sampleLimit
	if sqlTextSuffixes[suffix] {
		limit = sqlSampleLimit
	}
	_, _, path := splitURL(urlStr)
	resp, err := s.do("GET", urlStr, true)
	if err != nil {
		if classifyErr(err) == errKindTimeout {
			return "timeout"
		}
		return "miss"
	}
	defer resp.close()
	status := resp.StatusCode
	if status == 404 || status == 410 {
		return s.reject(state, urlStr, fmt.Sprintf("get_status_%d", status))
	}
	if isProbablyRedirectTrap(status, headerGet(resp, "Location")) {
		return s.reject(state, urlStr, "get_redirect_trap")
	}
	if status != 200 && status != 206 {
		return s.reject(state, urlStr, fmt.Sprintf("get_status_%d", status))
	}
	ctHeader := headerGet(resp, "Content-Type")
	ct := parseContentType(ctHeader)
	if isWeakContentType(ct) && !weakTypeAllowed(path, ct) {
		return s.reject(state, urlStr, "get_weak_ctype:"+ct)
	}
	_, sample := s.sampleFromResponse(resp, limit)
	if len(sample) == 0 {
		return s.reject(state, urlStr, "get_empty_body")
	}
	if s.fpMatches(state, resp, sample) {
		return s.reject(state, urlStr, "get_fingerprint")
	}
	if looksLikeHTML(sample) && !isHTMLBackupPath(path) {
		return s.reject(state, urlStr, "get_html_body")
	}
	hasMagic := hasKnownMagic(path, sample)
	if textLike(sample) && looksLikeErrorPage(sample) && !hasMagic && !hasSQLSignature(sample) {
		return s.reject(state, urlStr, "get_error_page")
	}
	total := totalSizeFromResponse(resp)
	disposition := hasDownloadDisposition(headerGet(resp, "Content-Disposition"))
	hit, note := classifyBody(path, sample, ctHeader, disposition, total, s.cfg.strict, state.catchall)
	if !hit {
		return s.reject(state, urlStr, "get_"+note)
	}
	if heuristicNotes[note] {
		if suffix == "" && state.catchall {
			return s.reject(state, urlStr, "catchall_same_suffix")
		}
		control := s.sameSuffixControl(state, suffix)
		if s.isCatchallControl(control, state, resp, sample) {
			return s.reject(state, urlStr, "catchall_same_suffix")
		}
	}
	size := total
	if size <= 0 {
		if headSize > 0 {
			size = headSize
		} else {
			size = 0
		}
	}
	s.recordHit(urlStr, size, note, ct)
	return "hit"
}

func isHeadPassThroughStatus(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308, 403, 405, 501:
		return true
	}
	return false
}

func (s *Scanner) checkCandidate(state *SiteState, urlStr string) string {
	if state.isCanceled() {
		return "canceled"
	}
	if s.cfg.delay > 0 {
		time.Sleep(time.Duration(s.cfg.delay * float64(time.Second)))
	}
	_, _, path := splitURL(urlStr)
	suffix := getCandidateSuffix(path)

	if !state.getSkipHead() {
		resp, err := s.do("HEAD", urlStr, false)
		if err != nil {
			if classifyErr(err) == errKindTimeout {
				return "timeout"
			}
			// connection / request errors fall through to GET
		} else {
			status := resp.StatusCode
			if status == 404 || status == 410 {
				resp.close()
				return s.reject(state, urlStr, fmt.Sprintf("head_status_%d", status))
			}
			if s.fpMatches(state, resp, []byte{}) {
				resp.close()
				return s.reject(state, urlStr, "head_fingerprint")
			}
			if isProbablyRedirectTrap(status, headerGet(resp, "Location")) {
				resp.close()
				return s.reject(state, urlStr, "head_redirect_trap")
			}
			ct := parseContentType(headerGet(resp, "Content-Type"))
			length := safeInt(headerGet(resp, "Content-Length"), 0)
			weak := isWeakContentType(ct)
			resp.close()
			if status == 200 || status == 206 {
				if weak && magicSuffixes[suffix] && length > 0 {
					if s.cfg.strict {
						return s.reject(state, urlStr, "head_weak_ctype:"+ct)
					}
					return s.verifyViaGet(state, urlStr, suffix, length)
				}
				state.noteHeadMiss()
				return s.verifyViaGet(state, urlStr, suffix, length)
			}
			if isHeadPassThroughStatus(status) || length == 0 {
				return s.verifyViaGet(state, urlStr, suffix, length)
			}
			return s.reject(state, urlStr, fmt.Sprintf("head_status_%d", status))
		}
	}
	return s.verifyViaGet(state, urlStr, suffix, 0)
}

func (s *Scanner) scanBatch(ctx context.Context, states []*SiteState) bool {
	workers := s.cfg.threads
	if workers < 1 {
		workers = 1
	}
	type task struct {
		st  *SiteState
		url string
	}
	type taskResult struct {
		st     *SiteState
		result string
	}
	reqCh := make(chan task)
	resCh := make(chan taskResult, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range reqCh {
				result := "miss"
				func() {
					defer func() {
						if recover() != nil {
							result = "miss"
						}
					}()
					result = s.checkCandidate(t.st, t.url)
				}()
				resCh <- taskResult{t.st, result}
			}
		}()
	}

	active := make([]int, len(states))
	for i := range states {
		active[i] = i
	}
	pos := make([]int, len(states))
	nextTask := func() (task, bool) {
		for len(active) > 0 {
			idx := active[0]
			active = active[1:]
			st := states[idx]
			if st.isCanceled() {
				continue
			}
			if pos[idx] >= len(st.candidates) {
				continue
			}
			urlStr := st.candidates[pos[idx]]
			pos[idx]++
			active = append(active, idx)
			return task{st, urlStr}, true
		}
		return task{}, false
	}

	process := func(r taskResult) {
		if r.result == "canceled" {
			return
		}
		s.totalScanned++
		if r.result == "timeout" {
			s.totalTimeouts++
			st := r.st
			st.mu.Lock()
			st.timeouts++
			exceeded := st.timeouts > s.cfg.maxTimeouts
			if exceeded && !st.canceled {
				st.canceled = true
				st.aborted = true
			}
			st.mu.Unlock()
			if exceeded {
				logWarn("[-] %s (too_many_timeouts)", st.baseURL)
			}
		}
	}

	inFlight := 0
	exhausted := false
	interrupted := false
	stopScheduling := false
	for {
		if ctx.Err() != nil && !interrupted {
			interrupted = true
			stopScheduling = true
		}
		if !stopScheduling {
			for inFlight < workers && !exhausted {
				if ctx.Err() != nil {
					interrupted = true
					stopScheduling = true
					break
				}
				t, ok := nextTask()
				if !ok {
					exhausted = true
					break
				}
				reqCh <- t
				inFlight++
			}
		}
		if inFlight == 0 {
			break
		}
		if stopScheduling {
			r := <-resCh
			inFlight--
			process(r)
			continue
		}
		select {
		case r := <-resCh:
			inFlight--
			process(r)
		case <-ctx.Done():
			interrupted = true
			stopScheduling = true
		}
	}
	if interrupted {
		for _, st := range states {
			st.setAborted()
		}
	}
	close(reqCh)
	wg.Wait()
	return interrupted
}

func (s *Scanner) markDone(base string) {
	if s.cfg.stateFile == "" {
		return
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	dir := filepath.Dir(s.cfg.stateFile)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	f, err := os.OpenFile(s.cfg.stateFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		logWarn("Failed to write state file %s: %s", s.cfg.stateFile, err)
		return
	}
	_, err = f.WriteString(base + lineEnding)
	_ = f.Close()
	if err != nil {
		logWarn("Failed to write state file %s: %s", s.cfg.stateFile, err)
	}
}

func ensureParent(path string) {
	if path == "" {
		return
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
}

func (s *Scanner) run(ctx context.Context) {
	started := time.Now()
	ensureParent(s.outputPath)
	if s.cfg.jsonlFile != "" {
		ensureParent(s.cfg.jsonlFile)
	}
	if s.cfg.rejectLog != "" {
		ensureParent(s.cfg.rejectLog)
		if f, err := os.OpenFile(s.cfg.rejectLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			s.rejectFile = f
		} else {
			logWarn("Cannot open reject log %s: %s", s.cfg.rejectLog, err)
		}
	}
	s.writer = newResultWriter(s.outputPath, s.cfg.jsonlFile)
	if len(s.targets) == 0 {
		logWarn("[!] No targets provided")
		s.writer.close()
		if s.rejectFile != nil {
			_ = s.rejectFile.Close()
		}
		return
	}

	var todo []string
	for _, base := range s.targets {
		if s.cfg.resume && s.isCompleted(base) {
			logWarn("[-] %s (resume_skipped)", base)
			continue
		}
		todo = append(todo, base)
	}
	batchSize := s.cfg.siteWorkers
	if batchSize < 1 {
		batchSize = 1
	}
	semSize := s.cfg.threads
	if semSize < 1 {
		semSize = 1
	}
	sem := make(chan struct{}, semSize)

	for startIdx := 0; startIdx < len(todo); startIdx += batchSize {
		if s.interrupted {
			break
		}
		if ctx.Err() != nil {
			s.interrupted = true
			break
		}
		endIdx := startIdx + batchSize
		if endIdx > len(todo) {
			endIdx = len(todo)
		}
		batch := todo[startIdx:endIdx]
		results := make([]*SiteState, len(batch))
		var wg sync.WaitGroup
		for i, base := range batch {
			wg.Add(1)
			go func(i int, base string) {
				defer wg.Done()
				select {
				case <-ctx.Done():
					return
				case sem <- struct{}{}:
				}
				defer func() { <-sem }()
				if ctx.Err() != nil {
					return
				}
				results[i] = s.prepareSite(base)
			}(i, base)
		}
		wg.Wait()
		if ctx.Err() != nil {
			s.interrupted = true
			break
		}
		var states []*SiteState
		for _, st := range results {
			if st != nil {
				states = append(states, st)
			}
		}
		if len(states) > 0 {
			if s.scanBatch(ctx, states) {
				s.interrupted = true
			}
		}
		if !s.interrupted {
			for _, st := range states {
				if !st.isAborted() && !s.isCompleted(st.baseURL) {
					s.addCompleted(st.baseURL)
					s.markDone(st.baseURL)
				}
			}
		}
	}

	s.writer.close()
	if s.rejectFile != nil {
		_ = s.rejectFile.Close()
		s.rejectFile = nil
	}
	if tr, ok := s.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}

	if !s.cfg.quiet {
		elapsed := time.Since(started).Seconds()
		if elapsed < 1e-6 {
			elapsed = 1e-6
		}
		rate := float64(s.totalScanned) / elapsed
		interruptedStr := ""
		if s.interrupted {
			interruptedStr = " | INTERRUPTED"
		}
		s.scanMu.Lock()
		accessible := s.accessibleSites
		candidates := s.totalCandidates
		s.scanMu.Unlock()
		s.outMu.Lock()
		hits := s.hits
		s.outMu.Unlock()
		fmt.Printf("[*] Done | sites: %d/%d | candidates: %d | scanned: %d | hits: %d | timeouts: %d | rate: %.1f req/s | %.1fs%s%s",
			accessible, len(s.targets), candidates, s.totalScanned, hits, s.totalTimeouts, rate, elapsed, interruptedStr, lineEnding)
	}
}
