package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
)

const versionString = "SuperBakFileScan 2.1.0"

var lineEnding = func() string {
	if runtime.GOOS == "windows" {
		return "\r\n"
	}
	return "\n"
}()

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func stripBOM(data []byte) []byte {
	return bytes.TrimPrefix(data, utf8BOM)
}

func loadTargets(urlFlag, urlFile string) ([]string, error) {
	var targets []string
	if urlFlag != "" {
		targets = append(targets, urlFlag)
	}
	if urlFile != "" {
		data, err := os.ReadFile(urlFile)
		if err != nil {
			return nil, err
		}
		data = stripBOM(data)
		for _, line := range splitLines(string(data)) {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			targets = append(targets, line)
		}
	}
	return targets, nil
}

func main() {
	var (
		urlFlag        string
		urlFile        string
		threads        int
		dictFile       string
		outputFile     string
		proxy          string
		connectTimeout float64
		readTimeout    float64
		maxTimeouts    int
		headFirst      bool
		noHead         bool
		delay          float64
		siteWorkers    int
		resume         bool
		loose          bool
		rejectLog      string
		jsonl          string
		noRetry        bool
		listCandidates bool
		quiet          bool
		version        bool
	)

	flag.StringVar(&urlFlag, "u", "", "Single target URL")
	flag.StringVar(&urlFlag, "url", "", "Single target URL")
	flag.StringVar(&urlFile, "f", "", "Target URL list file (one per line)")
	flag.StringVar(&urlFile, "url-file", "", "Target URL list file (one per line)")
	flag.IntVar(&threads, "t", 250, "Max concurrent requests (default: 250)")
	flag.IntVar(&threads, "thread", 250, "Max concurrent requests (default: 250)")
	flag.StringVar(&dictFile, "d", "", "Custom dictionary file: prefixes or explicit relative paths per line")
	flag.StringVar(&dictFile, "dict-file", "", "Custom dictionary file: prefixes or explicit relative paths per line")
	flag.StringVar(&outputFile, "o", "result.txt", "Result file (default: result.txt)")
	flag.StringVar(&outputFile, "output-file", "result.txt", "Result file (default: result.txt)")
	flag.StringVar(&proxy, "p", "", "HTTP/SOCKS proxy, e.g. http://127.0.0.1:8080 or socks5h://127.0.0.1:1080")
	flag.StringVar(&proxy, "proxy", "", "HTTP/SOCKS proxy, e.g. http://127.0.0.1:8080 or socks5h://127.0.0.1:1080")
	flag.Float64Var(&connectTimeout, "connect-timeout", 3.0, "Connect timeout seconds (default: 3)")
	flag.Float64Var(&readTimeout, "read-timeout", 10.0, "Response/read timeout seconds (default: 10)")
	flag.IntVar(&maxTimeouts, "max-timeouts", 10, "Skip a site after this many candidate timeouts (default: 10)")
	flag.BoolVar(&headFirst, "head-first", false, "Compatibility alias; HEAD pre-check is enabled by default")
	flag.BoolVar(&noHead, "no-head", false, "Skip HEAD pre-check and probe with GET Range directly")
	flag.Float64Var(&delay, "delay", 0.0, "Delay in seconds before each candidate request (default: 0)")
	flag.IntVar(&siteWorkers, "site-workers", defaultSiteWorkers, "Number of sites scanned concurrently (default: 32)")
	flag.BoolVar(&resume, "resume", false, "Skip targets already completed in <output>.state")
	flag.BoolVar(&loose, "loose", false, "Loosen verification (more hits, more false positives)")
	flag.StringVar(&rejectLog, "reject-log", "", "Write every rejected candidate with reason to this file")
	flag.StringVar(&jsonl, "jsonl", "", "Also write hits as JSON lines to this file")
	flag.BoolVar(&noRetry, "no-retry", false, "Disable the single connect-level retry")
	flag.BoolVar(&listCandidates, "list-candidates", false, "Print generated candidate URLs and exit")
	flag.BoolVar(&quiet, "q", false, "Suppress hit lines and the summary")
	flag.BoolVar(&quiet, "quiet", false, "Suppress hit lines and the summary")
	flag.BoolVar(&version, "version", false, "Print version and exit")
	flag.Parse()
	_ = headFirst

	if version {
		fmt.Printf("%s%s", versionString, lineEnding)
		os.Exit(0)
	}

	customDict := ""
	if dictFile != "" {
		data, err := os.ReadFile(dictFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to read dictionary file: %v%s", err, lineEnding)
			os.Exit(1)
		}
		customDict = string(stripBOM(data))
	}

	targets, err := loadTargets(urlFlag, urlFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to read target file: %v%s", err, lineEnding)
		os.Exit(1)
	}

	if listCandidates {
		for _, target := range targets {
			for _, u := range generateCandidates(target, customDict) {
				fmt.Printf("%s%s", u, lineEnding)
			}
		}
		os.Exit(0)
	}

	if len(targets) == 0 {
		fmt.Fprintf(os.Stderr, "[!] No targets provided: use -u URL or -f URL_FILE%s", lineEnding)
		os.Exit(1)
	}

	if threads < 1 {
		threads = 1
	}
	if maxTimeouts < 1 {
		maxTimeouts = 1
	}
	if siteWorkers < 1 {
		siteWorkers = 1
	}
	if connectTimeout <= 0 {
		connectTimeout = 1.0
	}
	if readTimeout <= 0 {
		readTimeout = 1.0
	}
	if delay < 0 {
		delay = 0.0
	}

	stateFile := ""
	if outputFile != "" {
		stateFile = outputFile + ".state"
	}
	cfg := ScanConfig{
		threads:        threads,
		connectTimeout: connectTimeout,
		readTimeout:    readTimeout,
		maxTimeouts:    maxTimeouts,
		outputFile:     outputFile,
		jsonlFile:      jsonl,
		rejectLog:      rejectLog,
		stateFile:      stateFile,
		resume:         resume,
		proxy:          proxy,
		customDict:     customDict,
		noHead:         noHead,
		strict:         !loose,
		retries:        !noRetry,
		delay:          delay,
		siteWorkers:    siteWorkers,
		quiet:          quiet,
	}
	scanner := newScanner(cfg, targets)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	scanner.run(ctx)
}
