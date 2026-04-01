package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Config struct {
	InputFile string
	OutputDir string
	Workers   int
	Timeout   time.Duration
	Delay     time.Duration
	UserAgent string
	Proxy     string
	Insecure  bool
	Verbose   bool
}

func main() {
	cfg := parseFlags()
	if cfg == nil {
		return
	}

	printBanner()

	// Load and compile rules
	groups := defaultRuleGroups()
	compiled := compileRules(groups)
	printInfo("Loaded %d analysis rules", len(compiled))

	// Read URLs from file
	urls, err := readURLs(cfg.InputFile)
	if err != nil {
		printError("Failed to read URL file: %v", err)
		os.Exit(1)
	}
	printInfo("Loaded %d target URLs from %s", len(urls), cfg.InputFile)

	// Setup HTTP client
	client := newHTTPClient(cfg)

	// Setup context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		printWarn("Interrupted, shutting down...")
		cancel()
	}()

	// Process each URL
	var allResults []URLResult
	for i, targetURL := range urls {
		if ctx.Err() != nil {
			break
		}
		fmt.Printf("\n%s%s[%d/%d]%s Processing...\n", colorBold, colorCyan, i+1, len(urls), colorReset)
		result := processURL(ctx, client, cfg, targetURL, compiled)
		allResults = append(allResults, result)

		if cfg.Delay > 0 && i < len(urls)-1 {
			time.Sleep(cfg.Delay)
		}
	}

	// Generate report
	report := buildReport(allResults)
	printSummary(report)

	if err := writeReport(report, cfg.OutputDir); err != nil {
		printError("Failed to write report: %v", err)
	}
}

func parseFlags() *Config {
	outputDir := flag.String("o", "./output", "Output directory")
	workers := flag.Int("w", 10, "Number of concurrent workers")
	timeout := flag.Int("t", 30, "HTTP timeout in seconds")
	delay := flag.Int("d", 100, "Delay between requests in milliseconds")
	userAgent := flag.String("ua", "", "Custom User-Agent")
	proxyAddr := flag.String("proxy", "", "HTTP/SOCKS5 proxy URL")
	insecure := flag.Bool("k", false, "Skip TLS certificate verification")
	verbose := flag.Bool("v", false, "Verbose output")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] <urls.txt>\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Webpack JS extractor and analyzer\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	if flag.NArg() < 1 {
		flag.Usage()
		return nil
	}

	return &Config{
		InputFile: flag.Arg(0),
		OutputDir: *outputDir,
		Workers:   *workers,
		Timeout:   time.Duration(*timeout) * time.Second,
		Delay:     time.Duration(*delay) * time.Millisecond,
		UserAgent: *userAgent,
		Proxy:     *proxyAddr,
		Insecure:  *insecure,
		Verbose:   *verbose,
	}
}

func readURLs(filename string) ([]string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var urls []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Ensure URL has scheme
		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			line = "https://" + line
		}
		urls = append(urls, line)
	}
	return urls, scanner.Err()
}

func processURL(ctx context.Context, client *http.Client, cfg *Config, targetURL string, rules []CompiledRule) URLResult {
	result := URLResult{
		TargetURL: targetURL,
		Timestamp: time.Now().Format(time.RFC3339),
	}

	printURLHeader(targetURL)

	// Parse base URL
	baseURL, err := url.Parse(targetURL)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("Invalid URL: %v", err))
		printError("Invalid URL: %v", err)
		return result
	}

	// Step 1: Fetch the page
	htmlContent, statusCode, err := httpGet(ctx, client, targetURL, cfg.UserAgent)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("Fetch failed: %v", err))
		printError("Fetch failed: %v", err)
		return result
	}
	if statusCode >= 400 {
		printWarn("HTTP %d for %s", statusCode, targetURL)
	}

	// Step 2: Extract script sources
	externalURLs, inlineScripts := extractScripts(htmlContent, baseURL)
	printInfo("Found %d external scripts, %d inline scripts", len(externalURLs), len(inlineScripts))
	result.TotalScripts = len(externalURLs) + len(inlineScripts)

	// Step 3: Fetch all external JS files concurrently
	type jsFile struct {
		url     string
		content string
	}
	var jsFiles []jsFile
	var mu sync.Mutex

	fetchJS := func(jsURL string) {
		content, code, err := httpGet(ctx, client, jsURL, cfg.UserAgent)
		if err != nil {
			if cfg.Verbose {
				printError("Failed to fetch %s: %v", jsURL, err)
			}
			mu.Lock()
			result.Errors = append(result.Errors, fmt.Sprintf("JS fetch failed (%s): %v", jsURL, err))
			mu.Unlock()
			return
		}
		if code >= 400 {
			return
		}
		mu.Lock()
		jsFiles = append(jsFiles, jsFile{url: jsURL, content: content})
		mu.Unlock()
	}

	// Worker pool for fetching JS files
	sem := make(chan struct{}, cfg.Workers)
	var wg sync.WaitGroup
	for _, jsURL := range externalURLs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(u string) {
			defer wg.Done()
			defer func() { <-sem }()
			fetchJS(u)
		}(jsURL)
	}
	wg.Wait()

	printInfo("Fetched %d/%d external JS files", len(jsFiles), len(externalURLs))

	// Step 4: Detect webpack chunks in all JS content
	var allChunks []ChunkInfo
	chunkSeen := make(map[string]bool)

	for _, js := range jsFiles {
		chunks := detectWebpackChunks(js.content, js.url, baseURL)
		for _, c := range chunks {
			if !chunkSeen[c.URL] {
				chunkSeen[c.URL] = true
				allChunks = append(allChunks, c)
			}
		}
	}
	// Also check inline scripts
	for _, inline := range inlineScripts {
		chunks := detectWebpackChunks(inline, targetURL, baseURL)
		for _, c := range chunks {
			if !chunkSeen[c.URL] {
				chunkSeen[c.URL] = true
				allChunks = append(allChunks, c)
			}
		}
	}

	result.ChunksFound = len(allChunks)
	if len(allChunks) > 0 {
		printInfo("Discovered %d webpack chunk files", len(allChunks))

		// Step 5: Fetch chunk files concurrently
		var chunkFiles []jsFile
		for _, chunk := range allChunks {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(c ChunkInfo) {
				defer wg.Done()
				defer func() { <-sem }()
				content, code, err := httpGet(ctx, client, c.URL, cfg.UserAgent)
				if err != nil || code >= 400 {
					if cfg.Verbose && err != nil {
						printError("Chunk fetch failed %s: %v", c.URL, err)
					}
					return
				}
				mu.Lock()
				chunkFiles = append(chunkFiles, jsFile{url: c.URL, content: content})
				mu.Unlock()
			}(chunk)
		}
		wg.Wait()

		printInfo("Fetched %d/%d chunk files", len(chunkFiles), len(allChunks))
		jsFiles = append(jsFiles, chunkFiles...)
	}

	// Step 6: Analyze all JS content with rules
	var allMatches []Match
	for _, js := range jsFiles {
		matches := analyzeContent(js.content, js.url, rules)
		allMatches = append(allMatches, matches...)
	}
	// Analyze inline scripts too
	for i, inline := range inlineScripts {
		sourceURL := fmt.Sprintf("%s#inline-%d", targetURL, i)
		matches := analyzeContent(inline, sourceURL, rules)
		allMatches = append(allMatches, matches...)
	}

	result.TotalMatches = len(allMatches)
	printResults(allMatches)

	// Step 7: Save JS files to disk
	savedCount := 0
	for _, js := range jsFiles {
		localPath, err := saveJSFile(js.content, js.url, cfg.OutputDir)
		if err != nil {
			if cfg.Verbose {
				printError("Failed to save %s: %v", js.url, err)
			}
			continue
		}
		savedCount++
		// Add to script results
		result.Scripts = append(result.Scripts, ScriptResult{
			URL:        js.url,
			ContentLen: len(js.content),
			Matches:    filterMatchesBySource(allMatches, js.url),
			LocalPath:  localPath,
		})
	}
	if savedCount > 0 {
		printInfo("Saved %d JS files to %s/%s/", savedCount, cfg.OutputDir, baseURL.Hostname())
	}

	return result
}

func filterMatchesBySource(matches []Match, sourceURL string) []Match {
	var filtered []Match
	for _, m := range matches {
		if m.SourceURL == sourceURL {
			filtered = append(filtered, m)
		}
	}
	return filtered
}

func buildReport(results []URLResult) Report {
	summary := Summary{
		TotalURLs:      len(results),
		MatchesByGroup: make(map[string]int),
	}

	for _, r := range results {
		summary.TotalScripts += r.TotalScripts
		summary.TotalChunks += r.ChunksFound
		summary.TotalMatches += r.TotalMatches
		for _, s := range r.Scripts {
			for _, m := range s.Matches {
				summary.MatchesByGroup[m.Group]++
			}
		}
	}

	return Report{
		GeneratedAt: time.Now().Format(time.RFC3339),
		TotalURLs:   len(results),
		Results:     results,
		Summary:     summary,
	}
}

func init() {
	// Ensure output path is absolute for cleaner display
	if abs, err := filepath.Abs("./output"); err == nil {
		_ = abs
	}
}
