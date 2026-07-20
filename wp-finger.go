package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"
)

var (
	info    = color.New(color.FgCyan, color.Bold)
	success = color.New(color.FgGreen, color.Bold)
	warn    = color.New(color.FgYellow, color.Bold)
	errc    = color.New(color.FgRed, color.Bold)
	title   = color.New(color.FgHiWhite, color.Bold)
	muted   = color.New(color.FgHiBlack)
)

// DetectionIndicator represents a single detection rule
type DetectionIndicator struct {
	Name        string
	Pattern     *regexp.Regexp
	Weight      int    // Higher weight = stronger indicator
	Source      string // "html", "headers", "url", "probe"
	Description string
}

// DetectionResult holds the result for a single URL
type DetectionResult struct {
	URL            string
	IsWordPress    bool
	Version        string
	MatchedMethods []string
	Confidence     int
	ResponseTime   time.Duration
	Error          error
}

// Config holds tool configuration
type Config struct {
	InputFile       string
	OutputFile      string
	Workers         int
	Timeout         time.Duration
	FollowRedirects bool
	MaxRedirects    int
	UserAgent       string
}

// WordPressDetector is the main detector engine
type WordPressDetector struct {
	config          Config
	client          *http.Client
	indicators      []DetectionIndicator
	versionPatterns []*regexp.Regexp
	stats           struct {
		TotalURLs      int64
		Processed      int64
		WordPressFound int64
		Errors         int64
		StartTime      time.Time
	}
	mu sync.Mutex
}

// DefaultConfig returns sensible defaults
func DefaultConfig() Config {
	return Config{
		InputFile:       "alive.txt",
		OutputFile:      "wordpress.txt",
		Workers:         50,
		Timeout:         5 * time.Second,
		FollowRedirects: true,
		MaxRedirects:    10,
		UserAgent:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	}
}

// NewWordPressDetector creates a new detector
func NewWordPressDetector(cfg Config) *WordPressDetector {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  false,
		ForceAttemptHTTP2:   true,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	d := &WordPressDetector{
		config: cfg,
		client: client,
	}

	d.initIndicators()
	d.initVersionPatterns()
	return d
}

func (d *WordPressDetector) initIndicators() {
	d.indicators = []DetectionIndicator{
		// Core path indicators (very strong)
		{Name: "wp-content", Pattern: regexp.MustCompile(`(?i)/wp-content/`), Weight: 5, Source: "html", Description: "WordPress content directory"},
		{Name: "wp-includes", Pattern: regexp.MustCompile(`(?i)/wp-includes/`), Weight: 5, Source: "html", Description: "WordPress includes directory"},
		{Name: "wp-json", Pattern: regexp.MustCompile(`(?i)/wp-json/`), Weight: 5, Source: "html", Description: "WordPress REST API endpoint"},
		{Name: "wp-admin", Pattern: regexp.MustCompile(`(?i)/wp-admin/`), Weight: 4, Source: "html", Description: "WordPress admin directory"},

		// API references (very strong)
		{Name: "api.w.org", Pattern: regexp.MustCompile(`(?i)api\.w\.org`), Weight: 5, Source: "html", Description: "WordPress.org API reference"},
		{Name: "rest-api-link", Pattern: regexp.MustCompile(`(?i)rel=["']https://api\.w\.org/["']`), Weight: 5, Source: "html", Description: "WordPress REST API link relation"},

		// Core files (strong)
		{Name: "wp-login.php", Pattern: regexp.MustCompile(`(?i)/wp-login\.php`), Weight: 4, Source: "html", Description: "WordPress login page"},
		{Name: "xmlrpc.php", Pattern: regexp.MustCompile(`(?i)/xmlrpc\.php`), Weight: 4, Source: "html", Description: "WordPress XML-RPC endpoint"},
		{Name: "wp-comments-post.php", Pattern: regexp.MustCompile(`(?i)/wp-comments-post\.php`), Weight: 4, Source: "html", Description: "WordPress comment handler"},
		{Name: "wp-cron.php", Pattern: regexp.MustCompile(`(?i)/wp-cron\.php`), Weight: 4, Source: "html", Description: "WordPress cron handler"},
		{Name: "admin-ajax.php", Pattern: regexp.MustCompile(`(?i)/admin-ajax\.php`), Weight: 4, Source: "html", Description: "WordPress AJAX endpoint"},
		{Name: "readme.html", Pattern: regexp.MustCompile(`(?i)/readme\.html`), Weight: 3, Source: "html", Description: "WordPress readme file"},

		// Core assets (strong)
		{Name: "wp-emoji-release", Pattern: regexp.MustCompile(`(?i)wp-emoji-release\.min\.js`), Weight: 4, Source: "html", Description: "WordPress emoji script"},
		{Name: "wp-embed", Pattern: regexp.MustCompile(`(?i)wp-embed\.min\.js`), Weight: 4, Source: "html", Description: "WordPress embed script"},
		{Name: "wp-polyfill", Pattern: regexp.MustCompile(`(?i)wp-polyfill\.min\.js`), Weight: 4, Source: "html", Description: "WordPress polyfill script"},
		{Name: "load-styles.php", Pattern: regexp.MustCompile(`(?i)/load-styles\.php`), Weight: 4, Source: "html", Description: "WordPress style loader"},
		{Name: "load-scripts.php", Pattern: regexp.MustCompile(`(?i)/load-scripts\.php`), Weight: 4, Source: "html", Description: "WordPress script loader"},

		// Block/theme indicators (medium-strong)
		{Name: "wp-block-library", Pattern: regexp.MustCompile(`(?i)wp-block-library`), Weight: 3, Source: "html", Description: "WordPress block library"},
		{Name: "wp-site-blocks", Pattern: regexp.MustCompile(`(?i)wp-site-blocks`), Weight: 3, Source: "html", Description: "WordPress site blocks"},
		{Name: "wp-content-themes", Pattern: regexp.MustCompile(`(?i)/wp-content/themes/`), Weight: 3, Source: "html", Description: "WordPress themes directory"},
		{Name: "wp-content-plugins", Pattern: regexp.MustCompile(`(?i)/wp-content/plugins/`), Weight: 3, Source: "html", Description: "WordPress plugins directory"},

		// Meta/Generator indicators
		{Name: "generator-meta", Pattern: regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]*content=["'][^"']*WordPress`), Weight: 5, Source: "html", Description: "WordPress generator meta tag"},
		{Name: "generator-content", Pattern: regexp.MustCompile(`(?i)WordPress\s+\d+\.\d+`), Weight: 5, Source: "html", Description: "WordPress generator content"},

		// Header indicators
		{Name: "x-pingback", Pattern: regexp.MustCompile(`(?i)X-Pingback`), Weight: 4, Source: "headers", Description: "WordPress pingback header"},
		{Name: "link-api-w-org", Pattern: regexp.MustCompile(`(?i)https://api\.w\.org`), Weight: 5, Source: "headers", Description: "WordPress API link header"},

		// RSS/Feed indicators
		{Name: "rss-generator", Pattern: regexp.MustCompile(`(?i)<generator>https?://wordpress\.org/\?v=\d+\.\d+`), Weight: 4, Source: "html", Description: "WordPress RSS generator"},

		// Script/style version patterns
		{Name: "ver-param", Pattern: regexp.MustCompile(`(?i)/wp-(content|includes)/.*[?&]ver=\d+\.\d+`), Weight: 2, Source: "html", Description: "WordPress version parameter"},
	}
}

func (d *WordPressDetector) initVersionPatterns() {
	d.versionPatterns = []*regexp.Regexp{
		// Generator meta tag
		regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]*content=["']WordPress\s+(\d+\.\d+(?:\.\d+)?)`),

		// RSS generator
		regexp.MustCompile(`(?i)<generator>https?://wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)?)`),

		// Script/style ver parameter
		regexp.MustCompile(`(?i)/wp-(content|includes)/.*[?&]ver=(\d+\.\d+(?:\.\d+)?)`),

		// wp-includes version in path
		regexp.MustCompile(`(?i)/wp-includes/js/wp-emoji-release\.min\.js\?ver=(\d+\.\d+(?:\.\d+)?)`),

		// REST API version (index 4)
		regexp.MustCompile(`"version":"(\d+\.\d+(?:\.\d+)?)`),

		// readme.html version (index 5)
		regexp.MustCompile(`(?i)<br\s*/?>\s*Version\s+(\d+\.\d+(?:\.\d+)?)`),

		// CSS file version
		regexp.MustCompile(`(?i)/wp-includes/css/dist/block-library/style\.min\.css\?ver=(\d+\.\d+(?:\.\d+)?)`),
	}
}

// detectFromHTML checks HTML content for WordPress indicators
func (d *WordPressDetector) detectFromHTML(html string, result *DetectionResult) {
	for _, indicator := range d.indicators {
		if indicator.Source == "html" && indicator.Pattern.MatchString(html) {
			result.MatchedMethods = append(result.MatchedMethods, indicator.Name)
			result.Confidence += indicator.Weight
		}
	}

	// Extract version from HTML
	for _, pattern := range d.versionPatterns {
		if matches := pattern.FindStringSubmatch(html); len(matches) > 1 {
			for i := 1; i < len(matches); i++ {
				if isValidVersion(matches[i]) {
					result.Version = matches[i]
					return
				}
			}
		}
	}
}

// detectFromHeaders checks HTTP headers for WordPress indicators
func (d *WordPressDetector) detectFromHeaders(headers http.Header, result *DetectionResult) {
	headerStr := ""
	for key, values := range headers {
		for _, value := range values {
			headerStr += key + ": " + value + "\n"
		}
	}

	for _, indicator := range d.indicators {
		if indicator.Source == "headers" && indicator.Pattern.MatchString(headerStr) {
			result.MatchedMethods = append(result.MatchedMethods, indicator.Name)
			result.Confidence += indicator.Weight
		}
	}
}

// probeEndpoints probes specific WordPress endpoints for confirmation
func (d *WordPressDetector) probeEndpoints(baseURL string, result *DetectionResult) {
	// Only probe if we haven't found strong evidence yet
	if result.Confidence >= 10 {
		return
	}

	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		return
	}

	endpoints := []struct {
		path   string
		method string
		weight int
	}{
		{"/wp-json/", "GET", 5},
		{"/?rest_route=/", "GET", 4},
		{"/xmlrpc.php", "GET", 2},
		{"/xmlrpc.php", "POST", 3},
		{"/wp-admin/", "GET", 5},
		{"/wp-login.php", "GET", 4},
		{"/readme.html", "GET", 3},
	}

	for _, endpoint := range endpoints {
		probeURL := parsedURL.Scheme + "://" + parsedURL.Host + endpoint.path

		ctx, cancel := context.WithTimeout(context.Background(), d.config.Timeout)

		var req *http.Request
		if endpoint.method == "POST" {
			req, _ = http.NewRequestWithContext(ctx, "POST", probeURL, strings.NewReader("<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>"))
			req.Header.Set("Content-Type", "text/xml")
		} else {
			req, _ = http.NewRequestWithContext(ctx, "GET", probeURL, nil)
		}

		req.Header.Set("User-Agent", d.config.UserAgent)

		resp, err := d.client.Do(req)
		if err != nil {
			cancel()
			continue
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*20)) // 20KB limit
		resp.Body.Close()
		cancel()

		bodyStr := string(body)
		contentType := strings.ToLower(resp.Header.Get("Content-Type"))
		finalPath := ""
		finalQuery := ""
		if resp.Request != nil && resp.Request.URL != nil {
			finalPath = strings.ToLower(resp.Request.URL.Path)
			finalQuery = strings.ToLower(resp.Request.URL.RawQuery)
		}

		// Check for WordPress-specific responses
		switch endpoint.path {
		case "/wp-json/", "/?rest_route=/":
			trimmed := strings.TrimSpace(bodyStr)
			isJSON := strings.Contains(contentType, "application/json") || strings.Contains(contentType, "application/ld+json")
			isJSONLikeBody := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
			hasWPNS := strings.Contains(bodyStr, `"wp/v2"`) || strings.Contains(bodyStr, `"/wp/v2"`)
			hasRestShape := strings.Contains(bodyStr, `"namespaces"`) || strings.Contains(bodyStr, `"routes"`)
			hasWPOEmbed := strings.Contains(bodyStr, `"oembed/1.0"`)

			if (isJSON || isJSONLikeBody) && ((hasWPNS && hasRestShape) || (hasWPOEmbed && hasRestShape)) {
				if endpoint.path == "/wp-json/" {
					result.MatchedMethods = append(result.MatchedMethods, "wp-json-probe")
				} else {
					result.MatchedMethods = append(result.MatchedMethods, "wp-rest-route-probe")
				}
				result.Confidence += endpoint.weight

				// Try to extract version from REST API
				if verMatch := d.versionPatterns[4].FindStringSubmatch(bodyStr); len(verMatch) > 1 {
					if isValidVersion(verMatch[1]) && result.Version == "Unknown" {
						result.Version = verMatch[1]
					}
				}
			}
		case "/xmlrpc.php":
			if endpoint.method == "GET" {
				if strings.Contains(strings.ToLower(bodyStr), "xml-rpc server accepts post requests only") {
					result.MatchedMethods = append(result.MatchedMethods, "xmlrpc-get-probe")
					result.Confidence += endpoint.weight
				}
			} else {
				trimmed := strings.TrimSpace(bodyStr)
				isXML := strings.Contains(contentType, "xml") || strings.HasPrefix(trimmed, "<?xml")
				hasXMLRPCBody := strings.Contains(bodyStr, "<methodResponse>") || strings.Contains(bodyStr, "<fault>") || strings.Contains(bodyStr, "<name>faultCode</name>")
				if hasXMLRPCBody && (isXML || strings.Contains(bodyStr, "<methodResponse>")) {
					result.MatchedMethods = append(result.MatchedMethods, "xmlrpc-post-probe")
					result.Confidence += endpoint.weight
				}
			}
		case "/wp-admin/":
			redirectedToLogin := strings.Contains(finalPath, "/wp-login.php") && strings.Contains(finalQuery, "redirect_to=")
			hasAdminAssets := strings.Contains(bodyStr, "/wp-admin/load-scripts.php") || strings.Contains(bodyStr, "/wp-admin/load-styles.php") || strings.Contains(bodyStr, "/wp-admin/css/")
			hasLoginForm := strings.Contains(bodyStr, `id="loginform"`) || strings.Contains(bodyStr, `id='loginform'`)
			if redirectedToLogin || (hasAdminAssets && hasLoginForm) {
				result.MatchedMethods = append(result.MatchedMethods, "wp-admin-probe")
				result.Confidence += endpoint.weight
			}
		case "/wp-login.php":
			hasLoginForm := strings.Contains(bodyStr, `id="loginform"`) || strings.Contains(bodyStr, `id='loginform'`)
			hasAction := strings.Contains(bodyStr, `action="wp-login.php"`) || strings.Contains(bodyStr, `action='wp-login.php'`) || strings.Contains(bodyStr, `/wp-login.php`)
			hasFields := strings.Contains(bodyStr, `name="log"`) && strings.Contains(bodyStr, `name="pwd"`)
			hasSubmit := strings.Contains(bodyStr, "wp-submit")
			isLoginLike := (hasLoginForm && hasFields && (hasSubmit || hasAction)) || (hasAction && hasFields && hasSubmit)

			if isLoginLike {
				result.MatchedMethods = append(result.MatchedMethods, "wp-login-probe")
				result.Confidence += endpoint.weight
			}
		case "/readme.html":
			if strings.Contains(bodyStr, "WordPress") && strings.Contains(bodyStr, "Version") {
				result.MatchedMethods = append(result.MatchedMethods, "readme-probe")
				result.Confidence += endpoint.weight

				// Extract version from readme
				if verMatch := d.versionPatterns[5].FindStringSubmatch(bodyStr); len(verMatch) > 1 {
					if isValidVersion(verMatch[1]) && result.Version == "Unknown" {
						result.Version = verMatch[1]
					}
				}
			}
		}

		// Stop early if we have enough confidence
		if result.Confidence >= 10 {
			return
		}
	}
}

// detect performs detection on a single URL
func (d *WordPressDetector) detect(targetURL string) *DetectionResult {
	result := &DetectionResult{
		URL:            targetURL,
		Version:        "Unknown",
		MatchedMethods: []string{},
		Confidence:     0,
	}

	hasExplicitScheme := strings.HasPrefix(targetURL, "http://") || strings.HasPrefix(targetURL, "https://")
	candidateURLs := []string{targetURL}
	if !hasExplicitScheme {
		candidateURLs = []string{"https://" + targetURL, "http://" + targetURL}
	}

	start := time.Now()
	defer func() {
		result.ResponseTime = time.Since(start)
	}()

	var (
		resp         *http.Response
		err          error
		usedURL      string
		lastHTTPSErr error
	)

	for i, candidate := range candidateURLs {
		if i == 1 && !shouldFallbackToHTTP(lastHTTPSErr) {
			break
		}

		resp, err = d.doGETWithRetry(candidate, 1)
		if err == nil {
			usedURL = candidate
			break
		}

		if i == 0 && !hasExplicitScheme {
			lastHTTPSErr = err
		}
	}

	if err != nil {
		result.Error = err
		return result
	}
	result.URL = usedURL
	defer resp.Body.Close()

	// Read body (limit to 500KB to avoid memory issues)
	body, err := io.ReadAll(io.LimitReader(resp.Body, 500*1024))
	if err != nil {
		result.Error = err
		return result
	}

	html := string(body)

	// Detect from HTML
	d.detectFromHTML(html, result)

	// Detect from headers
	d.detectFromHeaders(resp.Header, result)

	// Probe endpoints when confidence is low.
	// This helps detect WordPress sites whose homepage exposes no obvious indicators
	// (SPA, React, Vue, CDN, landing pages, etc.).
	if result.Confidence < 10 {
		d.probeEndpoints(usedURL, result)
	}

	// Classify as WordPress if confidence threshold met (minimum 3)
	if result.Confidence >= 3 {
		result.IsWordPress = true
	}

	return result
}

func isRetryableTimeout(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "timeout")
}

func shouldFallbackToHTTP(err error) bool {
	if err == nil {
		return false
	}

	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "tls") ||
		strings.Contains(errStr, "x509") ||
		strings.Contains(errStr, "certificate") ||
		strings.Contains(errStr, "handshake") ||
		strings.Contains(errStr, "server gave http response to https client") ||
		strings.Contains(errStr, "first record does not look like a tls handshake") ||
		strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "connection reset")
}

func (d *WordPressDetector) doGETWithRetry(targetURL string, maxRetries int) (*http.Response, error) {
	var lastErr error

	for attempt := 0; attempt <= maxRetries; attempt++ {
		// Keep request timeout under client.Timeout. Do not cancel context before body is read.
		req, err := http.NewRequest("GET", targetURL, nil)
		if err != nil {
			return nil, err
		}

		req.Header.Set("User-Agent", d.config.UserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.5")
		req.Header.Set("Connection", "keep-alive")

		resp, err := d.client.Do(req)
		if err == nil {
			return resp, nil
		}

		lastErr = err
		if attempt < maxRetries && isRetryableTimeout(err) {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		break
	}

	return nil, lastErr
}

// isValidVersion checks if a version string looks valid
func isValidVersion(v string) bool {
	return regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?$`).MatchString(v)
}

// deduplicateURLs removes duplicate URLs from a slice
func deduplicateURLs(urls []string) []string {
	seen := make(map[string]bool)
	unique := []string{}

	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}

		// Normalize for deduplication only (preserve original input for fallback logic)
		normalized := strings.ToLower(u)
		normalized = strings.TrimPrefix(normalized, "https://")
		normalized = strings.TrimPrefix(normalized, "http://")
		normalized = strings.TrimSuffix(normalized, "/")

		if !seen[normalized] {
			seen[normalized] = true
			unique = append(unique, u)
		}
	}

	return unique
}

// readURLs reads URLs from input file
func readURLs(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var urls []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		url := strings.TrimSpace(scanner.Text())
		if url != "" && !strings.HasPrefix(url, "#") {
			urls = append(urls, url)
		}
	}

	return urls, scanner.Err()
}

// writeResults writes detection results to output file
func writeResults(filename string, results []*DetectionResult) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := bufio.NewWriter(file)
	defer writer.Flush()

	for _, result := range results {
		if result.IsWordPress {
			methods := strings.Join(result.MatchedMethods, ",")
			line := fmt.Sprintf("%s | %s | %s\n", result.URL, result.Version, methods)
			writer.WriteString(line)
		}
	}

	return nil
}

// printProgress displays progress information
func (d *WordPressDetector) printProgress() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		processed := atomic.LoadInt64(&d.stats.Processed)
		total := atomic.LoadInt64(&d.stats.TotalURLs)
		found := atomic.LoadInt64(&d.stats.WordPressFound)
		errors := atomic.LoadInt64(&d.stats.Errors)

		if total == 0 {
			continue
		}

		percent := float64(processed) / float64(total) * 100
		elapsed := time.Since(d.stats.StartTime)

		var rate float64
		if elapsed.Seconds() > 0 {
			rate = float64(processed) / elapsed.Seconds()
		}

		fmt.Printf(
			"\r[%s] %6.2f%% | 🌐 %s %d | ❌ %s %d | ⚡ %s %.1f/s | ⏱ %s %s",
			title.Sprint("WP-FINGER"),
			percent,
			success.Sprint("Found:"), found,
			errc.Sprint("Errors:"), errors,
			info.Sprint("Rate:"), rate,
			warn.Sprint("Elapsed:"), durationString(elapsed),
		)

	}
}

func durationString(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.0fs", d.Seconds())
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
}

// Run executes the detection process
func (d *WordPressDetector) Run() error {
	// Read input URLs
	urls, err := readURLs(d.config.InputFile)
	if err != nil {
		return fmt.Errorf("failed to read input file: %w", err)
	}

	// Deduplicate
	urls = deduplicateURLs(urls)

	atomic.StoreInt64(&d.stats.TotalURLs, int64(len(urls)))
	d.stats.StartTime = time.Now()

	fmt.Println()

	title.Println("🚀 WP Finger v1.0")
	muted.Println("High-Coverage WordPress Fingerprinting")
	muted.Println("by algamil7x")
	fmt.Println()

	info.Printf("📄 %-18s %d\n", "Total URLs:", len(urls))
	info.Printf("👷 %-18s %d\n", "Workers:", d.config.Workers)
	warn.Printf("⏱️ %-18s %ds\n", "Timeout:", int(d.config.Timeout.Seconds()))

	fmt.Println()
	// Start progress printer
	go d.printProgress()

	// Process URLs concurrently
	var wg sync.WaitGroup
	urlChan := make(chan string, len(urls))
	resultChan := make(chan *DetectionResult, len(urls))

	// Start workers
	for i := 0; i < d.config.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for targetURL := range urlChan {
				result := d.detect(targetURL)
				atomic.AddInt64(&d.stats.Processed, 1)

				if result.Error != nil {
					atomic.AddInt64(&d.stats.Errors, 1)
				}

				if result.IsWordPress {
					atomic.AddInt64(&d.stats.WordPressFound, 1)
				}

				resultChan <- result
			}
		}()
	}

	// Send URLs to workers
	for _, u := range urls {
		urlChan <- u
	}
	close(urlChan)

	// Wait for all workers to finish
	wg.Wait()
	close(resultChan)

	// Collect results
	var wordpressResults []*DetectionResult
	for result := range resultChan {
		if result.IsWordPress {
			wordpressResults = append(wordpressResults, result)
		}
	}

	// Write output
	if err := writeResults(d.config.OutputFile, wordpressResults); err != nil {
		return fmt.Errorf("failed to write output: %w", err)
	}

	// Print final stats
	elapsed := time.Since(d.stats.StartTime)

	fmt.Println()

	success.Println("✅ Scan Complete")
	fmt.Println()

	info.Printf("📄 %-18s %d\n", "Total URLs:", atomic.LoadInt64(&d.stats.TotalURLs))
	success.Printf("🌐 %-18s %d\n", "WordPress Found:", atomic.LoadInt64(&d.stats.WordPressFound))
	errc.Printf("❌ %-18s %d\n", "Errors:", atomic.LoadInt64(&d.stats.Errors))
	warn.Printf("⏱️ %-18s %s\n", "Elapsed:", durationString(elapsed))
	info.Printf("💾 %-18s %s\n", "Output:", d.config.OutputFile)

	fmt.Println()

	return nil
}

func main() {
	cfg := DefaultConfig()

	// Parse command line flags
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "-l":
			if i+1 < len(os.Args) {
				cfg.InputFile = os.Args[i+1]
				i++
			}
		case "-o":
			if i+1 < len(os.Args) {
				cfg.OutputFile = os.Args[i+1]
				i++
			}
		case "-w":
			if i+1 < len(os.Args) {
				fmt.Sscanf(os.Args[i+1], "%d", &cfg.Workers)
				i++
			}
		case "-t":
			if i+1 < len(os.Args) {
				var timeoutSec int
				fmt.Sscanf(os.Args[i+1], "%d", &timeoutSec)
				cfg.Timeout = time.Duration(timeoutSec) * time.Second
				i++
			}
		case "-h", "--help":
			title.Println("🚀 WP Finger v1.0")
			muted.Println("High-Coverage WordPress Fingerprinting Tool")
			muted.Println("by algamil7x")
			fmt.Println()

			info.Println("Usage:")
			fmt.Println("  wp-finger [options]")
			fmt.Println()

			info.Println("Options:")
			fmt.Println("  -l <file>   Input file (default: alive.txt)")
			fmt.Println("  -o <file>   Output file (default: wordpress.txt)")
			fmt.Println("  -w <num>    Number of workers (default: 50)")
			fmt.Println("  -t <sec>    Request timeout (default: 5)")
			fmt.Println("  -h          Show this help")
			fmt.Println()

			info.Println("Example:")
			fmt.Println("  wp-finger -l alive.txt -o wordpress.txt")
			fmt.Println("  wp-finger -w 100 -t 10")
			fmt.Println()

			info.Println("Output:")
			fmt.Println("  URL | Version | DetectionMethods")
			fmt.Println()

			muted.Println("GitHub : https://github.com/algamil7x")

			os.Exit(0)
		}
	}

	detector := NewWordPressDetector(cfg)
	if err := detector.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "%s Error: %v\n", color.RedString("[-]"), err)
		os.Exit(1)
	}
}
