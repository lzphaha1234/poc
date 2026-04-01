package main

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
	"golang.org/x/net/html"
)

// extractScripts parses HTML and returns external script URLs and inline script contents.
func extractScripts(htmlContent string, baseURL *url.URL) (externalURLs []string, inlineScripts []string) {
	seen := make(map[string]bool)
	tokenizer := html.NewTokenizer(strings.NewReader(htmlContent))

	for {
		tt := tokenizer.Next()
		switch tt {
		case html.ErrorToken:
			return
		case html.StartTagToken, html.SelfClosingTagToken:
			t := tokenizer.Token()
			if t.Data != "script" {
				continue
			}
			var src string
			for _, a := range t.Attr {
				if a.Key == "src" {
					src = strings.TrimSpace(a.Val)
					break
				}
			}
			if src != "" {
				resolved := resolveURL(src, baseURL)
				if resolved != "" && !seen[resolved] {
					seen[resolved] = true
					externalURLs = append(externalURLs, resolved)
				}
			} else if tt == html.StartTagToken {
				// Inline script — read until </script>
				tokenizer.Next()
				inlineScripts = append(inlineScripts, tokenizer.Token().Data)
			}
		}
	}
}

func resolveURL(href string, base *url.URL) string {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "data:") || strings.HasPrefix(href, "blob:") {
		return ""
	}
	ref, err := url.Parse(href)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

// --- Webpack chunk detection ---

var (
	// Quick check: does this JS contain webpack chunk patterns?
	quickCheckRe = regexp.MustCompile(`\]\s*\+\s*"[^"]*\.js"`)

	// Primary chunk mapping patterns
	chunkPatterns []*regexp2.Regexp

	// Key-value extractor for chunk mapping objects
	kvRe = regexp.MustCompile(`"?(\w+)"?\s*:\s*"([^"]+)"`)

	// PublicPath patterns
	publicPathPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\w\.p\s*=\s*"([^"]*)"`),
		regexp.MustCompile(`__webpack_require__\.p\s*=\s*"([^"]*)"`),
		regexp.MustCompile(`publicPath\s*:\s*"([^"]*)"`),
	}

	// Suffix extractor: what comes after the mapping lookup
	suffixRe = regexp.MustCompile(`\]\s*\+\s*"([^"]*\.js)"`)
)

func init() {
	patterns := []string{
		// Standard chunk mapping: {0:"hash"}[e]+".js" or ".chunk.js"
		`\{[^{}]{1,500}\}\s*\[[^\]]*\]\s*\+\s*"[^"]*\.js"`,
		// Large chunk mapping (up to 5000 chars)
		`\{[\s\S]{1,5000}?\}\s*\[[^\]]*\]\s*\+\s*"[^"]*\.js"`,
	}
	for _, p := range patterns {
		re, err := regexp2.Compile(p, 0)
		if err == nil {
			re.MatchTimeout = 10 * time.Second
			chunkPatterns = append(chunkPatterns, re)
		}
	}
}

// ChunkInfo represents a discovered webpack chunk JS file.
type ChunkInfo struct {
	ChunkID string
	Hash    string
	URL     string
}

// detectWebpackChunks scans JS content for webpack chunk mappings and returns chunk URLs.
func detectWebpackChunks(jsContent string, sourceURL string, baseURL *url.URL) []ChunkInfo {
	if !quickCheckRe.MatchString(jsContent) {
		return nil
	}

	var allChunks []ChunkInfo
	seen := make(map[string]bool)

	publicPath := findPublicPath(jsContent)
	jsBase := deriveBaseFromJSURL(sourceURL)

	for _, pattern := range chunkPatterns {
		m, err := pattern.FindStringMatch(jsContent)
		for err == nil && m != nil {
			matched := m.String()

			// Extract suffix from the match context (e.g., ".js", ".chunk.js")
			suffix := extractSuffix(matched)

			// Extract key-value pairs from the mapping object
			mappings := extractKVMappings(matched)

			for _, hash := range mappings {
				chunkURL := constructChunkURL(hash, suffix, publicPath, jsBase, baseURL)
				if chunkURL != "" && !seen[chunkURL] {
					seen[chunkURL] = true
					allChunks = append(allChunks, ChunkInfo{Hash: hash, URL: chunkURL})
				}
			}

			m, err = pattern.FindNextMatch(m)
		}

		// If we found chunks with the first (simpler) pattern, skip the greedy one
		if len(allChunks) > 0 {
			break
		}
	}

	return allChunks
}

func findPublicPath(jsContent string) string {
	for _, re := range publicPathPatterns {
		m := re.FindStringSubmatch(jsContent)
		if m != nil {
			return m[1]
		}
	}
	return ""
}

func deriveBaseFromJSURL(jsURL string) string {
	parsed, err := url.Parse(jsURL)
	if err != nil {
		return ""
	}
	parsed.Path = path.Dir(parsed.Path)
	if !strings.HasSuffix(parsed.Path, "/") {
		parsed.Path += "/"
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func extractSuffix(matched string) string {
	m := suffixRe.FindStringSubmatch(matched)
	if m != nil {
		return m[1]
	}
	return ".js"
}

func extractKVMappings(matched string) map[string]string {
	// Find the object portion: everything between first { and last }
	start := strings.Index(matched, "{")
	end := strings.LastIndex(matched, "}")
	if start < 0 || end < 0 || end <= start {
		return nil
	}
	objStr := matched[start : end+1]

	result := make(map[string]string)
	matches := kvRe.FindAllStringSubmatch(objStr, -1)
	for _, m := range matches {
		key := m[1]
		val := m[2]
		// Skip empty values or values that look like code, not hashes
		if val == "" || strings.ContainsAny(val, "(){}[];") {
			continue
		}
		result[key] = val
	}
	return result
}

func constructChunkURL(hash, suffix, publicPath, jsBase string, baseURL *url.URL) string {
	// Build the relative path: hash + suffix (suffix already contains .js)
	var relPath string
	if strings.Contains(suffix, ".") && !strings.HasPrefix(suffix, ".") {
		// suffix is like "chunk.js" — hash is the prefix
		relPath = hash + "." + suffix
	} else {
		// suffix is like ".js" or ".chunk.js"
		relPath = hash + suffix
	}

	// Try publicPath first
	if publicPath != "" {
		base, err := url.Parse(publicPath)
		if err == nil {
			if base.IsAbs() {
				ref, _ := url.Parse(relPath)
				return base.ResolveReference(ref).String()
			}
			// Relative publicPath — resolve against page base
			combined := publicPath + relPath
			ref, err := url.Parse(combined)
			if err == nil {
				return baseURL.ResolveReference(ref).String()
			}
		}
	}

	// Fallback: resolve against the JS file's directory
	if jsBase != "" {
		jb, err := url.Parse(jsBase)
		if err == nil {
			ref, _ := url.Parse(relPath)
			return jb.ResolveReference(ref).String()
		}
	}

	// Last resort: resolve against page base
	ref, err := url.Parse(relPath)
	if err != nil {
		return ""
	}
	return baseURL.ResolveReference(ref).String()
}
