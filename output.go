package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"net/url"
)

// ANSI color codes
var colorMap = map[string]string{
	"red":     "\033[31m",
	"green":   "\033[32m",
	"yellow":  "\033[33m",
	"cyan":    "\033[36m",
	"magenta": "\033[35m",
	"orange":  "\033[38;5;208m",
	"gray":    "\033[90m",
	"pink":    "\033[38;5;213m",
}

const (
	colorReset = "\033[0m"
	colorBold  = "\033[1m"
	colorWhite = "\033[97m"
	colorRed   = "\033[31m"
	colorGreen = "\033[32m"
	colorCyan  = "\033[36m"
	colorYellow = "\033[33m"
)

func ansiColor(color string) string {
	if c, ok := colorMap[color]; ok {
		return c
	}
	return ""
}

func printBanner() {
	fmt.Println(colorBold + colorCyan + `
 __      __      _                    _      ___  ___   ___
 \ \    / /___ _| |__ _ __  __ _ __| |__  | _ \/ _ \ / __|
  \ \/\/ / -_) '_ \ '_ \/ _' / _| / /  |  _/ (_) | (__
   \_/\_/\___|_.__/ .__/\__,_\__|_\_\  |_|  \___/ \___|
                  |_|   Webpack Extract CLI - by poc
` + colorReset)
}

// ScriptResult holds analysis results for a single JS file.
type ScriptResult struct {
	URL        string  `json:"url"`
	IsInline   bool    `json:"is_inline"`
	ContentLen int     `json:"content_length"`
	Matches    []Match `json:"matches,omitempty"`
	IsChunk    bool    `json:"is_chunk"`
	LocalPath  string  `json:"local_path,omitempty"`
}

// URLResult holds all results for a target URL.
type URLResult struct {
	TargetURL    string         `json:"target_url"`
	Timestamp    string         `json:"timestamp"`
	TotalScripts int            `json:"total_scripts"`
	ChunksFound  int            `json:"chunks_found"`
	TotalMatches int            `json:"total_matches"`
	Scripts      []ScriptResult `json:"scripts,omitempty"`
	Errors       []string       `json:"errors,omitempty"`
}

// Report is the top-level JSON report structure.
type Report struct {
	GeneratedAt string      `json:"generated_at"`
	TotalURLs   int         `json:"total_urls"`
	Results     []URLResult `json:"results"`
	Summary     Summary     `json:"summary"`
}

type Summary struct {
	TotalURLs      int            `json:"total_urls_scanned"`
	TotalScripts   int            `json:"total_scripts_analyzed"`
	TotalChunks    int            `json:"total_chunks_discovered"`
	TotalMatches   int            `json:"total_matches"`
	MatchesByGroup map[string]int `json:"matches_by_group"`
}

func printURLHeader(targetURL string) {
	fmt.Printf("\n%s%s[*] Target: %s%s\n", colorBold, colorWhite, targetURL, colorReset)
}

func printInfo(format string, args ...interface{}) {
	fmt.Printf("%s[+]%s %s\n", colorGreen, colorReset, fmt.Sprintf(format, args...))
}

func printWarn(format string, args ...interface{}) {
	fmt.Printf("%s[!]%s %s\n", colorYellow, colorReset, fmt.Sprintf(format, args...))
}

func printError(format string, args ...interface{}) {
	fmt.Printf("%s[-]%s %s\n", colorRed, colorReset, fmt.Sprintf(format, args...))
}

func printResults(matches []Match) {
	if len(matches) == 0 {
		printInfo("No sensitive information found")
		return
	}

	// Group matches by rule group
	grouped := make(map[string][]Match)
	var groupOrder []string
	for _, m := range matches {
		if _, exists := grouped[m.Group]; !exists {
			groupOrder = append(groupOrder, m.Group)
		}
		grouped[m.Group] = append(grouped[m.Group], m)
	}

	fmt.Printf("%s%s[!] Analysis Results (%d matches):%s\n", colorBold, colorYellow, len(matches), colorReset)

	for _, group := range groupOrder {
		gMatches := grouped[group]
		fmt.Printf("  %s%s[%s] (%d)%s\n", colorBold, colorWhite, group, len(gMatches), colorReset)

		// Sub-group by rule name
		byRule := make(map[string][]Match)
		var ruleOrder []string
		for _, m := range gMatches {
			if _, exists := byRule[m.RuleName]; !exists {
				ruleOrder = append(ruleOrder, m.RuleName)
			}
			byRule[m.RuleName] = append(byRule[m.RuleName], m)
		}

		for _, ruleName := range ruleOrder {
			ruleMatches := byRule[ruleName]
			color := ansiColor(ruleMatches[0].Color)
			// Show up to 5 matches per rule in terminal
			showCount := len(ruleMatches)
			if showCount > 5 {
				showCount = 5
			}
			for i := 0; i < showCount; i++ {
				m := ruleMatches[i]
				source := filepath.Base(m.SourceURL)
				if source == "." || source == "" {
					source = "inline"
				}
				fmt.Printf("    %s%-22s%s %s  %s(%s)%s\n",
					color, m.RuleName, colorReset,
					truncate(m.Matched, 80),
					colorMap["gray"], source, colorReset)
			}
			if len(ruleMatches) > 5 {
				fmt.Printf("    %s... and %d more %s matches%s\n",
					colorMap["gray"], len(ruleMatches)-5, ruleName, colorReset)
			}
		}
	}
}

func printSummary(report Report) {
	s := report.Summary
	fmt.Printf("\n%s%s========== Summary ==========%s\n", colorBold, colorCyan, colorReset)
	fmt.Printf("  URLs scanned:       %d\n", s.TotalURLs)
	fmt.Printf("  Scripts analyzed:   %d\n", s.TotalScripts)
	fmt.Printf("  Chunks discovered:  %d\n", s.TotalChunks)
	fmt.Printf("  Total matches:      %d\n", s.TotalMatches)
	if len(s.MatchesByGroup) > 0 {
		fmt.Printf("  Matches by group:\n")
		for g, c := range s.MatchesByGroup {
			fmt.Printf("    %-25s %d\n", g, c)
		}
	}
	fmt.Println()
}

// writeReport writes the JSON report to the output directory.
func writeReport(report Report, outputDir string) error {
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	reportPath := filepath.Join(outputDir, "report.json")
	if err := os.WriteFile(reportPath, data, 0644); err != nil {
		return err
	}
	printInfo("Report saved to %s", reportPath)
	return nil
}

// saveJSFile saves JS content to a local file organized by hostname.
func saveJSFile(content string, jsURL string, outputDir string) (string, error) {
	parsed, err := url.Parse(jsURL)
	if err != nil {
		return "", err
	}

	host := parsed.Hostname()
	if host == "" {
		host = "unknown"
	}

	// Sanitize path
	p := parsed.Path
	if p == "" || p == "/" {
		p = "/index.js"
	}

	// Remove leading slash for filepath join
	p = strings.TrimPrefix(p, "/")

	// Sanitize characters
	p = strings.Map(func(r rune) rune {
		if r == '<' || r == '>' || r == ':' || r == '|' || r == '?' || r == '*' {
			return '_'
		}
		return r
	}, p)

	fullPath := filepath.Join(outputDir, host, p)
	dir := filepath.Dir(fullPath)

	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}

	if err := os.WriteFile(fullPath, []byte(content), 0644); err != nil {
		return "", err
	}

	return fullPath, nil
}
