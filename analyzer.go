package main

import (
	"regexp"
	"strings"
)

// Match represents a single rule match found in JS content.
type Match struct {
	RuleName  string `json:"rule_name"`
	Group     string `json:"group"`
	Color     string `json:"color"`
	Matched   string `json:"matched"`
	SourceURL string `json:"source_url"`
	Sensitive bool   `json:"sensitive"`
}

const maxMatchesPerRule = 50
const maxMatchLen = 200

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// analyzeContent applies all compiled rules to JS content and returns matches.
func analyzeContent(content string, sourceURL string, rules []CompiledRule) []Match {
	var results []Match

	for _, rule := range rules {
		var ruleMatches []string

		if rule.Engine == "dfa" && rule.FRegexRE2 != nil {
			matches := rule.FRegexRE2.FindAllString(content, maxMatchesPerRule*2)
			ruleMatches = append(ruleMatches, matches...)
		} else if rule.FRegexNFA != nil {
			m, err := rule.FRegexNFA.FindStringMatch(content)
			count := 0
			for err == nil && m != nil && count < maxMatchesPerRule*2 {
				ruleMatches = append(ruleMatches, m.String())
				count++
				m, err = rule.FRegexNFA.FindNextMatch(m)
			}
		}

		if len(ruleMatches) == 0 {
			continue
		}

		// Apply secondary regex filter if present
		if rule.SRegexRE2 != nil || rule.SRegexNFA != nil {
			ruleMatches = filterWithSecondary(ruleMatches, rule)
		}

		// Deduplicate
		seen := make(map[string]bool)
		count := 0
		for _, matched := range ruleMatches {
			matched = strings.TrimSpace(matched)
			if matched == "" || seen[matched] {
				continue
			}
			seen[matched] = true
			count++
			if count > maxMatchesPerRule {
				break
			}
			results = append(results, Match{
				RuleName:  rule.Name,
				Group:     rule.Group,
				Color:     rule.Color,
				Matched:   truncate(matched, maxMatchLen),
				SourceURL: sourceURL,
				Sensitive: rule.Sensitive,
			})
		}
	}

	return results
}

func filterWithSecondary(matches []string, rule CompiledRule) []string {
	var filtered []string
	for _, m := range matches {
		if matchesSecondary(m, rule) {
			filtered = append(filtered, m)
		}
	}
	return filtered
}

func matchesSecondary(s string, rule CompiledRule) bool {
	if rule.Engine == "dfa" && rule.SRegexRE2 != nil {
		return rule.SRegexRE2.MatchString(s)
	}
	if rule.SRegexNFA != nil {
		ok, err := rule.SRegexNFA.MatchString(s)
		return err == nil && ok
	}
	return true
}

// extractChunkURLsFromAnalysis extracts webpack chunk URLs from "Create Script" rule matches.
// This is used as a fallback/supplement to the direct detection in extractor.go.
func extractChunkURLsFromAnalysis(matches []Match) []string {
	kvRe := regexp.MustCompile(`"?([\w].*?)"?:"(.*?)"`)
	var urls []string
	for _, m := range matches {
		if m.RuleName != "Create Script" {
			continue
		}
		kvMatches := kvRe.FindAllStringSubmatch(m.Matched, -1)
		for _, kv := range kvMatches {
			if len(kv) >= 3 && kv[2] != "" {
				urls = append(urls, kv[2])
			}
		}
	}
	return urls
}
