package main

import (
	"fmt"
	"regexp"
	"time"

	"github.com/dlclark/regexp2"
)

type Rule struct {
	Name      string `json:"name"`
	Loaded    bool   `json:"loaded"`
	FRegex    string `json:"f_regex"`
	SRegex    string `json:"s_regex"`
	Format    string `json:"format"`
	Color     string `json:"color"`
	Scope     string `json:"scope"`
	Engine    string `json:"engine"`
	Sensitive bool   `json:"sensitive"`
}

type RuleGroup struct {
	Group string `json:"group"`
	Rules []Rule `json:"rule"`
}

// CompiledRule holds a pre-compiled rule ready for matching.
type CompiledRule struct {
	Name      string
	Group     string
	Color     string
	Sensitive bool
	Format    string
	Engine    string
	// For DFA (RE2) rules
	FRegexRE2 *regexp.Regexp
	SRegexRE2 *regexp.Regexp
	// For NFA (Perl-compatible) rules
	FRegexNFA *regexp2.Regexp
	SRegexNFA *regexp2.Regexp
}

func defaultRuleGroups() []RuleGroup {
	return []RuleGroup{
		{
			Group: "Fingerprint",
			Rules: []Rule{
				{Name: "Shiro", Loaded: true, FRegex: `(=deleteMe|rememberMe=)`, SRegex: "", Format: "{0}", Color: "green", Scope: "any header", Engine: "dfa", Sensitive: true},
				{Name: "JSON Web Token", Loaded: true, FRegex: `(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}|eyJ[A-Za-z0-9_\/+-]{10,}\.[A-Za-z0-9._\/+-]{10,})`, SRegex: "", Format: "{0}", Color: "green", Scope: "any", Engine: "nfa", Sensitive: true},
				{Name: "Swagger UI", Loaded: true, FRegex: `((swagger-ui.html)|(\"swagger\":)|(Swagger UI)|(swaggerUi)|(swaggerVersion))`, SRegex: "", Format: "{0}", Color: "red", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "Ueditor", Loaded: true, FRegex: `(ueditor\.(config|all)\.js)`, SRegex: "", Format: "{0}", Color: "green", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "Druid", Loaded: true, FRegex: `(Druid Stat Index)`, SRegex: "", Format: "{0}", Color: "orange", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "PDF.js Viewer", Loaded: true, FRegex: `(pdf.worker)`, SRegex: "", Format: "{0}", Color: "green", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "Vite DevMode", Loaded: true, FRegex: `(/@vite/client)`, SRegex: "", Format: "{0}", Color: "red", Scope: "response body", Engine: "dfa", Sensitive: true},
			},
		},
		{
			Group: "Maybe Vulnerability",
			Rules: []Rule{
				{Name: "Java Deserialization", Loaded: true, FRegex: `(javax\.faces\.ViewState)`, SRegex: "", Format: "{0}", Color: "yellow", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "Debug Logic Parameters", Loaded: true, FRegex: `((access=)|(adm=)|(admin=)|(alter=)|(cfg=)|(clone=)|(config=)|(create=)|(dbg=)|(debug=)|(delete=)|(disable=)|(edit=)|(enable=)|(exec=)|(execute=)|(grant=)|(load=)|(make=)|(modify=)|(rename=)|(reset=)|(root=)|(shell=)|(test=)|(toggl=))`, SRegex: "", Format: "{0}", Color: "cyan", Scope: "request", Engine: "dfa", Sensitive: false},
				{Name: "URL As A Value", Loaded: true, FRegex: `(=(https?)(://|%3a%2f%2f))`, SRegex: "", Format: "{0}", Color: "cyan", Scope: "any", Engine: "nfa", Sensitive: false},
				{Name: "Upload Form", Loaded: true, FRegex: `(type\=\"file\")`, SRegex: "", Format: "{0}", Color: "yellow", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "DoS Parameters", Loaded: true, FRegex: `((size=)|(page=)|(num=)|(limit=)|(start=)|(end=)|(count=))`, SRegex: "", Format: "{0}", Color: "cyan", Scope: "request", Engine: "dfa", Sensitive: false},
				{Name: "Passwd File", Loaded: true, FRegex: `(/root:/bin/bash)`, SRegex: "", Format: "{0}", Color: "red", Scope: "response body", Engine: "dfa", Sensitive: true},
				{Name: "Win.ini File", Loaded: true, FRegex: `(for 16-bit app)`, SRegex: "", Format: "{0}", Color: "red", Scope: "response body", Engine: "dfa", Sensitive: true},
			},
		},
		{
			Group: "Basic Information",
			Rules: []Rule{
				{Name: "Email", Loaded: true, FRegex: `(\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,5}\b)`, SRegex: `^((?!.*\.(jpg|jpeg|png|gif|bmp|webp|svg|tiff|ico?)$).*@.*\..*)$`, Format: "{0}", Color: "yellow", Scope: "response", Engine: "nfa", Sensitive: false},
				{Name: "Chinese IDCard", Loaded: true, FRegex: `[^0-9]((\d{8}(0\d|10|11|12)([0-2]\d|30|31)\d{3}$)|(\d{6}(18|19|20)\d{2}(0[1-9]|10|11|12)([0-2]\d|30|31)\d{3}(\d|X|x)))[^0-9]`, SRegex: "", Format: "{0}", Color: "orange", Scope: "response body", Engine: "nfa", Sensitive: true},
				{Name: "Chinese Mobile Number", Loaded: true, FRegex: `[^\w]((?:(?:\+|0{0,2})86)?1(?:(?:3[\d])|(?:4[5-79])|(?:5[0-35-9])|(?:6[5-7])|(?:7[0-8])|(?:8[\d])|(?:9[189]))\d{8})[^\w]`, SRegex: "", Format: "{0}", Color: "orange", Scope: "response body", Engine: "nfa", Sensitive: false},
				{Name: "Internal IP Address", Loaded: true, FRegex: `[^0-9]((127\.0\.0\.1)|(10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(172\.((1[6-9])|(2\d)|(3[01]))\.\d{1,3}\.\d{1,3})|(192\.168\.\d{1,3}\.\d{1,3}))`, SRegex: "", Format: "{0}", Color: "cyan", Scope: "response", Engine: "nfa", Sensitive: true},
				{Name: "MAC Address", Loaded: true, FRegex: `(^([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5})|[^a-zA-Z0-9]([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5}))`, SRegex: "", Format: "{0}", Color: "green", Scope: "response", Engine: "nfa", Sensitive: true},
			},
		},
		{
			Group: "Sensitive Information",
			Rules: []Rule{
				{Name: "Cloud Key", Loaded: true, FRegex: `(((access)(|-|_)(key)(|-|_)(id|secret))|(LTAI[a-z0-9]{12,20}))`, SRegex: "", Format: "{0}", Color: "yellow", Scope: "any", Engine: "nfa", Sensitive: false},
				{Name: "Windows File/Dir Path", Loaded: true, FRegex: `[^\w]([a-zA-Z]:\\\\?(?:[^<>:/\\|?*]+\\\\?)*)([^<>:/\\|?*]+(?:\.[^<>:/\\|?*]+)?)`, SRegex: "", Format: "{0}", Color: "green", Scope: "response", Engine: "nfa", Sensitive: true},
				{Name: "Password Field", Loaded: true, FRegex: `(((|\\)(|'|")(|[.\w]{1,32})([p](ass|wd|asswd|assword))(|[.\w]{1,32})(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2}|[\)]{0,1}\.val\()( |)(|\\)('|")([^'"]+?)(|\\)('|")(|,|\)))|((|\\)('|")([^'"]+?)(|\\)('|")(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2})( |)(|[.\w]{1,32})([p](ass|wd|asswd|assword))(|[.\w]{1,32})(|\\)(|'|")))`, SRegex: "", Format: "{0}", Color: "yellow", Scope: "response body", Engine: "nfa", Sensitive: false},
				{Name: "Username Field", Loaded: true, FRegex: `(((|\\)(|'|")(|[.\w]{1,32})(([u](ser|name|sername))|(account)|((((create|update)((d|r)|(by|on|at)))|(creator))))(|[.\w]{1,32})(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2}|[\)]{0,1}\.val\()( |)(|\\)('|")([^'"]+?)(|\\)('|")(|,|\)))|((|\\)('|")([^'"]+?)(|\\)('|")(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2})( |)(|[.\w]{1,32})(([u](ser|name|sername))|(account)|((((create|update)((d|r)|(by|on|at)))|(creator))))(|[.\w]{1,32})(|\\)(|'|")))`, SRegex: "", Format: "{0}", Color: "green", Scope: "response body", Engine: "nfa", Sensitive: false},
				{Name: "WeCom Key", Loaded: true, FRegex: `((corp)(id|secret))`, SRegex: "", Format: "{0}", Color: "green", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "JDBC Connection", Loaded: true, FRegex: `(jdbc:[a-z:]+://[a-z0-9.\-_:;=/@?,&]+)`, SRegex: "", Format: "{0}", Color: "yellow", Scope: "any", Engine: "nfa", Sensitive: false},
				{Name: "Authorization Header", Loaded: true, FRegex: `((basic [a-z0-9=:_\+\/-]{5,100})|(bearer [a-z0-9_.=:_\+\/-]{5,100}))`, SRegex: "", Format: "{0}", Color: "yellow", Scope: "response body", Engine: "nfa", Sensitive: false},
				{Name: "Sensitive Field", Loaded: true, FRegex: `(((|\\)(|'|")(|[.\w]{1,32})(key|secret|token|config|auth|access|admin|ticket)(|[.\w]{1,32})(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2}|[\)]{0,1}\.val\()( |)(|\\)('|")([^'"]+?)(|\\)('|")(|,|\)))|((|\\)('|")([^'"]+?)(|\\)('|")(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2})( |)(|[.\w]{1,32})(key|secret|token|config|auth|access|admin|ticket)(|[.\w]{1,32})(|\\)(|'|")))`, SRegex: "", Format: "{0}", Color: "yellow", Scope: "response", Engine: "nfa", Sensitive: false},
				{Name: "Mobile Number Field", Loaded: true, FRegex: `(((|\\)(|'|")(|[.\w]{1,32})(mobile|phone|sjh|shoujihao|concat)(|[.\w]{1,32})(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2}|[\)]{0,1}\.val\()( |)(|\\)('|")([^'"]+?)(|\\)('|")(|,|\)))|((|\\)('|")([^'"]+?)(|\\)('|")(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2})( |)(|[.\w]{1,32})(mobile|phone|sjh|shoujihao|concat)(|[.\w]{1,32})(|\\)(|'|")))`, SRegex: "", Format: "{0}", Color: "green", Scope: "response body", Engine: "nfa", Sensitive: false},
				{Name: "Userinfo In Link", Loaded: true, FRegex: "(?:\"|'|`)(((?:[a-zA-Z]{1,10}://|//)[^\"'/]{1,}\\.[a-zA-Z]{2,}[^\"']{0,})|((?:/|\\.\\./|\\./)[^\"'><,;|*()(%%$^/\\\\\\[\\]][^\"'><,;|()]{1,})|([a-zA-Z0-9_\\-/]{1,}/[a-zA-Z0-9_\\-/]{1,}\\.(?:[a-zA-Z]{1,4}|action)(?:[\\?|#][^\"|']{0,}|))|([a-zA-Z0-9_\\-/]{1,}/[a-zA-Z0-9_\\-/]{3,}(?:[\\?|#][^\"|']{0,}|))|([a-zA-Z0-9_\\-]{1,}\\.(?:\\w)(?:[\\?|#][^\"|']{0,}|)))(?:\"|'|`)", SRegex: `((([p](ass|wd|asswd|assword))|(([u](ser|name|sername))|(account)|((((create|update)((d|r)|(by|on|at)))|(creator)))))=[.\w]{1,32})`, Format: "{0}", Color: "green", Scope: "response body", Engine: "nfa", Sensitive: false},
			},
		},
		{
			Group: "Other",
			Rules: []Rule{
				{Name: "Linkfinder", Loaded: true, FRegex: "(?:\"|'|`)(((?:[a-zA-Z]{1,10}://|//)[^\"'/]{1,}\\.[a-zA-Z]{2,}[^\"']{0,})|((?:/|\\.\\./|\\./)[^\"'><,;|*()(%%$^/\\\\\\[\\]][^\"'><,;|()]{1,})|([a-zA-Z0-9_\\-/]{1,}/[a-zA-Z0-9_\\-/]{1,}\\.(?:[a-zA-Z]{1,4}|action)(?:[\\?|#][^\"|']{0,}|))|([a-zA-Z0-9_\\-/]{1,}/[a-zA-Z0-9_\\-/]{3,}(?:[\\?|#][^\"|']{0,}|))|([a-zA-Z0-9_\\-]{1,}\\.(?:\\w)(?:[\\?|#][^\"|']{0,}|)))(?:\"|'|`)", SRegex: "", Format: "{0}", Color: "gray", Scope: "response body", Engine: "nfa", Sensitive: true},
				{Name: "Source Map", Loaded: true, FRegex: `(\.js\.map)`, SRegex: "", Format: "{0}", Color: "pink", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "Create Script", Loaded: true, FRegex: `(\{[^{}]*\}\s*\[[^\]]*\]\s*\+\s*"[^"]*\.js"|\{[\s\S]{0,5000}?\}\s*\[[^\]]*\]\s*\+\s*"[^"]*\.js")`, SRegex: `"?([\w].*?)"?:"(.*?)"`, Format: "{0}.{1}", Color: "green", Scope: "response body", Engine: "nfa", Sensitive: false},
				{Name: "URL Schemes", Loaded: true, FRegex: `(\b(?![\w]{0,10}?https?://)(([A-Za-z0-9-\.]{1,20})://([-\w+&@#/%?=~_|!:,.;]*[-\w+&@#/%=~_|])?))`, SRegex: "", Format: "{0}", Color: "yellow", Scope: "response body", Engine: "nfa", Sensitive: false},
				{Name: "Router Push", Loaded: true, FRegex: `(\$router\.push)`, SRegex: "", Format: "{0}", Color: "magenta", Scope: "response body", Engine: "dfa", Sensitive: false},
				{Name: "All URL", Loaded: true, FRegex: `(https?://[-A-Za-z0-9+&@#/%?=~_|!:,.;\x{4E00}-\x{9FFF}]+[-A-Za-z0-9+&@#/%=~_|])`, SRegex: "", Format: "{0}", Color: "gray", Scope: "response body", Engine: "nfa", Sensitive: true},
				{Name: "302 Location", Loaded: true, FRegex: `Location: (.*?)\r\n`, SRegex: "", Format: "{0}", Color: "gray", Scope: "response header", Engine: "nfa", Sensitive: false},
			},
		},
	}
}

// compileRules compiles all loaded rules that apply to response body / response / any scopes.
func compileRules(groups []RuleGroup) []CompiledRule {
	var compiled []CompiledRule
	for _, g := range groups {
		for _, r := range g.Rules {
			if !r.Loaded {
				continue
			}
			// Skip request-only and header-only scopes
			switch r.Scope {
			case "request", "request line", "any header", "response header":
				continue
			}

			cr := CompiledRule{
				Name:      r.Name,
				Group:     g.Group,
				Color:     r.Color,
				Sensitive: r.Sensitive,
				Format:    r.Format,
				Engine:    r.Engine,
			}

			if r.Engine == "dfa" {
				re, err := regexp.Compile(r.FRegex)
				if err != nil {
					fmt.Printf("[WARN] Failed to compile DFA rule %q: %v\n", r.Name, err)
					continue
				}
				cr.FRegexRE2 = re
				if r.SRegex != "" {
					sre, err := regexp.Compile(r.SRegex)
					if err != nil {
						fmt.Printf("[WARN] Failed to compile DFA s_regex for %q: %v\n", r.Name, err)
					} else {
						cr.SRegexRE2 = sre
					}
				}
			} else {
				re, err := regexp2.Compile(r.FRegex, regexp2.RE2)
				if err != nil {
					// Fallback: try without RE2 mode
					re, err = regexp2.Compile(r.FRegex, 0)
					if err != nil {
						fmt.Printf("[WARN] Failed to compile NFA rule %q: %v\n", r.Name, err)
						continue
					}
				}
				re.MatchTimeout = 5 * time.Second
				cr.FRegexNFA = re
				if r.SRegex != "" {
					sre, err := regexp2.Compile(r.SRegex, regexp2.RE2)
					if err != nil {
						sre, err = regexp2.Compile(r.SRegex, 0)
						if err != nil {
							fmt.Printf("[WARN] Failed to compile NFA s_regex for %q: %v\n", r.Name, err)
						}
					}
					if sre != nil {
						sre.MatchTimeout = 5 * time.Second
						cr.SRegexNFA = sre
					}
				}
			}

			compiled = append(compiled, cr)
		}
	}
	return compiled
}
