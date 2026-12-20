// DEADHAND Native Go Request-Clustered Declarative YAML Plugin Runner (plugins/*.yaml)
// SPDX-License-Identifier: MIT
// Features: Lexical indentation/quote/block-scalar YAML parser, KB Pre-Flight Gating,
// Structural-Hash Dual-Baseline Calibration, Regex/Header Matchers, and HTTP Clustering.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type YamlPluginRule struct {
	ID                string            `json:"id"`
	Title             string            `json:"title"`
	Category          string            `json:"category"`
	Severity          string            `json:"severity"`
	CVSS              float64           `json:"cvss"`
	CWE               string            `json:"cwe"`
	OWASP             string            `json:"owasp,omitempty"`
	QoD               string            `json:"qod,omitempty"`
	PassiveOnly       bool              `json:"passive_only,omitempty"`
	Method            string            `json:"method"`
	Path              string            `json:"path"`
	Status            int               `json:"status"`
	MinBytes          int               `json:"min_bytes"`
	Headers           map[string]string `json:"headers,omitempty"`
	MandatoryKeys     []string          `json:"mandatory_keys,omitempty"`
	ExcludedKeys      []string          `json:"excluded_keys,omitempty"`
	RequiredPorts     []int             `json:"required_ports,omitempty"`
	TechAny           []string          `json:"tech_any,omitempty"`
	ContentTypeAny    []string          `json:"content_type_any,omitempty"`
	HeaderMatchAny    []string          `json:"header_match_any,omitempty"`
	HeaderAny         []string          `json:"header_any,omitempty"`
	MatchAll          []string          `json:"match_all,omitempty"`
	MatchAny          []string          `json:"match_any,omitempty"`
	MatchRegex        []string          `json:"match_regex,omitempty"`
	ExcludeAny        []string          `json:"exclude_any,omitempty"`
	NegativeStatus    []int             `json:"negative_status,omitempty"`
	NegativeWords     []string          `json:"negative_words,omitempty"`
	NegativeHeaderAny []string          `json:"negative_header_any,omitempty"`
	NegativeRegex     []string          `json:"negative_regex,omitempty"`
	MatchersCondition  string                  `json:"matchers_condition,omitempty"`
	Body               string                  `json:"body,omitempty"`
	StatusAny          []int                   `json:"status_any,omitempty"`
	StopAtFirstMatch   bool                    `json:"stop_at_first_match,omitempty"`
	CookieReuse        bool                    `json:"cookie_reuse,omitempty"`
	FollowRedirects    bool                    `json:"follow_redirects,omitempty"`
	Extractors         []YamlExtractorSpec     `json:"extractors,omitempty"`
	VersionConstraints []YamlVersionConstraint `json:"version_constraints,omitempty"`
	Steps              []YamlPluginStep        `json:"steps,omitempty"`
	Remediation        string                  `json:"remediation"`
	compiledRegex     []*regexp.Regexp
	compiledRegexLit  []string
	compiledNegRegex  []*regexp.Regexp
	compiledNegLit    []string
}

type YamlPluginFinding struct {
	PluginID    string  `json:"plugin_id"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	CWE         string  `json:"cwe"`
	OWASP       string  `json:"owasp,omitempty"`
	QoD         string  `json:"qod,omitempty"`
	Asset       string  `json:"asset"`
	BodyLength  int     `json:"body_length,omitempty"`
	Evidence    string  `json:"evidence"`
	Remediation string  `json:"remediation"`
	Confidence  int     `json:"confidence"`
}

type YamlPluginRunReport struct {
	ABI              int                 `json:"abi"`
	LoadedRules      int                 `json:"loaded_rules"`
	EligibleRules    int                 `json:"eligible_rules"`
	ClusteredFetches int                 `json:"clustered_fetches"`
	Findings         []YamlPluginFinding `json:"findings"`
}

func stripInlineYamlComment(s string) string {
	inSQ := false
	inDQ := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inDQ && c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if !inDQ && c == '\'' {
			if inSQ && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSQ = !inSQ
			continue
		}
		if !inSQ && c == '"' {
			inDQ = !inDQ
			continue
		}
		if !inSQ && !inDQ && c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimRight(s[:i], " \t")
		}
	}
	return strings.TrimRight(s, " \t")
}

func splitYamlKeyValue(line string) (string, string, bool) {
	inSQ := false
	inDQ := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inDQ && c == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if !inDQ && c == '\'' {
			inSQ = !inSQ
			continue
		}
		if !inSQ && c == '"' {
			inDQ = !inDQ
			continue
		}
		if !inSQ && !inDQ && c == ':' && (i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t') {
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
		}
	}
	return "", "", false
}

func decodeYamlScalar(raw string) string {
	s := strings.TrimSpace(stripInlineYamlComment(raw))
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"', '\\', '/':
					b.WriteByte(inner[i])
				default:
					b.WriteByte('\\')
					b.WriteByte(inner[i])
				}
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String()
	}
	return s
}

func parseFlowSequence(raw string) ([]string, bool) {
	s := strings.TrimSpace(stripInlineYamlComment(raw))
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, false
	}
	inner := s[1 : len(s)-1]
	var items []string
	var cur strings.Builder
	inSQ, inDQ := false, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inDQ && c == '\\' && i+1 < len(inner) {
			cur.WriteByte(c)
			cur.WriteByte(inner[i+1])
			i++
			continue
		}
		if !inDQ && c == '\'' {
			inSQ = !inSQ
		} else if !inSQ && c == '"' {
			inDQ = !inDQ
		} else if !inSQ && !inDQ && c == ',' {
			if v := decodeYamlScalar(cur.String()); v != "" {
				items = append(items, v)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if v := decodeYamlScalar(cur.String()); v != "" {
		items = append(items, v)
	}
	return items, true
}

func countLeadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func assignYamlListItem(r *YamlPluginRule, listKey string, item string) {
	if item == "" {
		return
	}
	switch listKey {
	case "mandatory_keys":
		r.MandatoryKeys = append(r.MandatoryKeys, item)
	case "excluded_keys":
		r.ExcludedKeys = append(r.ExcludedKeys, item)
	case "required_ports":
		if p, err := strconv.Atoi(strings.TrimSpace(item)); err == nil && p > 0 {
			r.RequiredPorts = append(r.RequiredPorts, p)
		}
	case "tech_any":
		r.TechAny = append(r.TechAny, item)
	case "content_type_any":
		r.ContentTypeAny = append(r.ContentTypeAny, item)
	case "header_match_any", "header_any":
		r.HeaderMatchAny = append(r.HeaderMatchAny, item)
	case "match_all":
		r.MatchAll = append(r.MatchAll, item)
	case "match_any":
		r.MatchAny = append(r.MatchAny, item)
	case "match_regex":
		r.MatchRegex = append(r.MatchRegex, item)
	case "exclude_any":
		r.ExcludeAny = append(r.ExcludeAny, item)
	case "negative_words":
		r.NegativeWords = append(r.NegativeWords, item)
	case "negative_header_any":
		r.NegativeHeaderAny = append(r.NegativeHeaderAny, item)
	case "negative_regex":
		r.NegativeRegex = append(r.NegativeRegex, item)
	case "negative_status":
		if st, err := strconv.Atoi(strings.TrimSpace(item)); err == nil && st >= 100 && st <= 599 {
			r.NegativeStatus = append(r.NegativeStatus, st)
		}
	case "status_any":
		if st, err := strconv.Atoi(strings.TrimSpace(item)); err == nil && st >= 100 && st <= 599 {
			r.StatusAny = append(r.StatusAny, st)
		}
	}
}

func assignYamlScalarField(r *YamlPluginRule, key string, val string) {
	switch key {
	case "id":
		r.ID = val
	case "title":
		r.Title = val
	case "category":
		r.Category = val
	case "severity":
		r.Severity = val
	case "cvss":
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			r.CVSS = f
		}
	case "cwe":
		r.CWE = val
	case "owasp":
		r.OWASP = val
	case "qod":
		r.QoD = val
	case "passive_only":
		r.PassiveOnly = strings.EqualFold(val, "true") || val == "1"
	case "cookie_reuse", "cookie-reuse":
		r.CookieReuse = strings.EqualFold(val, "true") || val == "1"
	case "follow_redirects", "follow-redirects":
		r.FollowRedirects = strings.EqualFold(val, "true") || val == "1"
	case "stop_at_first_match", "stop-at-first-match":
		r.StopAtFirstMatch = strings.EqualFold(val, "true") || val == "1"
	case "method":
		r.Method = strings.ToUpper(val)
	case "path":
		r.Path = val
	case "body":
		r.Body = val
	case "status":
		if v, err := strconv.Atoi(val); err == nil {
			r.Status = v
		}
	case "min_bytes":
		if v, err := strconv.Atoi(val); err == nil {
			r.MinBytes = v
		}
	case "matchers_condition", "matchers-condition":
		r.MatchersCondition = strings.ToLower(strings.TrimSpace(val))
	case "remediation":
		r.Remediation = val
	}
}

func compileRuleRegexesGo(r *YamlPluginRule) error {
	r.compiledRegex = nil
	r.compiledRegexLit = nil
	r.compiledNegRegex = nil
	r.compiledNegLit = nil
	for _, pat := range r.MatchRegex {
		if strings.TrimSpace(pat) == "" {
			continue
		}
		re, cerr := regexp.Compile(pat)
		if cerr != nil {
			return cerr
		}
		lit, _ := re.LiteralPrefix()
		r.compiledRegex = append(r.compiledRegex, re)
		r.compiledRegexLit = append(r.compiledRegexLit, lit)
	}
	for _, npat := range r.NegativeRegex {
		if strings.TrimSpace(npat) == "" {
			continue
		}
		nre, cerr := regexp.Compile(npat)
		if cerr != nil {
			return cerr
		}
		nlit, _ := nre.LiteralPrefix()
		r.compiledNegRegex = append(r.compiledNegRegex, nre)
		r.compiledNegLit = append(r.compiledNegLit, nlit)
	}
	return nil
}

func ParseYamlPluginFileGo(path string) (*YamlPluginRule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := &YamlPluginRule{
		Method: "GET", Status: 200, MinBytes: 16,
		Severity: "Medium", CVSS: 5.3, CWE: "CWE-200",
		Headers: make(map[string]string),
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	activeSection := ""
	sectionIndent := 0

	for i := 0; i < len(lines); i++ {
		rawLn := lines[i]
		trimmed := strings.TrimSpace(rawLn)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" {
			continue
		}
		indent := countLeadingSpaces(rawLn)
		if indent <= sectionIndent && !strings.HasPrefix(trimmed, "- ") {
			activeSection = ""
		}
		if strings.HasPrefix(trimmed, "- ") && activeSection != "" {
			assignYamlListItem(r, activeSection, decodeYamlScalar(trimmed[2:]))
			continue
		}
		if activeSection == "headers" && indent > sectionIndent {
			if hk, hv, ok := splitYamlKeyValue(trimmed); ok && hk != "" {
				r.Headers[hk] = decodeYamlScalar(hv)
			}
			continue
		}
		kRaw, vRaw, ok := splitYamlKeyValue(trimmed)
		if !ok {
			continue
		}
		key := strings.ToLower(kRaw)
		vClean := strings.TrimSpace(stripInlineYamlComment(vRaw))
		if vClean == "" {
			switch key {
			case "steps":
				r.Steps = append(r.Steps, parseStepsBlockGo(lines, &i, indent)...)
				activeSection = ""
			case "extractors":
				r.Extractors = append(r.Extractors, parseExtractorBlockGo(lines, &i, indent)...)
				activeSection = ""
			case "version_constraints":
				r.VersionConstraints = append(r.VersionConstraints, parseVersionConstraintBlockGo(lines, &i, indent)...)
				activeSection = ""
			default:
				activeSection = key
				sectionIndent = indent
			}
			continue
		}
		if vClean == "|" || vClean == "|-" || vClean == ">" || vClean == ">-" {
			folded := strings.HasPrefix(vClean, ">")
			var blk []string
			baseInd := -1
			for i+1 < len(lines) {
				nxt := lines[i+1]
				nt := strings.TrimSpace(nxt)
				if nt == "" {
					blk = append(blk, "")
					i++
					continue
				}
				ni := countLeadingSpaces(nxt)
				if ni <= indent {
					break
				}
				if baseInd < 0 {
					baseInd = ni
				}
				cut := baseInd
				if cut > len(nxt) {
					cut = len(nxt)
				}
				blk = append(blk, nxt[cut:])
				i++
			}
			sep := "\n"
			if folded {
				sep = " "
			}
			assignYamlScalarField(r, key, strings.TrimSpace(strings.Join(blk, sep)))
			continue
		}
		if seq, isSeq := parseFlowSequence(vRaw); isSeq {
			for _, it := range seq {
				assignYamlListItem(r, key, it)
			}
			continue
		}
		assignYamlScalarField(r, key, decodeYamlScalar(vRaw))
	}

	if r.ID == "" {
		return nil, fmt.Errorf("missing id")
	}
	if err := compileRuleV2ExtensionsGo(r); err != nil {
		return nil, err
	}
	if !r.PassiveOnly {
		if r.Path == "" {
			return nil, fmt.Errorf("missing path")
		}
		if !strings.HasPrefix(r.Path, "/") || strings.HasPrefix(r.Path, "//") {
			return nil, fmt.Errorf("invalid plugin path: %s", r.Path)
		}
	}
	if err := compileRuleRegexesGo(r); err != nil {
		return nil, err
	}
	return r, nil
}

var reTitleGo = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var reHtmlTagGo = regexp.MustCompile(`(?i)<(/?[a-z][a-z0-9]{0,20})`)
var reJsonKeyGo = regexp.MustCompile(`"([A-Za-z0-9_\-]{1,40})"\s*:`)

func extractHtmlTitleGo(body string) string {
	win := body
	if len(win) > 16384 {
		win = win[:16384]
	}
	if m := reTitleGo.FindStringSubmatch(win); len(m) > 1 {
		return strings.ToLower(strings.TrimSpace(m[1]))
	}
	return ""
}

func normalizePlainTokenShapeGo(rawTok string) string {
	t := strings.ToLower(strings.TrimSpace(rawTok))
	if t == "" {
		return ""
	}
	if strings.HasPrefix(t, "/") {
		return "/#"
	}
	var out strings.Builder
	i := 0
	for i < len(t) {
		c := t[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
		if !isAlnum {
			out.WriteByte(c)
			i++
			continue
		}
		st := i
		hasDigit := false
		allHex := true
		for i < len(t) {
			ch := t[i]
			if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' {
				if ch >= '0' && ch <= '9' {
					hasDigit = true
				}
				if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
					allHex = false
				}
				i++
			} else {
				break
			}
		}
		seg := t[st:i]
		if hasDigit || (allHex && len(seg) >= 6) {
			out.WriteByte('#')
		} else {
			out.WriteString(seg)
		}
	}
	return out.String()
}

func stripHtmlCommentsLinearGo(s string) string {
	if !strings.Contains(s, "<!--") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for pos < len(s) {
		idx := strings.Index(s[pos:], "<!--")
		if idx < 0 {
			b.WriteString(s[pos:])
			break
		}
		b.WriteString(s[pos : pos+idx])
		restStart := pos + idx + 4
		endIdx := strings.Index(s[restStart:], "-->")
		if endIdx < 0 {
			break
		}
		pos = restStart + endIdx + 3
	}
	return b.String()
}

func structuralHashGo(body string) uint64 {
	s := strings.TrimSpace(body)
	if s == "" {
		return 0
	}
	if len(s) > 32768 {
		s = s[:32768]
	}
	h := fnv.New64a()
	if s[0] == '{' || s[0] == '[' {
		_, _ = h.Write([]byte("json:"))
		for _, m := range reJsonKeyGo.FindAllStringSubmatch(s, 64) {
			_, _ = h.Write([]byte(strings.ToLower(m[1]) + ","))
		}
		return h.Sum64()
	}
	if strings.Contains(s, "<") {
		cleanHtml := stripHtmlCommentsLinearGo(s)
		_, _ = h.Write([]byte("html:"))
		for _, m := range reHtmlTagGo.FindAllStringSubmatch(cleanHtml, 96) {
			_, _ = h.Write([]byte(strings.ToLower(m[1]) + ","))
		}
		return h.Sum64()
	}
	_, _ = h.Write([]byte("text:"))
	lines := strings.Split(s, "\n")
	lineCap := len(lines)
	if lineCap > 64 {
		lineCap = 64
	}
	_, _ = h.Write([]byte(strconv.Itoa(len(lines)) + ":"))
	tokCount := 0
	for li := 0; li < lineCap && tokCount < 96; li++ {
		for _, rawTok := range strings.Fields(lines[li]) {
			if tokCount >= 96 {
				break
			}
			tokCount++
			_, _ = h.Write([]byte(normalizePlainTokenShapeGo(rawTok) + ","))
		}
		_, _ = h.Write([]byte(";"))
	}
	return h.Sum64()
}

func kbExprMatchesSingleGo(expr string, kb map[string]string) bool {
	raw := strings.TrimSpace(expr)
	if raw == "" {
		return false
	}
	if strings.HasPrefix(raw, "!") {
		return !kbExprMatchesSingleGo(strings.TrimSpace(raw[1:]), kb)
	}
	eq := strings.IndexByte(raw, '=')
	if eq <= 0 {
		val, ok := kb[raw]
		return ok && strings.TrimSpace(val) != ""
	}
	k := strings.TrimSpace(raw[:eq])
	pat := strings.TrimSpace(raw[eq+1:])
	val, ok := kb[k]
	if !ok || strings.TrimSpace(val) == "" {
		return false
	}
	re, err := regexp.Compile("(?i)" + pat)
	if err != nil {
		return strings.Contains(strings.ToLower(val), strings.ToLower(pat))
	}
	return re.MatchString(val)
}

func isCrossOsIncompatibleRuleGo(rule *YamlPluginRule, kb map[string]string) bool {
	osFam := strings.ToLower(strings.TrimSpace(kb["os/family"]))
	if osFam == "" {
		return false
	}
	stackLow := strings.ToLower(kb["http/server"] + " " + kb["tech/stack"])
	pathLow := strings.ToLower(strings.TrimSpace(rule.Path))
	if idx := strings.IndexByte(pathLow, '?'); idx > 0 {
		pathLow = pathLow[:idx]
	}
	if osFam == "linux" &&
		!strings.Contains(stackLow, "iis") &&
		!strings.Contains(stackLow, "asp.net") &&
		!strings.Contains(stackLow, "kestrel") &&
		!strings.Contains(stackLow, "mono") {
		if strings.HasSuffix(pathLow, ".axd") || strings.HasSuffix(pathLow, ".ashx") ||
			strings.HasSuffix(pathLow, ".asmx") || pathLow == "/web.config" {
			return true
		}
	}
	if osFam == "windows" &&
		!strings.Contains(stackLow, "linux") &&
		!strings.Contains(stackLow, "wsl") &&
		!strings.Contains(stackLow, "docker") {
		if strings.HasPrefix(pathLow, "/proc/self/") || strings.HasPrefix(pathLow, "/etc/passwd") ||
			strings.HasPrefix(pathLow, "/etc/shadow") {
			return true
		}
	}
	return false
}

func kbRuleMatchesGo(rule *YamlPluginRule, kb map[string]string) bool {
	if isCrossOsIncompatibleRuleGo(rule, kb) {
		return false
	}
	if len(rule.RequiredPorts) > 0 {
		portsStr := kb["ports/tcp"]
		if portsStr != "" {
			portHit := false
			openSet := make(map[int]bool)
			for _, tok := range strings.FieldsFunc(portsStr, func(r rune) bool { return r == ',' || r == ' ' }) {
				if p, err := strconv.Atoi(strings.TrimSpace(tok)); err == nil && p > 0 {
					openSet[p] = true
				}
			}
			for _, rp := range rule.RequiredPorts {
				if openSet[rp] {
					portHit = true
					break
				}
			}
			if !portHit {
				return false
			}
		}
	}
	for _, ex := range rule.ExcludedKeys {
		if kbExprMatchesSingleGo(ex, kb) {
			return false
		}
	}
	for _, expr := range rule.MandatoryKeys {
		if !kbExprMatchesSingleGo(expr, kb) {
			return false
		}
	}
	if len(rule.TechAny) > 0 && len(kb) > 0 {
		tBlob := strings.ToLower(kb["http/title"] + " " + kb["http/server"] + " " + kb["tech/stack"] + " " + kb["url"])
		techHit := false
		for _, want := range rule.TechAny {
			if want != "" && strings.Contains(tBlob, strings.ToLower(want)) {
				techHit = true
				break
			}
		}
		if !techHit {
			return false
		}
	}
	return kbVersionPreGateAllowsGo(rule, kb)
}

func sig16BodyGo(body string) string {
	win := body
	if len(win) > 4096 {
		win = win[:4096]
	}
	sum := sha256.Sum256([]byte(win))
	return hex.EncodeToString(sum[:8])
}

func flattenHeadersLowGo(hdrs http.Header) string {
	if len(hdrs) == 0 {
		return ""
	}
	var flat strings.Builder
	for hk, hv := range hdrs {
		flat.WriteString(strings.ToLower(hk))
		flat.WriteString(": ")
		flat.WriteString(strings.ToLower(strings.Join(hv, ", ")))
		flat.WriteByte('\n')
	}
	return flat.String()
}

func flattenHeadersRawGo(hdrs http.Header) string {
	if len(hdrs) == 0 {
		return ""
	}
	var flat strings.Builder
	for hk, hv := range hdrs {
		flat.WriteString(hk)
		flat.WriteString(": ")
		flat.WriteString(strings.Join(hv, ", "))
		flat.WriteByte('\n')
	}
	return flat.String()
}

type baselineProfileGo struct {
	code      int
	length    int
	thr       int
	title     string
	skel      uint64
	sig16     string
	lowSample string
}

func buildBaselineProfileGo(code1 int, body1 string, body2 string) baselineProfileGo {
	bJitter := len(body1) - len(body2)
	if bJitter < 0 {
		bJitter = -bJitter
	}
	bThr := 500
	if bJitter*4 > bThr {
		bThr = bJitter * 4
	}
	if pct := int(float64(len(body1)) * 0.12); pct > bThr {
		bThr = pct
	}
	lowWin := body1
	if len(lowWin) > 4096 {
		lowWin = lowWin[:4096]
	}
	return baselineProfileGo{
		code:      code1,
		length:    len(body1),
		thr:       bThr,
		title:     extractHtmlTitleGo(body1),
		skel:      structuralHashGo(body1),
		sig16:     sig16BodyGo(body1),
		lowSample: strings.ToLower(lowWin),
	}
}

func evalRuleOnClusteredRespGo(
	r *YamlPluginRule,
	code int,
	hdrs http.Header,
	body string,
	bp baselineProfileGo,
) bool {
	for _, negSt := range r.NegativeStatus {
		if code == negSt {
			return false
		}
	}
	expSt := r.Status
	if expSt <= 0 {
		expSt = 200
	}
	minB := r.MinBytes
	if minB <= 0 {
		minB = 16
	}
	if code != expSt || len(body) < minB {
		return false
	}
	if len(r.ContentTypeAny) > 0 {
		ctLow := strings.ToLower(hdrs.Get("Content-Type"))
		okCt := false
		for _, want := range r.ContentTypeAny {
			if strings.Contains(ctLow, strings.ToLower(want)) {
				okCt = true
				break
			}
		}
		if !okCt {
			return false
		}
	}
	hBlob := flattenHeadersLowGo(hdrs)
	for _, negH := range r.NegativeHeaderAny {
		if negH != "" && strings.Contains(hBlob, strings.ToLower(negH)) {
			return false
		}
	}
	lowBody := strings.ToLower(body)
	for _, ex := range r.ExcludeAny {
		if ex != "" && strings.Contains(lowBody, strings.ToLower(ex)) {
			return false
		}
	}
	for _, nw := range r.NegativeWords {
		if nw != "" && strings.Contains(lowBody, strings.ToLower(nw)) {
			return false
		}
	}
	hRawBlob := ""
	if len(r.compiledNegRegex) > 0 {
		hRawBlob = flattenHeadersRawGo(hdrs)
	}
	for idx, nrx := range r.compiledNegRegex {
		nlit := ""
		if idx < len(r.compiledNegLit) {
			nlit = r.compiledNegLit[idx]
		}
		if (nlit == "" || strings.Contains(body, nlit)) && nrx.MatchString(body) {
			return false
		}
		if hRawBlob != "" && (nlit == "" || strings.Contains(hRawBlob, nlit)) && nrx.MatchString(hRawBlob) {
			return false
		}
	}

	posHdrWants := append([]string{}, r.HeaderMatchAny...)
	posHdrWants = append(posHdrWants, r.HeaderAny...)
	isOr := strings.EqualFold(r.MatchersCondition, "or")
	groupsDefined := 0
	groupsPassed := 0

	if len(posHdrWants) > 0 {
		groupsDefined++
		okHdr := false
		for _, want := range posHdrWants {
			if want != "" && strings.Contains(hBlob, strings.ToLower(want)) {
				okHdr = true
				break
			}
		}
		if okHdr {
			groupsPassed++
		} else if !isOr {
			return false
		}
	}
	if len(r.MatchAll) > 0 {
		groupsDefined++
		allOk := true
		for _, ma := range r.MatchAll {
			if ma != "" && !strings.Contains(lowBody, strings.ToLower(ma)) {
				allOk = false
				break
			}
		}
		if allOk {
			groupsPassed++
		} else if !isOr {
			return false
		}
	}
	if len(r.MatchAny) > 0 {
		groupsDefined++
		anyHit := false
		for _, mn := range r.MatchAny {
			if mn != "" && strings.Contains(lowBody, strings.ToLower(mn)) {
				anyHit = true
				break
			}
		}
		if anyHit {
			groupsPassed++
		} else if !isOr {
			return false
		}
	}
	if len(r.compiledRegex) > 0 {
		groupsDefined++
		rxOk := true
		if isOr {
			rxOk = false
			for idx, rx := range r.compiledRegex {
				lit := ""
				if idx < len(r.compiledRegexLit) {
					lit = r.compiledRegexLit[idx]
				}
				if (lit == "" || strings.Contains(body, lit)) && rx.MatchString(body) {
					rxOk = true
					break
				}
			}
		} else {
			for idx, rx := range r.compiledRegex {
				lit := ""
				if idx < len(r.compiledRegexLit) {
					lit = r.compiledRegexLit[idx]
				}
				if (lit != "" && !strings.Contains(body, lit)) || !rx.MatchString(body) {
					rxOk = false
					break
				}
			}
		}
		if rxOk {
			groupsPassed++
		} else if !isOr {
			return false
		}
	}
	if groupsDefined == 0 || (isOr && groupsPassed == 0) {
		return false
	}

	if bp.code == expSt {
		if bp.sig16 != "" && sig16BodyGo(body) == bp.sig16 {
			return false
		}
		if len(r.MatchAll) > 0 && bp.lowSample != "" {
			inBase := true
			for _, ma := range r.MatchAll {
				if ma != "" && !strings.Contains(bp.lowSample, strings.ToLower(ma)) {
					inBase = false
					break
				}
			}
			if inBase {
				return false
			}
		}
		if len(r.MatchAny) > 0 && len(r.MatchAll) == 0 && bp.lowSample != "" {
			for _, mn := range r.MatchAny {
				if mn != "" && strings.Contains(bp.lowSample, strings.ToLower(mn)) {
					return false
				}
			}
		}
		diff := len(body) - bp.length
		if diff < 0 {
			diff = -diff
		}
		sk := structuralHashGo(body)
		if diff < bp.thr {
			t := extractHtmlTitleGo(body)
			if bp.title != "" && t == bp.title {
				return false
			}
			if bp.skel != 0 && sk == bp.skel {
				return false
			}
		}
		skelTol := 512
		if pct35 := int(float64(bp.length) * 0.35); pct35 > skelTol {
			skelTol = pct35
		}
		if bp.skel != 0 && sk == bp.skel && diff < skelTol {
			return false
		}
	}
	return true
}

func canonicalHeadersSigGo(hdrs map[string]string) string {
	if len(hdrs) == 0 {
		return ""
	}
	keys := make([]string, 0, len(hdrs))
	for k := range hdrs {
		keys = append(keys, strings.ToLower(strings.TrimSpace(k)))
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, lk := range keys {
		for origK, v := range hdrs {
			if strings.ToLower(strings.TrimSpace(origK)) == lk {
				b.WriteString(lk)
				b.WriteByte('=')
				b.WriteString(strings.TrimSpace(v))
				b.WriteByte(';')
				break
			}
		}
	}
	return b.String()
}

func RunClusteredYamlPluginsGo(
	baseURL string,
	pluginsDir string,
	kbHints string,
	timeoutMs int,
) (*YamlPluginRunReport, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return &YamlPluginRunReport{ABI: 1000}, nil
	}
	if pu, uErr := url.Parse(base); uErr != nil || pu == nil || (pu.Scheme != "http" && pu.Scheme != "https") || strings.TrimSpace(pu.Hostname()) == "" || isCloudMetadataAddrGo(pu.Hostname()) {
		return &YamlPluginRunReport{ABI: 1000}, nil
	}
	if timeoutMs <= 0 {
		timeoutMs = 3500
	}
	kb := make(map[string]string)
	for _, part := range strings.Split(kbHints, ";") {
		if eq := strings.IndexByte(part, '='); eq > 0 {
			kb[strings.TrimSpace(part[:eq])] = strings.TrimSpace(part[eq+1:])
		}
	}
	entries, err := os.ReadDir(pluginsDir)
	if err != nil {
		return &YamlPluginRunReport{ABI: 1000}, nil
	}
	var allRules []*YamlPluginRule
	for _, ent := range entries {
		name := ent.Name()
		if !ent.IsDir() && (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) {
			if r, perr := ParseYamlPluginFileGo(filepath.Join(pluginsDir, name)); perr == nil {
				allRules = append(allRules, r)
			}
		}
	}
	clusters := make(map[string][]*YamlPluginRule)
	var statefulRules []*YamlPluginRule
	var findings []YamlPluginFinding
	rawKbBlob := strings.ToLower(kb["http/server"] + " " + kb["http/title"] + " " + kb["tech/stack"])
	eligible := 0
	for _, r := range allRules {
		if !kbRuleMatchesGo(r, kb) {
			continue
		}
		eligible++
		if r.PassiveOnly {
			if len(r.MatchAll) > 0 {
				allOk := true
				for _, tok := range r.MatchAll {
					cleanTok := strings.ToLower(strings.Trim(tok, `"`))
					if cleanTok != "" && !strings.Contains(rawKbBlob, cleanTok) {
						allOk = false
						break
					}
				}
				if allOk {
					findings = append(findings, YamlPluginFinding{
						PluginID: r.ID, Title: r.Title, Category: r.Category,
						Severity: r.Severity, CVSS: r.CVSS, CWE: r.CWE,
						OWASP: r.OWASP, QoD: r.QoD, Asset: base,
						BodyLength: len(rawKbBlob), Remediation: r.Remediation, Confidence: 85,
					})
				}
			}
			continue
		}
		if isStatefulRuleV2Go(r) {
			statefulRules = append(statefulRules, r)
			continue
		}
		ck := r.Method + "\t" + r.Path + "\t" + canonicalHeadersSigGo(r.Headers)
		clusters[ck] = append(clusters[ck], r)
	}
	if len(clusters) == 0 && len(statefulRules) == 0 {
		return &YamlPluginRunReport{
			ABI:              1000,
			LoadedRules:      len(allRules),
			EligibleRules:    eligible,
			ClusteredFetches: 0,
			Findings:         findings,
		}, nil
	}
	tDur := time.Duration(timeoutMs) * time.Millisecond
	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 6 * time.Second}
	pxURL := getSocketProxyUrlGo()
	dialFn, _, _, _, _ := buildScopedSafeDialContextGo(dialer, pxURL, nil, nil, []string{base}, nil)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext:     dialFn,
	}
	configureTransportProxyFailClosedGo(tr, pxURL)
	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer cli.CloseIdleConnections()
	fetchOnce := func(m string, p string, extraHdrs map[string]string) (int, http.Header, string) {
		req, rerr := http.NewRequest(m, base+p, nil)
		if rerr != nil {
			return 0, nil, ""
		}
		req.Header.Set("User-Agent", "DEADHAND-Audit/0.1.0")
		for hk, hv := range extraHdrs {
			hkTrim := strings.TrimSpace(hk)
			if hkTrim != "" && !strings.EqualFold(hkTrim, "Proxy-Authorization") {
				if strings.EqualFold(hkTrim, "Host") {
					req.Host = strings.TrimSpace(hv)
				} else {
					req.Header.Set(hkTrim, hv)
				}
			}
		}
		resp, derr := cli.Do(req)
		if derr != nil {
			return 0, nil, ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 131072))
		return resp.StatusCode, resp.Header, string(b)
	}
	bCode1, _, bBody1 := fetchOnce("GET", "/.deadhand-baseline-a91f82", nil)
	if bCode1 == 0 {
		return &YamlPluginRunReport{
			ABI:              1000,
			LoadedRules:      len(allRules),
			EligibleRules:    eligible,
			ClusteredFetches: 0,
			Findings:         findings,
		}, nil
	}
	_, _, bBody2 := fetchOnce("GET", "/.deadhand-baseline-b73c41", nil)
	bp := buildBaselineProfileGo(bCode1, bBody1, bBody2)

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for ck, grp := range clusters {
		sem <- struct{}{}
		wg.Add(1)
		go func(key string, rules []*YamlPluginRule) {
			defer wg.Done()
			defer func() { <-sem }()
			sp := strings.SplitN(key, "\t", 3)
			mergedHdrs := make(map[string]string)
			if len(rules) > 0 {
				for hk, hv := range rules[0].Headers {
					mergedHdrs[hk] = hv
				}
			}
			code, hdrs, body := fetchOnce(sp[0], sp[1], mergedHdrs)
			if code == 0 {
				return
			}
			for _, rl := range rules {
				if okHit, evStr, qodStr, conf := evalClusteredRuleV2Go(rl, code, hdrs, body, bp, bBody1); okHit {
					mu.Lock()
					findings = append(findings, YamlPluginFinding{
						PluginID:    rl.ID,
						Title:       rl.Title,
						Category:    rl.Category,
						Severity:    rl.Severity,
						CVSS:        rl.CVSS,
						CWE:         rl.CWE,
						OWASP:       rl.OWASP,
						QoD:         qodStr,
						Asset:       base + rl.Path,
						BodyLength:  len(body),
						Evidence:    evStr,
						Remediation: rl.Remediation,
						Confidence:  conf,
					})
					mu.Unlock()
				}
			}
		}(ck, grp)
	}
	var statefulFetches atomic.Int64
	for _, srl := range statefulRules {
		wg.Add(1)
		go func(rule *YamlPluginRule) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if bCode1 == 0 {
				return
			}
			if fHit := runMultiStepYamlRuleGo(cli, base, rule, nil, nil, bp, bBody1, &statefulFetches); fHit != nil {
				mu.Lock()
				findings = append(findings, *fHit)
				mu.Unlock()
			}
		}(srl)
	}
	wg.Wait()
	return &YamlPluginRunReport{
		ABI:              1000,
		LoadedRules:      len(allRules),
		EligibleRules:    eligible,
		ClusteredFetches: len(clusters) + int(statefulFetches.Load()),
		Findings:         findings,
	}, nil
}

type NvtBatchTargetGo struct {
	URL string            `json:"url"`
	KB  map[string]string `json:"kb"`
}

type NvtBatchRequestGo struct {
	Targets           []NvtBatchTargetGo `json:"targets"`
	Rules             []*YamlPluginRule  `json:"rules"`
	PluginsDir        string             `json:"plugins_dir,omitempty"`
	ProxyURL          string             `json:"proxy_url,omitempty"`
	ExtraHeaders      map[string]string  `json:"extra_headers,omitempty"`
	VHostIPMap        map[string]string  `json:"vhost_ip_map,omitempty"`
	OutOfScope        []string           `json:"out_of_scope,omitempty"`
	TimeoutMs         int                `json:"timeout_ms,omitempty"`
	MaxHostWorkers    int                `json:"max_host_workers,omitempty"`
	MaxClusterWorkers int                `json:"max_cluster_workers,omitempty"`
}

type NvtBatchReportGo struct {
	ABI              int                 `json:"abi"`
	HostsEvaluated   int                 `json:"hosts_evaluated"`
	RulesLoaded      int                 `json:"rules_loaded"`
	EligibleChecks   int                 `json:"eligible_checks"`
	ClusteredFetches int                 `json:"clustered_fetches"`
	Findings         []YamlPluginFinding `json:"findings"`
}

func normalizeHostTokenGo(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.Trim(s, "[]")
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimRight(s, ".")
	return strings.ToLower(strings.TrimSpace(s))
}

func parseNormalizedIPGo(raw string) net.IP {
	cl := normalizeHostTokenGo(raw)
	if cl == "" {
		return nil
	}
	ip := net.ParseIP(cl)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

func unwrapEmbeddedIPv4Go(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	ip16 := ip.To16()
	if len(ip16) != net.IPv6len {
		return nil
	}
	// NAT64 Well-Known Prefix 64:ff9b::/96, /64, /56, /48, /40, /32 & Local-Use 64:ff9b:1::/48 (RFC 6052 / RFC 8215)
	if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
		isWkOrL48 := ip16[4] == 0x00 && (ip16[5] == 0x00 || ip16[5] == 0x01)
		if isWkOrL48 && ip16[6] == 0 && ip16[7] == 0 && ip16[8] == 0 && ip16[9] == 0 && ip16[10] == 0 && ip16[11] == 0 {
			return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]).To4()
		}
		if isWkOrL48 && ip16[6] == 0 && ip16[7] == 0 && ip16[8] == 0 && ip16[13] == 0 && ip16[14] == 0 && ip16[15] == 0 {
			return net.IPv4(ip16[9], ip16[10], ip16[11], ip16[12]).To4()
		}
		if isWkOrL48 && ip16[6] == 0 && ip16[8] == 0 && ip16[12] == 0 && ip16[13] == 0 && ip16[14] == 0 && ip16[15] == 0 {
			return net.IPv4(ip16[7], ip16[9], ip16[10], ip16[11]).To4()
		}
		if isWkOrL48 && ip16[8] == 0 && ip16[11] == 0 && ip16[12] == 0 && ip16[13] == 0 && ip16[14] == 0 && ip16[15] == 0 {
			return net.IPv4(ip16[6], ip16[7], ip16[9], ip16[10]).To4()
		}
		if ip16[4] == 0x00 && ip16[8] == 0 && ip16[10] == 0 && ip16[11] == 0 && ip16[12] == 0 && ip16[13] == 0 && ip16[14] == 0 && ip16[15] == 0 {
			return net.IPv4(ip16[5], ip16[6], ip16[7], ip16[9]).To4()
		}
		if ip16[8] == 0 && ip16[9] == 0 && ip16[10] == 0 && ip16[11] == 0 && ip16[12] == 0 && ip16[13] == 0 && ip16[14] == 0 && ip16[15] == 0 {
			return net.IPv4(ip16[4], ip16[5], ip16[6], ip16[7]).To4()
		}
	}
	// SIIT ::ffff:0:0:0/96 (RFC 6145)
	if ip16[0] == 0 && ip16[1] == 0 && ip16[2] == 0 && ip16[3] == 0 &&
		ip16[4] == 0 && ip16[5] == 0 && ip16[6] == 0 && ip16[7] == 0 &&
		ip16[8] == 0xff && ip16[9] == 0xff && ip16[10] == 0 && ip16[11] == 0 {
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]).To4()
	}
	// Deprecated IPv4-compatible ::a.b.c.d (::/96 excluding :: and ::1)
	if ip16[0] == 0 && ip16[1] == 0 && ip16[2] == 0 && ip16[3] == 0 &&
		ip16[4] == 0 && ip16[5] == 0 && ip16[6] == 0 && ip16[7] == 0 &&
		ip16[8] == 0 && ip16[9] == 0 && ip16[10] == 0 && ip16[11] == 0 &&
		(uint32(ip16[12])<<24|uint32(ip16[13])<<16|uint32(ip16[14])<<8|uint32(ip16[15])) > 1 {
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]).To4()
	}
	// 6to4 2002::/16 (RFC 3056)
	if ip16[0] == 0x20 && ip16[1] == 0x02 {
		return net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5]).To4()
	}
	// Teredo 2001:0000::/32 (RFC 4380 — client IPv4 XORed with 0xffffffff in bytes 12..15)
	if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00 {
		return net.IPv4(ip16[12]^0xff, ip16[13]^0xff, ip16[14]^0xff, ip16[15]^0xff).To4()
	}
	// ISATAP ::0000:5efe:w.x.y.z / ::0200:5efe:w.x.y.z (RFC 5214 Section 6.1)
	if (ip16[8]&0xFD) == 0x00 && ip16[9] == 0x00 && ip16[10] == 0x5e && ip16[11] == 0xfe {
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]).To4()
	}
	return nil
}

func unwrapEmbeddedIPv4OrSelfGo(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := unwrapEmbeddedIPv4Go(ip); v4 != nil {
		return v4
	}
	return ip
}

func extractTeredoServerIPv4Go(ip net.IP) net.IP {
	if ip == nil || ip.To4() != nil {
		return nil
	}
	ip16 := ip.To16()
	if len(ip16) == net.IPv6len && ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00 {
		return net.IPv4(ip16[4], ip16[5], ip16[6], ip16[7]).To4()
	}
	return nil
}

func isSpecialNonRoutableIPGo(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	// RFC 6666 Discard-Only Address Block 100::/64 (0100:0000:0000:0000::/64) & malformed 64:ff9b::/32
	if ip.To4() == nil {
		if ip16 := ip.To16(); len(ip16) == net.IPv6len {
			if ip16[0] == 0x01 && ip16[1] == 0x00 && ip16[2] == 0 && ip16[3] == 0 &&
				ip16[4] == 0 && ip16[5] == 0 && ip16[6] == 0 && ip16[7] == 0 {
				return true
			}
			if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b && unwrapEmbeddedIPv4Go(ip) == nil {
				return true
			}
		}
	}
	if v4 := unwrapEmbeddedIPv4Go(ip); v4 != nil {
		if v4[0] == 0 || (v4[0] == 169 && v4[1] == 254) || v4[0] >= 224 {
			return true
		}
	}
	if sv4 := extractTeredoServerIPv4Go(ip); sv4 != nil {
		if sv4[0] == 0 || (sv4[0] == 169 && sv4[1] == 254) || sv4[0] >= 224 {
			return true
		}
	}
	return false
}

func isPrivateRFC1918OrULAGo(raw string) bool {
	ip := parseNormalizedIPGo(raw)
	if ip == nil {
		return false
	}
	if ip.IsPrivate() {
		return true
	}
	if v4 := unwrapEmbeddedIPv4Go(ip); v4 != nil {
		if v4.IsPrivate() {
			return true
		}
		if v4[0] == 100 && (v4[1]&0xC0) == 64 {
			return true
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
	}
	return false
}

func sameCanonicalHostPortGo(a, b string) bool {
	ha, pa, errA := net.SplitHostPort(strings.TrimSpace(a))
	hb, pb, errB := net.SplitHostPort(strings.TrimSpace(b))
	if errA != nil || errB != nil || pa == "" || pa != pb {
		return false
	}
	na := normalizeHostTokenGo(ha)
	nb := normalizeHostTokenGo(hb)
	if na == "" || nb == "" {
		return false
	}
	if na == nb {
		return true
	}
	ipa := parseNormalizedIPGo(na)
	ipb := parseNormalizedIPGo(nb)
	if ipa != nil && ipb != nil {
		return ipa.Equal(ipb)
	}
	return false
}

func canonicalOriginKeyGo(u *url.URL) string {
	if u == nil {
		return ""
	}
	sch := strings.ToLower(strings.TrimSpace(u.Scheme))
	host := normalizeHostTokenGo(u.Hostname())
	if sch == "" || host == "" {
		return ""
	}
	port := u.Port()
	if (sch == "http" && port == "80") || (sch == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return sch + "://" + host + ":" + port
	}
	return sch + "://" + host
}

func isCloudMetadataAddrGo(hostStr string) bool {
	h := normalizeHostTokenGo(hostStr)
	if h == "" {
		return false
	}
	if h == "169.254.169.254" || h == "169.254.170.2" || h == "169.254.170.23" ||
		h == "169.254.169.250" || h == "169.254.169.251" ||
		h == "100.100.100.200" || h == "168.63.129.16" || h == "192.0.0.192" ||
		h == "fd00:ec2::254" || h == "fd00:ec2::23" ||
		h == "metadata" || h == "instance-data" ||
		h == "metadata.google.internal" || strings.HasSuffix(h, ".metadata.google.internal") ||
		h == "metadata.azure.internal" {
		return true
	}
	if ip := parseNormalizedIPGo(h); ip != nil {
		if isSpecialNonRoutableIPGo(ip) {
			return true
		}
		if ip16 := ip.To16(); ip16 != nil && ip.To4() == nil && ip16[0] == 0xfd && ip16[1] == 0x00 && ip16[2] == 0x0e && ip16[3] == 0xc2 {
			return true
		}
		s := strings.ToLower(ip.String())
		if s == "169.254.169.254" || s == "169.254.170.2" || s == "169.254.170.23" ||
			s == "100.100.100.200" || s == "168.63.129.16" || s == "192.0.0.192" ||
			s == "fd00:ec2::254" || s == "fd00:ec2::23" {
			return true
		}
		if v4 := unwrapEmbeddedIPv4Go(ip); v4 != nil {
			v4s := v4.String()
			if v4s == "169.254.169.254" || v4s == "169.254.170.2" || v4s == "169.254.170.23" ||
				v4s == "100.100.100.200" || v4s == "168.63.129.16" || v4s == "192.0.0.192" {
				return true
			}
		}
		if sv4 := extractTeredoServerIPv4Go(ip); sv4 != nil {
			sv4s := sv4.String()
			if sv4s == "169.254.169.254" || sv4s == "169.254.170.2" || sv4s == "169.254.170.23" ||
				sv4s == "100.100.100.200" || sv4s == "168.63.129.16" || sv4s == "192.0.0.192" {
				return true
			}
		}
	}
	return false
}

func buildNvtBatchHttpClientGo(req *NvtBatchRequestGo, tDur time.Duration) *http.Client {
	rawPx := strings.TrimSpace(req.ProxyURL)
	if rawPx == "" {
		rawPx = getSocketProxyUrlGo()
	}
	targetURLs := make([]string, 0, len(req.Targets))
	for i := range req.Targets {
		if u := strings.TrimSpace(req.Targets[i].URL); u != "" {
			targetURLs = append(targetURLs, u)
		}
	}
	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 6 * time.Second}
	dialFn, effPx, hasProxy, _, _ := buildScopedSafeDialContextGo(
		dialer, rawPx, nil, req.OutOfScope, targetURLs, req.VHostIPMap,
	)

	extraHost := ""
	for hk, hv := range req.ExtraHeaders {
		if strings.EqualFold(strings.TrimSpace(hk), "Host") && strings.TrimSpace(hv) != "" {
			extraHost = strings.TrimSpace(hv)
			break
		}
	}
	ipToVhost := make(map[string]string, len(req.VHostIPMap))
	if len(req.VHostIPMap) > 0 {
		vhKeys := make([]string, 0, len(req.VHostIPMap))
		for k := range req.VHostIPMap {
			vhKeys = append(vhKeys, k)
		}
		sort.Strings(vhKeys)
		for _, vhName := range vhKeys {
			vhIP := req.VHostIPMap[vhName]
			nName := resolveTlsServerNameForProbeGo("", vhName)
			nIP := normalizeHostTokenGo(vhIP)
			if nName != "" && nIP != "" {
				if _, exists := ipToVhost[nIP]; !exists {
					ipToVhost[nIP] = nName
				}
			}
		}
	}
	singleSni := resolveTlsServerNameForProbeGo("", extraHost)
	needPerConnVhostSni := false
	if singleSni == "" && len(ipToVhost) > 0 {
		var mappedSni string
		hasOtherDomain := false
		ipMappedCount := 0
		for _, rawU := range targetURLs {
			if pu, uErr := url.Parse(rawU); uErr == nil && pu != nil {
				uh := normalizeHostTokenGo(pu.Hostname())
				if parseNormalizedIPGo(uh) != nil {
					if mv, ok := ipToVhost[uh]; ok {
						ipMappedCount++
						if mappedSni == "" {
							mappedSni = mv
						} else if !strings.EqualFold(mappedSni, mv) {
							needPerConnVhostSni = true
						}
					}
				} else if uh != "" {
					hasOtherDomain = true
				}
			}
		}
		if ipMappedCount > 0 {
			if !needPerConnVhostSni && !hasOtherDomain {
				singleSni = mappedSni
			} else {
				needPerConnVhostSni = true
			}
		}
	}

	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, ServerName: singleSni},
		TLSHandshakeTimeout: tDur,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 12,
		IdleConnTimeout:     6 * time.Second,
		ForceAttemptHTTP2:   true,
		DialContext:         dialFn,
	}
	if !hasProxy && singleSni == "" && needPerConnVhostSni {
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, dErr := dialFn(ctx, network, addr)
			if dErr != nil {
				return nil, dErr
			}
			hOnly, _, sErr := net.SplitHostPort(addr)
			if sErr != nil {
				hOnly = addr
			}
			sni := resolveTlsServerNameForProbeGo(hOnly, ipToVhost[normalizeHostTokenGo(hOnly)])
			tc := tls.Client(rawConn, &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         sni,
				NextProtos:         []string{"h2", "http/1.1"},
			})
			hCtx, cancel := context.WithTimeout(ctx, tDur)
			defer cancel()
			if hErr := tc.HandshakeContext(hCtx); hErr != nil {
				_ = rawConn.Close()
				return nil, hErr
			}
			return tc, nil
		}
	}
	configureTransportProxyFailClosedGo(tr, effPx)
	return &http.Client{
		Transport: tr,
		Timeout:   tDur,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func loadAndCompileBatchRulesGo(req *NvtBatchRequestGo) []*YamlPluginRule {
	seenIDs := make(map[string]bool)
	var allRules []*YamlPluginRule
	for _, r := range req.Rules {
		if r == nil || r.ID == "" || seenIDs[r.ID] {
			continue
		}
		if r.Method == "" {
			r.Method = "GET"
		} else {
			r.Method = strings.ToUpper(r.Method)
		}
		if compileRuleV2ExtensionsGo(r) != nil {
			continue
		}
		if !r.PassiveOnly && (!strings.HasPrefix(r.Path, "/") || strings.HasPrefix(r.Path, "//")) {
			continue
		}
		if compileRuleRegexesGo(r) != nil {
			continue
		}
		seenIDs[r.ID] = true
		allRules = append(allRules, r)
	}
	if req.PluginsDir != "" {
		if entries, err := os.ReadDir(req.PluginsDir); err == nil {
			for _, ent := range entries {
				nm := ent.Name()
				if !ent.IsDir() && (strings.HasSuffix(nm, ".yaml") || strings.HasSuffix(nm, ".yml")) {
					if yr, perr := ParseYamlPluginFileGo(filepath.Join(req.PluginsDir, nm)); perr == nil && !seenIDs[yr.ID] {
						seenIDs[yr.ID] = true
						allRules = append(allRules, yr)
					}
				}
			}
		}
	}
	return allRules
}

func RunClusteredNvtBatchGo(req *NvtBatchRequestGo) (*NvtBatchReportGo, error) {
	if req == nil || len(req.Targets) == 0 {
		return &NvtBatchReportGo{ABI: 1000}, nil
	}
	tMs := req.TimeoutMs
	if tMs <= 0 {
		tMs = 2800
	}
	hostW := req.MaxHostWorkers
	if hostW <= 0 || hostW > 12 {
		hostW = 6
	}
	clusterW := req.MaxClusterWorkers
	if clusterW <= 0 || clusterW > 20 {
		clusterW = 10
	}
	allRules := loadAndCompileBatchRulesGo(req)
	if len(allRules) == 0 {
		return &NvtBatchReportGo{ABI: 1000}, nil
	}

	cli := buildNvtBatchHttpClientGo(req, time.Duration(tMs)*time.Millisecond)
	defer cli.CloseIdleConnections()
	var totalEligible atomic.Int64
	var totalFetches atomic.Int64
	var outMu sync.Mutex
	var findings []YamlPluginFinding

	evalTarget := func(tgt NvtBatchTargetGo) {
		base := strings.TrimRight(strings.TrimSpace(tgt.URL), "/")
		if base == "" {
			return
		}
		if pu, uErr := url.Parse(base); uErr != nil || pu == nil || (pu.Scheme != "http" && pu.Scheme != "https") ||
			isCloudMetadataAddrGo(pu.Hostname()) || isRedirectTargetOutOfScopeGo(pu, req.OutOfScope) {
			return
		}
		kb := tgt.KB
		if kb == nil {
			kb = map[string]string{}
		}
		rawKbBlob := strings.ToLower(kb["http/server"] + " " + kb["http/title"] + " " + kb["tech/stack"])
		clusters := make(map[string][]*YamlPluginRule)
		var statefulRules []*YamlPluginRule
		for _, rl := range allRules {
			if !kbRuleMatchesGo(rl, kb) {
				continue
			}
			totalEligible.Add(1)
			if rl.PassiveOnly {
				if len(rl.MatchAll) > 0 {
					allOk := true
					for _, tok := range rl.MatchAll {
						cleanTok := strings.ToLower(strings.Trim(tok, `"`))
						if cleanTok != "" && !strings.Contains(rawKbBlob, cleanTok) {
							allOk = false
							break
						}
					}
					if allOk {
						outMu.Lock()
						findings = append(findings, YamlPluginFinding{
							PluginID: rl.ID, Title: rl.Title, Category: rl.Category,
							Severity: rl.Severity, CVSS: rl.CVSS, CWE: rl.CWE,
							OWASP: rl.OWASP, QoD: rl.QoD, Asset: base,
							BodyLength: len(rawKbBlob), Remediation: rl.Remediation, Confidence: 85,
						})
						outMu.Unlock()
					}
				}
				continue
			}
			if isStatefulRuleV2Go(rl) {
				statefulRules = append(statefulRules, rl)
				continue
			}
			ck := rl.Method + "\t" + rl.Path + "\t" + canonicalHeadersSigGo(rl.Headers)
			clusters[ck] = append(clusters[ck], rl)
		}
		if len(clusters) == 0 && len(statefulRules) == 0 {
			return
		}
		fetchCluster := func(m string, p string, ruleHdrs map[string]string) (int, http.Header, string) {
			httpReq, rerr := http.NewRequest(m, base+p, nil)
			if rerr != nil {
				return 0, nil, ""
			}
			httpReq.Header.Set("User-Agent", "DEADHAND-Audit/0.1.0")
			for ek, ev := range req.ExtraHeaders {
				ekTrim := strings.TrimSpace(ek)
				if ekTrim != "" && ev != "" && !strings.EqualFold(ekTrim, "Proxy-Authorization") {
					if strings.EqualFold(ekTrim, "Host") {
						evTrim := strings.TrimSpace(ev)
						evHost := evTrim
						if hOnly, _, sErr := net.SplitHostPort(evTrim); sErr == nil {
							evHost = hOnly
						}
						reqHost := normalizeHostTokenGo(httpReq.URL.Hostname())
						evHostNorm := normalizeHostTokenGo(evHost)
						allowHostOverride := evHostNorm != "" && !isCloudMetadataAddrGo(evHostNorm) && !strings.ContainsAny(evTrim, "\r\n\x00 ")
						if allowHostOverride {
							if parseNormalizedIPGo(reqHost) != nil {
								for vk, vip := range req.VHostIPMap {
									if normalizeHostTokenGo(vk) == evHostNorm && normalizeHostTokenGo(vip) != "" && normalizeHostTokenGo(vip) != reqHost {
										allowHostOverride = false
										break
									}
								}
							} else if len(req.Targets) > 1 && evHostNorm != reqHost {
								allowHostOverride = false
							}
						}
						if allowHostOverride {
							httpReq.Host = evTrim
						}
					} else {
						httpReq.Header.Set(ekTrim, ev)
					}
				}
			}
			for hk, hv := range ruleHdrs {
				hkTrim := strings.TrimSpace(hk)
				if hkTrim != "" && !strings.EqualFold(hkTrim, "Proxy-Authorization") {
					if strings.EqualFold(hkTrim, "Host") {
						httpReq.Host = strings.TrimSpace(hv)
					} else {
						httpReq.Header.Set(hkTrim, hv)
					}
				}
			}
			totalFetches.Add(1)
			resp, derr := cli.Do(httpReq)
			if derr != nil {
				return 0, nil, ""
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
			return resp.StatusCode, resp.Header, string(b)
		}
		bCode1, _, bBody1 := fetchCluster("GET", "/.deadhand-baseline-a91f82", nil)
		if bCode1 == 0 {
			return
		}
		_, _, bBody2 := fetchCluster("GET", "/.deadhand-baseline-b73c41", nil)
		bp := buildBaselineProfileGo(bCode1, bBody1, bBody2)

		var consecErr atomic.Int32
		bestByProbeURL := make(map[string]YamlPluginFinding)
		var hostMu sync.Mutex
		var cWg sync.WaitGroup
		cSem := make(chan struct{}, clusterW)
		for ck, grp := range clusters {
			cWg.Add(1)
			go func(key string, rulesGrp []*YamlPluginRule) {
				defer cWg.Done()
				cSem <- struct{}{}
				defer func() { <-cSem }()
				if consecErr.Load() >= 6 {
					return
				}
				sp := strings.SplitN(key, "\t", 3)
				var hdrMap map[string]string
				if len(rulesGrp) > 0 {
					hdrMap = rulesGrp[0].Headers
				}
				code, hdrs, body := fetchCluster(sp[0], sp[1], hdrMap)
				if code == 0 {
					consecErr.Add(1)
					return
				}
				consecErr.Store(0)
				probeAsset := base + sp[1]
				for _, rl := range rulesGrp {
					if okHit, evStr, qodStr, conf := evalClusteredRuleV2Go(rl, code, hdrs, body, bp, bBody1); okHit {
						cand := YamlPluginFinding{
							PluginID: rl.ID, Title: rl.Title, Category: rl.Category,
							Severity: rl.Severity, CVSS: rl.CVSS, CWE: rl.CWE,
							OWASP: rl.OWASP, QoD: qodStr, Asset: probeAsset,
							BodyLength:  len(body),
							Evidence:    evStr,
							Remediation: rl.Remediation, Confidence: conf,
						}
						dedupKey := probeAsset + "#" + rl.ID
						hostMu.Lock()
						if prev, exists := bestByProbeURL[dedupKey]; !exists || cand.CVSS > prev.CVSS {
							bestByProbeURL[dedupKey] = cand
						}
						hostMu.Unlock()
					}
				}
			}(ck, grp)
		}
		for _, srl := range statefulRules {
			cWg.Add(1)
			go func(rule *YamlPluginRule) {
				defer cWg.Done()
				cSem <- struct{}{}
				defer func() { <-cSem }()
				if consecErr.Load() >= 6 {
					return
				}
				fHit := runMultiStepYamlRuleGo(cli, base, rule, req.ExtraHeaders, req.OutOfScope, bp, bBody1, &totalFetches)
				if fHit != nil {
					hostMu.Lock()
					bestByProbeURL[fHit.Asset+"#"+fHit.PluginID] = *fHit
					hostMu.Unlock()
				}
			}(srl)
		}
		cWg.Wait()
		if len(bestByProbeURL) > 0 {
			outMu.Lock()
			for _, f := range bestByProbeURL {
				findings = append(findings, f)
			}
			outMu.Unlock()
		}
	}
	var hWg sync.WaitGroup
	hSem := make(chan struct{}, hostW)
	for _, tgt := range req.Targets {
		hWg.Add(1)
		go func(t NvtBatchTargetGo) {
			defer hWg.Done()
			hSem <- struct{}{}
			defer func() { <-hSem }()
			evalTarget(t)
		}(tgt)
	}
	hWg.Wait()
	return &NvtBatchReportGo{
		ABI:              1000,
		HostsEvaluated:   len(req.Targets),
		RulesLoaded:      len(allRules),
		EligibleChecks:   int(totalEligible.Load()),
		ClusteredFetches: int(totalFetches.Load()),
		Findings:         findings,
	}, nil
}

func RunClusteredNvtBatchFromFileGo(inputPath string) (*NvtBatchReportGo, error) {
	raw, err := readJsonFileOrStdinGo(inputPath)
	if err != nil {
		return nil, err
	}
	var req NvtBatchRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return RunClusteredNvtBatchGo(&req)
}
