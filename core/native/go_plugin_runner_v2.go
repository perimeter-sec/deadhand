// DEADHAND Native Go Clean-Room Multi-Step Stateful YAML NVT v2 Engine (ABI=1000)
// SPDX-License-Identifier: MIT
// Features: Defensive Read-Only HTTP Guard, Per-Rule/Per-Origin Cookie Jar,
// Same-Origin Redirect Guard (<=2 hops), Typed Extractors (regex/json/header/cookie),
// Safe {{var}} Interpolation, Deterministic 5-Segment+PatchLetter SemVer Comparator,
// and Dual-Baseline Soft-200 Clone Rejection.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
)

const maxYamlPluginStepsGo = 4
const maxYamlDiagPostBytesGo = 4096
const maxYamlRedirectHopsGo = 2

type YamlExtractorSpec struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Part     string `json:"part,omitempty"`
	Pattern  string `json:"pattern,omitempty"`
	Group    int    `json:"group,omitempty"`
	Internal bool   `json:"internal,omitempty"`
	compiled *regexp.Regexp
}

type YamlVersionConstraint struct {
	Variable string `json:"variable"`
	MinInc   string `json:"min_inc,omitempty"`
	MaxExcl  string `json:"max_excl"`
}

type YamlPluginStep struct {
	Method             string                  `json:"method"`
	Path               string                  `json:"path"`
	Headers            map[string]string       `json:"headers,omitempty"`
	Body               string                  `json:"body,omitempty"`
	Status             int                     `json:"status,omitempty"`
	StatusAny          []int                   `json:"status_any,omitempty"`
	MinBytes           int                     `json:"min_bytes,omitempty"`
	ContentTypeAny     []string                `json:"content_type_any,omitempty"`
	MatchersCondition  string                  `json:"matchers_condition,omitempty"`
	MatchAll           []string                `json:"match_all,omitempty"`
	MatchAny           []string                `json:"match_any,omitempty"`
	MatchRegex         []string                `json:"match_regex,omitempty"`
	HeaderMatchAny     []string                `json:"header_match_any,omitempty"`
	NegativeStatus     []int                   `json:"negative_status,omitempty"`
	NegativeWords      []string                `json:"negative_words,omitempty"`
	NegativeHeaderAny  []string                `json:"negative_header_any,omitempty"`
	NegativeRegex      []string                `json:"negative_regex,omitempty"`
	Extractors         []YamlExtractorSpec     `json:"extractors,omitempty"`
	VersionConstraints []YamlVersionConstraint `json:"version_constraints,omitempty"`
	compiledRegex      []*regexp.Regexp
	compiledRegexLit   []string
	compiledNegRegex   []*regexp.Regexp
	compiledNegLit     []string
}

var reDestructivePostPayloadGo = regexp.MustCompile(
	`(?is)(?:\bmutation\b|\b(?:drop|truncate)\s+table\b|\bdelete\s+from\b|\binsert\s+into\b|` +
		`\bupdate\s+[a-z0-9_]+\s+set\b|\brm\s+-[rf]\b|\b(?:shutdown|reboot|mkfs)\b|` +
		`"method"\s*:\s*"(?:delete|remove|drop|destroy|create|update|write|exec|eval|reset|grant|revoke)[^"]*")`,
)

var reStepVarPlaceholderGo = regexp.MustCompile(`\{\{\s*([a-zA-Z_][a-zA-Z0-9_]{0,63})\s*\}\}`)
var reTechProdKeyGo = regexp.MustCompile(`^tech/stack=(.+)$`)

func validateDefensiveReadOnlyHttpStepGo(method, path, body string) error {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	switch m {
	case "GET", "HEAD", "OPTIONS", "POST":
	default:
		return fmt.Errorf("defensive read-only guard blocked method %q", m)
	}
	p := strings.TrimSpace(path)
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return fmt.Errorf("invalid step path %q", p)
	}
	if strings.ContainsAny(p, " \t\r\n\x00") {
		return fmt.Errorf("control char in step path")
	}
	if m != "POST" {
		if strings.TrimSpace(body) != "" {
			return fmt.Errorf("request body forbidden for %s", m)
		}
		return nil
	}
	if len(body) > maxYamlDiagPostBytesGo {
		return fmt.Errorf("diagnostic POST body exceeds %d bytes", maxYamlDiagPostBytesGo)
	}
	if reDestructivePostPayloadGo.MatchString(body) {
		return fmt.Errorf("defensive read-only guard blocked mutating POST payload")
	}
	return nil
}

func compileExtractorListGo(exts []YamlExtractorSpec) error {
	for i := range exts {
		exts[i].Name = strings.TrimSpace(exts[i].Name)
		exts[i].Type = strings.ToLower(strings.TrimSpace(exts[i].Type))
		exts[i].Part = strings.ToLower(strings.TrimSpace(exts[i].Part))
		if exts[i].Name == "" {
			return fmt.Errorf("extractor missing variable name")
		}
		switch exts[i].Type {
		case "regex":
			if strings.TrimSpace(exts[i].Pattern) == "" {
				return fmt.Errorf("regex extractor %s missing pattern", exts[i].Name)
			}
			rx, err := regexp.Compile(exts[i].Pattern)
			if err != nil {
				return err
			}
			exts[i].compiled = rx
		case "json", "header", "cookie":
			if strings.TrimSpace(exts[i].Pattern) == "" {
				return fmt.Errorf("%s extractor %s missing pattern", exts[i].Type, exts[i].Name)
			}
		default:
			return fmt.Errorf("unsupported extractor type %q", exts[i].Type)
		}
	}
	return nil
}

func compileStepRegexesAndValidateGo(st *YamlPluginStep) error {
	if st.Method == "" {
		st.Method = "GET"
	} else {
		st.Method = strings.ToUpper(strings.TrimSpace(st.Method))
	}
	if err := validateDefensiveReadOnlyHttpStepGo(st.Method, st.Path, st.Body); err != nil {
		return err
	}
	st.compiledRegex = nil
	st.compiledRegexLit = nil
	st.compiledNegRegex = nil
	st.compiledNegLit = nil
	for _, pat := range st.MatchRegex {
		if strings.TrimSpace(pat) == "" {
			continue
		}
		rx, err := regexp.Compile(pat)
		if err != nil {
			return err
		}
		lit, _ := rx.LiteralPrefix()
		st.compiledRegex = append(st.compiledRegex, rx)
		st.compiledRegexLit = append(st.compiledRegexLit, lit)
	}
	for _, npat := range st.NegativeRegex {
		if strings.TrimSpace(npat) == "" {
			continue
		}
		nrx, err := regexp.Compile(npat)
		if err != nil {
			return err
		}
		nlit, _ := nrx.LiteralPrefix()
		st.compiledNegRegex = append(st.compiledNegRegex, nrx)
		st.compiledNegLit = append(st.compiledNegLit, nlit)
	}
	return compileExtractorListGo(st.Extractors)
}

func compileRuleV2ExtensionsGo(r *YamlPluginRule) error {
	if len(r.Steps) > maxYamlPluginStepsGo {
		return fmt.Errorf("rule %s exceeds max_steps=%d", r.ID, maxYamlPluginStepsGo)
	}
	if err := compileExtractorListGo(r.Extractors); err != nil {
		return err
	}
	for i := range r.Steps {
		if err := compileStepRegexesAndValidateGo(&r.Steps[i]); err != nil {
			return err
		}
	}
	if len(r.Steps) > 0 && r.Path == "" {
		r.Path = r.Steps[0].Path
		r.Method = r.Steps[0].Method
	}
	if !r.PassiveOnly && len(r.Steps) == 0 {
		if err := validateDefensiveReadOnlyHttpStepGo(r.Method, r.Path, r.Body); err != nil {
			return err
		}
	}
	return nil
}

// Clean-room 7-element SemVer tuple: [seg0, seg1, seg2, seg3, seg4, patchSub, preRel]
func parseSemVerTupleGo(raw string, allowSingleMajor bool) ([7]int, bool) {
	var zero [7]int
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 96 {
		return zero, false
	}
	if colon := strings.IndexByte(s, ':'); colon > 0 && colon <= 4 {
		allDigits := true
		for i := 0; i < colon; i++ {
			if s[i] < '0' || s[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			s = s[colon+1:]
		}
	}
	if len(s) >= 2 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	var out [7]int
	pos := 0
	segCount := 0
	for segCount < 5 && pos < len(s) {
		if segCount > 0 {
			if s[pos] != '.' {
				break
			}
			if pos+1 >= len(s) || s[pos+1] < '0' || s[pos+1] > '9' {
				return zero, false
			}
			pos++
		} else if s[pos] < '0' || s[pos] > '9' {
			return zero, false
		}
		start := pos
		for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
			pos++
		}
		if pos-start > 6 {
			return zero, false
		}
		val, err := strconv.Atoi(s[start:pos])
		if err != nil {
			return zero, false
		}
		out[segCount] = val
		segCount++
	}
	if segCount < 2 && !(allowSingleMajor && segCount == 1) {
		return zero, false
	}
	if pos < len(s) && s[pos] == '.' {
		return zero, false
	}
	// Optional OpenSSH-style pN suffix (e.g. 8.9p1) or OpenSSL letter suffix (e.g. 1.1.1k, 1.0.2za)
	if pos+1 < len(s) && (s[pos] == 'p' || s[pos] == 'P') && s[pos+1] >= '0' && s[pos+1] <= '9' {
		pos++
		pStart := pos
		for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
			pos++
		}
		if pos-pStart <= 4 {
			if pv, err := strconv.Atoi(s[pStart:pos]); err == nil {
				out[5] = pv
			}
		}
	} else if pos < len(s) && ((s[pos] >= 'a' && s[pos] <= 'z') || (s[pos] >= 'A' && s[pos] <= 'Z')) {
		lStart := pos
		for pos < len(s) && ((s[pos] >= 'a' && s[pos] <= 'z') || (s[pos] >= 'A' && s[pos] <= 'Z')) {
			pos++
		}
		lLen := pos - lStart
		nextIsAlnum := pos < len(s) && (s[pos] >= '0' && s[pos] <= '9')
		if lLen >= 1 && lLen <= 3 && !nextIsAlnum {
			sub := 0
			for k := lStart; k < pos; k++ {
				ch := s[k]
				if ch >= 'A' && ch <= 'Z' {
					ch = ch - 'A' + 'a'
				}
				sub = sub*26 + int(ch-'a'+1)
			}
			out[5] = sub
		} else {
			return zero, false
		}
	}
	rem := s[pos:]
	if rem == "" || strings.HasPrefix(rem, "+") {
		if strings.ContainsAny(rem, " \t\r\n") {
			return zero, false
		}
		return out, true
	}
	if rem[0] != '-' && rem[0] != '~' && rem[0] != '_' {
		return zero, false
	}
	if strings.ContainsAny(rem, " \t\r\n") {
		return zero, false
	}
	tag := strings.ToLower(rem[1:])
	prePrefixes := []struct {
		pfx  string
		base int
	}{
		{"alpha", -300},
		{"beta", -200},
		{"dev", -400},
		{"pre", -150},
		{"rc", -100},
	}
	for _, pp := range prePrefixes {
		if strings.HasPrefix(tag, pp.pfx) {
			rest := strings.TrimLeft(tag[len(pp.pfx):], ".-_")
			n := 0
			nEnd := 0
			for nEnd < len(rest) && rest[nEnd] >= '0' && rest[nEnd] <= '9' && nEnd < 4 {
				nEnd++
			}
			if nEnd > 0 {
				n, _ = strconv.Atoi(rest[:nEnd])
			}
			if n > 89 {
				n = 89
			}
			out[6] = pp.base + n
			return out, true
		}
	}
	return out, true
}

func compareTuple7Go(a, b [7]int) int {
	for i := 0; i < 7; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func compareSemVerConstraintGo(verStr, minInc, maxExcl string) bool {
	cur, ok := parseSemVerTupleGo(verStr, false)
	if !ok {
		return false
	}
	maxT, okMax := parseSemVerTupleGo(maxExcl, false)
	if !okMax {
		return false
	}
	if compareTuple7Go(cur, maxT) >= 0 {
		return false
	}
	minClean := strings.TrimSpace(minInc)
	if minClean != "" && minClean != "*" {
		minT, okMin := parseSemVerTupleGo(minClean, true)
		if !okMin {
			return false
		}
		if compareTuple7Go(cur, minT) < 0 {
			return false
		}
	}
	return true
}

func kbVersionPreGateAllowsGo(rule *YamlPluginRule, kb map[string]string) bool {
	if len(rule.VersionConstraints) == 0 || len(kb) == 0 {
		return true
	}
	tBlob := strings.TrimSpace(kb["http/server"] + " " + kb["tech/stack"])
	if tBlob == "" {
		return true
	}
	for _, mk := range rule.MandatoryKeys {
		m := reTechProdKeyGo.FindStringSubmatch(strings.TrimSpace(mk))
		if len(m) < 2 {
			continue
		}
		prodPat := m[1]
		rx, err := regexp.Compile(`(?i)(?:^|[\s/;,])(?:` + prodPat + `)[/\s\-:]+v?([0-9]+\.[0-9]+(?:\.[0-9]+){0,3}(?:p[0-9]+|[a-z]{1,3})?(?:[-~][a-z0-9._]+)?)`)
		if err != nil {
			continue
		}
		sub := rx.FindStringSubmatch(tBlob)
		if len(sub) < 2 {
			continue
		}
		kbVer := strings.TrimSpace(sub[1])
		if _, validVer := parseSemVerTupleGo(kbVer, false); !validVer {
			continue
		}
		for _, vc := range rule.VersionConstraints {
			if vc.MaxExcl != "" && !compareSemVerConstraintGo(kbVer, vc.MinInc, vc.MaxExcl) {
				return false
			}
		}
	}
	return true
}

func extractJsonDotPathGo(body string, dotPathSpec string) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return ""
	}
	for _, candPath := range strings.Split(dotPathSpec, "|") {
		cand := strings.TrimSpace(candPath)
		if cand == "" {
			continue
		}
		cur := root
		okWalk := true
		for _, seg := range strings.Split(cand, ".") {
			seg = strings.TrimSpace(seg)
			if seg == "" {
				continue
			}
			switch node := cur.(type) {
			case map[string]any:
				if v, exists := node[seg]; exists {
					cur = v
				} else {
					foundCI := false
					for mk, mv := range node {
						if strings.EqualFold(mk, seg) {
							cur = mv
							foundCI = true
							break
						}
					}
					if !foundCI {
						okWalk = false
					}
				}
			case []any:
				idx, iErr := strconv.Atoi(seg)
				if iErr != nil || idx < 0 || idx >= len(node) {
					okWalk = false
				} else {
					cur = node[idx]
				}
			default:
				okWalk = false
			}
			if !okWalk {
				break
			}
		}
		if !okWalk || cur == nil {
			continue
		}
		switch leaf := cur.(type) {
		case string:
			if v := strings.TrimSpace(leaf); v != "" {
				return v
			}
		case json.Number:
			if v := strings.TrimSpace(leaf.String()); v != "" {
				return v
			}
		case bool:
			if leaf {
				return "true"
			}
			return "false"
		case []any:
			if len(leaf) > 0 && len(leaf) <= 5 {
				parts := make([]string, 0, len(leaf))
				allScalar := true
				for _, elem := range leaf {
					switch ev := elem.(type) {
					case json.Number:
						parts = append(parts, ev.String())
					case string:
						parts = append(parts, strings.TrimSpace(ev))
					default:
						allScalar = false
					}
				}
				if allScalar && len(parts) > 0 {
					return strings.Join(parts, ".")
				}
			}
		}
	}
	return ""
}

func flattenHeadersPreserveCaseGo(hdrs http.Header) string {
	if len(hdrs) == 0 {
		return ""
	}
	var b strings.Builder
	for hk, hv := range hdrs {
		b.WriteString(hk)
		b.WriteString(": ")
		b.WriteString(strings.Join(hv, ", "))
		b.WriteByte('\n')
	}
	return b.String()
}

func parseSetCookiesIntoJarGo(hdrs http.Header, jar map[string]string) {
	if len(hdrs) == 0 || jar == nil {
		return
	}
	for _, rawSC := range hdrs.Values("Set-Cookie") {
		semi := strings.Split(rawSC, ";")
		if len(semi) == 0 {
			continue
		}
		nv := strings.TrimSpace(semi[0])
		eq := strings.IndexByte(nv, '=')
		if eq <= 0 {
			continue
		}
		cName := strings.TrimSpace(nv[:eq])
		cVal := strings.TrimSpace(nv[eq+1:])
		if cName == "" || strings.ContainsAny(cName, " \t\r\n;") {
			continue
		}
		deleted := cVal == "" || strings.EqualFold(cVal, "deleted")
		for _, attr := range semi[1:] {
			al := strings.ToLower(strings.TrimSpace(attr))
			if strings.HasPrefix(al, "max-age=0") || strings.HasPrefix(al, "max-age=-") {
				deleted = true
				break
			}
		}
		if deleted {
			delete(jar, cName)
		} else if len(cVal) <= 2048 {
			jar[cName] = cVal
		}
	}
}

func runExtractorsOnResponseGo(
	exts []YamlExtractorSpec,
	hdrs http.Header,
	body string,
	cookieJar map[string]string,
	stepVars map[string]string,
) int {
	if len(exts) == 0 || stepVars == nil {
		return 0
	}
	extractedCount := 0
	var hdrRaw string
	tempCookies := make(map[string]string)
	parseSetCookiesIntoJarGo(hdrs, tempCookies)

	for _, ext := range exts {
		var val string
		switch ext.Type {
		case "json":
			val = extractJsonDotPathGo(body, ext.Pattern)
		case "header":
			if hdrs != nil {
				val = strings.TrimSpace(hdrs.Get(ext.Pattern))
			}
		case "cookie":
			if v, ok := tempCookies[ext.Pattern]; ok {
				val = v
			} else if cookieJar != nil {
				val = cookieJar[ext.Pattern]
			}
		case "regex":
			rx := ext.compiled
			if rx == nil {
				var err error
				rx, err = regexp.Compile(ext.Pattern)
				if err != nil {
					continue
				}
			}
			target := body
			if ext.Part == "header" {
				if hdrRaw == "" {
					hdrRaw = flattenHeadersPreserveCaseGo(hdrs)
				}
				target = hdrRaw
			}
			sub := rx.FindStringSubmatch(target)
			if len(sub) > 0 {
				if ext.Group > 0 && ext.Group < len(sub) {
					val = sub[ext.Group]
				} else if ext.Group == 0 && len(sub) > 1 {
					val = sub[1]
				} else {
					val = sub[0]
				}
			}
		}
		val = strings.TrimSpace(val)
		if len(val) > 256 {
			val = truncateValidUTF8Go(val, 256)
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			val = strings.Map(func(r rune) rune {
				if r == '\r' || r == '\n' || r == 0 {
					return -1
				}
				return r
			}, val)
		}
		if val != "" {
			stepVars[ext.Name] = val
			extractedCount++
		}
	}
	return extractedCount
}

func escapeJsonScalarVarGo(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if s[i] >= 0x20 {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String()
}

func interpolateTemplateGo(tmpl string, vars map[string]string, mode string) (string, bool) {
	if !strings.Contains(tmpl, "{{") {
		return tmpl, true
	}
	missing := false
	res := reStepVarPlaceholderGo.ReplaceAllStringFunc(tmpl, func(m string) string {
		sub := reStepVarPlaceholderGo.FindStringSubmatch(m)
		if len(sub) < 2 {
			missing = true
			return ""
		}
		val, ok := vars[sub[1]]
		if !ok || val == "" {
			missing = true
			return ""
		}
		switch mode {
		case "url":
			return url.QueryEscape(val)
		case "json":
			return escapeJsonScalarVarGo(val)
		default:
			return strings.Map(func(r rune) rune {
				if r == '\r' || r == '\n' || r == 0 {
					return -1
				}
				return r
			}, val)
		}
	})
	if missing {
		return "", false
	}
	return res, true
}

func isSoft200BaselineCloneV2Go(
	body string,
	matchAll []string,
	matchAny []string,
	bp baselineProfileGo,
) bool {
	if bp.sig16 != "" && sig16BodyGo(body) == bp.sig16 {
		return true
	}
	if len(matchAll) > 0 && bp.lowSample != "" {
		inBase := true
		for _, ma := range matchAll {
			if ma != "" && !strings.Contains(bp.lowSample, strings.ToLower(ma)) {
				inBase = false
				break
			}
		}
		if inBase {
			return true
		}
	}
	if len(matchAny) > 0 && len(matchAll) == 0 && bp.lowSample != "" {
		for _, mn := range matchAny {
			if mn != "" && strings.Contains(bp.lowSample, strings.ToLower(mn)) {
				return true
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
			return true
		}
		if bp.skel != 0 && sk == bp.skel {
			return true
		}
	}
	skelTol := 512
	if pct35 := int(float64(bp.length) * 0.35); pct35 > skelTol {
		skelTol = pct35
	}
	if bp.skel != 0 && sk == bp.skel && diff < skelTol {
		return true
	}
	return false
}

func formatVersionEvidenceGo(vc YamlVersionConstraint, verVal, stepPath string) string {
	minClean := strings.TrimSpace(vc.MinInc)
	if minClean != "" && minClean != "*" && minClean != "0" && minClean != "0.0.0" {
		return fmt.Sprintf("Extracted %s=%s (>= %s, < %s) from %s", vc.Variable, verVal, minClean, vc.MaxExcl, stepPath)
	}
	return fmt.Sprintf("Extracted %s=%s (< %s) from %s", vc.Variable, verVal, vc.MaxExcl, stepPath)
}

func hasDistroBackportVerGo(stepVars map[string]string, vcs []YamlVersionConstraint) bool {
	if len(stepVars) == 0 || len(vcs) == 0 {
		return false
	}
	for _, vc := range vcs {
		vl := strings.ToLower(strings.TrimSpace(stepVars[vc.Variable]))
		if vl == "" {
			continue
		}
		for _, mk := range []string{"ubuntu", "+deb", "-deb", "~deb", "deb1", ".el7", ".el8", ".el9", ".el10", ".amzn2", ".amzn2023"} {
			if strings.Contains(vl, mk) {
				return true
			}
		}
		if rIdx := strings.LastIndex(vl, "-r"); rIdx > 0 && rIdx+2 <= len(vl) {
			tail := vl[rIdx+2:]
			allDig := len(tail) > 0
			for i := 0; i < len(tail); i++ {
				if tail[i] < '0' || tail[i] > '9' {
					allDig = false
					break
				}
			}
			if allDig {
				return true
			}
		}
	}
	return false
}

func normalizeRuleQodLabelGo(rawQod string, hasVerOrMultiStep bool) (string, int) {
	q := strings.TrimSpace(rawQod)
	if q != "" {
		if strings.HasSuffix(q, "%") && !strings.Contains(q, "QoD:") {
			num, err := strconv.Atoi(strings.TrimSuffix(q, "%"))
			if err == nil && num > 0 {
				return fmt.Sprintf("Confirmed-PoC (QoD: %d%%)", num), num
			}
		}
		return q, 95
	}
	if hasVerOrMultiStep {
		return "Confirmed-PoC (QoD: 95%)", 95
	}
	return "", 95
}

func evalClusteredRuleV2Go(
	r *YamlPluginRule,
	code int,
	hdrs http.Header,
	body string,
	bp baselineProfileGo,
	baseBody1 string,
) (bool, string, string, int) {
	if len(r.Extractors) == 0 && len(r.VersionConstraints) == 0 && len(r.StatusAny) == 0 {
		if evalRuleOnClusteredRespGo(r, code, hdrs, body, bp) {
			qodLbl, conf := normalizeRuleQodLabelGo(r.QoD, false)
			return true, fmt.Sprintf("HTTP %d (%dB) clustered match", code, len(body)), qodLbl, conf
		}
		return false, "", "", 0
	}
	st := YamlPluginStep{
		Method: r.Method, Path: r.Path, Status: r.Status, StatusAny: r.StatusAny,
		MinBytes: r.MinBytes, ContentTypeAny: r.ContentTypeAny,
		MatchersCondition: r.MatchersCondition, MatchAll: r.MatchAll,
		MatchAny: r.MatchAny, MatchRegex: r.MatchRegex, HeaderMatchAny: append(append([]string{}, r.HeaderMatchAny...), r.HeaderAny...),
		NegativeStatus: r.NegativeStatus, NegativeWords: append(append([]string{}, r.ExcludeAny...), r.NegativeWords...),
		NegativeHeaderAny: r.NegativeHeaderAny, NegativeRegex: r.NegativeRegex,
		Extractors: r.Extractors, VersionConstraints: r.VersionConstraints,
		compiledRegex: r.compiledRegex, compiledRegexLit: r.compiledRegexLit,
		compiledNegRegex: r.compiledNegRegex, compiledNegLit: r.compiledNegLit,
	}
	stepVars := make(map[string]string)
	runExtractorsOnResponseGo(st.Extractors, hdrs, body, nil, stepVars)
	ok, ev := evalStepResponseV2Go(&st, code, hdrs, body, bp, baseBody1, stepVars, true)
	if !ok {
		return false, "", "", 0
	}
	qodLbl, conf := normalizeRuleQodLabelGo(r.QoD, len(r.VersionConstraints) > 0)
	if hasDistroBackportVerGo(stepVars, r.VersionConstraints) && !strings.Contains(qodLbl, "Backport") {
		qodLbl, conf = "Version-Backport-Possible (QoD: 60%) [OS Distro Backport Possible]", 60
	}
	return true, ev, qodLbl, conf
}

func evalStepResponseV2Go(
	st *YamlPluginStep,
	code int,
	hdrs http.Header,
	body string,
	bp baselineProfileGo,
	baseBody1 string,
	stepVars map[string]string,
	requirePositiveGroup bool,
) (bool, string) {
	for _, negSt := range st.NegativeStatus {
		if code == negSt {
			return false, ""
		}
	}
	statusOk := false
	if len(st.StatusAny) > 0 {
		for _, wantSt := range st.StatusAny {
			if code == wantSt {
				statusOk = true
				break
			}
		}
	} else {
		expSt := st.Status
		if expSt <= 0 {
			expSt = 200
		}
		statusOk = (code == expSt)
	}
	if !statusOk {
		return false, ""
	}
	minB := st.MinBytes
	if minB <= 0 && st.Method != "HEAD" && st.Method != "OPTIONS" {
		minB = 16
	}
	if len(body) < minB {
		return false, ""
	}
	if len(st.ContentTypeAny) > 0 {
		ctLow := strings.ToLower(hdrs.Get("Content-Type"))
		okCt := false
		for _, want := range st.ContentTypeAny {
			if strings.Contains(ctLow, strings.ToLower(want)) {
				okCt = true
				break
			}
		}
		if !okCt {
			return false, ""
		}
	}
	hBlob := flattenHeadersLowGo(hdrs)
	for _, negH := range st.NegativeHeaderAny {
		if negH != "" && strings.Contains(hBlob, strings.ToLower(negH)) {
			return false, ""
		}
	}
	lowBody := strings.ToLower(body)
	for _, nw := range st.NegativeWords {
		if nw != "" && strings.Contains(lowBody, strings.ToLower(nw)) {
			return false, ""
		}
	}
	hRawBlob := ""
	if len(st.compiledNegRegex) > 0 {
		hRawBlob = flattenHeadersRawGo(hdrs)
	}
	for idx, nrx := range st.compiledNegRegex {
		nlit := ""
		if idx < len(st.compiledNegLit) {
			nlit = st.compiledNegLit[idx]
		}
		if (nlit == "" || strings.Contains(body, nlit)) && nrx.MatchString(body) {
			return false, ""
		}
		if hRawBlob != "" && (nlit == "" || strings.Contains(hRawBlob, nlit)) && nrx.MatchString(hRawBlob) {
			return false, ""
		}
	}

	// Dual-Baseline Soft-200 / catch-all clone rejection
	if code == bp.code {
		if isSoft200BaselineCloneV2Go(body, st.MatchAll, st.MatchAny, bp) {
			return false, ""
		}
	}

	isOr := strings.EqualFold(st.MatchersCondition, "or")
	groupsDefined := 0
	groupsPassed := 0
	var verEvParts []string

	if len(st.HeaderMatchAny) > 0 {
		groupsDefined++
		okHdr := false
		for _, want := range st.HeaderMatchAny {
			if want != "" && strings.Contains(hBlob, strings.ToLower(want)) {
				okHdr = true
				break
			}
		}
		if okHdr {
			groupsPassed++
		} else if !isOr {
			return false, ""
		}
	}
	if len(st.MatchAll) > 0 {
		groupsDefined++
		allOk := true
		for _, ma := range st.MatchAll {
			if ma != "" && !strings.Contains(lowBody, strings.ToLower(ma)) {
				allOk = false
				break
			}
		}
		if allOk {
			groupsPassed++
		} else if !isOr {
			return false, ""
		}
	}
	if len(st.MatchAny) > 0 {
		groupsDefined++
		anyHit := false
		for _, mn := range st.MatchAny {
			if mn != "" && strings.Contains(lowBody, strings.ToLower(mn)) {
				anyHit = true
				break
			}
		}
		if anyHit {
			groupsPassed++
		} else if !isOr {
			return false, ""
		}
	}
	if len(st.compiledRegex) > 0 {
		groupsDefined++
		rxOk := true
		if isOr {
			rxOk = false
			for idx, rx := range st.compiledRegex {
				lit := ""
				if idx < len(st.compiledRegexLit) {
					lit = st.compiledRegexLit[idx]
				}
				if (lit == "" || strings.Contains(body, lit)) && rx.MatchString(body) {
					rxOk = true
					break
				}
			}
		} else {
			for idx, rx := range st.compiledRegex {
				lit := ""
				if idx < len(st.compiledRegexLit) {
					lit = st.compiledRegexLit[idx]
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
			return false, ""
		}
	}
	if len(st.VersionConstraints) > 0 {
		groupsDefined++
		vcOk := true
		var baseVars map[string]string
		if code == bp.code && baseBody1 != "" && len(st.Extractors) > 0 {
			baseVars = make(map[string]string)
			runExtractorsOnResponseGo(st.Extractors, nil, baseBody1, nil, baseVars)
		}
		for _, vc := range st.VersionConstraints {
			vVal := ""
			if stepVars != nil {
				vVal = stepVars[vc.Variable]
			}
			if vVal == "" || !compareSemVerConstraintGo(vVal, vc.MinInc, vc.MaxExcl) {
				vcOk = false
				break
			}
			if baseVars != nil && baseVars[vc.Variable] == vVal {
				vcOk = false
				break
			}
			verEvParts = append(verEvParts, formatVersionEvidenceGo(vc, vVal, st.Path))
		}
		if vcOk {
			groupsPassed++
		} else if !isOr {
			return false, ""
		}
	}

	if groupsDefined == 0 {
		if requirePositiveGroup {
			return false, ""
		}
		return true, fmt.Sprintf("HTTP %d (%dB) step verified", code, len(body))
	}
	if isOr && groupsPassed == 0 {
		return false, ""
	}
	if len(verEvParts) > 0 {
		return true, strings.Join(verEvParts, "; ")
	}
	return true, fmt.Sprintf("HTTP %d (%dB) stateful match on %s", code, len(body), st.Path)
}

func isRedirectTargetOutOfScopeGo(targetURL *url.URL, outOfScope []string) bool {
	if targetURL == nil {
		return true
	}
	h := normalizeHostTokenGo(targetURL.Hostname())
	if h == "" || isCloudMetadataAddrGo(h) {
		return true
	}
	parsedIP := parseNormalizedIPGo(h)
	fullLow := strings.ToLower(targetURL.String())
	pathLow := strings.ToLower(targetURL.Path)
	for _, rawOos := range outOfScope {
		pat := strings.ToLower(strings.TrimSpace(rawOos))
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suf := pat[1:]
			if h == pat[2:] || strings.HasSuffix(h, suf) {
				return true
			}
		} else if strings.HasPrefix(pat, "/") {
			if strings.HasPrefix(pathLow, pat) {
				return true
			}
		} else if strings.Contains(pat, "://") {
			if strings.HasPrefix(fullLow, pat) {
				return true
			}
		} else if h == pat || strings.HasSuffix(h, "."+pat) || matchScopeRuleReconGo(h, parsedIP, rawOos) {
			return true
		}
	}
	return false
}

func buildCookieHeaderGo(jar map[string]string, existingCookieHdr string) string {
	if len(jar) == 0 {
		return existingCookieHdr
	}
	parts := make([]string, 0, len(jar)+1)
	if strings.TrimSpace(existingCookieHdr) != "" {
		parts = append(parts, strings.TrimSpace(existingCookieHdr))
	}
	for k, v := range jar {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

func doStatefulStepFetchGo(
	cli *http.Client,
	baseOrigin *url.URL,
	method string,
	relPath string,
	hdrs map[string]string,
	extraHdrs map[string]string,
	bodyStr string,
	cookieReuse bool,
	followRedirects bool,
	outOfScope []string,
	cookiesByOrigin map[string]map[string]string,
	fetchCounter *atomic.Int64,
) (int, http.Header, string, string) {
	baseOriginKey := canonicalOriginKeyGo(baseOrigin)
	if baseOriginKey == "" {
		return 0, nil, "", ""
	}
	curURLStr := strings.TrimRight(baseOrigin.String(), "/") + relPath
	curMethod := method
	curBody := bodyStr

	for hop := 0; hop <= maxYamlRedirectHopsGo; hop++ {
		parsedCur, uErr := url.Parse(curURLStr)
		if uErr != nil || canonicalOriginKeyGo(parsedCur) != baseOriginKey || isRedirectTargetOutOfScopeGo(parsedCur, outOfScope) {
			return 0, nil, "", ""
		}
		var bodyReader io.Reader
		if curMethod == "POST" && curBody != "" {
			bodyReader = bytes.NewBufferString(curBody)
		}
		httpReq, rErr := http.NewRequest(curMethod, parsedCur.String(), bodyReader)
		if rErr != nil {
			return 0, nil, "", ""
		}
		httpReq.Header.Set("User-Agent", "DEADHAND-Audit/0.1.0")
		for ek, ev := range extraHdrs {
			ekTrim := strings.TrimSpace(ek)
			if ekTrim != "" && ev != "" && !strings.EqualFold(ekTrim, "Proxy-Authorization") {
				if strings.EqualFold(ekTrim, "Host") {
					httpReq.Host = strings.TrimSpace(ev)
				} else {
					httpReq.Header.Set(ekTrim, ev)
				}
			}
		}
		for hk, hv := range hdrs {
			hkTrim := strings.TrimSpace(hk)
			if hkTrim != "" && !strings.EqualFold(hkTrim, "Proxy-Authorization") {
				if strings.EqualFold(hkTrim, "Host") {
					httpReq.Host = strings.TrimSpace(hv)
				} else {
					httpReq.Header.Set(hkTrim, hv)
				}
			}
		}
		if cookieReuse && cookiesByOrigin != nil {
			if jar := cookiesByOrigin[baseOriginKey]; len(jar) > 0 {
				httpReq.Header.Set("Cookie", buildCookieHeaderGo(jar, httpReq.Header.Get("Cookie")))
			}
		}
		if fetchCounter != nil {
			fetchCounter.Add(1)
		}
		resp, dErr := cli.Do(httpReq)
		if dErr != nil {
			return 0, nil, "", ""
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
		_ = resp.Body.Close()
		if cookieReuse && cookiesByOrigin != nil {
			jar := cookiesByOrigin[baseOriginKey]
			if jar == nil {
				jar = make(map[string]string)
				cookiesByOrigin[baseOriginKey] = jar
			}
			parseSetCookiesIntoJarGo(resp.Header, jar)
		}
		isRedir := resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308
		if !followRedirects || !isRedir || hop == maxYamlRedirectHopsGo {
			return resp.StatusCode, resp.Header, string(b), parsedCur.String()
		}
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		if loc == "" {
			return resp.StatusCode, resp.Header, string(b), parsedCur.String()
		}
		locURL, lErr := url.Parse(loc)
		if lErr != nil {
			return 0, nil, "", ""
		}
		nextURL := parsedCur.ResolveReference(locURL)
		if canonicalOriginKeyGo(nextURL) != baseOriginKey || isRedirectTargetOutOfScopeGo(nextURL, outOfScope) {
			return 0, nil, "", ""
		}
		if resp.StatusCode == 303 || ((resp.StatusCode == 301 || resp.StatusCode == 302) && curMethod == "POST") {
			curMethod = "GET"
			curBody = ""
		}
		curURLStr = nextURL.String()
	}
	return 0, nil, "", ""
}

func isStatefulRuleV2Go(r *YamlPluginRule) bool {
	return len(r.Steps) > 0 || r.CookieReuse || r.FollowRedirects || strings.TrimSpace(r.Body) != ""
}

func runMultiStepYamlRuleGo(
	cli *http.Client,
	base string,
	rl *YamlPluginRule,
	extraHeaders map[string]string,
	outOfScope []string,
	bp baselineProfileGo,
	baseBody1 string,
	fetchCounter *atomic.Int64,
) *YamlPluginFinding {
	baseOrigin, uErr := url.Parse(base)
	if uErr != nil || isRedirectTargetOutOfScopeGo(baseOrigin, outOfScope) {
		return nil
	}
	steps := rl.Steps
	if len(steps) == 0 {
		steps = []YamlPluginStep{{
			Method: rl.Method, Path: rl.Path, Headers: rl.Headers, Body: rl.Body,
			Status: rl.Status, StatusAny: rl.StatusAny, MinBytes: rl.MinBytes,
			ContentTypeAny: rl.ContentTypeAny, MatchersCondition: rl.MatchersCondition,
			MatchAll: rl.MatchAll, MatchAny: rl.MatchAny, MatchRegex: rl.MatchRegex,
			HeaderMatchAny: append(append([]string{}, rl.HeaderMatchAny...), rl.HeaderAny...),
			NegativeStatus: rl.NegativeStatus, NegativeWords: append(append([]string{}, rl.ExcludeAny...), rl.NegativeWords...),
			NegativeHeaderAny: rl.NegativeHeaderAny, NegativeRegex: rl.NegativeRegex,
			Extractors: rl.Extractors, VersionConstraints: rl.VersionConstraints,
			compiledRegex: rl.compiledRegex, compiledRegexLit: rl.compiledRegexLit,
			compiledNegRegex: rl.compiledNegRegex, compiledNegLit: rl.compiledNegLit,
		}}
	}
	if len(steps) > maxYamlPluginStepsGo {
		return nil
	}
	originKey := canonicalOriginKeyGo(baseOrigin)
	cookiesByOrigin := make(map[string]map[string]string)
	stepVars := make(map[string]string)

	lastAsset := base + rl.Path
	lastLen := 0
	var evTrail []string

	for idx := range steps {
		st := steps[idx]
		isFinal := idx == len(steps)-1
		interpPath, okP := interpolateTemplateGo(st.Path, stepVars, "url")
		if !okP || strings.Contains(interpPath, "..") || strings.Contains(strings.ToLower(interpPath), "%2e%2e") {
			return nil
		}
		bodyMode := "header"
		trimmedBody := strings.TrimSpace(st.Body)
		if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
			bodyMode = "json"
		} else if strings.Contains(trimmedBody, "=") {
			bodyMode = "url"
		}
		interpBody, okB := interpolateTemplateGo(st.Body, stepVars, bodyMode)
		if !okB {
			return nil
		}
		if err := validateDefensiveReadOnlyHttpStepGo(st.Method, interpPath, interpBody); err != nil {
			return nil
		}
		interpHdrs := make(map[string]string, len(rl.Headers)+len(st.Headers))
		for hk, hv := range rl.Headers {
			if iv, okH := interpolateTemplateGo(hv, stepVars, "header"); okH {
				interpHdrs[hk] = iv
			} else {
				return nil
			}
		}
		for hk, hv := range st.Headers {
			if iv, okH := interpolateTemplateGo(hv, stepVars, "header"); okH {
				interpHdrs[hk] = iv
			} else {
				return nil
			}
		}

		code, hdrs, body, finalURL := doStatefulStepFetchGo(
			cli, baseOrigin, st.Method, interpPath, interpHdrs, extraHeaders,
			interpBody, rl.CookieReuse, rl.FollowRedirects, outOfScope, cookiesByOrigin, fetchCounter,
		)
		if code == 0 {
			return nil
		}
		extCnt := runExtractorsOnResponseGo(st.Extractors, hdrs, body, cookiesByOrigin[originKey], stepVars)
		if isFinal && len(rl.Extractors) > 0 {
			extCnt += runExtractorsOnResponseGo(rl.Extractors, hdrs, body, cookiesByOrigin[originKey], stepVars)
		}

		evalSt := st
		evalSt.Path = interpPath
		if isFinal && len(rl.Extractors) > 0 && len(evalSt.Extractors) == 0 {
			evalSt.Extractors = rl.Extractors
		}
		if isFinal && len(rl.VersionConstraints) > 0 && len(evalSt.VersionConstraints) == 0 {
			evalSt.VersionConstraints = rl.VersionConstraints
		}
		hasStepMatchers := len(evalSt.HeaderMatchAny) > 0 || len(evalSt.MatchAll) > 0 ||
			len(evalSt.MatchAny) > 0 || len(evalSt.compiledRegex) > 0 || len(evalSt.VersionConstraints) > 0
		requirePos := isFinal || rl.StopAtFirstMatch
		okStep, stepEv := evalStepResponseV2Go(&evalSt, code, hdrs, body, bp, baseBody1, stepVars, requirePos)
		if !okStep {
			if rl.StopAtFirstMatch && !isFinal {
				continue
			}
			return nil
		}
		if !isFinal && !hasStepMatchers && len(st.Extractors) > 0 && extCnt == 0 {
			return nil
		}
		lastAsset = finalURL
		lastLen = len(body)
		if stepEv != "" && (isFinal || hasStepMatchers) {
			evTrail = append(evTrail, stepEv)
		}
		if rl.StopAtFirstMatch && hasStepMatchers {
			qodLbl, conf := normalizeRuleQodLabelGo(rl.QoD, true)
			if hasDistroBackportVerGo(stepVars, evalSt.VersionConstraints) && !strings.Contains(qodLbl, "Backport") {
				qodLbl, conf = "Version-Backport-Possible (QoD: 60%) [OS Distro Backport Possible]", 60
			}
			return &YamlPluginFinding{
				PluginID: rl.ID, Title: rl.Title, Category: rl.Category,
				Severity: rl.Severity, CVSS: rl.CVSS, CWE: rl.CWE,
				OWASP: rl.OWASP, QoD: qodLbl, Asset: lastAsset,
				BodyLength: lastLen, Evidence: strings.Join(evTrail, " | "),
				Remediation: rl.Remediation, Confidence: conf,
			}
		}
	}

	evFinal := fmt.Sprintf("Multi-step (%d steps) verified", len(steps))
	if len(evTrail) > 0 {
		evFinal = evTrail[len(evTrail)-1]
	}
	qodLbl, conf := normalizeRuleQodLabelGo(rl.QoD, true)
	allVcs := append([]YamlVersionConstraint{}, rl.VersionConstraints...)
	for i := range steps {
		allVcs = append(allVcs, steps[i].VersionConstraints...)
	}
	if hasDistroBackportVerGo(stepVars, allVcs) && !strings.Contains(qodLbl, "Backport") {
		qodLbl, conf = "Version-Backport-Possible (QoD: 60%) [OS Distro Backport Possible]", 60
	}
	return &YamlPluginFinding{
		PluginID: rl.ID, Title: rl.Title, Category: rl.Category,
		Severity: rl.Severity, CVSS: rl.CVSS, CWE: rl.CWE,
		OWASP: rl.OWASP, QoD: qodLbl, Asset: lastAsset,
		BodyLength: lastLen, Evidence: evFinal,
		Remediation: rl.Remediation, Confidence: conf,
	}
}

func assignStepListItemGo(st *YamlPluginStep, listKey string, item string) {
	if item == "" {
		return
	}
	switch listKey {
	case "status_any":
		if v, err := strconv.Atoi(strings.TrimSpace(item)); err == nil && v >= 100 && v <= 599 {
			st.StatusAny = append(st.StatusAny, v)
		}
	case "content_type_any":
		st.ContentTypeAny = append(st.ContentTypeAny, item)
	case "header_match_any", "header_any":
		st.HeaderMatchAny = append(st.HeaderMatchAny, item)
	case "match_all":
		st.MatchAll = append(st.MatchAll, item)
	case "match_any":
		st.MatchAny = append(st.MatchAny, item)
	case "match_regex":
		st.MatchRegex = append(st.MatchRegex, item)
	case "negative_words", "exclude_any":
		st.NegativeWords = append(st.NegativeWords, item)
	case "negative_header_any":
		st.NegativeHeaderAny = append(st.NegativeHeaderAny, item)
	case "negative_regex":
		st.NegativeRegex = append(st.NegativeRegex, item)
	case "negative_status":
		if v, err := strconv.Atoi(strings.TrimSpace(item)); err == nil && v >= 100 && v <= 599 {
			st.NegativeStatus = append(st.NegativeStatus, v)
		}
	}
}

func assignStepScalarFieldGo(st *YamlPluginStep, key string, val string) {
	switch key {
	case "method":
		st.Method = strings.ToUpper(strings.TrimSpace(val))
	case "path":
		st.Path = val
	case "body":
		st.Body = val
	case "status":
		if v, err := strconv.Atoi(val); err == nil {
			st.Status = v
		}
	case "min_bytes":
		if v, err := strconv.Atoi(val); err == nil {
			st.MinBytes = v
		}
	case "matchers_condition", "matchers-condition":
		st.MatchersCondition = strings.ToLower(strings.TrimSpace(val))
	}
}

func assignExtractorFieldGo(ex *YamlExtractorSpec, key string, val string) {
	switch key {
	case "name", "variable":
		ex.Name = val
	case "type":
		ex.Type = strings.ToLower(strings.TrimSpace(val))
	case "part":
		ex.Part = strings.ToLower(strings.TrimSpace(val))
	case "pattern", "regex", "json_path", "key":
		ex.Pattern = val
	case "group":
		if g, err := strconv.Atoi(val); err == nil {
			ex.Group = g
		}
	case "internal":
		ex.Internal = strings.EqualFold(val, "true") || val == "1"
	}
}

func assignVerConstraintFieldGo(vc *YamlVersionConstraint, key string, val string) {
	switch key {
	case "variable", "name":
		vc.Variable = val
	case "min_inc", "min":
		vc.MinInc = val
	case "max_excl", "max":
		vc.MaxExcl = val
	}
}

func readYamlBlockScalarGo(lines []string, idx *int, parentIndent int, folded bool) string {
	var blk []string
	baseInd := -1
	for *idx+1 < len(lines) {
		nxt := lines[*idx+1]
		nt := strings.TrimSpace(nxt)
		if nt == "" {
			blk = append(blk, "")
			*idx++
			continue
		}
		ni := countLeadingSpaces(nxt)
		if ni <= parentIndent {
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
		*idx++
	}
	sep := "\n"
	if folded {
		sep = " "
	}
	return strings.TrimSpace(strings.Join(blk, sep))
}

func parseExtractorBlockGo(lines []string, idx *int, parentIndent int) []YamlExtractorSpec {
	var out []YamlExtractorSpec
	var cur *YamlExtractorSpec
	itemIndent := -1
	for *idx+1 < len(lines) {
		rawLn := lines[*idx+1]
		trimmed := strings.TrimSpace(rawLn)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			*idx++
			continue
		}
		ind := countLeadingSpaces(rawLn)
		if ind <= parentIndent && !(ind == parentIndent && strings.HasPrefix(trimmed, "- ")) {
			break
		}
		*idx++
		if strings.HasPrefix(trimmed, "- ") {
			if itemIndent < 0 {
				itemIndent = ind
			}
			if ind == itemIndent {
				out = append(out, YamlExtractorSpec{Part: "body"})
				cur = &out[len(out)-1]
				rest := strings.TrimSpace(trimmed[2:])
				if k, v, ok := splitYamlKeyValue(rest); ok {
					assignExtractorFieldGo(cur, strings.ToLower(k), decodeYamlScalar(v))
				}
				continue
			}
		}
		if cur != nil {
			if k, v, ok := splitYamlKeyValue(trimmed); ok {
				assignExtractorFieldGo(cur, strings.ToLower(k), decodeYamlScalar(v))
			}
		}
	}
	return out
}

func parseVersionConstraintBlockGo(lines []string, idx *int, parentIndent int) []YamlVersionConstraint {
	var out []YamlVersionConstraint
	var cur *YamlVersionConstraint
	itemIndent := -1
	for *idx+1 < len(lines) {
		rawLn := lines[*idx+1]
		trimmed := strings.TrimSpace(rawLn)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			*idx++
			continue
		}
		ind := countLeadingSpaces(rawLn)
		if ind <= parentIndent && !(ind == parentIndent && strings.HasPrefix(trimmed, "- ")) {
			break
		}
		*idx++
		if strings.HasPrefix(trimmed, "- ") {
			if itemIndent < 0 {
				itemIndent = ind
			}
			if ind == itemIndent {
				out = append(out, YamlVersionConstraint{})
				cur = &out[len(out)-1]
				rest := strings.TrimSpace(trimmed[2:])
				if k, v, ok := splitYamlKeyValue(rest); ok {
					assignVerConstraintFieldGo(cur, strings.ToLower(k), decodeYamlScalar(v))
				}
				continue
			}
		}
		if cur != nil {
			if k, v, ok := splitYamlKeyValue(trimmed); ok {
				assignVerConstraintFieldGo(cur, strings.ToLower(k), decodeYamlScalar(v))
			}
		}
	}
	return out
}

func parseStepsBlockGo(lines []string, idx *int, parentIndent int) []YamlPluginStep {
	var steps []YamlPluginStep
	var cur *YamlPluginStep
	stepItemIndent := -1
	subSection := ""
	subIndent := 0

	processStepKV := func(kRaw, vRaw string, lineIndent int) {
		key := strings.ToLower(kRaw)
		vClean := strings.TrimSpace(stripInlineYamlComment(vRaw))
		if vClean == "" {
			switch key {
			case "extractors":
				cur.Extractors = append(cur.Extractors, parseExtractorBlockGo(lines, idx, lineIndent)...)
				subSection = ""
			case "version_constraints":
				cur.VersionConstraints = append(cur.VersionConstraints, parseVersionConstraintBlockGo(lines, idx, lineIndent)...)
				subSection = ""
			default:
				subSection = key
				subIndent = lineIndent
			}
			return
		}
		if vClean == "|" || vClean == "|-" || vClean == ">" || vClean == ">-" {
			val := readYamlBlockScalarGo(lines, idx, lineIndent, strings.HasPrefix(vClean, ">"))
			assignStepScalarFieldGo(cur, key, val)
			return
		}
		if seq, isSeq := parseFlowSequence(vRaw); isSeq {
			for _, it := range seq {
				assignStepListItemGo(cur, key, it)
			}
			return
		}
		assignStepScalarFieldGo(cur, key, decodeYamlScalar(vRaw))
	}

	for *idx+1 < len(lines) {
		rawLn := lines[*idx+1]
		trimmed := strings.TrimSpace(rawLn)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			*idx++
			continue
		}
		ind := countLeadingSpaces(rawLn)
		if ind <= parentIndent && !(ind == parentIndent && strings.HasPrefix(trimmed, "- ")) {
			break
		}
		*idx++
		if strings.HasPrefix(trimmed, "- ") && (stepItemIndent < 0 || ind == stepItemIndent) {
			stepItemIndent = ind
			steps = append(steps, YamlPluginStep{
				Method:  "GET",
				Headers: make(map[string]string),
			})
			cur = &steps[len(steps)-1]
			subSection = ""
			rest := strings.TrimSpace(trimmed[2:])
			if kRaw, vRaw, ok := splitYamlKeyValue(rest); ok {
				processStepKV(kRaw, vRaw, ind+2)
			}
			continue
		}
		if cur == nil {
			continue
		}
		if ind <= subIndent && !strings.HasPrefix(trimmed, "- ") {
			subSection = ""
		}
		if strings.HasPrefix(trimmed, "- ") && subSection != "" {
			assignStepListItemGo(cur, subSection, decodeYamlScalar(trimmed[2:]))
			continue
		}
		if subSection == "headers" && ind > subIndent {
			if hk, hv, ok := splitYamlKeyValue(trimmed); ok && hk != "" {
				cur.Headers[hk] = decodeYamlScalar(hv)
			}
			continue
		}
		if kRaw, vRaw, ok := splitYamlKeyValue(trimmed); ok {
			processStepKV(kRaw, vRaw, ind)
		}
	}
	return steps
}
