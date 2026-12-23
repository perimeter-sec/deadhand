// DEADHAND Native Go HostKB Detect->Gate->Verify Multi-Step NVT v3 HTTP & Socket Engine (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type NvtV3StepGo struct {
	Transport          string                  `json:"transport,omitempty"` // "http" (default), "tcp", "tls"
	Port               int                     `json:"port,omitempty"`
	Method             string                  `json:"method,omitempty"`
	Path               string                  `json:"path,omitempty"`
	Headers            map[string]string       `json:"headers,omitempty"`
	Body               string                  `json:"body,omitempty"`
	SendASCII          string                  `json:"send_ascii,omitempty"`
	SendHex            string                  `json:"send_hex,omitempty"`
	Status             int                     `json:"status,omitempty"`
	StatusAny          []int                   `json:"status_any,omitempty"`
	MatchAll           []string                `json:"match_all,omitempty"`
	MatchAny           []string                `json:"match_any,omitempty"`
	MatchRegex         []string                `json:"match_regex,omitempty"`
	HeaderMatchAny     []string                `json:"header_match_any,omitempty"`
	NegativeStatus     []int                   `json:"negative_status,omitempty"`
	NegativeWords      []string                `json:"negative_words,omitempty"`
	NegativeRegex      []string                `json:"negative_regex,omitempty"`
	Extractors         []YamlExtractorSpec     `json:"extractors,omitempty"`
	ExtractExpr        map[string]string       `json:"extract_expr,omitempty"`
	ExtractOrder       []string                `json:"extract_order,omitempty"`
	MatchExpr          string                  `json:"match_expr,omitempty"`
	VersionConstraints []YamlVersionConstraint `json:"version_constraints,omitempty"`
}

type NvtV3RuleGo struct {
	ID            string        `json:"id"`
	Title         string        `json:"title"`
	Phase         string        `json:"phase,omitempty"`          // "detect" or "verify"
	DetectionMode string        `json:"detection_mode,omitempty"` // "active_config", "semver_extract", "banner_heuristic"
	Category      string        `json:"category,omitempty"`
	Severity      string        `json:"severity,omitempty"`
	CVSS          float64       `json:"cvss,omitempty"`
	CWE           string        `json:"cwe,omitempty"`
	OWASP         string        `json:"owasp,omitempty"`
	QoD           int           `json:"qod,omitempty"`
	Description   string        `json:"description,omitempty"`
	Remediation   string        `json:"remediation,omitempty"`
	DependsOn     []string      `json:"depends_on,omitempty"`
	SetsKB        []string      `json:"sets_kb,omitempty"`
	RequireKB     []string      `json:"require_kb,omitempty"`
	RequireAnyKB  []string      `json:"require_any_kb,omitempty"`
	ExcludeKB     []string      `json:"exclude_kb,omitempty"`
	RequirePorts  []string      `json:"require_ports,omitempty"`
	Steps         []NvtV3StepGo `json:"steps"`
}

type NvtV3FindingGo struct {
	RuleID      string  `json:"rule_id"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	CWE         string  `json:"cwe"`
	OWASP       string  `json:"owasp"`
	QoD         int     `json:"qod"`
	Asset       string  `json:"asset"`
	Evidence    string  `json:"evidence"`
	Description string  `json:"description"`
	Remediation string  `json:"remediation"`
}

type NvtV3DagRequestGo struct {
	Target              string              `json:"target"`
	Host                string              `json:"host,omitempty"`
	InitialHostKB       map[string][]string `json:"host_kb,omitempty"`
	Rules               []NvtV3RuleGo       `json:"rules"`
	Waves               [][]string          `json:"waves,omitempty"`
	ProxyURL            string              `json:"proxy_url,omitempty"`
	VHostIPMap          map[string]string   `json:"vhost_ip_map,omitempty"`
	InScopeHosts        []string            `json:"in_scope_hosts,omitempty"`
	OutOfScope          []string            `json:"out_of_scope,omitempty"`
	VerifyTLS           bool                `json:"verify_tls"`
	TimeoutMs           int                 `json:"timeout_ms,omitempty"`
	ResolveDetectedCpes bool                `json:"resolve_detected_cpes,omitempty"`
	IntelDbPath         string              `json:"intel_db_path,omitempty"`
}

type NvtV3DagReportGo struct {
	ABI                    int                            `json:"abi"`
	OK                     bool                           `json:"ok"`
	Host                   string                         `json:"host"`
	DetectedFacts          map[string][]string            `json:"detected_facts"`
	ExecutedDetectIDs      []string                       `json:"executed_detect_ids,omitempty"`
	ExecutedVerifyIDs      []string                       `json:"executed_verify_ids,omitempty"`
	SkippedByHostKB        []string                       `json:"skipped_by_host_kb,omitempty"`
	SuppressedLscBannerIDs []string                       `json:"suppressed_lsc_banner_ids,omitempty"`
	RequestsSent           int                            `json:"requests_sent"`
	RequestsSavedByKB      int                            `json:"requests_saved_by_kb"`
	Findings               []NvtV3FindingGo            `json:"findings,omitempty"`
	CpeVulnerabilities     []CpeServiceVulnerabilityGo `json:"cpe_vulnerabilities,omitempty"`
	Error                  string                      `json:"error,omitempty"`
}

var reForbiddenSocketWriteCmdV3Go = regexp.MustCompile(
	`(?is)\b(?:flushall|flushdb|config\s+set|slaveof|replicaof|eval\b|script\s+load|shutdown|drop\s+table|delete\s+from|rm\s+-[rf])\b`,
)

type v3OriginBaselineGo struct {
	calibrated bool
	status     int
	baseLen    int
	threshold  int
	titleLow   string
	sig16      string
	skelHash   uint64
}

func extractHtmlTitleLowV3Go(body string) string {
	head := truncateValidUTF8Go(body, 16384)
	low := strings.ToLower(head)
	i1 := strings.Index(low, "<title")
	if i1 < 0 {
		return ""
	}
	gt := strings.IndexByte(low[i1:], '>')
	if gt < 0 {
		return ""
	}
	start := i1 + gt + 1
	i2 := strings.Index(low[start:], "</title>")
	if i2 < 0 {
		return ""
	}
	return strings.TrimSpace(low[start : start+i2])
}

func calibrateOriginBaselineV3Go(cli *http.Client, baseOrigin string, sentCounter *int) v3OriginBaselineGo {
	var b v3OriginBaselineGo
	r1, e1 := http.NewRequest(http.MethodGet, baseOrigin+"/deadhand-v3-cal-99182", nil)
	r2, e2 := http.NewRequest(http.MethodGet, baseOrigin+"/deadhand-v3-cal-44821", nil)
	if e1 != nil || e2 != nil {
		return b
	}
	r1.Header.Set("User-Agent", defaultReconChromeUA)
	r2.Header.Set("User-Agent", defaultReconChromeUA)

	resp1, err1 := cli.Do(r1)
	if err1 != nil {
		return b
	}
	*sentCounter++
	body1, _ := io.ReadAll(io.LimitReader(resp1.Body, 262144))
	_ = resp1.Body.Close()

	resp2, err2 := cli.Do(r2)
	if err2 != nil {
		return b
	}
	*sentCounter++
	body2, _ := io.ReadAll(io.LimitReader(resp2.Body, 262144))
	_ = resp2.Body.Close()

	l1, l2 := len(body1), len(body2)
	jitter := l1 - l2
	if jitter < 0 {
		jitter = -jitter
	}
	thresh := 500
	if jitter*4 > thresh {
		thresh = jitter * 4
	}
	if int(float64(l1)*0.12) > thresh {
		thresh = int(float64(l1) * 0.12)
	}
	b.calibrated = true
	b.status = resp1.StatusCode
	b.baseLen = l1
	b.threshold = thresh
	b1Str := string(body1)
	b.titleLow = extractHtmlTitleLowV3Go(b1Str)
	b.sig16 = sig16BodyGo(b1Str)
	b.skelHash = structuralHashGo(b1Str)
	return b
}

func isSoft200CloneV3Go(base v3OriginBaselineGo, status int, body string, _ string) bool {
	if !base.calibrated || base.status != 200 || status != 200 {
		return false
	}
	if base.sig16 != "" && sig16BodyGo(body) == base.sig16 {
		return true
	}
	diff := len(body) - base.baseLen
	if diff < 0 {
		diff = -diff
	}
	skelHashVal := structuralHashGo(body)
	if base.skelHash != 0 && skelHashVal == base.skelHash {
		skelTol := base.threshold
		if skelTol < 512 {
			skelTol = 512
		}
		if pct35 := int(float64(base.baseLen) * 0.35); pct35 > skelTol {
			skelTol = pct35
		}
		if diff <= skelTol {
			return true
		}
	}
	tCand := extractHtmlTitleLowV3Go(body)
	if base.titleLow != "" && tCand == base.titleLow && diff <= base.threshold {
		return true
	}
	if base.titleLow == "" && tCand == "" && diff <= (base.threshold/2) && strings.Contains(strings.ToLower(body), "<html") {
		return true
	}
	return false
}

func hostKbHasFactV3Go(kb map[string][]string, expr string) bool {
	norm := strings.ToLower(strings.TrimSpace(expr))
	if norm == "" {
		return false
	}
	if eq := strings.IndexByte(norm, '='); eq > 0 {
		k := strings.TrimSpace(norm[:eq])
		v := strings.TrimSpace(norm[eq+1:])
		for _, item := range kb[k] {
			if strings.ToLower(strings.TrimSpace(item)) == v {
				return true
			}
		}
		return false
	}
	return len(kb[norm]) > 0
}

func hostKbSetFactV3Go(kb map[string][]string, expr string) {
	raw := strings.TrimSpace(expr)
	if raw == "" {
		return
	}
	k := strings.ToLower(raw)
	v := "true"
	if eq := strings.IndexByte(raw, '='); eq > 0 {
		k = strings.ToLower(strings.TrimSpace(raw[:eq]))
		v = strings.TrimSpace(raw[eq+1:])
	}
	if k == "" || v == "" {
		return
	}
	for _, existing := range kb[k] {
		if strings.EqualFold(existing, v) {
			return
		}
	}
	kb[k] = append(kb[k], v)
}

func ruleSatisfiesLiveKbV3Go(r *NvtV3RuleGo, kb map[string][]string) bool {
	for _, ex := range r.ExcludeKB {
		if hostKbHasFactV3Go(kb, ex) {
			return false
		}
	}
	openPorts := append([]string{}, kb["ports/tcp"]...)
	openPorts = append(openPorts, kb["ports/udp"]...)
	if len(openPorts) > 0 && len(r.RequirePorts) > 0 {
		normPortDigits := func(raw string) string {
			s := strings.TrimSpace(raw)
			end := 0
			for end < len(s) && s[end] >= '0' && s[end] <= '9' {
				end++
			}
			if end > 0 {
				return s[:end]
			}
			return s
		}
		pMatch := false
		for _, rp := range r.RequirePorts {
			rpN := normPortDigits(rp)
			for _, op := range openPorts {
				opN := normPortDigits(op)
				if strings.TrimSpace(rp) == strings.TrimSpace(op) || (rpN != "" && rpN == opN) {
					pMatch = true
					break
				}
			}
			if pMatch {
				break
			}
		}
		if !pMatch {
			return false
		}
	}
	for _, rk := range r.RequireKB {
		if !hostKbHasFactV3Go(kb, rk) {
			return false
		}
	}
	if len(r.RequireAnyKB) > 0 {
		anyOK := false
		for _, rak := range r.RequireAnyKB {
			if hostKbHasFactV3Go(kb, rak) {
				anyOK = true
				break
			}
		}
		if !anyOK {
			return false
		}
	}
	return true
}

func evalStepPayloadAndExtractV3Go(
	st *NvtV3StepGo,
	status int,
	hdrs http.Header,
	body string,
	baseLen int,
	vars map[string]string,
) (bool, string) {
	for _, ns := range st.NegativeStatus {
		if status == ns {
			return false, ""
		}
	}
	hasCustomStatusExpr := NvtExprReferencesStatusIdentGo(st.MatchExpr)
	if st.Status > 0 && status != st.Status {
		return false, ""
	}
	if len(st.StatusAny) > 0 {
		sOK := false
		for _, sa := range st.StatusAny {
			if status == sa {
				sOK = true
				break
			}
		}
		if !sOK {
			return false, ""
		}
	} else if st.Status == 0 && !hasCustomStatusExpr && status != 200 {
		return false, ""
	}
	bodyLow := strings.ToLower(body)
	hdrFlatRaw := flattenHeadersPreserveCaseGo(hdrs)
	hdrFlatLow := strings.ToLower(hdrFlatRaw)
	for _, nw := range st.NegativeWords {
		if nw != "" && strings.Contains(bodyLow, strings.ToLower(nw)) {
			return false, ""
		}
	}
	for _, ma := range st.MatchAll {
		if ma == "" {
			continue
		}
		cand := ma
		if strings.Contains(cand, "{{") {
			var okI bool
			cand, okI = interpolateTemplateGo(cand, vars, "raw")
			if !okI {
				return false, ""
			}
		}
		if !strings.Contains(bodyLow, strings.ToLower(cand)) {
			return false, ""
		}
	}
	if len(st.MatchAny) > 0 {
		mOK := false
		for _, my := range st.MatchAny {
			if my == "" {
				continue
			}
			cand := my
			if strings.Contains(cand, "{{") {
				var okI bool
				cand, okI = interpolateTemplateGo(cand, vars, "raw")
				if !okI {
					continue
				}
			}
			if strings.Contains(bodyLow, strings.ToLower(cand)) {
				mOK = true
				break
			}
		}
		if !mOK {
			return false, ""
		}
	}
	if len(st.HeaderMatchAny) > 0 {
		hOK := false
		for _, hm := range st.HeaderMatchAny {
			if hm == "" {
				continue
			}
			cand := hm
			if strings.Contains(cand, "{{") {
				var okI bool
				cand, okI = interpolateTemplateGo(cand, vars, "raw")
				if !okI {
					continue
				}
			}
			if strings.Contains(hdrFlatLow, strings.ToLower(cand)) {
				hOK = true
				break
			}
		}
		if !hOK {
			return false, ""
		}
	}
	for _, nrxStr := range st.NegativeRegex {
		if nrx, err := regexp.Compile(nrxStr); err == nil {
			if nrx.MatchString(body) || (hdrFlatRaw != "" && nrx.MatchString(hdrFlatRaw)) {
				return false, ""
			}
		}
	}
	for _, rxStr := range st.MatchRegex {
		rx, err := regexp.Compile(rxStr)
		if err != nil || !rx.MatchString(body) {
			return false, ""
		}
	}

	cleanVarVal := func(v string) string {
		v = strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == 0 {
				return -1
			}
			return r
		}, strings.TrimSpace(v))
		if len(v) > 256 {
			v = truncateValidUTF8Go(v, 256)
		}
		return v
	}
	for _, ex := range st.Extractors {
		if ex.Name == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(ex.Type)) {
		case "json":
			val := cleanVarVal(extractJsonDotPathGo(body, ex.Pattern))
			if val != "" {
				vars[ex.Name] = val
			}
		case "header":
			val := cleanVarVal(hdrs.Get(ex.Pattern))
			if val != "" {
				vars[ex.Name] = val
			}
		case "cookie":
			wantCk := strings.TrimSpace(ex.Pattern)
			if wantCk != "" {
				for _, scRaw := range hdrs.Values("Set-Cookie") {
					firstPart := strings.SplitN(scRaw, ";", 2)[0]
					if eq := strings.IndexByte(firstPart, '='); eq > 0 {
						ckName := strings.TrimSpace(firstPart[:eq])
						if strings.EqualFold(ckName, wantCk) {
							if val := cleanVarVal(firstPart[eq+1:]); val != "" {
								vars[ex.Name] = val
								break
							}
						}
					}
				}
			}
		case "regex":
			src := body
			if strings.EqualFold(ex.Part, "header") {
				src = flattenHeadersPreserveCaseGo(hdrs)
			}
			if rx, err := regexp.Compile(ex.Pattern); err == nil {
				m := rx.FindStringSubmatch(src)
				grp := ex.Group
				if grp <= 0 {
					if len(m) > 1 {
						grp = 1
					} else {
						grp = 0
					}
				}
				if grp < len(m) {
					if val := cleanVarVal(m[grp]); val != "" {
						vars[ex.Name] = val
					}
				}
			}
		}
	}

	var dslEvParts []string
	exprCtx := &NvtExprContextGo{
		Status:     status,
		Headers:    hdrs,
		RawHeaders: hdrFlatRaw,
		Body:       body,
		BaseLen:    baseLen,
		Vars:       vars,
	}
	if len(st.ExtractExpr) > 0 {
		orderedKeys := OrderNvtExtractExprKeysGo(st.ExtractExpr, st.ExtractOrder)
		for _, varName := range orderedKeys {
			rawExpr := strings.TrimSpace(st.ExtractExpr[varName])
			if varName == "" || rawExpr == "" {
				continue
			}
			val, err := EvalNvtExprGo(rawExpr, exprCtx)
			if err != nil {
				continue
			}
			if cleaned := cleanVarVal(val.AsString()); cleaned != "" {
				vars[varName] = cleaned
				dslEvParts = append(dslEvParts, varName+"="+cleaned)
			}
		}
	}

	var verEv string
	for _, vc := range st.VersionConstraints {
		vVal := strings.TrimSpace(vars[vc.Variable])
		if vVal == "" || !EvalNvtSemVerInRangeGo(vVal, vc.MinInc, vc.MaxExcl, false) {
			return false, ""
		}
		verEv = fmt.Sprintf("%s=%s (< %s)", vc.Variable, vVal, vc.MaxExcl)
	}
	if rawMatchExpr := strings.TrimSpace(st.MatchExpr); rawMatchExpr != "" {
		evalTarget, okM := BindNvtExprTemplatePlaceholdersGo(rawMatchExpr, vars)
		if !okM {
			return false, ""
		}
		okM, errM := EvalNvtBoolExprGo(evalTarget, exprCtx)
		if errM != nil || !okM {
			return false, ""
		}
		if verEv == "" && len(dslEvParts) > 0 {
			capEv := dslEvParts
			if len(capEv) > 4 {
				capEv = capEv[:4]
			}
			verEv = strings.Join(capEv, " | ")
		}
	}
	return true, verEv
}

func readSocketStepBoundedV3Go(conn net.Conn, initialDur time.Duration, maxBytes int) []byte {
	_ = conn.SetReadDeadline(time.Now().Add(initialDur))
	buf := make([]byte, 0, 4096)
	var chunk [4096]byte
	first := true
	for len(buf) < maxBytes {
		want := len(chunk)
		if rem := maxBytes - len(buf); rem < want {
			want = rem
		}
		n, err := conn.Read(chunk[:want])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			if n < want {
				break
			}
			if first {
				first = false
				_ = conn.SetReadDeadline(time.Now().Add(35 * time.Millisecond))
			}
		}
		if err != nil {
			break
		}
	}
	return buf
}

func executeSingleTcpOrTlsStepV3Go(
	st *NvtV3StepGo,
	hostClean string,
	defPort int,
	req *NvtV3DagRequestGo,
	tDur time.Duration,
	vars map[string]string,
	sentCounter *int,
) (bool, string, string) {
	portNum := st.Port
	if portNum <= 0 {
		portNum = defPort
	}
	if portNum <= 0 || portNum > 65535 {
		return false, "", ""
	}
	var probeBytes []byte
	if st.SendHex != "" {
		b, err := hex.DecodeString(strings.TrimSpace(st.SendHex))
		if err != nil {
			return false, "", ""
		}
		probeBytes = b
	} else if st.SendASCII != "" {
		interp, okI := interpolateTemplateGo(st.SendASCII, vars, "raw")
		if !okI {
			return false, "", ""
		}
		probeBytes = []byte(interp)
	}
	if len(probeBytes) > 4096 || reForbiddenSocketWriteCmdV3Go.Match(probeBytes) {
		return false, "", ""
	}
	if GlobalEngineDaemonStateGo != nil && GlobalEngineDaemonStateGo.Congestion != nil {
		pCtx, pCancel := context.WithTimeout(context.Background(), tDur)
		relPermit, _, pErr := GlobalEngineDaemonStateGo.Congestion.AcquirePortPermit(pCtx, hostClean, portNum)
		pCancel()
		if pErr != nil {
			return false, "", ""
		}
		defer relPermit()
	}
	rawConn, err := dialScopedCredentialedTcpGo(
		hostClean, portNum, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, tDur,
	)
	if err != nil {
		return false, "", ""
	}
	conn := rawConn
	if strings.EqualFold(st.Transport, "tls") {
		sniHost := strings.Trim(hostClean, "[]")
		if net.ParseIP(sniHost) != nil && !req.VerifyTLS {
			sniHost = ""
		}
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         sniHost,
			InsecureSkipVerify: !req.VerifyTLS,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(tDur))
		if hErr := tlsConn.Handshake(); hErr != nil {
			_ = rawConn.Close()
			return false, "", ""
		}
		conn = tlsConn
	}
	defer conn.Close()
	*sentCounter++
	_ = conn.SetWriteDeadline(time.Now().Add(tDur))
	if len(probeBytes) > 0 {
		if _, wErr := conn.Write(probeBytes); wErr != nil {
			return false, "", ""
		}
	}
	respBuf := readSocketStepBoundedV3Go(conn, tDur, 65536)
	if len(respBuf) == 0 {
		return false, "", ""
	}
	ok, verEv := evalStepPayloadAndExtractV3Go(st, 200, http.Header{}, string(respBuf), 0, vars)
	if !ok {
		return false, "", ""
	}
	hostPortFmt := net.JoinHostPort(hostClean, strconv.Itoa(portNum))
	asset := fmt.Sprintf("%s://%s", strings.ToLower(strings.TrimSpace(st.Transport)), hostPortFmt)
	ev := verEv
	if ev == "" {
		ev = fmt.Sprintf("Wire response (%dB) matched %s", len(respBuf), hostPortFmt)
	}
	return true, asset, ev
}

func parseNvtV3TargetOriginGo(rawTarget, rawHost string) (string, string, int, error) {
	t := strings.TrimSpace(rawTarget)
	if t == "" {
		t = strings.TrimSpace(rawHost)
	}
	if t == "" {
		return "", "", 0, errors.New("empty_nvt_v3_target")
	}
	if !strings.Contains(t, "://") {
		if !strings.HasPrefix(t, "[") && parseNormalizedIPGo(t) != nil && strings.Contains(t, ":") {
			t = "[" + stripBracketsAndZoneGo(t) + "]"
		}
		t = "http://" + t
	}
	u, err := url.Parse(t)
	if err != nil || u == nil || u.Hostname() == "" {
		return "", "", 0, errors.New("invalid_nvt_v3_target")
	}
	hClean := normalizeHostTokenGo(strings.Trim(u.Hostname(), "[]"))
	portNum := 80
	if strings.EqualFold(u.Scheme, "https") {
		portNum = 443
	}
	if u.Port() != "" {
		if pn, e2 := strconv.Atoi(u.Port()); e2 == nil && pn > 0 && pn <= 65535 {
			portNum = pn
		}
	}
	sch := strings.ToLower(u.Scheme)
	if sch != "http" && sch != "https" {
		sch = "http"
	}
	baseOrigin := sch + "://" + net.JoinHostPort(hClean, strconv.Itoa(portNum))
	return baseOrigin, hClean, portNum, nil
}

func stepHasPositiveAssertionV3Go(st *NvtV3StepGo) bool {
	if st == nil {
		return false
	}
	return len(st.MatchAll) > 0 || len(st.MatchAny) > 0 || len(st.HeaderMatchAny) > 0 ||
		len(st.MatchRegex) > 0 || len(st.VersionConstraints) > 0 || strings.TrimSpace(st.MatchExpr) != ""
}

func RunNvtV3DagGo(req NvtV3DagRequestGo) NvtV3DagReportGo {
	rep := NvtV3DagReportGo{ABI: 1000, DetectedFacts: make(map[string][]string)}
	baseOrigin, hostClean, defPort, pErr := parseNvtV3TargetOriginGo(req.Target, req.Host)
	if pErr != nil {
		rep.Error = pErr.Error()
		return rep
	}
	rep.Host = hostClean

	kb := make(map[string][]string)
	for k, vals := range req.InitialHostKB {
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl != "" {
			kb[kl] = append([]string{}, vals...)
		}
	}
	lscVerified := hostKbHasFactV3Go(kb, "lsc/verified=true")

	ruleMap := make(map[string]*NvtV3RuleGo, len(req.Rules))
	for i := range req.Rules {
		r := &req.Rules[i]
		if r.ID != "" {
			ruleMap[r.ID] = r
		}
	}
	var orderedWaves [][]string
	if len(req.Waves) > 0 {
		orderedWaves = req.Waves
	} else {
		orderedWaves = buildNvtV3KahnWavesGo(req.Rules)
	}

	tMs := req.TimeoutMs
	if tMs < 400 || tMs > 30000 {
		tMs = 5000
	}
	tDur := time.Duration(tMs) * time.Millisecond

	cli, tr, cErr := buildScopedCollectorHttpClientGo(
		baseOrigin, hostClean, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, req.VerifyTLS, tMs,
	)
	if cErr != nil {
		rep.Error = cErr.Error()
		return rep
	}
	defer tr.CloseIdleConnections()

	var baseline v3OriginBaselineGo
	didCalibrate := false
	matchedRuleIDs := make(map[string]bool, len(req.Rules))

	for _, wave := range orderedWaves {
		for _, rid := range wave {
			rule, exists := ruleMap[rid]
			if !exists || len(rule.Steps) == 0 {
				continue
			}
			if lscVerified && strings.EqualFold(strings.TrimSpace(rule.DetectionMode), "banner_heuristic") {
				rep.SuppressedLscBannerIDs = append(rep.SuppressedLscBannerIDs, rule.ID)
				rep.RequestsSavedByKB += len(rule.Steps)
				continue
			}
			depsOK := true
			for _, depID := range rule.DependsOn {
				depClean := strings.TrimSpace(depID)
				if depClean != "" && !matchedRuleIDs[depClean] {
					depsOK = false
					break
				}
			}
			if !depsOK || !ruleSatisfiesLiveKbV3Go(rule, kb) {
				rep.SkippedByHostKB = append(rep.SkippedByHostKB, rule.ID)
				rep.RequestsSavedByKB += len(rule.Steps)
				continue
			}

			vars := make(map[string]string)
			allMatched := true
			var lastAsset, lastEv string

			for sIdx := range rule.Steps {
				st := &rule.Steps[sIdx]
				trans := strings.ToLower(strings.TrimSpace(st.Transport))
				if trans == "tcp" || trans == "tls" {
					okT, asT, evT := executeSingleTcpOrTlsStepV3Go(st, hostClean, defPort, &req, tDur, vars, &rep.RequestsSent)
					if !okT {
						allMatched = false
						break
					}
					lastAsset, lastEv = asT, evT
					continue
				}

				if !didCalibrate {
					baseline = calibrateOriginBaselineV3Go(cli, baseOrigin, &rep.RequestsSent)
					didCalibrate = true
				}
				method := strings.ToUpper(strings.TrimSpace(st.Method))
				if method == "" {
					method = "GET"
				}
				pathInterp, okP := interpolateTemplateGo(st.Path, vars, "url")
				if !okP || pathInterp == "" {
					allMatched = false
					break
				}
				if !strings.HasPrefix(pathInterp, "/") {
					pathInterp = "/" + pathInterp
				}
				if strings.Contains(pathInterp, "..") || strings.Contains(strings.ToLower(pathInterp), "%2e%2e") {
					allMatched = false
					break
				}
				bodyInterp, okB := interpolateTemplateGo(st.Body, vars, "json")
				if !okB {
					allMatched = false
					break
				}
				if vErr := validateDefensiveReadOnlyHttpStepGo(method, pathInterp, bodyInterp); vErr != nil {
					allMatched = false
					break
				}
				fullURL := baseOrigin + pathInterp
				var bodyReader io.Reader
				if bodyInterp != "" {
					bodyReader = bytes.NewReader([]byte(bodyInterp))
				}
				hReq, rErr := http.NewRequest(method, fullURL, bodyReader)
				if rErr != nil {
					allMatched = false
					break
				}
				hReq.Header.Set("User-Agent", defaultReconChromeUA)
				hdrInterpOk := true
				for hk, hv := range st.Headers {
					hkTrim := strings.TrimSpace(hk)
					if hkTrim == "" || strings.EqualFold(hkTrim, "Proxy-Authorization") {
						continue
					}
					hvI, okH := interpolateTemplateGo(hv, vars, "raw")
					if !okH {
						hdrInterpOk = false
						break
					}
					if strings.EqualFold(hkTrim, "Host") {
						hReq.Host = strings.TrimSpace(hvI)
					} else {
						hReq.Header.Set(hkTrim, hvI)
					}
				}
				if !hdrInterpOk {
					allMatched = false
					break
				}
				resp, doErr := cli.Do(hReq)
				if doErr != nil {
					allMatched = false
					break
				}
				rep.RequestsSent++
				respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
				_ = resp.Body.Close()
				bodyStr := string(respBytes)

				if isSoft200CloneV3Go(baseline, resp.StatusCode, bodyStr, resp.Header.Get("Content-Type")) {
					allMatched = false
					break
				}
				okStep, verEv := evalStepPayloadAndExtractV3Go(st, resp.StatusCode, resp.Header, bodyStr, baseline.baseLen, vars)
				if !okStep {
					allMatched = false
					break
				}
				lastAsset = fullURL
				if verEv != "" {
					lastEv = fmt.Sprintf("%s %s -> HTTP %d | %s", method, pathInterp, resp.StatusCode, verEv)
				} else {
					lastEv = fmt.Sprintf("%s %s -> HTTP %d (%dB verified)", method, pathInterp, resp.StatusCode, len(respBytes))
				}
			}

			ph := strings.ToLower(strings.TrimSpace(rule.Phase))
			isDetect := ph == "detect" || (ph == "" && len(rule.SetsKB) > 0)
			if !isDetect && len(rule.Steps) > 0 && !stepHasPositiveAssertionV3Go(&rule.Steps[len(rule.Steps)-1]) {
				allMatched = false
			}
			if isDetect {
				rep.ExecutedDetectIDs = append(rep.ExecutedDetectIDs, rule.ID)
			} else {
				rep.ExecutedVerifyIDs = append(rep.ExecutedVerifyIDs, rule.ID)
			}

			if !allMatched {
				continue
			}
			matchedRuleIDs[rule.ID] = true
			for _, sk := range rule.SetsKB {
				skI, okS := interpolateHostKbFactSafeGo(sk, vars)
				if !okS {
					continue
				}
				hostKbSetFactV3Go(kb, skI)
				hostKbSetFactV3Go(rep.DetectedFacts, skI)
			}
			if !isDetect && strings.TrimSpace(rule.Title) != "" {
				sev := strings.TrimSpace(rule.Severity)
				if sev == "" {
					sev = "High"
				}
				cvss := rule.CVSS
				if cvss <= 0 {
					cvss = 7.5
				}
				cwe := strings.TrimSpace(rule.CWE)
				if cwe == "" {
					cwe = "CWE-306"
				}
				owasp := strings.TrimSpace(rule.OWASP)
				if owasp == "" {
					owasp = "A05:2021 - Security Misconfiguration"
				}
				qod := rule.QoD
				if qod <= 0 {
					qod = 95
				}
				cat := strings.TrimSpace(rule.Category)
				if cat == "" {
					cat = "KB-Gated Enterprise NVT v3"
				}
				effTitle := rule.Title
				if strings.Contains(effTitle, "{{") {
					if tI, okT := interpolateTemplateGo(effTitle, vars, "raw"); okT && strings.TrimSpace(tI) != "" {
						effTitle = tI
					}
				}
				rep.Findings = append(rep.Findings, NvtV3FindingGo{
					RuleID:      rule.ID,
					Title:       effTitle,
					Category:    cat,
					Severity:    sev,
					CVSS:        cvss,
					CWE:         cwe,
					OWASP:       owasp,
					QoD:         qod,
					Asset:       lastAsset,
					Evidence:    lastEv,
					Description: rule.Description,
					Remediation: rule.Remediation,
				})
			}
		}
	}
	if req.ResolveDetectedCpes && len(rep.DetectedFacts["cpe/detected"]) > 0 {
		flatKB := map[string]string{
			"cpe/detected": strings.Join(rep.DetectedFacts["cpe/detected"], "\n"),
			"cpe/origin":   baseOrigin,
		}
		if lscVerified {
			flatKB["lsc/verified"] = "true"
		}
		cpeRep := resolveCpeAdvisoriesBTreeInternalGo(
			req.IntelDbPath, hostClean, nil, nil, flatKB, req.ProxyURL, req.OutOfScope, tMs, false,
		)
		rep.CpeVulnerabilities = cpeRep.Vulnerabilities
	}
	rep.OK = true
	return rep
}

func RunNvtV3DagFromBytesGo(raw []byte) (NvtV3DagReportGo, error) {
	var req NvtV3DagRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return NvtV3DagReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return RunNvtV3DagGo(req), nil
}

func interpolateHostKbFactSafeGo(tmpl string, vars map[string]string) (string, bool) {
	trimmed := strings.TrimSpace(tmpl)
	if trimmed == "" {
		return "", false
	}
	if !strings.Contains(trimmed, "{{") {
		return trimmed, true
	}
	isCpeFact := strings.HasPrefix(strings.ToLower(trimmed), "cpe/detected=")
	var out strings.Builder
	out.Grow(len(trimmed) + 16)
	for i := 0; i < len(trimmed); {
		if trimmed[i] == '{' && i+1 < len(trimmed) && trimmed[i+1] == '{' {
			end := strings.Index(trimmed[i+2:], "}}")
			if end < 0 {
				return "", false
			}
			key := strings.TrimSpace(trimmed[i+2 : i+2+end])
			val, ok := vars[key]
			val = strings.TrimSpace(val)
			if key == "" || !ok || val == "" {
				return "", false
			}
			if isCpeFact {
				val = strings.TrimPrefix(strings.TrimPrefix(val, "v"), "V")
				if !isSafeApplianceVersionRunesGo(val) {
					return "", false
				}
			} else if strings.ContainsAny(val, ",;\r\n\x00") {
				return "", false
			}
			out.WriteString(val)
			i += 2 + end + 2
			continue
		}
		out.WriteByte(trimmed[i])
		i++
	}
	return out.String(), true
}

func buildNvtV3KahnWavesGo(rules []NvtV3RuleGo) [][]string {
	if len(rules) == 0 {
		return nil
	}
	idSet := make(map[string]bool, len(rules))
	factProducer := make(map[string][]string)
	addProducer := func(fk, rid string) {
		if fk == "" {
			return
		}
		for _, ex := range factProducer[fk] {
			if ex == rid {
				return
			}
		}
		factProducer[fk] = append(factProducer[fk], rid)
	}
	for i := range rules {
		rid := strings.TrimSpace(rules[i].ID)
		if rid == "" || idSet[rid] {
			continue
		}
		idSet[rid] = true
		for _, sk := range rules[i].SetsKB {
			s := strings.ToLower(strings.TrimSpace(sk))
			if s == "" || strings.HasPrefix(s, "cpe/detected=") {
				continue
			}
			if eq := strings.IndexByte(s, '='); eq > 0 {
				bareKey := strings.TrimSpace(s[:eq])
				if bareKey != "" && !strings.Contains(bareKey, "{{") {
					addProducer(bareKey, rid)
				}
				if !strings.Contains(s, "{{") {
					addProducer(s, rid)
				}
			} else if !strings.Contains(s, "{{") {
				addProducer(s, rid)
			}
		}
	}
	adj := make(map[string]map[string]bool, len(idSet))
	inDeg := make(map[string]int, len(idSet))
	for rid := range idSet {
		adj[rid] = make(map[string]bool)
		inDeg[rid] = 0
	}
	addEdge := func(u, v string) {
		if u == "" || v == "" || u == v || !idSet[u] || !idSet[v] {
			return
		}
		if !adj[u][v] {
			adj[u][v] = true
			inDeg[v]++
		}
	}
	for i := range rules {
		rid := strings.TrimSpace(rules[i].ID)
		if !idSet[rid] {
			continue
		}
		for _, dep := range rules[i].DependsOn {
			depClean := strings.TrimSpace(dep)
			if depClean == "" {
				continue
			}
			if !idSet[depClean] {
				// Unresolvable explicit dependency: mark unreachable cleanly.
				inDeg[rid] += 1 << 20
				continue
			}
			addEdge(depClean, rid)
		}
		addKbReqEdges := func(reqs []string) {
			for _, rk := range reqs {
				s := strings.ToLower(strings.TrimSpace(rk))
				if s == "" || strings.HasPrefix(s, "cpe/detected=") || strings.Contains(s, "{{") {
					continue
				}
				for _, prod := range factProducer[s] {
					addEdge(prod, rid)
				}
			}
		}
		addKbReqEdges(rules[i].RequireKB)
		addKbReqEdges(rules[i].RequireAnyKB)
	}
	var curWave []string
	for rid, deg := range inDeg {
		if deg == 0 {
			curWave = append(curWave, rid)
		}
	}
	sort.Strings(curWave)
	var waves [][]string
	for len(curWave) > 0 {
		waves = append(waves, curWave)
		var nextWave []string
		for _, u := range curWave {
			var outs []string
			for v := range adj[u] {
				outs = append(outs, v)
			}
			sort.Strings(outs)
			for _, v := range outs {
				inDeg[v]--
				if inDeg[v] == 0 {
					nextWave = append(nextWave, v)
				}
			}
		}
		sort.Strings(nextWave)
		curWave = nextWave
	}
	return waves
}

func RunNvtV3DagFromFileGo(path string) (NvtV3DagReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return NvtV3DagReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return RunNvtV3DagFromBytesGo(raw)
}
