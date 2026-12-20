// DEADHAND Pure-Go Defensive MIT YAML Template Transpiler & 5-Persona Decoy Verifier (ABI=1000)
// SPDX-License-Identifier: MIT
// Compiles read-only, non-destructive MIT-licensed HTTP posture/CVE templates into
// HostKB-gated DEADHAND YamlPluginRule JSON records after verifying 0% false positives
// against 5 adversarial Soft-200 SPA/WAF/SSO/JSON/Nginx decoy personas.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type DefensiveMitCompileRequestGo struct {
	TemplatesRoot string `json:"templates_root,omitempty"`
	OutputJsonl   string `json:"output_jsonl"`
	MaxRules      int    `json:"max_rules,omitempty"`
}

type CompiledDefensiveMitRecordGo struct {
	RuleID      string         `json:"rule_id"`
	TechGate    string         `json:"tech_gate"`
	Severity    string         `json:"severity"`
	CVSS        float64        `json:"cvss"`
	CWE         string         `json:"cwe"`
	Method      string         `json:"method"`
	Path        string         `json:"path"`
	Rule        YamlPluginRule `json:"rule"`
	SpdxLicense string         `json:"spdx_license"`
}

type DefensiveMitCompileReportGo struct {
	ABI                int            `json:"abi"`
	OK                 bool           `json:"ok"`
	TemplatesScanned   int            `json:"templates_scanned"`
	CompiledVerified   int            `json:"compiled_verified"`
	RejectedNonRead    int            `json:"rejected_non_readonly"`
	RejectedInfoNoise  int            `json:"rejected_info_noise"`
	RejectedWeakMatch  int            `json:"rejected_weak_matcher"`
	RejectedDecoyFP    int            `json:"rejected_decoy_fp"`
	TechGatedCount     int            `json:"tech_gated_count"`
	SeverityBreakdown  map[string]int `json:"severity_breakdown"`
	OutputJsonl        string         `json:"output_jsonl"`
	Sha256Hex          string         `json:"sha256_hex"`
	Error              string         `json:"error,omitempty"`
}

type rawMitMatcherBlockGo struct {
	mType     string
	part      string
	condition string
	negative  bool
	words     []string
	regexes   []string
	statuses  []int
	dsl       []string
}

var knownMitTechStacksGo = []string{
	"wordpress", "joomla", "drupal", "magento", "prestashop", "opencart", "shopify",
	"grafana", "gitlab", "jenkins", "jira", "confluence", "bitbucket", "bamboo", "crowd",
	"sonarqube", "harbor", "keycloak", "metabase", "superset", "airflow", "argocd",
	"kibana", "elasticsearch", "logstash", "prometheus", "alertmanager", "thanos",
	"consul", "vault", "nomad", "portainer", "rancher", "traefik", "kong", "apisix",
	"envoy", "caddy", "haproxy", "varnish", "nginx", "apache", "tomcat", "jetty",
	"weblogic", "websphere", "jboss", "wildfly", "glassfish", "spring", "actuator",
	"laravel", "symfony", "yii", "cakephp", "codeigniter", "django", "flask", "fastapi",
	"rails", "nextjs", "nuxt", "strapi", "directus", "ghost", "medusa", "pocketbase",
	"supabase", "hasura", "apollo", "graphql", "swagger", "openapi",
	"fortios", "fortigate", "panos", "globalprotect", "citrix", "netscaler", "ivanti",
	"SonicWall", "juniper", "cisco", "mikrotik", "pfsense", "opnsense", "ubiquiti",
	"zimbra", "roundcube", "postfix", "exim", "exchange", "sharepoint",
	"nextcloud", "owncloud", "seafile", "minio", "ceph", "nexus", "artifactory",
	"zabbix", "nagios", "icinga", "cacti", "librenms", "checkmk", "netdata",
	"phpmyadmin", "adminer", "pgadmin", "redis", "mongodb", "couchdb", "clickhouse",
	"kafka", "rabbitmq", "activemq", "RocketMQ", "emqx", "vernemq",
	"moodle", "canvas", "vcenter", "esxi", "proxmox", "synology", "qnap", "truenas",
	"teamcity", "gitea", "gogs", "forgejo", "drone", "argo", "tekton", "spinnaker",
	"ollama", "vllm", "litellm", "mlflow", "kubeflow", "ray", "gradio", "streamlit",
	"qdrant", "chromadb", "weaviate", "milvus", "openwebui", "dify", "langflow", "n8n",
}

var (
	reDslStatusEqGo    = regexp.MustCompile(`status_code\s*==\s*(\d{3})`)
	reDslLenGtGo       = regexp.MustCompile(`(?:len\(body\)|content_length)\s*>=?\s*(\d+)`)
	reDslQuotedTokenGo = regexp.MustCompile(`"([^"\\]{2,160})"|'([^'\\]{2,160})'`)
)

func resolveDefaultMitTemplatesRootGo(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	if envDir := strings.TrimSpace(os.Getenv("DEADHAND_MIT_TEMPLATES_DIR")); envDir != "" {
		return envDir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candRoot := filepath.Join(home, "nuclei-templates")
		if fi, sErr := os.Stat(candRoot); sErr == nil && fi.IsDir() {
			return candRoot
		}
	}
	return ""
}

func isStrictlySafeReadonlyPathGo(rawPath string) (string, bool) {
	p := strings.TrimSpace(rawPath)
	p = strings.Trim(p, "\"'")
	switch {
	case strings.HasPrefix(p, "{{BaseURL}}"):
		p = strings.TrimPrefix(p, "{{BaseURL}}")
	case strings.HasPrefix(p, "{{RootURL}}"):
		p = strings.TrimPrefix(p, "{{RootURL}}")
	default:
		return "", false
	}
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || len(p) > 220 {
		return "", false
	}
	// Forbid any dynamic template variables, traversal, or active injection syntax in URL path.
	if strings.Contains(p, "{{") || strings.Contains(p, "}}") || strings.Contains(p, "..") {
		return "", false
	}
	if strings.ContainsAny(p, " \t\r\n\x00;|`$<>\\\"'") {
		return "", false
	}
	low := strings.ToLower(p)
	disallowedSub := []string{
		"%2e%2e", "%252e", "%00", "%0a", "%0d", "interactsh", "oast.",
		"etc/passwd", "etc/shadow", "win.ini", "boot.ini", "proc/self",
		"union+", "select+", "sleep(", "waitfor", "benchmark(",
		"cmd=", "exec=", "powersh", "jndi:", "ldap:", "rmi:",
	}
	for _, bad := range disallowedSub {
		if strings.Contains(low, bad) {
			return "", false
		}
	}
	return p, true
}

func unquoteYamlScalarGo(s string) string {
	t := strings.TrimSpace(s)
	if len(t) >= 2 {
		if (t[0] == '\'' && t[len(t)-1] == '\'') || (t[0] == '"' && t[len(t)-1] == '"') {
			inner := t[1 : len(t)-1]
			if t[0] == '\'' {
				return strings.ReplaceAll(inner, "''", "'")
			}
			inner = strings.ReplaceAll(inner, `\"`, `"`)
			inner = strings.ReplaceAll(inner, `\\`, `\`)
			return inner
		}
	}
	return t
}

func leadingSpacesGo(s string) int {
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

func inferMitTechGateGo(id, title, tagsCSV string) (string, []string) {
	hay := " " + strings.ToLower(id+" "+title+" "+strings.ReplaceAll(tagsCSV, ",", " ")) + " "
	var matched []string
	seen := make(map[string]struct{}, 4)
	for _, tk := range knownMitTechStacksGo {
		lowT := strings.ToLower(tk)
		if strings.Contains(hay, " "+lowT+" ") || strings.Contains(hay, "-"+lowT+"-") ||
			strings.HasPrefix(strings.ToLower(id), lowT+"-") {
			if _, ok := seen[lowT]; !ok {
				seen[lowT] = struct{}{}
				matched = append(matched, lowT)
				if len(matched) >= 3 {
					break
				}
			}
		}
	}
	if len(matched) == 0 {
		return "*", nil
	}
	return matched[0], matched
}

type decoyPersonaSpecGo struct {
	name        string
	contentType string
	headers     map[string]string
	body        string
}

func build5Soft200DecoyPersonasGo() []decoyPersonaSpecGo {
	return []decoyPersonaSpecGo{
		{
			name:        "spa_catchall",
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Server": "Vercel", "Cache-Control": "no-cache"},
			body: "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"/>" +
				"<title>Enterprise Cloud Workspace</title></head><body><div id=\"root\"></div>" +
				"<div id=\"app\">Loading application...</div>" +
				"<script type=\"module\" src=\"/assets/index-9c8a71b.js\"></script></body></html>",
		},
		{
			name:        "waf_interstitial",
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Server": "cloudflare", "CF-RAY": "891a2b3c4d5e-FRA"},
			body: "<!doctype html><html><head><title>Attention Required! | Cloudflare</title></head>" +
				"<body><h1>Verify you are human</h1><p>Checking your browser before accessing the application.</p></body></html>",
		},
		{
			name:        "sso_login_wall",
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Server": "Microsoft-IIS/10.0", "X-Frame-Options": "DENY"},
			body: "<!doctype html><html><head><title>Sign In - Corporate Single Sign-On</title></head>" +
				"<body><form method=\"post\" action=\"/oauth2/v1/authorize\">" +
				"<input type=\"text\" name=\"username\"/><input type=\"password\" name=\"password\"/>" +
				"<button type=\"submit\">Sign In</button></form></body></html>",
		},
		{
			name:        "json_soft404",
			contentType: "application/json; charset=utf-8",
			headers:     map[string]string{"Server": "envoy", "X-Request-Id": "req-00112233"},
			body:        `{"ok":false,"success":false,"status":404,"code":"NOT_FOUND","error":"Requested resource or route was not found","data":null}`,
		},
		{
			name:        "nginx_default_welcome",
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Server": "nginx/1.24.0"},
			body: "<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head><body>" +
				"<h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed and working.</p></body></html>",
		},
	}
}

func triggersAnySoft200DecoyGo(rule *YamlPluginRule, personas []decoyPersonaSpecGo) bool {
	for _, p := range personas {
		hdr := make(http.Header, 4)
		hdr.Set("Content-Type", p.contentType)
		for hk, hv := range p.headers {
			hdr.Set(hk, hv)
		}
		if evalRuleOnClusteredRespGo(rule, 200, hdr, p.body, baselineProfileGo{}) {
			return true
		}
	}
	return false
}

func parseAndCompileMitYamlRecordsGo(rawText string, personas []decoyPersonaSpecGo) ([]CompiledDefensiveMitRecordGo, string) {
	lowFull := strings.ToLower(rawText)
	if strings.Contains(lowFull, "interactsh") ||
		strings.Contains(lowFull, "fuzzing:") || strings.Contains(lowFull, "\nheadless:") ||
		strings.Contains(lowFull, "\ncode:") || strings.Contains(lowFull, "\njavascript:") {
		return nil, "non_readonly"
	}

	lines := strings.Split(strings.ReplaceAll(rawText, "\r\n", "\n"), "\n")
	var id, name, severity, cwe, tags string
	cvss := 0.0
	inInfo := false
	inClass := false
	inHttp := false
	inPaths := false
	inPayloads := false
	inPayloadPaths := false
	var payloadPaths []string
	inRawList := false
	inRawScalar := false
	rawScalarIndent := 0
	var curRawLines []string
	var rawBlocks []string
	inHeaders := false
	inMatchers := false
	reqCount := 0
	reqIndent := -1
	propIndent := -1
	matcherItemIndent := -1
	method := "GET"
	var paths []string
	headers := make(map[string]string)
	matchersCond := "and"
	var matchers []rawMitMatcherBlockGo
	curMatcherIdx := -1
	curListField := ""
	listIndent := 0

	flushRawBlock := func() {
		if len(curRawLines) > 0 {
			rawBlocks = append(rawBlocks, strings.Join(curRawLines, "\n"))
			curRawLines = nil
		}
	}

	for _, rawLn := range lines {
		trimmed := strings.TrimSpace(rawLn)
		if inRawScalar {
			ind := leadingSpacesGo(rawLn)
			if trimmed == "" {
				curRawLines = append(curRawLines, "")
				continue
			}
			if ind >= rawScalarIndent {
				curRawLines = append(curRawLines, strings.TrimRight(rawLn[rawScalarIndent:], "\r"))
				continue
			}
			inRawScalar = false
			flushRawBlock()
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpacesGo(rawLn)
		cleanLn := stripInlineYamlComment(rawLn)
		cleanTrim := strings.TrimSpace(cleanLn)
		if cleanTrim == "" {
			continue
		}

		if indent == 0 && !strings.HasPrefix(cleanTrim, "- ") {
			inInfo, inClass, inHttp, inPaths, inRawList, inHeaders, inMatchers = false, false, false, false, false, false, false
			curListField = ""
			if k, v, ok := splitYamlKeyValue(cleanTrim); ok {
				switch strings.ToLower(k) {
				case "id":
					id = unquoteYamlScalarGo(v)
				case "info":
					inInfo = true
				case "http", "requests":
					inHttp = true
				}
			}
			continue
		}

		if inInfo {
			if indent == 2 {
				inClass = false
				if k, v, ok := splitYamlKeyValue(cleanTrim); ok {
					switch strings.ToLower(k) {
					case "name":
						name = unquoteYamlScalarGo(v)
					case "severity":
						severity = strings.ToLower(unquoteYamlScalarGo(v))
					case "tags":
						tags = unquoteYamlScalarGo(v)
					case "classification":
						inClass = true
					}
				}
			} else if inClass && indent >= 4 {
				if k, v, ok := splitYamlKeyValue(cleanTrim); ok {
					switch strings.ToLower(k) {
					case "cvss-score":
						if f, err := strconv.ParseFloat(unquoteYamlScalarGo(v), 64); err == nil && f > 0 {
							cvss = f
						}
					case "cwe-id":
						rawC := strings.ToUpper(unquoteYamlScalarGo(v))
						rawC = strings.Trim(rawC, "[]\"' ")
						if idx := strings.Index(rawC, ","); idx > 0 {
							rawC = strings.TrimSpace(rawC[:idx])
						}
						if strings.HasPrefix(rawC, "CWE-") {
							cwe = rawC
						}
					}
				}
			}
			continue
		}

		if !inHttp {
			continue
		}

		if (reqIndent < 0 && indent <= 2 && strings.HasPrefix(cleanTrim, "- ")) ||
			(reqIndent >= 0 && indent == reqIndent && strings.HasPrefix(cleanTrim, "- ")) {
			if reqIndent < 0 {
				reqIndent = indent
				propIndent = indent + 2
			}
			reqCount++
			if reqCount > 1 {
				break
			}
			inPaths, inRawList, inHeaders, inMatchers = false, false, false, false
			curListField = ""
			rest := strings.TrimSpace(cleanTrim[2:])
			if k, v, ok := splitYamlKeyValue(rest); ok {
				switch strings.ToLower(k) {
				case "raw":
					inRawList = true
				case "method":
					method = strings.ToUpper(unquoteYamlScalarGo(v))
				case "path":
					inPaths = true
				}
			}
			continue
		}
		if reqCount > 1 {
			break
		}

		if propIndent >= 0 && indent == propIndent && !strings.HasPrefix(cleanTrim, "- ") {
			inPaths, inPayloads, inPayloadPaths, inRawList, inHeaders, inMatchers = false, false, false, false, false, false
			curListField = ""
			if k, v, ok := splitYamlKeyValue(cleanTrim); ok {
				switch strings.ToLower(k) {
				case "body":
					if strings.TrimSpace(v) != "" {
						return nil, "non_readonly"
					}
				case "raw":
					inRawList = true
				case "method":
					method = strings.ToUpper(unquoteYamlScalarGo(v))
				case "path":
					inPaths = true
				case "payloads":
					inPayloads = true
				case "headers":
					inHeaders = true
				case "matchers-condition":
					mc := strings.ToLower(unquoteYamlScalarGo(v))
					if mc == "or" || mc == "and" {
						matchersCond = mc
					}
				case "matchers":
					inMatchers = true
					matcherItemIndent = -1
				}
			}
			continue
		}

		if inPayloads && indent > propIndent {
			if !strings.HasPrefix(cleanTrim, "- ") {
				if pk, _, ok := splitYamlKeyValue(cleanTrim); ok {
					inPayloadPaths = strings.EqualFold(strings.TrimSpace(pk), "path") || strings.EqualFold(strings.TrimSpace(pk), "paths")
				}
			} else if inPayloadPaths {
				pv := unquoteYamlScalarGo(cleanTrim[2:])
				if strings.HasPrefix(pv, "/") && len(payloadPaths) < 5 {
					payloadPaths = append(payloadPaths, pv)
				}
			}
			continue
		}

		if inRawList && strings.HasPrefix(cleanTrim, "- ") {
			rest := strings.TrimSpace(cleanTrim[2:])
			if rest == "|" || rest == "|-" || rest == "|+" || rest == ">" || rest == ">-" {
				inRawScalar = true
				rawScalarIndent = indent + 2
				curRawLines = nil
			} else if rest != "" {
				rawBlocks = append(rawBlocks, unquoteYamlScalarGo(rest))
			}
			continue
		}
		if inPaths && strings.HasPrefix(cleanTrim, "- ") {
			paths = append(paths, unquoteYamlScalarGo(cleanTrim[2:]))
			continue
		}
		if inHeaders && indent > propIndent {
			if hk, hv, ok := splitYamlKeyValue(cleanTrim); ok {
				hVal := unquoteYamlScalarGo(hv)
				if strings.EqualFold(strings.TrimSpace(hk), "host") {
					continue
				}
				if strings.Contains(hVal, "{{") || strings.ContainsAny(hVal, "\r\n\x00") {
					return nil, "non_readonly"
				}
				headers[strings.TrimSpace(hk)] = hVal
			}
			continue
		}
		if inMatchers {
			if (matcherItemIndent < 0 && indent > propIndent && strings.HasPrefix(cleanTrim, "- ")) ||
				(matcherItemIndent >= 0 && indent == matcherItemIndent && strings.HasPrefix(cleanTrim, "- ")) {
				if matcherItemIndent < 0 {
					matcherItemIndent = indent
				}
				matchers = append(matchers, rawMitMatcherBlockGo{part: "body", condition: "or"})
				curMatcherIdx = len(matchers) - 1
				curListField = ""
				rest := strings.TrimSpace(cleanTrim[2:])
				if k, v, ok := splitYamlKeyValue(rest); ok {
					applyMitMatcherPropGo(&matchers[curMatcherIdx], k, v, &curListField, indent)
					listIndent = indent + 2
				}
				continue
			}
			if curMatcherIdx >= 0 {
				if curListField != "" && indent >= listIndent && strings.HasPrefix(cleanTrim, "- ") {
					itemVal := unquoteYamlScalarGo(cleanTrim[2:])
					switch curListField {
					case "words":
						if itemVal != "" {
							matchers[curMatcherIdx].words = append(matchers[curMatcherIdx].words, itemVal)
						}
					case "regex":
						if itemVal != "" {
							matchers[curMatcherIdx].regexes = append(matchers[curMatcherIdx].regexes, itemVal)
						}
					case "status":
						if st, err := strconv.Atoi(itemVal); err == nil && st >= 100 && st <= 599 {
							matchers[curMatcherIdx].statuses = append(matchers[curMatcherIdx].statuses, st)
						}
					case "dsl":
						if itemVal != "" {
							matchers[curMatcherIdx].dsl = append(matchers[curMatcherIdx].dsl, itemVal)
						}
					}
					continue
				}
				if matcherItemIndent >= 0 && indent == matcherItemIndent+2 && !strings.HasPrefix(cleanTrim, "- ") {
					curListField = ""
					if k, v, ok := splitYamlKeyValue(cleanTrim); ok {
						applyMitMatcherPropGo(&matchers[curMatcherIdx], k, v, &curListField, indent)
						listIndent = indent + 2
					}
				}
			}
		}
	}
	if inRawScalar {
		flushRawBlock()
	}

	if id == "" || name == "" {
		return nil, "weak_matcher"
	}
	switch severity {
	case "info", "unknown", "":
		return nil, "info_noise"
	case "low", "medium", "high", "critical":
	default:
		return nil, "info_noise"
	}

	// Extract safe GET/HEAD paths from `raw:` HTTP request blocks when present.
	for _, rb := range rawBlocks {
		rLines := strings.Split(strings.TrimSpace(rb), "\n")
		if len(rLines) == 0 {
			continue
		}
		first := strings.Fields(strings.TrimSpace(rLines[0]))
		if len(first) < 2 {
			return nil, "non_readonly"
		}
		rm := strings.ToUpper(first[0])
		if rm != "GET" && rm != "HEAD" {
			return nil, "non_readonly"
		}
		method = rm
		rawUri := first[1]
		if !strings.HasPrefix(rawUri, "/") {
			return nil, "non_readonly"
		}
		sawBlank := false
		for _, hLn := range rLines[1:] {
			ht := strings.TrimSpace(hLn)
			if ht == "" {
				sawBlank = true
				continue
			}
			if sawBlank {
				// Non-empty body inside raw request -> reject as non-readonly.
				return nil, "non_readonly"
			}
			if idx := strings.IndexByte(ht, ':'); idx > 0 {
				hk := strings.TrimSpace(ht[:idx])
				hv := strings.TrimSpace(ht[idx+1:])
				if strings.EqualFold(hk, "host") || strings.EqualFold(hk, "connection") || strings.EqualFold(hk, "user-agent") {
					continue
				}
				if strings.Contains(hv, "{{") || strings.ContainsAny(hv, "\r\n\x00") {
					return nil, "non_readonly"
				}
				headers[hk] = hv
			}
		}
		paths = append(paths, "{{BaseURL}}"+rawUri)
	}

	if method != "GET" && method != "HEAD" {
		return nil, "non_readonly"
	}
	if len(payloadPaths) > 0 {
		var expanded []string
		for _, cp := range paths {
			if strings.Contains(cp, "{{path}}") {
				for _, pp := range payloadPaths {
					expanded = append(expanded, strings.ReplaceAll(cp, "{{path}}", pp))
				}
			} else if strings.Contains(cp, "{{paths}}") {
				for _, pp := range payloadPaths {
					expanded = append(expanded, strings.ReplaceAll(cp, "{{paths}}", pp))
				}
			} else {
				expanded = append(expanded, cp)
			}
		}
		paths = expanded
	}
	var safePaths []string
	seenPath := make(map[string]struct{}, 6)
	for _, candP := range paths {
		if cleanP, ok := isStrictlySafeReadonlyPathGo(candP); ok {
			if _, dup := seenPath[cleanP]; !dup {
				seenPath[cleanP] = struct{}{}
				safePaths = append(safePaths, cleanP)
				if len(safePaths) >= 5 {
					break
				}
			}
		}
	}
	if len(safePaths) == 0 || len(matchers) == 0 {
		return nil, "non_readonly"
	}

	sevTitle := strings.ToUpper(severity[:1]) + severity[1:]
	if cvss <= 0 {
		switch severity {
		case "critical":
			cvss = 9.3
		case "high":
			cvss = 7.8
		case "medium":
			cvss = 5.4
		default:
			cvss = 3.7
		}
	}
	if cwe == "" {
		if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
			cwe = "CWE-1104"
		} else {
			cwe = "CWE-200"
		}
	}

	baseRule := YamlPluginRule{
		ID:                "MIT-" + strings.ToUpper(id),
		Title:             cleanTsvFieldGo(name, 160),
		Category:          "Defensive Posture & CVE Verification",
		Severity:          sevTitle,
		CVSS:              cvss,
		CWE:               cwe,
		QoD:               "90",
		Method:            method,
		Path:              safePaths[0],
		Status:            200,
		MinBytes:          24,
		Headers:           headers,
		MatchersCondition: matchersCond,
		Remediation:       fmt.Sprintf("Restrict unauthenticated exposure or apply vendor security patch for %s (%s).", cleanTsvFieldGo(name, 96), id),
	}
	if len(baseRule.Headers) == 0 {
		baseRule.Headers = nil
	}

	hasStrongEvidence := false
	usedBodyMatchAny := false

	for _, mb := range matchers {
		partLow := strings.ToLower(strings.TrimSpace(mb.part))
		isHdr := strings.Contains(partLow, "header")
		switch mb.mType {
		case "status":
			if mb.negative {
				baseRule.NegativeStatus = append(baseRule.NegativeStatus, mb.statuses...)
			} else if len(mb.statuses) > 0 {
				baseRule.Status = mb.statuses[0]
			}
		case "word":
			if len(mb.words) == 0 {
				continue
			}
			if mb.negative {
				if isHdr {
					baseRule.NegativeHeaderAny = append(baseRule.NegativeHeaderAny, mb.words...)
				} else {
					baseRule.NegativeWords = append(baseRule.NegativeWords, mb.words...)
				}
				continue
			}
			if isHdr {
				for _, w := range mb.words {
					wt := strings.TrimSpace(w)
					if strings.EqualFold(wt, "text/html") || strings.EqualFold(wt, "application/json") ||
						strings.EqualFold(wt, "text/plain") || strings.EqualFold(wt, "application/xml") {
						baseRule.ContentTypeAny = append(baseRule.ContentTypeAny, wt)
					} else {
						baseRule.HeaderMatchAny = append(baseRule.HeaderMatchAny, w)
						if len(wt) >= 6 {
							hasStrongEvidence = true
						}
					}
				}
			} else if strings.EqualFold(mb.condition, "and") {
				baseRule.MatchAll = append(baseRule.MatchAll, mb.words...)
				totalLen := 0
				for _, w := range mb.words {
					totalLen += len(strings.TrimSpace(w))
				}
				if (len(mb.words) >= 2 && totalLen >= 8) || totalLen >= 10 {
					hasStrongEvidence = true
				}
			} else {
				validOr := true
				for _, w := range mb.words {
					if len(strings.TrimSpace(w)) < 6 {
						validOr = false
					}
				}
				if !usedBodyMatchAny {
					baseRule.MatchAny = append(baseRule.MatchAny, mb.words...)
					usedBodyMatchAny = true
				} else if strings.EqualFold(matchersCond, "and") {
					var alts []string
					for _, w := range mb.words {
						alts = append(alts, regexp.QuoteMeta(w))
					}
					if len(alts) > 0 {
						baseRule.MatchRegex = append(baseRule.MatchRegex, "(?i)(?:"+strings.Join(alts, "|")+")")
					}
				} else {
					baseRule.MatchAny = append(baseRule.MatchAny, mb.words...)
				}
				if validOr {
					hasStrongEvidence = true
				}
			}
		case "regex":
			if len(mb.regexes) == 0 {
				continue
			}
			for _, rxStr := range mb.regexes {
				if _, err := regexp.Compile(rxStr); err != nil {
					return nil, "weak_matcher"
				}
				if mb.negative {
					baseRule.NegativeRegex = append(baseRule.NegativeRegex, rxStr)
				} else {
					baseRule.MatchRegex = append(baseRule.MatchRegex, rxStr)
					if len(strings.TrimSpace(rxStr)) >= 8 {
						hasStrongEvidence = true
					}
				}
			}
		case "dsl":
			if mb.negative || len(mb.dsl) == 0 {
				return nil, "weak_matcher"
			}
			for _, expr := range mb.dsl {
				exLow := strings.ToLower(strings.TrimSpace(expr))
				if ms := reDslStatusEqGo.FindStringSubmatch(exLow); len(ms) == 2 {
					if st, err := strconv.Atoi(ms[1]); err == nil {
						baseRule.Status = st
					}
					continue
				}
				if ml := reDslLenGtGo.FindStringSubmatch(exLow); len(ml) == 2 {
					if nb, err := strconv.Atoi(ml[1]); err == nil && nb > baseRule.MinBytes && nb <= 65536 {
						baseRule.MinBytes = nb
					}
					continue
				}
				qMatches := reDslQuotedTokenGo.FindAllStringSubmatch(expr, 12)
				var toks []string
				for _, qm := range qMatches {
					val := qm[1]
					if val == "" {
						val = qm[2]
					}
					if val != "" {
						toks = append(toks, val)
					}
				}
				isNegDsl := strings.HasPrefix(exLow, "!")
				normDsl := strings.ReplaceAll(strings.ReplaceAll(exLow, "tolower(", ""), "to_lower(", "")
				normDsl = strings.ReplaceAll(normDsl, "all_headers", "header")
				if strings.Contains(normDsl, "content_type") && len(toks) > 0 && !isNegDsl {
					baseRule.ContentTypeAny = append(baseRule.ContentTypeAny, toks...)
				} else if isNegDsl && strings.Contains(normDsl, "contains") && strings.Contains(normDsl, "body") && len(toks) > 0 {
					baseRule.NegativeWords = append(baseRule.NegativeWords, toks...)
				} else if isNegDsl && strings.Contains(normDsl, "contains") && strings.Contains(normDsl, "header") && len(toks) > 0 {
					baseRule.NegativeHeaderAny = append(baseRule.NegativeHeaderAny, toks...)
				} else if !isNegDsl && strings.Contains(normDsl, "contains_all(") && strings.Contains(normDsl, "body") && !strings.Contains(normDsl, "||") && len(toks) > 0 {
					baseRule.MatchAll = append(baseRule.MatchAll, toks...)
					hasStrongEvidence = true
				} else if !isNegDsl && (strings.Contains(normDsl, "contains_any(") || strings.Contains(normDsl, "||")) && strings.Contains(normDsl, "body") && len(toks) > 0 {
					baseRule.MatchAny = append(baseRule.MatchAny, toks...)
					hasStrongEvidence = true
				} else if !isNegDsl && strings.Contains(normDsl, "contains(") && strings.Contains(normDsl, "body") && len(toks) == 1 && len(toks[0]) >= 5 {
					baseRule.MatchAll = append(baseRule.MatchAll, toks[0])
					hasStrongEvidence = true
				} else if !isNegDsl && strings.Contains(normDsl, "contains(") && strings.Contains(normDsl, "header") && len(toks) == 1 && len(toks[0]) >= 5 {
					baseRule.HeaderMatchAny = append(baseRule.HeaderMatchAny, toks[0])
					hasStrongEvidence = true
				} else if strings.Contains(normDsl, "status_code") {
					continue
				} else {
					return nil, "weak_matcher"
				}
			}
		default:
			return nil, "weak_matcher"
		}
	}

	if !hasStrongEvidence {
		return nil, "weak_matcher"
	}
	if len(baseRule.MatchAll) == 0 && len(baseRule.MatchAny) == 0 && len(baseRule.MatchRegex) == 0 && len(baseRule.HeaderMatchAny) == 0 {
		return nil, "weak_matcher"
	}
	if strings.EqualFold(baseRule.MatchersCondition, "or") {
		groupCnt := 0
		if len(baseRule.HeaderMatchAny) > 0 {
			groupCnt++
		}
		if len(baseRule.MatchAll) > 0 {
			groupCnt++
		}
		if len(baseRule.MatchAny) > 0 {
			groupCnt++
		}
		if len(baseRule.MatchRegex) > 0 {
			groupCnt++
		}
		if groupCnt <= 1 {
			baseRule.MatchersCondition = "and"
		}
	}

	for _, pat := range baseRule.MatchRegex {
		rx, err := regexp.Compile(pat)
		if err != nil {
			return nil, "weak_matcher"
		}
		lit, _ := rx.LiteralPrefix()
		baseRule.compiledRegex = append(baseRule.compiledRegex, rx)
		baseRule.compiledRegexLit = append(baseRule.compiledRegexLit, lit)
	}
	for _, npat := range baseRule.NegativeRegex {
		nrx, err := regexp.Compile(npat)
		if err != nil {
			return nil, "weak_matcher"
		}
		nlit, _ := nrx.LiteralPrefix()
		baseRule.compiledNegRegex = append(baseRule.compiledNegRegex, nrx)
		baseRule.compiledNegLit = append(baseRule.compiledNegLit, nlit)
	}

	if triggersAnySoft200DecoyGo(&baseRule, personas) {
		return nil, "decoy_fp"
	}

	primaryTech, techList := inferMitTechGateGo(id, name, tags)
	if len(techList) > 0 {
		baseRule.TechAny = techList
	}

	var out []CompiledDefensiveMitRecordGo
	for idx, sp := range safePaths {
		rCopy := baseRule
		rCopy.Path = sp
		if idx > 0 {
			rCopy.ID = fmt.Sprintf("%s-P%d", baseRule.ID, idx+1)
		}
		out = append(out, CompiledDefensiveMitRecordGo{
			RuleID:      rCopy.ID,
			TechGate:    primaryTech,
			Severity:    rCopy.Severity,
			CVSS:        rCopy.CVSS,
			CWE:         rCopy.CWE,
			Method:      rCopy.Method,
			Path:        rCopy.Path,
			Rule:        rCopy,
			SpdxLicense: "MIT",
		})
	}
	return out, ""
}

func applyMitMatcherPropGo(mb *rawMitMatcherBlockGo, k, v string, curListField *string, _ int) {
	kl := strings.ToLower(strings.TrimSpace(k))
	val := unquoteYamlScalarGo(v)
	switch kl {
	case "type":
		mb.mType = strings.ToLower(val)
	case "part":
		mb.part = strings.ToLower(val)
	case "condition":
		mb.condition = strings.ToLower(val)
	case "negative":
		mb.negative = strings.EqualFold(val, "true")
	case "words", "regex", "status", "dsl":
		if strings.HasPrefix(strings.TrimSpace(v), "[") && strings.HasSuffix(strings.TrimSpace(v), "]") {
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(v), "["), "]"))
			for _, part := range strings.Split(inner, ",") {
				pv := unquoteYamlScalarGo(part)
				if pv == "" {
					continue
				}
				switch kl {
				case "words":
					mb.words = append(mb.words, pv)
				case "regex":
					mb.regexes = append(mb.regexes, pv)
				case "status":
					if st, err := strconv.Atoi(pv); err == nil {
						mb.statuses = append(mb.statuses, st)
					}
				case "dsl":
					mb.dsl = append(mb.dsl, pv)
				}
			}
		} else {
			*curListField = kl
		}
	}
}

func CompileDefensiveMitTemplatesGo(req DefensiveMitCompileRequestGo) DefensiveMitCompileReportGo {
	rep := DefensiveMitCompileReportGo{
		ABI:               1000,
		SeverityBreakdown: make(map[string]int, 4),
		OutputJsonl:       req.OutputJsonl,
	}
	rootDir := resolveDefaultMitTemplatesRootGo(req.TemplatesRoot)
	if rootDir == "" {
		rep.Error = "mit_templates_root_not_found"
		return rep
	}
	outPath := strings.TrimSpace(req.OutputJsonl)
	if outPath == "" {
		rep.Error = "missing_output_jsonl"
		return rep
	}
	if lfi, lErr := os.Lstat(outPath); lErr == nil && (lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular()) {
		rep.Error = "refusing_non_regular_output"
		return rep
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		rep.Error = err.Error()
		return rep
	}

	var yamlFiles []string
	_ = filepath.WalkDir(rootDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			dn := strings.ToLower(d.Name())
			if dn == ".git" || dn == "headless" || dn == "code" || dn == "javascript" || dn == "dast" || dn == "fuzzing" || dn == "helpers" || dn == "workflows" {
				return filepath.SkipDir
			}
			return nil
		}
		lowN := strings.ToLower(d.Name())
		if strings.HasSuffix(lowN, ".yaml") || strings.HasSuffix(lowN, ".yml") {
			yamlFiles = append(yamlFiles, path)
		}
		return nil
	})
	sort.Strings(yamlFiles)

	maxRules := req.MaxRules
	if maxRules <= 0 {
		maxRules = 12000
	}
	personas := build5Soft200DecoyPersonasGo()
	seenIDs := make(map[string]struct{}, 8192)

	tmpF, tErr := os.CreateTemp(filepath.Dir(outPath), ".deadhand_defensive_mit_*.jsonl.tmp")
	if tErr != nil {
		rep.Error = tErr.Error()
		return rep
	}
	tmpName := tmpF.Name()
	hasher := sha256.New()
	bw := bufio.NewWriterSize(io.MultiWriter(tmpF, hasher), 262144)

	for _, yf := range yamlFiles {
		if rep.CompiledVerified >= maxRules {
			break
		}
		rawBytes, _, rErr := readBoundedRegularFileGo(yf, 256*1024)
		if rErr != nil || len(rawBytes) == 0 {
			continue
		}
		rep.TemplatesScanned++
		recs, reason := parseAndCompileMitYamlRecordsGo(string(rawBytes), personas)
		if len(recs) == 0 {
			switch reason {
			case "non_readonly":
				rep.RejectedNonRead++
			case "info_noise":
				rep.RejectedInfoNoise++
			case "decoy_fp":
				rep.RejectedDecoyFP++
			default:
				rep.RejectedWeakMatch++
			}
			continue
		}
		for _, rec := range recs {
			if rep.CompiledVerified >= maxRules {
				break
			}
			if _, dup := seenIDs[rec.RuleID]; dup {
				continue
			}
			seenIDs[rec.RuleID] = struct{}{}
			rowB, mErr := json.Marshal(rec)
			if mErr != nil {
				continue
			}
			_, _ = bw.Write(rowB)
			_ = bw.WriteByte('\n')
			rep.CompiledVerified++
			rep.SeverityBreakdown[rec.Severity]++
			if rec.TechGate != "*" {
				rep.TechGatedCount++
			}
		}
	}

	if err := bw.Flush(); err != nil {
		_ = tmpF.Close()
		return rep
	}
	_ = tmpF.Sync()
	_ = tmpF.Close()
	_ = os.Chmod(tmpName, 0o644)
	if err := os.Rename(tmpName, outPath); err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Sha256Hex = hex.EncodeToString(hasher.Sum(nil))
	_ = os.WriteFile(outPath+".sha256", []byte(fmt.Sprintf("%s  %s\n", rep.Sha256Hex, filepath.Base(outPath))), 0o644)
	rep.OK = rep.CompiledVerified > 0
	return rep
}

func CompileDefensiveMitTemplatesFromFileGo(path string) (DefensiveMitCompileReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return DefensiveMitCompileReportGo{ABI: 1000, Error: err.Error()}, err
	}
	var req DefensiveMitCompileRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return DefensiveMitCompileReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CompileDefensiveMitTemplatesGo(req), nil
}
