// DEADHAND Native Go Clustered Web-Posture, CMS & AI/LLM Batch Engine (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type WebPostureTargetGo struct {
	URL            string   `json:"url"`
	ApexDomain     string   `json:"apex_domain,omitempty"`
	TechStack      string   `json:"tech_stack,omitempty"`
	Server         string   `json:"server,omitempty"`
	Title          string   `json:"title,omitempty"`
	StatusCode     int      `json:"status_code,omitempty"`
	ContentLength  int      `json:"content_length,omitempty"`
	SkipCms        bool     `json:"skip_cms,omitempty"`
	SkipAiLlm      bool     `json:"skip_ai_llm,omitempty"`
	SkipArchive     bool     `json:"skip_archive,omitempty"`
	SkipApexDns     bool     `json:"skip_apex_dns,omitempty"`
	SkipMulticloud  bool     `json:"skip_multicloud,omitempty"`
	SkipHttpMethods bool     `json:"skip_http_methods,omitempty"`
	Endpoints      []string `json:"endpoints,omitempty"`
	JsURLs         []string `json:"js_urls,omitempty"`
	WasmURLs       []string `json:"wasm_urls,omitempty"`
	CandidateIPs   []string `json:"candidate_ips,omitempty"`
	ScopedPackages []string `json:"scoped_packages,omitempty"`
}

type WebPostureDomainGo struct {
	Domain string `json:"domain"`
	IP     string `json:"ip,omitempty"`
	CNAME  string `json:"cname,omitempty"`
}

type WebPostureShadowPairGo struct {
	MutURL  string `json:"mut_url"`
	OrigURL string `json:"orig_url"`
}

type WebPostureBatchReqGo struct {
	Targets           []WebPostureTargetGo     `json:"targets"`
	Checks            []string                 `json:"checks"`
	ExistingConfirmed []string                 `json:"existing_confirmed,omitempty"`
	Domains           []WebPostureDomainGo     `json:"domains,omitempty"`
	InScopeHosts      []string                 `json:"in_scope_hosts,omitempty"`
	OutOfScope        []string                 `json:"out_of_scope,omitempty"`
	VHostIPMap        map[string]string        `json:"vhost_ip_map,omitempty"`
	AuthHeaders       map[string]string        `json:"auth_headers,omitempty"`
	ProxyURL          string                   `json:"proxy_url,omitempty"`
	JsCacheDir        string                   `json:"js_cache_dir,omitempty"`
	Concurrency       int                      `json:"concurrency,omitempty"`
	TimeoutMs         int                      `json:"timeout_ms,omitempty"`
	ScopedPackages    []string                 `json:"scoped_packages,omitempty"`
	ShadowPairs       []WebPostureShadowPairGo `json:"shadow_pairs,omitempty"`
	WaybackURLs       []string                 `json:"wayback_urls,omitempty"`
	StorageURLs       []string                 `json:"storage_urls,omitempty"`
	CloudProbeURLs    []string                 `json:"cloud_probe_urls,omitempty"`
	PrimaryHost       string                   `json:"primary_host,omitempty"`
	CanonHost         string                   `json:"canon_host,omitempty"`
	BaselineTitle     string                   `json:"baseline_title,omitempty"`
	BaselineHTML      string                   `json:"baseline_html,omitempty"`
	BaselineLen       int                      `json:"baseline_len,omitempty"`
	CandidateIPs      []string                 `json:"candidate_ips,omitempty"`
	IntelDBPath       string                   `json:"intel_db_path,omitempty"`
	HostKB            map[string]string        `json:"host_kb,omitempty"`
}

type WebPostureFindingGo struct {
	Agent       string  `json:"agent"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	Vector      string  `json:"vector"`
	CWE         string  `json:"cwe"`
	OWASP       string  `json:"owasp"`
	Asset       string  `json:"asset"`
	Evidence    string  `json:"evidence"`
	Description string  `json:"description"`
	Remediation string  `json:"remediation"`
	QoD         int     `json:"qod"`
}

type WebPostureTaskLogGo struct {
	Agent   string `json:"agent"`
	Tool    string `json:"tool"`
	Status  string `json:"status"`
	Command string `json:"command"`
	Summary string `json:"summary"`
}

type WebPostureEndpointGo struct {
	URL        string   `json:"url"`
	Method     string   `json:"method,omitempty"`
	Params     []string `json:"params,omitempty"`
	Category   string   `json:"category,omitempty"`
	RiskTags   []string `json:"risk_tags,omitempty"`
	StatusCode int      `json:"status_code,omitempty"`
	Source     string   `json:"source,omitempty"`
}

type WebPostureRecordedURLGo struct {
	RawURL  string `json:"raw_url"`
	BaseURL string `json:"base_url"`
	Source  string `json:"source"`
}

type WebPostureDiscoveredDomainGo struct {
	Domain string `json:"domain"`
	Source string `json:"source"`
}

type WebPostureHostDataGo struct {
	URL                  string            `json:"url"`
	RootStatus           int               `json:"root_status,omitempty"`
	RootHeaders          map[string]string `json:"root_headers,omitempty"`
	TechAdditions        []string          `json:"tech_additions,omitempty"`
	OIDCConfigs          map[string]string `json:"oidc_configs,omitempty"`
	oidcProbed           map[string]bool
	OpenAPISpecs         map[string]string `json:"openapi_specs,omitempty"`
	GraphQLSuggestions   []string          `json:"graphql_suggestions,omitempty"`
	GraphQLPaths         []string          `json:"graphql_paths,omitempty"`
	PreflightHeaders     []string          `json:"preflight_headers,omitempty"`
	PreflightMethods     []string          `json:"preflight_methods,omitempty"`
	SpfLookups           int               `json:"spf_lookups,omitempty"`
	SpfIssues            []string          `json:"spf_issues,omitempty"`
	FaviconFound         bool              `json:"favicon_found,omitempty"`
	FaviconMMH3          int32             `json:"favicon_mmh3,omitempty"`
	FaviconURL           string            `json:"favicon_url,omitempty"`
	FaviconOriginIPs     []string          `json:"favicon_origin_ips,omitempty"`
	MissingSriScripts    []string          `json:"missing_sri_scripts,omitempty"`
	ServerTimingRaw      string            `json:"server_timing_raw,omitempty"`
	ServerTimingServices []string          `json:"server_timing_services,omitempty"`
	HiddenParamsCount    int               `json:"hidden_params_count,omitempty"`
	WsCswshCount         int               `json:"ws_cswsh_count,omitempty"`
	MulticloudHits       int               `json:"multicloud_hits,omitempty"`
	DepConfusionCount    int               `json:"dep_confusion_count,omitempty"`
	BrokenLinksCount     int               `json:"broken_links_count,omitempty"`
	CspIssuesCount       int               `json:"csp_issues_count,omitempty"`
	SemanticRoutesCount  int                         `json:"semantic_routes_count,omitempty"`
	WasmHitsCount        int                         `json:"wasm_hits_count,omitempty"`
	SpaFrameworks        []string                    `json:"spa_frameworks,omitempty"`
	NextActions          []string                    `json:"next_actions,omitempty"`
	SpaRscFindings       int                         `json:"spa_rsc_findings,omitempty"`
	DetectedCPEs         []string                    `json:"detected_cpes,omitempty"`
	CpeAdvisories        []CpeServiceVulnerabilityGo `json:"cpe_advisories,omitempty"`
	ChecksCompleted      []string                    `json:"checks_completed,omitempty"`
}

type WebPostureBatchReportGo struct {
	ABI               int                             `json:"abi"`
	HostsEvaluated    int                             `json:"hosts_evaluated"`
	RequestsSent      int                             `json:"requests_sent"`
	Findings          []WebPostureFindingGo           `json:"findings"`
	TaskLogs          []WebPostureTaskLogGo           `json:"task_logs,omitempty"`
	Endpoints         []WebPostureEndpointGo          `json:"endpoints,omitempty"`
	RecordedURLs      []WebPostureRecordedURLGo       `json:"recorded_urls,omitempty"`
	DiscoveredDomains []WebPostureDiscoveredDomainGo  `json:"discovered_domains,omitempty"`
	HostResults       map[string]WebPostureHostDataGo `json:"host_results,omitempty"`
}

type postureCalProfileGo struct {
	status int
	length int
	sig16  string
	skel   uint64
	jitter int
}

type webPostureBatchEngine struct {
	req               *WebPostureBatchReqGo
	authClient        *http.Client
	unauthClient      *http.Client
	extClient         *http.Client
	dialFn            func(ctx context.Context, network, addr string) (net.Conn, error)
	timeout           time.Duration
	proxyURL          string
	hasProxy          bool
	allowLoopback     bool
	allowPrivate      bool
	explicitHosts     map[string]bool
	inScopeOrigins    map[string]bool
	existingConf      map[string]bool
	intelRd           *sqliteBTreeReaderGo
	intelCache        *compiledSurfaceIntelCacheGo
	emitCpeFindings   bool
	requestsSent      atomic.Int64
	mu                sync.Mutex
	emittedKeys       map[string]bool
	emittedEpKeys     map[string]bool
	emittedRecKeys    map[string]bool
	emittedDomKeys    map[string]bool
	seenFirebaseBrand map[string]bool
	seenMethodOrigins map[string]bool
	seenAiOrigins     map[string]bool
	findings          []WebPostureFindingGo
	taskLogs          []WebPostureTaskLogGo
	endpoints         []WebPostureEndpointGo
	recordedURLs      []WebPostureRecordedURLGo
	discoveredDomains []WebPostureDiscoveredDomainGo
	hostResults       map[string]WebPostureHostDataGo
}

type postureRoundTripperGo struct {
	base           http.RoundTripper
	userAgent      string
	attachAuth     bool
	authHeaders    map[string]string
	proxyURL       string
	inScopeOrigins map[string]bool
	authOrigins    map[string]bool
	explicitHosts  map[string]bool
	inScopeHosts   []string
	outOfScope     []string
	allowLoopback  bool
	allowPrivate   bool
}

func (rt *postureRoundTripperGo) CloseIdleConnections() {
	if rt != nil && rt.base != nil {
		if closer, ok := rt.base.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
}

func isLoopbackHostOrIPGo(h string) bool {
	cl := normalizeHostTokenGo(h)
	if cl == "" {
		return false
	}
	if cl == "localhost" || strings.HasSuffix(cl, ".localhost") {
		return true
	}
	if ip := parseNormalizedIPGo(cl); ip != nil {
		if ip.IsLoopback() {
			return true
		}
		if v4 := unwrapEmbeddedIPv4Go(ip); v4 != nil && v4.IsLoopback() {
			return true
		}
	}
	return false
}

func resolveProxyHostPortGo(rawProxy string) string {
	_, _, hp, ok := parseValidatedProxyUrlGo(rawProxy)
	if !ok {
		return ""
	}
	return hp
}

func buildScopedSafeDialContextGo(
	dialer *net.Dialer,
	rawProxy string,
	inScope []string,
	outScope []string,
	explicitTargetURLs []string,
	vhostRaw map[string]string,
) (func(ctx context.Context, network, addr string) (net.Conn, error), string, bool, bool, bool) {
	px := strings.TrimSpace(rawProxy)
	if px == "" {
		px = getSocketProxyUrlGo()
	}
	hasProxy := px != ""
	proxyHostPort := resolveProxyHostPortGo(px)

	vh := make(map[string]string, len(vhostRaw))
	for k, v := range vhostRaw {
		kl := normalizeHostTokenGo(k)
		vl := normalizeHostTokenGo(v)
		if kl != "" && vl != "" {
			vh[kl] = vl
		}
	}

	explicitHosts := make(map[string]bool, len(explicitTargetURLs))
	allowLoopback := false
	allowPrivate := false
	for _, rawU := range explicitTargetURLs {
		pu, err := url.Parse(strings.TrimSpace(rawU))
		if err != nil || pu == nil {
			continue
		}
		rawH := strings.Trim(strings.TrimSpace(pu.Hostname()), "[]")
		if rawH == "" || strings.HasSuffix(rawH, ".") {
			continue
		}
		nh := normalizeHostTokenGo(rawH)
		if nh != "" {
			explicitHosts[nh] = true
		}
		if len(inScope) == 0 {
			if isLoopbackHostOrIPGo(nh) {
				allowLoopback = true
			}
			if isPrivateRFC1918OrULAGo(nh) || isInternalCorpOrLabHostGo(nh) || isSafeSingleLabelExplicitHostGo(nh) {
				allowPrivate = true
			}
		}
	}
	if len(inScope) > 0 {
		allowLoopback = isLoopbackExplicitlyAllowedReconGo(inScope)
		allowPrivate = isPrivateExplicitlyAllowedReconGo(inScope)
	}

	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if hasProxy {
			if proxyHostPort == "" || !sameCanonicalHostPortGo(addr, proxyHostPort) {
				return nil, errors.New("proxy dial mismatch blocked (fail-closed)")
			}
			return dialer.DialContext(ctx, network, addr)
		}
		h, p, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, errors.New("invalid dial target host:port")
		}
		rawH := strings.Trim(strings.TrimSpace(h), "[]")
		hl := normalizeHostTokenGo(rawH)
		if hl == "" {
			return nil, errors.New("empty dial host")
		}
		if isCloudMetadataAddrGo(hl) {
			return nil, errors.New("cloud metadata address blocked")
		}
		if strings.HasSuffix(rawH, ".") &&
			(isLoopbackHostOrIPGo(hl) || isPrivateRFC1918OrULAGo(hl) || strings.HasSuffix(hl, ".internal")) {
			return nil, errors.New("trailing-dot internal or loopback host blocked")
		}
		if len(outScope) > 0 || len(inScope) > 0 {
			if !isHostInScopeReconGo(hl, inScope, outScope) {
				return nil, errors.New("dial host out of scope")
			}
		}
		if ip, ok := vh[hl]; ok && ip != "" {
			if isCloudMetadataAddrGo(ip) {
				return nil, errors.New("cloud metadata vhost ip blocked")
			}
			parsedVhIP := parseNormalizedIPGo(ip)
			if parsedVhIP != nil && isSpecialNonRoutableIPGo(parsedVhIP) {
				return nil, errors.New("non-routable vhost ip blocked")
			}
			for _, oos := range outScope {
				if matchScopeRuleReconGo(ip, parsedVhIP, oos) {
					return nil, errors.New("out-of-scope vhost ip blocked")
				}
			}
			if len(inScope) == 0 && len(explicitHosts) > 0 && !explicitHosts[hl] && !allowLoopback && isLoopbackHostOrIPGo(ip) {
				return nil, errors.New("unscoped vhost loopback ip blocked")
			}
			if isPrivateRFC1918OrULAGo(ip) && !isPrivateAllowedForDialHostGo(hl, ip, inScope, outScope, explicitHosts) {
				return nil, errors.New("vhost private rfc1918 ip not allowed for host")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, p))
		}
		if !allowLoopback && isLoopbackHostOrIPGo(hl) {
			return nil, errors.New("loopback address blocked")
		}
		if isPrivateRFC1918OrULAGo(hl) && !isPrivateAllowedForDialHostGo(hl, hl, inScope, outScope, explicitHosts) {
			return nil, errors.New("private rfc1918 address blocked")
		}
		if parsedLit := parseNormalizedIPGo(hl); parsedLit != nil {
			if isSpecialNonRoutableIPGo(parsedLit) {
				return nil, errors.New("non-routable address blocked")
			}
		} else {
			ips, rErr := net.DefaultResolver.LookupIPAddr(ctx, hl)
			if rErr != nil || len(ips) == 0 {
				return nil, errors.New("dns resolution failed")
			}
			safeIP := ""
			safeIPv4 := ""
			for _, ipa := range ips {
				ipS := ipa.IP.String()
				if isSpecialNonRoutableIPGo(ipa.IP) || isCloudMetadataAddrGo(ipS) {
					return nil, errors.New("dns rebinding to non-routable or cloud metadata blocked")
				}
				if !allowLoopback && isLoopbackHostOrIPGo(ipS) {
					return nil, errors.New("dns rebinding to loopback blocked")
				}
				if isPrivateRFC1918OrULAGo(ipS) && !isPrivateAllowedForDialHostGo(hl, ipS, inScope, outScope, explicitHosts) {
					return nil, errors.New("dns rebinding to private ip blocked")
				}
				normResolved := parseNormalizedIPGo(ipS)
				if normResolved == nil {
					normResolved = ipa.IP
				}
				for _, oos := range outScope {
					if matchScopeRuleReconGo(ipS, normResolved, oos) || matchScopeRuleWebBfsGo(ipS, normResolved, oos) {
						return nil, errors.New("dns resolution matched out-of-scope ip")
					}
				}
				if v4 := ipa.IP.To4(); v4 != nil {
					if safeIPv4 == "" {
						safeIPv4 = v4.String()
					}
				} else if safeIP == "" {
					safeIP = ipS
				}
			}
			if safeIPv4 != "" {
				safeIP = safeIPv4
			}
			if safeIP != "" {
				return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP, p))
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(hl, p))
	}
	return dialFn, px, hasProxy, allowLoopback, allowPrivate
}

func buildExplicitOriginSetGo(rawURLs []string) map[string]bool {
	out := make(map[string]bool, len(rawURLs))
	for _, rawU := range rawURLs {
		s := strings.TrimSpace(rawU)
		if s == "" {
			continue
		}
		pu, err := url.Parse(s)
		if err != nil || pu == nil || pu.Host == "" {
			cleaned := reAuthzBraceParamGo.ReplaceAllString(s, "1")
			pu, err = url.Parse(cleaned)
			if err != nil || pu == nil || pu.Host == "" {
				continue
			}
		}
		rawH := strings.Trim(strings.TrimSpace(pu.Hostname()), "[]")
		nh := normalizeHostTokenGo(rawH)
		if nh == "" || isCloudMetadataAddrGo(nh) {
			continue
		}
		if strings.HasSuffix(rawH, ".") &&
			(isLoopbackHostOrIPGo(nh) || isPrivateRFC1918OrULAGo(nh) || strings.HasSuffix(nh, ".internal")) {
			continue
		}
		if ok := canonicalOriginKeyGo(pu); ok != "" {
			out[ok] = true
		}
		schLow := strings.ToLower(strings.TrimSpace(pu.Scheme))
		if schLow == "ws" || schLow == "wss" {
			cp := *pu
			if schLow == "ws" {
				cp.Scheme = "http"
			} else {
				cp.Scheme = "https"
			}
			if okHttp := canonicalOriginKeyGo(&cp); okHttp != "" {
				out[okHttp] = true
			}
		}
	}
	return out
}

func isURLAllowedByRunnerScopeGo(
	u *url.URL,
	inScope []string,
	outScope []string,
	explicitOrigins map[string]bool,
	allowLoopback bool,
	allowPrivate bool,
) bool {
	if u == nil || u.Hostname() == "" {
		return false
	}
	schLow := strings.ToLower(strings.TrimSpace(u.Scheme))
	if schLow != "http" && schLow != "https" && schLow != "ws" && schLow != "wss" {
		return false
	}
	rawHost := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	hostClean := normalizeHostTokenGo(rawHost)
	if hostClean == "" {
		return false
	}
	if isCloudMetadataAddrGo(hostClean) {
		return false
	}
	if strings.HasSuffix(rawHost, ".") &&
		(isLoopbackHostOrIPGo(hostClean) || isPrivateRFC1918OrULAGo(hostClean) || strings.HasSuffix(hostClean, ".internal")) {
		return false
	}
	parsedIP := parseNormalizedIPGo(hostClean)
	if parsedIP != nil && isSpecialNonRoutableIPGo(parsedIP) {
		return false
	}
	for _, outR := range outScope {
		if matchScopeRuleReconGo(hostClean, parsedIP, outR) || matchScopeRuleWebBfsGo(hostClean, parsedIP, outR) {
			return false
		}
	}
	if !allowLoopback && isLoopbackHostOrIPGo(hostClean) {
		return false
	}
	if isPrivateRFC1918OrULAGo(hostClean) {
		if len(inScope) > 0 {
			if !isIPExplicitlyInScopeGo(hostClean, inScope, outScope) {
				return false
			}
		} else if !allowPrivate {
			return false
		}
	}
	origKey := canonicalOriginKeyGo(u)
	if schLow == "ws" || schLow == "wss" {
		cp := *u
		if schLow == "ws" {
			cp.Scheme = "http"
		} else {
			cp.Scheme = "https"
		}
		origKey = canonicalOriginKeyGo(&cp)
	}
	if strings.HasSuffix(hostClean, ".internal") && !explicitOrigins[origKey] {
		return false
	}
	if len(inScope) == 0 {
		return origKey != "" && explicitOrigins[origKey]
	}
	for _, inR := range inScope {
		if matchInScopeRuleReconGo(hostClean, parsedIP, inR) {
			return true
		}
	}
	return false
}

func (rt *postureRoundTripperGo) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil {
		return nil, errors.New("nil request")
	}
	rawHost := strings.Trim(strings.TrimSpace(r.URL.Hostname()), "[]")
	host := normalizeHostTokenGo(rawHost)
	if host == "" {
		return nil, errors.New("empty request host")
	}
	if isCloudMetadataAddrGo(host) {
		return nil, errors.New("cloud metadata blocked")
	}
	if litIP := parseNormalizedIPGo(host); litIP != nil && isSpecialNonRoutableIPGo(litIP) {
		return nil, errors.New("non-routable target ip blocked")
	}
	if strings.HasSuffix(rawHost, ".") &&
		(isLoopbackHostOrIPGo(host) || isPrivateRFC1918OrULAGo(host) || strings.HasSuffix(host, ".internal")) {
		return nil, errors.New("trailing-dot internal or loopback target blocked")
	}
	origKey := canonicalOriginKeyGo(r.URL)
	if len(rt.outOfScope) > 0 || len(rt.inScopeHosts) > 0 {
		if !isURLInScopeReconGo(r.URL.String(), rt.inScopeHosts, rt.outOfScope) {
			return nil, errors.New("target url out of scope")
		}
	}
	if len(rt.inScopeHosts) == 0 && !rt.inScopeOrigins[origKey] {
		return nil, errors.New("target origin not in batch scope")
	}
	if strings.HasSuffix(host, ".internal") && !rt.inScopeOrigins[origKey] {
		return nil, errors.New("internal host blocked")
	}
	if !rt.allowLoopback && isLoopbackHostOrIPGo(host) {
		if _, ok := rt.inScopeOrigins[origKey]; !ok || len(rt.inScopeHosts) == 0 {
			return nil, errors.New("loopback target not in scope")
		}
	}
	if isPrivateRFC1918OrULAGo(host) &&
		!isPrivateAllowedForDialHostGo(host, host, rt.inScopeHosts, rt.outOfScope, rt.explicitHosts) {
		return nil, errors.New("private rfc1918 target not in scope")
	}
	clone := r.Clone(r.Context())
	if clone.Header.Get("User-Agent") == "" {
		clone.Header.Set("User-Agent", rt.userAgent)
	}
	cloneOrig := canonicalOriginKeyGo(clone.URL)
	if rt.attachAuth && rt.authOrigins[cloneOrig] {
		for k, v := range rt.authHeaders {
			if k != "" && v != "" && !strings.EqualFold(k, "Proxy-Authorization") && clone.Header.Get(k) == "" {
				clone.Header.Set(k, v)
			}
		}
	} else {
		for hk := range clone.Header {
			if isSensitiveAuthHeaderReconGo(hk) {
				clone.Header.Del(hk)
			}
		}
	}
	return rt.base.RoundTrip(clone)
}

func isPublicRoutableVerifyIPGo(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || isSpecialNonRoutableIPGo(ip) {
		return false
	}
	if ip.To4() == nil {
		if outer16 := ip.To16(); len(outer16) == net.IPv6len {
			if (outer16[0] == 0x20 && outer16[1] == 0x01 && outer16[2] == 0x0d && outer16[3] == 0xb8) ||
				(outer16[0] == 0xfe && (outer16[1]&0xc0) == 0xc0) ||
				(outer16[0] == 0x20 && outer16[1] == 0x01 && outer16[2] == 0x00 && outer16[3] == 0x02 && outer16[4] == 0x00 && outer16[5] == 0x00) ||
				(outer16[0] == 0x20 && outer16[1] == 0x01 && outer16[2] == 0x00 && (outer16[3]&0xf0) == 0x10) ||
				(outer16[0] == 0xfd && outer16[1] == 0x00 && outer16[2] == 0x0e && outer16[3] == 0xc2) {
				return false
			}
		}
	}
	eff := unwrapEmbeddedIPv4OrSelfGo(ip)
	if eff == nil {
		return false
	}
	if v4 := eff.To4(); v4 != nil {
		if v4[0] == 0 || v4[0] >= 224 || (v4[0] == 100 && (v4[1]&0xC0) == 64) ||
			(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
			(v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
			(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
			(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) {
			return false
		}
		if v4.IsLoopback() || v4.IsPrivate() || v4.IsLinkLocalUnicast() ||
			v4.IsLinkLocalMulticast() || v4.IsMulticast() || v4.IsUnspecified() {
			return false
		}
		return !isCloudMetadataAddrGo(v4.String())
	}
	ip16 := eff.To16()
	if ip16 != nil && ((ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8) ||
		(ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b)) {
		return false
	}
	if eff.IsLoopback() || eff.IsPrivate() || eff.IsLinkLocalUnicast() ||
		eff.IsLinkLocalMulticast() || eff.IsMulticast() || eff.IsUnspecified() {
		return false
	}
	ipStr := eff.String()
	return !isPrivateRFC1918OrULAGo(ipStr) && !isLoopbackHostOrIPGo(ipStr) && !isCloudMetadataAddrGo(ipStr)
}

type externalPublicVerifyRoundTripperGo struct {
	base       http.RoundTripper
	outOfScope []string
}

func (rt *externalPublicVerifyRoundTripperGo) CloseIdleConnections() {
	if rt != nil && rt.base != nil {
		if closer, ok := rt.base.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
}

func (rt *externalPublicVerifyRoundTripperGo) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil {
		return nil, errors.New("nil external verify request")
	}
	sch := strings.ToLower(strings.TrimSpace(r.URL.Scheme))
	if sch != "http" && sch != "https" {
		return nil, errors.New("unsupported scheme in external verifier")
	}
	rawHost := strings.Trim(strings.TrimSpace(r.URL.Hostname()), "[]")
	host := normalizeHostTokenGo(rawHost)
	if host == "" || isCloudMetadataAddrGo(host) || isLoopbackHostOrIPGo(host) || isInternalCorpOrLabHostGo(host) {
		return nil, errors.New("internal or metadata host blocked in external verifier")
	}
	if strings.HasSuffix(rawHost, ".") &&
		(isLoopbackHostOrIPGo(host) || isPrivateRFC1918OrULAGo(host) || strings.HasSuffix(host, ".internal")) {
		return nil, errors.New("trailing-dot internal host blocked in external verifier")
	}
	parsedIP := parseNormalizedIPGo(host)
	for _, outR := range rt.outOfScope {
		if matchScopeRuleReconGo(host, parsedIP, outR) || matchScopeRuleWebBfsGo(host, parsedIP, outR) {
			return nil, errors.New("out-of-scope host blocked in external verifier")
		}
	}
	if parsedIP != nil && !isPublicRoutableVerifyIPGo(parsedIP) {
		return nil, errors.New("non-public literal ip blocked in external verifier")
	}
	clone := r.Clone(r.Context())
	if clone.Header.Get("User-Agent") == "" {
		clone.Header.Set("User-Agent", "DEADHAND-Public-Verify/0.1.0")
	}
	for hk := range clone.Header {
		if isSensitiveAuthHeaderReconGo(hk) {
			clone.Header.Del(hk)
		}
	}
	return rt.base.RoundTrip(clone)
}

func newExternalPublicVerifyHttpClientGo(proxyURL string, timeoutMs int, outOfScope []string) (*http.Client, bool) {
	px := strings.TrimSpace(proxyURL)
	if px == "" {
		px = getSocketProxyUrlGo()
	}
	hasProxy := px != ""
	proxyHostPort := resolveProxyHostPortGo(px)
	tMs := timeoutMs
	if tMs < 300 || tMs > 10000 {
		tMs = 3500
	}
	tDur := time.Duration(tMs) * time.Millisecond
	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 4 * time.Second}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     4 * time.Second,
		ForceAttemptHTTP2:   true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if hasProxy {
				if proxyHostPort == "" || !sameCanonicalHostPortGo(addr, proxyHostPort) {
					return nil, errors.New("external verify proxy dial mismatch (fail-closed)")
				}
				return dialer.DialContext(ctx, network, addr)
			}
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, errors.New("invalid external dial addr")
			}
			rawH := strings.Trim(strings.TrimSpace(h), "[]")
			hl := normalizeHostTokenGo(rawH)
			if hl == "" || isCloudMetadataAddrGo(hl) || isLoopbackHostOrIPGo(hl) || isInternalCorpOrLabHostGo(hl) {
				return nil, errors.New("internal or metadata host blocked")
			}
			if litIP := parseNormalizedIPGo(hl); litIP != nil {
				if !isPublicRoutableVerifyIPGo(litIP) {
					return nil, errors.New("non-public ip blocked")
				}
				for _, outR := range outOfScope {
					if matchScopeRuleReconGo(hl, litIP, outR) || matchScopeRuleWebBfsGo(hl, litIP, outR) {
						return nil, errors.New("out-of-scope ip blocked")
					}
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(litIP.String(), p))
			}
			for _, outR := range outOfScope {
				if matchScopeRuleReconGo(hl, nil, outR) || matchScopeRuleWebBfsGo(hl, nil, outR) {
					return nil, errors.New("out-of-scope host blocked")
				}
			}
			ips, rErr := net.DefaultResolver.LookupIPAddr(ctx, hl)
			if rErr != nil || len(ips) == 0 {
				return nil, errors.New("external dns resolution failed")
			}
			chosen := ""
			for _, ipa := range ips {
				if !isPublicRoutableVerifyIPGo(ipa.IP) {
					return nil, errors.New("dns rebinding to non-public ip blocked")
				}
				ipS := ipa.IP.String()
				for _, outR := range outOfScope {
					if matchScopeRuleReconGo(ipS, ipa.IP, outR) || matchScopeRuleWebBfsGo(ipS, ipa.IP, outR) {
						return nil, errors.New("dns resolution to out-of-scope ip blocked")
					}
				}
				if v4 := ipa.IP.To4(); v4 != nil && chosen == "" {
					chosen = v4.String()
				}
			}
			if chosen == "" {
				chosen = ips[0].IP.String()
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(chosen, p))
		},
	}
	configureTransportProxyFailClosedGo(tr, px)
	return &http.Client{
		Timeout:   tDur,
		Transport: &externalPublicVerifyRoundTripperGo{base: tr, outOfScope: outOfScope},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, hasProxy
}

func newWebPostureBatchEngineGo(req *WebPostureBatchReqGo) *webPostureBatchEngine {
	tMs := req.TimeoutMs
	if tMs < 300 || tMs > 12000 {
		tMs = 2800
	}
	tDur := time.Duration(tMs) * time.Millisecond

	inScopeOrigins := make(map[string]bool)
	authOrigins := make(map[string]bool)
	explicitHosts := make(map[string]bool)
	var targetURLs []string
	type seedEntry struct {
		raw       string
		allowAuth bool
	}
	var seedEntries []seedEntry
	hasHttpsForPrimary := false
	ph := normalizeHostTokenGo(req.PrimaryHost)
	for _, tgt := range req.Targets {
		seedEntries = append(seedEntries, seedEntry{raw: tgt.URL, allowAuth: true})
		if puT, eT := url.Parse(strings.TrimSpace(tgt.URL)); eT == nil && puT != nil && strings.EqualFold(puT.Scheme, "https") {
			if ph != "" && normalizeHostTokenGo(puT.Hostname()) == ph {
				hasHttpsForPrimary = true
			}
		}
	}
	for _, sp := range req.ShadowPairs {
		seedEntries = append(seedEntries, seedEntry{raw: sp.MutURL, allowAuth: true}, seedEntry{raw: sp.OrigURL, allowAuth: true})
	}
	for _, wb := range req.WaybackURLs {
		seedEntries = append(seedEntries, seedEntry{raw: wb, allowAuth: false})
	}
	for _, stU := range req.StorageURLs {
		seedEntries = append(seedEntries, seedEntry{raw: stU, allowAuth: false})
	}
	if ph != "" {
		phURL := ph
		if strings.Contains(phURL, ":") && !strings.HasPrefix(phURL, "[") {
			phURL = "[" + phURL + "]"
		}
		seedEntries = append(seedEntries,
			seedEntry{raw: "https://" + phURL, allowAuth: true},
			seedEntry{raw: "http://" + phURL, allowAuth: !hasHttpsForPrimary},
		)
	}
	for _, se := range seedEntries {
		uTrim := strings.TrimSpace(se.raw)
		if pu, err := url.Parse(uTrim); err == nil && pu != nil && pu.Host != "" {
			rawH := strings.Trim(strings.TrimSpace(pu.Hostname()), "[]")
			nh := normalizeHostTokenGo(rawH)
			if strings.HasSuffix(rawH, ".") &&
				(isLoopbackHostOrIPGo(nh) || isPrivateRFC1918OrULAGo(nh) || strings.HasSuffix(nh, ".internal")) {
				continue
			}
			if isCloudMetadataAddrGo(nh) {
				continue
			}
			if (len(req.InScopeHosts) > 0 || len(req.OutOfScope) > 0) &&
				!isURLInScopeReconGo(uTrim, req.InScopeHosts, req.OutOfScope) {
				continue
			}
			if nh != "" {
				explicitHosts[nh] = true
			}
			targetURLs = append(targetURLs, uTrim)
			origK := canonicalOriginKeyGo(pu)
			if origK != "" {
				inScopeOrigins[origK] = true
				if se.allowAuth {
					authOrigins[origK] = true
				}
			}
		}
	}

	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 6 * time.Second}
	dialFn, rawPx, hasProxy, allowLoopback, allowPrivate := buildScopedSafeDialContextGo(
		dialer, req.ProxyURL, req.InScopeHosts, req.OutOfScope, targetURLs, req.VHostIPMap,
	)
	extCli, _ := newExternalPublicVerifyHttpClientGo(rawPx, tMs, req.OutOfScope)
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       6 * time.Second,
		ResponseHeaderTimeout: tDur,
		ForceAttemptHTTP2:     true,
		DialContext:           dialFn,
	}
	configureTransportProxyFailClosedGo(tr, rawPx)
	noRedir := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	authCli := &http.Client{
		Timeout:       tDur,
		CheckRedirect: noRedir,
		Transport: &postureRoundTripperGo{
			base:           tr,
			userAgent:      "Mozilla/5.0 DEADHAND-Posture/0.1.0",
			attachAuth:     true,
			authHeaders:    req.AuthHeaders,
			proxyURL:       rawPx,
			inScopeOrigins: inScopeOrigins,
			authOrigins:    authOrigins,
			explicitHosts:  explicitHosts,
			inScopeHosts:   req.InScopeHosts,
			outOfScope:     req.OutOfScope,
			allowLoopback:  allowLoopback,
			allowPrivate:   allowPrivate,
		},
	}
	unauthCli := &http.Client{
		Timeout:       tDur,
		CheckRedirect: noRedir,
		Transport: &postureRoundTripperGo{
			base:           tr,
			userAgent:      "DEADHAND-Audit/0.1.0",
			attachAuth:     false,
			proxyURL:       rawPx,
			inScopeOrigins: inScopeOrigins,
			authOrigins:    authOrigins,
			explicitHosts:  explicitHosts,
			inScopeHosts:   req.InScopeHosts,
			outOfScope:     req.OutOfScope,
			allowLoopback:  allowLoopback,
			allowPrivate:   allowPrivate,
		},
	}
	exConf := make(map[string]bool, len(req.ExistingConfirmed))
	for _, ex := range req.ExistingConfirmed {
		cl := strings.TrimRight(strings.ToLower(strings.SplitN(strings.TrimSpace(ex), "?", 2)[0]), "/")
		if cl != "" {
			exConf[cl] = true
		}
	}
	return &webPostureBatchEngine{
		req:               req,
		authClient:        authCli,
		unauthClient:      unauthCli,
		extClient:         extCli,
		dialFn:            dialFn,
		timeout:           tDur,
		proxyURL:          rawPx,
		hasProxy:          hasProxy,
		allowLoopback:     allowLoopback,
		allowPrivate:      allowPrivate,
		explicitHosts:     explicitHosts,
		inScopeOrigins:    inScopeOrigins,
		existingConf:      exConf,
		emittedKeys:       make(map[string]bool),
		emittedEpKeys:     make(map[string]bool),
		emittedRecKeys:    make(map[string]bool),
		emittedDomKeys:    make(map[string]bool),
		seenFirebaseBrand: make(map[string]bool),
		seenMethodOrigins: make(map[string]bool),
		seenAiOrigins:     make(map[string]bool),
		hostResults:       make(map[string]WebPostureHostDataGo),
	}
}

func postureBodySig16Go(body string) string {
	sample := body
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	sum := sha256.Sum256([]byte(sample))
	return hex.EncodeToString(sum[:8])
}

func isPostureSoft200Go(status int, body string, cal postureCalProfileGo) bool {
	if status != 200 {
		return true
	}
	if cal.status == 200 {
		if postureBodySig16Go(body) == cal.sig16 {
			return true
		}
		sample := body
		if len(sample) > 16384 {
			sample = sample[:16384]
		}
		tol := 512
		if cal.jitter*4 > tol {
			tol = cal.jitter * 4
		}
		if pct35 := int(float64(cal.length) * 0.35); pct35 > tol {
			tol = pct35
		}
		if cal.skel != 0 && structuralHashWebBfsGo([]byte(sample)) == cal.skel && absIntGo(len(body)-cal.length) < tol {
			return true
		}
	}
	return false
}

func (e *webPostureBatchEngine) fetchGo(
	useAuth bool,
	method string,
	fullURL string,
	hdrs map[string]string,
	reqBody []byte,
	maxBytes int64,
) (int, http.Header, []byte) {
	if maxBytes <= 0 {
		maxBytes = 65536
	}
	var rdr io.Reader
	if len(reqBody) > 0 {
		rdr = bytes.NewReader(reqBody)
	}
	reqDur := e.timeout
	if reqDur <= 0 {
		reqDur = 2800 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), reqDur)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return 0, nil, nil
	}
	for hk, hv := range hdrs {
		if hk != "" && hv != "" {
			if strings.EqualFold(hk, "Host") {
				httpReq.Host = hv
			} else {
				httpReq.Header.Set(hk, hv)
			}
		}
	}
	e.requestsSent.Add(1)
	cli := e.unauthClient
	if useAuth {
		cli = e.authClient
	}
	resp, derr := cli.Do(httpReq)
	if derr != nil {
		return 0, nil, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified ||
		strings.EqualFold(method, "HEAD") {
		return resp.StatusCode, resp.Header.Clone(), nil
	}
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	return resp.StatusCode, resp.Header, buf
}

func (e *webPostureBatchEngine) calibrateDualPathGo(baseURL, p1, p2 string) (postureCalProfileGo, bool) {
	st1, _, b1 := e.fetchGo(false, "GET", baseURL+p1, nil, nil, 65536)
	if st1 == 0 {
		return postureCalProfileGo{status: -1}, false
	}
	_, _, b2 := e.fetchGo(false, "GET", baseURL+p2, nil, nil, 65536)
	s1 := string(b1)
	sample := b1
	if len(sample) > 16384 {
		sample = sample[:16384]
	}
	return postureCalProfileGo{
		status: st1,
		length: len(s1),
		sig16:  postureBodySig16Go(s1),
		skel:   structuralHashWebBfsGo(sample),
		jitter: absIntGo(len(s1) - len(b2)),
	}, true
}

func (e *webPostureBatchEngine) addFindingGo(f WebPostureFindingGo) bool {
	dedupK := f.Agent + "|" + f.Title + "|" + f.Asset
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.emittedKeys[dedupK] {
		return false
	}
	e.emittedKeys[dedupK] = true
	e.findings = append(e.findings, f)
	return true
}

func (e *webPostureBatchEngine) addTaskLogGo(lg WebPostureTaskLogGo) {
	e.mu.Lock()
	e.taskLogs = append(e.taskLogs, lg)
	e.mu.Unlock()
}

func (e *webPostureBatchEngine) addEndpointGo(ep WebPostureEndpointGo) {
	if ep.URL == "" {
		return
	}
	m := strings.ToUpper(strings.TrimSpace(ep.Method))
	if m == "" {
		m = "GET"
	}
	ep.Method = m
	k := m + "|" + ep.URL + "|" + ep.Source
	e.mu.Lock()
	if !e.emittedEpKeys[k] {
		e.emittedEpKeys[k] = true
		e.endpoints = append(e.endpoints, ep)
	}
	e.mu.Unlock()
}

func (e *webPostureBatchEngine) addRecordedURLGo(rawURL, baseURL, source string) {
	if rawURL == "" {
		return
	}
	k := source + "|" + baseURL + "|" + rawURL
	e.mu.Lock()
	if !e.emittedRecKeys[k] {
		e.emittedRecKeys[k] = true
		e.recordedURLs = append(e.recordedURLs, WebPostureRecordedURLGo{
			RawURL:  rawURL,
			BaseURL: baseURL,
			Source:  source,
		})
	}
	e.mu.Unlock()
}

func (e *webPostureBatchEngine) addDiscoveredDomainGo(dom, source string) {
	d := normalizeHostTokenGo(dom)
	if d == "" {
		return
	}
	k := d + "|" + source
	e.mu.Lock()
	if !e.emittedDomKeys[k] {
		e.emittedDomKeys[k] = true
		e.discoveredDomains = append(e.discoveredDomains, WebPostureDiscoveredDomainGo{
			Domain: d,
			Source: source,
		})
	}
	e.mu.Unlock()
}

func (e *webPostureBatchEngine) fetchExternalGo(
	method string,
	fullURL string,
	hdrs map[string]string,
	maxBytes int64,
) (int, http.Header, []byte) {
	if e.extClient == nil {
		return 0, nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = 65536
	}
	httpReq, err := http.NewRequest(method, fullURL, nil)
	if err != nil {
		return 0, nil, nil
	}
	for hk, hv := range hdrs {
		if hk != "" && hv != "" {
			if strings.EqualFold(hk, "Host") {
				httpReq.Host = hv
			} else {
				httpReq.Header.Set(hk, hv)
			}
		}
	}
	e.requestsSent.Add(1)
	resp, derr := e.extClient.Do(httpReq)
	if derr != nil {
		return 0, nil, nil
	}
	defer resp.Body.Close()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	return resp.StatusCode, resp.Header, buf
}

func (e *webPostureBatchEngine) readCachedBodyFromDiskGo(rawURL string) []byte {
	dir := strings.TrimSpace(e.req.JsCacheDir)
	if dir == "" || rawURL == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(rawURL))
	h20 := hex.EncodeToString(sum[:])[:20]
	for _, ext := range []string{".cache", ".js"} {
		cand := filepath.Join(dir, "u_"+h20+ext)
		if fi, err := os.Lstat(cand); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 && fi.Size() <= 2000000 {
			if data, rErr := os.ReadFile(cand); rErr == nil {
				return data
			}
		}
	}
	return nil
}

func (e *webPostureBatchEngine) isTargetURLInBatchScopeGo(rawURL string) bool {
	pu, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || pu == nil || pu.Hostname() == "" {
		return false
	}
	return isURLAllowedByRunnerScopeGo(
		pu, e.req.InScopeHosts, e.req.OutOfScope,
		e.inScopeOrigins, e.allowLoopback, e.allowPrivate,
	)
}

func (e *webPostureBatchEngine) cacheBodyToDiskGo(rawURL string, body []byte) {
	dir := strings.TrimSpace(e.req.JsCacheDir)
	if dir == "" || len(body) == 0 || len(body) > 400000 {
		return
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	sum := sha256.Sum256([]byte(rawURL))
	h20 := hex.EncodeToString(sum[:])[:20]
	ext := ".cache"
	cleanP := strings.ToLower(strings.SplitN(strings.SplitN(rawURL, "?", 2)[0], "#", 2)[0])
	if strings.HasSuffix(cleanP, ".js") || strings.HasSuffix(cleanP, ".mjs") {
		ext = ".js"
	}
	outFile := filepath.Join(dir, "u_"+h20+ext)
	if lfi, lerr := os.Lstat(outFile); lerr == nil && (lfi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	if tf, tErr := os.CreateTemp(dir, ".tmp_u_*"); tErr == nil {
		tmpName := tf.Name()
		_ = tf.Chmod(0o600)
		_, wErr := tf.Write(body)
		cErr := tf.Close()
		if wErr == nil && cErr == nil {
			_ = os.Rename(tmpName, outFile)
		}
	}
}

func (e *webPostureBatchEngine) dispatchChecksForTargetGo(
	tgt WebPostureTargetGo,
	bURL string,
	checkSet map[string]bool,
	hd *WebPostureHostDataGo,
) {
	if checkSet["cms"] && !tgt.SkipCms {
		e.runCmsChecksForTargetGo(tgt, bURL, hd)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "cms")
	}
	if checkSet["ai_llm"] && !tgt.SkipAiLlm {
		e.runAiLlmChecksForTargetGo(tgt, bURL)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "ai_llm")
	}
	if checkSet["http_methods"] && !tgt.SkipHttpMethods {
		e.runHttpMethodsChecksForTargetGo(tgt, bURL, hd)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "http_methods")
	}
	if checkSet["cors"] && !checkSet["web_suite"] {
		e.runCorsChecksForTargetGo(bURL, hd)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "cors")
	}
	if checkSet["cache"] && !checkSet["web_suite"] {
		e.auditUnkeyedCacheDiscrepancyGo(bURL)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "cache")
	}
	if checkSet["discovered_exposures"] && !checkSet["web_suite"] {
		e.auditDiscoveredSensitiveEndpointsGo(tgt, bURL)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "discovered_exposures")
	}
	if checkSet["spa_rsc"] && !checkSet["web_suite"] {
		e.auditSpaRscAndServerActionsGo(tgt, bURL, 0, nil, nil, hd)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "spa_rsc")
	}
	if checkSet["web_suite"] {
		e.runWebSuiteChecksForTargetGo(tgt, bURL, hd)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "web_suite")
		if checkSet["cors"] {
			hd.ChecksCompleted = append(hd.ChecksCompleted, "cors")
		}
		if checkSet["cache"] {
			hd.ChecksCompleted = append(hd.ChecksCompleted, "cache")
		}
		if checkSet["discovered_exposures"] {
			hd.ChecksCompleted = append(hd.ChecksCompleted, "discovered_exposures")
		}
		if checkSet["spa_rsc"] {
			hd.ChecksCompleted = append(hd.ChecksCompleted, "spa_rsc")
		}
		if checkSet["cpe_cve"] {
			hd.ChecksCompleted = append(hd.ChecksCompleted, "cpe_cve")
		}
	} else if checkSet["cpe_cve"] {
		stR, hdrR, bR := e.fetchGo(true, "GET", bURL, nil, nil, 262144)
		e.evaluateRootHttpCpeBtreeGo(tgt, bURL, stR, hdrR, bR, hd)
		hd.ChecksCompleted = append(hd.ChecksCompleted, "cpe_cve")
	}
}

func RunWebPostureBatchGo(req *WebPostureBatchReqGo) (*WebPostureBatchReportGo, error) {
	if req == nil || (len(req.Targets) == 0 && len(req.Domains) == 0 &&
		len(req.ShadowPairs) == 0 && len(req.WaybackURLs) == 0 &&
		len(req.StorageURLs) == 0 && len(req.CloudProbeURLs) == 0 &&
		strings.TrimSpace(req.PrimaryHost) == "") {
		return &WebPostureBatchReportGo{ABI: 1000, Findings: []WebPostureFindingGo{}}, nil
	}
	checkSet := make(map[string]bool, len(req.Checks))
	for _, ch := range req.Checks {
		checkSet[strings.ToLower(strings.TrimSpace(ch))] = true
	}
	eng := newWebPostureBatchEngineGo(req)
	eng.emitCpeFindings = checkSet["cpe_cve"]
	if checkSet["web_suite"] || checkSet["cpe_cve"] {
		dbPathForBatch := resolveDefaultIntelDbPathGo(req.IntelDBPath)
		if rd, err := openSqliteBTreeReaderGo(dbPathForBatch); err == nil {
			eng.intelRd = rd
			eng.intelCache = loadCachedSurfaceIntelGo(rd, dbPathForBatch)
		}
	}
	defer func() {
		if eng.intelRd != nil {
			_ = eng.intelRd.Close()
		}
		if eng.authClient != nil {
			eng.authClient.CloseIdleConnections()
		}
		if eng.unauthClient != nil {
			eng.unauthClient.CloseIdleConnections()
		}
		if eng.extClient != nil {
			eng.extClient.CloseIdleConnections()
		}
	}()
	workers := req.Concurrency
	if workers <= 0 || workers > 16 {
		workers = 10
	}

	hasGroup1Checks := checkSet["cms"] || checkSet["ai_llm"] || checkSet["http_methods"] ||
		checkSet["cors"] || checkSet["cache"] || checkSet["discovered_exposures"] ||
		checkSet["spa_rsc"] || checkSet["web_suite"] || checkSet["cpe_cve"]
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	apexByURL := make(map[string]string, len(req.Targets))
	uniqueApex := make([]string, 0, 4)
	seenApex := make(map[string]bool)
	if hasGroup1Checks || checkSet["dns_caa"] {
		seenBatchURL := make(map[string]bool, len(req.Targets))
		for _, target := range req.Targets {
			rawInputURL := strings.TrimRight(strings.TrimSpace(target.URL), "/")
			if rawInputURL == "" {
				continue
			}
			baseURL := rawInputURL
			rootOrig := ""
			if pu, err := url.Parse(rawInputURL); err == nil && pu != nil && pu.Scheme != "" && pu.Host != "" {
				if orig := canonicalOriginKeyGo(pu); orig != "" {
					rootOrig = orig
					pClean := strings.TrimRight(pu.Path, "/")
					if pClean != "" && pClean != "/" {
						baseURL = orig + pClean
					} else {
						baseURL = orig
					}
					if pu.RawQuery != "" {
						baseURL += "?" + pu.RawQuery
					}
				}
			}
			if seenBatchURL[baseURL] {
				continue
			}
			seenBatchURL[baseURL] = true
			ap := normalizeHostTokenGo(target.ApexDomain)
			if ap != "" && !target.SkipApexDns {
				apexByURL[baseURL] = ap
				if !seenApex[ap] {
					seenApex[ap] = true
					uniqueApex = append(uniqueApex, ap)
				}
			}
			if !hasGroup1Checks {
				continue
			}
			wg.Add(1)
			go func(tgt WebPostureTargetGo, bURL, origIn, rOrig string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				hd := WebPostureHostDataGo{
					URL:          bURL,
					RootHeaders:  make(map[string]string),
					OIDCConfigs:  make(map[string]string),
					oidcProbed:   make(map[string]bool),
					OpenAPISpecs: make(map[string]string),
				}
				eng.dispatchChecksForTargetGo(tgt, bURL, checkSet, &hd)
				eng.mu.Lock()
				eng.hostResults[bURL] = hd
				if origIn != bURL {
					eng.hostResults[origIn] = hd
				}
				if rOrig != "" && rOrig != bURL {
					if _, exists := eng.hostResults[rOrig]; !exists {
						eng.hostResults[rOrig] = hd
					}
				}
				eng.mu.Unlock()
			}(target, baseURL, rawInputURL, rootOrig)
		}
		wg.Wait()
	}

	eng.runGroup2SurfaceModesGo(checkSet, workers)

	if (checkSet["web_suite"] || checkSet["dns_caa"]) && !eng.hasProxy && eng.proxyURL == "" {
		type spfStatGo struct {
			lookups int
			issues  []string
		}
		spfByApex := make(map[string]spfStatGo, len(uniqueApex))
		for _, ap := range uniqueApex {
			var tmpHd WebPostureHostDataGo
			eng.runApexDnsSuiteGo(ap, &tmpHd)
			spfByApex[ap] = spfStatGo{lookups: tmpHd.SpfLookups, issues: tmpHd.SpfIssues}
		}
		for bURL, ap := range apexByURL {
			if st, ok := spfByApex[ap]; ok {
				if hdCur, exists := eng.hostResults[bURL]; exists {
					hdCur.SpfLookups = st.lookups
					if len(st.issues) > 0 {
						cpIss := make([]string, len(st.issues))
						copy(cpIss, st.issues)
						hdCur.SpfIssues = cpIss
					}
					eng.hostResults[bURL] = hdCur
				}
			}
		}
	}

	if eng.findings == nil {
		eng.findings = []WebPostureFindingGo{}
	}
	return &WebPostureBatchReportGo{
		ABI:               1000,
		HostsEvaluated:    len(req.Targets),
		RequestsSent:      int(eng.requestsSent.Load()),
		Findings:          eng.findings,
		TaskLogs:          eng.taskLogs,
		Endpoints:         eng.endpoints,
		RecordedURLs:      eng.recordedURLs,
		DiscoveredDomains: eng.discoveredDomains,
		HostResults:       eng.hostResults,
	}, nil
}

func RunWebPostureBatchFromFileGo(inputPath string) (*WebPostureBatchReportGo, error) {
	raw, err := readJsonFileOrStdinGo(inputPath)
	if err != nil {
		return nil, err
	}
	var req WebPostureBatchReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return RunWebPostureBatchGo(&req)
}
