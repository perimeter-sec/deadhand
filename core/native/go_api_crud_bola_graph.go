// DEADHAND Bosqich 4: Stateful API CRUD Lifecycle BOLA/BOPLA DAG,
// GraphQL Nested-Field 4-Role Tree Differ & Native HTTP/2 (h2 + h2c) gRPC Reflection Verifier (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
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

type ApiCrudBolaRequestGo struct {
	BaseURL        string            `json:"base_url"`
	OpenAPIJson    string            `json:"openapi_json,omitempty"`
	PostmanJson    string            `json:"postman_json,omitempty"`
	ProxyHarJson   string            `json:"proxy_har_json,omitempty"`
	GraphqlURL     string            `json:"graphql_url,omitempty"`
	GraphqlQueries []string          `json:"graphql_queries,omitempty"`
	GrpcURL        string            `json:"grpc_url,omitempty"`
	BolaMode       string            `json:"bola_mode,omitempty"`
	ProxyURL       string            `json:"proxy_url,omitempty"`
	AdminAuth      map[string]string `json:"admin_auth,omitempty"`
	RoleAAuth      map[string]string `json:"role_a_auth,omitempty"`
	RoleBAuth      map[string]string `json:"role_b_auth,omitempty"`
	InScopeHosts   []string          `json:"in_scope_hosts,omitempty"`
	TimeoutMs      int               `json:"timeout_ms,omitempty"`
}

type ApiResourceNodeGo struct {
	ResourceKey     string         `json:"resource_key"`
	Depth           int            `json:"depth"`
	ParentKey       string         `json:"parent_key,omitempty"`
	ListPath        string         `json:"list_path,omitempty"`
	CreatePath      string         `json:"create_path,omitempty"`
	ItemPath        string         `json:"item_path,omitempty"`
	UpdateMethod    string         `json:"update_method,omitempty"`
	HasDelete       bool           `json:"has_delete"`
	AdminOnly       bool           `json:"admin_only"`
	ObservedIDs     []string       `json:"observed_ids,omitempty"`
	WritableProps   map[string]any `json:"writable_props,omitempty"`
	PrivilegedProps []string       `json:"privileged_props,omitempty"`
}

type ApiCrudBolaReportGo struct {
	ABI                 int                   `json:"abi"`
	OK                  bool                  `json:"ok"`
	Error               string                `json:"error,omitempty"`
	BolaMode            string                `json:"bola_mode"`
	ResourcesDiscovered int                   `json:"resources_discovered"`
	RequestsExecuted    int                   `json:"requests_executed"`
	MutationsExecuted   int                   `json:"mutations_executed"`
	SandboxCleaned      int                   `json:"sandbox_cleaned"`
	GrpcServices        []string              `json:"grpc_services,omitempty"`
	ResourceDag         []ApiResourceNodeGo   `json:"resource_dag,omitempty"`
	Findings            []ActiveDastFinding   `json:"findings"`
}

var (
	reApiPathParamSegGo = regexp.MustCompile(`^(?:\{[A-Za-z0-9_]+\}|:[A-Za-z0-9_]+|<[^>]+>)$`)
	reApiConcreteIdGo   = regexp.MustCompile(`^(?:[0-9]{1,18}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|(?:inv|ord|usr|doc|acct|org|prj|tok|item|rec)_[A-Za-z0-9_\-]{2,40})$`)
)

func isPrivilegedPropertyNameGo(prop string) bool {
	low := strings.ToLower(strings.TrimSpace(prop))
	switch low {
	case "role", "roles", "is_admin", "isadmin", "admin", "permissions", "scopes",
		"tenant_id", "tenantid", "org_id", "orgid", "owner_id", "ownerid",
		"balance", "credit", "credits", "tier", "plan", "verified", "is_verified",
		"approved", "status_override", "discount_pct", "price_override":
		return true
	}
	return strings.HasSuffix(low, "_role") || strings.HasSuffix(low, "_admin")
}

func isSensitiveGraphqlLeafGo(fieldPath string) bool {
	low := strings.ToLower(fieldPath)
	parts := strings.Split(low, ".")
	leaf := parts[len(parts)-1]
	for _, kw := range []string{
		"ssn", "salary", "apikey", "api_key", "secret", "password", "passwordhash",
		"token", "accesstoken", "refreshtoken", "privatekey", "billing", "iban",
		"creditcard", "card_number", "taxid", "tax_id", "internalnotes", "mfa_secret",
	} {
		if strings.Contains(leaf, kw) {
			return true
		}
	}
	return false
}

func isAdminRoutePathGo(p string) bool {
	low := strings.ToLower(p)
	for _, seg := range strings.Split(low, "/") {
		if seg == "admin" || seg == "internal" || seg == "staff" || seg == "superuser" || seg == "management" || seg == "_debug" || seg == "debug" {
			return true
		}
	}
	return false
}

func canonicalizeApiEndpointPathGo(rawPath string) (resKey string, normPath string, isItem bool, concreteID string) {
	uPath := strings.TrimSpace(rawPath)
	if idx := strings.IndexByte(uPath, '?'); idx >= 0 {
		uPath = uPath[:idx]
	}
	if strings.HasPrefix(uPath, "http://") || strings.HasPrefix(uPath, "https://") {
		if pu, err := url.Parse(uPath); err == nil && pu != nil {
			uPath = pu.Path
		}
	}
	if !strings.HasPrefix(uPath, "/") {
		uPath = "/" + uPath
	}
	rawSegs := strings.Split(strings.Trim(uPath, "/"), "/")
	if len(rawSegs) == 1 && rawSegs[0] == "" {
		return "/", "/", false, ""
	}
	normSegs := make([]string, 0, len(rawSegs))
	var resSegs []string
	lastIsParam := false
	for i, sg := range rawSegs {
		sgTrim := strings.TrimSpace(sg)
		if sgTrim == "" {
			continue
		}
		isParam := reApiPathParamSegGo.MatchString(sgTrim)
		if !isParam && reApiConcreteIdGo.MatchString(sgTrim) && sgTrim != "v1" && sgTrim != "v2" && sgTrim != "v3" {
			isParam = true
			if i == len(rawSegs)-1 {
				concreteID = sgTrim
			}
		}
		if isParam {
			normSegs = append(normSegs, "{id}")
			if i < len(rawSegs)-1 {
				resSegs = append(resSegs, "{id}")
			} else {
				lastIsParam = true
			}
		} else {
			normSegs = append(normSegs, sgTrim)
			resSegs = append(resSegs, sgTrim)
		}
	}
	if len(normSegs) == 0 {
		return "/", "/", false, ""
	}
	normPath = "/" + strings.Join(normSegs, "/")
	resKey = "/" + strings.Join(resSegs, "/")
	return resKey, normPath, lastIsParam, concreteID
}

func appendUniqueStrBoundedGo(dst []string, val string, maxLen int) []string {
	v := strings.TrimSpace(val)
	if v == "" || len(dst) >= maxLen {
		return dst
	}
	for _, ex := range dst {
		if ex == v {
			return dst
		}
	}
	return append(dst, v)
}

func extractIdsFromJsonPayloadGo(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil
	}
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 5 || len(out) >= 12 {
			return
		}
		switch tv := v.(type) {
		case map[string]any:
			for _, k := range []string{"id", "uuid", "_id", "item_id", "invoice_id", "order_id", "record_id"} {
				if idVal, ok := tv[k]; ok {
					switch sv := idVal.(type) {
					case string:
						if sv != "" && len(sv) <= 64 {
							out = appendUniqueStrBoundedGo(out, sv, 12)
						}
					case float64:
						if sv > 0 && sv < 1e15 {
							out = appendUniqueStrBoundedGo(out, strconv.FormatInt(int64(sv), 10), 12)
						}
					}
				}
			}
			for _, sub := range tv {
				walk(sub, depth+1)
			}
		case []any:
			for _, item := range tv {
				walk(item, depth+1)
			}
		}
	}
	walk(parsed, 0)
	return out
}

func defaultSampleValForSchemaTypeGo(propName string, typ string) any {
	lowN := strings.ToLower(propName)
	switch strings.ToLower(typ) {
	case "integer", "number":
		return 1
	case "boolean":
		return false
	case "array":
		return []string{}
	case "object":
		return map[string]any{}
	default:
		if strings.Contains(lowN, "email") {
			return "deadhand-sandbox@example.org"
		}
		return "deadhand_verify_item"
	}
}

func BuildApiResourceDagGo(req ApiCrudBolaRequestGo) ([]ApiResourceNodeGo, []string) {
	nodesMap := make(map[string]*ApiResourceNodeGo)
	var discoveredGqlQueries []string

	getOrCreate := func(resKey string) *ApiResourceNodeGo {
		if resKey == "" || resKey == "/" {
			return nil
		}
		if existing, ok := nodesMap[resKey]; ok {
			return existing
		}
		segs := strings.Split(strings.Trim(resKey, "/"), "/")
		parent := ""
		if len(segs) >= 3 {
			for i := len(segs) - 2; i >= 1; i-- {
				if segs[i] == "{id}" {
					parent = "/" + strings.Join(segs[:i], "/")
					break
				}
			}
		}
		n := &ApiResourceNodeGo{
			ResourceKey:   resKey,
			Depth:         len(segs),
			ParentKey:     parent,
			AdminOnly:     isAdminRoutePathGo(resKey),
			WritableProps: make(map[string]any),
		}
		nodesMap[resKey] = n
		return n
	}

	registerOp := func(method string, rawPath string, bodyMap map[string]any, privProps []string, obsIDs []string, adminScope bool) {
		mUp := strings.ToUpper(strings.TrimSpace(method))
		lowP := strings.ToLower(rawPath)
		if strings.Contains(lowP, "/graphql") || isSessionDestructiveRouteGo(rawPath) {
			return
		}
		resKey, normPath, isItem, pathID := canonicalizeApiEndpointPathGo(rawPath)
		n := getOrCreate(resKey)
		if n == nil {
			return
		}
		if adminScope {
			n.AdminOnly = true
		}
		if pathID != "" {
			n.ObservedIDs = appendUniqueStrBoundedGo(n.ObservedIDs, pathID, 12)
		}
		for _, idv := range obsIDs {
			n.ObservedIDs = appendUniqueStrBoundedGo(n.ObservedIDs, idv, 12)
		}
		for _, pp := range privProps {
			n.PrivilegedProps = appendUniqueStrBoundedGo(n.PrivilegedProps, pp, 16)
		}
		for k, v := range bodyMap {
			if isPrivilegedPropertyNameGo(k) {
				n.PrivilegedProps = appendUniqueStrBoundedGo(n.PrivilegedProps, k, 16)
			} else if _, exists := n.WritableProps[k]; !exists && len(n.WritableProps) < 16 {
				n.WritableProps[k] = v
			}
		}
		switch mUp {
		case "GET", "HEAD":
			if isItem {
				if n.ItemPath == "" {
					n.ItemPath = normPath
				}
			} else if n.ListPath == "" {
				n.ListPath = normPath
			}
		case "POST":
			if !isItem && n.CreatePath == "" {
				n.CreatePath = normPath
			}
		case "PUT", "PATCH":
			if isItem {
				if n.ItemPath == "" {
					n.ItemPath = normPath
				}
				if n.UpdateMethod == "" || mUp == "PATCH" {
					n.UpdateMethod = mUp
				}
			}
		case "DELETE":
			if isItem {
				if n.ItemPath == "" {
					n.ItemPath = normPath
				}
				n.HasDelete = true
			}
		}
	}

	// 1. Parse OpenAPI 3.0/3.1 or Swagger 2.0 JSON
	if strings.TrimSpace(req.OpenAPIJson) != "" {
		var oaDoc map[string]any
		if json.Unmarshal([]byte(req.OpenAPIJson), &oaDoc) == nil {
			schemasMap := make(map[string]map[string]any)
			if comps, ok := oaDoc["components"].(map[string]any); ok {
				if schs, ok := comps["schemas"].(map[string]any); ok {
					for sk, sv := range schs {
						if sm, ok := sv.(map[string]any); ok {
							schemasMap["#/components/schemas/"+sk] = sm
						}
					}
				}
			}
			resolveSchema := func(sObj map[string]any) map[string]any {
				if sObj == nil {
					return nil
				}
				if ref, ok := sObj["$ref"].(string); ok {
					if target, ok2 := schemasMap[ref]; ok2 {
						return target
					}
				}
				return sObj
			}
			if pathsObj, ok := oaDoc["paths"].(map[string]any); ok {
				for pKey, pVal := range pathsObj {
					opsMap, ok := pVal.(map[string]any)
					if !ok {
						continue
					}
					for mKey, mVal := range opsMap {
						mUp := strings.ToUpper(mKey)
						if mUp != "GET" && mUp != "POST" && mUp != "PUT" && mUp != "PATCH" && mUp != "DELETE" {
							continue
						}
						opObj, _ := mVal.(map[string]any)
						var obsIDs []string
						var privs []string
						bodyProps := make(map[string]any)
						adminScoped := false
						if secArr, ok := opObj["security"].([]any); ok {
							for _, sIt := range secArr {
								if sm, ok := sIt.(map[string]any); ok {
									for _, scList := range sm {
										if arr, ok := scList.([]any); ok {
											for _, sc := range arr {
												if strings.Contains(strings.ToLower(fmt.Sprint(sc)), "admin") {
													adminScoped = true
												}
											}
										}
									}
								}
							}
						}
						if pArr, ok := opObj["parameters"].([]any); ok {
							for _, pIt := range pArr {
								if pm, ok := pIt.(map[string]any); ok {
									if ex, okE := pm["example"]; okE && ex != nil {
										obsIDs = appendUniqueStrBoundedGo(obsIDs, fmt.Sprint(ex), 8)
									}
									if sch, okS := pm["schema"].(map[string]any); okS {
										if ex, okE := sch["example"]; okE && ex != nil {
											obsIDs = appendUniqueStrBoundedGo(obsIDs, fmt.Sprint(ex), 8)
										}
									}
								}
							}
						}
						if rb, ok := opObj["requestBody"].(map[string]any); ok {
							if ct, ok := rb["content"].(map[string]any); ok {
								if aj, ok := ct["application/json"].(map[string]any); ok {
									if schRaw, ok := aj["schema"].(map[string]any); ok {
										sch := resolveSchema(schRaw)
										if props, ok := sch["properties"].(map[string]any); ok {
											for pk, pv := range props {
												pm, _ := pv.(map[string]any)
												ro, _ := pm["readOnly"].(bool)
												pTyp, _ := pm["type"].(string)
												if ro || isPrivilegedPropertyNameGo(pk) {
													privs = appendUniqueStrBoundedGo(privs, pk, 16)
												} else {
													bodyProps[pk] = defaultSampleValForSchemaTypeGo(pk, pTyp)
												}
											}
										}
									}
								}
							}
						}
						registerOp(mUp, pKey, bodyProps, privs, obsIDs, adminScoped)
					}
				}
			}
		}
	}

	// 2. Parse Postman Collection v2.1 JSON
	if strings.TrimSpace(req.PostmanJson) != "" {
		var pmDoc map[string]any
		if json.Unmarshal([]byte(req.PostmanJson), &pmDoc) == nil {
			var walkItems func(items []any)
			walkItems = func(items []any) {
				for _, rawIt := range items {
					im, ok := rawIt.(map[string]any)
					if !ok {
						continue
					}
					if sub, ok := im["item"].([]any); ok {
						walkItems(sub)
					}
					reqObj, ok := im["request"].(map[string]any)
					if !ok {
						continue
					}
					meth, _ := reqObj["method"].(string)
					rawU := ""
					switch uVal := reqObj["url"].(type) {
					case string:
						rawU = uVal
					case map[string]any:
						if rStr, ok := uVal["raw"].(string); ok && rStr != "" {
							rawU = rStr
						} else if pArr, ok := uVal["path"].([]any); ok {
							var segs []string
							for _, ps := range pArr {
								segs = append(segs, fmt.Sprint(ps))
							}
							rawU = "/" + strings.Join(segs, "/")
						}
					}
					rawU = strings.ReplaceAll(rawU, "{{baseUrl}}", "")
					rawU = strings.ReplaceAll(rawU, "{{base_url}}", "")
					bodyProps := make(map[string]any)
					var bodyRaw string
					if bObj, ok := reqObj["body"].(map[string]any); ok {
						bodyRaw, _ = bObj["raw"].(string)
					}
					if strings.Contains(strings.ToLower(rawU), "/graphql") && bodyRaw != "" {
						var gqlEnv map[string]any
						if json.Unmarshal([]byte(bodyRaw), &gqlEnv) == nil {
							if qStr, ok := gqlEnv["query"].(string); ok && strings.TrimSpace(qStr) != "" {
								discoveredGqlQueries = appendUniqueStrBoundedGo(discoveredGqlQueries, qStr, 12)
							}
						}
						continue
					}
					if bodyRaw != "" {
						_ = json.Unmarshal([]byte(bodyRaw), &bodyProps)
					}
					registerOp(meth, rawU, bodyProps, nil, extractIdsFromJsonPayloadGo(bodyRaw), false)
				}
			}
			if topItems, ok := pmDoc["item"].([]any); ok {
				walkItems(topItems)
			}
		}
	}

	// 3. Parse :8088 Live Proxy HAR JSON
	if strings.TrimSpace(req.ProxyHarJson) != "" {
		var harDoc struct {
			Log struct {
				Entries []struct {
					Request struct {
						Method   string `json:"method"`
						URL      string `json:"url"`
						PostData struct {
							Text string `json:"text"`
						} `json:"postData"`
					} `json:"request"`
					Response struct {
						Status  int `json:"status"`
						Content struct {
							Text string `json:"text"`
						} `json:"content"`
					} `json:"response"`
				} `json:"entries"`
			} `json:"log"`
		}
		if json.Unmarshal([]byte(req.ProxyHarJson), &harDoc) == nil {
			for _, ent := range harDoc.Log.Entries {
				uStr := strings.TrimSpace(ent.Request.URL)
				if strings.Contains(strings.ToLower(uStr), "/graphql") && ent.Request.PostData.Text != "" {
					var gqlEnv map[string]any
					if json.Unmarshal([]byte(ent.Request.PostData.Text), &gqlEnv) == nil {
						if qStr, ok := gqlEnv["query"].(string); ok && strings.TrimSpace(qStr) != "" {
							discoveredGqlQueries = appendUniqueStrBoundedGo(discoveredGqlQueries, qStr, 12)
						}
					}
					continue
				}
				bodyMap := make(map[string]any)
				if ent.Request.PostData.Text != "" {
					_ = json.Unmarshal([]byte(ent.Request.PostData.Text), &bodyMap)
				}
				obs := extractIdsFromJsonPayloadGo(ent.Response.Content.Text)
				registerOp(ent.Request.Method, uStr, bodyMap, nil, obs, false)
			}
		}
	}

	out := make([]ApiResourceNodeGo, 0, len(nodesMap))
	for _, n := range nodesMap {
		if len(n.PrivilegedProps) == 0 {
			n.PrivilegedProps = []string{"role", "is_admin"}
		}
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Depth != out[j].Depth {
			return out[i].Depth < out[j].Depth
		}
		return out[i].ResourceKey < out[j].ResourceKey
	})
	return out, discoveredGqlQueries
}

func normalizeBolaModeGo(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "stateful-sandbox") {
		return "stateful-sandbox"
	}
	return "readonly"
}

func isGraphqlMutationQueryGo(q string) bool {
	trimmed := strings.TrimSpace(q)
	low := strings.ToLower(trimmed)
	return strings.HasPrefix(low, "mutation") || strings.Contains(low, "mutation ") || strings.Contains(low, "mutation{")
}

func redactProxyForErrorGo(raw string) string {
	var clean strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r >= 0x20 && r != 0x7f {
			clean.WriteRune(r)
		}
	}
	s := clean.String()
	if schIdx := strings.Index(s, "://"); schIdx >= 0 {
		rest := s[schIdx+3:]
		endAuth := len(rest)
		if sl := strings.IndexAny(rest, "/?#"); sl >= 0 {
			endAuth = sl
		}
		if at := strings.LastIndex(rest[:endAuth], "@"); at >= 0 {
			s = s[:schIdx+3] + "***@" + rest[at+1:]
		}
		return truncateValidUTF8Go(s, 160)
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = "***@" + s[at+1:]
	}
	return truncateValidUTF8Go(s, 160)
}

func buildScopedApiHttpClientGo(
	proxyURL string,
	inScope []string,
	seedURLs []string,
	timeout time.Duration,
	forceH2 bool,
) (*http.Client, error) {
	px := strings.TrimSpace(proxyURL)
	if px == "" {
		px = getSocketProxyUrlGo()
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 5 * time.Second}
	if px != "" {
		_, _, pHostPort, ok := parseValidatedProxyUrlGo(px)
		if !ok {
			return nil, fmt.Errorf("invalid_or_unsafe_proxy_url: %s", redactProxyForErrorGo(px))
		}
		// Fail-closed preflight TCP connect check on proxy host:port
		pConn, dErr := net.DialTimeout("tcp", pHostPort, timeout)
		if dErr != nil {
			return nil, fmt.Errorf("proxy_unreachable_fail_closed: %w", dErr)
		}
		_ = pConn.Close()
	}
	dialFn, effPx, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, px, inScope, nil, seedURLs, nil,
	)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		},
		ForceAttemptHTTP2:   forceH2,
		DisableKeepAlives:   false,
		IdleConnTimeout:     5 * time.Second,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		DialContext:         dialFn,
	}
	configureTransportProxyFailClosedGo(tr, effPx)
	_ = hasProxy
	_ = allowLoopback
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func doApiRoleHttpGo(
	cli *http.Client,
	method string,
	fullURL string,
	roleHeaders map[string]string,
	bodyBytes []byte,
	contentType string,
	reqCounter *int,
	mutCounter *int,
) (int, http.Header, []byte, error) {
	pu, err := url.Parse(fullURL)
	if err != nil || pu == nil || pu.Host == "" {
		return 0, nil, nil, errors.New("invalid_url")
	}
	hNorm := normalizeHostTokenGo(pu.Hostname())
	if isCloudMetadataAddrGo(hNorm) {
		return 0, nil, nil, errors.New("cloud_metadata_blocked")
	}
	mUp := strings.ToUpper(strings.TrimSpace(method))
	if mUp != "GET" && mUp != "HEAD" && mUp != "OPTIONS" {
		if mutCounter != nil {
			*mutCounter++
		}
	}
	if reqCounter != nil {
		*reqCounter++
	}
	var bodyReader io.Reader
	if len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequest(mUp, fullURL, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range roleHeaders {
		kTrim := strings.TrimSpace(k)
		vTrim := strings.TrimSpace(v)
		if kTrim != "" && vTrim != "" && !strings.EqualFold(kTrim, "proxy-authorization") {
			req.Header.Set(kTrim, vTrim)
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
	return resp.StatusCode, resp.Header, raw, nil
}

func isValidJsonObjectRecordGo(status int, hdr http.Header, body []byte) (map[string]any, bool) {
	if status < 200 || status >= 300 || len(body) < 2 {
		return nil, false
	}
	ct := strings.ToLower(hdr.Get("Content-Type"))
	trimmed := strings.TrimSpace(string(body))
	if !strings.Contains(ct, "json") && !strings.HasPrefix(trimmed, "{") {
		return nil, false
	}
	if isAuthzErrorEnvelopeGo(trimmed) {
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || len(obj) == 0 {
		return nil, false
	}
	return obj, true
}

func instantiateItemURLGo(baseURL string, itemPath string, idVal string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	filled := strings.Replace(itemPath, "{id}", url.PathEscape(idVal), -1)
	if !strings.HasPrefix(filled, "/") {
		filled = "/" + filled
	}
	return base + filled
}

func flattenGraphqlDataLeavesGo(prefix string, val any, out map[string]string, depth int) {
	if depth > 8 || val == nil {
		return
	}
	switch tv := val.(type) {
	case map[string]any:
		for k, sub := range tv {
			if k == "__typename" {
				continue
			}
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			flattenGraphqlDataLeavesGo(next, sub, out, depth+1)
		}
	case []any:
		for i, sub := range tv {
			if i >= 5 {
				break
			}
			next := fmt.Sprintf("%s[%d]", prefix, i)
			flattenGraphqlDataLeavesGo(next, sub, out, depth+1)
		}
	case string:
		if strings.TrimSpace(tv) != "" {
			out[prefix] = strings.TrimSpace(tv)
		}
	case float64:
		out[prefix] = strconv.FormatFloat(tv, 'f', -1, 64)
	case bool:
		out[prefix] = strconv.FormatBool(tv)
	}
}

func verifyGraphql4RoleFieldDiffGo(
	cli *http.Client,
	gqlURL string,
	queries []string,
	req ApiCrudBolaRequestGo,
	reqCnt *int,
) []ActiveDastFinding {
	var findings []ActiveDastFinding
	seen := make(map[string]bool)
	if strings.TrimSpace(gqlURL) == "" {
		return findings
	}
	qList := queries
	if len(qList) == 0 {
		qList = []string{`query DeadHandReadCheck { me { id email role salary apiKey } }`}
	}

	callGql := func(q string, auth map[string]string) map[string]string {
		payload, _ := json.Marshal(map[string]any{"query": q})
		// Strictly read-only GraphQL query POST (never mutates when isGraphqlMutationQueryGo is rejected)
		if reqCnt != nil {
			*reqCnt++
		}
		pu, err := url.Parse(gqlURL)
		if err != nil || pu == nil || isCloudMetadataAddrGo(normalizeHostTokenGo(pu.Hostname())) {
			return nil
		}
		hReq, err := http.NewRequest("POST", gqlURL, bytes.NewReader(payload))
		if err != nil {
			return nil
		}
		hReq.Header.Set("Content-Type", "application/json")
		hReq.Header.Set("Accept", "application/json")
		for k, v := range auth {
			kTrim := strings.TrimSpace(k)
			vTrim := strings.TrimSpace(v)
			if kTrim != "" && vTrim != "" && !strings.EqualFold(kTrim, "proxy-authorization") {
				hReq.Header.Set(kTrim, vTrim)
			}
		}
		resp, err := cli.Do(hReq)
		if err != nil {
			return nil
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
		if resp.StatusCode != 200 {
			return nil
		}
		var env map[string]any
		if json.Unmarshal(raw, &env) != nil {
			return nil
		}
		dataObj, ok := env["data"].(map[string]any)
		if !ok || len(dataObj) == 0 {
			return nil
		}
		leaves := make(map[string]string)
		flattenGraphqlDataLeavesGo("", dataObj, leaves, 0)
		return leaves
	}

	for _, q := range qList {
		if isGraphqlMutationQueryGo(q) {
			continue
		}
		ownerAuth := req.RoleAAuth
		ownerLabel := "Role-A"
		if len(ownerAuth) == 0 {
			ownerAuth = req.AdminAuth
			ownerLabel = "Admin"
		}
		if len(ownerAuth) == 0 {
			continue
		}
		ownerLeaves := callGql(q, ownerAuth)
		if len(ownerLeaves) == 0 {
			continue
		}
		anonLeaves := callGql(q, nil)
		var roleBLeaves map[string]string
		if len(req.RoleBAuth) > 0 {
			roleBLeaves = callGql(q, req.RoleBAuth)
		}

		for fPath, ownerVal := range ownerLeaves {
			if !isSensitiveGraphqlLeafGo(fPath) {
				continue
			}
			if anonVal, okA := anonLeaves[fPath]; okA && anonVal == ownerVal && !seen["anon:"+fPath] {
				seen["anon:"+fPath] = true
				findings = append(findings, ActiveDastFinding{
					Agent:       "DEADHAND-Schema",
					Title:       fmt.Sprintf("[CONFIRMED] Unauthenticated GraphQL Nested Sensitive Field Exposure (%s)", fPath),
					Category:    "GraphQL Field-Level Authorization Bypass",
					Severity:    "High",
					CVSS:        8.2,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					CWE:         "CWE-200",
					OWASP:       "API3:2023 - Broken Object Property Level Authorization",
					Asset:       gqlURL,
					Evidence:    fmt.Sprintf("GraphQL leaf data.%s exposed identical non-null sensitive value to Anon and %s", fPath, ownerLabel),
					RootCause:   "GraphQL resolver maydon (field) darajasida autentifikatsiya va mulkdorlik direktivasini tekshirmaydi.",
					Remediation: "Har bir maxfiy GraphQL resolver maydoniga `@auth(requires: ...)` direktivasi va field-level avtorizatsiya qo'shing.",
					QoD:         96,
				})
				continue
			}
			if roleBVal, okB := roleBLeaves[fPath]; okB && roleBVal == ownerVal && !seen["roleb:"+fPath] {
				seen["roleb:"+fPath] = true
				findings = append(findings, ActiveDastFinding{
					Agent:       "DEADHAND-Schema",
					Title:       fmt.Sprintf("[CONFIRMED] Cross-Role GraphQL Nested Field BOLA/BOPLA (data.%s)", fPath),
					Category:    "Broken Object Property Level Authorization (GraphQL)",
					Severity:    "High",
					CVSS:        8.5,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
					CWE:         "CWE-285",
					OWASP:       "API3:2023 - Broken Object Property Level Authorization",
					Asset:       gqlURL,
					Evidence:    fmt.Sprintf("GraphQL leaf data.%s returned identical private value to %s and Role-B (Anon denied)", fPath, ownerLabel),
					RootCause:   "GraphQL nested resolver ob'ekt egasi (Role-A vs Role-B) va field-level ruxsatlarni tekshirmaydi.",
					Remediation: "GraphQL DataLoader va field resolver'larda `ctx.UserID == record.OwnerID` hamda rol siyosatini majburiy tekshiring.",
					QoD:         96,
				})
			}
		}
	}
	return findings
}

func writeHpackIntGo(b *bytes.Buffer, prefixBits uint, firstMask byte, val int) {
	limit := (1 << prefixBits) - 1
	if val < limit {
		b.WriteByte(firstMask | byte(val))
		return
	}
	b.WriteByte(firstMask | byte(limit))
	rem := val - limit
	for rem >= 128 {
		b.WriteByte(byte((rem & 0x7f) | 0x80))
		rem >>= 7
	}
	b.WriteByte(byte(rem))
}

func encodeHpackLiteralNoIndexGo(name string, val string) []byte {
	var b bytes.Buffer
	b.WriteByte(0x00)
	writeHpackIntGo(&b, 7, 0x00, len(name))
	b.WriteString(name)
	writeHpackIntGo(&b, 7, 0x00, len(val))
	b.WriteString(val)
	return b.Bytes()
}

func writeH2FrameGo(w io.Writer, frameType byte, flags byte, streamID uint32, payload []byte) error {
	var hdr [9]byte
	l := len(payload)
	hdr[0] = byte(l >> 16)
	hdr[1] = byte(l >> 8)
	hdr[2] = byte(l)
	hdr[3] = frameType
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:9], streamID&0x7fffffff)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if l > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readHpackIntGo(buf []byte, prefixBits uint) (int, int, bool) {
	if len(buf) == 0 {
		return 0, 0, false
	}
	mask := byte((1 << prefixBits) - 1)
	v := int(buf[0] & mask)
	if v < int(mask) {
		return v, 1, true
	}
	shift := uint(0)
	for i := 1; i < len(buf) && i < 6; i++ {
		b := buf[i]
		v += int(b&0x7f) << shift
		if (b & 0x80) == 0 {
			return v, i + 1, true
		}
		shift += 7
	}
	return 0, 0, false
}

func parseHpackGrpcStatusGo(block []byte) (int, bool) {
	// Handles literal ASCII and RFC 7541 Appendix B Huffman `grpc-status` representations
	extractAfterKey := func(rest []byte) (int, bool) {
		if len(rest) < 2 {
			return -1, false
		}
		isHuff := (rest[0] & 0x80) != 0
		vLen, consumed, ok := readHpackIntGo(rest, 7)
		if !ok || vLen <= 0 || consumed+vLen > len(rest) {
			return -1, false
		}
		valB := rest[consumed : consumed+vLen]
		if !isHuff {
			if st, err := strconv.Atoi(strings.TrimSpace(string(valB))); err == nil {
				return st, true
			}
			return -1, false
		}
		if len(valB) == 1 {
			switch valB[0] {
			case 0x07:
				return 0, true
			case 0x63:
				return 1, true
			case 0x73:
				return 2, true
			case 0xef:
				return 7, true
			}
		} else if len(valB) == 2 && valB[0] == 0x63 {
			switch valB[1] {
			case 0x97:
				return 12, true
			case 0xaf:
				return 16, true
			}
		}
		return -1, false
	}
	if idx := bytes.Index(block, []byte("grpc-status")); idx >= 0 {
		if st, ok := extractAfterKey(block[idx+len("grpc-status"):]); ok {
			return st, true
		}
	}
	huffKey := []byte{0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f}
	if idx := bytes.Index(block, huffKey); idx >= 0 {
		if st, ok := extractAfterKey(block[idx+len(huffKey):]); ok {
			return st, true
		}
	}
	return -1, false
}

func invokeNativeGrpcH2cUnaryGo(
	hostPort string,
	rpcPath string,
	protoMsg []byte,
	authHeaders map[string]string,
	proxyURL string,
	inScope []string,
	timeout time.Duration,
) ([]byte, int, bool, error) {
	hostOnly, _, errS := net.SplitHostPort(hostPort)
	if errS != nil {
		hostOnly = hostPort
	}
	hNorm := normalizeHostTokenGo(hostOnly)
	if isCloudMetadataAddrGo(hNorm) {
		return nil, -1, false, errors.New("cloud_metadata_blocked")
	}
	if len(inScope) > 0 && !isHostInScopeReconGo(hNorm, inScope, nil) {
		return nil, -1, false, errors.New("grpc_target_out_of_scope")
	}
	conn, dErr := dialExplicitOrGlobalProxyTcpGo(hostPort, strings.TrimSpace(proxyURL), timeout)
	if dErr != nil {
		return nil, -1, false, dErr
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. RFC 7540 HTTP/2 Client Connection Preface + empty SETTINGS
	if _, err := conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")); err != nil {
		return nil, -1, false, err
	}
	if err := writeH2FrameGo(conn, 0x04, 0x00, 0, nil); err != nil {
		return nil, -1, false, err
	}

	// 2. HEADERS frame on stream 1 (`:method POST`, `:scheme http`, `:path`, `:authority`, `content-type`, `te`)
	var hp bytes.Buffer
	hp.Write(encodeHpackLiteralNoIndexGo(":method", "POST"))
	hp.Write(encodeHpackLiteralNoIndexGo(":scheme", "http"))
	hp.Write(encodeHpackLiteralNoIndexGo(":path", rpcPath))
	hp.Write(encodeHpackLiteralNoIndexGo(":authority", hostPort))
	hp.Write(encodeHpackLiteralNoIndexGo("content-type", "application/grpc"))
	hp.Write(encodeHpackLiteralNoIndexGo("te", "trailers"))
	for k, v := range authHeaders {
		kl := strings.ToLower(strings.TrimSpace(k))
		vt := strings.TrimSpace(v)
		if kl != "" && vt != "" && kl != "proxy-authorization" && !strings.HasPrefix(kl, ":") &&
			!strings.ContainsAny(kl, "\r\n\x00") && !strings.ContainsAny(vt, "\r\n\x00") &&
			len(kl) < 64 && len(vt) <= 8192 {
			hp.Write(encodeHpackLiteralNoIndexGo(kl, vt))
		}
	}
	if err := writeH2FrameGo(conn, 0x01, 0x04, 1, hp.Bytes()); err != nil {
		return nil, -1, false, err
	}

	// 3. DATA frame (`END_STREAM=0x01`) carrying 5-byte gRPC frame (`0x00` + uint32 len + protoMsg)
	grpcWire := make([]byte, 5+len(protoMsg))
	grpcWire[0] = 0x00
	binary.BigEndian.PutUint32(grpcWire[1:5], uint32(len(protoMsg)))
	copy(grpcWire[5:], protoMsg)
	if err := writeH2FrameGo(conn, 0x00, 0x01, 1, grpcWire); err != nil {
		return nil, -1, false, err
	}

	// 4. Read HTTP/2 frames until stream 1 END_STREAM
	var dataBuf bytes.Buffer
	grpcStatus := -1
	hasStatus := false
	for frames := 0; frames < 24; frames++ {
		var fHdr [9]byte
		if _, err := io.ReadFull(conn, fHdr[:]); err != nil {
			break
		}
		fLen := int(fHdr[0])<<16 | int(fHdr[1])<<8 | int(fHdr[2])
		if fLen > 262144 {
			return nil, -1, false, errors.New("h2_frame_too_large")
		}
		fType := fHdr[3]
		fFlags := fHdr[4]
		fStream := binary.BigEndian.Uint32(fHdr[5:9]) & 0x7fffffff
		payload := make([]byte, fLen)
		if fLen > 0 {
			if _, err := io.ReadFull(conn, payload); err != nil {
				break
			}
		}
		if fType == 0x04 && (fFlags&0x01) == 0 {
			_ = writeH2FrameGo(conn, 0x04, 0x01, 0, nil)
			continue
		}
		if fStream == 1 && (fType == 0x01 || fType == 0x09) {
			hdrBlock := payload
			if fType == 0x01 {
				if (fFlags & 0x08) != 0 {
					if len(hdrBlock) < 1 {
						break
					}
					padLen := int(hdrBlock[0])
					if 1+padLen > len(hdrBlock) {
						break
					}
					hdrBlock = hdrBlock[1 : len(hdrBlock)-padLen]
				}
				if (fFlags & 0x20) != 0 {
					if len(hdrBlock) < 5 {
						break
					}
					hdrBlock = hdrBlock[5:]
				}
			}
			if st, ok := parseHpackGrpcStatusGo(hdrBlock); ok {
				grpcStatus = st
				hasStatus = true
			}
			if fType == 0x01 && (fFlags&0x01) != 0 {
				break
			}
		} else if fStream == 1 && fType == 0x00 {
			dataBuf.Write(payload)
			if (fFlags & 0x01) != 0 {
				break
			}
		} else if fType == 0x03 || fType == 0x07 {
			break
		}
	}
	rawGrpc := dataBuf.Bytes()
	var msgOut []byte
	if len(rawGrpc) >= 5 && rawGrpc[0] == 0x00 {
		mLen := int(binary.BigEndian.Uint32(rawGrpc[1:5]))
		if mLen >= 0 && 5+mLen <= len(rawGrpc) {
			msgOut = rawGrpc[5 : 5+mLen]
		}
	}
	return msgOut, grpcStatus, hasStatus, nil
}

func extractProtobufServiceNamesGo(protoBytes []byte) []string {
	var services []string
	// Extract printable dotted identifiers `pkg.ServiceName` from ServerReflectionResponse
	i := 0
	for i < len(protoBytes) {
		b := protoBytes[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
			start := i
			hasDot := false
			for i < len(protoBytes) {
				c := protoBytes[i]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' {
					if c == '.' {
						hasDot = true
					}
					i++
				} else {
					break
				}
			}
			tok := string(protoBytes[start:i])
			if hasDot && len(tok) >= 6 && len(tok) <= 128 &&
				!strings.HasPrefix(tok, "grpc.reflection.") && !strings.HasPrefix(tok, "grpc.health.") {
				services = appendUniqueStrBoundedGo(services, tok, 32)
			}
			continue
		}
		i++
	}
	return services
}

func verifyNativeGrpcReflectionAndAuthzGo(
	h2Cli *http.Client,
	req ApiCrudBolaRequestGo,
	reqCnt *int,
) ([]string, []ActiveDastFinding) {
	var svcs []string
	var findings []ActiveDastFinding
	grpcBase := strings.TrimRight(strings.TrimSpace(req.GrpcURL), "/")
	if grpcBase == "" {
		return nil, nil
	}
	pu, err := url.Parse(grpcBase)
	if err != nil || pu == nil || pu.Host == "" {
		return nil, nil
	}
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	hostPort := pu.Host
	if pu.Port() == "" {
		defPort := "80"
		if strings.EqualFold(pu.Scheme, "https") {
			defPort = "443"
		}
		hostPort = net.JoinHostPort(pu.Hostname(), defPort)
	}

	callGrpc := func(rpcPath string, msg []byte, auth map[string]string) ([]byte, int, bool) {
		if reqCnt != nil {
			*reqCnt++
		}
		if strings.EqualFold(pu.Scheme, "https") {
			gWire := make([]byte, 5+len(msg))
			gWire[0] = 0x00
			binary.BigEndian.PutUint32(gWire[1:5], uint32(len(msg)))
			copy(gWire[5:], msg)
			hReq, errR := http.NewRequest("POST", grpcBase+rpcPath, bytes.NewReader(gWire))
			if errR != nil {
				return nil, -1, false
			}
			hReq.Header.Set("Content-Type", "application/grpc")
			hReq.Header.Set("TE", "trailers")
			for k, v := range auth {
				kTrim := strings.TrimSpace(k)
				vTrim := strings.TrimSpace(v)
				if kTrim != "" && vTrim != "" && !strings.EqualFold(kTrim, "proxy-authorization") {
					hReq.Header.Set(kTrim, vTrim)
				}
			}
			resp, errD := h2Cli.Do(hReq)
			if errD != nil {
				return nil, -1, false
			}
			defer resp.Body.Close()
			rawB, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
			stStr := strings.TrimSpace(resp.Header.Get("Grpc-Status"))
			if stStr == "" && resp.Trailer != nil {
				stStr = strings.TrimSpace(resp.Trailer.Get("Grpc-Status"))
			}
			st, errI := strconv.Atoi(stStr)
			if errI != nil {
				return nil, -1, false
			}
			var msgOut []byte
			if len(rawB) >= 5 && rawB[0] == 0x00 {
				mLen := int(binary.BigEndian.Uint32(rawB[1:5]))
				if mLen >= 0 && 5+mLen <= len(rawB) {
					msgOut = rawB[5 : 5+mLen]
				}
			}
			return msgOut, st, true
		}
		msgOut, st, ok, errH2 := invokeNativeGrpcH2cUnaryGo(hostPort, rpcPath, msg, auth, req.ProxyURL, req.InScopeHosts, timeout)
		if errH2 != nil || !ok {
			return nil, -1, false
		}
		return msgOut, st, true
	}

	// Protobuf ServerReflectionRequest{ list_services: "*" } -> 0x3a, 0x01, '*'
	listReq := []byte{0x3a, 0x01, '*'}
	for _, reflPath := range []string{
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
	} {
		data, st, ok := callGrpc(reflPath, listReq, nil)
		if !ok || st != 0 || len(data) == 0 {
			continue
		}
		svcs = extractProtobufServiceNamesGo(data)
		if len(svcs) == 0 {
			continue
		}
		findings = append(findings, ActiveDastFinding{
			Agent:       "DEADHAND-Protocol",
			Title:       fmt.Sprintf("[CONFIRMED] Unauthenticated Native gRPC ServerReflection Exposed (%s)", grpcBase+reflPath),
			Category:    "gRPC HTTP/2 Reflection & Service Schema Exposure",
			Severity:    "Medium",
			CVSS:        6.5,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
			CWE:         "CWE-200",
			OWASP:       "API8:2023 - Security Misconfiguration",
			Asset:       grpcBase + reflPath,
			Evidence:    fmt.Sprintf("gRPC ServerReflectionInfo returned grpc-status=0 listing %d services: %s", len(svcs), strings.Join(svcs, ", ")),
			RootCause:   "gRPC HTTP/2 (`h2`/`h2c`) serverida `ServerReflection` xizmati autentifikatsiyasiz ochiq qoldirilgan.",
			Remediation: "Production muhitida gRPC reflection'ni o'chiring yoki `UnaryServerInterceptor`/`StreamServerInterceptor` orqali mTLS/JWT talab qiling.",
			QoD:         96,
		})
		break
	}

	// Read-only unary posture check on discovered privileged gRPC services
	for _, svc := range svcs {
		if !isPrivilegedGrpcWebPathGo(svc) {
			continue
		}
		for _, meth := range []string{"GetConfig", "ListSecrets", "GetAdminStatus", "GetAccount"} {
			rpcP := "/" + svc + "/" + meth
			anonData, anonSt, anonOk := callGrpc(rpcP, nil, nil)
			if anonOk && anonSt == 0 && len(anonData) > 0 {
				findings = append(findings, ActiveDastFinding{
					Agent:       "DEADHAND-Protocol",
					Title:       fmt.Sprintf("[CONFIRMED] Unauthenticated Privileged gRPC Method Access (%s)", rpcP),
					Category:    "Missing Function/Object Authorization (gRPC HTTP/2)",
					Severity:    "High",
					CVSS:        8.6,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
					CWE:         "CWE-862",
					OWASP:       "API5:2023 - Broken Function Level Authorization",
					Asset:       grpcBase + rpcP,
					Evidence:    fmt.Sprintf("Unauthenticated gRPC unary call %s returned grpc-status=0 (%dB protobuf payload)", rpcP, len(anonData)),
					RootCause:   "Imtiyozli gRPC unary metodida autentifikatsiya va RBAC tekshiruvchi server interceptor yo'q.",
					Remediation: "Barcha imtiyozli gRPC xizmatlariga JWT/mTLS va RBAC tekshiruvchi `grpc.UnaryInterceptor` ulang.",
					QoD:         96,
				})
				break
			}
		}
	}
	return svcs, findings
}

func RunApiCrudBolaAuditGo(req ApiCrudBolaRequestGo) ApiCrudBolaReportGo {
	mode := normalizeBolaModeGo(req.BolaMode)
	tMs := req.TimeoutMs
	if tMs < 300 || tMs > 15000 {
		tMs = 3000
	}
	tDur := time.Duration(tMs) * time.Millisecond

	var apiSeeds []string
	for _, su := range []string{req.BaseURL, req.GraphqlURL, req.GrpcURL} {
		if strings.TrimSpace(su) != "" {
			apiSeeds = append(apiSeeds, strings.TrimSpace(su))
		}
	}
	cli, err := buildScopedApiHttpClientGo(req.ProxyURL, req.InScopeHosts, apiSeeds, tDur, false)
	if err != nil {
		return ApiCrudBolaReportGo{
			ABI:      1000,
			OK:       false,
			Error:    err.Error(),
			BolaMode: mode,
			Findings: []ActiveDastFinding{},
		}
	}
	defer cli.CloseIdleConnections()
	h2Cli, errH2 := buildScopedApiHttpClientGo(req.ProxyURL, req.InScopeHosts, apiSeeds, tDur, true)
	if errH2 != nil {
		return ApiCrudBolaReportGo{
			ABI:      1000,
			OK:       false,
			Error:    errH2.Error(),
			BolaMode: mode,
			Findings: []ActiveDastFinding{},
		}
	}
	defer h2Cli.CloseIdleConnections()

	dag, discoveredGql := BuildApiResourceDagGo(req)
	rep := ApiCrudBolaReportGo{
		ABI:                 1000,
		OK:                  true,
		BolaMode:            mode,
		ResourcesDiscovered: len(dag),
		ResourceDag:         dag,
		Findings:            make([]ActiveDastFinding, 0),
	}

	baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	if baseURL != "" {
		for idx := range dag {
			node := &dag[idx]

			// 1. Admin-only list/item BFLA read check (`GET` only — allowed in both readonly & stateful-sandbox)
			if node.AdminOnly && node.ListPath != "" {
				listU := baseURL + node.ListPath
				anonSt, _, _, _ := doApiRoleHttpGo(cli, "GET", listU, nil, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)
				adminSt, adminHdr, adminBody, _ := doApiRoleHttpGo(cli, "GET", listU, req.AdminAuth, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)
				_, adminOk := isValidJsonObjectRecordGo(adminSt, adminHdr, adminBody)
				if !adminOk && adminSt == 200 {
					var adminArr []any
					if json.Unmarshal(adminBody, &adminArr) == nil && len(adminArr) > 0 {
						adminOk = true
					}
				}
				if anonSt >= 400 && adminOk && len(req.RoleBAuth) > 0 {
					rbSt, rbHdr, rbBody, _ := doApiRoleHttpGo(cli, "GET", listU, req.RoleBAuth, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)
					_, rbOk := isValidJsonObjectRecordGo(rbSt, rbHdr, rbBody)
					if !rbOk && rbSt == 200 {
						var rbArr []any
						if json.Unmarshal(rbBody, &rbArr) == nil && len(rbArr) > 0 {
							rbOk = true
						}
					}
					if rbOk && len(rbBody) > 4 {
						rep.Findings = append(rep.Findings, ActiveDastFinding{
							Agent:       "DEADHAND-Schema",
							Title:       fmt.Sprintf("[CONFIRMED] 4-Role Admin Endpoint BFLA Bypass (GET %s)", node.ListPath),
							Category:    "Broken Function Level Authorization (BFLA)",
							Severity:    "High",
							CVSS:        8.3,
							Vector:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
							CWE:         "CWE-285",
							OWASP:       "API5:2023 - Broken Function Level Authorization",
							Asset:       listU,
							Evidence:    fmt.Sprintf("GET %s | Anon=%d, Admin=%d (%dB), Low-Priv Role-B=%d (%dB JSON)", node.ListPath, anonSt, adminSt, len(adminBody), rbSt, len(rbBody)),
							RootCause:   "Ma'muriy (admin) API marshrutida faqat autentifikatsiya tekshirilib, rol darajasi (RBAC) tekshirilmagan.",
							Remediation: "Admin marshrutlarida qat'iy RBAC middleware (`requireRole('admin')`) qo'llang.",
							QoD:         96,
						})
					}
				}
			}

			// 2. Read-only 4-Role BOLA check on observed IDs (runs in BOTH readonly & stateful-sandbox)
			if node.ItemPath != "" && len(node.ObservedIDs) > 0 && len(req.RoleAAuth) > 0 && len(req.RoleBAuth) > 0 && !isPublicCatalogRouteGo(node.ResourceKey) {
				testID := node.ObservedIDs[0]
				itemU := instantiateItemURLGo(baseURL, node.ItemPath, testID)
				// Soft-200 negative baseline with bogus ID
				bogusU := instantiateItemURLGo(baseURL, node.ItemPath, "deadhand_nonexistent_999991")
				bogusSt, _, bogusBody, _ := doApiRoleHttpGo(cli, "GET", bogusU, req.RoleAAuth, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)

				anonSt, _, _, _ := doApiRoleHttpGo(cli, "GET", itemU, nil, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)
				raSt, raHdr, raBody, _ := doApiRoleHttpGo(cli, "GET", itemU, req.RoleAAuth, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)
				raObj, raOk := isValidJsonObjectRecordGo(raSt, raHdr, raBody)
				if anonSt >= 400 && raOk && (bogusSt != 200 || !bytes.Equal(bogusBody, raBody)) {
					rbSt, rbHdr, rbBody, _ := doApiRoleHttpGo(cli, "GET", itemU, req.RoleBAuth, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)
					rbObj, rbOk := isValidJsonObjectRecordGo(rbSt, rbHdr, rbBody)
					extractRecId := func(m map[string]any) (string, bool) {
						for _, k := range []string{"id", "_id", "uuid"} {
							if v, ok := m[k]; ok && v != nil {
								s := strings.TrimSpace(fmt.Sprint(v))
								if s != "" && s != "<nil>" {
									return s, true
								}
							}
						}
						for k, v := range m {
							kl := strings.ToLower(k)
							if (strings.HasSuffix(kl, "_id") || strings.HasSuffix(k, "Id")) && v != nil {
								s := strings.TrimSpace(fmt.Sprint(v))
								if s == testID {
									return s, true
								}
							}
						}
						return "", false
					}
					raID, raHasID := extractRecId(raObj)
					rbID, rbHasID := extractRecId(rbObj)
					if rbOk && raHasID && rbHasID && raID == rbID && bytes.Equal(bytes.TrimSpace(raBody), bytes.TrimSpace(rbBody)) {
						rep.Findings = append(rep.Findings, ActiveDastFinding{
							Agent:       "DEADHAND-Schema",
							Title:       fmt.Sprintf("[CONFIRMED] 4-Role Read-Only Object BOLA (GET %s)", node.ItemPath),
							Category:    "Broken Object Level Authorization (BOLA)",
							Severity:    "High",
							CVSS:        8.6,
							Vector:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
							CWE:         "CWE-639",
							OWASP:       "API1:2023 - Broken Object Level Authorization",
							Asset:       itemU,
							Evidence:    fmt.Sprintf("GET %s | Anon=%d, Bogus=%d, Role-A=%d (%dB), Role-B=%d (%dB identical record)", itemU, anonSt, bogusSt, raSt, len(raBody), rbSt, len(rbBody)),
							RootCause:   "Ob'ekt identifikatori orqali o'qishda resurs egasi (`owner_id` / `tenant_id`) joriy sessiya bilan solishtirilmagan.",
							Remediation: "Ma'lumotlar bazasi so'roviga majburiy tenant/owner filtrini (`WHERE id = $1 AND tenant_id = $2`) qo'shing.",
							QoD:         97,
						})
					}
				}
			}

			// 3. Opt-in `stateful-sandbox` CRUD + BOPLA Mass-Assignment lifecycle (NEVER runs in `readonly`!)
			if mode == "stateful-sandbox" && node.CreatePath != "" && node.ItemPath != "" && len(req.RoleAAuth) > 0 {
				createPayload := make(map[string]any, len(node.WritableProps)+1)
				for k, v := range node.WritableProps {
					createPayload[k] = v
				}
				if len(createPayload) == 0 {
					createPayload["title"] = "deadhand_sandbox_probe"
				}
				createBytes, _ := json.Marshal(createPayload)
				cSt, cHdr, cBody, cErr := doApiRoleHttpGo(
					cli, "POST", baseURL+node.CreatePath, req.RoleAAuth,
					createBytes, "application/json", &rep.RequestsExecuted, &rep.MutationsExecuted,
				)
				if cErr != nil || (cSt != 200 && cSt != 201) {
					continue
				}
				createdIDs := extractIdsFromJsonPayloadGo(string(cBody))
				if len(createdIDs) == 0 {
					if loc := strings.TrimSpace(cHdr.Get("Location")); loc != "" {
						_, _, _, locID := canonicalizeApiEndpointPathGo(loc)
						if locID != "" {
							createdIDs = []string{locID}
						}
					}
				}
				if len(createdIDs) == 0 {
					continue
				}
				newID := createdIDs[0]
				itemU := instantiateItemURLGo(baseURL, node.ItemPath, newID)

				// 3a. BOPLA / Mass-Assignment check via Role-A update injecting privileged property
				updMethod := node.UpdateMethod
				if updMethod == "" {
					updMethod = "PATCH"
				}
				privKey := "is_admin"
				var privInjectVal any = true
				if len(node.PrivilegedProps) > 0 {
					privKey = node.PrivilegedProps[0]
					if strings.Contains(strings.ToLower(privKey), "role") {
						privInjectVal = "admin"
					}
				}
				boplaMap := map[string]any{privKey: privInjectVal}
				for k, v := range createPayload {
					boplaMap[k] = v
				}
				boplaBytes, _ := json.Marshal(boplaMap)
				uSt, _, _, _ := doApiRoleHttpGo(
					cli, updMethod, itemU, req.RoleAAuth,
					boplaBytes, "application/json", &rep.RequestsExecuted, &rep.MutationsExecuted,
				)
				if uSt >= 200 && uSt < 300 {
					vSt, vHdr, vBody, _ := doApiRoleHttpGo(cli, "GET", itemU, req.RoleAAuth, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)
					if vObj, okV := isValidJsonObjectRecordGo(vSt, vHdr, vBody); okV {
						if gotV, hasPriv := vObj[privKey]; hasPriv && fmt.Sprint(gotV) == fmt.Sprint(privInjectVal) {
							rep.Findings = append(rep.Findings, ActiveDastFinding{
								Agent:       "DEADHAND-Schema",
								Title:       fmt.Sprintf("[CONFIRMED] Stateful BOPLA / Mass-Assignment Persisted (`%s` on %s %s)", privKey, updMethod, node.ItemPath),
								Category:    "Broken Object Property Level Authorization (BOPLA / Mass Assignment)",
								Severity:    "High",
								CVSS:        8.8,
								Vector:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
								CWE:         "CWE-915",
								OWASP:       "API3:2023 - Broken Object Property Level Authorization",
								Asset:       itemU,
								Evidence:    fmt.Sprintf("Role-A %s %s injected privileged field %s=%v and subsequent GET confirmed persistence", updMethod, itemU, privKey, privInjectVal),
								RootCause:   "API kiruvchi JSON tanasini ruxsat etilgan DTO/allowlist sxemasisiz to'g'ridan-to'g'ri ORM modeliga bog'laydi.",
								Remediation: "Kiruvchi DTO sxemalarida qat'iy maydon allowlist'ini qo'llang va `role`/`is_admin`/`tenant_id` maydonlarini serverda belgilang.",
								QoD:         98,
							})
						}
					}
				}

				// 3b. Cross-Tenant Write & Delete BOLA via Role-B, followed by guaranteed Role-A cleanup
				deletedByRoleB := false
				if len(req.RoleBAuth) > 0 {
					rbPatch, _ := json.Marshal(map[string]any{"title": "role_b_tamper_probe"})
					rbUpdSt, _, _, _ := doApiRoleHttpGo(
						cli, updMethod, itemU, req.RoleBAuth,
						rbPatch, "application/json", &rep.RequestsExecuted, &rep.MutationsExecuted,
					)
					if rbUpdSt >= 200 && rbUpdSt < 300 {
						rep.Findings = append(rep.Findings, ActiveDastFinding{
							Agent:       "DEADHAND-Schema",
							Title:       fmt.Sprintf("[CONFIRMED] Cross-Tenant Write BOLA (%s %s)", updMethod, node.ItemPath),
							Category:    "Broken Object Level Authorization (Write BOLA)",
							Severity:    "Critical",
							CVSS:        9.1,
							Vector:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
							CWE:         "CWE-639",
							OWASP:       "API1:2023 - Broken Object Level Authorization",
							Asset:       itemU,
							Evidence:    fmt.Sprintf("Role-B %s on Role-A sandbox resource %s succeeded with HTTP %d", updMethod, itemU, rbUpdSt),
							RootCause:   "Yangilash (PUT/PATCH) handler'i ob'ekt egasini joriy foydalanuvchi bilan solishtirmaydi.",
							Remediation: "PUT/PATCH operatsiyalarida ob'ektning `owner_id`/`tenant_id` maydonini atomik tarzda tekshiring.",
							QoD:         98,
						})
					}
					if node.HasDelete {
						rbDelSt, _, _, _ := doApiRoleHttpGo(
							cli, "DELETE", itemU, req.RoleBAuth,
							nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted,
						)
						if rbDelSt == 200 || rbDelSt == 202 || rbDelSt == 204 {
							chkSt, _, _, _ := doApiRoleHttpGo(cli, "GET", itemU, req.RoleAAuth, nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted)
							if chkSt == 404 || chkSt == 410 {
								deletedByRoleB = true
								rep.SandboxCleaned++
								rep.Findings = append(rep.Findings, ActiveDastFinding{
									Agent:       "DEADHAND-Schema",
									Title:       fmt.Sprintf("[CONFIRMED] Cross-Tenant Destructive Delete BOLA (DELETE %s)", node.ItemPath),
									Category:    "Broken Object Level Authorization (Delete BOLA)",
									Severity:    "Critical",
									CVSS:        9.1,
									Vector:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H",
									CWE:         "CWE-639",
									OWASP:       "API1:2023 - Broken Object Level Authorization",
									Asset:       itemU,
									Evidence:    fmt.Sprintf("Role-B DELETE on Role-A sandbox resource %s returned HTTP %d and subsequent Role-A GET returned %d", itemU, rbDelSt, chkSt),
									RootCause:   "DELETE endpointi resurs egasini tekshirmasdan o'chirishga ruxsat beradi.",
									Remediation: "DELETE so'rovlarida ob'ekt mulkdorligi va tenant chegarasini majburiy tekshiring.",
									QoD:         99,
								})
							}
						}
					}
				}
				if !deletedByRoleB {
					clSt, _, _, _ := doApiRoleHttpGo(
						cli, "DELETE", itemU, req.RoleAAuth,
						nil, "", &rep.RequestsExecuted, &rep.MutationsExecuted,
					)
					if clSt >= 200 && clSt < 300 {
						rep.SandboxCleaned++
					}
				}
			}
		}
	}

	// 4. GraphQL Nested-Field 4-Role Diffing (strictly read-only queries)
	gqlQueries := append([]string(nil), req.GraphqlQueries...)
	for _, dq := range discoveredGql {
		gqlQueries = appendUniqueStrBoundedGo(gqlQueries, dq, 16)
	}
	if strings.TrimSpace(req.GraphqlURL) != "" {
		gqlHits := verifyGraphql4RoleFieldDiffGo(cli, req.GraphqlURL, gqlQueries, req, &rep.RequestsExecuted)
		rep.Findings = append(rep.Findings, gqlHits...)
	}

	// 5. Native HTTP/2 (`h2` & `h2c`) gRPC Server Reflection + Unary AuthZ Verification
	if strings.TrimSpace(req.GrpcURL) != "" {
		svcs, grpcHits := verifyNativeGrpcReflectionAndAuthzGo(h2Cli, req, &rep.RequestsExecuted)
		rep.GrpcServices = svcs
		rep.Findings = append(rep.Findings, grpcHits...)
	}

	return rep
}

func RunApiCrudBolaFromBytesGo(raw []byte) (ApiCrudBolaReportGo, error) {
	var req ApiCrudBolaRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return ApiCrudBolaReportGo{ABI: 1000, OK: false, Error: err.Error()}, err
	}
	return RunApiCrudBolaAuditGo(req), nil
}

func RunApiCrudBolaFromFileGo(path string) (ApiCrudBolaReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return ApiCrudBolaReportGo{ABI: 1000, OK: false, Error: err.Error()}, err
	}
	return RunApiCrudBolaFromBytesGo(raw)
}

func serveMockGrpcH2cReflectionConnGo(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	preface := make([]byte, 24)
	if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
		return
	}
	_ = writeH2FrameGo(conn, 0x04, 0x00, 0, nil)
	rpcPath := ""
	hasAuth := false
	for i := 0; i < 16; i++ {
		var fHdr [9]byte
		if _, err := io.ReadFull(conn, fHdr[:]); err != nil {
			return
		}
		fLen := int(fHdr[0])<<16 | int(fHdr[1])<<8 | int(fHdr[2])
		fType := fHdr[3]
		fFlags := fHdr[4]
		fStream := binary.BigEndian.Uint32(fHdr[5:9]) & 0x7fffffff
		payload := make([]byte, fLen)
		if fLen > 0 {
			if _, err := io.ReadFull(conn, payload); err != nil {
				return
			}
		}
		if fType == 0x04 && (fFlags&0x01) == 0 {
			_ = writeH2FrameGo(conn, 0x04, 0x01, 0, nil)
		}
		if fStream == 1 && fType == 0x01 {
			if bytes.Contains(payload, []byte("authorization")) {
				hasAuth = true
			}
			if idx := bytes.Index(payload, []byte(":path")); idx >= 0 {
				rest := payload[idx+5:]
				if len(rest) >= 2 {
					pLen := int(rest[0] & 0x7f)
					if pLen > 0 && 1+pLen <= len(rest) {
						rpcPath = string(rest[1 : 1+pLen])
					}
				}
			}
		}
		if fStream == 1 && (fFlags&0x01) != 0 {
			break
		}
	}

	var respHdr bytes.Buffer
	respHdr.Write(encodeHpackLiteralNoIndexGo(":status", "200"))
	respHdr.Write(encodeHpackLiteralNoIndexGo("content-type", "application/grpc"))
	_ = writeH2FrameGo(conn, 0x01, 0x04, 1, respHdr.Bytes())

	var protoResp []byte
	statusStr := "0"
	if strings.Contains(rpcPath, "ServerReflectionInfo") {
		svc1 := "corp.vault.AdminSecretService"
		svc2 := "corp.public.CatalogService"
		// Minimal protobuf bytes embedding service names
		protoResp = []byte("\x1a\x28\x0a\x1f\x0a\x1d" + svc1 + "\x0a\x1c\x0a\x1a" + svc2)
	} else if strings.Contains(rpcPath, "corp.vault.AdminSecretService/GetConfig") {
		_ = hasAuth // Intentionally missing auth interceptor -> CWE-862 true positive
		protoResp = []byte("\x0a\x12vault_master_ready")
	} else {
		statusStr = "12"
	}

	if len(protoResp) > 0 {
		gFrame := make([]byte, 5+len(protoResp))
		gFrame[0] = 0x00
		binary.BigEndian.PutUint32(gFrame[1:5], uint32(len(protoResp)))
		copy(gFrame[5:], protoResp)
		_ = writeH2FrameGo(conn, 0x00, 0x00, 1, gFrame)
	}
	var trBuf bytes.Buffer
	trBuf.Write(encodeHpackLiteralNoIndexGo("grpc-status", statusStr))
	_ = writeH2FrameGo(conn, 0x01, 0x05, 1, trBuf.Bytes())
}

func runApiCrudBolaGraphql4RoleAndGrpcWireCheckGo() (bool, string) {
	// 1. Start mock h2c gRPC reflection + privileged service listener
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer grpcLn.Close()
	go func() {
		for {
			c, aErr := grpcLn.Accept()
			if aErr != nil {
				return
			}
			go serveMockGrpcH2cReflectionConnGo(c)
		}
	}()

	// 2. Start mock REST + GraphQL multi-role tenant API server
	records := map[string]map[string]any{
		"inv_101": {"id": "inv_101", "owner": "role_a", "title": "Q4 Invoice", "role": "member", "is_admin": false},
	}
	var recMu = make(chan struct{}, 1)
	recMu <- struct{}{}
	nextSeq := 200

	mux := http.NewServeMux()
	roleOf := func(r *http.Request) string {
		switch strings.TrimSpace(r.Header.Get("Authorization")) {
		case "Bearer tok_admin":
			return "admin"
		case "Bearer tok_a":
			return "role_a"
		case "Bearer tok_b":
			return "role_b"
		default:
			return ""
		}
	}
	mux.HandleFunc("/api/v1/admin/users", func(w http.ResponseWriter, r *http.Request) {
		rl := roleOf(r)
		if rl == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// BFLA bug: allows role_b to read admin list!
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":"u1","email":"ceo@corp.example"}]}`))
	})
	mux.HandleFunc("/api/v1/invoices", func(w http.ResponseWriter, r *http.Request) {
		rl := roleOf(r)
		if rl == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == "POST" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			<-recMu
			nextSeq++
			id := fmt.Sprintf("inv_%d", nextSeq)
			obj := map[string]any{"id": id, "owner": rl, "title": fmt.Sprint(body["title"]), "is_admin": false}
			records[id] = obj
			recMu <- struct{}{}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(obj)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/api/v1/invoices/", func(w http.ResponseWriter, r *http.Request) {
		rl := roleOf(r)
		if rl == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/invoices/")
		<-recMu
		rec, exists := records[id]
		if !exists {
			recMu <- struct{}{}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
			return
		}
		switch r.Method {
		case "GET":
			// BOLA bug: returns Role-A record to Role-B without owner check
			cp := make(map[string]any, len(rec))
			for k, v := range rec {
				cp[k] = v
			}
			recMu <- struct{}{}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(cp)
		case "PATCH", "PUT":
			// BOPLA + Cross-Tenant Write BOLA bug: merges all JSON fields without DTO allowlist or owner check
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			for k, v := range patch {
				rec[k] = v
			}
			cp := make(map[string]any, len(rec))
			for k, v := range rec {
				cp[k] = v
			}
			recMu <- struct{}{}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(cp)
		case "DELETE":
			// Proper owner check on DELETE for Role-B, allowing Role-A cleanup!
			if fmt.Sprint(rec["owner"]) != rl && rl != "admin" {
				recMu <- struct{}{}
				w.WriteHeader(http.StatusForbidden)
				return
			}
			delete(records, id)
			recMu <- struct{}{}
			w.WriteHeader(http.StatusNoContent)
		default:
			recMu <- struct{}{}
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		rl := roleOf(r)
		w.Header().Set("Content-Type", "application/json")
		if rl == "" {
			_, _ = w.Write([]byte(`{"errors":[{"message":"unauthorized"}]}`))
			return
		}
		// Field-level BOLA bug: leaks Role-A's salary & apiKey to Role-B!
		_, _ = w.Write([]byte(`{"data":{"employee":{"id":"emp_1","publicTitle":"Engineer","salary":"185000","apiKey":"sk_internal_991"}}}`))
	})

	restLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(restLn) }()
	defer srv.Close()

	base := "http://" + restLn.Addr().String()
	grpcU := "http://" + grpcLn.Addr().String()

	oaSpec := `{
		"openapi":"3.1.0",
		"paths":{
			"/api/v1/admin/users":{"get":{"security":[{"BearerAuth":["admin"]}]}},
			"/api/v1/invoices":{"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"title":{"type":"string"},"is_admin":{"type":"boolean","readOnly":true}}}}}}}},
			"/api/v1/invoices/{id}":{"get":{},"patch":{},"delete":{}}
		}
	}`
	harSpec := fmt.Sprintf(`{"log":{"entries":[{"request":{"method":"GET","url":"%s/api/v1/invoices/inv_101"},"response":{"status":200,"content":{"text":"{\"id\":\"inv_101\"}"}}}]}}`, base)
	pmSpec := fmt.Sprintf(`{"item":[{"request":{"method":"POST","url":"%s/graphql","body":{"raw":"{\"query\":\"query GetEmp { employee { id publicTitle salary apiKey } }\"}"}}}]}`, base)

	// Check A: Default `readonly` mode MUST execute 0 mutations while catching Read BOLA + Admin BFLA + GraphQL + gRPC!
	roRep := RunApiCrudBolaAuditGo(ApiCrudBolaRequestGo{
		BaseURL:      base,
		OpenAPIJson:  oaSpec,
		PostmanJson:  pmSpec,
		ProxyHarJson: harSpec,
		GraphqlURL:   base + "/graphql",
		GrpcURL:      grpcU,
		BolaMode:     "readonly",
		AdminAuth:    map[string]string{"Authorization": "Bearer tok_admin"},
		RoleAAuth:    map[string]string{"Authorization": "Bearer tok_a"},
		RoleBAuth:    map[string]string{"Authorization": "Bearer tok_b"},
		TimeoutMs:    2500,
	})
	if !roRep.OK || roRep.MutationsExecuted != 0 || len(roRep.Findings) < 4 || len(roRep.GrpcServices) < 2 {
		return false, fmt.Sprintf("readonly BOLA/GraphQL/gRPC failed: mut=%d findings=%d svcs=%v", roRep.MutationsExecuted, len(roRep.Findings), roRep.GrpcServices)
	}

	// Check B: Opt-in `stateful-sandbox` mode MUST catch BOPLA Mass-Assignment (CWE-915) + Write BOLA & clean up sandbox record!
	sbRep := RunApiCrudBolaAuditGo(ApiCrudBolaRequestGo{
		BaseURL:     base,
		OpenAPIJson: oaSpec,
		BolaMode:    "stateful-sandbox",
		AdminAuth:   map[string]string{"Authorization": "Bearer tok_admin"},
		RoleAAuth:   map[string]string{"Authorization": "Bearer tok_a"},
		RoleBAuth:   map[string]string{"Authorization": "Bearer tok_b"},
		TimeoutMs:   2500,
	})
	hasBopla := false
	hasWriteBola := false
	for _, f := range sbRep.Findings {
		if f.CWE == "CWE-915" {
			hasBopla = true
		}
		if f.CWE == "CWE-639" && strings.Contains(f.Title, "Write BOLA") {
			hasWriteBola = true
		}
	}
	<-recMu
	remCount := len(records)
	recMu <- struct{}{}
	if !sbRep.OK || !hasBopla || !hasWriteBola || sbRep.SandboxCleaned < 1 || remCount != 1 {
		return false, fmt.Sprintf("stateful-sandbox failed: bopla=%v writeBola=%v cleaned=%d rem=%d", hasBopla, hasWriteBola, sbRep.SandboxCleaned, remCount)
	}

	// Check C: Dead proxy fail-closed check
	pxRep := RunApiCrudBolaAuditGo(ApiCrudBolaRequestGo{
		BaseURL:  base,
		ProxyURL: "http://127.0.0.1:1",
	})
	if pxRep.OK {
		return false, "dead proxy did not fail closed in RunApiCrudBolaAuditGo"
	}
	return true, "OpenAPI31+Postman+HAR_DAG+ReadonlyZeroMut+StatefulBOPLA_CWE915+GraphQL_4Role+gRPC_h2c_Reflection OK"
}
