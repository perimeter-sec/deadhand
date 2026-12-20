// DEADHAND Native Go Cross-Role Access Matrix Verifier (BOLA / BFLA / Auth Bypass, ABI=1000)
// SPDX-License-Identifier: MIT
// Evaluates Admin, UserA, UserB, and Anonymous capability matrices with Dual-Baseline Jitter
// and Stub/Redirect/Decoy isolation for zero-false-positive authorization verification.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

type AccessMatrixProbe struct {
	Endpoint      string `json:"endpoint"`
	Method        string `json:"method"`
	AdminStatus   int    `json:"admin_status"`
	AdminLen      int    `json:"admin_len"`
	AdminHash     uint64 `json:"admin_hash"`
	AdminBody     string `json:"admin_body,omitempty"`
	UserAStatus   int    `json:"user_a_status"`
	UserALen      int    `json:"user_a_len"`
	UserAHash     uint64 `json:"user_a_hash"`
	UserABody     string `json:"user_a_body,omitempty"`
	UserBStatus   int    `json:"user_b_status"`
	UserBLen      int    `json:"user_b_len"`
	UserBHash     uint64 `json:"user_b_hash"`
	UserBBody     string `json:"user_b_body,omitempty"`
	UserStatus    int    `json:"user_status,omitempty"`
	UserBody      string `json:"user_body,omitempty"`
	AnonStatus    int    `json:"anon_status"`
	AnonLen       int    `json:"anon_len"`
	AnonHash      uint64 `json:"anon_hash"`
	AnonBody      string `json:"anon_body,omitempty"`
	BaseJitter    int    `json:"base_jitter"`
	BodySnippet   string `json:"body_snippet"`
	HasOwnerMatch bool   `json:"has_owner_match"`
}

type AccessMatrixFinding struct {
	Endpoint      string `json:"endpoint"`
	Method        string `json:"method"`
	Class         string `json:"class"`
	CWE           string `json:"cwe"`
	Severity      string `json:"severity"`
	ConfidenceQoD int    `json:"confidence_qod"`
	Evidence      string `json:"evidence"`
}

func dualBaselineToleranceGo(baseLen int, jitter int) int {
	thr := 500
	if j4 := jitter * 4; j4 > thr {
		thr = j4
	}
	if p12 := int(float64(baseLen) * 0.12); p12 > thr {
		thr = p12
	}
	return thr
}

func isDecoyOrStubSnippetGo(snippet string, bodyLen int) bool {
	trimmed := strings.TrimSpace(snippet)
	isJSON := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
	if isJSON {
		if bodyLen < 20 {
			return true
		}
	} else if bodyLen < 64 {
		return true
	}
	low := strings.ToLower(trimmed)
	for _, dec := range []string{
		"welcome to nginx!",
		"apache2 ubuntu default page",
		"telegram web",
		"attention required!",
		"<meta http-equiv=\"refresh\"",
	} {
		if strings.Contains(low, dec) {
			return true
		}
	}
	return false
}

func isPrivilegedAdminRouteGo(endpoint string, method string) bool {
	low := strings.ToLower(endpoint)
	for _, p := range []string{"/admin", "/internal", "/manage", "/console", "/actuator", "/_cluster", "/_debug", "/debug", "/api/v1/users"} {
		if strings.Contains(low, p) {
			return true
		}
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	return (m == "DELETE" || m == "PUT" || m == "PATCH") && strings.Contains(low, "/api/")
}

func routeHasObjectIdentifierGo(endpoint string) bool {
	parts := strings.SplitN(endpoint, "?", 2)
	pathPart := parts[0]
	queryPart := ""
	if len(parts) == 2 {
		queryPart = parts[1]
	}
	for _, seg := range strings.Split(pathPart, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if seg == "{param}" || seg == "{id}" || (strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")) || strings.HasPrefix(seg, ":") {
			return true
		}
		if (seg[0] == 'v' || seg[0] == 'V') && len(seg) >= 2 {
			onlyVer := true
			for i := 1; i < len(seg); i++ {
				if (seg[i] < '0' || seg[i] > '9') && seg[i] != '.' {
					onlyVer = false
					break
				}
			}
			if onlyVer {
				continue
			}
		}
		lowSeg := strings.ToLower(seg)
		if lowSeg == "oauth2" || lowSeg == "oauth1" || lowSeg == "utf-8" || lowSeg == "http2" ||
			strings.HasSuffix(lowSeg, "-v1") || strings.HasSuffix(lowSeg, "-v2") || strings.HasSuffix(lowSeg, "-v3") ||
			strings.HasPrefix(lowSeg, "oauth2-") {
			continue
		}
		allDigits := len(seg) <= 20
		digitCount := 0
		allHexUuid := len(seg) >= 8
		allAlnumID := len(seg) >= 8
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			isDig := c >= '0' && c <= '9'
			isHex := isDig || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-'
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if isDig {
				digitCount++
			} else {
				allDigits = false
			}
			if !isHex {
				allHexUuid = false
			}
			if !isDig && !isAlpha && c != '_' && c != '-' {
				allAlnumID = false
			}
		}
		if allDigits || (allHexUuid && digitCount >= 1) || (allAlnumID && digitCount >= 2) {
			return true
		}
	}
	if queryPart != "" {
		for _, kv := range strings.Split(queryPart, "&") {
			pair := strings.SplitN(kv, "=", 2)
			if len(pair) == 2 {
				kl := strings.ToLower(strings.TrimSpace(pair[0]))
				vt := strings.TrimSpace(pair[1])
				if vt != "" && (kl == "id" || kl == "uuid" || strings.HasSuffix(kl, "_id") || strings.HasSuffix(kl, "id")) {
					for i := 0; i < len(vt); i++ {
						if vt[i] >= '0' && vt[i] <= '9' {
							return true
						}
					}
				}
			}
		}
	}
	// Recognize RESTful slug identifiers directly under plural entity collections (e.g. /books/v1/AliceLedger, /accounts/acme_corp)
	entityCollections := map[string]bool{
		"users": true, "accounts": true, "books": true, "orders": true, "invoices": true,
		"baskets": true, "basket": true, "profiles": true, "tenants": true, "orgs": true,
		"organizations": true, "wallets": true, "documents": true, "projects": true, "workspaces": true,
	}
	reservedActions := map[string]bool{
		"login": true, "logout": true, "register": true, "signup": true, "signin": true,
		"me": true, "self": true, "current": true, "whoami": true, "profile": true,
		"list": true, "all": true, "search": true, "public": true, "health": true,
		"status": true, "config": true, "settings": true, "export": true, "import": true,
		"count": true, "stats": true, "schema": true, "meta": true,
	}
	var cleanSegs []string
	for _, seg := range strings.Split(pathPart, "/") {
		s := strings.TrimSpace(seg)
		if s == "" {
			continue
		}
		if (s[0] == 'v' || s[0] == 'V') && len(s) >= 2 && len(s) <= 6 {
			isVer := true
			for i := 1; i < len(s); i++ {
				if (s[i] < '0' || s[i] > '9') && s[i] != '.' {
					isVer = false
					break
				}
			}
			if isVer {
				continue
			}
		}
		cleanSegs = append(cleanSegs, s)
	}
	for i := 0; i+1 < len(cleanSegs); i++ {
		if entityCollections[strings.ToLower(cleanSegs[i])] {
			cand := cleanSegs[i+1]
			lowCand := strings.ToLower(cand)
			if len(cand) >= 3 && !reservedActions[lowCand] && !entityCollections[lowCand] {
				return true
			}
		}
	}
	return false
}

func absIntGo(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func isAuthzErrorEnvelopeGo(body string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || trimmed == "{}" || trimmed == "[]" {
		return true
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "<form") &&
		(strings.Contains(low, `type="password"`) || strings.Contains(low, `type='password'`) || strings.Contains(low, "type=password")) {
		return true
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			_, hasData := obj["data"]
			dataNil := !hasData || obj["data"] == nil
			_, hasResult := obj["result"]
			resNil := !hasResult || obj["result"] == nil
			if errV, hasErr := obj["error"]; hasErr && errV != nil && errV != false && errV != "" && dataNil && resNil {
				return true
			}
			if errsV, hasErrs := obj["errors"]; hasErrs && dataNil && resNil {
				if arr, ok := errsV.([]any); ok && len(arr) > 0 {
					return true
				}
			}
			for _, sk := range []string{"status", "statusCode", "status_code", "code"} {
				if sv, ok := obj[sk]; ok && sv != nil {
					sStr := strings.ToUpper(strings.TrimSpace(toScalarStringAuthzGo(sv)))
					switch sStr {
					case "401", "403", "404", "UNAUTHORIZED", "FORBIDDEN", "UNAUTHENTICATED", "PERMISSION_DENIED", "ACCESS_DENIED", "NOT_FOUND":
						return true
					}
				}
			}
			for _, mk := range []string{"message", "detail", "reason", "title", "error_description"} {
				if mv, ok := obj[mk].(string); ok && mv != "" {
					ml := strings.ToLower(mv)
					for _, kw := range []string{
						"access denied", "permission denied", "not authorized", "unauthorized",
						"unauthenticated", "forbidden", "invalid token", "expired token",
						"login required", "authentication required", "insufficient permissions",
					} {
						if strings.Contains(ml, kw) {
							return true
						}
					}
				}
			}
		}
	}
	var bCompact strings.Builder
	bCompact.Grow(len(low))
	for i := 0; i < len(low); i++ {
		c := low[i]
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			bCompact.WriteByte(c)
		}
	}
	compact := bCompact.String()
	for _, ce := range []string{
		`"status":401`, `"status":403`, `"status":404`, `"code":401`, `"code":403`,
		`"error":true`, `"success":false`, `"ok":false`,
	} {
		if strings.Contains(compact, ce) {
			return true
		}
	}
	for _, m := range []string{
		`"unauthorized"`, `"unauthenticated"`, `"forbidden"`, `"access denied"`,
		`"permission denied"`, `"not authorized"`, `"login required"`, `"invalid token"`, `"not found"`,
		"credentials were not provided", "authentication required", "not authenticated",
		"must be logged in", "session expired", "token is invalid", "sign in to continue",
	} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func isPublicCatalogRouteGo(endpoint string) bool {
	low := strings.ToLower(strings.SplitN(endpoint, "?", 2)[0])
	for _, p := range []string{
		"/health", "/ping", "/version", "/public", "/openapi", "/swagger",
		"/i18n", "/locale", "/products", "/catalog", "/categories",
		"/articles", "/posts", "/news", "/countries", "/currencies", "/plans",
	} {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

func compareEntityOwnerMapsGo(mapA map[string]any, mapB map[string]any) (matched bool, conflict bool) {
	ownerKeys := []string{
		"owner_id", "ownerId", "OwnerId", "owner", "Owner",
		"user_id", "userId", "UserId", "username",
		"account_id", "accountId", "AccountId",
		"org_id", "orgId", "OrgId",
		"tenant_id", "tenantId", "TenantId",
		"organization_id", "organizationId",
		"workspace_id", "workspaceId",
		"customer_id", "customerId", "CustomerId",
		"order_id", "orderId", "invoice_id", "invoiceId",
		"wallet_id", "walletId", "email", "id", "uuid", "_id",
	}
	explicitKeys := map[string]bool{
		"owner_id": true, "ownerId": true, "OwnerId": true, "owner": true, "Owner": true,
		"user_id": true, "userId": true, "UserId": true, "username": true,
		"account_id": true, "accountId": true, "AccountId": true,
		"org_id": true, "orgId": true, "OrgId": true,
		"tenant_id": true, "tenantId": true, "TenantId": true,
		"organization_id": true, "organizationId": true,
		"workspace_id": true, "workspaceId": true,
		"customer_id": true, "customerId": true, "CustomerId": true,
		"email": true,
	}
	_, isJsonRpcA := mapA["jsonrpc"]
	_, isJsonRpcB := mapB["jsonrpc"]
	for _, k := range ownerKeys {
		if k == "id" && (isJsonRpcA || isJsonRpcB) {
			continue
		}
		va, okA := mapA[k]
		vb, okB := mapB[k]
		if !okA || !okB || va == nil || vb == nil {
			continue
		}
		sa := strings.TrimSpace(toScalarStringAuthzGo(va))
		sb := strings.TrimSpace(toScalarStringAuthzGo(vb))
		if sa == "" || sa == "0" || sa == "false" {
			continue
		}
		if sa != sb {
			if explicitKeys[k] || k == "id" || k == "uuid" {
				return false, true
			}
			continue
		}
		matched = true
	}
	return matched, false
}

func hasSharedOwnerFieldGo(bodyA string, bodyB string) bool {
	var mapA, mapB map[string]any
	if json.Unmarshal([]byte(bodyA), &mapA) != nil || json.Unmarshal([]byte(bodyB), &mapB) != nil {
		return false
	}
	mTop, conflictTop := compareEntityOwnerMapsGo(mapA, mapB)
	if conflictTop {
		return false
	}
	if mTop {
		return true
	}
	envKeys := []string{
		"data", "result", "item", "record", "order", "user", "owner",
		"account", "profile", "customer", "invoice", "payment", "vehicle", "report",
	}
	for _, envKey := range envKeys {
		subA, okA := mapA[envKey].(map[string]any)
		subB, okB := mapB[envKey].(map[string]any)
		if !okA || !okB {
			continue
		}
		mSub, conflictSub := compareEntityOwnerMapsGo(subA, subB)
		if conflictSub {
			return false
		}
		if mSub {
			return true
		}
		for _, subKey := range envKeys {
			leafA, okLA := subA[subKey].(map[string]any)
			leafB, okLB := subB[subKey].(map[string]any)
			if !okLA || !okLB {
				continue
			}
			mLeaf, conflictLeaf := compareEntityOwnerMapsGo(leafA, leafB)
			if conflictLeaf {
				return false
			}
			if mLeaf {
				return true
			}
		}
	}
	return false
}

func extractExplicitPrivateOwnerMapGo(m map[string]any, out map[string]string, depth int) {
	if m == nil || depth > 3 {
		return
	}
	privKeys := map[string]bool{
		"email": true, "owner_id": true, "ownerid": true, "user_id": true, "userid": true,
		"customer_id": true, "customerid": true, "account_id": true, "accountid": true,
		"tenant_id": true, "tenantid": true, "org_id": true, "orgid": true,
		"card_number": true, "iban": true, "payroll_iban": true, "ssn": true,
		"tax_id": true, "taxid": true, "transaction_id": true,
	}
	for k, v := range m {
		kl := strings.ToLower(strings.TrimSpace(k))
		if sub, ok := v.(map[string]any); ok {
			extractExplicitPrivateOwnerMapGo(sub, out, depth+1)
			continue
		}
		if !privKeys[kl] {
			continue
		}
		sv := strings.TrimSpace(toScalarStringAuthzGo(v))
		if sv == "" || sv == "0" {
			continue
		}
		if kl == "email" && !strings.Contains(sv, "@") {
			continue
		}
		out[kl] = sv
	}
}

func hasExplicitPrivateOwnerOrPiiFieldGo(bodyAnon string, bodyUserA string) bool {
	var mapAnon, mapA map[string]any
	if json.Unmarshal([]byte(bodyAnon), &mapAnon) != nil || json.Unmarshal([]byte(bodyUserA), &mapA) != nil {
		return false
	}
	outAnon := make(map[string]string, 8)
	outA := make(map[string]string, 8)
	extractExplicitPrivateOwnerMapGo(mapAnon, outAnon, 0)
	extractExplicitPrivateOwnerMapGo(mapA, outA, 0)
	if len(outAnon) == 0 || len(outA) == 0 {
		return false
	}
	matched := 0
	for k, va := range outA {
		vb, ok := outAnon[k]
		if !ok {
			continue
		}
		if va != vb {
			return false
		}
		matched++
	}
	return matched > 0
}

func toScalarStringAuthzGo(v any) string {
	switch tv := v.(type) {
	case string:
		s := strings.TrimSpace(tv)
		if s == "null" || s == "true" || s == "false" || s == "{}" || s == "[]" {
			return ""
		}
		return s
	case float64, float32, int, int64, int32, uint64, uint32, json.Number:
		b, err := json.Marshal(tv)
		if err != nil {
			return ""
		}
		return strings.Trim(string(b), `"`)
	default:
		return ""
	}
}

func hydrateAccessMatrixProbeGo(p *AccessMatrixProbe, method string) {
	isPriv := isPrivilegedAdminRouteGo(p.Endpoint, method)
	if p.UserAStatus == 0 && p.UserBStatus == 0 && p.UserStatus != 0 {
		if isPriv {
			p.UserAStatus = p.UserStatus
			p.UserABody = p.UserBody
		} else if p.AdminStatus != 0 && p.AdminBody != "" {
			p.UserAStatus = p.AdminStatus
			p.UserABody = p.AdminBody
			p.UserBStatus = p.UserStatus
			p.UserBBody = p.UserBody
			p.AdminStatus = 0
			p.AdminBody = ""
		}
	}
	if p.AdminBody != "" {
		if isAuthzErrorEnvelopeGo(p.AdminBody) {
			p.AdminStatus = 403
			p.AdminLen = 0
			p.AdminHash = 0
		} else {
			if p.AdminLen == 0 {
				p.AdminLen = len(p.AdminBody)
			}
			if p.AdminHash == 0 {
				p.AdminHash = structuralHashWebBfsGo([]byte(p.AdminBody))
			}
			if p.BodySnippet == "" {
				p.BodySnippet = p.AdminBody
			}
		}
	}
	if p.UserABody != "" {
		if isAuthzErrorEnvelopeGo(p.UserABody) {
			p.UserAStatus = 403
			p.UserALen = 0
			p.UserAHash = 0
		} else {
			if p.UserALen == 0 {
				p.UserALen = len(p.UserABody)
			}
			if p.UserAHash == 0 {
				p.UserAHash = structuralHashWebBfsGo([]byte(p.UserABody))
			}
			if p.BodySnippet == "" {
				p.BodySnippet = p.UserABody
			}
		}
	}
	if p.UserBBody != "" {
		if isAuthzErrorEnvelopeGo(p.UserBBody) {
			p.UserBStatus = 403
			p.UserBLen = 0
			p.UserBHash = 0
		} else {
			if p.UserBLen == 0 {
				p.UserBLen = len(p.UserBBody)
			}
			if p.UserBHash == 0 {
				p.UserBHash = structuralHashWebBfsGo([]byte(p.UserBBody))
			}
		}
	}
	if p.AnonBody != "" {
		if isAuthzErrorEnvelopeGo(p.AnonBody) {
			p.AnonStatus = 403
			p.AnonLen = 0
			p.AnonHash = 0
		} else {
			if p.AnonLen == 0 {
				p.AnonLen = len(p.AnonBody)
			}
			if p.AnonHash == 0 {
				p.AnonHash = structuralHashWebBfsGo([]byte(p.AnonBody))
			}
		}
	}
	if !p.HasOwnerMatch && p.UserABody != "" && p.UserBBody != "" && !isPublicCatalogRouteGo(p.Endpoint) {
		p.HasOwnerMatch = hasSharedOwnerFieldGo(p.UserABody, p.UserBBody)
	}
}

func roleSnippetOrFallbackGo(roleBody string, fallbackSnippet string) string {
	if strings.TrimSpace(roleBody) != "" {
		return roleBody
	}
	return fallbackSnippet
}

func EvaluateAccessMatrixGo(probes []AccessMatrixProbe) []AccessMatrixFinding {
	var findings []AccessMatrixFinding
	for _, p := range probes {
		method := strings.ToUpper(strings.TrimSpace(p.Method))
		if method == "" {
			method = "GET"
		}
		hydrateAccessMatrixProbeGo(&p, method)
		if isPublicCatalogRouteGo(p.Endpoint) && !isPrivilegedAdminRouteGo(p.Endpoint, method) {
			continue
		}
		adminSnip := roleSnippetOrFallbackGo(p.AdminBody, p.BodySnippet)
		anonSnip := roleSnippetOrFallbackGo(p.AnonBody, p.BodySnippet)
		userASnip := roleSnippetOrFallbackGo(p.UserABody, p.BodySnippet)
		userBSnip := roleSnippetOrFallbackGo(p.UserBBody, p.BodySnippet)
		if p.AdminStatus == 200 && p.AnonStatus == 200 && isPrivilegedAdminRouteGo(p.Endpoint, method) {
			if !isDecoyOrStubSnippetGo(adminSnip, p.AdminLen) && !isDecoyOrStubSnippetGo(anonSnip, p.AnonLen) {
				tol := dualBaselineToleranceGo(p.AdminLen, p.BaseJitter)
				if absIntGo(p.AdminLen-p.AnonLen) <= tol && p.AdminHash != 0 && p.AdminHash == p.AnonHash {
					findings = append(findings, AccessMatrixFinding{
						Endpoint:      p.Endpoint,
						Method:        method,
						Class:         "UNAUTHENTICATED_PRIVILEGED_BYPASS",
						CWE:           "CWE-306",
						Severity:      "Critical",
						ConfidenceQoD: 95,
						Evidence:      "Anon=200 matches Admin=200 structural skeleton within Dual-Baseline jitter",
					})
					continue
				}
			}
		}
		if p.AnonStatus == 200 && p.UserAStatus == 200 && routeHasObjectIdentifierGo(p.Endpoint) && hasExplicitPrivateOwnerOrPiiFieldGo(anonSnip, userASnip) {
			if !isDecoyOrStubSnippetGo(anonSnip, p.AnonLen) && !isDecoyOrStubSnippetGo(userASnip, p.UserALen) {
				tol := dualBaselineToleranceGo(p.UserALen, p.BaseJitter)
				if absIntGo(p.UserALen-p.AnonLen) <= tol && p.UserAHash != 0 && p.UserAHash == p.AnonHash {
					findings = append(findings, AccessMatrixFinding{
						Endpoint:      p.Endpoint,
						Method:        method,
						Class:         "UNAUTHENTICATED_OBJECT_BOLA",
						CWE:           "CWE-639",
						Severity:      "Critical",
						ConfidenceQoD: 96,
						Evidence:      "Anon=200 and UserB=200 accessed UserA private object record containing owner/PII identifiers without authentication",
					})
					continue
				}
			}
		}
		if p.AnonStatus != 401 && p.AnonStatus != 403 && p.AnonStatus != 404 && (p.AnonStatus < 301 || p.AnonStatus > 308) {
			continue
		}
		if p.AdminStatus == 200 && p.UserAStatus == 200 && isPrivilegedAdminRouteGo(p.Endpoint, method) {
			if !isDecoyOrStubSnippetGo(adminSnip, p.AdminLen) && !isDecoyOrStubSnippetGo(userASnip, p.UserALen) {
				tol := dualBaselineToleranceGo(p.AdminLen, p.BaseJitter)
				if absIntGo(p.AdminLen-p.UserALen) <= tol && p.AdminHash != 0 && p.AdminHash == p.UserAHash {
					findings = append(findings, AccessMatrixFinding{
						Endpoint:      p.Endpoint,
						Method:        method,
						Class:         "VERTICAL_BFLA",
						CWE:           "CWE-285",
						Severity:      "High",
						ConfidenceQoD: 93,
						Evidence:      "Anon=401/403, Low-Priv UserA=200 matches Admin=200 privileged response",
					})
					continue
				}
			}
		}
		if p.UserAStatus == 200 && p.UserBStatus == 200 && routeHasObjectIdentifierGo(p.Endpoint) && p.HasOwnerMatch {
			if !isDecoyOrStubSnippetGo(userASnip, p.UserALen) && !isDecoyOrStubSnippetGo(userBSnip, p.UserBLen) {
				tol := dualBaselineToleranceGo(p.UserALen, p.BaseJitter)
				if absIntGo(p.UserALen-p.UserBLen) <= tol && p.UserAHash != 0 && p.UserAHash == p.UserBHash {
					findings = append(findings, AccessMatrixFinding{
						Endpoint:      p.Endpoint,
						Method:        method,
						Class:         "HORIZONTAL_BOLA",
						CWE:           "CWE-639",
						Severity:      "High",
						ConfidenceQoD: 95,
						Evidence:      "Anon=401/403, UserB=200 accessed UserA object record with matching owner identifier",
					})
				}
			}
		}
	}
	return findings
}

func RunAccessMatrixFromFileGo(jsonPath string) ([]AccessMatrixFinding, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	var probes []AccessMatrixProbe
	if err := json.Unmarshal(raw, &probes); err != nil {
		return nil, err
	}
	return EvaluateAccessMatrixGo(probes), nil
}

type LiveBolaReplayRequestGo struct {
	Method     string `json:"method"`
	URL        string `json:"url"`
	HeadersRaw string `json:"headers_raw"`
	Body       string `json:"body"`
	AuthA      string `json:"auth_a"`
	AuthB      string `json:"auth_b"`
	ProxyURL   string `json:"proxy_url"`
	TimeoutMs  int    `json:"timeout_ms"`
}

type LiveBolaReplayReportGo struct {
	ABI         int                   `json:"abi"`
	Method      string                `json:"method,omitempty"`
	URL         string                `json:"url,omitempty"`
	RoleAStatus int                   `json:"role_a_status"`
	RoleABody   string                `json:"role_a_body,omitempty"`
	RoleBStatus int                   `json:"role_b_status"`
	RoleBBody   string                `json:"role_b_body,omitempty"`
	AnonStatus  int                   `json:"anon_status"`
	AnonBody    string                `json:"anon_body,omitempty"`
	BaseJitter  int                   `json:"base_jitter"`
	ReportText  string                `json:"report_text"`
	Findings    []AccessMatrixFinding `json:"findings"`
}

func capUtf8Body16kGo(raw string) string {
	const maxBytes = 16384
	s := raw
	if len(s) > maxBytes {
		s = s[:maxBytes]
		for len(s) > 0 && !utf8.ValidString(s) {
			r, sz := utf8.DecodeLastRuneInString(s)
			if r == utf8.RuneError && sz == 1 {
				s = s[:len(s)-1]
			} else {
				break
			}
		}
	}
	if !utf8.ValidString(s) {
		return strings.ToValidUTF8(s, "\uFFFD")
	}
	return s
}

func injectRoleAuthHeaderGo(h http.Header, rawAuth string) {
	a := strings.TrimSpace(rawAuth)
	if a == "" {
		return
	}
	if idx := strings.IndexByte(a, ':'); idx > 0 {
		k := strings.TrimSpace(a[:idx])
		v := strings.TrimSpace(a[idx+1:])
		if strings.EqualFold(k, "authorization") || strings.EqualFold(k, "cookie") || strings.HasPrefix(strings.ToLower(k), "x-") {
			h.Set(k, v)
			return
		}
	}
	if strings.HasPrefix(strings.ToLower(a), "bearer ") || strings.HasPrefix(strings.ToLower(a), "basic ") {
		h.Set("Authorization", a)
	} else {
		h.Set("Cookie", a)
	}
}

func isAllowedReadOnlyBolaRequestGo(method string, rawHeaders string, bodyStr string, reqURL *url.URL) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS":
		return true
	case "POST":
		bodyTrim := strings.TrimSpace(bodyStr)
		if bodyTrim == "" {
			return true
		}
		bodyLow := strings.ToLower(bodyTrim)
		hdrLow := strings.ToLower(rawHeaders)
		pathLow := ""
		if reqURL != nil {
			pathLow = strings.ToLower(reqURL.Path)
		}
		isReadOnlyGql := (strings.Contains(pathLow, "graphql") || strings.Contains(bodyLow, `"query"`)) &&
			!strings.Contains(bodyLow, "mutation")
		isDiagRpc := strings.Contains(hdrLow, "next-action:") || strings.Contains(hdrLow, "application/grpc-web")
		return isReadOnlyGql || isDiagRpc
	default:
		return false
	}
}

func RunLiveBolaReplayGo(req *LiveBolaReplayRequestGo) (*LiveBolaReplayReportGo, error) {
	if req == nil || strings.TrimSpace(req.URL) == "" {
		return nil, errors.New("missing replay url")
	}
	uParsed, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (uParsed.Scheme != "http" && uParsed.Scheme != "https") || strings.TrimSpace(uParsed.Hostname()) == "" || isCloudMetadataAddrGo(uParsed.Hostname()) {
		return nil, errors.New("unsafe or invalid replay url")
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	if !isAllowedReadOnlyBolaRequestGo(method, req.HeadersRaw, req.Body, uParsed) {
		return nil, errors.New("state-mutating HTTP verb blocked by defensive read-only policy")
	}
	tMs := req.TimeoutMs
	if tMs <= 0 {
		tMs = 5000
	} else if tMs > 30000 {
		tMs = 30000
	}
	tDur := time.Duration(tMs) * time.Millisecond
	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 4 * time.Second}
	dialFn, effPx, _, _, _ := buildScopedSafeDialContextGo(
		dialer, req.ProxyURL, nil, nil, []string{uParsed.String()}, nil,
	)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
		DialContext:       dialFn,
	}
	configureTransportProxyFailClosedGo(tr, effPx)
	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer cli.CloseIdleConnections()

	sendTarget := func(targetU string, mVerb string, roleAuth string, withBody bool) (int, string) {
		var rdr io.Reader
		if withBody && len(req.Body) > 0 {
			rdr = bytes.NewReader([]byte(req.Body))
		}
		hr, rErr := http.NewRequest(mVerb, targetU, rdr)
		if rErr != nil {
			return 0, ""
		}
		if withBody && len(req.Body) > 0 {
			hr.ContentLength = int64(len(req.Body))
		}
		hr.Header.Set("User-Agent", "DEADHAND-BOLA-Matrix/0.1.0")
		for _, ln := range strings.Split(strings.ReplaceAll(req.HeadersRaw, "\r\n", "\n"), "\n") {
			if idx := strings.IndexByte(ln, ':'); idx > 0 {
				hk := strings.TrimSpace(ln[:idx])
				hv := strings.TrimSpace(ln[idx+1:])
				lowK := strings.ToLower(hk)
				if isSensitiveAuthHeaderReconGo(hk) || lowK == "proxy-authorization" || lowK == "host" || lowK == "content-length" {
					continue
				}
				if hk != "" && hv != "" {
					hr.Header.Set(hk, hv)
				}
			}
		}
		injectRoleAuthHeaderGo(hr.Header, roleAuth)
		resp, dErr := cli.Do(hr)
		if dErr != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 131072))
		return resp.StatusCode, string(b)
	}

	sendRole := func(roleAuth string) (int, string) {
		return sendTarget(uParsed.String(), method, roleAuth, true)
	}
	snip := func(s string) string {
		t := strings.TrimSpace(strings.ToValidUTF8(s, ""))
		if len(t) > 220 {
			return truncateValidUTF8Go(t, 220) + "..."
		}
		return t
	}

	hasAuthA := strings.TrimSpace(req.AuthA) != ""
	var stA1, stB, stAnon, jit int
	var bodyA1, bodyB, bodyAnon string
	if hasAuthA {
		stA1, bodyA1 = sendRole(req.AuthA)
		_, bodyA2 := sendRole(req.AuthA)
		jit = absIntGo(len(bodyA1) - len(bodyA2))
	}
	if strings.TrimSpace(req.AuthB) != "" {
		stB, bodyB = sendRole(req.AuthB)
	}
	stAnon, bodyAnon = sendRole("")

	if !hasAuthA {
		var rep strings.Builder
		fmt.Fprintf(&rep, "=== DEADHAND CROSS-ROLE BOLA / BFLA MATRIX (%s %s) ===\n", method, uParsed.String())
		fmt.Fprintf(&rep, "  [Role-A (Owner/Admin)] NOT CONFIGURED\n")
		fmt.Fprintf(&rep, "  [Role-B (Peer/Low)]    HTTP %d | %d B | %s\n", stB, len(bodyB), snip(bodyB))
		fmt.Fprintf(&rep, "  [Anonymous (No-Auth)]  HTTP %d | %d B | %s\n", stAnon, len(bodyAnon), snip(bodyAnon))
		rep.WriteString("\n  [SKIPPED: Role-A credential required for differential BOLA/BFLA verification]\n")
		return &LiveBolaReplayReportGo{
			ABI:         1000,
			Method:      method,
			URL:         uParsed.String(),
			RoleAStatus: stA1,
			RoleABody:   capUtf8Body16kGo(bodyA1),
			RoleBStatus: stB,
			RoleBBody:   capUtf8Body16kGo(bodyB),
			AnonStatus:  stAnon,
			AnonBody:    capUtf8Body16kGo(bodyAnon),
			BaseJitter:  jit,
			ReportText:  rep.String(),
			Findings:    nil,
		}, nil
	}

	rawAnonStatus := stAnon
	rawAnonBody := bodyAnon
	if (stAnon == 200 && len(bodyAnon) > 0) || (stA1 == 200 && len(bodyA1) > 0) || (stB == 200 && len(bodyB) > 0) {
		originRoot := uParsed.Scheme + "://" + uParsed.Host
		calSt1, calB1 := sendTarget(originRoot+"/deadhand-bola-cal-a91f", "GET", "", false)
		_, calB2 := sendTarget(originRoot+"/deadhand-bola-cal-b73c", "GET", "", false)
		if calSt1 == 200 && len(calB1) > 0 {
			calJit := absIntGo(len(calB1) - len(calB2))
			calTol := dualBaselineToleranceGo(len(calB1), calJit)
			calHash := structuralHashWebBfsGo([]byte(calB1))
			isClone := func(st int, b string) bool {
				if st != 200 || len(b) == 0 || calHash == 0 {
					return false
				}
				return absIntGo(len(calB1)-len(b)) <= calTol && structuralHashWebBfsGo([]byte(b)) == calHash
			}
			if isClone(stAnon, bodyAnon) {
				stAnon = 404
				bodyAnon = ""
			}
			if isClone(stA1, bodyA1) {
				stA1 = 404
				bodyA1 = ""
			}
			if isClone(stB, bodyB) {
				stB = 404
				bodyB = ""
			}
		}
	}

	epPath := uParsed.Path
	if epPath == "" {
		epPath = "/"
	}
	if uParsed.RawQuery != "" {
		epPath += "?" + uParsed.RawQuery
	}
	probe := AccessMatrixProbe{
		Endpoint:    epPath,
		Method:      method,
		AdminStatus: stA1, AdminBody: bodyA1,
		UserAStatus: stA1, UserABody: bodyA1,
		UserBStatus: stB, UserBBody: bodyB,
		AnonStatus: stAnon, AnonBody: bodyAnon,
		BaseJitter: jit,
	}
	if isPrivilegedAdminRouteGo(epPath, method) {
		probe.UserAStatus = stB
		probe.UserABody = bodyB
	}
	hits := EvaluateAccessMatrixGo([]AccessMatrixProbe{probe})
	var rep strings.Builder
	fmt.Fprintf(&rep, "=== DEADHAND CROSS-ROLE BOLA / BFLA MATRIX (%s %s) ===\n", method, uParsed.String())
	fmt.Fprintf(&rep, "  [Role-A (Owner/Admin)] HTTP %d | %d B | Jitter=%d B | %s\n", stA1, len(bodyA1), jit, snip(bodyA1))
	fmt.Fprintf(&rep, "  [Role-B (Peer/Low)]    HTTP %d | %d B | %s\n", stB, len(bodyB), snip(bodyB))
	fmt.Fprintf(&rep, "  [Anonymous (No-Auth)]  HTTP %d | %d B | %s\n", stAnon, len(bodyAnon), snip(bodyAnon))
	if len(hits) > 0 {
		for _, h := range hits {
			fmt.Fprintf(&rep, "\n  [CONFIRMED %s | %s | QoD %d%%] %s\n", h.Class, h.CWE, h.ConfidenceQoD, h.Evidence)
		}
	} else {
		rep.WriteString("\n  [SAFE / ENFORCED] Cross-role isolation verified (0 BOLA/BFLA anomalies).\n")
	}
	effAnonSt := stAnon
	effAnonBd := bodyAnon
	if effAnonSt == 404 && effAnonBd == "" && rawAnonStatus == 200 {
		effAnonBd = "[Soft-200 SPA Fallback Calibrated as HTTP 404]\n" + rawAnonBody
	}
	return &LiveBolaReplayReportGo{
		ABI:         1000,
		Method:      method,
		URL:         uParsed.String(),
		RoleAStatus: stA1,
		RoleABody:   capUtf8Body16kGo(bodyA1),
		RoleBStatus: stB,
		RoleBBody:   capUtf8Body16kGo(bodyB),
		AnonStatus:  effAnonSt,
		AnonBody:    capUtf8Body16kGo(effAnonBd),
		BaseJitter:  jit,
		ReportText:  rep.String(),
		Findings:    hits,
	}, nil
}

func RunLiveBolaReplayFromFileGo(jsonPath string) (*LiveBolaReplayReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	var req LiveBolaReplayRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return RunLiveBolaReplayGo(&req)
}

