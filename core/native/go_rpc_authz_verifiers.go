// DEADHAND Stateful Modern SPA RPC Authorization Verifiers:
// Next.js Server Actions (RSC Flight), tRPC v10/v11 Envelopes & gRPC-Web Wire Framing (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func shortHexGo(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}

func isHexActionIDGo(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) < 32 || len(t) > 64 {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func asciiLowerBytesStrGo(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func extractNextActionIDsFromInputGo(ep ActiveDastEndpointInput) []string {
	seen := make(map[string]bool)
	var out []string
	for _, rt := range ep.RiskTags {
		rtTrim := strings.TrimSpace(rt)
		low := asciiLowerBytesStrGo(rtTrim)
		if strings.HasPrefix(low, "next-action:") {
			cand := asciiLowerBytesStrGo(strings.TrimSpace(rtTrim[12:]))
			if isHexActionIDGo(cand) && !seen[cand] {
				seen[cand] = true
				out = append(out, cand)
				if len(out) >= 16 {
					break
				}
			}
		}
	}
	return out
}

func isGrpcWebPathGo(rawURL string) bool {
	pu, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || pu == nil {
		return false
	}
	p := strings.TrimSpace(pu.Path)
	if len(p) < 8 || len(p) > 180 || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	parts := strings.Split(p[1:], "/")
	if len(parts) != 2 {
		return false
	}
	svc, meth := parts[0], parts[1]
	if len(svc) < 5 || len(svc) > 120 || !strings.Contains(svc, ".") || len(meth) < 3 || len(meth) > 65 {
		return false
	}
	svcLow := strings.ToLower(svc)
	for _, bad := range []string{
		"application", "text", "image", "audio", "video", "font", "multipart",
		"_next", "_nuxt", "static", "assets", "public", "dist", "build", "chunks",
	} {
		if svcLow == bad || strings.HasPrefix(svcLow, bad+".") {
			return false
		}
	}
	for _, seg := range strings.Split(svc, ".") {
		if seg == "" {
			return false
		}
		c0 := seg[0]
		if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			ch := seg[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
				return false
			}
		}
	}
	m0 := meth[0]
	if m0 < 'A' || m0 > 'Z' {
		return false
	}
	for i := 1; i < len(meth); i++ {
		ch := meth[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
			return false
		}
	}
	return true
}

func (r *statefulAuthzRunner) dispatchModernRpcEndpointGo(ep ActiveDastEndpointInput) bool {
	hasNextTag := false
	hasTrpcTag := false
	hasGrpcTag := false
	for _, rt := range ep.RiskTags {
		up := strings.ToUpper(strings.TrimSpace(rt))
		switch {
		case up == "NEXT_SERVER_ACTION" || strings.HasPrefix(up, "NEXT-ACTION:"):
			hasNextTag = true
		case up == "TRPC_PROCEDURE":
			hasTrpcTag = true
		case up == "GRPC_WEB_ENDPOINT":
			hasGrpcTag = true
		}
	}
	uLow := strings.ToLower(strings.TrimSpace(ep.URL))
	if hasNextTag {
		r.verifyNextServerActionsGo(ep)
		return true
	}
	if hasTrpcTag || strings.Contains(uLow, "/api/trpc/") || strings.Contains(uLow, "/trpc/") {
		r.verifyTrpcProcedureAuthzGo(ep)
		return true
	}
	if hasGrpcTag || isGrpcWebPathGo(ep.URL) {
		r.verifyGrpcWebSurfaceGo(ep)
		return true
	}
	return false
}

func isSensitiveRpcPayloadGo(payload string) bool {
	low := strings.ToLower(payload)
	for _, kw := range []string{
		"\"secret", "\"token", "\"apikey", "\"api_key", "\"password", "\"private",
		"\"invoice", "\"billing", "\"balance", "\"salary", "\"ssn", "\"tenant",
		"\"owner", "\"account", "\"email\"", "\"role\"", "\"permissions\"", "\"admin\"",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func extractNextRscActionDataGo(
	resp *dastHttpResp,
	bogusResp *dastHttpResp,
	bogusHash uint64,
	bogusTol int,
) (string, bool) {
	if resp == nil || resp.Status != 200 {
		return "", false
	}
	if strings.TrimSpace(resp.Location) != "" {
		return "", false
	}
	if resp.Headers != nil {
		if strings.TrimSpace(resp.Headers.Get("X-Action-Redirect")) != "" ||
			strings.TrimSpace(resp.Headers.Get("X-Nextjs-Redirect")) != "" {
			return "", false
		}
	}
	ctLow := strings.ToLower(resp.ContentType)
	if !strings.Contains(ctLow, "text/x-component") {
		return "", false
	}
	rawStr := strings.TrimSpace(string(resp.Body))
	if rawStr == "" {
		return "", false
	}
	lowStr := strings.ToLower(rawStr)
	if strings.HasPrefix(lowStr, "<!doctype") || strings.HasPrefix(lowStr, "<html") {
		return "", false
	}
	for _, errDig := range []string{
		"next_redirect", "next_not_found", "server action not found",
		"failed to find server action", "invalid server action", "action not found",
	} {
		if strings.Contains(lowStr, errDig) {
			return "", false
		}
	}
	if bogusResp != nil && bogusResp.Status == 200 {
		if strings.TrimSpace(string(bogusResp.Body)) == rawStr {
			return "", false
		}
		candHash := structuralHashWebBfsGo(resp.Body)
		if bogusHash != 0 && candHash == bogusHash && absIntGo(len(resp.Body)-len(bogusResp.Body)) <= bogusTol {
			return "", false
		}
	}
	var dataRows []string
	for _, rawLine := range strings.Split(rawStr, "\n") {
		ln := strings.TrimSpace(rawLine)
		if ln == "" {
			continue
		}
		colonIdx := strings.IndexByte(ln, ':')
		if colonIdx <= 0 || colonIdx > 8 {
			continue
		}
		rowID := ln[:colonIdx]
		validRowID := true
		for i := 0; i < len(rowID); i++ {
			c := rowID[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				validRowID = false
				break
			}
		}
		if !validRowID {
			continue
		}
		valPart := strings.TrimSpace(ln[colonIdx+1:])
		if valPart == "" || strings.HasPrefix(valPart, "I[") || strings.HasPrefix(valPart, "HL[") ||
			strings.HasPrefix(valPart, "\"$S") || strings.HasPrefix(valPart, "[\"$@") {
			continue
		}
		if strings.HasPrefix(valPart, "E{") || strings.HasPrefix(valPart, "E[") {
			return "", false
		}
		if valPart == "null" || valPart == "undefined" || valPart == "{}" || valPart == "[]" || valPart == "false" {
			continue
		}
		if isAuthzErrorEnvelopeGo(valPart) {
			return "", false
		}
		dataRows = append(dataRows, valPart)
	}
	if len(dataRows) == 0 {
		return "", false
	}
	joined := strings.Join(dataRows, "\n")
	if len(joined) < 4 {
		return "", false
	}
	return joined, true
}

func (r *statefulAuthzRunner) primaryOwnerSessionGo() *authzRoleSession {
	if r.roleASess.isActive() {
		return r.roleASess
	}
	if r.adminSess.isActive() {
		return r.adminSess
	}
	return nil
}

func (r *statefulAuthzRunner) verifyNextServerActionsGo(ep ActiveDastEndpointInput) {
	targetU := r.resolveRouteTemplateURL(strings.TrimSpace(ep.URL))
	if targetU == "" || isSessionDestructiveRouteGo(targetU) {
		return
	}
	pu, err := url.Parse(targetU)
	if err != nil || !r.isAllowedScope(pu) {
		return
	}
	actionIDs := extractNextActionIDsFromInputGo(ep)
	if len(actionIDs) == 0 {
		return
	}
	ownerSess := r.primaryOwnerSessionGo()
	rscCType := "text/plain;charset=UTF-8"
	emptyArgs := []byte("[]")

	bogusHdr1 := map[string]string{
		"Next-Action": "0000000000000000000000000000000000000000",
		"Accept":      "text/x-component",
	}
	bogusHdr2 := map[string]string{
		"Next-Action": "ffffffffffffffffffffffffffffffffffffffff",
		"Accept":      "text/x-component",
	}
	bogusResp1, _ := r.doRoleRequest("POST", targetU, rscCType, emptyArgs, ownerSess, bogusHdr1, false)
	bogusJitter := 0
	var bogusHash uint64
	bogusTol := 500
	if bogusResp1 != nil {
		bogusHash = structuralHashWebBfsGo(bogusResp1.Body)
		if bogusResp2, errB2 := r.doRoleRequest("POST", targetU, rscCType, emptyArgs, ownerSess, bogusHdr2, false); errB2 == nil && bogusResp2 != nil {
			bogusJitter = absIntGo(len(bogusResp1.Body) - len(bogusResp2.Body))
		}
		bogusTol = dualBaselineToleranceGo(len(bogusResp1.Body), bogusJitter)
	}

	var anonBogusChecked bool
	var anonBogusResp *dastHttpResp
	var anonBogusHash uint64
	anonBogusTol := 500

	for _, actionID := range actionIDs {
		if !r.markSeen("next_act:" + targetU + ":" + actionID) {
			continue
		}
		actHdrs := map[string]string{
			"Next-Action": actionID,
			"Accept":      "text/x-component",
		}
		anonResp, _ := r.doRoleRequest("POST", targetU, rscCType, emptyArgs, nil, actHdrs, false)
		anonData, anonOk := extractNextRscActionDataGo(anonResp, bogusResp1, bogusHash, bogusTol)
		if anonOk && ownerSess != nil {
			if !anonBogusChecked {
				anonBogusChecked = true
				anonBogusResp, _ = r.doRoleRequest("POST", targetU, rscCType, emptyArgs, nil, bogusHdr1, false)
				if anonBogusResp != nil {
					anonBogusHash = structuralHashWebBfsGo(anonBogusResp.Body)
					anonBogusTol = dualBaselineToleranceGo(len(anonBogusResp.Body), bogusJitter)
				}
			}
			anonData, anonOk = extractNextRscActionDataGo(anonResp, anonBogusResp, anonBogusHash, anonBogusTol)
		}

		var ownerResp *dastHttpResp
		var ownerData string
		var ownerOk bool
		if ownerSess != nil {
			ownerResp, _ = r.doRoleRequest("POST", targetU, rscCType, emptyArgs, ownerSess, actHdrs, false)
			ownerData, ownerOk = extractNextRscActionDataGo(ownerResp, bogusResp1, bogusHash, bogusTol)
		}

		if !anonOk && ownerOk && r.roleBSess.isActive() {
			roleBResp, _ := r.doRoleRequest("POST", targetU, rscCType, emptyArgs, r.roleBSess, actHdrs, false)
			roleBData, roleBOk := extractNextRscActionDataGo(roleBResp, bogusResp1, bogusHash, bogusTol)
			lowOwnerD := strings.ToLower(ownerData)
			isZodValidationErr := strings.Contains(lowOwnerD, `"fielderrors"`) ||
				strings.Contains(lowOwnerD, `"formerrors"`) ||
				strings.Contains(lowOwnerD, `"zoderror"`)
			if roleBOk && !isZodValidationErr && !hasExplicitTenantOrOwnerConflictGo(ownerData, roleBData) {
				sameSensitiveFlight := ownerData == roleBData &&
					(isSensitiveRpcPayloadGo(ownerData) || isPrivilegedAdminRouteGo(pu.Path, "POST") || ownerSess == r.adminSess)
				if hasSharedOwnerFieldGo(ownerData, roleBData) || sameSensitiveFlight {
					r.emitFinding(ActiveDastFinding{
						Agent:    "DEADHAND-Schema",
						Title:    fmt.Sprintf("[CONFIRMED] Cross-Role Next.js Server Action BOLA (%s #%s)", targetU, shortHexGo(actionID)),
						Category: "Broken Object Level Authorization (Next.js Server Action)",
						Severity: "High",
						CVSS:     8.6,
						Vector:   "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
						CWE:      "CWE-639",
						OWASP:    "A01:2021 - Broken Access Control",
						Asset:    targetU,
						Evidence: fmt.Sprintf(
							"Next-Action: %s | Anon=%d, %s=200 (%dB), Role-B=200 (%dB, RSC Flight verified)",
							actionID, statusOrZeroGo(anonResp), ownerSess.label, len(ownerResp.Body), len(roleBResp.Body),
						),
						RootCause:   "Next.js 'use server' funksiyasi sessiya foydalanuvchisi obyekt egasi ekanini tekshirmasdan RSC Flight ma'lumotlarini qaytarmoqda.",
						Remediation: "Har bir Next.js Server Action ichida sessiya va resurs egasini (`ownerId == session.user.id`) server tomonida tekshiring.",
						QoD:         95,
					})
					continue
				}
			}
		}

		if anonOk {
			isPrivPath := isPrivilegedAdminRouteGo(pu.Path, "POST")
			shouldReport := false
			if ownerOk {
				if !hasExplicitTenantOrOwnerConflictGo(ownerData, anonData) &&
					(isSensitiveRpcPayloadGo(anonData) || isPrivPath) {
					shouldReport = true
				}
			} else if isSensitiveRpcPayloadGo(anonData) || isPrivPath {
				shouldReport = true
			}
			if shouldReport {
				r.emitFinding(ActiveDastFinding{
					Agent:    "DEADHAND-Schema",
					Title:    fmt.Sprintf("[CONFIRMED] Unauthenticated Next.js Server Action Invocation (%s #%s)", targetU, shortHexGo(actionID)),
					Category: "Missing Authorization (Next.js Server Action)",
					Severity: "High",
					CVSS:     8.2,
					Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
					CWE:      "CWE-862",
					OWASP:    "A01:2021 - Broken Access Control",
					Asset:    targetU,
					Evidence: fmt.Sprintf(
						"Next-Action: %s | Unauthenticated POST -> 200 text/x-component (%dB RSC Flight data)",
						actionID, len(anonResp.Body),
					),
					RootCause:   "Next.js Server Action endpoint autentifikatsiya tekshiruvisiz to'g'ridan-to'g'ri `Next-Action` identifikatori orqali chaqirilishi mumkin.",
					Remediation: "Har bir `'use server'` action boshida `auth()` sessiyasini va foydalanuvchi ruxsatini majburiy tekshiring.",
					QoD:         94,
				})
			}
		}
	}
}

func statusOrZeroGo(resp *dastHttpResp) int {
	if resp == nil {
		return 0
	}
	return resp.Status
}

func buildTrpcNegativeControlURLGo(pu *url.URL) string {
	orig := pu.Scheme + "://" + pu.Host
	pLow := asciiLowerBytesStrGo(pu.Path)
	if idx := strings.Index(pLow, "/api/trpc/"); idx >= 0 {
		return orig + pu.Path[:idx+10] + "deadhandDiagNonExistent99182"
	}
	if idx := strings.Index(pLow, "/trpc/"); idx >= 0 {
		return orig + pu.Path[:idx+6] + "deadhandDiagNonExistent99182"
	}
	return orig + "/api/trpc/deadhandDiagNonExistent99182"
}

func extractSingleTrpcItemDataGo(item map[string]any) (string, bool) {
	if item == nil {
		return "", false
	}
	if errVal, hasErr := item["error"]; hasErr && errVal != nil {
		return "", false
	}
	resRaw, hasRes := item["result"]
	if !hasRes || resRaw == nil {
		return "", false
	}
	resMap, okM := resRaw.(map[string]any)
	if !okM {
		return "", false
	}
	dataVal, hasData := resMap["data"]
	if !hasData || dataVal == nil {
		return "", false
	}
	if dm, okDM := dataVal.(map[string]any); okDM {
		if innerJSON, hasJ := dm["json"]; hasJ && len(dm) <= 2 {
			if innerJSON == nil {
				return "", false
			}
			dataVal = innerJSON
		}
	}
	jb, err := json.Marshal(dataVal)
	if err != nil {
		return "", false
	}
	ds := strings.TrimSpace(string(jb))
	if ds == "" || ds == "null" || ds == "{}" || ds == "[]" || ds == "false" || ds == "\"\"" {
		return "", false
	}
	if isAuthzErrorEnvelopeGo(ds) {
		return "", false
	}
	return ds, true
}

func extractValidTrpcResultDataGo(resp *dastHttpResp) (string, bool) {
	if resp == nil || resp.Status != 200 || len(resp.Body) == 0 {
		return "", false
	}
	ctLow := strings.ToLower(resp.ContentType)
	if !strings.Contains(ctLow, "json") && !json.Valid(resp.Body) {
		return "", false
	}
	var single map[string]any
	if json.Unmarshal(resp.Body, &single) == nil && len(single) > 0 {
		return extractSingleTrpcItemDataGo(single)
	}
	var batch []map[string]any
	if json.Unmarshal(resp.Body, &batch) == nil && len(batch) > 0 {
		var parts []string
		for _, it := range batch {
			dStr, ok := extractSingleTrpcItemDataGo(it)
			if !ok {
				return "", false
			}
			parts = append(parts, dStr)
		}
		if len(parts) > 0 {
			return strings.Join(parts, "\n"), true
		}
	}
	return "", false
}

func isSensitiveTrpcTargetGo(pathStr string, dataJSON string) bool {
	if isSensitiveRpcPayloadGo(dataJSON) {
		return true
	}
	pLow := strings.ToLower(pathStr)
	for _, kw := range []string{
		"admin", "billing", "invoice", "secret", "internal", "user", "account",
		"order", "payment", "token", "key", "export", "private", "tenant", "org", "audit",
	} {
		if strings.Contains(pLow, kw) {
			return true
		}
	}
	return false
}

func extractTrpcProcLabelGo(pu *url.URL) string {
	pLow := asciiLowerBytesStrGo(pu.Path)
	if idx := strings.Index(pLow, "/api/trpc/"); idx >= 0 {
		return pu.Path[idx+10:]
	}
	if idx := strings.Index(pLow, "/trpc/"); idx >= 0 {
		return pu.Path[idx+6:]
	}
	return pu.Path
}

func (r *statefulAuthzRunner) verifyTrpcProcedureAuthzGo(ep ActiveDastEndpointInput) {
	targetU := r.resolveRouteTemplateURL(strings.TrimSpace(ep.URL))
	if targetU == "" || isSessionDestructiveRouteGo(targetU) {
		return
	}
	pu, err := url.Parse(targetU)
	if err != nil || !r.isAllowedScope(pu) {
		return
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method != "POST" {
		method = "GET"
	}
	if !r.markSeen("trpc_ep:" + method + ":" + targetU) {
		return
	}
	ownerSess := r.primaryOwnerSessionGo()
	negURL := buildTrpcNegativeControlURLGo(pu)
	negResp, _ := r.doRoleRequest("GET", negURL, "", nil, ownerSess, nil, false)
	negData, negOk := extractValidTrpcResultDataGo(negResp)
	var negHash uint64
	if negOk {
		negHash = structuralHashWebBfsGo([]byte(negData))
	}

	probeURL := targetU
	var reqBody []byte
	reqCType := ""
	if method == "GET" && pu.RawQuery == "" {
		probeURL = targetU + "?input=%7B%22id%22%3A%221%22%7D"
	} else if method == "POST" {
		bSynth, ctSynth := synthesizeAuthzDtoPayloadGo("POST", ep)
		if len(bSynth) > 0 {
			reqBody, reqCType = bSynth, ctSynth
		} else {
			reqBody, reqCType = []byte(`{"id":"1"}`), "application/json"
		}
	}

	isNegClone := func(dStr string) bool {
		if !negOk {
			return false
		}
		if dStr == negData {
			return true
		}
		return negHash != 0 && structuralHashWebBfsGo([]byte(dStr)) == negHash && absIntGo(len(dStr)-len(negData)) <= 500
	}

	var ownerResp *dastHttpResp
	var ownerData string
	var ownerOk bool
	if ownerSess != nil {
		ownerResp, _ = r.doRoleRequest(method, probeURL, reqCType, reqBody, ownerSess, nil, false)
		if method == "GET" && probeURL != targetU && (ownerResp == nil || ownerResp.Status == 400) {
			probeURL = targetU
			ownerResp, _ = r.doRoleRequest(method, probeURL, reqCType, reqBody, ownerSess, nil, false)
		}
		ownerData, ownerOk = extractValidTrpcResultDataGo(ownerResp)
		if ownerOk && isNegClone(ownerData) {
			ownerOk = false
		}
	}

	anonResp, _ := r.doRoleRequest(method, probeURL, reqCType, reqBody, nil, nil, false)
	if ownerSess == nil && method == "GET" && probeURL != targetU && (anonResp == nil || anonResp.Status == 400) {
		probeURL = targetU
		anonResp, _ = r.doRoleRequest(method, probeURL, reqCType, reqBody, nil, nil, false)
	}
	anonData, anonOk := extractValidTrpcResultDataGo(anonResp)
	if anonOk && isNegClone(anonData) {
		anonOk = false
	}

	procLabel := extractTrpcProcLabelGo(pu)
	if !anonOk && ownerOk && r.roleBSess.isActive() {
		roleBResp, _ := r.doRoleRequest(method, probeURL, reqCType, reqBody, r.roleBSess, nil, false)
		roleBData, roleBOk := extractValidTrpcResultDataGo(roleBResp)
		if roleBOk && !isNegClone(roleBData) && !hasExplicitTenantOrOwnerConflictGo(ownerData, roleBData) {
			samePrivTrpc := !isPublicCatalogRouteGo(pu.Path) && ownerData == roleBData &&
				(isSensitiveTrpcTargetGo(pu.Path, ownerData) || isPrivilegedAdminRouteGo(pu.Path, method) || ownerSess == r.adminSess)
			if hasSharedOwnerFieldGo(ownerData, roleBData) || samePrivTrpc {
				r.emitFinding(ActiveDastFinding{
					Agent:    "DEADHAND-Schema",
					Title:    fmt.Sprintf("[CONFIRMED] Cross-Role tRPC Procedure BOLA (%s)", procLabel),
					Category: "Broken Object Level Authorization (tRPC Procedure)",
					Severity: "High",
					CVSS:     8.6,
					Vector:   "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
					CWE:      "CWE-639",
					OWASP:    "A01:2021 - Broken Access Control",
					Asset:    probeURL,
					Evidence: fmt.Sprintf(
						"tRPC %s (%s) | Anon rejected (%d), %s=200 result.data (%dB), Role-B=200 result.data (%dB)",
						procLabel, method, statusOrZeroGo(anonResp), ownerSess.label, len(ownerData), len(roleBData),
					),
					RootCause:   "tRPC protsedurasi resurs egasini (`ctx.session.user.id`) tekshirmasdan boshqa rol uchun `result.data` qaytarmoqda.",
					Remediation: "tRPC routerda `protectedProcedure` middleware va so'rov filtrida `userId: ctx.session.user.id` shartini qo'llang.",
					QoD:         95,
				})
				return
			}
		}
	}

	if anonOk && !isPublicCatalogRouteGo(pu.Path) && isSensitiveTrpcTargetGo(pu.Path, anonData) {
		if !ownerOk || !hasExplicitTenantOrOwnerConflictGo(ownerData, anonData) {
			r.emitFinding(ActiveDastFinding{
				Agent:    "DEADHAND-Schema",
				Title:    fmt.Sprintf("[CONFIRMED] Unauthenticated tRPC Procedure Access (%s)", procLabel),
				Category: "Missing Authorization (tRPC Procedure)",
				Severity: "High",
				CVSS:     8.2,
				Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				CWE:      "CWE-862",
				OWASP:    "A01:2021 - Broken Access Control",
				Asset:    probeURL,
				Evidence: fmt.Sprintf(
					"tRPC %s (%s) | Unauthenticated request returned HTTP 200 valid result.data (%dB)",
					procLabel, method, len(anonData),
				),
				RootCause:   "Ichki/maxfiy tRPC protsedurasi `protectedProcedure` o'rniga `publicProcedure` sifatida ochiq qoldirilgan.",
				Remediation: "tRPC protsedurasini `protectedProcedure` middleware orqali himoyalang va roli bo'yicha ruxsatni tekshiring.",
				QoD:         94,
			})
		}
	}
}

func encodeGrpcWebFrameGo(payload []byte, asText bool) ([]byte, string) {
	frame := make([]byte, 5+len(payload))
	frame[0] = 0x00
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)
	if asText {
		enc := make([]byte, base64.StdEncoding.EncodedLen(len(frame)))
		base64.StdEncoding.Encode(enc, frame)
		return enc, "application/grpc-web-text"
	}
	return frame, "application/grpc-web+proto"
}

func decodeGrpcWebTextBytesGo(raw []byte) ([]byte, bool) {
	var clean []byte
	for _, b := range raw {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			clean = append(clean, b)
		}
	}
	if len(clean) == 0 {
		return nil, false
	}
	var out []byte
	segStart := 0
	i := 0
	for i < len(clean) {
		if clean[i] == '=' {
			for i < len(clean) && clean[i] == '=' {
				i++
			}
			chunk, err := base64.StdEncoding.DecodeString(string(clean[segStart:i]))
			if err != nil {
				return nil, false
			}
			out = append(out, chunk...)
			segStart = i
			continue
		}
		i++
	}
	if segStart < len(clean) {
		chunk, err := base64.StdEncoding.DecodeString(string(clean[segStart:]))
		if err != nil {
			chunkRaw, errRaw := base64.RawStdEncoding.DecodeString(string(clean[segStart:]))
			if errRaw != nil {
				return nil, false
			}
			chunk = chunkRaw
		}
		out = append(out, chunk...)
	}
	return out, len(out) >= 5
}

func decodeGrpcWebResponseGo(resp *dastHttpResp) ([]byte, int, bool, bool) {
	if resp == nil || resp.Status != 200 {
		return nil, -1, false, false
	}
	ctLow := strings.ToLower(strings.TrimSpace(resp.ContentType))
	if !strings.HasPrefix(ctLow, "application/grpc-web") {
		return nil, -1, false, false
	}
	wire := resp.Body
	if strings.Contains(ctLow, "grpc-web-text") {
		dec, okD := decodeGrpcWebTextBytesGo(resp.Body)
		if !okD {
			return nil, -1, false, false
		}
		wire = dec
	}
	grpcStatus := -1
	hasStatus := false
	if resp.Headers != nil {
		if hs := strings.TrimSpace(resp.Headers.Get("Grpc-Status")); hs != "" {
			if stV, errI := strconv.Atoi(hs); errI == nil {
				grpcStatus = stV
				hasStatus = true
			}
		}
	}
	if len(wire) == 0 {
		return nil, grpcStatus, hasStatus, hasStatus
	}
	if len(wire) < 5 {
		return nil, -1, false, false
	}
	var dataBuf bytes.Buffer
	offset := 0
	for offset < len(wire) {
		if offset+5 > len(wire) {
			return nil, -1, false, false
		}
		flag := wire[offset]
		msgLen := int(binary.BigEndian.Uint32(wire[offset+1 : offset+5]))
		if msgLen < 0 || msgLen > 262144 || offset+5+msgLen > len(wire) {
			return nil, -1, false, false
		}
		chunk := wire[offset+5 : offset+5+msgLen]
		offset += 5 + msgLen
		if flag&0x80 != 0 {
			for _, trLine := range strings.Split(string(chunk), "\n") {
				tl := strings.TrimSpace(trLine)
				if kv := strings.SplitN(tl, ":", 2); len(kv) == 2 {
					if strings.EqualFold(strings.TrimSpace(kv[0]), "grpc-status") {
						if stV, errI := strconv.Atoi(strings.TrimSpace(kv[1])); errI == nil {
							grpcStatus = stV
							hasStatus = true
						}
					}
				}
			}
		} else if flag == 0x00 {
			dataBuf.Write(chunk)
		} else {
			return nil, -1, false, false
		}
	}
	return dataBuf.Bytes(), grpcStatus, hasStatus, true
}

func hasPrintableGrpcServiceTokenGo(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	run := 0
	hasDot := false
	for _, b := range data {
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' {
			run++
			if b == '.' {
				hasDot = true
			}
			if run >= 5 && hasDot {
				return true
			}
		} else {
			run = 0
			hasDot = false
		}
	}
	return false
}

func (r *statefulAuthzRunner) probeGrpcWebNegativeControlGo(orig string) ([]byte, bool) {
	negFrame, cType := encodeGrpcWebFrameGo(nil, false)
	hdrs := map[string]string{
		"X-Grpc-Web": "1",
		"Accept":     "application/grpc-web+proto,application/grpc-web-text;q=0.9",
	}
	resp, err := r.doRoleRequest("POST", orig+"/deadhand.Diag991/Ping", cType, negFrame, nil, hdrs, false)
	if err != nil {
		return nil, false
	}
	data, st, hasSt, ok := decodeGrpcWebResponseGo(resp)
	if ok && hasSt && st == 0 {
		return data, true
	}
	return nil, false
}

func (r *statefulAuthzRunner) verifyGrpcWebOriginReflectionGo(baseURL string) {
	bu, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || !r.isAllowedScope(bu) {
		return
	}
	orig := dastOriginKey(bu)
	if !r.markSeen("grpc_refl:" + orig) {
		return
	}
	// Protobuf ServerReflectionRequest{ list_services: "*" } -> tag 7 (string): 0x3a, 0x01, '*'
	reflFrame, cType := encodeGrpcWebFrameGo([]byte{0x3a, 0x01, '*'}, false)
	hdrs := map[string]string{
		"X-Grpc-Web": "1",
		"Accept":     "application/grpc-web+proto,application/grpc-web-text;q=0.9",
	}
	for _, reflPath := range []string{
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
	} {
		reflURL := orig + reflPath
		resp, errR := r.doRoleRequest("POST", reflURL, cType, reflFrame, nil, hdrs, false)
		if errR != nil {
			continue
		}
		data, st, hasSt, ok := decodeGrpcWebResponseGo(resp)
		if !ok || !hasSt || st != 0 || !hasPrintableGrpcServiceTokenGo(data) {
			continue
		}
		negData, negZero := r.probeGrpcWebNegativeControlGo(orig)
		if negZero && bytes.Equal(negData, data) {
			return
		}
		r.emitFinding(ActiveDastFinding{
			Agent:       "DEADHAND-Protocol",
			Title:       fmt.Sprintf("[CONFIRMED] Unauthenticated gRPC-Web ServerReflection Exposed (%s)", reflURL),
			Category:    "gRPC-Web Schema & Service Reflection Exposure",
			Severity:    "Medium",
			CVSS:        6.5,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
			CWE:         "CWE-200",
			OWASP:       "A05:2021 - Security Misconfiguration",
			Asset:       reflURL,
			Evidence:    fmt.Sprintf("gRPC-Web ServerReflectionInfo returned grpc-status=0 (%dB service list frame)", len(data)),
			RootCause:   "Production gRPC-Web proksi orqali `ServerReflectionInfo` xizmati autentifikatsiyasiz ochiq qoldirilgan.",
			Remediation: "Production muhitida `reflection.Register(grpcServer)` ni o'chiring va gRPC-Web proksida reflection yo'llarini bloklang.",
			QoD:         95,
		})
		return
	}
}

func isPrivilegedGrpcWebPathGo(pathStr string) bool {
	low := strings.ToLower(pathStr)
	for _, kw := range []string{
		"admin", "internal", "secret", "billing", "invoice", "user", "account",
		"vault", "token", "key", "config", "audit", "manage", "tenant", "role", "payment", "private",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func (r *statefulAuthzRunner) verifyGrpcWebSurfaceGo(ep ActiveDastEndpointInput) {
	targetU := r.resolveRouteTemplateURL(strings.TrimSpace(ep.URL))
	if targetU == "" || isSessionDestructiveRouteGo(targetU) {
		return
	}
	pu, err := url.Parse(targetU)
	if err != nil || !r.isAllowedScope(pu) {
		return
	}
	orig := dastOriginKey(pu)
	r.verifyGrpcWebOriginReflectionGo(orig)
	if !r.markSeen("grpc_ep:" + targetU) {
		return
	}
	negData, negZero := r.probeGrpcWebNegativeControlGo(orig)
	emptyFrame, cType := encodeGrpcWebFrameGo(nil, false)
	hdrs := map[string]string{
		"X-Grpc-Web": "1",
		"Accept":     "application/grpc-web+proto,application/grpc-web-text;q=0.9",
	}
	isValidData := func(resp *dastHttpResp) ([]byte, int, bool) {
		data, st, hasSt, ok := decodeGrpcWebResponseGo(resp)
		if !ok || !hasSt || st != 0 || len(data) == 0 {
			return nil, st, false
		}
		if negZero && bytes.Equal(negData, data) {
			return nil, st, false
		}
		return data, st, true
	}

	anonResp, _ := r.doRoleRequest("POST", targetU, cType, emptyFrame, nil, hdrs, false)
	anonData, anonGrpcSt, anonValid := isValidData(anonResp)

	ownerSess := r.primaryOwnerSessionGo()
	var ownerData []byte
	var ownerValid bool
	if ownerSess != nil {
		ownerResp, _ := r.doRoleRequest("POST", targetU, cType, emptyFrame, ownerSess, hdrs, false)
		ownerData, _, ownerValid = isValidData(ownerResp)
	}

	if !anonValid && ownerValid && r.roleBSess.isActive() &&
		!isPublicCatalogRouteGo(pu.Path) && (isPrivilegedGrpcWebPathGo(pu.Path) || ownerSess == r.adminSess) {
		roleBResp, _ := r.doRoleRequest("POST", targetU, cType, emptyFrame, r.roleBSess, hdrs, false)
		roleBData, _, roleBValid := isValidData(roleBResp)
		if roleBValid && bytes.Equal(ownerData, roleBData) {
			r.emitFinding(ActiveDastFinding{
				Agent:    "DEADHAND-Schema",
				Title:    fmt.Sprintf("[CONFIRMED] Cross-Role gRPC-Web Service BOLA (%s)", pu.Path),
				Category: "Broken Object Level Authorization (gRPC-Web)",
				Severity: "High",
				CVSS:     8.6,
				Vector:   "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
				CWE:      "CWE-639",
				OWASP:    "A01:2021 - Broken Access Control",
				Asset:    targetU,
				Evidence: fmt.Sprintf(
					"gRPC-Web %s | Anon grpc-status=%d, %s grpc-status=0 (%dB), Role-B grpc-status=0 (%dB identical protobuf frame)",
					pu.Path, anonGrpcSt, ownerSess.label, len(ownerData), len(roleBData),
				),
				RootCause:   "gRPC-Web unary metodida rol va resurs egasini tekshiruvchi server interceptor mavjud emas.",
				Remediation: "gRPC serverga autentifikatsiya va RBAC/tenant tekshiruvchi `grpc.UnaryInterceptor` qo'shing.",
				QoD:         95,
			})
			return
		}
	}

	if anonValid && isPrivilegedGrpcWebPathGo(pu.Path) {
		r.emitFinding(ActiveDastFinding{
			Agent:    "DEADHAND-Schema",
			Title:    fmt.Sprintf("[CONFIRMED] Unauthenticated Privileged gRPC-Web Access (%s)", pu.Path),
			Category: "Missing Authorization (gRPC-Web)",
			Severity: "High",
			CVSS:     8.2,
			Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			CWE:      "CWE-862",
			OWASP:    "A01:2021 - Broken Access Control",
			Asset:    targetU,
			Evidence: fmt.Sprintf(
				"gRPC-Web %s | Unauthenticated request returned Content-Type=%s, grpc-status=0 (%dB protobuf payload)",
				pu.Path, anonResp.ContentType, len(anonData),
			),
			RootCause:   "Imtiyozli gRPC-Web xizmati autentifikatsiya interceptorisiz tashqi tarmoqqa ochiq qoldirilgan.",
			Remediation: "gRPC-Web metodlari uchun JWT/mTLS autentifikatsiya va rol tekshiruvchi `UnaryInterceptor` joriy qiling.",
			QoD:         94,
		})
	}
}
