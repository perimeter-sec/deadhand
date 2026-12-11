// SPECTRE Enterprise Multi-User HTTPS Web-RBAC Control Plane, OIDC PKCE S256,
// Tamper-Evident HMAC-SHA256 Audit Chain & Signed SIEM/Webhook Emitter (v24.0.0, ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	RoleOrgAdmin          = "OrgAdmin"
	RoleSecOpsEngineer    = "SecOpsEngineer"
	RoleComplianceAuditor = "ComplianceAuditor"
	RoleExecutiveReadOnly = "ExecutiveReadOnly"

	ControlPlanePbkdf2Iters    = 210000
	ControlPlaneSessionCookie  = "spectre_cp_sid"
	ControlPlaneAuditGenesisGo = "GENESIS_0000000000000000000000000000000000000000000000000000000000000000"
)

func roleRankControlPlaneGo(role string) int {
	switch strings.TrimSpace(role) {
	case RoleOrgAdmin:
		return 4
	case RoleSecOpsEngineer:
		return 3
	case RoleComplianceAuditor:
		return 2
	case RoleExecutiveReadOnly:
		return 1
	default:
		return 0
	}
}

func pbkdf2HmacSha256Go(password, salt []byte, iter, keyLen int) []byte {
	if iter < 1 {
		iter = 1
	}
	numBlocks := (keyLen + sha256.Size - 1) / sha256.Size
	dk := make([]byte, 0, numBlocks*sha256.Size)
	var blockBuf [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		prf := hmac.New(sha256.New, password)
		_, _ = prf.Write(salt)
		_, _ = prf.Write(blockBuf[:])
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 2; i <= iter; i++ {
			prf.Reset()
			_, _ = prf.Write(u)
			u = prf.Sum(u[:0])
			for j := 0; j < len(t); j++ {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func HashControlPlanePasswordGo(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password_too_short")
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	dk := pbkdf2HmacSha256Go([]byte(password), salt, ControlPlanePbkdf2Iters, 32)
	return fmt.Sprintf(
		"pbkdf2_sha256$%d$%s$%s",
		ControlPlanePbkdf2Iters,
		hex.EncodeToString(salt),
		hex.EncodeToString(dk),
	), nil
}

func VerifyControlPlanePasswordGo(password, encoded string) bool {
	parts := strings.Split(strings.TrimSpace(encoded), "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters < 10000 || iters > 2000000 {
		return false
	}
	salt, err1 := hex.DecodeString(parts[2])
	expDk, err2 := hex.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(expDk) != 32 {
		return false
	}
	gotDk := pbkdf2HmacSha256Go([]byte(password), salt, iters, 32)
	return subtle.ConstantTimeCompare(gotDk, expDk) == 1
}

// ComputePkceS256ChallengeGo enforces RFC 7636 S256 code_verifier rules [43..128].
func ComputePkceS256ChallengeGo(verifier string) (string, error) {
	n := len(verifier)
	if n < 43 || n > 128 {
		return "", errors.New("pkce_verifier_invalid_length")
	}
	for i := 0; i < n; i++ {
		c := verifier[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if !ok {
			return "", errors.New("pkce_verifier_invalid_charset")
		}
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

type ControlPlaneOidcClaimsGo struct {
	Iss    string   `json:"iss"`
	Sub    string   `json:"sub"`
	Aud    string   `json:"aud"`
	Email  string   `json:"email"`
	Groups []string `json:"groups"`
	Exp    int64    `json:"exp"`
	Iat    int64    `json:"iat"`
}

func SignEdDSAIdTokenGo(priv ed25519.PrivateKey, claims ControlPlaneOidcClaimsGo) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid_ed25519_private_key")
	}
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	plRaw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	plB64 := base64.RawURLEncoding.EncodeToString(plRaw)
	signingInput := hdrB64 + "." + plB64
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func VerifyEdDSAIdTokenGo(
	token string,
	pub ed25519.PublicKey,
	expectedIss string,
	expectedAud string,
	nowUnix int64,
) (*ControlPlaneOidcClaimsGo, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("oidc_missing_ed25519_pubkey")
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, errors.New("jwt_malformed")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("jwt_header_b64_invalid")
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "EdDSA" {
		return nil, errors.New("jwt_alg_rejected")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("jwt_sig_invalid")
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sigBytes) {
		return nil, errors.New("jwt_ed25519_verify_failed")
	}
	plBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("jwt_payload_b64_invalid")
	}
	var claims ControlPlaneOidcClaimsGo
	if err := json.Unmarshal(plBytes, &claims); err != nil {
		return nil, errors.New("jwt_claims_json_invalid")
	}
	if expectedIss != "" && claims.Iss != expectedIss {
		return nil, errors.New("jwt_issuer_mismatch")
	}
	if expectedAud != "" && claims.Aud != expectedAud {
		return nil, errors.New("jwt_audience_mismatch")
	}
	if claims.Exp <= nowUnix {
		return nil, errors.New("jwt_expired")
	}
	return &claims, nil
}

func mapOidcGroupsToRoleGo(groups []string) string {
	bestRole := ""
	bestRank := 0
	for _, g := range groups {
		gl := strings.ToLower(strings.TrimSpace(g))
		cand := ""
		switch gl {
		case "spectre-admins", "orgadmin", "sec-admins":
			cand = RoleOrgAdmin
		case "spectre-secops", "secopsengineer", "appsec-engineers":
			cand = RoleSecOpsEngineer
		case "spectre-auditors", "complianceauditor", "grc-auditors":
			cand = RoleComplianceAuditor
		case "spectre-executives", "executivereadonly", "ciso-exec":
			cand = RoleExecutiveReadOnly
		}
		if r := roleRankControlPlaneGo(cand); r > bestRank {
			bestRank = r
			bestRole = cand
		}
	}
	return bestRole
}

type ControlPlaneAuditEntryGo struct {
	Seq       int    `json:"seq"`
	Timestamp string `json:"timestamp"`
	Actor     string `json:"actor"`
	Role      string `json:"role"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	PrevHash  string `json:"prev_hash"`
	EntryHash string `json:"entry_hash"`
}

func ComputeAuditEntryHmacGo(
	hmacKey []byte,
	seq int,
	ts, actor, role, action, target, prevHash string,
) string {
	mac := hmac.New(sha256.New, hmacKey)
	msg := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s", seq, ts, actor, role, action, target, prevHash)
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyAuditChainGo(entries []ControlPlaneAuditEntryGo, hmacKey []byte) (bool, int, string) {
	if len(hmacKey) == 0 {
		return false, 0, "empty_hmac_key"
	}
	expectedPrev := ControlPlaneAuditGenesisGo
	for idx, e := range entries {
		expSeq := idx + 1
		if e.Seq != expSeq {
			return false, expSeq, "non_contiguous_sequence"
		}
		if e.PrevHash != expectedPrev {
			return false, e.Seq, "prev_hash_chain_break"
		}
		comp := ComputeAuditEntryHmacGo(
			hmacKey, e.Seq, e.Timestamp, e.Actor, e.Role, e.Action, e.Target, e.PrevHash,
		)
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(e.EntryHash)), []byte(comp)) != 1 {
			return false, e.Seq, "entry_hmac_mismatch"
		}
		expectedPrev = comp
	}
	return true, 0, "OK"
}

type ControlPlanePrincipalGo struct {
	Username     string `json:"username"`
	Role         string `json:"role"`
	PasswordHash string `json:"password_hash"`
}

type controlPlaneSessionGo struct {
	SessionID string
	Username  string
	Role      string
	CsrfToken string
	ExpiresAt time.Time
}

type controlPlanePkceStateGo struct {
	CodeChallenge string
	ExpiresAt     time.Time
}

type ControlPlaneSlaSnapshotGo struct {
	TotalOpen            int     `json:"total_open"`
	RemediatedCount      int     `json:"remediated_count"`
	ActiveRiskAccepted   int     `json:"active_risk_accepted"`
	ExpiredReactivations int     `json:"expired_reactivations"`
	SlaBreachedCount     int     `json:"sla_breached_count"`
	SlaCompliancePct     float64 `json:"sla_compliance_pct"`
	MttrHours            float64 `json:"mttr_hours"`
}

type ControlPlaneServerStateGo struct {
	mu             sync.RWMutex
	auditKey       []byte
	oidcIssuer     string
	oidcAudience   string
	oidcPubKey     ed25519.PublicKey
	studioHtmlPath string
	principals     map[string]ControlPlanePrincipalGo
	sessions       map[string]controlPlaneSessionGo
	pkceStates     map[string]controlPlanePkceStateGo
	auditLog       []ControlPlaneAuditEntryGo
	slaMetrics     ControlPlaneSlaSnapshotGo
}

func NewControlPlaneServerStateGo(
	auditSecret string,
	oidcIssuer string,
	oidcAudience string,
	oidcPub ed25519.PublicKey,
	studioHtmlPath string,
) *ControlPlaneServerStateGo {
	keyBytes := []byte(strings.TrimSpace(auditSecret))
	if len(keyBytes) == 0 {
		rnd := make([]byte, 32)
		_, _ = io.ReadFull(rand.Reader, rnd)
		keyBytes = rnd
	}
	return &ControlPlaneServerStateGo{
		auditKey:       keyBytes,
		oidcIssuer:     oidcIssuer,
		oidcAudience:   oidcAudience,
		oidcPubKey:     oidcPub,
		studioHtmlPath: studioHtmlPath,
		principals:     make(map[string]ControlPlanePrincipalGo),
		sessions:       make(map[string]controlPlaneSessionGo),
		pkceStates:     make(map[string]controlPlanePkceStateGo),
		slaMetrics: ControlPlaneSlaSnapshotGo{
			TotalOpen:        3,
			RemediatedCount:  9,
			SlaBreachedCount: 0,
			SlaCompliancePct: 100.0,
			MttrHours:        14.5,
		},
	}
}

func (st *ControlPlaneServerStateGo) UpsertPrincipalGo(username, role, password string) error {
	u := strings.TrimSpace(username)
	if u == "" || roleRankControlPlaneGo(role) == 0 {
		return errors.New("invalid_principal_or_role")
	}
	pwHash, err := HashControlPlanePasswordGo(password)
	if err != nil {
		return err
	}
	st.mu.Lock()
	st.principals[u] = ControlPlanePrincipalGo{Username: u, Role: role, PasswordHash: pwHash}
	st.mu.Unlock()
	return nil
}

func (st *ControlPlaneServerStateGo) AppendAuditEventGo(actor, role, action, target string) ControlPlaneAuditEntryGo {
	st.mu.Lock()
	defer st.mu.Unlock()
	seq := len(st.auditLog) + 1
	prev := ControlPlaneAuditGenesisGo
	if seq > 1 {
		prev = st.auditLog[seq-2].EntryHash
	}
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	eh := ComputeAuditEntryHmacGo(st.auditKey, seq, ts, actor, role, action, target, prev)
	entry := ControlPlaneAuditEntryGo{
		Seq:       seq,
		Timestamp: ts,
		Actor:     actor,
		Role:      role,
		Action:    action,
		Target:    target,
		PrevHash:  prev,
		EntryHash: eh,
	}
	st.auditLog = append(st.auditLog, entry)
	return entry
}

func (st *ControlPlaneServerStateGo) SnapshotAuditChainGo() []ControlPlaneAuditEntryGo {
	st.mu.RLock()
	defer st.mu.RUnlock()
	out := make([]ControlPlaneAuditEntryGo, len(st.auditLog))
	copy(out, st.auditLog)
	return out
}

func randomHexTokenGo(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (st *ControlPlaneServerStateGo) issueSessionGo(w http.ResponseWriter, username, role string) (string, error) {
	sid, err := randomHexTokenGo(32)
	if err != nil {
		return "", err
	}
	csrfTok, err := randomHexTokenGo(32)
	if err != nil {
		return "", err
	}
	sess := controlPlaneSessionGo{
		SessionID: sid,
		Username:  username,
		Role:      role,
		CsrfToken: csrfTok,
		ExpiresAt: time.Now().UTC().Add(8 * time.Hour),
	}
	st.mu.Lock()
	st.sessions[sid] = sess
	st.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     ControlPlaneSessionCookie,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   28800,
	})
	return csrfTok, nil
}

func applyControlPlaneSecurityHeadersGo(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(
		"Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none';",
	)
}

func (st *ControlPlaneServerStateGo) authenticateRequestGo(
	w http.ResponseWriter,
	r *http.Request,
	minRole string,
	requireCsrf bool,
) (*controlPlaneSessionGo, bool) {
	ck, err := r.Cookie(ControlPlaneSessionCookie)
	if err != nil || strings.TrimSpace(ck.Value) == "" {
		http.Error(w, `{"error":"unauthenticated"}`, http.StatusUnauthorized)
		return nil, false
	}
	st.mu.RLock()
	sess, ok := st.sessions[ck.Value]
	st.mu.RUnlock()
	if !ok || time.Now().UTC().After(sess.ExpiresAt) {
		http.Error(w, `{"error":"session_expired"}`, http.StatusUnauthorized)
		return nil, false
	}
	if requireCsrf {
		gotCsrf := strings.TrimSpace(r.Header.Get("X-Spectre-Csrf"))
		if len(gotCsrf) == 0 || subtle.ConstantTimeCompare([]byte(gotCsrf), []byte(sess.CsrfToken)) != 1 {
			st.AppendAuditEventGo(sess.Username, sess.Role, "CSRF_REJECTED", r.URL.Path)
			http.Error(w, `{"error":"csrf_token_invalid"}`, http.StatusForbidden)
			return nil, false
		}
	}
	if roleRankControlPlaneGo(sess.Role) < roleRankControlPlaneGo(minRole) {
		st.AppendAuditEventGo(sess.Username, sess.Role, "RBAC_DENIED", r.Method+" "+r.URL.Path)
		http.Error(w, `{"error":"rbac_forbidden"}`, http.StatusForbidden)
		return nil, false
	}
	return &sess, true
}

func buildControlPlaneMuxGo(st *ControlPlaneServerStateGo) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		u := strings.TrimSpace(req.Username)
		st.mu.RLock()
		pr, exists := st.principals[u]
		st.mu.RUnlock()
		if !exists || !VerifyControlPlanePasswordGo(req.Password, pr.PasswordHash) {
			st.AppendAuditEventGo(u, "anonymous", "AUTH_LOGIN_FAILED", "/api/v1/auth/login")
			http.Error(w, `{"error":"invalid_credentials"}`, http.StatusUnauthorized)
			return
		}
		csrfTok, err := st.issueSessionGo(w, pr.Username, pr.Role)
		if err != nil {
			http.Error(w, `{"error":"session_error"}`, http.StatusInternalServerError)
			return
		}
		st.AppendAuditEventGo(pr.Username, pr.Role, "AUTH_LOGIN_SUCCESS", "/api/v1/auth/login")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"username":   pr.Username,
			"role":       pr.Role,
			"csrf_token": csrfTok,
		})
	})

	mux.HandleFunc("/api/v1/auth/oidc/authorize", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
		var req struct {
			State               string `json:"state"`
			CodeChallenge       string `json:"code_challenge"`
			CodeChallengeMethod string `json:"code_challenge_method"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		if req.CodeChallengeMethod != "S256" || len(strings.TrimSpace(req.State)) < 16 || len(strings.TrimSpace(req.CodeChallenge)) < 43 {
			http.Error(w, `{"error":"pkce_s256_required"}`, http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		st.pkceStates[req.State] = controlPlanePkceStateGo{
			CodeChallenge: strings.TrimSpace(req.CodeChallenge),
			ExpiresAt:     time.Now().UTC().Add(5 * time.Minute),
		}
		st.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "pkce_method": "S256"})
	})

	mux.HandleFunc("/api/v1/auth/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 32768))
		var req struct {
			State        string `json:"state"`
			CodeVerifier string `json:"code_verifier"`
			IDToken      string `json:"id_token"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		pkceRec, exists := st.pkceStates[req.State]
		delete(st.pkceStates, req.State)
		st.mu.Unlock()
		if !exists || time.Now().UTC().After(pkceRec.ExpiresAt) {
			http.Error(w, `{"error":"pkce_state_invalid"}`, http.StatusUnauthorized)
			return
		}
		compChall, err := ComputePkceS256ChallengeGo(req.CodeVerifier)
		if err != nil || subtle.ConstantTimeCompare([]byte(compChall), []byte(pkceRec.CodeChallenge)) != 1 {
			st.AppendAuditEventGo("oidc-pending", "anonymous", "OIDC_PKCE_FAILED", "/api/v1/auth/oidc/callback")
			http.Error(w, `{"error":"pkce_verifier_mismatch"}`, http.StatusUnauthorized)
			return
		}
		claims, err := VerifyEdDSAIdTokenGo(
			req.IDToken, st.oidcPubKey, st.oidcIssuer, st.oidcAudience, time.Now().UTC().Unix(),
		)
		if err != nil {
			st.AppendAuditEventGo("oidc-pending", "anonymous", "OIDC_TOKEN_REJECTED", err.Error())
			http.Error(w, `{"error":"oidc_id_token_invalid"}`, http.StatusUnauthorized)
			return
		}
		mappedRole := mapOidcGroupsToRoleGo(claims.Groups)
		if mappedRole == "" {
			st.AppendAuditEventGo(claims.Email, "unmapped", "OIDC_GROUP_UNMAPPED", "/api/v1/auth/oidc/callback")
			http.Error(w, `{"error":"oidc_no_rbac_group"}`, http.StatusForbidden)
			return
		}
		principalID := strings.TrimSpace(claims.Email)
		if principalID == "" {
			principalID = strings.TrimSpace(claims.Sub)
		}
		csrfTok, err := st.issueSessionGo(w, principalID, mappedRole)
		if err != nil {
			http.Error(w, `{"error":"session_error"}`, http.StatusInternalServerError)
			return
		}
		st.AppendAuditEventGo(principalID, mappedRole, "OIDC_SSO_SUCCESS", claims.Iss)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"username":   principalID,
			"role":       mappedRole,
			"csrf_token": csrfTok,
		})
	})

	mux.HandleFunc("/api/v1/i18n", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"abi":              1000,
			"ok":               true,
			"default_language": "en",
			"language_order":   []string{"en", "ru", "fr", "de", "pt", "ar", "zh", "ko", "uz"},
			"languages": []map[string]string{
				{"code": "en", "name": "English", "native_name": "English", "dir": "ltr"},
				{"code": "ru", "name": "Russian", "native_name": "Русский", "dir": "ltr"},
				{"code": "fr", "name": "French", "native_name": "Français", "dir": "ltr"},
				{"code": "de", "name": "German", "native_name": "Deutsch", "dir": "ltr"},
				{"code": "pt", "name": "Portuguese", "native_name": "Português", "dir": "ltr"},
				{"code": "ar", "name": "Arabic", "native_name": "العربية", "dir": "rtl"},
				{"code": "zh", "name": "Chinese", "native_name": "简体中文", "dir": "ltr"},
				{"code": "ko", "name": "Korean", "native_name": "한국어", "dir": "ltr"},
				{"code": "uz", "name": "Uzbek", "native_name": "O'zbek", "dir": "ltr"},
			},
		})
	})

	mux.HandleFunc("/studio", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		sess, ok := st.authenticateRequestGo(w, r, RoleExecutiveReadOnly, false)
		if !ok {
			return
		}
		reqLang := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang")))
		validLang := "en"
		for _, cand := range []string{"en", "ru", "fr", "de", "pt", "ar", "zh", "ko", "uz"} {
			if reqLang == cand {
				validLang = cand
				break
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		rawHtml := []byte("<!DOCTYPE html><html><head><title>SPECTRE Studio</title></head><body>SPECTRE Web-RBAC Portal</body></html>")
		if st.studioHtmlPath != "" {
			if diskBytes, err := os.ReadFile(st.studioHtmlPath); err == nil && len(diskBytes) > 0 {
				rawHtml = diskBytes
			}
		}
		metaTag := fmt.Sprintf(
			`<meta name="spectre-web-rbac" data-user="%s" data-role="%s" data-csrf="%s" data-lang="%s">`,
			html.EscapeString(sess.Username),
			html.EscapeString(sess.Role),
			html.EscapeString(sess.CsrfToken),
			html.EscapeString(validLang),
		)
		outHtml := bytes.Replace(rawHtml, []byte("<head>"), []byte("<head>\n"+metaTag), 1)
		st.AppendAuditEventGo(sess.Username, sess.Role, "STUDIO_PORTAL_VIEW", "/studio")
		_, _ = w.Write(outHtml)
	})

	mux.HandleFunc("/api/v1/sla/metrics", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		sess, ok := st.authenticateRequestGo(w, r, RoleExecutiveReadOnly, false)
		if !ok {
			return
		}
		st.mu.RLock()
		snap := st.slaMetrics
		st.mu.RUnlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"viewer_role": sess.Role,
			"sla_metrics": snap,
		})
	})

	mux.HandleFunc("/api/v1/compliance/export", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		sess, ok := st.authenticateRequestGo(w, r, RoleComplianceAuditor, false)
		if !ok {
			return
		}
		st.AppendAuditEventGo(sess.Username, sess.Role, "COMPLIANCE_EXPORT", "/api/v1/compliance/export")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"frameworks": []string{"NIST_CSF_2.0", "ISO_27001", "PCI_DSS_4.0", "SOC2", "CIS_L1_L2", "SARIF_2.1.0", "SPDX_2.3"},
		})
	})

	mux.HandleFunc("/api/v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		_, ok := st.authenticateRequestGo(w, r, RoleComplianceAuditor, false)
		if !ok {
			return
		}
		chain := st.SnapshotAuditChainGo()
		valid, brokenSeq, reason := VerifyAuditChainGo(chain, st.auditKey)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"valid":      valid,
			"checked":    len(chain),
			"broken_seq": brokenSeq,
			"reason":     reason,
		})
	})

	mux.HandleFunc("/api/v1/scans/start", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		sess, ok := st.authenticateRequestGo(w, r, RoleSecOpsEngineer, true)
		if !ok {
			return
		}
		st.AppendAuditEventGo(sess.Username, sess.Role, "SCAN_STARTED", "/api/v1/scans/start")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "started_by": sess.Username})
	})

	mux.HandleFunc("/api/v1/findings/lifecycle", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		sess, ok := st.authenticateRequestGo(w, r, RoleSecOpsEngineer, true)
		if !ok {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
		var req struct {
			FindingKey string `json:"finding_key"`
			State      string `json:"state"`
			ExpiresAt  string `json:"expires_at"`
			Reason     string `json:"reason"`
		}
		_ = json.Unmarshal(body, &req)
		if req.State == "Risk-Accepted" && (strings.TrimSpace(req.ExpiresAt) == "" || len(strings.TrimSpace(req.Reason)) < 12) {
			http.Error(w, `{"error":"risk_acceptance_requires_expiry_and_reason"}`, http.StatusBadRequest)
			return
		}
		st.AppendAuditEventGo(sess.Username, sess.Role, "FINDING_"+strings.ToUpper(req.State), req.FindingKey)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "state": req.State})
	})

	mux.HandleFunc("/api/v1/studio/ipc", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 65536))
		var req struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal(body, &req)
		minRole := RoleSecOpsEngineer
		switch req.Action {
		case "ready", "ping_daemon", "select_project", "surface_brief":
			minRole = RoleExecutiveReadOnly
		case "generate_report", "export_artifacts":
			minRole = RoleComplianceAuditor
		case "delete_project":
			minRole = RoleOrgAdmin
		}
		sess, ok := st.authenticateRequestGo(w, r, minRole, true)
		if !ok {
			return
		}
		st.AppendAuditEventGo(sess.Username, sess.Role, "STUDIO_IPC_"+strings.ToUpper(req.Action), "/api/v1/studio/ipc")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "action": req.Action, "role": sess.Role})
	})

	mux.HandleFunc("/api/v1/admin/principals", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		sess, ok := st.authenticateRequestGo(w, r, RoleOrgAdmin, true)
		if !ok {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
		var req struct {
			Username string `json:"username"`
			Role     string `json:"role"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		if err := st.UpsertPrincipalGo(req.Username, req.Role, req.Password); err != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusBadRequest)
			return
		}
		st.AppendAuditEventGo(sess.Username, sess.Role, "ADMIN_UPSERT_PRINCIPAL", req.Username+":"+req.Role)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "username": req.Username, "role": req.Role})
	})

	return mux
}

type SiemWebhookEmitRequestGo struct {
	WebhookURL string   `json:"webhook_url"`
	HmacSecret string   `json:"hmac_secret"`
	ProxyURL   string   `json:"proxy_url,omitempty"`
	InScope    []string `json:"in_scope,omitempty"`
	OutScope   []string `json:"out_scope,omitempty"`
	VerifyTLS  bool     `json:"verify_tls,omitempty"`
	TimeoutMs  int      `json:"timeout_ms,omitempty"`
	Events     []any    `json:"events"`
}

type SiemWebhookEmitReportGo struct {
	ABI        int    `json:"abi"`
	Delivered  bool   `json:"delivered"`
	StatusCode int    `json:"status_code"`
	Signature  string `json:"signature"`
	Error      string `json:"error,omitempty"`
}

func FormatArcSightCefGo(version, ruleID, title string, cvss float64, asset, cwe string) string {
	esc := func(s string) string {
		r := strings.ReplaceAll(s, `\`, `\\`)
		r = strings.ReplaceAll(r, "|", `\|`)
		r = strings.ReplaceAll(r, "\n", " ")
		r = strings.ReplaceAll(r, "\r", " ")
		return strings.TrimSpace(r)
	}
	sevInt := int(cvss + 0.5)
	if sevInt < 1 {
		sevInt = 1
	} else if sevInt > 10 {
		sevInt = 10
	}
	return fmt.Sprintf(
		"CEF:0|SPECTRE|EnterpriseAppSec|%s|%s|%s|%d|dst=%s cs1Label=CWE cs1=%s",
		esc(version), esc(ruleID), esc(title), sevInt, esc(asset), esc(cwe),
	)
}

func EmitSignedSiemWebhookGo(req SiemWebhookEmitRequestGo) SiemWebhookEmitReportGo {
	rep := SiemWebhookEmitReportGo{ABI: 1000}
	rawURL := strings.TrimSpace(req.WebhookURL)
	secret := strings.TrimSpace(req.HmacSecret)
	if rawURL == "" || secret == "" {
		rep.Error = "missing_webhook_url_or_hmac_secret"
		return rep
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		rep.Error = "invalid_webhook_scheme"
		return rep
	}
	hostOnly := strings.ToLower(u.Hostname())
	inScope := req.InScope
	if len(inScope) == 0 && (hostOnly == "127.0.0.1" || hostOnly == "localhost") {
		inScope = []string{hostOnly}
	}
	baseOrigin := u.Scheme + "://" + u.Host
	cli, tr, err := buildScopedCollectorHttpClientGo(
		baseOrigin, hostOnly, req.ProxyURL, inScope, req.OutScope, nil, req.VerifyTLS, req.TimeoutMs,
	)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	defer tr.CloseIdleConnections()

	tsStr := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	payloadBytes, err := json.Marshal(map[string]any{
		"abi":       1000,
		"source":    "SPECTRE-Control-Plane",
		"timestamp": tsStr,
		"events":    req.Events,
	})
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payloadBytes)
	sigHeader := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	rep.Signature = sigHeader

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(payloadBytes))
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "SPECTRE-ControlPlane-Webhook/18.0")
	httpReq.Header.Set("X-Spectre-Timestamp", tsStr)
	httpReq.Header.Set("X-Spectre-Signature-256", sigHeader)

	resp, err := cli.Do(httpReq)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	rep.StatusCode = resp.StatusCode
	rep.Delivered = resp.StatusCode >= 200 && resp.StatusCode < 300
	if !rep.Delivered {
		rep.Error = fmt.Sprintf("http_status_%d", resp.StatusCode)
	}
	return rep
}

func EmitSignedSiemWebhookFromFileGo(pathOrStdin string) (SiemWebhookEmitReportGo, error) {
	raw, err := readJsonFileOrStdinGo(pathOrStdin)
	if err != nil {
		return SiemWebhookEmitReportGo{ABI: 1000, Error: err.Error()}, err
	}
	var req SiemWebhookEmitRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return SiemWebhookEmitReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return EmitSignedSiemWebhookGo(req), nil
}

type ControlPlaneServerConfigGo struct {
	ListenAddr     string                    `json:"listen_addr"`
	ServerCert     string                    `json:"server_cert"`
	ServerKey      string                    `json:"server_key"`
	AuditSecret    string                    `json:"audit_secret"`
	OidcIssuer     string                    `json:"oidc_issuer,omitempty"`
	OidcAudience   string                    `json:"oidc_audience,omitempty"`
	StudioHtmlPath string                    `json:"studio_html_path,omitempty"`
	Principals     []ControlPlanePrincipalGo `json:"principals,omitempty"`
}

func RunControlPlaneHttpsServerGo(cfgPathOrJson string) error {
	var raw []byte
	trimmed := strings.TrimSpace(cfgPathOrJson)
	if strings.HasPrefix(trimmed, "{") {
		raw = []byte(trimmed)
	} else {
		b, err := readJsonFileOrStdinGo(trimmed)
		if err != nil {
			return err
		}
		raw = b
	}
	var cfg ControlPlaneServerConfigGo
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8443"
	}
	cert, err := tls.LoadX509KeyPair(cfg.ServerCert, cfg.ServerKey)
	if err != nil {
		return err
	}
	st := NewControlPlaneServerStateGo(
		cfg.AuditSecret, cfg.OidcIssuer, cfg.OidcAudience, nil, cfg.StudioHtmlPath,
	)
	for _, p := range cfg.Principals {
		if strings.HasPrefix(p.PasswordHash, "pbkdf2_sha256$") {
			st.mu.Lock()
			st.principals[p.Username] = p
			st.mu.Unlock()
		}
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	srv := &http.Server{
		Handler:           buildControlPlaneMuxGo(st),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	return srv.Serve(tlsLn)
}
