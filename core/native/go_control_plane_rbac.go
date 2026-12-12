// SPECTRE Enterprise Multi-User HTTPS Web-RBAC Control Plane, OIDC PKCE S256,
// Tamper-Evident HMAC-SHA256 Audit Chain & Signed SIEM/Webhook Emitter (v24.1.0, ABI=1000)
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
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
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

type ControlPlaneScanJobGo struct {
	JobID       string `json:"job_id"`
	ProjectID   int    `json:"project_id,omitempty"`
	Target      string `json:"target"`
	Profile     string `json:"profile"`
	Status      string `json:"status"`
	RequestedBy string `json:"requested_by"`
	CreatedAt   string `json:"created_at"`
}

type ControlPlanePersistedStateGo struct {
	Principals []ControlPlanePrincipalGo  `json:"principals"`
	AuditLog   []ControlPlaneAuditEntryGo `json:"audit_log"`
	Projects   []map[string]any           `json:"projects"`
	Findings   []map[string]any           `json:"findings"`
	ScanJobs   []ControlPlaneScanJobGo    `json:"scan_jobs,omitempty"`
	SlaMetrics ControlPlaneSlaSnapshotGo  `json:"sla_metrics"`
}

type ControlPlaneServerStateGo struct {
	mu             sync.RWMutex
	auditKey       []byte
	oidcIssuer     string
	oidcAudience   string
	oidcPubKey     ed25519.PublicKey
	studioHtmlPath string
	stateFilePath  string
	principals     map[string]ControlPlanePrincipalGo
	sessions       map[string]controlPlaneSessionGo
	pkceStates     map[string]controlPlanePkceStateGo
	auditLog       []ControlPlaneAuditEntryGo
	projects       []map[string]any
	findings       []map[string]any
	scanJobs       []ControlPlaneScanJobGo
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
		projects:       []map[string]any{},
		findings:       []map[string]any{},
		scanJobs:       []ControlPlaneScanJobGo{},
		slaMetrics: ControlPlaneSlaSnapshotGo{
			TotalOpen:        0,
			RemediatedCount:  0,
			SlaBreachedCount: 0,
			SlaCompliancePct: 100.0,
			MttrHours:        0.0,
		},
	}
}

func extractFindingIntGo(v any) int {
	switch tv := v.(type) {
	case float64:
		return int(tv)
	case int:
		return tv
	case int64:
		return int(tv)
	case json.Number:
		iv, _ := tv.Int64()
		return int(iv)
	case string:
		iv, _ := strconv.Atoi(strings.TrimSpace(tv))
		return iv
	default:
		return 0
	}
}

func isAllowedFindingLifecycleStateGo(raw string) (canonicalTriage string, canonicalLifecycle string, ok bool) {
	switch strings.TrimSpace(raw) {
	case "Open":
		return "Verified", "Open", true
	case "In-Progress":
		return "Verified", "In-Progress", true
	case "Verified":
		return "Verified", "Open", true
	case "Manual-Review":
		return "Manual-Review", "Open", true
	case "Remediated":
		return "Remediated", "Remediated", true
	case "Risk-Accepted":
		return "Risk-Accepted", "Risk-Accepted", true
	case "False-Positive":
		return "False-Positive", "False-Positive", true
	default:
		return "", "", false
	}
}

func (st *ControlPlaneServerStateGo) recomputeSlaLockedGo() {
	if len(st.findings) == 0 {
		return
	}
	openCnt := 0
	remCnt := 0
	riskCnt := 0
	for _, f := range st.findings {
		tst, _ := f["triage_status"].(string)
		switch strings.TrimSpace(tst) {
		case "Remediated":
			remCnt++
		case "Risk-Accepted":
			riskCnt++
		case "False-Positive":
			continue
		default:
			openCnt++
		}
	}
	st.slaMetrics.TotalOpen = openCnt
	st.slaMetrics.RemediatedCount = remCnt
	st.slaMetrics.ActiveRiskAccepted = riskCnt
	denom := openCnt + remCnt
	if denom > 0 {
		breached := st.slaMetrics.SlaBreachedCount
		if breached > openCnt {
			breached = openCnt
		}
		pct := 100.0 * (1.0 - (float64(breached) / float64(denom)))
		if pct < 0 {
			pct = 0
		}
		st.slaMetrics.SlaCompliancePct = float64(int(pct*100+0.5)) / 100.0
	} else {
		st.slaMetrics.SlaCompliancePct = 100.0
	}
}

func (st *ControlPlaneServerStateGo) persistStateLockedGo() {
	if strings.TrimSpace(st.stateFilePath) == "" {
		return
	}
	prList := make([]ControlPlanePrincipalGo, 0, len(st.principals))
	for _, p := range st.principals {
		prList = append(prList, p)
	}
	snap := ControlPlanePersistedStateGo{
		Principals: prList,
		AuditLog:   st.auditLog,
		Projects:   st.projects,
		Findings:   st.findings,
		ScanJobs:   st.scanJobs,
		SlaMetrics: st.slaMetrics,
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	tmpPath := st.stateFilePath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0600); err != nil {
		return
	}
	_ = os.Rename(tmpPath, st.stateFilePath)
}

func (st *ControlPlaneServerStateGo) BindStateFileGo(path string) error {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.stateFilePath = clean
	raw, err := os.ReadFile(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			st.persistStateLockedGo()
			return nil
		}
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var loaded ControlPlanePersistedStateGo
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	if len(loaded.AuditLog) > 0 {
		if ok, _, rsn := VerifyAuditChainGo(loaded.AuditLog, st.auditKey); !ok {
			return errors.New("persisted_audit_chain_tampered:" + rsn)
		}
		st.auditLog = loaded.AuditLog
	}
	for _, p := range loaded.Principals {
		if strings.TrimSpace(p.Username) != "" && strings.HasPrefix(p.PasswordHash, "pbkdf2_sha256$") {
			st.principals[p.Username] = p
		}
	}
	if loaded.Projects != nil {
		st.projects = loaded.Projects
	}
	if loaded.Findings != nil {
		st.findings = loaded.Findings
	}
	if loaded.ScanJobs != nil {
		st.scanJobs = loaded.ScanJobs
	}
	st.slaMetrics = loaded.SlaMetrics
	st.recomputeSlaLockedGo()
	return nil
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
	st.persistStateLockedGo()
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
	st.persistStateLockedGo()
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

func computeHtmlScriptSha256CspGo(htmlDoc []byte) string {
	openIdx := bytes.Index(htmlDoc, []byte("<script>"))
	if openIdx < 0 {
		return "'none'"
	}
	bodyStart := openIdx + len("<script>")
	closeRel := bytes.Index(htmlDoc[bodyStart:], []byte("</script>"))
	if closeRel < 0 {
		return "'none'"
	}
	sum := sha256.Sum256(htmlDoc[bodyStart : bodyStart+closeRel])
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func applyControlPlaneSecurityHeadersGo(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(
		"Content-Security-Policy",
		"default-src 'none'; script-src 'none'; style-src 'none'; img-src 'none'; connect-src 'self'; frame-ancestors 'none';",
	)
}

func applyControlPlaneHtmlCspGo(w http.ResponseWriter, htmlDoc []byte) {
	scriptPol := computeHtmlScriptSha256CspGo(htmlDoc)
	w.Header().Set(
		"Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src "+scriptPol+"; img-src data:; connect-src 'self'; frame-ancestors 'none';",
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
		applyControlPlaneHtmlCspGo(w, outHtml)
		st.AppendAuditEventGo(sess.Username, sess.Role, "STUDIO_PORTAL_VIEW", "/studio")
		_, _ = w.Write(outHtml)
	})

	mux.HandleFunc("/api/v1/projects", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		sess, ok := st.authenticateRequestGo(w, r, RoleExecutiveReadOnly, false)
		if !ok {
			return
		}
		st.mu.RLock()
		projs := make([]map[string]any, len(st.projects))
		copy(projs, st.projects)
		findCnt := len(st.findings)
		jobCnt := len(st.scanJobs)
		st.mu.RUnlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":            true,
			"viewer_role":   sess.Role,
			"projects":      projs,
			"finding_count": findCnt,
			"queued_scans":  jobCnt,
		})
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
		st.mu.RLock()
		cefEvents := make([]string, 0, len(st.findings))
		sevRollup := map[string]int{"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
		for _, f := range st.findings {
			tst, _ := f["triage_status"].(string)
			if tst == "False-Positive" || tst == "Remediated" {
				continue
			}
			sev, _ := f["severity"].(string)
			if _, okS := sevRollup[sev]; okS {
				sevRollup[sev]++
			}
			rID, _ := f["rule_id"].(string)
			if rID == "" {
				rID = "SPECTRE-FINDING"
			}
			tit, _ := f["title"].(string)
			ass, _ := f["asset"].(string)
			cwe, _ := f["cwe"].(string)
			cvss, _ := f["cvss_score"].(float64)
			cefEvents = append(cefEvents, FormatArcSightCefGo("24.1.0", rID, tit, cvss, ass, cwe))
		}
		slaSnap := st.slaMetrics
		st.mu.RUnlock()
		st.AppendAuditEventGo(sess.Username, sess.Role, "COMPLIANCE_EXPORT", "/api/v1/compliance/export")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":               true,
			"frameworks":       []string{"NIST_CSF_2.0", "ISO_27001", "PCI_DSS_4.0", "SOC2", "CIS_L1_L2", "SARIF_2.1.0", "SPDX_2.3"},
			"open_by_severity": sevRollup,
			"cef_events":       cefEvents,
			"sla_metrics":      slaSnap,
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
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
		var req struct {
			ProjectID int    `json:"project_id"`
			Target    string `json:"target"`
			Profile   string `json:"profile"`
		}
		_ = json.Unmarshal(body, &req)
		tok, _ := randomHexTokenGo(8)
		jobID := "job_" + tok
		prof := strings.TrimSpace(req.Profile)
		if prof == "" {
			prof = "external_easm"
		}
		tgt := strings.TrimSpace(req.Target)
		if tgt == "" && req.ProjectID > 0 {
			tgt = fmt.Sprintf("project:%d", req.ProjectID)
		}
		job := ControlPlaneScanJobGo{
			JobID:       jobID,
			ProjectID:   req.ProjectID,
			Target:      tgt,
			Profile:     prof,
			Status:      "QUEUED",
			RequestedBy: sess.Username,
			CreatedAt:   time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		}
		st.mu.Lock()
		st.scanJobs = append(st.scanJobs, job)
		st.persistStateLockedGo()
		st.mu.Unlock()
		auditTarget := "/api/v1/scans/start"
		if tgt != "" {
			auditTarget = jobID + ":" + tgt
		}
		st.AppendAuditEventGo(sess.Username, sess.Role, "SCAN_STARTED", auditTarget)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"started_by": sess.Username,
			"job_id":     jobID,
			"status":     job.Status,
			"profile":    prof,
		})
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
			FindingID  int    `json:"finding_id"`
			State      string `json:"state"`
			ExpiresAt  string `json:"expires_at"`
			Reason     string `json:"reason"`
		}
		_ = json.Unmarshal(body, &req)
		req.State = strings.TrimSpace(req.State)
		triageSt, lcSt, okState := isAllowedFindingLifecycleStateGo(req.State)
		if !okState {
			http.Error(w, `{"error":"invalid_lifecycle_state"}`, http.StatusBadRequest)
			return
		}
		if lcSt == "Risk-Accepted" && (strings.TrimSpace(req.ExpiresAt) == "" || len(strings.TrimSpace(req.Reason)) < 12) {
			http.Error(w, `{"error":"risk_acceptance_requires_expiry_and_reason"}`, http.StatusBadRequest)
			return
		}
		nowUtc := time.Now().UTC().Format("2006-01-02 15:04:05")
		updated := false
		st.mu.Lock()
		for idx := range st.findings {
			fk, _ := st.findings[idx]["finding_key"].(string)
			fid := extractFindingIntGo(st.findings[idx]["id"])
			if (req.FindingKey != "" && fk == req.FindingKey) || (req.FindingID > 0 && fid == req.FindingID) {
				st.findings[idx]["triage_status"] = triageSt
				st.findings[idx]["lifecycle_state"] = lcSt
				if lcSt == "Remediated" {
					st.findings[idx]["remediated_at"] = nowUtc
					st.findings[idx]["accepted_by"] = ""
					st.findings[idx]["acceptance_reason"] = ""
					st.findings[idx]["acceptance_expires_at"] = ""
				} else if lcSt == "Risk-Accepted" {
					st.findings[idx]["remediated_at"] = ""
					st.findings[idx]["acceptance_expires_at"] = strings.TrimSpace(req.ExpiresAt)
					st.findings[idx]["acceptance_reason"] = strings.TrimSpace(req.Reason)
					st.findings[idx]["accepted_by"] = sess.Username
				} else {
					st.findings[idx]["remediated_at"] = ""
					st.findings[idx]["accepted_by"] = ""
					st.findings[idx]["acceptance_reason"] = ""
					st.findings[idx]["acceptance_expires_at"] = ""
				}
				updated = true
			}
		}
		st.recomputeSlaLockedGo()
		slaSnap := st.slaMetrics
		st.persistStateLockedGo()
		st.mu.Unlock()
		auditTarget := req.FindingKey
		if auditTarget == "" && req.FindingID > 0 {
			auditTarget = fmt.Sprintf("finding:%d", req.FindingID)
		}
		st.AppendAuditEventGo(sess.Username, sess.Role, "FINDING_"+strings.ToUpper(req.State), auditTarget)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"state":       req.State,
			"updated":     updated,
			"sla_metrics": slaSnap,
		})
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
			Action    string `json:"action"`
			ProjectID int    `json:"project_id"`
			FindingID int    `json:"finding_id"`
			Status    string `json:"status"`
		}
		_ = json.Unmarshal(body, &req)
		minRole := RoleSecOpsEngineer
		switch req.Action {
		case "ready", "ping_daemon", "select_project", "surface_brief", "set_lang":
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
		if req.Action == "set_triage" {
			triageSt, lcSt, okState := isAllowedFindingLifecycleStateGo(req.Status)
			if !okState || req.FindingID <= 0 || lcSt == "Risk-Accepted" {
				http.Error(w, `{"error":"invalid_studio_triage_request"}`, http.StatusBadRequest)
				return
			}
			nowUtc := time.Now().UTC().Format("2006-01-02 15:04:05")
			st.mu.Lock()
			for idx := range st.findings {
				fid := extractFindingIntGo(st.findings[idx]["id"])
				fpid := extractFindingIntGo(st.findings[idx]["project_id"])
				if fid == req.FindingID && (req.ProjectID <= 0 || fpid == req.ProjectID) {
					st.findings[idx]["triage_status"] = triageSt
					st.findings[idx]["lifecycle_state"] = lcSt
					if lcSt == "Remediated" {
						st.findings[idx]["remediated_at"] = nowUtc
					} else {
						st.findings[idx]["remediated_at"] = ""
					}
					st.findings[idx]["accepted_by"] = ""
					st.findings[idx]["acceptance_reason"] = ""
					st.findings[idx]["acceptance_expires_at"] = ""
				}
			}
			st.recomputeSlaLockedGo()
			st.persistStateLockedGo()
			st.mu.Unlock()
		}
		st.mu.RLock()
		projs := make([]map[string]any, len(st.projects))
		copy(projs, st.projects)
		selPid := req.ProjectID
		if selPid <= 0 && len(projs) > 0 {
			selPid = extractFindingIntGo(projs[0]["id"])
		}
		projFindings := []map[string]any{}
		var selProj map[string]any
		for _, pr := range projs {
			if extractFindingIntGo(pr["id"]) == selPid {
				selProj = pr
				break
			}
		}
		for _, f := range st.findings {
			fpid := extractFindingIntGo(f["project_id"])
			if selPid <= 0 || fpid == selPid {
				projFindings = append(projFindings, f)
			}
		}
		slaSnap := st.slaMetrics
		st.mu.RUnlock()
		st.AppendAuditEventGo(sess.Username, sess.Role, "STUDIO_IPC_"+strings.ToUpper(req.Action), "/api/v1/studio/ipc")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"action":      req.Action,
			"role":        sess.Role,
			"projects":    projs,
			"project":     selProj,
			"findings":    projFindings,
			"sla_metrics": slaSnap,
		})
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
	httpReq.Header.Set("User-Agent", "SPECTRE-ControlPlane-Webhook/24.1")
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
	StateFile      string                    `json:"state_file,omitempty"`
	ReadyFile      string                    `json:"ready_file,omitempty"`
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
	if cfg.StateFile != "" {
		if err := st.BindStateFileGo(cfg.StateFile); err != nil {
			return err
		}
	}
	for _, p := range cfg.Principals {
		if strings.HasPrefix(p.PasswordHash, "pbkdf2_sha256$") {
			st.mu.Lock()
			st.principals[p.Username] = p
			st.persistStateLockedGo()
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
	if cfg.ReadyFile != "" {
		meta, _ := json.Marshal(map[string]any{"abi": 1000, "listen_addr": ln.Addr().String()})
		_ = os.WriteFile(cfg.ReadyFile, meta, 0o600)
	}
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	errCh := make(chan error, 1)
	go func() {
		sErr := srv.Serve(tlsLn)
		if sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
			return
		}
		errCh <- nil
	}()
	var serveErr error
	select {
	case <-sigCtx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
	case serveErr = <-errCh:
	}
	st.mu.Lock()
	st.persistStateLockedGo()
	st.mu.Unlock()
	return serveErr
}
