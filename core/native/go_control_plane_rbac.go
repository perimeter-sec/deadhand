// DEADHAND Enterprise Multi-User HTTPS Web-RBAC Control Plane, OIDC PKCE S256,
// Tamper-Evident HMAC-SHA256 Audit Chain & Signed SIEM/Webhook Emitter (v0.1.0, ABI=1000)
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
	ControlPlaneSessionCookie  = "deadhand_cp_sid"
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
	if len(password) > 256 {
		return "", errors.New("password_too_long")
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
	if len(password) > 256 {
		return false
	}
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
	Nonce  string   `json:"nonce,omitempty"`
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

func extractOidcAudiencesGo(raw json.RawMessage) ([]string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, false
		}
		return []string{s}, true
	}
	if trimmed[0] == '[' {
		var arr []string
		if err := json.Unmarshal(trimmed, &arr); err != nil || len(arr) == 0 {
			return nil, false
		}
		return arr, true
	}
	return nil, false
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
	expIss := strings.TrimSpace(expectedIss)
	expAud := strings.TrimSpace(expectedAud)
	if expIss == "" {
		return nil, errors.New("oidc_missing_expected_issuer")
	}
	if expAud == "" {
		return nil, errors.New("oidc_missing_expected_audience")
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
	var rawClaims struct {
		Iss    string          `json:"iss"`
		Sub    string          `json:"sub"`
		Aud    json.RawMessage `json:"aud"`
		Nonce  string          `json:"nonce,omitempty"`
		Email  string          `json:"email"`
		Groups []string        `json:"groups"`
		Exp    int64           `json:"exp"`
		Iat    int64           `json:"iat"`
	}
	if err := json.Unmarshal(plBytes, &rawClaims); err != nil {
		return nil, errors.New("jwt_claims_json_invalid")
	}
	audList, audOK := extractOidcAudiencesGo(rawClaims.Aud)
	if !audOK {
		return nil, errors.New("jwt_claims_json_invalid")
	}
	audMatched := false
	for _, a := range audList {
		if a == expAud {
			audMatched = true
			break
		}
	}
	claims := ControlPlaneOidcClaimsGo{
		Iss:    rawClaims.Iss,
		Sub:    rawClaims.Sub,
		Aud:    audList[0],
		Nonce:  rawClaims.Nonce,
		Email:  rawClaims.Email,
		Groups: rawClaims.Groups,
		Exp:    rawClaims.Exp,
		Iat:    rawClaims.Iat,
	}
	if audMatched {
		claims.Aud = expAud
	}
	if strings.TrimSpace(claims.Sub) == "" {
		return nil, errors.New("jwt_missing_subject")
	}
	if claims.Iss != expIss {
		return nil, errors.New("jwt_issuer_mismatch")
	}
	if !audMatched {
		return nil, errors.New("jwt_audience_mismatch")
	}
	if claims.Exp <= nowUnix {
		return nil, errors.New("jwt_expired")
	}
	if claims.Iat != 0 {
		if claims.Iat > nowUnix+60 || claims.Exp < claims.Iat || claims.Exp-claims.Iat > 86400 {
			return nil, errors.New("jwt_invalid_iat_or_ttl")
		}
	} else if claims.Exp-nowUnix > 86400 {
		return nil, errors.New("jwt_ttl_exceeded")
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
		case "deadhand-admins", "orgadmin", "sec-admins":
			cand = RoleOrgAdmin
		case "deadhand-secops", "secopsengineer", "appsec-engineers":
			cand = RoleSecOpsEngineer
		case "deadhand-auditors", "complianceauditor", "grc-auditors":
			cand = RoleComplianceAuditor
		case "deadhand-executives", "executivereadonly", "ciso-exec":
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

func sanitizeAuditFieldGo(s string, maxLen int) string {
	clean := strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(clean))
	for i := 0; i < len(clean); i++ {
		ch := clean[i]
		if ch == '|' || ch == '\r' || ch == '\n' || ch < 0x20 || ch == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(ch)
		}
	}
	res := strings.TrimSpace(b.String())
	if maxLen > 0 && len(res) > maxLen {
		res = strings.TrimSpace(truncateValidUTF8Go(res, maxLen))
	}
	return res
}

func hasForbiddenAuditDelimiterGo(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '|' || ch == '\r' || ch == '\n' {
			return true
		}
	}
	return false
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
		if hasForbiddenAuditDelimiterGo(e.Timestamp) ||
			hasForbiddenAuditDelimiterGo(e.Actor) ||
			hasForbiddenAuditDelimiterGo(e.Role) ||
			hasForbiddenAuditDelimiterGo(e.Action) ||
			hasForbiddenAuditDelimiterGo(e.Target) ||
			hasForbiddenAuditDelimiterGo(e.PrevHash) {
			return false, e.Seq, "audit_field_delimiter_injected"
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
	Username         string   `json:"username"`
	Role             string   `json:"role"`
	PasswordHash     string   `json:"password_hash"`
	AllowedAssetTags []string `json:"allowed_asset_tags,omitempty"`
}

type controlPlaneSessionGo struct {
	SessionID        string
	Username         string
	Role             string
	AuthSource       string
	CsrfToken        string
	AllowedAssetTags []string
	ExpiresAt        time.Time
}

type ControlPlaneExceptionRequestGo struct {
	RequestID   string `json:"request_id"`
	FindingKey  string `json:"finding_key"`
	FindingID   int    `json:"finding_id,omitempty"`
	TargetState string `json:"target_state"` // Risk-Accepted | False-Positive
	Reason      string `json:"reason"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	RequestedBy string `json:"requested_by"`
	RequestedAt string `json:"requested_at"`
	Status      string `json:"status"` // PENDING_FOUR_EYES | APPROVED | REJECTED
	DecidedBy   string `json:"decided_by,omitempty"`
	DecidedAt   string `json:"decided_at,omitempty"`
	Comment     string `json:"comment,omitempty"`
}

type controlPlanePkceStateGo struct {
	CodeChallenge string
	Nonce         string
	ExpiresAt     time.Time
}

type controlPlaneLoginBucketGo struct {
	count     int
	windowEnd time.Time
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
	Principals        []ControlPlanePrincipalGo        `json:"principals"`
	AuditLog          []ControlPlaneAuditEntryGo       `json:"audit_log"`
	Projects          []map[string]any                 `json:"projects"`
	Findings          []map[string]any                 `json:"findings"`
	ScanJobs          []ControlPlaneScanJobGo          `json:"scan_jobs,omitempty"`
	PendingExceptions []ControlPlaneExceptionRequestGo `json:"pending_exceptions,omitempty"`
	SlaMetrics        ControlPlaneSlaSnapshotGo        `json:"sla_metrics"`
}

type ControlPlaneServerStateGo struct {
	mu                 sync.RWMutex
	auditKey           []byte
	oidcIssuer         string
	oidcAudience       string
	oidcPubKey         ed25519.PublicKey
	studioHtmlPath     string
	stateFilePath      string
	principals         map[string]ControlPlanePrincipalGo
	sessions           map[string]controlPlaneSessionGo
	pkceStates         map[string]controlPlanePkceStateGo
	consumedOidcTokens map[string]int64
	loginFailByIP      map[string]*controlPlaneLoginBucketGo
	pbkdf2Sem          chan struct{}
	auditLog           []ControlPlaneAuditEntryGo
	projects           []map[string]any
	findings           []map[string]any
	scanJobs           []ControlPlaneScanJobGo
	pendingExceptions  []ControlPlaneExceptionRequestGo
	slaMetrics         ControlPlaneSlaSnapshotGo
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
		auditKey:           keyBytes,
		oidcIssuer:         oidcIssuer,
		oidcAudience:       oidcAudience,
		oidcPubKey:         oidcPub,
		studioHtmlPath:     studioHtmlPath,
		principals:         make(map[string]ControlPlanePrincipalGo),
		sessions:           make(map[string]controlPlaneSessionGo),
		pkceStates:         make(map[string]controlPlanePkceStateGo),
		consumedOidcTokens: make(map[string]int64),
		loginFailByIP:      make(map[string]*controlPlaneLoginBucketGo),
		pbkdf2Sem:          make(chan struct{}, 4),
		projects:           []map[string]any{},
		findings:           []map[string]any{},
		scanJobs:           []ControlPlaneScanJobGo{},
		pendingExceptions:  []ControlPlaneExceptionRequestGo{},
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
	nowUTC := time.Now().UTC()
	openCnt := 0
	remCnt := 0
	riskCnt := 0
	expiredCnt := st.slaMetrics.ExpiredReactivations
	for _, f := range st.findings {
		tst, _ := f["triage_status"].(string)
		switch strings.TrimSpace(tst) {
		case "Remediated":
			remCnt++
		case "Risk-Accepted":
			expStr, _ := f["acceptance_expires_at"].(string)
			if expT, okExp := parseControlPlaneExpiryGo(expStr); okExp && !expT.IsZero() && !expT.After(nowUTC) {
				f["triage_status"] = "Open"
				f["lifecycle_state"] = "Open"
				openCnt++
				expiredCnt++
			} else {
				riskCnt++
			}
		case "False-Positive":
			continue
		default:
			openCnt++
		}
	}
	st.slaMetrics.TotalOpen = openCnt
	st.slaMetrics.RemediatedCount = remCnt
	st.slaMetrics.ActiveRiskAccepted = riskCnt
	st.slaMetrics.ExpiredReactivations = expiredCnt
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
		Principals:        prList,
		AuditLog:          st.auditLog,
		Projects:          st.projects,
		Findings:          st.findings,
		ScanJobs:          st.scanJobs,
		PendingExceptions: st.pendingExceptions,
		SlaMetrics:        st.slaMetrics,
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	_ = writeAtomic0600FileGo(st.stateFilePath, raw)
}

func (st *ControlPlaneServerStateGo) BindStateFileGo(path string) error {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.stateFilePath = clean
	raw, _, err := readBoundedRegularFileGo(clean, 32*1024*1024)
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
		u := strings.TrimSpace(p.Username)
		r := strings.TrimSpace(p.Role)
		if u != "" && len(u) <= 128 && !hasForbiddenAuditDelimiterGo(u) && roleRankControlPlaneGo(r) > 0 && strings.HasPrefix(p.PasswordHash, "pbkdf2_sha256$") {
			p.Username = u
			p.Role = r
			st.principals[u] = p
		}
	}
	if loaded.Projects != nil {
		st.projects = loaded.Projects
	}
	if loaded.Findings != nil {
		st.findings = loaded.Findings
	}
	if loaded.ScanJobs != nil {
		if len(loaded.ScanJobs) > 4096 {
			st.scanJobs = loaded.ScanJobs[len(loaded.ScanJobs)-4096:]
		} else {
			st.scanJobs = loaded.ScanJobs
		}
	}
	if loaded.PendingExceptions != nil {
		st.pendingExceptions = loaded.PendingExceptions
	}
	st.slaMetrics = loaded.SlaMetrics
	st.recomputeSlaLockedGo()
	return nil
}

func (st *ControlPlaneServerStateGo) UpsertPrincipalGo(username, role, password string) error {
	return st.UpsertPrincipalScopedGo(username, role, password, nil)
}

func (st *ControlPlaneServerStateGo) UpsertPrincipalScopedGo(username, role, password string, allowedTags []string) error {
	u := strings.TrimSpace(username)
	if u == "" || len(u) > 128 || hasForbiddenAuditDelimiterGo(u) || roleRankControlPlaneGo(role) == 0 {
		return errors.New("invalid_principal_or_role")
	}
	pwHash, err := HashControlPlanePasswordGo(password)
	if err != nil {
		return err
	}
	cleanTags := make([]string, 0, len(allowedTags))
	for _, tg := range allowedTags {
		t := strings.ToLower(strings.TrimSpace(tg))
		if t != "" {
			cleanTags = append(cleanTags, t)
		}
	}
	st.mu.Lock()
	st.principals[u] = ControlPlanePrincipalGo{
		Username:         u,
		Role:             strings.TrimSpace(role),
		PasswordHash:     pwHash,
		AllowedAssetTags: cleanTags,
	}
	for sid, sess := range st.sessions {
		if sess.Username == u {
			delete(st.sessions, sid)
		}
	}
	st.persistStateLockedGo()
	st.mu.Unlock()
	return nil
}

func PrincipalCanAccessAssetGo(role string, allowedTags []string, assetTags []string) bool {
	if strings.TrimSpace(role) == RoleOrgAdmin || len(allowedTags) == 0 {
		return true
	}
	allowedSet := make(map[string]struct{}, len(allowedTags))
	for _, t := range allowedTags {
		tl := strings.ToLower(strings.TrimSpace(t))
		if tl == "*" {
			return true
		}
		if tl != "" {
			allowedSet[tl] = struct{}{}
		}
	}
	if len(allowedSet) == 0 {
		return true
	}
	for _, at := range assetTags {
		atl := strings.ToLower(strings.TrimSpace(at))
		if _, ok := allowedSet[atl]; ok {
			return true
		}
	}
	return false
}

func extractRecordAssetTagsGo(rec map[string]any) []string {
	if rec == nil {
		return nil
	}
	var out []string
	switch tv := rec["asset_tags"].(type) {
	case []string:
		out = append(out, tv...)
	case []any:
		for _, item := range tv {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case string:
		for _, p := range strings.Split(tv, ",") {
			if strings.TrimSpace(p) != "" {
				out = append(out, strings.TrimSpace(p))
			}
		}
	}
	return out
}

func (st *ControlPlaneServerStateGo) RequestFindingExceptionGo(
	requester, role, findingKey string,
	findingID int,
	targetState, reason, expiresAt string,
) (ControlPlaneExceptionRequestGo, error) {
	u := strings.TrimSpace(requester)
	if u == "" || roleRankControlPlaneGo(role) < roleRankControlPlaneGo(RoleSecOpsEngineer) {
		return ControlPlaneExceptionRequestGo{}, errors.New("insufficient_role_for_exception_request")
	}
	tsClean := strings.TrimSpace(targetState)
	if tsClean != "Risk-Accepted" && tsClean != "False-Positive" {
		return ControlPlaneExceptionRequestGo{}, errors.New("invalid_exception_target_state")
	}
	rsnClean := strings.TrimSpace(reason)
	if len(rsnClean) < 12 {
		return ControlPlaneExceptionRequestGo{}, errors.New("exception_reason_too_short")
	}
	if tsClean == "Risk-Accepted" {
		expParsed, expOk := parseControlPlaneExpiryGo(expiresAt)
		if !expOk || !expParsed.After(time.Now().UTC()) {
			return ControlPlaneExceptionRequestGo{}, errors.New("risk_acceptance_requires_valid_future_expiry")
		}
	}

	st.mu.Lock()
	pr, hasPr := st.principals[u]
	var allowedTags []string
	if hasPr {
		allowedTags = pr.AllowedAssetTags
	}
	foundIdx := -1
	for idx := range st.findings {
		fk, _ := st.findings[idx]["finding_key"].(string)
		fid := extractFindingIntGo(st.findings[idx]["id"])
		if (findingKey != "" && fk == findingKey) || (findingID > 0 && fid == findingID) {
			if !PrincipalCanAccessAssetGo(role, allowedTags, extractRecordAssetTagsGo(st.findings[idx])) {
				st.mu.Unlock()
				st.AppendAuditEventGo(u, role, "ASSET_TAG_RBAC_DENIED", fk)
				return ControlPlaneExceptionRequestGo{}, errors.New("asset_tag_scope_denied")
			}
			foundIdx = idx
			if findingKey == "" {
				findingKey = fk
			}
			break
		}
	}
	if foundIdx < 0 {
		st.mu.Unlock()
		return ControlPlaneExceptionRequestGo{}, errors.New("finding_not_found")
	}
	tok, _ := randomHexTokenGo(8)
	rec := ControlPlaneExceptionRequestGo{
		RequestID:   "exc_" + tok,
		FindingKey:  findingKey,
		FindingID:   findingID,
		TargetState: tsClean,
		Reason:      rsnClean,
		ExpiresAt:   strings.TrimSpace(expiresAt),
		RequestedBy: u,
		RequestedAt: time.Now().UTC().Format(time.RFC3339),
		Status:      "PENDING_FOUR_EYES",
	}
	st.findings[foundIdx]["pending_exception_id"] = rec.RequestID
	st.pendingExceptions = append(st.pendingExceptions, rec)
	st.persistStateLockedGo()
	st.mu.Unlock()

	st.AppendAuditEventGo(u, role, "EXCEPTION_REQUESTED", rec.RequestID+":"+findingKey)
	return rec, nil
}

func (st *ControlPlaneServerStateGo) ApproveFindingExceptionGo(
	approver, role, requestID, decision, comment string,
) (ControlPlaneExceptionRequestGo, error) {
	u := strings.TrimSpace(approver)
	if u == "" || roleRankControlPlaneGo(role) < roleRankControlPlaneGo(RoleSecOpsEngineer) {
		return ControlPlaneExceptionRequestGo{}, errors.New("insufficient_role_for_exception_approval")
	}
	decClean := strings.ToUpper(strings.TrimSpace(decision))
	if decClean != "APPROVE" && decClean != "REJECT" {
		return ControlPlaneExceptionRequestGo{}, errors.New("invalid_exception_decision")
	}

	st.mu.Lock()
	reqIdx := -1
	for i := range st.pendingExceptions {
		if st.pendingExceptions[i].RequestID == strings.TrimSpace(requestID) {
			reqIdx = i
			break
		}
	}
	if reqIdx < 0 {
		st.mu.Unlock()
		return ControlPlaneExceptionRequestGo{}, errors.New("exception_request_not_found")
	}
	rec := st.pendingExceptions[reqIdx]
	if rec.Status != "PENDING_FOUR_EYES" {
		st.mu.Unlock()
		return ControlPlaneExceptionRequestGo{}, errors.New("exception_request_already_decided")
	}
	if strings.EqualFold(u, rec.RequestedBy) {
		st.mu.Unlock()
		st.AppendAuditEventGo(u, role, "FOUR_EYES_VIOLATION_BLOCKED", rec.RequestID)
		return ControlPlaneExceptionRequestGo{}, errors.New("four_eyes_violation_same_principal")
	}
	if pr, hasPr := st.principals[u]; hasPr && len(pr.AllowedAssetTags) > 0 {
		for idx := range st.findings {
			fk, _ := st.findings[idx]["finding_key"].(string)
			fid := extractFindingIntGo(st.findings[idx]["id"])
			if (rec.FindingKey != "" && fk == rec.FindingKey) || (rec.FindingID > 0 && fid == rec.FindingID) {
				if !PrincipalCanAccessAssetGo(role, pr.AllowedAssetTags, extractRecordAssetTagsGo(st.findings[idx])) {
					st.mu.Unlock()
					st.AppendAuditEventGo(u, role, "ASSET_TAG_RBAC_DENIED", rec.RequestID)
					return ControlPlaneExceptionRequestGo{}, errors.New("asset_tag_scope_denied")
				}
				break
			}
		}
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	rec.DecidedBy = u
	rec.DecidedAt = nowStr
	rec.Comment = strings.TrimSpace(comment)
	if decClean == "APPROVE" {
		rec.Status = "APPROVED"
		for idx := range st.findings {
			fk, _ := st.findings[idx]["finding_key"].(string)
			fid := extractFindingIntGo(st.findings[idx]["id"])
			if (rec.FindingKey != "" && fk == rec.FindingKey) || (rec.FindingID > 0 && fid == rec.FindingID) {
				st.findings[idx]["triage_status"] = rec.TargetState
				st.findings[idx]["lifecycle_state"] = rec.TargetState
				st.findings[idx]["accepted_by"] = rec.RequestedBy + " (approved:" + u + ")"
				st.findings[idx]["acceptance_reason"] = rec.Reason
				st.findings[idx]["acceptance_expires_at"] = rec.ExpiresAt
			}
		}
		st.recomputeSlaLockedGo()
	} else {
		rec.Status = "REJECTED"
	}
	st.pendingExceptions[reqIdx] = rec
	st.persistStateLockedGo()
	st.mu.Unlock()

	st.AppendAuditEventGo(u, role, "EXCEPTION_"+rec.Status, rec.RequestID+":"+rec.FindingKey)
	return rec, nil
}

func (st *ControlPlaneServerStateGo) AppendAuditEventGo(actor, role, action, target string) ControlPlaneAuditEntryGo {
	actClean := sanitizeAuditFieldGo(actor, 128)
	if actClean == "" {
		actClean = "anonymous"
	}
	roleClean := sanitizeAuditFieldGo(role, 64)
	if roleClean == "" {
		roleClean = "unknown"
	}
	actionClean := sanitizeAuditFieldGo(action, 128)
	targetClean := sanitizeAuditFieldGo(target, 256)
	st.mu.Lock()
	defer st.mu.Unlock()
	seq := len(st.auditLog) + 1
	prev := ControlPlaneAuditGenesisGo
	if seq > 1 {
		prev = st.auditLog[seq-2].EntryHash
	}
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	eh := ComputeAuditEntryHmacGo(st.auditKey, seq, ts, actClean, roleClean, actionClean, targetClean, prev)
	entry := ControlPlaneAuditEntryGo{
		Seq:       seq,
		Timestamp: ts,
		Actor:     actClean,
		Role:      roleClean,
		Action:    actionClean,
		Target:    targetClean,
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

func cloneControlPlaneMapGo(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneControlPlaneMapSliceGo(src []map[string]any) []map[string]any {
	out := make([]map[string]any, len(src))
	for i, m := range src {
		out[i] = cloneControlPlaneMapGo(m)
	}
	return out
}

func (st *ControlPlaneServerStateGo) issueSessionGo(w http.ResponseWriter, username, role string) (string, error) {
	return st.issueSessionWithSourceGo(w, username, role, "local")
}

func (st *ControlPlaneServerStateGo) issueSessionWithSourceGo(
	w http.ResponseWriter,
	username, role, authSource string,
) (string, error) {
	sid, err := randomHexTokenGo(32)
	if err != nil {
		return "", err
	}
	csrfTok, err := randomHexTokenGo(32)
	if err != nil {
		return "", err
	}
	if authSource == "" {
		authSource = "local"
	}
	nowUtc := time.Now().UTC()
	sess := controlPlaneSessionGo{
		SessionID:  sid,
		Username:   username,
		Role:       role,
		AuthSource: authSource,
		CsrfToken:  csrfTok,
		ExpiresAt:  nowUtc.Add(8 * time.Hour),
	}
	st.mu.Lock()
	if authSource == "local" {
		if pr, hasPr := st.principals[username]; hasPr && len(pr.AllowedAssetTags) > 0 {
			sess.AllowedAssetTags = append([]string{}, pr.AllowedAssetTags...)
		}
	}
	var userSids []string
	for k, v := range st.sessions {
		if nowUtc.After(v.ExpiresAt) {
			delete(st.sessions, k)
			continue
		}
		if v.Username == username {
			userSids = append(userSids, k)
		}
	}
	for len(userSids) >= 16 {
		oldestSid := userSids[0]
		oldestExp := st.sessions[oldestSid].ExpiresAt
		oldestIdx := 0
		for i := 1; i < len(userSids); i++ {
			if st.sessions[userSids[i]].ExpiresAt.Before(oldestExp) {
				oldestSid = userSids[i]
				oldestExp = st.sessions[oldestSid].ExpiresAt
				oldestIdx = i
			}
		}
		delete(st.sessions, oldestSid)
		userSids = append(userSids[:oldestIdx], userSids[oldestIdx+1:]...)
	}
	if len(st.sessions) >= 4096 {
		for k := range st.sessions {
			if len(st.sessions) < 4096 {
				break
			}
			delete(st.sessions, k)
		}
	}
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

func hasExternalScriptSrcAttrGo(attrSlice []byte) bool {
	low := strings.ToLower(string(attrSlice))
	for i := 0; i+3 < len(low); i++ {
		if low[i:i+3] == "src" {
			prevOk := i == 0 || low[i-1] == ' ' || low[i-1] == '\t' || low[i-1] == '\r' || low[i-1] == '\n'
			if !prevOk {
				continue
			}
			j := i + 3
			for j < len(low) && (low[j] == ' ' || low[j] == '\t' || low[j] == '\r' || low[j] == '\n') {
				j++
			}
			if j < len(low) && low[j] == '=' {
				return true
			}
		}
	}
	return false
}

func asciiLowerBytesGo(src []byte) []byte {
	out := make([]byte, len(src))
	for i, b := range src {
		if b >= 'A' && b <= 'Z' {
			out[i] = b + ('a' - 'A')
		} else {
			out[i] = b
		}
	}
	return out
}

func computeHtmlScriptSha256CspGo(htmlDoc []byte) string {
	var hashes []string
	cur := htmlDoc
	for len(cur) > 0 && len(hashes) < 16 {
		lowCur := asciiLowerBytesGo(cur)
		openIdx := -1
		for off := 0; off < len(lowCur); {
			rel := bytes.Index(lowCur[off:], []byte("<script"))
			if rel < 0 {
				break
			}
			cand := off + rel
			after := cand + len("<script")
			if after < len(lowCur) {
				ch := lowCur[after]
				if ch == '>' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '/' {
					openIdx = cand
					break
				}
			}
			off = after
		}
		if openIdx < 0 {
			break
		}
		tagEndRel := -1
		inSQ := false
		inDQ := false
		for rel := len("<script"); openIdx+rel < len(cur); rel++ {
			ch := cur[openIdx+rel]
			if ch == '\'' && !inDQ {
				inSQ = !inSQ
			} else if ch == '"' && !inSQ {
				inDQ = !inDQ
			} else if ch == '>' && !inSQ && !inDQ {
				tagEndRel = rel
				break
			}
		}
		if tagEndRel < 0 {
			break
		}
		attrBytes := cur[openIdx+len("<script") : openIdx+tagEndRel]
		bodyStart := openIdx + tagEndRel + 1
		closeRel := bytes.Index(lowCur[bodyStart:], []byte("</script>"))
		if closeRel < 0 {
			break
		}
		if !hasExternalScriptSrcAttrGo(attrBytes) {
			sum := sha256.Sum256(cur[bodyStart : bodyStart+closeRel])
			hashes = append(hashes, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
		}
		cur = cur[bodyStart+closeRel+len("</script>"):]
	}
	if len(hashes) == 0 {
		return "'none'"
	}
	return strings.Join(hashes, " ")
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
	if ok && (sess.AuthSource == "" || sess.AuthSource == "local") {
		if livePr, hasLocal := st.principals[sess.Username]; hasLocal {
			sess.Role = livePr.Role
			sess.AllowedAssetTags = append([]string{}, livePr.AllowedAssetTags...)
		}
	}
	st.mu.RUnlock()
	if !ok || time.Now().UTC().After(sess.ExpiresAt) {
		http.Error(w, `{"error":"session_expired"}`, http.StatusUnauthorized)
		return nil, false
	}
	if requireCsrf {
		gotCsrf := strings.TrimSpace(r.Header.Get("X-DeadHand-Csrf"))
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

func extractControlPlaneRemoteIPGo(remoteAddr string) string {
	h, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil && h != "" {
		return h
	}
	return strings.TrimSpace(remoteAddr)
}

func (st *ControlPlaneServerStateGo) checkLoginRateLimitGo(ipKey string, nowUtc time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.loginFailByIP) >= 4096 {
		for k, b := range st.loginFailByIP {
			if nowUtc.After(b.windowEnd) {
				delete(st.loginFailByIP, k)
			}
		}
	}
	b, ok := st.loginFailByIP[ipKey]
	if !ok || nowUtc.After(b.windowEnd) {
		return true
	}
	return b.count < 12
}

func (st *ControlPlaneServerStateGo) recordLoginFailureGo(ipKey string, nowUtc time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	b, ok := st.loginFailByIP[ipKey]
	if !ok || nowUtc.After(b.windowEnd) {
		st.loginFailByIP[ipKey] = &controlPlaneLoginBucketGo{count: 1, windowEnd: nowUtc.Add(60 * time.Second)}
		return
	}
	b.count++
}

func parseControlPlaneExpiryGo(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			if layout == "2006-01-02" {
				t = t.Add(23*time.Hour + 59*time.Minute + 59*time.Second)
			}
			return t.UTC(), true
		}
	}
	return time.Time{}, false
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
		ipKey := extractControlPlaneRemoteIPGo(r.RemoteAddr)
		nowLogin := time.Now().UTC()
		if !st.checkLoginRateLimitGo(ipKey, nowLogin) {
			http.Error(w, `{"error":"too_many_login_attempts"}`, http.StatusTooManyRequests)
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
		if len(u) > 128 {
			u = strings.TrimSpace(truncateValidUTF8Go(u, 128))
		}
		select {
		case st.pbkdf2Sem <- struct{}{}:
		case <-time.After(3 * time.Second):
			http.Error(w, `{"error":"auth_busy"}`, http.StatusTooManyRequests)
			return
		}
		st.mu.RLock()
		pr, exists := st.principals[u]
		st.mu.RUnlock()
		if !exists {
			_ = VerifyControlPlanePasswordGo(
				req.Password,
				"pbkdf2_sha256$210000$00112233445566778899aabbccddeeff$0000000000000000000000000000000000000000000000000000000000000000",
			)
			<-st.pbkdf2Sem
			st.recordLoginFailureGo(ipKey, nowLogin)
			st.AppendAuditEventGo(u, "anonymous", "AUTH_LOGIN_FAILED", "/api/v1/auth/login")
			http.Error(w, `{"error":"invalid_credentials"}`, http.StatusUnauthorized)
			return
		}
		pwOk := VerifyControlPlanePasswordGo(req.Password, pr.PasswordHash)
		<-st.pbkdf2Sem
		if !pwOk {
			st.recordLoginFailureGo(ipKey, nowLogin)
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

	mux.HandleFunc("/api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		sess, ok := st.authenticateRequestGo(w, r, RoleExecutiveReadOnly, true)
		if !ok {
			return
		}
		st.mu.Lock()
		delete(st.sessions, sess.SessionID)
		st.mu.Unlock()
		http.SetCookie(w, &http.Cookie{
			Name:     ControlPlaneSessionCookie,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		st.AppendAuditEventGo(sess.Username, sess.Role, "AUTH_LOGOUT", "/api/v1/auth/logout")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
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
			Nonce               string `json:"nonce,omitempty"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		stateClean := strings.TrimSpace(req.State)
		challClean := strings.TrimSpace(req.CodeChallenge)
		if req.CodeChallengeMethod != "S256" || len(stateClean) < 16 || len(stateClean) > 256 || len(challClean) < 43 || len(challClean) > 256 {
			http.Error(w, `{"error":"pkce_s256_required"}`, http.StatusBadRequest)
			return
		}
		nowPkce := time.Now().UTC()
		st.mu.Lock()
		if existing, hasSt := st.pkceStates[stateClean]; hasSt && nowPkce.Before(existing.ExpiresAt) {
			st.mu.Unlock()
			http.Error(w, `{"error":"pkce_state_conflict"}`, http.StatusConflict)
			return
		}
		if len(st.pkceStates) >= 4096 {
			for k, v := range st.pkceStates {
				if nowPkce.After(v.ExpiresAt) {
					delete(st.pkceStates, k)
				}
			}
			for k := range st.pkceStates {
				if len(st.pkceStates) < 4096 {
					break
				}
				delete(st.pkceStates, k)
			}
		}
		st.pkceStates[stateClean] = controlPlanePkceStateGo{
			CodeChallenge: challClean,
			Nonce:         strings.TrimSpace(req.Nonce),
			ExpiresAt:     nowPkce.Add(5 * time.Minute),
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
		stateKey := strings.TrimSpace(req.State)
		st.mu.Lock()
		pkceRec, exists := st.pkceStates[stateKey]
		delete(st.pkceStates, stateKey)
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
		nowUnix := time.Now().UTC().Unix()
		claims, err := VerifyEdDSAIdTokenGo(
			req.IDToken, st.oidcPubKey, st.oidcIssuer, st.oidcAudience, nowUnix,
		)
		if err != nil {
			st.AppendAuditEventGo("oidc-pending", "anonymous", "OIDC_TOKEN_REJECTED", err.Error())
			http.Error(w, `{"error":"oidc_id_token_invalid"}`, http.StatusUnauthorized)
			return
		}
		if (pkceRec.Nonce != "" || claims.Nonce != "") &&
			subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(pkceRec.Nonce)) != 1 {
			st.AppendAuditEventGo("oidc-pending", "anonymous", "OIDC_NONCE_MISMATCH", "/api/v1/auth/oidc/callback")
			http.Error(w, `{"error":"oidc_nonce_mismatch"}`, http.StatusUnauthorized)
			return
		}
		tokSum := sha256.Sum256([]byte(strings.TrimSpace(req.IDToken)))
		tokHash := hex.EncodeToString(tokSum[:])
		st.mu.Lock()
		if len(st.consumedOidcTokens) >= 4096 {
			for k, expU := range st.consumedOidcTokens {
				if expU <= nowUnix {
					delete(st.consumedOidcTokens, k)
				}
			}
			for k := range st.consumedOidcTokens {
				if len(st.consumedOidcTokens) < 4096 {
					break
				}
				delete(st.consumedOidcTokens, k)
			}
		}
		if expU, seenTok := st.consumedOidcTokens[tokHash]; seenTok && expU > nowUnix {
			st.mu.Unlock()
			st.AppendAuditEventGo("oidc-pending", "anonymous", "OIDC_TOKEN_REPLAYED", "/api/v1/auth/oidc/callback")
			http.Error(w, `{"error":"oidc_id_token_replayed"}`, http.StatusUnauthorized)
			return
		}
		st.consumedOidcTokens[tokHash] = claims.Exp
		st.mu.Unlock()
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
		csrfTok, err := st.issueSessionWithSourceGo(w, principalID, mappedRole, "oidc")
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
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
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
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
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
		rawHtml := []byte("<!DOCTYPE html><html><head><title>DEADHAND Studio</title></head><body>DEADHAND Web-RBAC Portal</body></html>")
		if st.studioHtmlPath != "" {
			if diskBytes, _, err := readBoundedRegularFileGo(st.studioHtmlPath, 8*1024*1024); err == nil && len(diskBytes) > 0 {
				rawHtml = diskBytes
			}
		}
		metaTag := fmt.Sprintf(
			`<meta name="deadhand-web-rbac" data-user="%s" data-role="%s" data-csrf="%s" data-lang="%s">`,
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
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		sess, ok := st.authenticateRequestGo(w, r, RoleExecutiveReadOnly, false)
		if !ok {
			return
		}
		st.mu.RLock()
		rawProjs := cloneControlPlaneMapSliceGo(st.projects)
		projs := make([]map[string]any, 0, len(rawProjs))
		for _, pr := range rawProjs {
			if PrincipalCanAccessAssetGo(sess.Role, sess.AllowedAssetTags, extractRecordAssetTagsGo(pr)) {
				projs = append(projs, pr)
			}
		}
		findCnt := 0
		for _, fn := range st.findings {
			if PrincipalCanAccessAssetGo(sess.Role, sess.AllowedAssetTags, extractRecordAssetTagsGo(fn)) {
				findCnt++
			}
		}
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
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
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
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		sess, ok := st.authenticateRequestGo(w, r, RoleComplianceAuditor, false)
		if !ok {
			return
		}
		st.mu.RLock()
		cefEvents := make([]string, 0, len(st.findings))
		sevRollup := map[string]int{"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
		for _, f := range st.findings {
			if !PrincipalCanAccessAssetGo(sess.Role, sess.AllowedAssetTags, extractRecordAssetTagsGo(f)) {
				continue
			}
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
				rID = "DEADHAND-FINDING"
			}
			tit, _ := f["title"].(string)
			ass, _ := f["asset"].(string)
			cwe, _ := f["cwe"].(string)
			cvss, _ := f["cvss_score"].(float64)
			cefEvents = append(cefEvents, FormatArcSightCefGo("0.1.0", rID, tit, cvss, ass, cwe))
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
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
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
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
				return
			}
		}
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
		if len(st.scanJobs) >= 4096 {
			st.scanJobs = append(st.scanJobs[1:], job)
		} else {
			st.scanJobs = append(st.scanJobs, job)
		}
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
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		req.State = strings.TrimSpace(req.State)
		triageSt, lcSt, okState := isAllowedFindingLifecycleStateGo(req.State)
		if !okState {
			http.Error(w, `{"error":"invalid_lifecycle_state"}`, http.StatusBadRequest)
			return
		}
		if lcSt == "Risk-Accepted" {
			expParsed, expOk := parseControlPlaneExpiryGo(req.ExpiresAt)
			if !expOk || !expParsed.After(time.Now().UTC()) || len(strings.TrimSpace(req.Reason)) < 12 {
				http.Error(w, `{"error":"risk_acceptance_requires_valid_future_expiry_and_reason"}`, http.StatusBadRequest)
				return
			}
		}
		nowUtc := time.Now().UTC().Format("2006-01-02 15:04:05")
		updated := false
		st.mu.Lock()
		for idx := range st.findings {
			fk, _ := st.findings[idx]["finding_key"].(string)
			fid := extractFindingIntGo(st.findings[idx]["id"])
			if (req.FindingKey != "" && fk == req.FindingKey) || (req.FindingID > 0 && fid == req.FindingID) {
				if !PrincipalCanAccessAssetGo(sess.Role, sess.AllowedAssetTags, extractRecordAssetTagsGo(st.findings[idx])) {
					st.mu.Unlock()
					st.AppendAuditEventGo(sess.Username, sess.Role, "ASSET_TAG_RBAC_DENIED", "/api/v1/findings/lifecycle")
					http.Error(w, `{"error":"asset_tag_scope_denied"}`, http.StatusForbidden)
					return
				}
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

	mux.HandleFunc("/api/v1/findings/exceptions/request", func(w http.ResponseWriter, r *http.Request) {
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
			FindingKey  string `json:"finding_key"`
			FindingID   int    `json:"finding_id"`
			TargetState string `json:"target_state"`
			Reason      string `json:"reason"`
			ExpiresAt   string `json:"expires_at"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		rec, err := st.RequestFindingExceptionGo(
			sess.Username, sess.Role, req.FindingKey, req.FindingID, req.TargetState, req.Reason, req.ExpiresAt,
		)
		if err != nil {
			code := http.StatusBadRequest
			if err.Error() == "asset_tag_scope_denied" {
				code = http.StatusForbidden
			}
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "exception": rec})
	})

	mux.HandleFunc("/api/v1/findings/exceptions/approve", func(w http.ResponseWriter, r *http.Request) {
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
			RequestID string `json:"request_id"`
			Decision  string `json:"decision"`
			Comment   string `json:"comment"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		rec, err := st.ApproveFindingExceptionGo(
			sess.Username, sess.Role, req.RequestID, req.Decision, req.Comment,
		)
		if err != nil {
			code := http.StatusBadRequest
			if err.Error() == "four_eyes_violation_same_principal" || err.Error() == "asset_tag_scope_denied" {
				code = http.StatusForbidden
			}
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "exception": rec})
	})

	mux.HandleFunc("/api/v1/studio/ipc", func(w http.ResponseWriter, r *http.Request) {
		applyControlPlaneSecurityHeadersGo(w)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		sess, ok := st.authenticateRequestGo(w, r, RoleExecutiveReadOnly, true)
		if !ok {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 65536))
		var req struct {
			Action    string `json:"action"`
			ProjectID int    `json:"project_id"`
			FindingID int    `json:"finding_id"`
			Status    string `json:"status"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		act := strings.ToLower(strings.TrimSpace(req.Action))
		minRole := ""
		switch act {
		case "ready", "ping_daemon", "select_project", "surface_brief", "set_lang":
			minRole = RoleExecutiveReadOnly
		case "generate_report", "export_artifacts":
			minRole = RoleComplianceAuditor
		case "set_triage", "start_scan", "run_audit":
			minRole = RoleSecOpsEngineer
		case "delete_project":
			minRole = RoleOrgAdmin
		default:
			http.Error(w, `{"error":"unknown_studio_ipc_action"}`, http.StatusBadRequest)
			return
		}
		if roleRankControlPlaneGo(sess.Role) < roleRankControlPlaneGo(minRole) {
			st.AppendAuditEventGo(sess.Username, sess.Role, "RBAC_DENIED", "STUDIO_IPC_"+strings.ToUpper(act))
			http.Error(w, `{"error":"rbac_forbidden"}`, http.StatusForbidden)
			return
		}
		if act == "set_triage" {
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
					if !PrincipalCanAccessAssetGo(sess.Role, sess.AllowedAssetTags, extractRecordAssetTagsGo(st.findings[idx])) {
						st.mu.Unlock()
						st.AppendAuditEventGo(sess.Username, sess.Role, "ASSET_TAG_RBAC_DENIED", "/api/v1/studio/ipc")
						http.Error(w, `{"error":"asset_tag_scope_denied"}`, http.StatusForbidden)
						return
					}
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
		rawProjs := cloneControlPlaneMapSliceGo(st.projects)
		projs := make([]map[string]any, 0, len(rawProjs))
		for _, pr := range rawProjs {
			if PrincipalCanAccessAssetGo(sess.Role, sess.AllowedAssetTags, extractRecordAssetTagsGo(pr)) {
				projs = append(projs, pr)
			}
		}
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
			if !PrincipalCanAccessAssetGo(sess.Role, sess.AllowedAssetTags, extractRecordAssetTagsGo(f)) {
				continue
			}
			fpid := extractFindingIntGo(f["project_id"])
			if (selPid <= 0 && len(rawProjs) == 0) || (selProj != nil && fpid == selPid) {
				cf := cloneControlPlaneMapGo(f)
				if sess.Role == RoleExecutiveReadOnly {
					if _, hasEv := cf["evidence"]; hasEv {
						cf["evidence"] = "[REDACTED_EXECUTIVE_READONLY]"
					}
				}
				projFindings = append(projFindings, cf)
			}
		}
		slaSnap := st.slaMetrics
		st.mu.RUnlock()
		st.AppendAuditEventGo(sess.Username, sess.Role, "STUDIO_IPC_"+strings.ToUpper(act), "/api/v1/studio/ipc")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"action":      act,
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
			Username         string   `json:"username"`
			Role             string   `json:"role"`
			Password         string   `json:"password"`
			AllowedAssetTags []string `json:"allowed_asset_tags,omitempty"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, `{"error":"bad_json"}`, http.StatusBadRequest)
			return
		}
		if err := st.UpsertPrincipalScopedGo(req.Username, req.Role, req.Password, req.AllowedAssetTags); err != nil {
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
	escExt := func(s string) string {
		r := strings.ReplaceAll(s, `\`, `\\`)
		r = strings.ReplaceAll(r, "=", `\=`)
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
		"CEF:0|DEADHAND|EnterpriseAppSec|%s|%s|%s|%d|dst=%s cs1Label=CWE cs1=%s",
		esc(version), esc(ruleID), esc(title), sevInt, escExt(asset), escExt(cwe),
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
	if len(inScope) == 0 && (hostOnly == "127.0.0.1" || hostOnly == "localhost" || hostOnly == "::1") {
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
		"source":    "DEADHAND-Control-Plane",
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
	httpReq.Header.Set("User-Agent", "DEADHAND-ControlPlane-Webhook/0.1.0")
	httpReq.Header.Set("X-DeadHand-Timestamp", tsStr)
	httpReq.Header.Set("X-DeadHand-Signature-256", sigHeader)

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
	OidcPubKeyHex  string                    `json:"oidc_pubkey_hex,omitempty"`
	StudioHtmlPath string                    `json:"studio_html_path,omitempty"`
	StateFile      string                    `json:"state_file,omitempty"`
	ReadyFile      string                    `json:"ready_file,omitempty"`
	Principals     []ControlPlanePrincipalGo `json:"principals,omitempty"`
}

func loadBoundedX509KeyPairGo(certPath string, keyPath string) (tls.Certificate, error) {
	certPem, _, err := readBoundedRegularFileGo(certPath, 2*1024*1024)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read_server_cert: %w", err)
	}
	keyPem, _, err := readBoundedRegularFileGo(keyPath, 2*1024*1024)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read_server_key: %w", err)
	}
	return tls.X509KeyPair(certPem, keyPem)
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
	var oidcPub ed25519.PublicKey
	if strings.TrimSpace(cfg.OidcPubKeyHex) != "" {
		decPub, pErr := hex.DecodeString(strings.ToLower(strings.TrimSpace(cfg.OidcPubKeyHex)))
		if pErr != nil || len(decPub) != ed25519.PublicKeySize {
			return errors.New("invalid_oidc_pubkey_hex")
		}
		oidcPub = ed25519.PublicKey(decPub)
	}
	cert, err := loadBoundedX509KeyPairGo(cfg.ServerCert, cfg.ServerKey)
	if err != nil {
		return err
	}
	st := NewControlPlaneServerStateGo(
		cfg.AuditSecret, cfg.OidcIssuer, cfg.OidcAudience, oidcPub, cfg.StudioHtmlPath,
	)
	if cfg.StateFile != "" {
		if err := st.BindStateFileGo(cfg.StateFile); err != nil {
			return err
		}
	}
	for _, p := range cfg.Principals {
		u := strings.TrimSpace(p.Username)
		r := strings.TrimSpace(p.Role)
		if u != "" && len(u) <= 128 && !hasForbiddenAuditDelimiterGo(u) && roleRankControlPlaneGo(r) > 0 && strings.HasPrefix(p.PasswordHash, "pbkdf2_sha256$") {
			p.Username = u
			p.Role = r
			st.mu.Lock()
			st.principals[u] = p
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
		_ = writeAtomic0600FileGo(cfg.ReadyFile, meta)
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
