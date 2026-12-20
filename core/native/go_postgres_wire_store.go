// DEADHAND Bosqich 6: Pure-Go PostgreSQL v3 Wire Protocol Driver (`CGO_ENABLED=0`)
// Implements SSLRequest -> TLS 1.3 upgrade, StartupMessage v3.0 (196608),
// RFC 5802 / RFC 7677 SCRAM-SHA-256 mutual SASL authentication with server-signature verification,
// pg_try_advisory_lock / pg_advisory_unlock multi-writer coordination, and Simple Query execution.
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pgProtocolVersion30 uint32 = 196608   // 3.0 (0x00030000)
	pgSSLRequestCode    uint32 = 80877103 // 1234.5679 (0x04D2162F)
	pgMaxFrameBytes     int    = 32 * 1024 * 1024
)

type PgDsnConfigGo struct {
	Host             string
	Port             int
	User             string
	Password         string
	Database         string
	SSLMode          string // disable | prefer | require | verify-full
	RootCAPEM        string
	ConnectTimeoutMs int
}

type PgQueryResultGo struct {
	Columns    []string         `json:"columns,omitempty"`
	Rows       []map[string]any `json:"rows,omitempty"`
	CommandTag string           `json:"command_tag,omitempty"`
}

type PgStateRowWireGo struct {
	RowKey     string `json:"row_key"`
	PayloadB64 string `json:"payload_b64"`
}

type PostgresWireRpcReqGo struct {
	Action           string             `json:"action"` // ping_and_init | query | exec | advisory_lock | advisory_unlock | upsert_state_batch | load_all_state
	DSN              string             `json:"dsn"`
	SQL              string             `json:"sql,omitempty"`
	AdvisoryLockKey  int64              `json:"advisory_lock_key,omitempty"`
	StateRows        []PgStateRowWireGo `json:"state_rows,omitempty"`
	RootCAPEM        string             `json:"root_ca_pem,omitempty"`
	InsecureSkipTLS  bool               `json:"insecure_skip_tls,omitempty"`
	ConnectTimeoutMs int                `json:"connect_timeout_ms,omitempty"`
}

type PostgresWireRpcRespGo struct {
	ABI            int                `json:"abi"`
	OK             bool               `json:"ok"`
	Action         string             `json:"action"`
	TLSActive      bool               `json:"tls_active"`
	TLSVersion     string             `json:"tls_version,omitempty"`
	AuthMechanism  string             `json:"auth_mechanism,omitempty"`
	ServerVersion  string             `json:"server_version,omitempty"`
	LockAcquired   bool               `json:"lock_acquired,omitempty"`
	StateRows      []PgStateRowWireGo `json:"state_rows,omitempty"`
	QueryResult    *PgQueryResultGo   `json:"query_result,omitempty"`
	Error          string             `json:"error,omitempty"`
}

var (
	pgHeldLockMu    sync.Mutex
	pgHeldLockConns = make(map[string]*PgWireConnGo)
)

func pgAdvisoryLockSlotKeyGo(dsn string, lockKey int64) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(dsn)))
	return hex.EncodeToString(sum[:16]) + ":" + strconv.FormatInt(lockKey, 10)
}

func isSafePgRowKeyGo(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ':' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeBase64PayloadGo(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
		if !ok {
			return false
		}
	}
	return true
}

func ParsePostgresDsnGo(rawDSN string) (PgDsnConfigGo, error) {
	trimmed := strings.TrimSpace(rawDSN)
	u, err := url.Parse(trimmed)
	if err != nil {
		return PgDsnConfigGo{}, errors.New("pg_dsn_parse_failed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "postgresql" && scheme != "postgres" {
		return PgDsnConfigGo{}, errors.New("pg_dsn_invalid_scheme")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return PgDsnConfigGo{}, errors.New("pg_dsn_missing_host")
	}
	port := 5432
	if pStr := strings.TrimSpace(u.Port()); pStr != "" {
		pv, pErr := strconv.Atoi(pStr)
		if pErr != nil || pv <= 0 || pv > 65535 {
			return PgDsnConfigGo{}, errors.New("pg_dsn_invalid_port")
		}
		port = pv
	}
	user := "postgres"
	pass := ""
	if u.User != nil {
		if un := u.User.Username(); un != "" {
			user = un
		}
		if pw, hasPw := u.User.Password(); hasPw {
			pass = pw
		}
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" {
		dbName = user
	}
	q := u.Query()
	sslMode := strings.ToLower(strings.TrimSpace(q.Get("sslmode")))
	if sslMode == "" {
		sslMode = "prefer"
	}
	switch sslMode {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return PgDsnConfigGo{}, errors.New("pg_dsn_unsupported_sslmode")
	}
	tMs := 3500
	if ct := strings.TrimSpace(q.Get("connect_timeout")); ct != "" {
		if sec, sErr := strconv.Atoi(ct); sErr == nil && sec > 0 && sec <= 60 {
			tMs = sec * 1000
		}
	}
	return PgDsnConfigGo{
		Host:             host,
		Port:             port,
		User:             user,
		Password:         pass,
		Database:         dbName,
		SSLMode:          sslMode,
		ConnectTimeoutMs: tMs,
	}, nil
}

type PgWireConnGo struct {
	conn          net.Conn
	br            *bufio.Reader
	tlsActive     bool
	tlsVersion    string
	authMechanism string
	serverParams  map[string]string
}

func (p *PgWireConnGo) Close() error {
	if p == nil || p.conn == nil {
		return nil
	}
	return p.conn.Close()
}

func (p *PgWireConnGo) readBackendFrameGo() (byte, []byte, error) {
	msgType, err := p.br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(p.br, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	frameLen := int(binary.BigEndian.Uint32(lenBuf[:]))
	if frameLen < 4 || frameLen > pgMaxFrameBytes {
		return 0, nil, fmt.Errorf("pg_invalid_frame_len_%d", frameLen)
	}
	payload := make([]byte, frameLen-4)
	if len(payload) > 0 {
		if _, err := io.ReadFull(p.br, payload); err != nil {
			return 0, nil, err
		}
	}
	return msgType, payload, nil
}

func (p *PgWireConnGo) writeFrontendFrameGo(msgType byte, body []byte) error {
	totalLen := uint32(len(body) + 4)
	var hdr []byte
	if msgType == 0 {
		hdr = make([]byte, 4)
		binary.BigEndian.PutUint32(hdr, totalLen)
	} else {
		hdr = make([]byte, 5)
		hdr[0] = msgType
		binary.BigEndian.PutUint32(hdr[1:5], totalLen)
	}
	buf := make([]byte, 0, len(hdr)+len(body))
	buf = append(buf, hdr...)
	buf = append(buf, body...)
	_, err := p.conn.Write(buf)
	return err
}

func parsePgErrorPayloadGo(payload []byte) string {
	var code, msg string
	i := 0
	for i < len(payload) {
		fieldType := payload[i]
		i++
		if fieldType == 0 {
			break
		}
		end := bytes.IndexByte(payload[i:], 0)
		if end < 0 {
			break
		}
		val := string(payload[i : i+end])
		i += end + 1
		switch fieldType {
		case 'C':
			code = val
		case 'M':
			msg = val
		}
	}
	if code != "" && msg != "" {
		return code + ": " + msg
	}
	if msg != "" {
		return msg
	}
	return "pg_backend_error"
}

func parseScramAttrsGo(s string) map[string]string {
	out := make(map[string]string, 4)
	for _, part := range strings.Split(s, ",") {
		if eq := strings.IndexByte(part, '='); eq == 1 {
			out[part[:1]] = part[2:]
		}
	}
	return out
}

func (p *PgWireConnGo) performScramSha256Go(password string) error {
	var nonceRaw [18]byte
	if _, err := io.ReadFull(rand.Reader, nonceRaw[:]); err != nil {
		return err
	}
	clientNonce := base64.RawStdEncoding.EncodeToString(nonceRaw[:])
	clientFirstBare := "n=,r=" + clientNonce
	clientFirstMsg := "n,," + clientFirstBare

	var initBody bytes.Buffer
	initBody.WriteString("SCRAM-SHA-256\x00")
	var len4 [4]byte
	binary.BigEndian.PutUint32(len4[:], uint32(len(clientFirstMsg)))
	initBody.Write(len4[:])
	initBody.WriteString(clientFirstMsg)
	if err := p.writeFrontendFrameGo('p', initBody.Bytes()); err != nil {
		return err
	}

	mType, pl, err := p.readBackendFrameGo()
	if err != nil {
		return err
	}
	if mType == 'E' {
		return errors.New(parsePgErrorPayloadGo(pl))
	}
	if mType != 'R' || len(pl) < 5 || binary.BigEndian.Uint32(pl[:4]) != 11 {
		return errors.New("pg_scram_expected_sasl_continue")
	}
	serverFirst := string(pl[4:])
	attrs := parseScramAttrsGo(serverFirst)
	serverNonce := attrs["r"]
	saltB64 := attrs["s"]
	iterStr := attrs["i"]
	if !strings.HasPrefix(serverNonce, clientNonce) || len(serverNonce) <= len(clientNonce) {
		return errors.New("pg_scram_invalid_server_nonce")
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) < 8 {
		return errors.New("pg_scram_invalid_salt")
	}
	iters, err := strconv.Atoi(iterStr)
	if err != nil || iters < 4096 || iters > 1000000 {
		return errors.New("pg_scram_invalid_iteration_count")
	}

	pwBytes := []byte(password)
	saltedPw := pbkdf2HmacSha256Go(pwBytes, salt, iters, 32)
	defer wipeBytesGo(saltedPw)

	macClient := hmac.New(sha256.New, saltedPw)
	_, _ = macClient.Write([]byte("Client Key"))
	clientKey := macClient.Sum(nil)
	defer wipeBytesGo(clientKey)

	storedKeyArr := sha256.Sum256(clientKey)
	clientFinalNoProof := "c=biws,r=" + serverNonce
	authMessage := clientFirstBare + "," + serverFirst + "," + clientFinalNoProof

	macSig := hmac.New(sha256.New, storedKeyArr[:])
	_, _ = macSig.Write([]byte(authMessage))
	clientSig := macSig.Sum(nil)

	clientProof := make([]byte, len(clientKey))
	for i := range clientKey {
		clientProof[i] = clientKey[i] ^ clientSig[i]
	}

	macServer := hmac.New(sha256.New, saltedPw)
	_, _ = macServer.Write([]byte("Server Key"))
	serverKey := macServer.Sum(nil)
	defer wipeBytesGo(serverKey)

	macSrvSig := hmac.New(sha256.New, serverKey)
	_, _ = macSrvSig.Write([]byte(authMessage))
	expectedServerSig := macSrvSig.Sum(nil)

	clientFinal := clientFinalNoProof + ",p=" + base64.StdEncoding.EncodeToString(clientProof)
	if err := p.writeFrontendFrameGo('p', []byte(clientFinal)); err != nil {
		return err
	}

	mType2, pl2, err := p.readBackendFrameGo()
	if err != nil {
		return err
	}
	if mType2 == 'E' {
		return errors.New(parsePgErrorPayloadGo(pl2))
	}
	if mType2 != 'R' || len(pl2) < 5 || binary.BigEndian.Uint32(pl2[:4]) != 12 {
		return errors.New("pg_scram_expected_sasl_final")
	}
	finalAttrs := parseScramAttrsGo(string(pl2[4:]))
	gotSrvSig, err := base64.StdEncoding.DecodeString(finalAttrs["v"])
	if err != nil || subtle.ConstantTimeCompare(gotSrvSig, expectedServerSig) != 1 {
		return errors.New("pg_scram_server_signature_mismatch")
	}
	p.authMechanism = "SCRAM-SHA-256"
	return nil
}

func DialPostgresWireGo(cfg PgDsnConfigGo, insecureSkipVerify bool) (*PgWireConnGo, error) {
	timeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3500 * time.Millisecond
	}
	if isCloudMetadataAddrGo(normalizeHostTokenGo(cfg.Host)) {
		return nil, errors.New("pg_cloud_metadata_blocked")
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	rawConn, err := dialExplicitOrGlobalProxyTcpGo(addr, "", timeout)
	if err != nil {
		return nil, fmt.Errorf("pg_dial_failed: %w", err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	pg := &PgWireConnGo{
		conn:         rawConn,
		br:           bufio.NewReaderSize(rawConn, 65536),
		serverParams: make(map[string]string, 8),
	}

	if cfg.SSLMode != "disable" {
		var sslCode [4]byte
		binary.BigEndian.PutUint32(sslCode[:], pgSSLRequestCode)
		if err := pg.writeFrontendFrameGo(0, sslCode[:]); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		reply, rErr := pg.br.ReadByte()
		if rErr != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("pg_ssl_negotiation_failed: %w", rErr)
		}
		if reply == 'S' {
			tlsCfg := &tls.Config{
				MinVersion:         tls.VersionTLS12,
				ServerName:         cfg.Host,
				InsecureSkipVerify: insecureSkipVerify || cfg.SSLMode == "prefer" || cfg.SSLMode == "require",
			}
			if cfg.RootCAPEM != "" {
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM([]byte(cfg.RootCAPEM)) {
					_ = rawConn.Close()
					return nil, errors.New("pg_invalid_root_ca_pem")
				}
				tlsCfg.RootCAs = pool
				if cfg.SSLMode == "verify-ca" || cfg.SSLMode == "verify-full" {
					tlsCfg.InsecureSkipVerify = false
				}
			}
			tlsConn := tls.Client(rawConn, tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("pg_tls_handshake_failed: %w", err)
			}
			st := tlsConn.ConnectionState()
			pg.conn = tlsConn
			pg.br = bufio.NewReaderSize(tlsConn, 65536)
			pg.tlsActive = true
			if st.Version == tls.VersionTLS13 {
				pg.tlsVersion = "TLSv1.3"
			} else {
				pg.tlsVersion = "TLSv1.2"
			}
		} else if cfg.SSLMode == "require" || cfg.SSLMode == "verify-ca" || cfg.SSLMode == "verify-full" {
			_ = rawConn.Close()
			return nil, errors.New("pg_server_refused_required_tls")
		}
	}

	var startup bytes.Buffer
	var proto4 [4]byte
	binary.BigEndian.PutUint32(proto4[:], pgProtocolVersion30)
	startup.Write(proto4[:])
	for _, kv := range [][2]string{
		{"user", cfg.User},
		{"database", cfg.Database},
		{"application_name", "deadhand_enterprise_ha"},
		{"client_encoding", "UTF8"},
	} {
		startup.WriteString(kv[0])
		startup.WriteByte(0)
		startup.WriteString(kv[1])
		startup.WriteByte(0)
	}
	startup.WriteByte(0)
	if err := pg.writeFrontendFrameGo(0, startup.Bytes()); err != nil {
		_ = pg.Close()
		return nil, err
	}

	for {
		mType, pl, err := pg.readBackendFrameGo()
		if err != nil {
			_ = pg.Close()
			return nil, err
		}
		switch mType {
		case 'E':
			_ = pg.Close()
			return nil, errors.New(parsePgErrorPayloadGo(pl))
		case 'R':
			if len(pl) < 4 {
				_ = pg.Close()
				return nil, errors.New("pg_short_auth_frame")
			}
			authCode := binary.BigEndian.Uint32(pl[:4])
			switch authCode {
			case 0:
				if pg.authMechanism == "" {
					pg.authMechanism = "trust_or_cert"
				}
			case 10:
				mechs := string(pl[4:])
				if !strings.Contains(mechs, "SCRAM-SHA-256") {
					_ = pg.Close()
					return nil, errors.New("pg_server_missing_scram_sha256")
				}
				if err := pg.performScramSha256Go(cfg.Password); err != nil {
					_ = pg.Close()
					return nil, err
				}
			default:
				_ = pg.Close()
				return nil, fmt.Errorf("pg_unsupported_insecure_auth_code_%d", authCode)
			}
		case 'S':
			parts := bytes.Split(pl, []byte{0})
			if len(parts) >= 2 {
				pg.serverParams[string(parts[0])] = string(parts[1])
			}
		case 'K', 'N':
		case 'Z':
			_ = pg.conn.SetDeadline(time.Time{})
			return pg, nil
		}
	}
}

func (p *PgWireConnGo) SimpleQueryGo(sqlText string, timeoutMs int) (*PgQueryResultGo, error) {
	if p == nil || p.conn == nil {
		return nil, errors.New("pg_conn_closed")
	}
	tDur := time.Duration(timeoutMs) * time.Millisecond
	if tDur <= 0 {
		tDur = 10 * time.Second
	}
	_ = p.conn.SetDeadline(time.Now().Add(tDur))
	defer func() { _ = p.conn.SetDeadline(time.Time{}) }()

	qBytes := append([]byte(sqlText), 0)
	if err := p.writeFrontendFrameGo('Q', qBytes); err != nil {
		return nil, err
	}

	res := &PgQueryResultGo{
		Columns: []string{},
		Rows:    []map[string]any{},
	}
	var queryErr error
	for {
		mType, pl, err := p.readBackendFrameGo()
		if err != nil {
			return nil, err
		}
		switch mType {
		case 'T':
			if len(pl) >= 2 {
				numCols := int(binary.BigEndian.Uint16(pl[:2]))
				cols := make([]string, 0, numCols)
				pos := 2
				for c := 0; c < numCols && pos < len(pl); c++ {
					end := bytes.IndexByte(pl[pos:], 0)
					if end < 0 {
						break
					}
					cols = append(cols, string(pl[pos:pos+end]))
					pos += end + 1 + 18
				}
				res.Columns = cols
			}
		case 'D':
			if len(pl) >= 2 {
				numCols := int(binary.BigEndian.Uint16(pl[:2]))
				rowMap := make(map[string]any, numCols)
				pos := 2
				for c := 0; c < numCols && pos+4 <= len(pl); c++ {
					colLen := int(int32(binary.BigEndian.Uint32(pl[pos : pos+4])))
					pos += 4
					colName := fmt.Sprintf("col_%d", c)
					if c < len(res.Columns) {
						colName = res.Columns[c]
					}
					if colLen < 0 {
						rowMap[colName] = nil
					} else if pos+colLen <= len(pl) {
						rowMap[colName] = string(pl[pos : pos+colLen])
						pos += colLen
					}
				}
				res.Rows = append(res.Rows, rowMap)
			}
		case 'C':
			res.CommandTag = string(bytes.TrimRight(pl, "\x00"))
		case 'E':
			queryErr = errors.New(parsePgErrorPayloadGo(pl))
		case 'Z':
			if queryErr != nil {
				return nil, queryErr
			}
			return res, nil
		}
	}
}

func (p *PgWireConnGo) TryAdvisoryLockGo(lockKey int64) (bool, error) {
	qr, err := p.SimpleQueryGo(fmt.Sprintf("SELECT pg_try_advisory_lock(%d) AS locked;", lockKey), 5000)
	if err != nil {
		return false, err
	}
	if len(qr.Rows) > 0 {
		v := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", qr.Rows[0]["locked"])))
		return v == "t" || v == "true" || v == "1", nil
	}
	return false, nil
}

func (p *PgWireConnGo) ReleaseAdvisoryLockGo(lockKey int64) (bool, error) {
	qr, err := p.SimpleQueryGo(fmt.Sprintf("SELECT pg_advisory_unlock(%d) AS unlocked;", lockKey), 5000)
	if err != nil {
		return false, err
	}
	if len(qr.Rows) > 0 {
		v := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", qr.Rows[0]["unlocked"])))
		return v == "t" || v == "true" || v == "1", nil
	}
	return false, nil
}

const deadhandPgBootstrapDDLGo = `
CREATE TABLE IF NOT EXISTS deadhand_ha_kv_bundles (
    project_id BIGINT PRIMARY KEY,
    project_name TEXT NOT NULL,
    primary_target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'READY',
    bundle_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deadhand_ha_state_store (
    row_key TEXT PRIMARY KEY,
    payload_b64 TEXT NOT NULL,
    updated_at TEXT NOT NULL
);`

func RunPostgresWireRpcGo(req PostgresWireRpcReqGo) PostgresWireRpcRespGo {
	act := strings.ToLower(strings.TrimSpace(req.Action))
	if act == "" {
		act = "ping_and_init"
	}
	resp := PostgresWireRpcRespGo{
		ABI:    1000,
		Action: act,
	}
	cfg, err := ParsePostgresDsnGo(req.DSN)
	if err != nil {
		resp.Error = err.Error()
		return resp
	}
	if req.RootCAPEM != "" {
		cfg.RootCAPEM = req.RootCAPEM
	}
	if req.ConnectTimeoutMs > 0 {
		cfg.ConnectTimeoutMs = req.ConnectTimeoutMs
	}

	// Persistent session advisory_unlock MUST release & close the exact held TCP/TLS session!
	if act == "advisory_unlock" {
		slotKey := pgAdvisoryLockSlotKeyGo(req.DSN, req.AdvisoryLockKey)
		pgHeldLockMu.Lock()
		heldConn, hasHeld := pgHeldLockConns[slotKey]
		if hasHeld {
			delete(pgHeldLockConns, slotKey)
		}
		pgHeldLockMu.Unlock()
		if hasHeld && heldConn != nil {
			unlocked, uErr := heldConn.ReleaseAdvisoryLockGo(req.AdvisoryLockKey)
			_ = heldConn.writeFrontendFrameGo('X', nil)
			_ = heldConn.Close()
			if uErr != nil {
				resp.Error = uErr.Error()
				return resp
			}
			resp.OK = true
			resp.TLSActive = heldConn.tlsActive
			resp.TLSVersion = heldConn.tlsVersion
			resp.AuthMechanism = heldConn.authMechanism
			resp.LockAcquired = !unlocked
			return resp
		}
	}

	// If this process already holds the advisory lock on an active session, a second lock attempt fails closed
	if act == "advisory_lock" {
		slotKey := pgAdvisoryLockSlotKeyGo(req.DSN, req.AdvisoryLockKey)
		pgHeldLockMu.Lock()
		_, alreadyLocal := pgHeldLockConns[slotKey]
		pgHeldLockMu.Unlock()
		if alreadyLocal {
			// Verify via a second independent backend connection against PostgreSQL server lock table
			probePg, pErr := DialPostgresWireGo(cfg, req.InsecureSkipTLS)
			if pErr != nil {
				resp.Error = pErr.Error()
				return resp
			}
			gotSecond, lErr := probePg.TryAdvisoryLockGo(req.AdvisoryLockKey)
			_ = probePg.writeFrontendFrameGo('X', nil)
			_ = probePg.Close()
			if lErr != nil {
				resp.Error = lErr.Error()
				return resp
			}
			resp.OK = true
			resp.LockAcquired = gotSecond
			return resp
		}
	}

	pg, err := DialPostgresWireGo(cfg, req.InsecureSkipTLS)
	if err != nil {
		resp.Error = err.Error()
		return resp
	}
	keepSessionAlive := false
	defer func() {
		if !keepSessionAlive {
			_ = pg.writeFrontendFrameGo('X', nil)
			_ = pg.Close()
		}
	}()

	resp.TLSActive = pg.tlsActive
	resp.TLSVersion = pg.tlsVersion
	resp.AuthMechanism = pg.authMechanism
	resp.ServerVersion = pg.serverParams["server_version"]

	switch act {
	case "ping_and_init":
		if _, err := pg.SimpleQueryGo(deadhandPgBootstrapDDLGo, 6000); err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.OK = true
		return resp
	case "upsert_state_batch":
		if _, err := pg.SimpleQueryGo(deadhandPgBootstrapDDLGo, 6000); err != nil {
			resp.Error = err.Error()
			return resp
		}
		flushLockKey := req.AdvisoryLockKey
		if flushLockKey == 0 {
			flushLockKey = 948271001
		}
		gotFlushLock := false
		for attempt := 0; attempt < 20; attempt++ {
			okL, lErr := pg.TryAdvisoryLockGo(flushLockKey)
			if lErr != nil {
				resp.Error = lErr.Error()
				return resp
			}
			if okL {
				gotFlushLock = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !gotFlushLock {
			resp.Error = "pg_state_flush_advisory_lock_busy"
			return resp
		}
		defer func() {
			_, _ = pg.ReleaseAdvisoryLockGo(flushLockKey)
		}()
		tsUTC := time.Now().UTC().Format(time.RFC3339)
		var sqlBatch strings.Builder
		sqlBatch.WriteString("BEGIN;\n")
		for _, sr := range req.StateRows {
			rk := strings.TrimSpace(sr.RowKey)
			pb := strings.TrimSpace(sr.PayloadB64)
			if !isSafePgRowKeyGo(rk) || !isSafeBase64PayloadGo(pb) {
				resp.Error = "pg_invalid_state_key_or_base64"
				return resp
			}
			sqlBatch.WriteString(fmt.Sprintf(
				"INSERT INTO deadhand_ha_state_store (row_key, payload_b64, updated_at) VALUES ('%s', '%s', '%s') "+
					"ON CONFLICT (row_key) DO UPDATE SET payload_b64 = EXCLUDED.payload_b64, updated_at = EXCLUDED.updated_at;\n",
				rk, pb, tsUTC,
			))
		}
		sqlBatch.WriteString("COMMIT;")
		if _, err := pg.SimpleQueryGo(sqlBatch.String(), 12000); err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.OK = true
		return resp
	case "load_all_state":
		if _, err := pg.SimpleQueryGo(deadhandPgBootstrapDDLGo, 6000); err != nil {
			resp.Error = err.Error()
			return resp
		}
		qr, err := pg.SimpleQueryGo("SELECT row_key, payload_b64 FROM deadhand_ha_state_store ORDER BY row_key ASC;", 12000)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		rowsOut := make([]PgStateRowWireGo, 0, len(qr.Rows))
		for _, rm := range qr.Rows {
			rk := strings.TrimSpace(fmt.Sprintf("%v", rm["row_key"]))
			pb := strings.TrimSpace(fmt.Sprintf("%v", rm["payload_b64"]))
			if rk != "" && rk != "<nil>" {
				rowsOut = append(rowsOut, PgStateRowWireGo{RowKey: rk, PayloadB64: pb})
			}
		}
		resp.StateRows = rowsOut
		resp.OK = true
		return resp
	case "query", "exec":
		if strings.TrimSpace(req.SQL) == "" {
			resp.Error = "pg_missing_sql"
			return resp
		}
		qr, err := pg.SimpleQueryGo(req.SQL, 10000)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.OK = true
		resp.QueryResult = qr
		return resp
	case "advisory_lock":
		ok, err := pg.TryAdvisoryLockGo(req.AdvisoryLockKey)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		if ok {
			slotKey := pgAdvisoryLockSlotKeyGo(req.DSN, req.AdvisoryLockKey)
			pgHeldLockMu.Lock()
			if prev, hasPrev := pgHeldLockConns[slotKey]; hasPrev && prev != nil {
				_ = prev.Close()
			}
			pgHeldLockConns[slotKey] = pg
			pgHeldLockMu.Unlock()
			keepSessionAlive = true
		}
		resp.OK = true
		resp.LockAcquired = ok
		return resp
	case "advisory_unlock":
		_, err := pg.ReleaseAdvisoryLockGo(req.AdvisoryLockKey)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.OK = true
		resp.LockAcquired = false
		return resp
	default:
		resp.Error = "pg_unknown_rpc_action"
		return resp
	}
}
