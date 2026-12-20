// DEADHAND Pure-Go Read-Only Enterprise Database (PostgreSQL v3 / MySQL-MariaDB v10)
// & Hypervisor (VMware ESXi/vCenter vim25 SOAP & Proxmox VE) Credentialed LSC Collector (ABI=1000, CGO=0)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type DbHypervisorLscReqGo struct {
	Target       string            `json:"target"`
	PlatformHint string            `json:"platform_hint,omitempty"` // "postgres", "mysql", "esxi", "vcenter", "proxmox"
	Username     string            `json:"username,omitempty"`
	Password     string            `json:"password,omitempty"`
	Database     string            `json:"database,omitempty"`
	ApiToken     string            `json:"api_token,omitempty"`
	VerifyTLS    bool              `json:"verify_tls"`
	ProxyURL     string            `json:"proxy_url,omitempty"`
	VHostIPMap   map[string]string `json:"vhost_ip_map,omitempty"`
	InScopeHosts []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope   []string          `json:"out_of_scope,omitempty"`
	TimeoutMs    int               `json:"timeout_ms,omitempty"`
}

type DbHypervisorCisFindingGo struct {
	RuleID      string  `json:"rule_id"`
	Title       string  `json:"title"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	CWE         string  `json:"cwe"`
	Evidence    string  `json:"evidence"`
	Remediation string  `json:"remediation"`
	QoD         int     `json:"qod"`
}

type DbHypervisorLscReportGo struct {
	ABI           int                        `json:"abi"`
	OK            bool                       `json:"ok"`
	AssetURI      string                     `json:"asset_uri"`
	Host          string                     `json:"host"`
	Port          int                        `json:"port"`
	Platform      string                     `json:"platform"`
	Vendor        string                     `json:"vendor,omitempty"`
	Product       string                     `json:"product,omitempty"`
	Version       string                     `json:"version,omitempty"`
	Build         string                     `json:"build,omitempty"`
	Settings      map[string]string          `json:"settings,omitempty"`
	InstalledApps []InstalledSoftwareItemGo  `json:"installed_apps,omitempty"`
	CisFindings   []DbHypervisorCisFindingGo `json:"cis_findings,omitempty"`
	Error         string                     `json:"error,omitempty"`
}

var rePgSemverGo = regexp.MustCompile(`(?i)PostgreSQL\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
var reMysqlSemverGo = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)`)

func parseDbHypervisorTargetGo(raw string, hint string) (string, string, int, bool, string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", "", 0, false, "", errors.New("empty_db_hypervisor_target")
	}
	plat := strings.ToLower(strings.TrimSpace(hint))
	useTLS := false
	sch := ""
	rest := t
	if idx := strings.Index(t, "://"); idx > 0 {
		sch = strings.ToLower(strings.TrimSpace(t[:idx]))
		rest = bracketBareIPv6AuthorityGo(t[idx+3:])
	}
	switch sch {
	case "postgres", "postgresql":
		plat = "postgres"
	case "postgress", "postgresqls", "postgres+tls", "postgresql+tls":
		plat = "postgres"
		useTLS = true
	case "mysql", "mariadb":
		plat = "mysql"
	case "esxi", "vcenter", "vsphere":
		if plat == "" {
			plat = sch
		}
		useTLS = true
	case "proxmox", "pve":
		plat = "proxmox"
		useTLS = true
	case "https":
		useTLS = true
	}
	u, err := url.Parse("https://" + rest)
	if err != nil || u == nil || u.Hostname() == "" {
		return "", "", 0, false, "", errors.New("invalid_db_hypervisor_target")
	}
	if plat == "postgres" {
		switch strings.ToLower(strings.TrimSpace(u.Query().Get("sslmode"))) {
		case "require", "verify-ca", "verify-full":
			useTLS = true
		}
	}
	hostClean := normalizeHostTokenGo(strings.Trim(u.Hostname(), "[]"))
	if hostClean == "" {
		return "", "", 0, false, "", errors.New("empty_db_hypervisor_host")
	}
	portNum := 0
	if u.Port() != "" {
		p, pErr := strconv.Atoi(u.Port())
		if pErr != nil || p < 1 || p > 65535 {
			return "", "", 0, false, "", errors.New("invalid_db_hypervisor_port")
		}
		portNum = p
	}
	if plat == "" {
		switch portNum {
		case 5432:
			plat = "postgres"
		case 3306:
			plat = "mysql"
		case 8006:
			plat = "proxmox"
			useTLS = true
		default:
			plat = "esxi"
			useTLS = true
		}
	}
	if portNum == 0 {
		switch plat {
		case "postgres":
			portNum = 5432
		case "mysql":
			portNum = 3306
		case "proxmox":
			portNum = 8006
			useTLS = true
		default:
			portNum = 443
			useTLS = true
		}
	}
	uriSch := plat
	if sch != "" {
		uriSch = sch
	}
	assetURI := uriSch + "://" + net.JoinHostPort(hostClean, strconv.Itoa(portNum))
	return plat, hostClean, portNum, useTLS, assetURI, nil
}

// --- PostgreSQL v3 Wire Protocol Read-Only LSC (Cleartext / MD5 / SCRAM-SHA-256) ---

func writePgMsgGo(conn net.Conn, msgType byte, body []byte) error {
	var hdr [5]byte
	if msgType == 0 {
		binary.BigEndian.PutUint32(hdr[0:4], uint32(4+len(body)))
		_, err := conn.Write(append(hdr[0:4], body...))
		return err
	}
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(4+len(body)))
	_, err := conn.Write(append(hdr[:], body...))
	return err
}

func readPgMsgGo(br *bufio.Reader, conn net.Conn, dur time.Duration) (byte, []byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(dur))
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, err
	}
	mLen := int(binary.BigEndian.Uint32(hdr[1:5]))
	if mLen < 4 || mLen > 1048576 {
		return 0, nil, errors.New("pgwire_invalid_frame_length")
	}
	body := make([]byte, mLen-4)
	if len(body) > 0 {
		if _, err := io.ReadFull(br, body); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], body, nil
}

func pgScramAuthenticateGo(conn net.Conn, br *bufio.Reader, password string, dur time.Duration) error {
	var nonceRaw [18]byte
	_, _ = io.ReadFull(rand.Reader, nonceRaw[:])
	cNonce := base64.StdEncoding.EncodeToString(nonceRaw[:])
	clientFirstBare := "n=,r=" + cNonce
	gs2AndFirst := "n,," + clientFirstBare

	var saslInit bytes.Buffer
	saslInit.WriteString("SCRAM-SHA-256\x00")
	var lenB [4]byte
	binary.BigEndian.PutUint32(lenB[:], uint32(len(gs2AndFirst)))
	saslInit.Write(lenB[:])
	saslInit.WriteString(gs2AndFirst)
	if err := writePgMsgGo(conn, 'p', saslInit.Bytes()); err != nil {
		return err
	}

	mType, mBody, rErr := readPgMsgGo(br, conn, dur)
	if rErr != nil || mType != 'R' || len(mBody) < 5 || binary.BigEndian.Uint32(mBody[0:4]) != 11 {
		return errors.New("pgwire_scram_challenge_expected")
	}
	srvFirst := string(mBody[4:])
	var rVal, sVal string
	iter := 4096
	for _, part := range strings.Split(srvFirst, ",") {
		if strings.HasPrefix(part, "r=") {
			rVal = part[2:]
		} else if strings.HasPrefix(part, "s=") {
			sVal = part[2:]
		} else if strings.HasPrefix(part, "i=") {
			if n, err := strconv.Atoi(part[2:]); err == nil && n >= 1 && n <= 600000 {
				iter = n
			}
		}
	}
	if !strings.HasPrefix(rVal, cNonce) || sVal == "" {
		return errors.New("pgwire_scram_nonce_mismatch")
	}
	saltBytes, sErr := base64.StdEncoding.DecodeString(sVal)
	if sErr != nil {
		return errors.New("pgwire_scram_salt_invalid")
	}
	saltedPw := pbkdf2HmacSha256Go([]byte(password), saltBytes, iter, 32)
	defer wipeBytesGo(saltedPw)

	macCk := hmac.New(sha256.New, saltedPw)
	_, _ = macCk.Write([]byte("Client Key"))
	clientKey := macCk.Sum(nil)
	defer wipeBytesGo(clientKey)
	storedKey := sha256.Sum256(clientKey)

	clientFinalNoProof := "c=biws,r=" + rVal
	authMsg := clientFirstBare + "," + srvFirst + "," + clientFinalNoProof
	macSig := hmac.New(sha256.New, storedKey[:])
	_, _ = macSig.Write([]byte(authMsg))
	clientSig := macSig.Sum(nil)

	proof := make([]byte, 32)
	for i := 0; i < 32; i++ {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	clientFinal := clientFinalNoProof + ",p=" + base64.StdEncoding.EncodeToString(proof)
	if err := writePgMsgGo(conn, 'p', []byte(clientFinal)); err != nil {
		return err
	}

	mType2, mBody2, rErr2 := readPgMsgGo(br, conn, dur)
	if rErr2 != nil || mType2 != 'R' || len(mBody2) < 4 {
		return errors.New("pgwire_scram_final_failed")
	}
	code2 := binary.BigEndian.Uint32(mBody2[0:4])
	if code2 == 12 {
		// AuthenticationSASLFinal -> verify server signature v=
		macSk := hmac.New(sha256.New, saltedPw)
		_, _ = macSk.Write([]byte("Server Key"))
		serverKey := macSk.Sum(nil)
		defer wipeBytesGo(serverKey)
		macSv := hmac.New(sha256.New, serverKey)
		_, _ = macSv.Write([]byte(authMsg))
		expV := "v=" + base64.StdEncoding.EncodeToString(macSv.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(string(mBody2[4:]))), []byte(expV)) != 1 {
			return errors.New("pgwire_scram_server_signature_mismatch")
		}
		mType3, mBody3, rErr3 := readPgMsgGo(br, conn, dur)
		if rErr3 != nil || mType3 != 'R' || len(mBody3) < 4 || binary.BigEndian.Uint32(mBody3[0:4]) != 0 {
			return errors.New("pgwire_scram_auth_ok_missing")
		}
		return nil
	}
	if code2 != 0 {
		return errors.New("pgwire_scram_rejected")
	}
	return nil
}

func collectPostgresLscGo(req DbHypervisorLscReqGo, hostClean string, portNum int, useTLS bool, assetURI string, dur time.Duration) DbHypervisorLscReportGo {
	rep := DbHypervisorLscReportGo{
		ABI: 1000, AssetURI: assetURI, Host: hostClean, Port: portNum,
		Platform: "postgres", Vendor: "postgresql", Product: "postgresql",
		Settings: make(map[string]string),
	}
	usr := strings.TrimSpace(req.Username)
	if usr == "" {
		usr = "postgres"
	}
	dbName := strings.TrimSpace(req.Database)
	if dbName == "" {
		dbName = "postgres"
	}
	rawConn, err := dialScopedCredentialedTcpGo(hostClean, portNum, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, dur)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	conn := rawConn
	defer func() { _ = conn.Close() }()

	if useTLS || req.VerifyTLS {
		// PostgreSQL SSLRequest: length=8, code=80877103 (0x04d2162f)
		var sslReq [8]byte
		binary.BigEndian.PutUint32(sslReq[0:4], 8)
		binary.BigEndian.PutUint32(sslReq[4:8], 80877103)
		_ = conn.SetDeadline(time.Now().Add(dur))
		if _, wErr := conn.Write(sslReq[:]); wErr != nil {
			rep.Error = wErr.Error()
			return rep
		}
		var sslReply [1]byte
		if _, rErr := io.ReadFull(conn, sslReply[:]); rErr != nil {
			rep.Error = "pg_lsc_sslrequest_failed"
			return rep
		}
		switch sslReply[0] {
		case 'S':
			tlsCfg := &tls.Config{
				ServerName:         hostClean,
				InsecureSkipVerify: !req.VerifyTLS,
				MinVersion:         tls.VersionTLS12,
			}
			tlsConn := tls.Client(conn, tlsCfg)
			_ = tlsConn.SetDeadline(time.Now().Add(dur))
			if hErr := tlsConn.Handshake(); hErr != nil {
				rep.Error = "pg_lsc_tls_handshake_failed: " + hErr.Error()
				return rep
			}
			conn = tlsConn
			rep.Settings["wire_tls"] = "true"
		case 'N':
			if useTLS || req.VerifyTLS {
				rep.Error = "pg_lsc_server_refused_tls"
				return rep
			}
		default:
			rep.Error = "pg_lsc_invalid_ssl_reply"
			return rep
		}
	}

	br := bufio.NewReaderSize(conn, 65536)

	if strings.ContainsRune(usr, 0) || strings.ContainsRune(dbName, 0) {
		rep.Error = "pgwire_null_byte_in_principal"
		return rep
	}
	var stBuf bytes.Buffer
	var protoB [4]byte
	binary.BigEndian.PutUint32(protoB[:], 196608) // v3.0
	stBuf.Write(protoB[:])
	stBuf.WriteString("user\x00" + usr + "\x00database\x00" + dbName + "\x00\x00")
	_ = conn.SetWriteDeadline(time.Now().Add(dur))
	if wErr := writePgMsgGo(conn, 0, stBuf.Bytes()); wErr != nil {
		rep.Error = wErr.Error()
		return rep
	}

	mType, mBody, rErr := readPgMsgGo(br, conn, dur)
	if rErr != nil || mType != 'R' || len(mBody) < 4 {
		rep.Error = "pgwire_auth_handshake_failed"
		return rep
	}
	authCode := binary.BigEndian.Uint32(mBody[0:4])
	switch authCode {
	case 0:
		// AuthenticationOk
	case 3:
		if rep.Settings["wire_tls"] != "true" && !isLoopbackHostOrIPGo(hostClean) {
			rep.Error = "pgwire_cleartext_auth_refused_without_tls"
			return rep
		}
		if strings.ContainsRune(req.Password, 0) {
			rep.Error = "pgwire_null_byte_in_password"
			return rep
		}
		if err := writePgMsgGo(conn, 'p', append([]byte(req.Password), 0)); err != nil {
			rep.Error = err.Error()
			return rep
		}
		mt, mb, re := readPgMsgGo(br, conn, dur)
		if re != nil || mt != 'R' || len(mb) < 4 || binary.BigEndian.Uint32(mb[0:4]) != 0 {
			rep.Error = "pgwire_cleartext_auth_rejected"
			return rep
		}
	case 5:
		if len(mBody) < 8 {
			rep.Error = "pgwire_md5_salt_missing"
			return rep
		}
		h1 := md5.Sum([]byte(req.Password + usr))
		h2 := md5.Sum(append([]byte(hex.EncodeToString(h1[:])), mBody[4:8]...))
		md5Tok := "md5" + hex.EncodeToString(h2[:]) + "\x00"
		if err := writePgMsgGo(conn, 'p', []byte(md5Tok)); err != nil {
			rep.Error = err.Error()
			return rep
		}
		mt, mb, re := readPgMsgGo(br, conn, dur)
		if re != nil || mt != 'R' || len(mb) < 4 || binary.BigEndian.Uint32(mb[0:4]) != 0 {
			rep.Error = "pgwire_md5_auth_rejected"
			return rep
		}
	case 10:
		if scErr := pgScramAuthenticateGo(conn, br, req.Password, dur); scErr != nil {
			rep.Error = scErr.Error()
			return rep
		}
	default:
		rep.Error = fmt.Sprintf("pgwire_unsupported_auth_%d", authCode)
		return rep
	}

	// Drain ParameterStatus ('S'), BackendKeyData ('K') until ReadyForQuery ('Z')
	for i := 0; i < 64; i++ {
		mt, mb, re := readPgMsgGo(br, conn, dur)
		if re != nil {
			rep.Error = re.Error()
			return rep
		}
		if mt == 'S' {
			parts := bytes.Split(mb, []byte{0})
			if len(parts) >= 2 {
				k := strings.TrimSpace(string(parts[0]))
				v := strings.TrimSpace(string(parts[1]))
				if k != "" {
					rep.Settings[k] = v
					if k == "server_version" && rep.Version == "" {
						rep.Version = strings.Fields(v)[0]
					}
				}
			}
		} else if mt == 'Z' {
			break
		}
	}

	// Read-only CIS configuration query
	const qSql = "SELECT name, setting FROM pg_settings WHERE name IN ('server_version','ssl','log_connections','log_disconnections','password_encryption');\x00"
	if err := writePgMsgGo(conn, 'Q', []byte(qSql)); err == nil {
		for i := 0; i < 64; i++ {
			mt, mb, re := readPgMsgGo(br, conn, dur)
			if re != nil || mt == 'Z' {
				break
			}
			if mt == 'D' && len(mb) >= 6 {
				colCnt := int(binary.BigEndian.Uint16(mb[0:2]))
				pos := 2
				var cols []string
				for c := 0; c < colCnt && pos+4 <= len(mb); c++ {
					cLen := int(int32(binary.BigEndian.Uint32(mb[pos : pos+4])))
					pos += 4
					if cLen >= 0 && pos+cLen <= len(mb) {
						cols = append(cols, string(mb[pos:pos+cLen]))
						pos += cLen
					}
				}
				if len(cols) >= 2 {
					rep.Settings[strings.TrimSpace(cols[0])] = strings.TrimSpace(cols[1])
				}
			}
		}
	}
	_ = writePgMsgGo(conn, 'X', nil)

	if sv := rep.Settings["server_version"]; sv != "" && rep.Version == "" {
		if m := rePgSemverGo.FindStringSubmatch("PostgreSQL " + sv); len(m) == 2 {
			rep.Version = m[1]
		} else {
			rep.Version = strings.Fields(sv)[0]
		}
	}
	if rep.Version != "" {
		rep.InstalledApps = append(rep.InstalledApps, InstalledSoftwareItemGo{
			DisplayName: "PostgreSQL Server", DisplayVersion: rep.Version,
			Publisher: "PostgreSQL Global Development Group", Source: "pgwire_lsc",
		})
	}
	if strings.EqualFold(rep.Settings["ssl"], "off") {
		rep.CisFindings = append(rep.CisFindings, DbHypervisorCisFindingGo{
			RuleID: "CIS-PGSQL-SSL-OFF", Title: "[CONFIRMED] PostgreSQL Transport Encryption Disabled (ssl=off)",
			Severity: "Medium", CVSS: 6.5, CWE: "CWE-319",
			Evidence: "pg_settings ssl=off on " + assetURI,
			Remediation: "postgresql.conf faylida `ssl = on` hamda X.509 sertifikatlarini yoqing.", QoD: 98,
		})
	}
	if strings.EqualFold(rep.Settings["password_encryption"], "md5") {
		rep.CisFindings = append(rep.CisFindings, DbHypervisorCisFindingGo{
			RuleID: "CIS-PGSQL-MD5-HASH", Title: "[CONFIRMED] PostgreSQL Legacy MD5 Password Hashing Enabled",
			Severity: "Medium", CVSS: 5.9, CWE: "CWE-328",
			Evidence: "pg_settings password_encryption=md5 on " + assetURI,
			Remediation: "postgresql.conf va pg_hba.conf ichida `password_encryption = 'scram-sha-256'` ga o'tkazing.", QoD: 98,
		})
	}
	if strings.EqualFold(rep.Settings["log_connections"], "off") {
		rep.CisFindings = append(rep.CisFindings, DbHypervisorCisFindingGo{
			RuleID: "CIS-PGSQL-LOG-CONN-OFF", Title: "[CONFIRMED] PostgreSQL Connection Audit Logging Disabled (CIS 3.1.20)",
			Severity: "Low", CVSS: 3.7, CWE: "CWE-778",
			Evidence: "pg_settings log_connections=off on " + assetURI,
			Remediation: "postgresql.conf ichida `log_connections = on` va `log_disconnections = on` o'rnating.", QoD: 98,
		})
	}
	rep.OK = true
	return rep
}

// --- MySQL / MariaDB v10 Wire Protocol Read-Only LSC ---

func readMysqlPktGo(br *bufio.Reader, conn net.Conn, dur time.Duration) (byte, []byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(dur))
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, err
	}
	ln := int(hdr[0]) | (int(hdr[1]) << 8) | (int(hdr[2]) << 16)
	if ln < 1 || ln > 1048576 {
		return 0, nil, errors.New("mysql_invalid_packet_length")
	}
	body := make([]byte, ln)
	if _, err := io.ReadFull(br, body); err != nil {
		return 0, nil, err
	}
	return hdr[3], body, nil
}

func writeMysqlPktGo(conn net.Conn, seq byte, body []byte) error {
	ln := len(body)
	pkt := make([]byte, 4+ln)
	pkt[0] = byte(ln & 0xff)
	pkt[1] = byte((ln >> 8) & 0xff)
	pkt[2] = byte((ln >> 16) & 0xff)
	pkt[3] = seq
	copy(pkt[4:], body)
	_, err := conn.Write(pkt)
	return err
}

func mysqlNativePasswordTokenGo(password string, scramble20 []byte) []byte {
	if password == "" || len(scramble20) < 20 {
		return nil
	}
	s1 := sha1.Sum([]byte(password))
	s2 := sha1.Sum(s1[:])
	h := sha1.New()
	_, _ = h.Write(scramble20[:20])
	_, _ = h.Write(s2[:])
	chal := h.Sum(nil)
	out := make([]byte, 20)
	for i := 0; i < 20; i++ {
		out[i] = s1[i] ^ chal[i]
	}
	wipeBytesGo(s1[:])
	wipeBytesGo(s2[:])
	return out
}

func collectMysqlLscGo(req DbHypervisorLscReqGo, hostClean string, portNum int, assetURI string, dur time.Duration) DbHypervisorLscReportGo {
	rep := DbHypervisorLscReportGo{
		ABI: 1000, AssetURI: assetURI, Host: hostClean, Port: portNum,
		Platform: "mysql", Vendor: "oracle", Product: "mysql",
		Settings: make(map[string]string),
	}
	conn, err := dialScopedCredentialedTcpGo(hostClean, portNum, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, dur)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 65536)

	_, greet, gErr := readMysqlPktGo(br, conn, dur)
	if gErr != nil || len(greet) < 32 || greet[0] != 0x0a {
		rep.Error = "mysql_invalid_v10_greeting"
		return rep
	}
	vEnd := bytes.IndexByte(greet[1:], 0)
	if vEnd <= 0 {
		rep.Error = "mysql_malformed_version_banner"
		return rep
	}
	rawVer := string(greet[1 : 1+vEnd])
	if strings.Contains(strings.ToLower(rawVer), "mariadb") {
		rep.Vendor = "mariadb"
		rep.Product = "mariadb"
	}
	if m := reMysqlSemverGo.FindStringSubmatch(rawVer); len(m) == 2 {
		rep.Version = m[1]
	} else {
		rep.Version = rawVer
	}
	// Extract 8-byte auth-plugin-data-part-1 + 12-byte auth-plugin-data-part-2
	pos := 1 + vEnd + 1 + 4 // after thread_id (4)
	var scramble []byte
	if pos+8+1+2+1+2+2+1+10+12 <= len(greet) {
		scramble = append(scramble, greet[pos:pos+8]...)
		pos2 := pos + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10
		scramble = append(scramble, greet[pos2:pos2+12]...)
	}

	usr := strings.TrimSpace(req.Username)
	if usr == "" {
		usr = "root"
	}
	authTok := mysqlNativePasswordTokenGo(req.Password, scramble)
	var hs bytes.Buffer
	// CLIENT_PROTOCOL_41 (0x0200) | CLIENT_SECURE_CONNECTION (0x8000) | CLIENT_PLUGIN_AUTH (0x00080000)
	var capFlags [32]byte
	binary.LittleEndian.PutUint32(capFlags[0:4], 0x00088200)
	binary.LittleEndian.PutUint32(capFlags[4:8], 16777216)
	capFlags[8] = 0x21 // utf8_general_ci
	hs.Write(capFlags[:])
	hs.WriteString(usr + "\x00")
	hs.WriteByte(byte(len(authTok)))
	hs.Write(authTok)
	hs.WriteString("mysql_native_password\x00")

	_ = conn.SetWriteDeadline(time.Now().Add(dur))
	if wErr := writeMysqlPktGo(conn, 1, hs.Bytes()); wErr != nil {
		rep.Error = wErr.Error()
		return rep
	}
	_, authResp, aErr := readMysqlPktGo(br, conn, dur)
	if aErr != nil || len(authResp) == 0 || authResp[0] != 0x00 {
		rep.Error = "mysql_auth_rejected"
		return rep
	}

	// COM_QUERY (0x03): Read-only posture variables
	qPkt := append([]byte{0x03}, []byte("SELECT @@version, @@local_infile, @@have_ssl")...)
	if writeMysqlPktGo(conn, 0, qPkt) == nil {
		// Read column count + 3 column defs + EOF + 1 text row
		_, colPkt, e1 := readMysqlPktGo(br, conn, dur)
		if e1 == nil && len(colPkt) == 1 && colPkt[0] == 3 {
			for k := 0; k < 4; k++ {
				_, _, _ = readMysqlPktGo(br, conn, dur)
			}
			_, rowPkt, eRow := readMysqlPktGo(br, conn, dur)
			if eRow == nil && len(rowPkt) > 0 && rowPkt[0] != 0xff && rowPkt[0] != 0xfe {
				var vals []string
				rOff := 0
				for rOff < len(rowPkt) && len(vals) < 3 {
					lByte := rowPkt[rOff]
					rOff++
					if lByte == 0xfb {
						vals = append(vals, "")
						continue
					}
					vLen := int(lByte)
					if lByte == 0xfc {
						if rOff+2 > len(rowPkt) {
							break
						}
						vLen = int(rowPkt[rOff]) | int(rowPkt[rOff+1])<<8
						rOff += 2
					} else if lByte == 0xfd {
						if rOff+3 > len(rowPkt) {
							break
						}
						vLen = int(rowPkt[rOff]) | int(rowPkt[rOff+1])<<8 | int(rowPkt[rOff+2])<<16
						rOff += 3
					} else if lByte == 0xfe {
						if rOff+8 > len(rowPkt) {
							break
						}
						u64 := binary.LittleEndian.Uint64(rowPkt[rOff : rOff+8])
						if u64 > uint64(len(rowPkt)) {
							break
						}
						vLen = int(u64)
						rOff += 8
					}
					if vLen >= 0 && rOff+vLen <= len(rowPkt) {
						vals = append(vals, string(rowPkt[rOff:rOff+vLen]))
						rOff += vLen
					} else {
						break
					}
				}
				if len(vals) >= 3 {
					rep.Settings["version"] = vals[0]
					rep.Settings["local_infile"] = vals[1]
					rep.Settings["have_ssl"] = vals[2]
				}
			}
		}
	}
	_ = writeMysqlPktGo(conn, 0, []byte{0x01}) // COM_QUIT

	dispProd := "MySQL Server"
	pub := "Oracle Corporation"
	if rep.Product == "mariadb" {
		dispProd = "MariaDB Server"
		pub = "MariaDB Foundation"
	}
	if rep.Version != "" {
		rep.InstalledApps = append(rep.InstalledApps, InstalledSoftwareItemGo{
			DisplayName: dispProd, DisplayVersion: rep.Version, Publisher: pub, Source: "mysql_lsc",
		})
	}
	if li := strings.ToLower(rep.Settings["local_infile"]); li == "1" || li == "on" {
		rep.CisFindings = append(rep.CisFindings, DbHypervisorCisFindingGo{
			RuleID: "CIS-MYSQL-LOCAL-INFILE", Title: "[CONFIRMED] MySQL Arbitrary Client File Read Enabled (local_infile=ON)",
			Severity: "Medium", CVSS: 6.5, CWE: "CWE-73",
			Evidence: "SELECT @@local_infile -> " + rep.Settings["local_infile"] + " on " + assetURI,
			Remediation: "my.cnf [mysqld] bo'limida `local_infile = 0` o'rnating.", QoD: 98,
		})
	}
	rep.OK = true
	return rep
}

// --- VMware ESXi / vCenter vim25 SOAP & Proxmox VE Read-Only Hypervisor LSC ---

const vmwareVim25RetrieveEnvelopeGo = `<?xml version="1.0" encoding="UTF-8"?>` +
	`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:vim25">` +
	`<soapenv:Header/><soapenv:Body>` +
	`<urn:RetrieveServiceContent><urn:_this type="ServiceInstance">ServiceInstance</urn:_this></urn:RetrieveServiceContent>` +
	`</soapenv:Body></soapenv:Envelope>`

func collectHypervisorHttpLscGo(req DbHypervisorLscReqGo, plat string, hostClean string, portNum int, useTLS bool, assetURI string) DbHypervisorLscReportGo {
	rep := DbHypervisorLscReportGo{
		ABI: 1000, AssetURI: assetURI, Host: hostClean, Port: portNum, Platform: plat,
		Settings: make(map[string]string),
	}
	sch := "https"
	if !useTLS {
		sch = "http"
	}
	originURL := sch + "://" + net.JoinHostPort(hostClean, strconv.Itoa(portNum))
	cli, tr, cErr := buildScopedCollectorHttpClientGo(
		originURL, hostClean, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, req.VerifyTLS, req.TimeoutMs,
	)
	if cErr != nil {
		rep.Error = cErr.Error()
		return rep
	}
	defer tr.CloseIdleConnections()

	if plat == "proxmox" {
		hReq, rErr := http.NewRequest(http.MethodGet, originURL+"/api2/json/version", nil)
		if rErr != nil {
			rep.Error = rErr.Error()
			return rep
		}
		if tok := strings.TrimSpace(req.ApiToken); tok != "" {
			if strings.HasPrefix(strings.ToUpper(tok), "PVEAPITOKEN=") {
				hReq.Header.Set("Authorization", tok)
			} else {
				hReq.Header.Set("Authorization", "PVEAPIToken="+tok)
			}
		}
		resp, dErr := cli.Do(hReq)
		if dErr != nil {
			rep.Error = dErr.Error()
			return rep
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
		if resp.StatusCode != http.StatusOK {
			rep.Error = fmt.Sprintf("proxmox_http_%d", resp.StatusCode)
			return rep
		}
		var doc struct {
			Data struct {
				Version string `json:"version"`
				Release string `json:"release"`
				RepoID  string `json:"repoid"`
			} `json:"data"`
		}
		if json.Unmarshal(b, &doc) != nil || strings.TrimSpace(doc.Data.Version) == "" {
			rep.Error = "proxmox_invalid_version_json"
			return rep
		}
		rep.Vendor = "proxmox"
		rep.Product = "virtual_environment"
		rep.Version = strings.TrimSpace(doc.Data.Version)
		rep.Build = strings.TrimSpace(doc.Data.RepoID)
		rep.InstalledApps = append(rep.InstalledApps, InstalledSoftwareItemGo{
			DisplayName: "Proxmox Virtual Environment", DisplayVersion: rep.Version,
			Publisher: "Proxmox Server Solutions GmbH", Source: "proxmox_api_lsc",
		})
		rep.OK = true
		return rep
	}

	// VMware ESXi / vCenter SOAP /sdk
	hReq, rErr := http.NewRequest(http.MethodPost, originURL+"/sdk", strings.NewReader(vmwareVim25RetrieveEnvelopeGo))
	if rErr != nil {
		rep.Error = rErr.Error()
		return rep
	}
	hReq.Header.Set("Content-Type", "text/xml; charset=utf-8")
	hReq.Header.Set("SOAPAction", `"urn:vim25/7.0"`)
	resp, dErr := cli.Do(hReq)
	if dErr != nil {
		rep.Error = dErr.Error()
		return rep
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
	xmlStr := string(b)
	verS := extractXmlTagTextGo(xmlStr, "version")
	bldS := extractXmlTagTextGo(xmlStr, "build")
	apiType := extractXmlTagTextGo(xmlStr, "apiType")
	fullName := extractXmlTagTextGo(xmlStr, "fullName")
	if verS == "" {
		rep.Error = "vmware_vim25_about_not_found"
		return rep
	}
	rep.Vendor = "vmware"
	dispName := "VMware ESXi"
	rep.Product = "esxi"
	if strings.EqualFold(apiType, "VirtualCenter") || strings.Contains(strings.ToLower(fullName), "vcenter") || plat == "vcenter" {
		dispName = "VMware vCenter Server"
		rep.Product = "vcenter_server"
		rep.Platform = "vcenter"
	}
	rep.Version = verS
	rep.Build = bldS
	verWithBuild := verS
	if bldS != "" {
		verWithBuild = verS + "." + bldS
	}
	rep.Settings["full_name"] = fullName
	rep.Settings["api_type"] = apiType
	rep.InstalledApps = append(rep.InstalledApps, InstalledSoftwareItemGo{
		DisplayName: dispName, DisplayVersion: verWithBuild,
		Publisher: "VMware", Source: "vmware_vim25_lsc",
	})
	rep.OK = true
	return rep
}

func CollectDbHypervisorLscGo(req DbHypervisorLscReqGo) DbHypervisorLscReportGo {
	plat, hostClean, portNum, useTLS, assetURI, err := parseDbHypervisorTargetGo(req.Target, req.PlatformHint)
	if err != nil {
		return DbHypervisorLscReportGo{ABI: 1000, Error: err.Error()}
	}
	tMs := req.TimeoutMs
	if tMs < 500 || tMs > 25000 {
		tMs = 5000
	}
	dur := time.Duration(tMs) * time.Millisecond
	switch plat {
	case "postgres":
		return collectPostgresLscGo(req, hostClean, portNum, useTLS, assetURI, dur)
	case "mysql":
		return collectMysqlLscGo(req, hostClean, portNum, assetURI, dur)
	default:
		return collectHypervisorHttpLscGo(req, plat, hostClean, portNum, useTLS, assetURI)
	}
}

func CollectDbHypervisorLscFromBytesGo(raw []byte) (DbHypervisorLscReportGo, error) {
	var req DbHypervisorLscReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return DbHypervisorLscReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectDbHypervisorLscGo(req), nil
}

func CollectDbHypervisorLscFromFileGo(path string) (DbHypervisorLscReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return DbHypervisorLscReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectDbHypervisorLscFromBytesGo(raw)
}
