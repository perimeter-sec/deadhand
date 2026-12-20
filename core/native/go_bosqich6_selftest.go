// DEADHAND Bosqich 6 Native Go Wire Self-Tests (#62 & #63):
// #62: Pure-Go PostgreSQL v3 Wire Driver (SSLRequest -> TLS 1.3 + RFC 5802 SCRAM-SHA-256 + pg_try_advisory_lock)
// #63: Business-Hour Blackout Window Checkpoint Scheduler, mTLS Zone CIDR Sharding & Four-Eyes Asset-Tag RBAC
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

func buildEphemeralPgTlsCertGo() (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20261000),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	pemCert := "-----BEGIN CERTIFICATE-----\n" + base64.StdEncoding.EncodeToString(der) + "\n-----END CERTIFICATE-----\n"
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, pemCert, nil
}

func pgWriteBackendFrameGo(w io.Writer, msgType byte, payload []byte) error {
	hdr := make([]byte, 5)
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)+4))
	buf := append(hdr, payload...)
	_, err := w.Write(buf)
	return err
}

func pgBuildErrorPayloadGo(code, msg string) []byte {
	var b bytes.Buffer
	b.WriteByte('S')
	b.WriteString("FATAL\x00")
	b.WriteByte('C')
	b.WriteString(code + "\x00")
	b.WriteByte('M')
	b.WriteString(msg + "\x00")
	b.WriteByte(0)
	return b.Bytes()
}

func pgSendSingleRowTextResultGo(w io.Writer, colName, valStr, cmdTag string) error {
	var td bytes.Buffer
	var c2 [2]byte
	binary.BigEndian.PutUint16(c2[:], 1)
	td.Write(c2[:])
	td.WriteString(colName)
	td.WriteByte(0)
	td.Write(make([]byte, 18)) // tableOID(4)+attrNum(2)+typeOID(4)+typeLen(2)+typeMod(4)+format(2)
	if err := pgWriteBackendFrameGo(w, 'T', td.Bytes()); err != nil {
		return err
	}
	var dr bytes.Buffer
	dr.Write(c2[:])
	var l4 [4]byte
	binary.BigEndian.PutUint32(l4[:], uint32(len(valStr)))
	dr.Write(l4[:])
	dr.WriteString(valStr)
	if err := pgWriteBackendFrameGo(w, 'D', dr.Bytes()); err != nil {
		return err
	}
	if err := pgWriteBackendFrameGo(w, 'C', append([]byte(cmdTag), 0)); err != nil {
		return err
	}
	return pgWriteBackendFrameGo(w, 'Z', []byte{'I'})
}

func runPureGoPostgresV3ScramTls13AndAdvisoryLockWireCheckGo() (bool, string) {
	tlsCert, caPem, err := buildEphemeralPgTlsCertGo()
	if err != nil {
		return false, "cert_gen_failed: " + err.Error()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, "pg_listen_failed: " + err.Error()
	}
	defer ln.Close()

	const expUser = "deadhand_ha"
	const expPass = "Sp3ctr3_HA_Scram#2026!"
	scramSalt := []byte("0123456789abcdef")
	const scramIters = 4096

	var lockMu sync.Mutex
	advisoryLocks := make(map[string]bool)
	kvStore := make(map[string]string)
	stateStore := make(map[string]string)

	serveConn := func(raw net.Conn) {
		heldByConn := make(map[string]bool)
		defer func() {
			lockMu.Lock()
			for k := range heldByConn {
				delete(advisoryLocks, k)
			}
			lockMu.Unlock()
			_ = raw.Close()
		}()
		_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
		br := bufio.NewReader(raw)

		var len4 [4]byte
		if _, err := io.ReadFull(br, len4[:]); err != nil {
			return
		}
		firstLen := int(binary.BigEndian.Uint32(len4[:]))
		if firstLen < 8 || firstLen > 65536 {
			return
		}
		firstBody := make([]byte, firstLen-4)
		if _, err := io.ReadFull(br, firstBody); err != nil {
			return
		}
		conn := raw
		if binary.BigEndian.Uint32(firstBody[:4]) == pgSSLRequestCode {
			if _, err := conn.Write([]byte{'S'}); err != nil {
				return
			}
			tSrv := tls.Server(conn, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{tlsCert},
			})
			if err := tSrv.Handshake(); err != nil {
				return
			}
			conn = tSrv
			br = bufio.NewReader(conn)
			if _, err := io.ReadFull(br, len4[:]); err != nil {
				return
			}
			stLen := int(binary.BigEndian.Uint32(len4[:]))
			if stLen < 8 || stLen > 65536 {
				return
			}
			firstBody = make([]byte, stLen-4)
			if _, err := io.ReadFull(br, firstBody); err != nil {
				return
			}
		}
		if binary.BigEndian.Uint32(firstBody[:4]) != pgProtocolVersion30 {
			return
		}
		if !bytes.Contains(firstBody[4:], []byte("user\x00"+expUser+"\x00")) {
			_ = pgWriteBackendFrameGo(conn, 'E', pgBuildErrorPayloadGo("28P01", "unknown_user"))
			return
		}

		// Send AuthenticationSASL (code 10) offering SCRAM-SHA-256
		var saslList bytes.Buffer
		var code4 [4]byte
		binary.BigEndian.PutUint32(code4[:], 10)
		saslList.Write(code4[:])
		saslList.WriteString("SCRAM-SHA-256\x00\x00")
		if err := pgWriteBackendFrameGo(conn, 'R', saslList.Bytes()); err != nil {
			return
		}

		// Read SASLInitialResponse ('p')
		mType, err := br.ReadByte()
		if err != nil || mType != 'p' {
			return
		}
		if _, err := io.ReadFull(br, len4[:]); err != nil {
			return
		}
		pLen := int(binary.BigEndian.Uint32(len4[:])) - 4
		pBuf := make([]byte, pLen)
		if _, err := io.ReadFull(br, pBuf); err != nil {
			return
		}
		mechEnd := bytes.IndexByte(pBuf, 0)
		if mechEnd < 0 || mechEnd+5 > len(pBuf) {
			return
		}
		clientFirstMsg := string(pBuf[mechEnd+5:])
		if !strings.HasPrefix(clientFirstMsg, "n,,") {
			return
		}
		clientFirstBare := clientFirstMsg[3:]
		cAttrs := parseScramAttrsGo(clientFirstBare)
		cNonce := cAttrs["r"]
		sNonce := cNonce + "SrvPGv3Nonce99"
		serverFirst := fmt.Sprintf("r=%s,s=%s,i=%d", sNonce, base64.StdEncoding.EncodeToString(scramSalt), scramIters)

		var saslCont bytes.Buffer
		binary.BigEndian.PutUint32(code4[:], 11)
		saslCont.Write(code4[:])
		saslCont.WriteString(serverFirst)
		if err := pgWriteBackendFrameGo(conn, 'R', saslCont.Bytes()); err != nil {
			return
		}

		// Read SASLResponse ('p')
		mType2, err := br.ReadByte()
		if err != nil || mType2 != 'p' {
			return
		}
		if _, err := io.ReadFull(br, len4[:]); err != nil {
			return
		}
		p2Len := int(binary.BigEndian.Uint32(len4[:])) - 4
		p2Buf := make([]byte, p2Len)
		if _, err := io.ReadFull(br, p2Buf); err != nil {
			return
		}
		clientFinal := string(p2Buf)
		pIdx := strings.LastIndex(clientFinal, ",p=")
		if pIdx < 0 {
			return
		}
		clientFinalNoProof := clientFinal[:pIdx]
		gotProof, err := base64.StdEncoding.DecodeString(clientFinal[pIdx+3:])
		if err != nil || len(gotProof) != 32 {
			return
		}

		salted := pbkdf2HmacSha256Go([]byte(expPass), scramSalt, scramIters, 32)
		mc := hmac.New(sha256.New, salted)
		_, _ = mc.Write([]byte("Client Key"))
		cKey := mc.Sum(nil)
		stored := sha256.Sum256(cKey)
		authMsg := clientFirstBare + "," + serverFirst + "," + clientFinalNoProof
		ms := hmac.New(sha256.New, stored[:])
		_, _ = ms.Write([]byte(authMsg))
		cSig := ms.Sum(nil)

		recoveredKey := make([]byte, 32)
		for i := 0; i < 32; i++ {
			recoveredKey[i] = gotProof[i] ^ cSig[i]
		}
		recoveredStored := sha256.Sum256(recoveredKey)
		if subtle.ConstantTimeCompare(recoveredStored[:], stored[:]) != 1 {
			_ = pgWriteBackendFrameGo(conn, 'E', pgBuildErrorPayloadGo("28P01", "scram_password_authentication_failed"))
			return
		}

		msrv := hmac.New(sha256.New, salted)
		_, _ = msrv.Write([]byte("Server Key"))
		sKey := msrv.Sum(nil)
		mss := hmac.New(sha256.New, sKey)
		_, _ = mss.Write([]byte(authMsg))
		sSig := mss.Sum(nil)

		var saslFin bytes.Buffer
		binary.BigEndian.PutUint32(code4[:], 12)
		saslFin.Write(code4[:])
		saslFin.WriteString("v=" + base64.StdEncoding.EncodeToString(sSig))
		_ = pgWriteBackendFrameGo(conn, 'R', saslFin.Bytes())

		binary.BigEndian.PutUint32(code4[:], 0)
		_ = pgWriteBackendFrameGo(conn, 'R', code4[:])
		_ = pgWriteBackendFrameGo(conn, 'S', []byte("server_version\x0016.4 (DEADHAND-HA-Mock)\x00"))
		_ = pgWriteBackendFrameGo(conn, 'Z', []byte{'I'})

		for {
			qm, qErr := br.ReadByte()
			if qErr != nil || qm == 'X' {
				return
			}
			if _, err := io.ReadFull(br, len4[:]); err != nil {
				return
			}
			ql := int(binary.BigEndian.Uint32(len4[:])) - 4
			qb := make([]byte, ql)
			if _, err := io.ReadFull(br, qb); err != nil {
				return
			}
			if qm != 'Q' {
				continue
			}
			sqlStr := strings.TrimSpace(string(bytes.TrimRight(qb, "\x00")))
			sqlLow := strings.ToLower(sqlStr)
			switch {
			case strings.HasPrefix(sqlLow, "select pg_try_advisory_lock("):
				lockMu.Lock()
				already := advisoryLocks["1000"]
				val := "t"
				if already {
					val = "f"
				} else {
					advisoryLocks["1000"] = true
					heldByConn["1000"] = true
				}
				lockMu.Unlock()
				_ = pgSendSingleRowTextResultGo(conn, "locked", val, "SELECT 1")
			case strings.HasPrefix(sqlLow, "select pg_advisory_unlock("):
				lockMu.Lock()
				delete(advisoryLocks, "1000")
				delete(heldByConn, "1000")
				lockMu.Unlock()
				_ = pgSendSingleRowTextResultGo(conn, "unlocked", "t", "SELECT 1")
			case strings.HasPrefix(sqlLow, "begin;"):
				for _, lnSql := range strings.Split(sqlStr, "\n") {
					lnTrim := strings.TrimSpace(lnSql)
					if strings.HasPrefix(strings.ToLower(lnTrim), "insert into deadhand_ha_state_store") {
						qParts := strings.Split(lnTrim, "'")
						if len(qParts) >= 5 {
							lockMu.Lock()
							stateStore[qParts[1]] = qParts[3]
							lockMu.Unlock()
						}
					}
				}
				_ = pgWriteBackendFrameGo(conn, 'C', []byte("COMMIT\x00"))
				_ = pgWriteBackendFrameGo(conn, 'Z', []byte{'I'})
			case strings.HasPrefix(sqlLow, "select row_key, payload_b64 from deadhand_ha_state_store"):
				var td bytes.Buffer
				var c2 [2]byte
				binary.BigEndian.PutUint16(c2[:], 2)
				td.Write(c2[:])
				for _, cn := range []string{"row_key", "payload_b64"} {
					td.WriteString(cn)
					td.WriteByte(0)
					td.Write(make([]byte, 18))
				}
				_ = pgWriteBackendFrameGo(conn, 'T', td.Bytes())
				lockMu.Lock()
				for rk, pb := range stateStore {
					var dr bytes.Buffer
					dr.Write(c2[:])
					var l4 [4]byte
					binary.BigEndian.PutUint32(l4[:], uint32(len(rk)))
					dr.Write(l4[:])
					dr.WriteString(rk)
					binary.BigEndian.PutUint32(l4[:], uint32(len(pb)))
					dr.Write(l4[:])
					dr.WriteString(pb)
					_ = pgWriteBackendFrameGo(conn, 'D', dr.Bytes())
				}
				lockMu.Unlock()
				_ = pgWriteBackendFrameGo(conn, 'C', []byte("SELECT\x00"))
				_ = pgWriteBackendFrameGo(conn, 'Z', []byte{'I'})
			case strings.HasPrefix(sqlLow, "create table"):
				_ = pgWriteBackendFrameGo(conn, 'C', []byte("CREATE TABLE\x00"))
				_ = pgWriteBackendFrameGo(conn, 'Z', []byte{'I'})
			case strings.HasPrefix(sqlLow, "insert into"):
				lockMu.Lock()
				kvStore["p1"] = "FullSpectrumSieve"
				lockMu.Unlock()
				_ = pgWriteBackendFrameGo(conn, 'C', []byte("INSERT 0 1\x00"))
				_ = pgWriteBackendFrameGo(conn, 'Z', []byte{'I'})
			case strings.HasPrefix(sqlLow, "select project_name"):
				lockMu.Lock()
				v := kvStore["p1"]
				lockMu.Unlock()
				_ = pgSendSingleRowTextResultGo(conn, "project_name", v, "SELECT 1")
			default:
				_ = pgSendSingleRowTextResultGo(conn, "ok", "1", "SELECT 1")
			}
		}
	}

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go serveConn(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	goodDSN := fmt.Sprintf("postgresql://%s:%s@127.0.0.1:%d/deadhand_ha?sslmode=verify-full", expUser, urlQuotePgPwGo(expPass), port)

	pingResp := RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:    "ping_and_init",
		DSN:       goodDSN,
		RootCAPEM: caPem,
	})
	if !pingResp.OK || !pingResp.TLSActive || pingResp.TLSVersion != "TLSv1.3" || pingResp.AuthMechanism != "SCRAM-SHA-256" {
		return false, fmt.Sprintf("pg_ping_failed: %+v", pingResp)
	}

	lk1 := RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:          "advisory_lock",
		DSN:             goodDSN,
		RootCAPEM:       caPem,
		AdvisoryLockKey: 1000,
	})
	if !lk1.OK || !lk1.LockAcquired {
		return false, fmt.Sprintf("pg_advisory_lock_1_failed: %+v", lk1)
	}
	lk2 := RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:          "advisory_lock",
		DSN:             goodDSN,
		RootCAPEM:       caPem,
		AdvisoryLockKey: 1000,
	})
	if !lk2.OK || lk2.LockAcquired {
		return false, "pg_advisory_lock_allowed_double_writer"
	}
	_ = RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:          "advisory_unlock",
		DSN:             goodDSN,
		RootCAPEM:       caPem,
		AdvisoryLockKey: 1000,
	})

	ins := RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:    "exec",
		DSN:       goodDSN,
		RootCAPEM: caPem,
		SQL:       "INSERT INTO deadhand_ha_kv_bundles VALUES (1, 'FullSpectrumSieve', '127.0.0.1', 'READY', '{}', '2026-12-18');",
	})
	if !ins.OK {
		return false, "pg_insert_failed: " + ins.Error
	}
	sel := RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:    "query",
		DSN:       goodDSN,
		RootCAPEM: caPem,
		SQL:       "SELECT project_name FROM deadhand_ha_kv_bundles WHERE project_id = 1;",
	})
	if !sel.OK || sel.QueryResult == nil || len(sel.QueryResult.Rows) != 1 || sel.QueryResult.Rows[0]["project_name"] != "FullSpectrumSieve" {
		return false, fmt.Sprintf("pg_select_mismatch: %+v", sel)
	}

	b64Payload := base64.StdEncoding.EncodeToString([]byte(`[{"id":1,"name":"HA_Persisted"}]`))
	upBatch := RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:    "upsert_state_batch",
		DSN:       goodDSN,
		RootCAPEM: caPem,
		StateRows: []PgStateRowWireGo{{RowKey: "table:projects", PayloadB64: b64Payload}},
	})
	if !upBatch.OK {
		return false, "pg_upsert_state_batch_failed:" + upBatch.Error
	}
	ldBatch := RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:    "load_all_state",
		DSN:       goodDSN,
		RootCAPEM: caPem,
	})
	if !ldBatch.OK || len(ldBatch.StateRows) != 1 || ldBatch.StateRows[0].PayloadB64 != b64Payload {
		return false, fmt.Sprintf("pg_load_all_state_mismatch: %+v", ldBatch)
	}

	// Wrong password MUST fail closed via SCRAM-SHA-256 proof rejection
	badPwDSN := fmt.Sprintf("postgresql://%s:WrongPassword123@127.0.0.1:%d/deadhand_ha?sslmode=verify-full", expUser, port)
	badResp := RunPostgresWireRpcGo(PostgresWireRpcReqGo{Action: "ping_and_init", DSN: badPwDSN, RootCAPEM: caPem})
	if badResp.OK {
		return false, "pg_scram_accepted_wrong_password"
	}

	// Unreachable host MUST fail closed immediately
	deadResp := RunPostgresWireRpcGo(PostgresWireRpcReqGo{
		Action:           "ping_and_init",
		DSN:              "postgresql://u:p@127.0.0.1:1/deadhand_ha?sslmode=require",
		ConnectTimeoutMs: 400,
	})
	if deadResp.OK {
		return false, "pg_unreachable_did_not_fail_closed"
	}
	return true, "PGv3_TLS13+SCRAM_SHA256_MutualAuth+AdvisoryLock+FailClosed OK"
}

func urlQuotePgPwGo(s string) string {
	r := strings.NewReplacer("#", "%23", "!", "%21", "@", "%40", ":", "%3A", "/", "%2F")
	return r.Replace(s)
}

func runBlackoutSchedulerFourEyesRbacAndZoneShardingWireCheckGo() (bool, string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err.Error()
	}
	rules := []BlackoutWindowRuleGo{
		{
			RuleID:           "BW-CORP-WEEKDAY",
			DaysOfWeek:       []string{"Mon", "Tue", "Wed", "Thu", "Fri"},
			StartHHMM:        "08:00",
			EndHHMM:          "20:00",
			UTCOffsetMinutes: 300, // UTC+05:00 (Tashkent)
			Reason:           "Business hours production freeze",
		},
	}

	// Wednesday 10:30 UTC+05:00 == 05:30Z -> MUST pause at checkpoint until 15:00Z (20:00+05:00)
	inBw := EvaluateScanWindowAndZoneShardsGo(ScanWindowEvalReqGo{
		EvalTimestampRFC3339: "2026-12-16T05:30:00Z",
		BlackoutWindows:      rules,
	})
	if !inBw.OK || !inBw.InBlackout || inBw.RecommendedAction != "PAUSE_AT_CHECKPOINT" || inBw.NextResumeAtRFC3339 != "2026-12-16T15:00:00Z" {
		return false, fmt.Sprintf("weekday_blackout_mismatch: %+v", inBw)
	}

	// Sunday 02:00Z + Zone CIDR Sharding (10.40.0.0/22 -> four /24 shards across 2 relays; 172.16.99.0/24 unroutable)
	outBw := EvaluateScanWindowAndZoneShardsGo(ScanWindowEvalReqGo{
		EvalTimestampRFC3339: "2026-12-20T02:00:00Z",
		BlackoutWindows:      rules,
		TargetCIDRs:          []string{"10.40.0.0/22", "172.16.99.0/24"},
		MaxShardPrefixLen:    24,
		TcpPorts:             []int{22, 443},
		SigningPrivKeyHex:    hex.EncodeToString(priv),
		ZoneRelays: []ZoneRelayDescriptorGo{
			{
				ZoneID:          "zone-dc-tashkent",
				RelayNodes:      []string{"relay-tas-01", "relay-tas-02"},
				AuthorizedCIDRs: []string{"10.40.0.0/16"},
			},
		},
	})
	if !outBw.OK || outBw.InBlackout || outBw.RecommendedAction != "ALLOW_SCAN" {
		return false, fmt.Sprintf("sunday_allow_scan_failed: %+v", outBw)
	}
	if len(outBw.AssignedShardJobs) != 4 || len(outBw.UnroutableCIDRs) != 1 || outBw.UnroutableCIDRs[0] != "172.16.99.0/24" {
		return false, fmt.Sprintf("zone_cidr_sharding_count_mismatch: %+v", outBw)
	}
	for _, sj := range outBw.AssignedShardJobs {
		if vErr := VerifyZoneScanJobEd25519Go(sj.Job, pub, sj.Job.IssuedAt+5); vErr != nil {
			return false, "zone_shard_ed25519_sig_verify_failed:" + vErr.Error()
		}
	}

	// Scoped Asset-Tag RBAC & Two-Person (Four-Eyes) Exception Approval + HMAC Audit Chain
	cp := NewControlPlaneServerStateGo("bosqich6-hmac-secret-key-32bytes!", "", "", nil, "")
	_ = cp.UpsertPrincipalScopedGo("alice_emea", RoleSecOpsEngineer, "StrongPass#2026A", []string{"zone:emea"})
	_ = cp.UpsertPrincipalScopedGo("bob_emea", RoleSecOpsEngineer, "StrongPass#2026B", []string{"zone:emea"})
	_ = cp.UpsertPrincipalScopedGo("charlie_apac", RoleSecOpsEngineer, "StrongPass#2026C", []string{"zone:apac"})

	cp.mu.Lock()
	cp.findings = []map[string]any{
		{
			"id":            101,
			"finding_key":   "proj:1:finding:101",
			"severity":      "High",
			"triage_status": "Verified",
			"asset_tags":    []string{"zone:emea", "env:prod"},
		},
	}
	cp.mu.Unlock()

	futureExp := time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339)

	// APAC engineer requesting exception on EMEA finding MUST be blocked by Asset-Tag RBAC
	if _, errApac := cp.RequestFindingExceptionGo("charlie_apac", RoleSecOpsEngineer, "proj:1:finding:101", 101, "Risk-Accepted", "Compensating WAF rule active in EMEA", futureExp); errApac == nil {
		return false, "asset_tag_rbac_allowed_cross_zone_exception"
	}

	// EMEA engineer Alice requests exception -> PENDING_FOUR_EYES
	excReq, errReq := cp.RequestFindingExceptionGo("alice_emea", RoleSecOpsEngineer, "proj:1:finding:101", 101, "Risk-Accepted", "Compensating WAF rule active in EMEA", futureExp)
	if errReq != nil || excReq.Status != "PENDING_FOUR_EYES" {
		return false, fmt.Sprintf("four_eyes_request_failed: %v %+v", errReq, excReq)
	}

	// Self-approval by Alice MUST be blocked (Four-Eyes Separation of Duties)
	if _, errSelf := cp.ApproveFindingExceptionGo("alice_emea", RoleSecOpsEngineer, excReq.RequestID, "APPROVE", "Self approving"); errSelf == nil || errSelf.Error() != "four_eyes_violation_same_principal" {
		return false, fmt.Sprintf("four_eyes_allowed_self_approval: %v", errSelf)
	}

	// Second EMEA engineer Bob approves -> APPROVED & HMAC audit chain remains 100% valid
	approvedRec, errApp := cp.ApproveFindingExceptionGo("bob_emea", RoleSecOpsEngineer, excReq.RequestID, "APPROVE", "Verified compensating control")
	if errApp != nil || approvedRec.Status != "APPROVED" {
		return false, fmt.Sprintf("four_eyes_peer_approval_failed: %v", errApp)
	}
	validChain, _, rsn := VerifyAuditChainGo(cp.SnapshotAuditChainGo(), cp.auditKey)
	if !validChain {
		return false, "hmac_audit_chain_invalid_after_four_eyes:" + rsn
	}
	return true, "BlackoutPauseResume+ZoneCidrEd25519Shards+AssetTagRbac+FourEyesHmac OK"
}
