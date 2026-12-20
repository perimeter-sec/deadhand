// DEADHAND Native Go Port-Agnostic & 64-Port Verifier (Part 2: Binary DBs, Mail, LDAP, VNC, RPC & Brokers)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
)

func buildMongoOpMsgGo(reqID uint32, bsonBody []byte) []byte {
	msg := make([]byte, 21+len(bsonBody))
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.LittleEndian.PutUint32(msg[4:8], reqID)
	binary.LittleEndian.PutUint32(msg[12:16], 2013)
	copy(msg[21:], bsonBody)
	return msg
}

var (
	reZkVer  = regexp.MustCompile(`zookeeper\.version=([0-9]+\.[0-9]+\.[0-9]+)`)
	reAmqVer = regexp.MustCompile(`ProviderVersion[^\x20-\x7e]*([0-9]+\.[0-9]+\.[0-9]+)`)
	reSipSrv = regexp.MustCompile(`(?im)^(?:Server|User-Agent):\s*(.+)$`)
)

func verifyFtpSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(
		host, disp, cp,
		[][]byte{[]byte("USER anonymous\r\n"), []byte("PASS anonymous@example.org\r\n"), []byte("QUIT\r\n")},
		tms, true, useTLS,
	)
	if err != nil {
		return nil
	}
	out := string(raw)
	fl := truncStrGo(strings.Split(out, "\n")[0], 110)
	if !strings.HasPrefix(fl, "220 ") && !strings.HasPrefix(fl, "220-") {
		return nil
	}
	if reFtp230.MatchString(out) {
		return makeFindingGo(disp, port, "ftp", strings.TrimSpace(strings.TrimPrefix(fl, "220")), fl,
			fmt.Sprintf("[CONFIRMED] Anonymous FTP Access Enabled (%s)", ap),
			"Authentication Bypass", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-287", "A07:2021 - Identification and Authentication Failures", ap, "FTP 230 Anonymous Login Succeeded",
			"FTP serverda parolsiz anonim kirish amalda tasdiqlandi.",
			"FTP konfiguratsiyasida `anonymous_enable=NO` o'rnating va SFTP ga o'ting.", 99)
	}
	return &SocketProbeResult{
		Host: disp, Port: port, Service: "ftp",
		Version: strings.TrimSpace(strings.TrimPrefix(fl, "220")), Banner: fl, UseTLS: useTLS,
	}
}

func verifySmtpSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("EHLO deadhand.local\r\n"), []byte("QUIT\r\n")}, tms, true, useTLS)
	if err != nil {
		return nil
	}
	out := string(raw)
	up := strings.ToUpper(out)
	fl := truncStrGo(strings.Split(out, "\n")[0], 110)
	if !strings.HasPrefix(fl, "220") {
		return nil
	}
	if !useTLS && (strings.Contains(up, "AUTH PLAIN") || strings.Contains(up, "AUTH LOGIN")) && !strings.Contains(up, "STARTTLS") {
		return makeFindingGo(disp, port, "smtp", strings.TrimSpace(strings.TrimPrefix(fl, "220")), truncStrGo(out, 160),
			fmt.Sprintf("[CONFIRMED] SMTP Cleartext Auth Advertised Without STARTTLS (%s)", ap),
			"Cleartext Transmission", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			"CWE-319", "A02:2021 - Cryptographic Failures", ap, "EHLO AUTH PLAIN/LOGIN without STARTTLS",
			"SMTP serveri STARTTLS shifrlashsiz ochiq matnda AUTH PLAIN/LOGIN e'lon qilmoqda.",
			"`smtpd_tls_auth_only = yes` sozlamasini yoqing.", 95)
	}
	return &SocketProbeResult{
		Host: disp, Port: port, Service: "smtp",
		Version: strings.TrimSpace(strings.TrimPrefix(fl, "220")), Banner: fl, UseTLS: useTLS,
	}
}

func verifyPop3SocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("CAPA\r\n"), []byte("QUIT\r\n")}, tms, true, useTLS)
	if err != nil {
		return nil
	}
	up := strings.ToUpper(string(raw))
	if !strings.Contains(up, "+OK") {
		return nil
	}
	if !useTLS && !strings.Contains(up, "STLS") && (strings.Contains(up, "USER") || strings.Contains(up, "PLAIN")) {
		return makeFindingGo(disp, port, "pop3", "POP3", "POP3 Cleartext",
			fmt.Sprintf("[CONFIRMED] Cleartext POP3 Authentication Without STLS (%s)", ap),
			"Cleartext Mail Protocol Exposure", "Medium", 5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			"CWE-319", "A02:2021 - Cryptographic Failures", ap, "POP3 CAPA advertised USER/PLAIN without STLS",
			"POP3 xizmati parollarni shifrlanmagan TCP oqimida qabul qilmoqda.",
			"POP3S (`:995`) yoki majburiy `STLS` rejimini yoqing.", 95)
	}
	return &SocketProbeResult{
		Host: disp, Port: port, Service: "pop3", Version: "POP3",
		Banner: truncStrGo(strings.Split(string(raw), "\n")[0], 96), UseTLS: useTLS,
	}
}

func verifyImapSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("a01 CAPABILITY\r\n"), []byte("a02 LOGOUT\r\n")}, tms, true, useTLS)
	if err != nil {
		return nil
	}
	up := strings.ToUpper(string(raw))
	if !strings.Contains(up, "IMAP") && !strings.Contains(up, "* OK") {
		return nil
	}
	if !useTLS && strings.Contains(up, "CAPABILITY") && strings.Contains(up, "IMAP4") && !strings.Contains(up, "STARTTLS") && !strings.Contains(up, "LOGINDISABLED") {
		return makeFindingGo(disp, port, "imap", "IMAP4", "IMAP Cleartext",
			fmt.Sprintf("[CONFIRMED] Cleartext IMAP Authentication Without STARTTLS (%s)", ap),
			"Cleartext Mail Protocol Exposure", "Medium", 5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			"CWE-319", "A02:2021 - Cryptographic Failures", ap, "IMAP CAPABILITY permitted cleartext LOGIN without STARTTLS",
			"IMAP xizmati STARTTLS shifrlashisiz ochiq matnli login ruxsat etmoqda.",
			"IMAPS (`:993`) yoki majburiy `STARTTLS` + `LOGINDISABLED` sozlang.", 95)
	}
	return &SocketProbeResult{
		Host: disp, Port: port, Service: "imap", Version: "IMAP4",
		Banner: truncStrGo(strings.Split(string(raw), "\n")[0], 96), UseTLS: useTLS,
	}
}

func verifyRsyncSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("\n")}, tms, true, false)
	if err == nil && bytes.Contains(raw, []byte("@RSYNCD:")) {
		var mods []string
		for _, ln := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(ln)
			if t != "" && !strings.HasPrefix(t, "@RSYNCD") {
				mods = append(mods, t)
			}
		}
		if len(mods) > 0 {
			return makeFindingGo(disp, port, "rsync", "Rsyncd", strings.Join(mods, ","),
				fmt.Sprintf("[CONFIRMED] Exposed Rsync Daemon Modules (%s)", ap),
				"Unauthenticated File Share Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				"CWE-284", "A05:2021 - Security Misconfiguration", ap, "Rsync Modules: "+truncStrGo(strings.Join(mods, ", "), 140),
				"Rsync xizmati tashqi tarmoqqa ochiq modullar ro'yxatini qaytarmoqda.",
				"rsyncd.conf ichida `hosts allow` va `auth users` o'rnating.", 99)
		}
		return &SocketProbeResult{
			Host: disp, Port: port, Service: "rsync", Version: "Rsyncd",
			Banner: truncStrGo(strings.Split(string(raw), "\n")[0], 80),
		}
	}
	return nil
}

func probeMailLdapSqlGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	switch port {
	case 21:
		return verifyFtpSocketGo(host, disp, port, cp, tms, false)
	case 25, 587:
		return verifySmtpSocketGo(host, disp, port, cp, tms, false)
	case 110:
		return verifyPop3SocketGo(host, disp, port, cp, tms, false)
	case 143:
		return verifyImapSocketGo(host, disp, port, cp, tms, false)
	case 873:
		return verifyRsyncSocketGo(host, disp, port, cp, tms)
	}
	return probeBinaryDbAndRpcGo(host, disp, port, cp, tms)
}

func minIntGo(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func verifyMysqlSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, nil, tms, true, false)
	if err == nil && len(raw) >= 6 && raw[4] == 0x0A {
		endV := bytes.IndexByte(raw[5:], 0)
		if endV > 0 {
			vs := strings.TrimSpace(string(raw[5 : 5+endV]))
			lbl := "MySQL " + vs
			if strings.Contains(strings.ToLower(vs), "mariadb") {
				lbl = "MariaDB " + vs
			}
			return &SocketProbeResult{Host: disp, Port: port, Service: "mysql", Version: lbl, Banner: lbl}
		}
	}
	return nil
}

func verifyPostgresSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	body := []byte("user\x00postgres\x00database\x00postgres\x00\x00")
	pkt := make([]byte, 8+len(body))
	binary.BigEndian.PutUint32(pkt[0:4], uint32(8+len(body)))
	binary.BigEndian.PutUint32(pkt[4:8], 196608)
	copy(pkt[8:], body)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{pkt}, tms, false, useTLS)
	if err == nil && len(raw) >= 9 && raw[0] == 'R' && binary.BigEndian.Uint32(raw[1:5]) >= 8 && binary.BigEndian.Uint32(raw[1:5]) <= 1024 {
		ac := binary.BigEndian.Uint32(raw[5:9])
		if ac == 0 {
			res := makeFindingGo(disp, port, "postgresql", "PostgreSQL", "PG AuthCode=0",
				fmt.Sprintf("[CONFIRMED] Unauthenticated Backend Data Store Access (PostgreSQL Trust on %s)", ap),
				"Database / Cache Exposure", "Critical", 9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				"CWE-306", "A05:2021 - Security Misconfiguration", ap, "PostgreSQL AuthenticationOk (code=0, trust)",
				"PostgreSQL serveri tashqi ulanishlarga parolsiz (`trust` rejimida) ruxsat bermoqda.",
				"`pg_hba.conf` faylida `scram-sha-256` o'rnating.", 99)
			res.UseTLS = useTLS
			return res
		}
		return &SocketProbeResult{
			Host: disp, Port: port, Service: "postgresql", Version: "PostgreSQL",
			Banner: fmt.Sprintf("PG AuthCode=%d", ac), UseTLS: useTLS,
		}
	}
	if err == nil && len(raw) >= 5 && raw[0] == 'E' && (bytes.Contains(raw, []byte("SFATAL")) || bytes.Contains(raw, []byte("SERROR"))) {
		return &SocketProbeResult{
			Host: disp, Port: port, Service: "postgresql", Version: "PostgreSQL",
			Banner: "PostgreSQL ErrorResponse", UseTLS: useTLS,
		}
	}
	return nil
}

func verifyMongoSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	helloBson := []byte("\x1f\x00\x00\x00\x10hello\x00\x01\x00\x00\x00\x02$db\x00\x06\x00\x00\x00admin\x00\x00")
	binary.LittleEndian.PutUint32(helloBson[0:4], uint32(len(helloBson)))
	opMsg := buildMongoOpMsgGo(1, helloBson)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{opMsg}, tms, false, useTLS)
	if err != nil || (!bytes.Contains(raw, []byte("maxWireVersion")) && !bytes.Contains(raw, []byte("isWritablePrimary")) && !bytes.Contains(raw, []byte("ismaster"))) {
		legBson := []byte("\x13\x00\x00\x00\x10ismaster\x00\x01\x00\x00\x00\x00")
		wire := make([]byte, 16+4+11+8+len(legBson))
		binary.LittleEndian.PutUint32(wire[0:4], uint32(len(wire)))
		binary.LittleEndian.PutUint32(wire[4:8], 2)
		binary.LittleEndian.PutUint32(wire[12:16], 2004)
		copy(wire[20:31], []byte("admin.$cmd\x00"))
		binary.LittleEndian.PutUint32(wire[35:39], 1)
		copy(wire[39:], legBson)
		raw, err = tcpExchangeMultiSniGo(host, disp, cp, [][]byte{wire}, tms, false, useTLS)
	}
	if err == nil && (bytes.Contains(raw, []byte("maxWireVersion")) || bytes.Contains(raw, []byte("isWritablePrimary")) || bytes.Contains(raw, []byte("ismaster"))) {
		listBson := []byte("\x2f\x00\x00\x00\x10listDatabases\x00\x01\x00\x00\x00\x08nameOnly\x00\x01\x02$db\x00\x06\x00\x00\x00admin\x00\x00")
		binary.LittleEndian.PutUint32(listBson[0:4], uint32(len(listBson)))
		ldRaw, ldErr := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{buildMongoOpMsgGo(3, listBson)}, tms, false, useTLS)
		if ldErr == nil && bytes.Contains(ldRaw, []byte("databases")) && bytes.Contains(ldRaw, []byte("totalSize")) &&
			!bytes.Contains(bytes.ToLower(ldRaw), []byte("unauthorized")) && !bytes.Contains(bytes.ToLower(ldRaw), []byte("requires authentication")) {
			res := makeFindingGo(disp, port, "mongodb", "MongoDB", "MongoDB listDatabases OK",
				fmt.Sprintf("[CONFIRMED] Unauthenticated Backend Data Store Access (MongoDB on %s)", ap),
				"Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", ap, "OP_MSG listDatabases succeeded without authentication",
				"MongoDB serveri avtorizatsiyasiz (`security.authorization: disabled`) ma'lumotlar bazalari ro'yxatini qaytarmoqda.",
				"`mongod.conf` da `security.authorization: enabled` yoqing va `bindIp: 127.0.0.1` o'rnating.", 99)
			res.UseTLS = useTLS
			return res
		}
		return &SocketProbeResult{Host: disp, Port: port, Service: "mongodb", Version: "MongoDB", Banner: "MongoDB OP_MSG Handshake OK", UseTLS: useTLS}
	}
	return nil
}

func verifyVncSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	conn, err := dialSocketTargetGo(host, disp, cp, tms, false)
	if err == nil {
		defer conn.Close()
		rb := make([]byte, 16)
		n, _ := conn.Read(rb)
		if n >= 12 && bytes.HasPrefix(rb[:n], []byte("RFB ")) {
			vt := strings.TrimSpace(string(rb[:n]))
			_, _ = conn.Write(rb[:12])
			sb := make([]byte, 32)
			sn, _ := conn.Read(sb)
			noAuth := false
			secCnt := int(sb[0])
			if bytes.Contains(rb[:n], []byte("003.003")) && sn >= 4 && binary.BigEndian.Uint32(sb[:4]) == 1 {
				noAuth = true
			} else if sn >= 2 && secCnt > 0 && 1+secCnt <= sn && bytes.IndexByte(sb[1:1+secCnt], 1) >= 0 {
				noAuth = true
			}
			if noAuth {
				return makeFindingGo(disp, port, "vnc", vt, vt,
					fmt.Sprintf("[CONFIRMED] Unauthenticated VNC Remote Desktop Service (%s)", ap),
					"Remote Desktop Exposure", "Critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					"CWE-306", "A07:2021 - Identification and Authentication Failures", ap, "RFB offered SecurityType=1 (None)",
					"VNC serveri parolsiz masofaviy ulanishga ruxsat bermoqda.",
					"VNC parol talabini yoqing va VNC portini VPN/SSH ortiga oling.", 99)
			}
			return &SocketProbeResult{Host: disp, Port: port, Service: "vnc", Version: vt, Banner: vt}
		}
	}
	return nil
}

func verifyMssqlSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	tds := []byte{
		0x12, 0x01, 0x00, 0x1a, 0x00, 0x00, 0x01, 0x00,
		0x00, 0x00, 0x0b, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x01, 0xff,
		0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
	}
	binary.BigEndian.PutUint16(tds[2:4], uint16(len(tds)))
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{tds}, tms, false, false)
	if err == nil && len(raw) >= 28 && raw[0] == 0x04 {
		pl := raw[8:]
		if len(pl) >= 18 && pl[0] == 0x00 {
			vo := int(binary.BigEndian.Uint16(pl[1:3]))
			if vo >= 6 && vo+4 <= len(pl) {
				mv := fmt.Sprintf("Microsoft SQL Server %d.%d.%d", pl[vo], pl[vo+1], binary.BigEndian.Uint16(pl[vo+2:vo+4]))
				return &SocketProbeResult{Host: disp, Port: port, Service: "ms-sql-s", Version: mv, Banner: mv}
			}
		}
	}
	return nil
}

func probeBinaryDbAndRpcGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	switch port {
	case 3306:
		return verifyMysqlSocketGo(host, disp, port, cp, tms)
	case 5432:
		return verifyPostgresSocketGo(host, disp, port, cp, tms, false)
	case 27017:
		return verifyMongoSocketGo(host, disp, port, cp, tms, false)
	case 389, 636, 3268, 3269:
		return probeLdapAndRootDseGo(host, disp, port, cp, tms)
	case 5900:
		return verifyVncSocketGo(host, disp, port, cp, tms)
	case 1433:
		return verifyMssqlSocketGo(host, disp, port, cp, tms)
	case 9042:
		raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("\x04\x00\x00\x00\x05\x00\x00\x00\x00")}, tms, false, false)
		if err == nil && len(raw) >= 9 && (raw[4] == 0x06 || bytes.Contains(raw, []byte("CQL_VERSION"))) {
			return &SocketProbeResult{Host: disp, Port: port, Service: "cassandra", Version: "Apache Cassandra CQL", Banner: "CQL Binary SUPPORTED"}
		}
	}
	return probeBrokersAndRpcGo(host, disp, port, cp, tms)
}
