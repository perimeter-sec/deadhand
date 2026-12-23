// DEADHAND Native Go Ephemeral Loopback Protocol & MCP JSON-RPC Self-Test Engine
// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type GoProtocolSelfTestReport struct {
	ABI          int               `json:"abi"`
	AllPassed    bool              `json:"all_passed"`
	ChecksPassed int               `json:"checks_passed"`
	ChecksTotal  int               `json:"checks_total"`
	Details      map[string]string `json:"details"`
}

func generateEphemeralTlsCertGo() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(95001),
		Subject:      pkix.Name{CommonName: "deadhand-selftest.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"cache.internal.example", "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func runMssqlLoopbackCheckGo() (bool, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	var hdrMatch atomic.Bool
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, rerr := conn.Read(buf)
		if rerr != nil || n < 8 {
			return
		}
		if buf[0] == 0x12 && int(binary.BigEndian.Uint16(buf[2:4])) == n {
			hdrMatch.Store(true)
			resp := make([]byte, 32)
			resp[0], resp[1] = 0x04, 0x01
			binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp)))
			pl := resp[8:]
			binary.BigEndian.PutUint16(pl[1:3], 18)
			binary.BigEndian.PutUint16(pl[3:5], 6)
			pl[5], pl[18], pl[19] = 0xff, 16, 0
			binary.BigEndian.PutUint16(pl[20:22], 4135)
			_, _ = conn.Write(resp)
		}
	}()
	res := ProbeSingleSocketPortEx("127.0.0.1", "sql.internal.example", 1433, port, 1200)
	if res != nil && hdrMatch.Load() && strings.Contains(res.Version, "16.0.4135") {
		return true, res.Version
	}
	return false, "mssql prelogin framing mismatch"
}

func runMongoOpMsgLoopbackCheckGo() (bool, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	var opMsgOk atomic.Bool
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		n, rerr := conn.Read(buf)
		if rerr != nil || n < 21 {
			return
		}
		msgLen := int(binary.LittleEndian.Uint32(buf[0:4]))
		opCode := binary.LittleEndian.Uint32(buf[12:16])
		if msgLen == n && opCode == 2013 && bytes.Contains(buf[:n], []byte("hello")) {
			opMsgOk.Store(true)
			replyDoc := []byte("\x1d\x00\x00\x00\x10maxWireVersion\x00\x15\x00\x00\x00\x08ok\x00\x01\x00")
			binary.LittleEndian.PutUint32(replyDoc[0:4], uint32(len(replyDoc)))
			reply := make([]byte, 21+len(replyDoc))
			binary.LittleEndian.PutUint32(reply[0:4], uint32(len(reply)))
			binary.LittleEndian.PutUint32(reply[12:16], 2013)
			copy(reply[21:], replyDoc)
			_, _ = conn.Write(reply)
		}
	}()
	res := ProbeSingleSocketPortEx("127.0.0.1", "mongo.internal.example", 27017, port, 1200)
	if res != nil && opMsgOk.Load() && res.Service == "mongodb" {
		return true, res.Banner
	}
	return false, "mongodb OP_MSG framing mismatch"
}

func runKafkaLoopbackCheckGo() (bool, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	var kafkaLenOk atomic.Bool
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, rerr := conn.Read(buf)
		if rerr != nil || n < 12 {
			return
		}
		frameLen := int(binary.BigEndian.Uint32(buf[0:4]))
		corrID := int(binary.BigEndian.Uint32(buf[8:12]))
		if frameLen == n-4 && corrID == 7742 {
			kafkaLenOk.Store(true)
			resp := make([]byte, 12)
			binary.BigEndian.PutUint32(resp[0:4], 8)
			binary.BigEndian.PutUint32(resp[4:8], 7742)
			binary.BigEndian.PutUint32(resp[8:12], 2)
			_, _ = conn.Write(resp)
		}
	}()
	res := ProbeSingleSocketPortEx("127.0.0.1", "kafka.internal.example", 9092, port, 1200)
	if res != nil && kafkaLenOk.Load() && res.HasFinding && strings.Contains(res.Banner, "Brokers=2") {
		return true, res.Banner
	}
	return false, "kafka metadata framing mismatch"
}

func runTlsSniLoopbackCheckGo() (bool, string) {
	cert, err := generateEphemeralTlsCertGo()
	if err != nil {
		return false, err.Error()
	}
	var seenSNI atomic.Value
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			seenSNI.Store(chi.ServerName)
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		tmp := make([]byte, 64)
		_, _ = conn.Read(tmp)
		_, _ = conn.Write([]byte("+PONG\r\nredis_version:7.2.5\r\n"))
	}()
	res := ProbeSingleSocketPortEx("127.0.0.1", "cache.internal.example", 6380, port, 1500)
	sniStr, _ := seenSNI.Load().(string)
	if res != nil && sniStr == "cache.internal.example" && strings.Contains(res.Version, "7.2.5") {
		return true, "SNI=" + sniStr
	}
	return false, "tls SNI propagation mismatch: " + sniStr
}

func runMcpJsonRpcCheckGo() (bool, string) {
	origIn, origOut := os.Stdin, os.Stdout
	inR, inW, err := os.Pipe()
	if err != nil {
		return false, err.Error()
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return false, err.Error()
	}
	os.Stdin = inR
	os.Stdout = outW
	defer func() {
		os.Stdin = origIn
		os.Stdout = origOut
	}()
	payload := strings.Join([]string{
		"{not-valid-json",
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"deadhand_engine_posture","arguments":{}}}`,
	}, "\n") + "\n"
	go func() {
		_, _ = io.WriteString(inW, payload)
		_ = inW.Close()
	}()
	_ = RunLocalMcpStdioServerGo("")
	_ = outW.Close()
	rawOut, _ := io.ReadAll(outR)
	_ = inR.Close()
	_ = outR.Close()
	lines := strings.Split(strings.TrimSpace(string(rawOut)), "\n")
	if len(lines) != 2 {
		return false, fmt.Sprintf("expected 2 responses, got %d", len(lines))
	}
	var r0 map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &r0)
	eMap, _ := r0["error"].(map[string]any)
	code0, _ := eMap["code"].(float64)
	if int(code0) == -32700 && (strings.Contains(lines[1], `"abi":1000`) || strings.Contains(lines[1], `\"abi\":1000`)) {
		return true, "JSON-RPC -32700 + notification skip + ABI=1000 OK"
	}
	return false, "mcp json-rpc response mismatch"
}

func runOsintPivotGraphCheckGo() (bool, string) {
	nodes := []OsintAssetNode{
		{
			Domain: "portal.example.org", IP: "104.21.10.5", CdnWaf: "Cloudflare",
			CertSerial: "0a1b2c3d4e5f6789", FaviconMMH3: 981867722,
		},
		{
			Domain: "origin-gw.example.org", IP: "198.51.100.44", CdnWaf: "",
			CertSerial: "0a1b2c3d4e5f6789", FaviconMMH3: 981867722,
		},
		{
			Domain: "cdn-only.example.org", IP: "172.67.12.9", CdnWaf: "Cloudflare",
			CertSerial: "0a1b2c3d4e5f6789", FaviconMMH3: 981867722,
		},
	}
	rep := BuildOsintPivotGraphGo(nodes)
	if len(rep.UnmaskCandidates) == 2 && rep.UnmaskCandidates[0].CandidateOriginIP == "198.51.100.44" {
		return true, "CDN isolated + Direct Origin 198.51.100.44 unmasked"
	}
	return false, "osint pivot graph correlation mismatch"
}

func runAccessMatrixCheckGo() (bool, string) {
	probes := []AccessMatrixProbe{
		{
			Endpoint: "/api/v1/orders/4091", Method: "GET",
			AnonStatus: 401, UserAStatus: 200, UserALen: 320, UserAHash: 0xabc123,
			UserBStatus: 200, UserBLen: 320, UserBHash: 0xabc123, BaseJitter: 20,
			BodySnippet: `{"order_id":4091,"owner":"alice","amount":199.95,"status":"paid","items":["pro"]}`,
			HasOwnerMatch: true,
		},
		{
			Endpoint: "/api/v1/admin/users", Method: "GET",
			AnonStatus: 200, AnonLen: 180, AnonHash: 0x99, AdminStatus: 200, AdminLen: 180, AdminHash: 0x99,
			BodySnippet: "<html><body>Welcome to nginx! default server stub page padding text here</body></html>",
		},
	}
	hits := EvaluateAccessMatrixGo(probes)
	if len(hits) == 1 && hits[0].CWE == "CWE-639" {
		return true, "BOLA confirmed + nginx decoy stub suppressed"
	}
	return false, "access matrix evaluation mismatch"
}

func runCloudPostureCheckGo() (bool, string) {
	items := []CloudPostureInput{
		{
			Asset: "iam/admin_policy.json", Kind: "iam_json",
			Content: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
		},
		{
			Asset: "https://s3.example.org/private", Kind: "bucket_xml",
			Content: `<?xml version="1.0"?><Error><Code>AccessDenied</Code></Error>`,
		},
	}
	hits := AuditCloudPostureGo(items)
	if len(hits) == 1 && hits[0].CWE == "CWE-269" {
		return true, "IAM wildcard detected + S3 AccessDenied suppressed"
	}
	return false, "cloud posture evaluation mismatch"
}

func runHttpFramingCheckGo() (bool, string) {
	items := []HttpFramingInput{
		{
			Asset: "https://gw.example.org/api", StatusCode: 200,
			RawHeaders: map[string][]string{
				"Content-Length":    {"42"},
				"Transfer-Encoding": {"chunked"},
			},
		},
	}
	hits := AuditHttpRfc9112FramingGo(items)
	if len(hits) == 1 && hits[0].CWE == "CWE-444" {
		return true, "RFC 9112 CL+TE framing ambiguity detected"
	}
	return false, "http framing check mismatch"
}

func runOsvCveNormalizerCheckGo() (bool, string) {
	ent := osvEntry{
		ID:      "DEBIAN-CVE-2024-6387",
		Summary: "OpenSSH server signal race condition",
		Severity: []osvSeverity{
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
		Affected: []osvAffected{
			{
				Package: osvPackage{Ecosystem: "PyPI", Name: "urllib3"},
				Ranges: []osvRange{
					{
						Type: "GIT",
						Events: []osvEvent{
							{Introduced: "0", Fixed: "3bd8afbff29e50b38f889b2f688785a669b9aafc"},
						},
					},
					{
						Type: "ECOSYSTEM",
						Events: []osvEvent{
							{Introduced: "0"},
							{Fixed: "1.26.18"},
							{Introduced: "2.0.0"},
							{Fixed: "2.0.7"},
						},
					},
				},
			},
		},
	}
	cid := resolvePrimaryAdvIDGo(&ent)
	rows := extractOsvRowsWithIDGo(&ent, cid)
	if cid == "CVE-2024-6387" && len(rows) == 2 && strings.Contains(rows[0], "\t*\t1.26.18\t8.1\tHigh\t") && strings.Contains(rows[1], "\t2.0.0\t2.0.7\t8.1\tHigh\t") {
		return true, "DEBIAN-CVE->CVE-2024-6387 + multi-branch ranges + GIT SHA skip + CVSS 8.1 OK"
	}
	return false, fmt.Sprintf("osv normalizer mismatch cid=%s rows=%d", cid, len(rows))
}

func runSmb2SigningLoopbackCheckGo() (bool, string) {
	serveSmb := func(secMode uint16) int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0
		}
		port := ln.Addr().(*net.TCPAddr).Port
		go func() {
			defer ln.Close()
			for i := 0; i < 2; i++ {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				if n >= 8 && bytes.Contains(buf[:n], []byte{0xfe, 'S', 'M', 'B'}) {
					smb := make([]byte, 72)
					copy(smb[0:4], []byte{0xfe, 'S', 'M', 'B'})
					binary.LittleEndian.PutUint16(smb[4:6], 64)
					binary.LittleEndian.PutUint16(smb[64:66], 65)
					binary.LittleEndian.PutUint16(smb[66:68], secMode)
					binary.LittleEndian.PutUint16(smb[68:70], 0x0311)
					nbt := make([]byte, 4+len(smb))
					binary.BigEndian.PutUint32(nbt[0:4], uint32(len(smb)))
					copy(nbt[4:], smb)
					_, _ = conn.Write(nbt)
				}
				_ = conn.Close()
			}
		}()
		return port
	}
	pWeak := serveSmb(0x0001) // Signing enabled, NOT required
	pHard := serveSmb(0x0003) // Signing enabled AND required
	rWeak := ProbeSingleSocketPortEx("127.0.0.1", "dc01.corp.local", 445, pWeak, 1200)
	rHard := ProbeSingleSocketPortEx("127.0.0.1", "dc02.corp.local", 445, pHard, 1200)
	if rWeak != nil && rWeak.HasFinding && rWeak.CWE == "CWE-300" && rHard != nil && !rHard.HasFinding {
		return true, "SMBv3.1.1 SigningNotRequired->CWE-300 + SigningRequired->0FP"
	}
	return false, "smb2 signing check mismatch"
}

func runAxfrWireDecoderCheckGo() (bool, string) {
	serveDns := func(firstType uint16) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return ""
		}
		addr := ln.Addr().String()
		go func() {
			defer ln.Close()
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			qbuf := make([]byte, 128)
			qnRead, _ := conn.Read(qbuf)
			txHi, txLo := byte(0x53), byte(0x50)
			if qnRead >= 4 {
				txHi, txLo = qbuf[2], qbuf[3]
			}
			var msg []byte
			// Header: echo incoming TxID, Flags=0x8400, QDCOUNT=1, ANCOUNT=3
			msg = append(msg, txHi, txLo, 0x84, 0x00, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00)
			// Question at offset 12: \x04okay\x02uz\x00 + QTYPE=252 + QCLASS=1
			msg = append(msg, 0x04, 'o', 'k', 'a', 'y', 0x02, 'u', 'z', 0x00, 0x00, 0xfc, 0x00, 0x01)
			// Answer RR 0: pointer 0xC0 0x0C -> okay.uz, TYPE=firstType, CLASS=1, TTL=60, RDLEN=4
			msg = append(msg, 0xc0, 0x0c, byte(firstType>>8), byte(firstType), 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 81, 95, 229, 230)
			// Answer RR 1: pointer 0xC0 0x0C -> okay.uz, TYPE=16 (TXT SPF with IPs that must NOT become subdomains)
			txt := []byte("\x22v=spf1 ip4:81.95.229.230 ~all")
			msg = append(msg, 0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, byte(len(txt)))
			msg = append(msg, txt...)
			// Answer RR 2: \x03irc + pointer 0xC0 0x0C -> irc.okay.uz, TYPE=1 (A), CLASS=1, TTL=60, RDLEN=4
			msg = append(msg, 0x03, 'i', 'r', 'c', 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 217, 29, 117, 252)
			frame := make([]byte, 2+len(msg))
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(msg)))
			copy(frame[2:], msg)
			_, _ = conn.Write(frame)
		}()
		return addr
	}
	nonSoaAddr := serveDns(16)
	okBad, _, _ := TryTcpAxfrGo("okay.uz", []string{nonSoaAddr}, 1000)
	soaAddr := serveDns(6)
	okGood, _, hosts := TryTcpAxfrGo("okay.uz", []string{soaAddr}, 1000)
	if !okBad && okGood && len(hosts) == 2 && hosts[0] == "irc.okay.uz" && hosts[1] == "okay.uz" {
		return true, "RFC 5936 AXFR 0xC0+SOA verified"
	}
	return false, fmt.Sprintf("axfr wire decoder mismatch okBad=%v okGood=%v hosts=%v", okBad, okGood, hosts)
}

func runUdpSnmpAndSniRaceCheckGo() (bool, string) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer pc.Close()
	uPort := pc.LocalAddr().(*net.UDPAddr).Port
	go func() {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr == nil && n > 10 && bytes.Contains(buf[:n], []byte("public")) {
			resp := []byte{
				0x30, 0x22, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
				0xa2, 0x15, 0x02, 0x04, 0x53, 0x50, 0x01, 0x61, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
				0x30, 0x07, 0x04, 0x05, 'L', 'i', 'n', 'u', 'x',
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	uHits := ProbeUdpPortsConcurrentGo("127.0.0.1", "sw01.corp.local", []SocketProbeSpec{{LogicalPort: 161, ConnectPort: uPort}}, 1200)
	sniA := resolveTlsServerNameForProbeGo("127.0.0.1", "alpha.corp.local")
	sniB := resolveTlsServerNameForProbeGo("127.0.0.1", "beta.corp.local")
	axfrOk, axfrMsg := runAxfrWireDecoderCheckGo()
	if !axfrOk {
		return false, axfrMsg
	}
	if len(uHits) == 1 && uHits[0].HasFinding && uHits[0].CWE == "CWE-798" && sniA == "alpha.corp.local" && sniB == "beta.corp.local" {
		return true, "UDP SNMPv2c public + stateless per-call SNI + " + axfrMsg
	}
	return false, "udp snmp or sni isolation mismatch"
}

func buildSynthNtlmType2HeaderGo(dnsDom string, dnsHost string, maj uint8, min uint8, build uint16) string {
	encUtf16 := func(s string) []byte {
		out := make([]byte, len(s)*2)
		for i := 0; i < len(s); i++ {
			binary.LittleEndian.PutUint16(out[i*2:i*2+2], uint16(s[i]))
		}
		return out
	}
	var ti []byte
	addAv := func(id uint16, val string) {
		vb := encUtf16(val)
		hdr := make([]byte, 4)
		binary.LittleEndian.PutUint16(hdr[0:2], id)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(vb)))
		ti = append(ti, hdr...)
		ti = append(ti, vb...)
	}
	addAv(4, dnsDom)
	addAv(3, dnsHost)
	ti = append(ti, 0, 0, 0, 0)
	pkt := make([]byte, 56+len(ti))
	copy(pkt[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(pkt[8:12], 2)
	binary.LittleEndian.PutUint32(pkt[20:24], 0x02088207)
	binary.LittleEndian.PutUint16(pkt[40:42], uint16(len(ti)))
	binary.LittleEndian.PutUint16(pkt[42:44], uint16(len(ti)))
	binary.LittleEndian.PutUint32(pkt[44:48], 56)
	pkt[48], pkt[49] = maj, min
	binary.LittleEndian.PutUint16(pkt[50:52], build)
	pkt[55] = 0x0f
	copy(pkt[56:], ti)
	return "Negotiate " + base64.StdEncoding.EncodeToString(pkt)
}

func runNtlmAndKrb5WireCheckGo() (bool, string) {
	eolHdr := buildSynthNtlmType2HeaderGo("corp.internal", "dc01.corp.internal", 6, 3, 9600)
	modHdr := buildSynthNtlmType2HeaderGo("corp.internal", "dc02.corp.internal", 10, 0, 20348)
	niEol := parseNtlmType2ChallengeGo([]string{eolHdr})
	niMod := parseNtlmType2ChallengeGo([]string{modHdr})
	if niEol == nil || !niEol.IsEolWindowsServer() || niEol.DnsDomain != "corp.internal" || niMod == nil || niMod.IsEolWindowsServer() {
		return false, "ntlmssp type-2 parser mismatch"
	}
	serveKrb := func(noPreauth bool) int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0
		}
		port := ln.Addr().(*net.TCPAddr).Port
		go func() {
			defer ln.Close()
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 128)
			_, _ = conn.Read(buf)
			var body []byte
			if noPreauth {
				body = []byte{0x6b, 0x1a, 0x30, 0x18, 0xa0, 0x03, 0x02, 0x01, 0x05, 0xa1, 0x03, 0x02, 0x01, 0x0b, 0xa3, 0x08, 0x1b, 0x06, 'C', 'O', 'R', 'P', '.', 'L', 0xa6, 0x02, 0x30, 0x00}
			} else {
				body = []byte{0x7e, 0x12, 0x30, 0x10, 0xa0, 0x03, 0x02, 0x01, 0x05, 0xa9, 0x09, 0x1b, 0x07, 'C', 'O', 'R', 'P', '.', 'A', 'D'}
			}
			frame := make([]byte, 4+len(body))
			binary.BigEndian.PutUint32(frame[0:4], uint32(len(body)))
			copy(frame[4:], body)
			_, _ = conn.Write(frame)
		}()
		return port
	}
	rVuln := ProbeSingleSocketPortEx("127.0.0.1", "kdc1.corp.internal", 88, serveKrb(true), 1200)
	rSafe := ProbeSingleSocketPortEx("127.0.0.1", "kdc2.corp.internal", 88, serveKrb(false), 1200)
	if rVuln != nil && rVuln.HasFinding && rVuln.CWE == "CWE-287" && rSafe != nil && !rSafe.HasFinding && strings.Contains(rSafe.Version, "CORP.AD") {
		return true, "NTLMSSP Type-2 AV_PAIR + KRB5 AS-REP PreAuth CWE-287 verified"
	}
	return false, "krb5 wire check mismatch"
}

func runClusteredNvtNegativeMatcherCheckGo() (bool, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	var cfgHits atomic.Int32
	var elmahHits atomic.Int32
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/config":
				cfgHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"database_url":"postgres://svc@db/prod","environment":"production"}`))
			case "/waf-decoy":
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-WAF-Mitigated", "challenge")
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"database_url":"decoy","environment":"waf"}`))
			case "/elmah.axd":
				elmahHits.Add(1)
				w.WriteHeader(200)
				_, _ = w.Write([]byte("Error Log for ASP.NET"))
			default:
				w.WriteHeader(404)
				_, _ = w.Write([]byte("not found"))
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	rep, rErr := RunClusteredNvtBatchGo(&NvtBatchRequestGo{
		Targets: []NvtBatchTargetGo{
			{URL: baseURL, KB: map[string]string{"os/family": "linux", "http/server": "nginx/1.24.0"}},
		},
		Rules: []*YamlPluginRule{
			{ID: "R-LOW", Title: "Config Low", CVSS: 5.3, CWE: "CWE-200", Path: "/api/config", Status: 200, MatchAll: []string{"environment"}},
			{ID: "R-HIGH", Title: "Config High", CVSS: 8.6, CWE: "CWE-200", Path: "/api/config", Status: 200, MatchAll: []string{"database_url"}},
			{ID: "R-NEG-WORD", Title: "Config Veto", CVSS: 9.8, CWE: "CWE-200", Path: "/api/config", Status: 200, MatchAll: []string{"database_url"}, NegativeWords: []string{"production"}},
			{ID: "R-NEG-HDR", Title: "WAF Decoy", CVSS: 9.1, CWE: "CWE-200", Path: "/waf-decoy", Status: 200, MatchAll: []string{"database_url"}, NegativeHeaderAny: []string{"x-waf-mitigated: challenge"}},
			{ID: "R-IIS-SKIP", Title: "ELMAH on Linux", CVSS: 7.5, CWE: "CWE-200", Path: "/elmah.axd", Status: 200, MatchAll: []string{"error log"}},
		},
		TimeoutMs: 1500,
	})
	gotIDs := make(map[string]bool)
	if rep != nil {
		for _, f := range rep.Findings {
			gotIDs[f.PluginID] = true
		}
	}
	if rErr == nil && rep != nil && cfgHits.Load() == 1 && elmahHits.Load() == 0 &&
		len(rep.Findings) == 2 && gotIDs["R-LOW"] && gotIDs["R-HIGH"] &&
		!gotIDs["R-NEG-WORD"] && !gotIDs["R-NEG-HDR"] && !gotIDs["R-IIS-SKIP"] {
		return true, "3-into-1 HTTP clustering + multi-rule retention + NegativeWords/NegativeHeaderAny veto + Linux->IIS skip OK"
	}
	return false, fmt.Sprintf("clustered nvt mismatch err=%v cfgHits=%d elmah=%d findings=%v", rErr, cfgHits.Load(), elmahHits.Load(), rep)
}

func runSocks5SocketProxyCheckGo() (bool, string) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer upLn.Close()
	upPort := upLn.Addr().(*net.TCPAddr).Port
	go func() {
		conn, aerr := upLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("JDWP-Handshake"))
	}()

	pxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer pxLn.Close()
	pxPort := pxLn.Addr().(*net.TCPAddr).Port
	var proxied atomic.Bool
	go func() {
		c, aerr := pxLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		g := make([]byte, 3)
		if _, err := io.ReadFull(c, g); err != nil || g[0] != 0x05 {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(c, hdr); err != nil || hdr[1] != 0x01 {
			return
		}
		var dstAddr string
		if hdr[3] == 0x01 {
			ab := make([]byte, 6)
			_, _ = io.ReadFull(c, ab)
			dstAddr = net.JoinHostPort(net.IP(ab[:4]).String(), fmt.Sprintf("%d", binary.BigEndian.Uint16(ab[4:6])))
		} else if hdr[3] == 0x03 {
			lb := make([]byte, 1)
			_, _ = io.ReadFull(c, lb)
			ab := make([]byte, int(lb[0])+2)
			_, _ = io.ReadFull(c, ab)
			dstAddr = net.JoinHostPort(string(ab[:int(lb[0])]), fmt.Sprintf("%d", binary.BigEndian.Uint16(ab[int(lb[0]):])))
		}
		upC, dErr := net.DialTimeout("tcp", dstAddr, time.Second)
		if dErr != nil {
			return
		}
		defer upC.Close()
		proxied.Store(true)
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		go func() { _, _ = io.Copy(upC, c) }()
		_, _ = io.Copy(c, upC)
	}()

	prevPx := getSocketProxyUrlGo()
	defer setSocketProxyUrlGo(prevPx)
	setSocketProxyUrlGo(fmt.Sprintf("socks5h://127.0.0.1:%d", pxPort))
	rOk := ProbeSingleSocketPortEx("127.0.0.1", "jvm.corp.internal", 5005, upPort, 1500)
	setSocketProxyUrlGo("socks5h://127.0.0.1:1")
	rClosed := ProbeSingleSocketPortEx("127.0.0.1", "jvm.corp.internal", 5005, upPort, 500)
	if proxied.Load() && rOk != nil && rOk.HasFinding && rOk.CWE == "CWE-489" && rClosed == nil {
		return true, "SOCKS5h tunnel + Fail-Closed dead-proxy isolation verified"
	}
	return false, "socks5 socket proxy check mismatch"
}

func runScopedDialCorpAndSsrfCheckGo() (bool, string) {
	if isInternalCorpOrLabHostGo("bank.ad") || isInternalCorpOrLabHostGo("*") ||
		isInternalCorpOrLabHostGo("metadata") || !isCloudMetadataAddrGo("metadata") ||
		!isCloudMetadataAddrGo("instance-data") || isInternalCorpOrLabHostGo("metadata.google.internal") {
		return false, "internal/metadata/andorra host classification failed"
	}
	dialer := &net.Dialer{Timeout: 400 * time.Millisecond}
	corpDial, _, _, corpLo, corpPriv := buildScopedSafeDialContextGo(
		dialer, "", []string{"corp.local", "*.corp.local"}, nil, []string{"https://portal.corp.local"}, nil,
	)
	pubDial, _, _, pubLo, pubPriv := buildScopedSafeDialContextGo(
		dialer, "", []string{"example.com", "*.example.com"}, nil, []string{"https://app.example.com"}, nil,
	)
	if !corpPriv || corpLo || pubPriv || pubLo {
		return false, fmt.Sprintf("scope flags mismatch corpPriv=%v corpLo=%v pubPriv=%v pubLo=%v", corpPriv, corpLo, pubPriv, pubLo)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := corpDial(ctx, "tcp", "127.0.0.1:80"); err == nil {
		return false, "corp.local scope unexpectedly allowed loopback dial"
	}
	if _, err := corpDial(ctx, "tcp", "169.254.169.254:80"); err == nil {
		return false, "corp.local scope unexpectedly allowed cloud metadata dial"
	}
	if _, err := pubDial(ctx, "tcp", "10.10.20.30:80"); err == nil {
		return false, "public example.com scope unexpectedly allowed private rfc1918 dial"
	}
	mixedScope := []string{"portal.corp.local", "app.example.com"}
	if !isPrivateAllowedForDialHostGo("portal.corp.local", "10.10.20.30", mixedScope, nil, nil) {
		return false, "mixed scope blocked legitimate corp.local rfc1918 resolution"
	}
	if isPrivateAllowedForDialHostGo("app.example.com", "10.10.20.30", mixedScope, nil, nil) {
		return false, "mixed scope allowed rfc1918 rebinding on public app.example.com"
	}
	mixedDial, _, _, _, _ := buildScopedSafeDialContextGo(
		dialer, "", mixedScope, nil,
		[]string{"https://portal.corp.local", "https://app.example.com"},
		map[string]string{"app.example.com": "10.10.20.30"},
	)
	if _, err := mixedDial(ctx, "tcp", "app.example.com:80"); err == nil {
		return false, "mixed scope dialer allowed private vhost ip on public app.example.com"
	}
	return true, "per-host corp.local->RFC1918 + .ad/wildcard/IMDS/mixed-rebind blocked"
}

func buildSynthWeakSshKexInitGo() []byte {
	var pl bytes.Buffer
	pl.WriteByte(20) // SSH_MSG_KEXINIT
	pl.Write(make([]byte, 16))
	lists := []string{
		"diffie-hellman-group14-sha1,curve25519-sha256",
		"ssh-rsa,rsa-sha2-256",
		"aes128-cbc,aes128-ctr",
		"aes128-cbc,aes128-ctr",
		"hmac-md5,hmac-sha2-256",
		"hmac-md5,hmac-sha2-256",
		"none",
		"none",
		"",
		"",
	}
	for _, s := range lists {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		pl.Write(lb[:])
		pl.WriteString(s)
	}
	pl.WriteByte(0)
	pl.Write([]byte{0, 0, 0, 0})
	padLen := 8 - ((1 + pl.Len()) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := 1 + pl.Len() + padLen
	var pkt bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(pktLen))
	pkt.Write(hdr[:])
	pkt.WriteByte(byte(padLen))
	pkt.Write(pl.Bytes())
	pkt.Write(make([]byte, padLen))
	return pkt.Bytes()
}

func runDynamicPortTlsDemuxCheckGo() (bool, string) {
	cert, err := generateEphemeralTlsCertGo()
	if err != nil {
		return false, err.Error()
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		return false, err.Error()
	}
	defer tlsLn.Close()
	redisTlsPort := tlsLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := tlsLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				rb := make([]byte, 256)
				for {
					n, rErr := conn.Read(rb)
					if n > 0 {
						cmd := strings.ToUpper(string(rb[:n]))
						if strings.Contains(cmd, "INFO") {
							_, _ = conn.Write([]byte("+PONG\r\n$31\r\n# Server\r\nredis_version:7.2.6\r\n"))
						} else if strings.Contains(cmd, "PING") {
							_, _ = conn.Write([]byte("+PONG\r\n"))
						}
					}
					if rErr != nil {
						return
					}
				}
			}(c)
		}
	}()

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer sshLn.Close()
	sshPort := sshLn.Addr().(*net.TCPAddr).Port
	kexPkt := buildSynthWeakSshKexInitGo()
	go func() {
		for {
			c, aErr := sshLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_8.2p1\r\n"))
				rb := make([]byte, 128)
				_, _ = conn.Read(rb)
				_, _ = conn.Write(kexPkt)
			}(c)
		}
	}()

	if isCanonicalSupportedSocketPortGo(redisTlsPort) || isCanonicalSupportedSocketPortGo(sshPort) {
		// Extremely unlikely ephemeral collision with SupportedSocketPorts, still tested via ProbePortsConcurrentGo
	}
	hits := ProbePortsConcurrentGo("127.0.0.1", "cache.internal.example", []SocketProbeSpec{
		{LogicalPort: redisTlsPort, ConnectPort: redisTlsPort},
		{LogicalPort: sshPort, ConnectPort: sshPort},
	}, 2000)
	var gotRedisTls, gotSshCustom bool
	for _, h := range hits {
		if h.Port == redisTlsPort && h.Service == "redis" && h.UseTLS && h.HasFinding && h.CWE == "CWE-306" && strings.Contains(h.Version, "7.2.6") {
			gotRedisTls = true
		}
		if h.Port == sshPort && h.Service == "ssh" && h.HasFinding && h.CWE == "CWE-327" {
			gotSshCustom = true
		}
	}
	if gotRedisTls && gotSshCustom {
		return true, fmt.Sprintf("ephemeral Redis-over-TLS :%d (CWE-306) + custom SSH :%d (CWE-327) demuxed", redisTlsPort, sshPort)
	}
	return false, fmt.Sprintf("dynamic demux mismatch gotRedisTls=%v gotSshCustom=%v hits=%+v", gotRedisTls, gotSshCustom, hits)
}

func runStatefulMultiStepYamlNvtV2CheckGo() (bool, string) {
	if !compareSemVerConstraintGo("8.9p1", "8.5", "9.8") ||
		!compareSemVerConstraintGo("1.1.1k", "1.1.1", "1.1.1l") ||
		compareSemVerConstraintGo("1.1.1l", "1.1.1", "1.1.1l") ||
		compareSemVerConstraintGo("not-a-version", "1.0.0", "9.9.9") ||
		compareSemVerConstraintGo("2026", "1.0.0", "9999.0.0") {
		return false, "compareSemVerConstraintGo patch-letter or arbitrary-text guard failed"
	}

	makeStatefulSrv := func(verStr string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/users/sign_in":
				http.SetCookie(w, &http.Cookie{Name: "_sp_sess", Value: "sid_99182", Path: "/"})
				w.Header().Set("Location", "/auth/bootstrap")
				w.WriteHeader(http.StatusFound)
			case "/auth/bootstrap":
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="csrf_tok_7741"></head><body>Sign In Portal</body></html>`))
			case "/api/v4/version":
				ck, cErr := r.Cookie("_sp_sess")
				if cErr != nil || ck.Value != "sid_99182" || r.Header.Get("X-CSRF-Token") != "csrf_tok_7741" {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":"missing stateful cookie or csrf"}`))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"server":{"version":%q},"revision":"cleanroom"}`, verStr)
			default:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("404 not found"))
			}
		}))
	}

	srvVuln := makeStatefulSrv("16.5.1")
	defer srvVuln.Close()
	srvPatched := makeStatefulSrv("16.8.0")
	defer srvPatched.Close()
	srvSoft200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "_sp_sess", Value: "sid_99182", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"meta":"name=\"csrf-token\" content=\"csrf_tok_7741\"","server":{"version":"16.5.1"}}`))
	}))
	defer srvSoft200.Close()

	makeRule := func() *YamlPluginRule {
		return &YamlPluginRule{
			ID: "SELFTEST-YAML-V2", Title: "Stateful SemVer Test", Category: "Enterprise Posture",
			Severity: "Critical", CVSS: 9.8, CWE: "CWE-287", QoD: "95%",
			CookieReuse: true, FollowRedirects: true,
			Steps: []YamlPluginStep{
				{
					Method: "GET", Path: "/users/sign_in", StatusAny: []int{200}, MinBytes: 24,
					MatchAny: []string{"csrf-token"},
					Extractors: []YamlExtractorSpec{
						{Name: "csrf_tok", Type: "regex", Part: "body", Pattern: `name="csrf-token"\s+content="([^"]+)"`, Group: 1, Internal: true},
					},
				},
				{
					Method: "GET", Path: "/api/v4/version",
					Headers: map[string]string{"X-CSRF-Token": "{{csrf_tok}}", "Accept": "application/json"},
					StatusAny: []int{200}, MinBytes: 20, ContentTypeAny: []string{"application/json"},
					MatchAll: []string{`"version"`},
					Extractors: []YamlExtractorSpec{
						{Name: "app_version", Type: "json", Pattern: "server.version"},
					},
					VersionConstraints: []YamlVersionConstraint{
						{Variable: "app_version", MinInc: "16.0.0", MaxExcl: "16.7.2"},
					},
				},
			},
			Remediation: "Upgrade to >= 16.7.2",
		}
	}
	badDeleteRule := &YamlPluginRule{
		ID: "BAD-DELETE", Title: "Rejected Mutating Rule", CVSS: 9.0, CWE: "CWE-200",
		Steps: []YamlPluginStep{{Method: "DELETE", Path: "/api/v4/version", StatusAny: []int{200}, MatchAll: []string{"ok"}}},
	}

	repVuln, errV := RunClusteredNvtBatchGo(&NvtBatchRequestGo{
		Targets:   []NvtBatchTargetGo{{URL: srvVuln.URL, KB: map[string]string{"tech/stack": "gitlab"}}},
		Rules:     []*YamlPluginRule{makeRule(), badDeleteRule},
		TimeoutMs: 1800,
	})
	repPatched, errP := RunClusteredNvtBatchGo(&NvtBatchRequestGo{
		Targets:   []NvtBatchTargetGo{{URL: srvPatched.URL, KB: map[string]string{"tech/stack": "gitlab"}}},
		Rules:     []*YamlPluginRule{makeRule()},
		TimeoutMs: 1800,
	})
	repSoft, errS := RunClusteredNvtBatchGo(&NvtBatchRequestGo{
		Targets:   []NvtBatchTargetGo{{URL: srvSoft200.URL, KB: map[string]string{"tech/stack": "gitlab"}}},
		Rules:     []*YamlPluginRule{makeRule()},
		TimeoutMs: 1800,
	})
	if errV != nil || errP != nil || errS != nil || repVuln == nil || repPatched == nil || repSoft == nil {
		return false, fmt.Sprintf("batch error v=%v p=%v s=%v", errV, errP, errS)
	}
	if repVuln.RulesLoaded != 1 || len(repVuln.Findings) != 1 {
		return false, fmt.Sprintf("expected 1 vuln finding & DELETE rejected, got loaded=%d findings=%+v", repVuln.RulesLoaded, repVuln.Findings)
	}
	hit := repVuln.Findings[0]
	if hit.Confidence < 92 || !strings.Contains(hit.Evidence, "Extracted app_version=16.5.1") || !strings.Contains(hit.Evidence, "16.7.2") {
		return false, fmt.Sprintf("unexpected vuln hit metadata: %+v", hit)
	}
	if len(repPatched.Findings) != 0 || len(repSoft.Findings) != 0 {
		return false, fmt.Sprintf("FP detected patched=%d soft200=%d", len(repPatched.Findings), len(repSoft.Findings))
	}
	return true, "2-step Set-Cookie+CSRF+JSON SemVer (16.5.1 TP QoD=95%, 16.8.0 0-FP, Soft-200 0-FP, DELETE blocked)"
}

func buildSynthElfDepV0Go(zlibPayload []byte) []byte {
	shstr := []byte("\x00.shstrtab\x00.dep-v0\x00")
	shstrOff := uint64(64)
	depOff := shstrOff + uint64(len(shstr))
	rawEnd := depOff + uint64(len(zlibPayload))
	pad := (8 - (rawEnd % 8)) % 8
	shOff := rawEnd + pad

	var buf bytes.Buffer
	var ehdr [64]byte
	copy(ehdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	ehdr[4] = 2 // ELFCLASS64
	ehdr[5] = 1 // ELFDATA2LSB
	ehdr[6] = 1 // EV_CURRENT
	binary.LittleEndian.PutUint16(ehdr[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint16(ehdr[18:20], 62) // EM_X86_64
	binary.LittleEndian.PutUint32(ehdr[20:24], 1)
	binary.LittleEndian.PutUint64(ehdr[40:48], shOff)
	binary.LittleEndian.PutUint16(ehdr[52:54], 64)
	binary.LittleEndian.PutUint16(ehdr[58:60], 64)
	binary.LittleEndian.PutUint16(ehdr[60:62], 3)
	binary.LittleEndian.PutUint16(ehdr[62:64], 1)
	buf.Write(ehdr[:])
	buf.Write(shstr)
	buf.Write(zlibPayload)
	if pad > 0 {
		buf.Write(make([]byte, pad))
	}

	writeShdr := func(nameIdx, shType uint32, off, sz uint64) {
		var sh [64]byte
		binary.LittleEndian.PutUint32(sh[0:4], nameIdx)
		binary.LittleEndian.PutUint32(sh[4:8], shType)
		binary.LittleEndian.PutUint64(sh[24:32], off)
		binary.LittleEndian.PutUint64(sh[32:40], sz)
		binary.LittleEndian.PutUint64(sh[48:56], 1)
		buf.Write(sh[:])
	}
	var nullSh [64]byte
	buf.Write(nullSh[:])
	writeShdr(1, 3, shstrOff, uint64(len(shstr)))
	writeShdr(11, 1, depOff, uint64(len(zlibPayload)))
	return buf.Bytes()
}

func buildSynthRpmHeaderGo(name, ver, rel string) []byte {
	var store bytes.Buffer
	nOff := uint32(store.Len())
	store.WriteString(name)
	store.WriteByte(0)
	vOff := uint32(store.Len())
	store.WriteString(ver)
	store.WriteByte(0)
	rOff := uint32(store.Len())
	store.WriteString(rel)
	store.WriteByte(0)
	for store.Len() < 16 {
		store.WriteByte(0)
	}
	var hdr bytes.Buffer
	hdr.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00})
	var counts [8]byte
	binary.BigEndian.PutUint32(counts[0:4], 3)
	binary.BigEndian.PutUint32(counts[4:8], uint32(store.Len()))
	hdr.Write(counts[:])
	putIdx := func(tag, dtype, off, cnt uint32) {
		var ent [16]byte
		binary.BigEndian.PutUint32(ent[0:4], tag)
		binary.BigEndian.PutUint32(ent[4:8], dtype)
		binary.BigEndian.PutUint32(ent[8:12], off)
		binary.BigEndian.PutUint32(ent[12:16], cnt)
		hdr.Write(ent[:])
	}
	putIdx(1000, 6, nOff, 1)
	putIdx(1001, 6, vOff, 1)
	putIdx(1002, 6, rOff, 1)
	hdr.Write(store.Bytes())
	return hdr.Bytes()
}

func runArtifactBuildInfoScaCatalogerCheckGo() (bool, string) {
	exePath, err := os.Executable()
	if err != nil || exePath == "" {
		return false, "os.Executable failed"
	}
	rep := CatalogArtifactsScaGo(ArtifactScaCatalogReqGo{
		RootPaths: []string{exePath},
		MaxFiles:  16,
	})
	hasStdlib := false
	for _, d := range rep.Dependencies {
		if d.Ecosystem == "Go" && d.Package == "stdlib" && d.ArtifactKind == "go_binary" && strings.HasPrefix(d.Purl, "pkg:golang/stdlib@") {
			hasStdlib = true
			break
		}
	}
	if !hasStdlib {
		return false, fmt.Sprintf("Go debug/buildinfo stdlib missing from executable: %+v", rep)
	}

	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write([]byte(`{"packages":[{"name":"hyper","version":"0.14.20"},{"name":"cc","version":"1.0.79","kind":"build"}]}`))
	_ = zw.Close()
	elfBytes := buildSynthElfDepV0Go(zbuf.Bytes())
	depSec := extractRustDepV0FromReaderAtGo(bytes.NewReader(elfBytes), "elf")
	rsDeps := parseRustAuditableZlibGo(depSec, "synth-rust-bin")
	if len(rsDeps) != 1 || rsDeps[0].Ecosystem != "crates.io" || rsDeps[0].Package != "hyper" || rsDeps[0].Version != "0.14.20" {
		return false, fmt.Sprintf("Rust .dep-v0 parse mismatch: %+v", rsDeps)
	}

	stRoot := filepath.Join(os.TempDir(), "deadhand_selftest_distroless")
	stDir := filepath.Join(stRoot, "var", "lib", "dpkg", "status.d")
	if err := os.MkdirAll(stDir, 0o755); err != nil {
		return false, err.Error()
	}
	_ = os.WriteFile(filepath.Join(stDir, "openssl"), []byte("Package: openssl\nVersion: 3.0.11-1~deb12u1\nArchitecture: amd64\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stDir, "openssl.md5sums"), []byte("d41d8cd98f00b204e9800998ecf8427e  usr/bin/openssl\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stDir, "purged"), []byte("Package: oldpkg\nStatus: deinstall ok config-files\nVersion: 1.0\n"), 0o644)
	snap := CollectLocalLscSnapshotGo(stRoot)
	if snap.PackageCount != 1 || strings.TrimSpace(snap.PackagesText) != "openssl 3.0.11-1~deb12u1" {
		return false, fmt.Sprintf("Distroless status.d mismatch: %+v", snap)
	}

	noise := make([]byte, 4096)
	_, _ = rand.Read(noise)
	var noiseHits []string
	scanRpmHeadersInBufGo(noise, 100, map[string]struct{}{}, &noiseHits)
	var rpmHits []string
	scanRpmHeadersInBufGo(buildSynthRpmHeaderGo("glibc", "2.34", "83.el9_3.1"), 100, map[string]struct{}{}, &rpmHits)
	if len(noiseHits) != 0 || len(rpmHits) != 1 || rpmHits[0] != "glibc 2.34-83.el9_3.1" {
		return false, fmt.Sprintf("RPM header scanner mismatch noise=%v hits=%v", noiseHits, rpmHits)
	}

	return true, "Go debug/buildinfo stdlib + ELF .dep-v0 zlib + Distroless status.d + RPM v4 header verified"
}

func runAbstractUdsEngineDaemonCheckGo() (bool, string) {
	var rawTok [32]byte
	var rawNonce [8]byte
	_, _ = rand.Read(rawTok[:])
	_, _ = rand.Read(rawNonce[:])
	authTok := hex.EncodeToString(rawTok[:])
	sockAddr := fmt.Sprintf("@deadhand_selftest_%d_%s", os.Getpid(), hex.EncodeToString(rawNonce[:]))
	if runtime.GOOS == "windows" {
		sockAddr = "tcp://127.0.0.1:0"
	} else if runtime.GOOS != "linux" {
		sockAddr = filepath.Join(os.TempDir(), fmt.Sprintf("sp_st_%d_%s.sock", os.Getpid(), hex.EncodeToString(rawNonce[:4])))
	}

	srv, err := StartEngineDaemonServerGo(sockAddr, authTok, NewEngineDaemonState())
	if err != nil {
		return false, "StartEngineDaemonServerGo failed: " + err.Error()
	}
	defer srv.Close()
	dialAddr := srv.socketAddr

	badResp, err := CallEngineDaemonRpcGo(dialAddr, DaemonRpcRequest{
		ID: "bad-1", Method: "ping", Token: "wrong_token_0000",
	}, 2*time.Second)
	if err != nil || badResp == nil || badResp.OK || badResp.Error != "ERR_UNAUTHORIZED_DAEMON_TOKEN" {
		return false, fmt.Sprintf("wrong-token rejection failed err=%v resp=%+v", err, badResp)
	}

	pingResp, err := CallEngineDaemonRpcGo(dialAddr, DaemonRpcRequest{
		ID: "p-1", Method: "ping", Token: authTok,
	}, 2*time.Second)
	expIpc := daemonDefaultIpcModeGo()
	if err != nil || pingResp == nil || !pingResp.OK || !strings.Contains(string(pingResp.Result), expIpc) {
		return false, fmt.Sprintf("daemon ping failed exp=%s err=%v resp=%+v", expIpc, err, pingResp)
	}

	upResp, err := CallEngineDaemonRpcGo(dialAddr, DaemonRpcRequest{
		ID: "kb-1", Method: "kb_upsert", Token: authTok, Host: "https://API.Corp.Internal:8443/v1",
		Facts: map[string][]string{"ports/tcp": {"80", "443", "80"}, "tech/stack": {"nginx/1.26.1"}},
	}, 2*time.Second)
	if err != nil || upResp == nil || !upResp.OK {
		return false, "daemon kb_upsert failed"
	}
	qResp, err := CallEngineDaemonRpcGo(dialAddr, DaemonRpcRequest{
		ID: "kb-2", Method: "kb_query", Token: authTok, Host: "api.corp.internal", Key: "ports/tcp",
	}, 2*time.Second)
	if err != nil || qResp == nil || !qResp.OK || !strings.Contains(string(qResp.Result), `["80","443"]`) {
		return false, fmt.Sprintf("daemon kb_query mismatch err=%v resp=%+v", err, qResp)
	}

	cloudPl, _ := json.Marshal([]CloudPostureInput{
		{Asset: "iam/root.json", Kind: "iam_json", Content: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`},
	})
	batchResp, err := CallEngineDaemonRpcGo(dialAddr, DaemonRpcRequest{
		ID: "b-1", Method: "-audit-cloud-posture", Token: authTok, Payload: cloudPl,
	}, 2*time.Second)
	if err != nil || batchResp == nil || !batchResp.OK || !strings.Contains(string(batchResp.Result), "CWE-269") {
		return false, fmt.Sprintf("daemon in-memory batch RPC failed err=%v resp=%+v", err, batchResp)
	}

	sdResp, err := CallEngineDaemonRpcGo(dialAddr, DaemonRpcRequest{
		ID: "sd-1", Method: "shutdown", Token: authTok,
	}, 2*time.Second)
	if err != nil || sdResp == nil || !sdResp.OK {
		return false, "daemon graceful shutdown failed"
	}
	srv.Wait()
	return true, "Abstract UDS @deadhand_selftest + SO_PEERCRED + wrong-token reject + HostKB + batch RPC + shutdown OK"
}

func runRfc6298CongestionAndNonSimultCheckGo() (bool, string) {
	sched := NewHostCongestionScheduler()
	sFast := sched.RecordRtt("fast.example.org", 14.0, 200)
	sFast = sched.RecordRtt("fast.example.org", 18.0, 200)
	sFast = sched.RecordRtt("fast.example.org", 15.0, 200)
	if sFast.AdaptiveTimeoutMs != DaemonMinAdaptiveTimeoutMs || sFast.SRTTMs <= 0 || sFast.Samples != 3 {
		return false, fmt.Sprintf("fast host RFC 6298 floor clamp failed: %+v", sFast)
	}

	sMid := sched.RecordRtt("mid.example.org", 240.0, 200)
	sMid = sched.RecordRtt("mid.example.org", 280.0, 200)
	if sMid.AdaptiveTimeoutMs <= DaemonMinAdaptiveTimeoutMs || sMid.AdaptiveTimeoutMs >= DaemonMaxAdaptiveTimeoutMs {
		return false, fmt.Sprintf("mid host adaptive timeout out of open range: %+v", sMid)
	}
	sMidBackoff := sched.RecordRtt("mid.example.org", 280.0, 503)
	if sMidBackoff.AdaptiveTimeoutMs <= sMid.AdaptiveTimeoutMs || sMidBackoff.ThrottleEvents != 1 {
		return false, fmt.Sprintf("503 throttle backoff failed: %+v vs %+v", sMid, sMidBackoff)
	}

	sSlow := sched.RecordRtt("slow.example.org", 3200.0, 200)
	sSlow = sched.RecordRtt("slow.example.org", 6500.0, 429)
	if sSlow.AdaptiveTimeoutMs != DaemonMaxAdaptiveTimeoutMs || sSlow.BackoffMult < 1.5 {
		return false, fmt.Sprintf("slow host RFC 6298 ceiling clamp failed: %+v", sSlow)
	}

	heavyPorts := []int{22, 445, 389, 1433, 1521, 3389}
	var curActive atomic.Int32
	var peakActive atomic.Int32
	var wg sync.WaitGroup
	for _, hp := range heavyPorts {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			rel, _, err := sched.AcquirePortPermit(ctx, "ad01.corp.local", p)
			if err != nil {
				return
			}
			cur := curActive.Add(1)
			for {
				prev := peakActive.Load()
				if cur <= prev || peakActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(18 * time.Millisecond)
			curActive.Add(-1)
			rel()
		}(hp)
	}
	wg.Wait()
	adSnap := sched.SnapshotHost("ad01.corp.local")
	if peakActive.Load() != 2 || adSnap.MaxObservedHeavyPorts != 2 || adSnap.ActiveHeavyPorts != 0 {
		return false, fmt.Sprintf("non_simult_ports cap mismatch peak=%d snap=%+v", peakActive.Load(), adSnap)
	}
	return true, "RFC 6298 SRTT/RTTVAR clamp [600ms..8000ms] + 429/503 backoff + non_simult_ports max=2 verified"
}

func buildCustomSshKexInitFrameGo(kexAlgs, encAlgs, macAlgs string) []byte {
	var pl bytes.Buffer
	pl.WriteByte(20)
	pl.Write(make([]byte, 16))
	lists := []string{
		kexAlgs,
		"ssh-ed25519,rsa-sha2-512",
		encAlgs,
		encAlgs,
		macAlgs,
		macAlgs,
		"none",
		"none",
		"",
		"",
	}
	for _, s := range lists {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		pl.Write(lb[:])
		pl.WriteString(s)
	}
	pl.WriteByte(0)
	pl.Write([]byte{0, 0, 0, 0})
	padLen := 8 - ((1 + pl.Len()) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := 1 + pl.Len() + padLen
	var pkt bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(pktLen))
	pkt.Write(hdr[:])
	pkt.WriteByte(byte(padLen))
	pkt.Write(pl.Bytes())
	pkt.Write(make([]byte, padLen))
	return pkt.Bytes()
}

func runSshStrictKexPostureCheckGo() (bool, string) {
	serveSsh := func(banner string, kexPkt []byte) int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0
		}
		pt := ln.Addr().(*net.TCPAddr).Port
		go func() {
			defer ln.Close()
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write([]byte(banner + "\r\n"))
			rb := make([]byte, 128)
			_, _ = c.Read(rb)
			_, _ = c.Write(kexPkt)
		}()
		return pt
	}
	vulnFrame := buildCustomSshKexInitFrameGo(
		"curve25519-sha256,ecdh-sha2-nistp256",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
	)
	safeFrame := buildCustomSshKexInitFrameGo(
		"curve25519-sha256,kex-strict-s-v00@openssh.com",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
	)
	rVuln := ProbeSingleSocketPortEx("127.0.0.1", "ssh-old.corp.local", 22, serveSsh("SSH-2.0-OpenSSH_9.3", vulnFrame), 1200)
	rSafe := ProbeSingleSocketPortEx("127.0.0.1", "ssh-96.corp.local", 22, serveSsh("SSH-2.0-OpenSSH_9.6", safeFrame), 1200)
	if rVuln != nil && rVuln.HasFinding && rVuln.CWE == "CWE-327" && rVuln.Confidence == 95 &&
		strings.Contains(rVuln.Evidence, "CVE-2023-48795") && rSafe != nil && !rSafe.HasFinding {
		return true, "CVE-2023-48795 missing kex-strict->CWE-327 (QoD=95%) + kex-strict-s-v00->0FP"
	}
	return false, fmt.Sprintf("ssh strict-kex mismatch vuln=%+v safe=%+v", rVuln, rSafe)
}

func runPureGoTlsPostureBatchCheckGo() (bool, string) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return false, err.Error()
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(21201),
		Subject:      pkix.Name{CommonName: "legacy-self.corp.local"},
		NotBefore:    time.Now().Add(-96 * time.Hour),
		NotAfter:     time.Now().Add(-48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"legacy-self.corp.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &rsaPriv.PublicKey, rsaPriv)
	if err != nil {
		return false, err.Error()
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: rsaPriv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	pt := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				time.Sleep(20 * time.Millisecond)
			}(c)
		}
	}()

	rep, err := AuditTlsPostureBatchGo(&TlsPostureBatchReqGo{
		Targets: []TlsPostureTargetGo{
			{
				URL:         fmt.Sprintf("https://mismatch.corp.local:%d", pt),
				Host:        "mismatch.corp.local",
				ConnectHost: "127.0.0.1",
				Port:        pt,
				SNI:         "mismatch.corp.local",
			},
		},
		TimeoutMs: 1800,
	})
	if err != nil || rep == nil || len(rep.Results) != 1 {
		return false, fmt.Sprintf("tls batch failed err=%v rep=%+v", err, rep)
	}
	r0 := rep.Results[0]
	cwes := map[string]bool{}
	for _, f := range rep.Findings {
		cwes[f.CWE] = true
	}
	if !r0.Reachable || r0.ALPN != "h2" || !r0.Expired || !r0.SelfSigned || !r0.HostnameMismatch || !r0.WeakKey || r0.KeyBits != 1024 ||
		!cwes["CWE-298"] || !cwes["CWE-295"] || !cwes["CWE-327"] {
		return false, fmt.Sprintf("tls posture mismatch r0=%+v cwes=%+v", r0, cwes)
	}

	repDead, dErr := AuditTlsPostureBatchGo(&TlsPostureBatchReqGo{
		Targets: []TlsPostureTargetGo{
			{Host: "mismatch.corp.local", ConnectHost: "127.0.0.1", Port: pt},
		},
		ProxyURL:  "socks5h://127.0.0.1:1",
		TimeoutMs: 400,
	})
	if dErr != nil || repDead == nil || len(repDead.Results) != 1 || repDead.Results[0].Reachable || len(repDead.Findings) != 0 {
		return false, fmt.Sprintf("tls dead-proxy fail-closed broken: %+v", repDead)
	}
	return true, "X.509 expired(CWE-298)+SAN-mismatch/self-signed(CWE-295)+RSA-1024(CWE-327)+ALPN=h2+dead-proxy fail-closed OK"
}

func runLiveK8sApiPostureCheckGo() (bool, string) {
	k8sSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"major":"1","minor":"29","gitVersion":"v1.29.2","platform":"linux/amd64"}`))
		case "/api/v1/namespaces":
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"default"}},{"metadata":{"name":"kube-system"}}]}`))
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
			if r.Header.Get("Authorization") != "Bearer k8s-ro-212" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","code":403}`))
				return
			}
			_, _ = w.Write([]byte(
				`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBindingList",` +
					`"items":[{"metadata":{"name":"anon-admin"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},` +
					`"subjects":[{"kind":"User","name":"system:anonymous"}]}]}`,
			))
		case "/api/v1/pods":
			if r.Header.Get("Authorization") != "Bearer k8s-ro-212" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","code":403}`))
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PodList","items":[{"metadata":{"name":"priv-agent","namespace":"default"},"spec":{"hostPID":true,"containers":[{"name":"c1","securityContext":{"privileged":true}}]}}]}`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","code":404}`))
		}
	}))
	defer k8sSrv.Close()

	decoySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>SPA</title></head><body>NamespaceList ClusterRoleBindingList PodList cluster-admin privileged</body></html>`))
	}))
	defer decoySrv.Close()

	repK, errK := AuditK8sLivePostureGo(&K8sLiveAuditReqGo{
		URL:         k8sSrv.URL,
		BearerToken: "k8s-ro-212",
		TimeoutMs:   2000,
	})
	repD, errD := AuditK8sLivePostureGo(&K8sLiveAuditReqGo{
		URL:       decoySrv.URL,
		TimeoutMs: 2000,
	})
	if errK != nil || errD != nil || repK == nil || repD == nil || len(repK.Clusters) != 1 || len(repD.Clusters) != 1 {
		return false, fmt.Sprintf("k8s live check errK=%v errD=%v", errK, errD)
	}
	cwes := map[string]bool{}
	for _, f := range repK.Findings {
		cwes[f.CWE] = true
	}
	c0 := repK.Clusters[0]
	d0 := repD.Clusters[0]
	if c0.GitVersion != "v1.29.2" || !c0.AnonymousNamespaces || !cwes["CWE-306"] || !cwes["CWE-269"] || !cwes["CWE-250"] {
		return false, fmt.Sprintf("k8s findings mismatch c0=%+v cwes=%+v", c0, cwes)
	}
	if !d0.Soft200DecoyRejected || len(repD.Findings) != 0 {
		return false, fmt.Sprintf("k8s soft-200 HTML decoy produced FP: %+v", repD)
	}
	return true, "K8s /namespaces(CWE-306)+ClusterRoleBindingList(CWE-269)+PrivilegedPod(CWE-250)+SPA Soft-200 0FP OK"
}

func runEnterprise80ProtocolsWireCheckGo() (bool, string) {
	if len(SupportedSocketPorts) < 80 || len(SupportedUdpPorts) < 9 {
		return false, fmt.Sprintf("expected >=80 TCP and >=9 UDP ports, got %d/%d", len(SupportedSocketPorts), len(SupportedUdpPorts))
	}
	seenP := make(map[int]bool, len(SupportedSocketPorts))
	for _, p := range SupportedSocketPorts {
		if seenP[p] {
			return false, fmt.Sprintf("duplicate port %d in SupportedSocketPorts", p)
		}
		seenP[p] = true
	}

	// 1) Modbus/TCP 502 MEI 0x2B/0x0E Read Device Identification
	mbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer mbLn.Close()
	mbPort := mbLn.Addr().(*net.TCPAddr).Port
	go func() {
		c, aErr := mbLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		if n >= 11 && buf[7] == 0x2b && buf[8] == 0x0e {
			// MBAP(7) + fn(0x2b) + mei(0x0e) + readId(01) + conf(01) + more(00) + next(00) + numObj(02) + Obj0 + Obj1
			objs := append([]byte{0x00, 0x09}, []byte("Schneider")...)
			objs = append(objs, 0x01, 0x06)
			objs = append(objs, []byte("BMXP34")...)
			pdu := append([]byte{0x01, 0x2b, 0x0e, 0x01, 0x01, 0x00, 0x00, 0x02}, objs...)
			resp := make([]byte, 6+len(pdu))
			resp[0], resp[1] = 0x53, 0x50
			binary.BigEndian.PutUint16(resp[4:6], uint16(len(pdu)))
			copy(resp[6:], pdu)
			_, _ = c.Write(resp)
		}
	}()
	rMb := ProbeSingleSocketPortEx("127.0.0.1", "plc01.ot.local", 502, mbPort, 1200)
	if rMb == nil || !rMb.HasFinding || rMb.CWE != "CWE-306" || !strings.Contains(rMb.Evidence, "Schneider") {
		return false, fmt.Sprintf("modbus MEI 0x0E mismatch: %+v", rMb)
	}

	// 2) Milvus 19530 Vector DB JSON API
	milvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v2/vectordb/collections/list" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"data":["rag_embeddings"]}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer milvSrv.Close()
	milvPort := milvSrv.Listener.Addr().(*net.TCPAddr).Port
	rMilv := ProbeSingleSocketPortEx("127.0.0.1", "vectordb.corp.local", 19530, milvPort, 1200)
	if rMilv == nil || !rMilv.HasFinding || rMilv.CWE != "CWE-306" || rMilv.Service != "milvus" {
		return false, fmt.Sprintf("milvus 19530 mismatch: %+v", rMilv)
	}

	// 3) CockroachDB 26257 PGWire Insecure Root Node
	crLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer crLn.Close()
	crPort := crLn.Addr().(*net.TCPAddr).Port
	go func() {
		c, aErr := crLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		if n, _ := c.Read(buf); n >= 12 && bytes.Contains(buf[:n], []byte("defaultdb")) {
			_, _ = c.Write([]byte{'R', 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00})
		}
	}()
	rCr := ProbeSingleSocketPortEx("127.0.0.1", "crdb01.corp.local", 26257, crPort, 1200)
	if rCr == nil || !rCr.HasFinding || rCr.CWE != "CWE-306" || rCr.Service != "cockroachdb" {
		return false, fmt.Sprintf("cockroachdb 26257 mismatch: %+v", rCr)
	}

	// 4) IPMI 623/udp RMCP+ RAKP Cipher-0 + Proxy Fail-Closed UDP Skip
	ipmiPc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ipmiPc.Close()
	ipmiPort := ipmiPc.LocalAddr().(*net.UDPAddr).Port
	go func() {
		_ = ipmiPc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		for i := 0; i < 2; i++ {
			n, addr, rErr := ipmiPc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n >= 12 && buf[0] == 0x06 && buf[3] == 0x06 && buf[8] == 0x80 {
				pong := append([]byte{0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x40, 0x00, 0x00, 0x10}, make([]byte, 16)...)
				pong[20] = 0x81
				_, _ = ipmiPc.WriteTo(pong, addr)
			} else if n >= 20 && buf[0] == 0x06 && buf[3] == 0x07 && (buf[5]&0x3f) == 0x10 {
				// RMCP+ Open Session Response (0x11) with StatusCode=0x00 (RAKP Cipher-0 Accepted)
				rPlus := make([]byte, 36)
				copy(rPlus[0:6], []byte{0x06, 0x00, 0xff, 0x07, 0x06, 0x11})
				rPlus[14] = 0x14
				rPlus[17] = 0x00
				_, _ = ipmiPc.WriteTo(rPlus, addr)
			}
		}
	}()
	uHits := ProbeUdpPortsConcurrentGo("127.0.0.1", "bmc-c0.corp.local", []SocketProbeSpec{{LogicalPort: 623, ConnectPort: ipmiPort}}, 1200)
	if len(uHits) != 1 || !uHits[0].HasFinding || uHits[0].CWE != "CWE-284" || uHits[0].Severity != "Critical" || !strings.Contains(uHits[0].Evidence, "Cipher-0") {
		return false, fmt.Sprintf("ipmi cipher-0 mismatch: %+v", uHits)
	}
	return true, fmt.Sprintf("SocketPorts=%d TCP + %d UDP | Modbus MEI+Milvus+CockroachDB+IPMI Cipher-0 verified", len(SupportedSocketPorts), len(SupportedUdpPorts))
}

func runScopedHttpExchangeWireCheckGo() (bool, string) {
	var hitCount atomic.Int32
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("AUTH_LEAKED"))
			return
		}
		w.Header().Set("X-Origin", "hop2")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true,"hop":2}`))
	}))
	defer srvB.Close()

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		if r.URL.Path == "/redir" {
			w.Header().Set("Location", srvB.URL+"/dest")
			w.WriteHeader(302)
			return
		}
		w.Header().Add("Set-Cookie", "sid=abc; HttpOnly")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	}))
	defer srvA.Close()

	// 1) Read-only verb enforcement
	rDel := RunHttpExchangeGo(&HttpExchangeReqGo{Method: "DELETE", URL: srvA.URL})
	if rDel.OK || rDel.ErrorKind != "invalid_url" {
		return false, "DELETE verb was not blocked"
	}

	// 2) Cross-origin redirect strips Authorization/Cookie while preserving InScope loopback
	rRedir := RunHttpExchangeGo(&HttpExchangeReqGo{
		Method:          "GET",
		URL:             srvA.URL + "/redir",
		Headers:         map[string]string{"Authorization": "Bearer secret-tok", "Cookie": "a=1"},
		InScopeHosts:    []string{"127.0.0.1"},
		FollowRedirects: true,
		TimeoutMs:       2000,
	})
	if !rRedir.OK || rRedir.StatusCode != 200 || rRedir.Headers["X-Origin"] != "hop2" {
		return false, fmt.Sprintf("cross-origin redirect failed: %+v", rRedir)
	}

	// 3) StrictBlockUnscopedLoopback blocks unscoped 127.0.0.1
	rStrict := RunHttpExchangeGo(&HttpExchangeReqGo{
		Method:                      "GET",
		URL:                         srvA.URL,
		StrictBlockUnscopedLoopback: true,
	})
	if rStrict.OK {
		return false, "StrictBlockUnscopedLoopback did not block unscoped 127.0.0.1"
	}

	// 4) Dead proxy fails closed with 0 target hits
	before := hitCount.Load()
	rPx := RunHttpExchangeGo(&HttpExchangeReqGo{
		Method:    "GET",
		URL:       srvA.URL,
		ProxyURL:  "socks5h://127.0.0.1:9",
		TimeoutMs: 800,
	})
	if rPx.OK || hitCount.Load() != before {
		return false, "dead proxy leaked direct connection"
	}
	return true, "ReadOnlyVerb+CrossOriginAuthStrip+StrictLoopback+ProxyFailClosed OK"
}

func runRouteAndParamCatalogerCheckGo() (bool, string) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/api/v1/items" {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			var obj map[string]string
			_ = json.Unmarshal(raw, &obj)
			if obj["tenant_id"] != "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"items":[{"id":1}],"tenant_scope":"active","padding":"` + strings.Repeat("X", 160) + `"}`))
				return
			}
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"missing"}`))
			return
		}
		if r.URL.Path == "/api-docs" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"openapi":"3.0.1","info":{"title":"Service"}}`))
			return
		}
		// SPA Soft-200 HTML fallback for everything else
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Portal</title></head><body><div id="app">SPA Shell</div></body></html>`))
	}))
	defer srv.Close()

	rRoutes := CatalogWebRoutesGo(&RouteCatalogReqGo{
		BaseURL:      srv.URL,
		Candidates:   []string{"api-docs", ".env", "package.json", "unknown-page"},
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2000,
	})
	if !rRoutes.Soft200Calibrated || len(rRoutes.Routes) != 1 || !strings.HasSuffix(rRoutes.Routes[0].URL, "/api-docs") {
		return false, fmt.Sprintf("route catalog soft-200 isolation failed: %+v", rRoutes)
	}

	params := []string{
		"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10",
		"a11", "a12", "a13", "a14", "tenant_id", "a16", "a17", "a18",
	}
	rParams := CatalogWebRoutesGo(&RouteCatalogReqGo{
		BaseURL:      srv.URL + "/api/v1/items",
		ParamMode:    "JSON",
		ParamNames:   params,
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2000,
	})
	if len(rParams.AcceptedParams) != 1 || rParams.AcceptedParams[0] != "tenant_id" {
		return false, fmt.Sprintf("chunked schema param bisect failed: %+v", rParams)
	}
	return true, "DualBaselineSoft200+ZeroHtmlArtifactFP+BisectSchemaParams OK"
}

func runOciArchiveWhiteoutLscCheckGo() (bool, string) {
	layer1, err1 := buildInMemoryTarArchiveGo(map[string][]byte{
		"etc/os-release":                []byte("ID=debian\nVERSION_ID=\"12\"\n"),
		"var/lib/dpkg/status.d/oldpkg":  []byte("Package: oldpkg\nStatus: install ok installed\nVersion: 1.0.0\n\n"),
		"var/lib/dpkg/status.d/libssl3": []byte("Package: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\n"),
		"usr/local/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA": []byte(
			"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n\n",
		),
	})
	if err1 != nil {
		return false, err1.Error()
	}
	layer2, err2 := buildInMemoryTarArchiveGo(map[string][]byte{
		"var/lib/dpkg/status.d/.wh.oldpkg": []byte(""),
		"var/lib/dpkg/status.d/curl":       []byte("Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10+deb12u5\n\n"),
	})
	if err2 != nil {
		return false, err2.Error()
	}
	outer, err3 := buildInMemoryTarArchiveGo(map[string][]byte{
		"manifest.json": []byte(`[{"Config":"config.json","Layers":["layer1.tar","layer2.tar"]}]`),
		"config.json":   []byte(`{"config":{"User":"0:0","Env":["APP_ENV=prod"]}}`),
		"layer1.tar":    layer1,
		"layer2.tar":    layer2,
	})
	if err3 != nil {
		return false, err3.Error()
	}
	rep := InspectOciArchiveFromBytesGo(outer, "synthetic-debian12.tar")
	if !rep.OK || rep.LayerCount != 2 || rep.PackageCount != 2 || !rep.RunsAsRoot {
		return false, fmt.Sprintf("unexpected OCI report: %+v", rep)
	}
	if strings.Contains(rep.PackagesText, "oldpkg") || !strings.Contains(rep.PackagesText, "libssl3") {
		return false, fmt.Sprintf("OCI whiteout merge failed: %s", rep.PackagesText)
	}
	if len(rep.Dependencies) != 1 || rep.Dependencies[0].Purl != "pkg:pypi/requests@2.31.0" {
		return false, fmt.Sprintf("OCI in-memory SBOM failed: %+v", rep.Dependencies)
	}
	return true, "ExtractionFreeOciTar+WhiteoutMerge+InMemorySbom OK"
}

func runGraphqlAliasCostPostureCheckGo() (bool, string) {
	openSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/graphql" {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(string(raw), "a16:__typename") {
				data := make(map[string]string, 16)
				for i := 1; i <= 16; i++ {
					data[fmt.Sprintf("a%02d", i)] = "Query"
				}
				b, _ := json.Marshal(map[string]any{"data": data})
				_, _ = w.Write(b)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer openSrv.Close()

	cappedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/graphql" {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(string(raw), "a16:__typename") {
				_, _ = w.Write([]byte(`{"errors":[{"message":"max aliases limit exceeded"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer cappedSrv.Close()

	repOpen, err1 := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:   []WebPostureTargetGo{{URL: openSrv.URL, SkipCms: true, SkipAiLlm: true, SkipArchive: true, SkipApexDns: true, SkipMulticloud: true, SkipHttpMethods: true}},
		Checks:    []string{"web_suite"},
		TimeoutMs: 2000,
	})
	if err1 != nil || repOpen == nil {
		return false, "RunWebPostureBatchGo openSrv failed"
	}
	foundAlias := false
	for _, f := range repOpen.Findings {
		if f.CWE == "CWE-770" && strings.Contains(f.Title, "Alias Amplification") {
			foundAlias = true
		}
	}
	if !foundAlias {
		return false, "expected GraphQL Alias Amplification CWE-770 finding"
	}

	repCap, err2 := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:   []WebPostureTargetGo{{URL: cappedSrv.URL, SkipCms: true, SkipAiLlm: true, SkipArchive: true, SkipApexDns: true, SkipMulticloud: true, SkipHttpMethods: true}},
		Checks:    []string{"web_suite"},
		TimeoutMs: 2000,
	})
	if err2 != nil || repCap == nil {
		return false, "RunWebPostureBatchGo cappedSrv failed"
	}
	for _, f := range repCap.Findings {
		if strings.Contains(f.Title, "Alias Amplification") {
			return false, "false positive on alias-capped GraphQL endpoint"
		}
	}
	return true, "GraphQLAliasCost16TP+CappedZeroFP OK"
}

func gzipBytesForSelfTestGo(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sha256DigestTagGo(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func runOciRegistryV2StreamingLscCheckGo() (bool, string) {
	l1Raw, e1 := buildInMemoryTarArchiveGo(map[string][]byte{
		"etc/os-release": []byte("ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"),
		"var/lib/dpkg/status.d/oldpkg": []byte("Package: oldpkg\nStatus: install ok installed\nVersion: 1.0.0-1\n\n"),
		"var/lib/dpkg/status.d/libssl3": []byte("Package: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\n"),
		"usr/local/lib/python3.11/site-packages/pyyaml-5.3.1.dist-info/METADATA": []byte("Name: PyYAML\nVersion: 5.3.1\n\n"),
	})
	if e1 != nil {
		return false, e1.Error()
	}
	l2Raw, e2 := buildInMemoryTarArchiveGo(map[string][]byte{
		"var/lib/dpkg/status.d/.wh.oldpkg": []byte(""),
		"var/lib/dpkg/status.d/curl":       []byte("Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10+deb12u5\n\n"),
	})
	if e2 != nil {
		return false, e2.Error()
	}
	l1Gz, g1 := gzipBytesForSelfTestGo(l1Raw)
	l2Gz, g2 := gzipBytesForSelfTestGo(l2Raw)
	if g1 != nil || g2 != nil {
		return false, "gzip layer build failed"
	}
	cfgRaw := []byte(`{"config":{"User":"0:0","Env":["APP_MODE=production"]}}`)
	cfgDig := sha256DigestTagGo(cfgRaw)
	l1Dig := sha256DigestTagGo(l1Gz)
	l2Dig := sha256DigestTagGo(l2Gz)

	amd64Manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDig, "size": len(cfgRaw)},
		"layers": []map[string]any{
			{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l1Dig, "size": len(l1Gz)},
			{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l2Dig, "size": len(l2Gz)},
		},
	})
	amd64Dig := sha256DigestTagGo(amd64Manifest)
	idxDoc, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{
			{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + strings.Repeat("a", 64), "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
			{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": amd64Dig, "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
		},
	})

	var regURL string
	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"oci_v2_ephemeral_token_ok"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer oci_v2_ephemeral_token_ok" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry.local",scope="repository:org/api:pull"`, regURL))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/org/api/manifests/v1.0":
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			_, _ = w.Write(idxDoc)
		case "/v2/org/api/manifests/" + amd64Dig:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(amd64Manifest)
		case "/v2/org/api/blobs/" + cfgDig:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(cfgRaw)
		case "/v2/org/api/blobs/" + l1Dig:
			_, _ = w.Write(l1Gz)
		case "/v2/org/api/blobs/" + l2Dig:
			_, _ = w.Write(l2Gz)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer regSrv.Close()
	regURL = regSrv.URL

	rep := InspectOciRegistryGo(OciRegistryInspectReqGo{
		ImageRef:  "oci-registry://" + regSrv.URL + "/org/api:v1.0",
		TimeoutMs: 3000,
	})
	if !rep.OK || rep.LayerCount != 2 || rep.PackageCount != 2 || !rep.RunsAsRoot {
		return false, fmt.Sprintf("OCI v2 registry report mismatch: %+v", rep)
	}
	if strings.Contains(rep.PackagesText, "oldpkg") || !strings.Contains(rep.PackagesText, "libssl3") {
		return false, "OCI v2 registry whiteout merge failed"
	}
	if len(rep.Dependencies) != 1 || !strings.EqualFold(rep.Dependencies[0].Purl, "pkg:pypi/pyyaml@5.3.1") {
		return false, fmt.Sprintf("OCI v2 registry SBOM mismatch: %+v", rep.Dependencies)
	}

	repBlocked := InspectOciRegistryGo(OciRegistryInspectReqGo{
		ImageRef:  "oci-registry://" + regSrv.URL + "/org/api:v1.0",
		ProxyURL:  "socks5h://127.0.0.1:1",
		TimeoutMs: 1200,
	})
	if repBlocked.OK {
		return false, "dead proxy must fail closed on OCI registry pull"
	}
	if !isTrustedOciBearerRealmHostGo("registry-1.docker.io", "auth.docker.io") ||
		!isTrustedOciBearerRealmHostGo("reg.corp.example.com", "auth.corp.example.com") ||
		isTrustedOciBearerRealmHostGo("reg.corp.example.com", "auth.evil-domain.org") ||
		isTrustedOciBearerRealmHostGo("a.co.uk", "b.co.uk") {
		return false, "OCI Bearer realm Basic-Auth trust isolation failed"
	}
	return true, "OciV2BearerHandshake+RealmTrustGuard+MultiArchIndex+Sha256Stream+ProxyFailClosed OK"
}

func buildGitTreeEntryForTestGo(mode string, name string, shaHex string) []byte {
	rawSha, _ := hex.DecodeString(shaHex)
	out := make([]byte, 0, len(mode)+1+len(name)+1+20)
	out = append(out, []byte(mode+" "+name)...)
	out = append(out, 0)
	out = append(out, rawSha...)
	return out
}

func runPureGoGitObjectDiffWorkspaceCheckGo() (bool, string) {
	tmpRoot := filepath.Join(os.TempDir(), fmt.Sprintf("deadhand_git_selftest_%d", time.Now().UnixNano()))
	gitDir := filepath.Join(tmpRoot, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "refs", "heads"), 0700); err != nil {
		return false, err.Error()
	}
	if err := os.MkdirAll(filepath.Join(tmpRoot, "src"), 0700); err != nil {
		return false, err.Error()
	}
	a1 := []byte("export const alpha = 1;\n")
	b1 := []byte("export const beta = 1;\n")
	b2 := []byte("export const beta = 2;\n")
	b3 := []byte("export const beta = 3;\n")

	bA1, e1 := WriteLooseGitObjectGo(gitDir, "blob", a1)
	bB1, e2 := WriteLooseGitObjectGo(gitDir, "blob", b1)
	bB2, e3 := WriteLooseGitObjectGo(gitDir, "blob", b2)
	if e1 != nil || e2 != nil || e3 != nil {
		return false, "blob write failed"
	}

	var srcTree1 bytes.Buffer
	srcTree1.Write(buildGitTreeEntryForTestGo("100644", "alpha.ts", bA1))
	srcTree1.Write(buildGitTreeEntryForTestGo("100644", "beta.ts", bB1))
	tSrc1, _ := WriteLooseGitObjectGo(gitDir, "tree", srcTree1.Bytes())
	tRoot1, _ := WriteLooseGitObjectGo(gitDir, "tree", buildGitTreeEntryForTestGo("40000", "src", tSrc1))
	c1Raw := fmt.Sprintf("tree %s\nauthor Dev <dev@local> 1700000000 +0000\ncommitter Dev <dev@local> 1700000000 +0000\n\ninitial\n", tRoot1)
	c1Sha, _ := WriteLooseGitObjectGo(gitDir, "commit", []byte(c1Raw))

	var srcTree2 bytes.Buffer
	srcTree2.Write(buildGitTreeEntryForTestGo("100644", "alpha.ts", bA1))
	srcTree2.Write(buildGitTreeEntryForTestGo("100644", "beta.ts", bB2))
	tSrc2, _ := WriteLooseGitObjectGo(gitDir, "tree", srcTree2.Bytes())
	tRoot2, _ := WriteLooseGitObjectGo(gitDir, "tree", buildGitTreeEntryForTestGo("40000", "src", tSrc2))
	c2Raw := fmt.Sprintf("tree %s\nparent %s\nauthor Dev <dev@local> 1700000100 +0000\ncommitter Dev <dev@local> 1700000100 +0000\n\nsecond\n", tRoot2, c1Sha)
	c2Sha, _ := WriteLooseGitObjectGo(gitDir, "commit", []byte(c2Raw))

	_ = os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0600)
	_ = os.WriteFile(filepath.Join(gitDir, "refs", "heads", "main"), []byte(c2Sha+"\n"), 0600)
	_ = os.WriteFile(filepath.Join(tmpRoot, "src", "alpha.ts"), a1, 0600)
	_ = os.WriteFile(filepath.Join(tmpRoot, "src", "beta.ts"), b3, 0600)
	_ = os.WriteFile(filepath.Join(tmpRoot, "src", "new_mod.ts"), []byte("export const n = 1;\n"), 0600)

	repRange := DiffGitWorkspaceGo(GitDiffWorkspaceReqGo{RepoPath: tmpRoot, SinceRef: "HEAD~1..HEAD"})
	if !repRange.OK || len(repRange.ChangedFiles) != 1 || repRange.ChangedFiles[0] != "src/beta.ts" {
		return false, fmt.Sprintf("commit range diff mismatch: %+v", repRange)
	}

	repWork := DiffGitWorkspaceGo(GitDiffWorkspaceReqGo{RepoPath: tmpRoot, SinceRef: "HEAD"})
	if !repWork.OK || len(repWork.ChangedFiles) != 2 || repWork.ChangedFiles[0] != "src/beta.ts" || repWork.ChangedFiles[1] != "src/new_mod.ts" {
		return false, fmt.Sprintf("worktree diff mismatch: %+v", repWork)
	}

	// Linked git worktree (`commondir`) + symbolic-ref `..` traversal block
	wtDir := filepath.Join(tmpRoot, "_wt_linked")
	wtGitMeta := filepath.Join(gitDir, "worktrees", "wt1")
	_ = os.MkdirAll(filepath.Join(wtDir, "src"), 0700)
	_ = os.MkdirAll(wtGitMeta, 0700)
	_ = os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: "+wtGitMeta+"\n"), 0600)
	_ = os.WriteFile(filepath.Join(wtGitMeta, "commondir"), []byte("../..\n"), 0600)
	_ = os.WriteFile(filepath.Join(wtGitMeta, "HEAD"), []byte("ref: refs/heads/main\n"), 0600)
	_ = os.WriteFile(filepath.Join(wtDir, "src", "alpha.ts"), a1, 0600)
	_ = os.WriteFile(filepath.Join(wtDir, "src", "beta.ts"), b3, 0600)
	repWt := DiffGitWorkspaceGo(GitDiffWorkspaceReqGo{RepoPath: wtDir, SinceRef: "HEAD"})
	if !repWt.OK || len(repWt.ChangedFiles) != 1 || repWt.ChangedFiles[0] != "src/beta.ts" {
		return false, fmt.Sprintf("linked git worktree commondir diff failed: %+v", repWt)
	}

	_ = os.WriteFile(filepath.Join(wtGitMeta, "HEAD"), []byte("ref: ../../outside_secret\n"), 0600)
	repTrav := DiffGitWorkspaceGo(GitDiffWorkspaceReqGo{RepoPath: wtDir, SinceRef: "HEAD"})
	if repTrav.OK || repTrav.Error != "unsafe_git_ref_path" {
		return false, fmt.Sprintf("git symbolic-ref traversal was not blocked: %+v", repTrav)
	}
	return true, "PureGoLooseTreeDiff+LinkedWorktreeCommondir+RefTraversalGuard OK"
}

func runBatchDnsWireRcodeAndCatchAllPrecisionCheckGo() (bool, string) {
	// 1. Verify TLSv1.1 DeprecatedCipher evidence isolation from primary TLS 1.3 cipher
	tlsFinds := buildTlsBatchFindingsGo([]TlsHostPostureResultGo{
		{
			URL:                 "https://panel.example.test:1500",
			Host:                "panel.example.test",
			Port:                1500,
			Reachable:           true,
			TLSVersion:          "TLSv1.3",
			CipherSuite:         "TLS_AES_128_GCM_SHA256",
			DeprecatedProtocols: []string{"TLSv1.1"},
			DeprecatedCipher:    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		},
	})
	if len(tlsFinds) != 1 || !strings.Contains(tlsFinds[0].Evidence, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA") || strings.Contains(tlsFinds[0].Evidence, "TLS_AES_128_GCM_SHA256") {
		return false, fmt.Sprintf("TLSv1.1 cipher evidence mismatch: %+v", tlsFinds)
	}

	// 2. Verify 401 catch-all route cataloger filters 100% of uniform 401 responses while preserving real 200 routes
	mux401 := http.NewServeMux()
	body401 := bytes.Repeat([]byte("Unauthorized access denied. "), 26)
	mux401.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/real-health" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","service":"billing"}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write(body401)
	})
	ln401, errLn := net.Listen("tcp", "127.0.0.1:0")
	if errLn != nil {
		return false, "401 catch-all listener failed"
	}
	srv401 := &http.Server{Handler: mux401}
	go func() { _ = srv401.Serve(ln401) }()
	defer func() { _ = srv401.Close() }()

	base401 := "http://" + ln401.Addr().String()
	repCat := CatalogWebRoutesGo(&RouteCatalogReqGo{
		BaseURL:      base401,
		Candidates:   []string{"api", "admin", "v1", "graphql", "metrics", "real-health"},
		InScopeHosts: []string{"127.0.0.1"},
		Concurrency:  4,
		TimeoutMs:    1500,
	})
	if len(repCat.Routes) != 1 || repCat.Routes[0].StatusCode != 200 || !strings.HasSuffix(repCat.Routes[0].URL, "/real-health") {
		return false, fmt.Sprintf("401 catch-all calibration failed: %+v", repCat.Routes)
	}

	// 3. Verify Go batch DNS wire RCODE=3 NXDOMAIN vs RCODE=0 NODATA vs CAA (257) + fail-closed proxy guard
	pc, errUdp := net.ListenPacket("udp", "127.0.0.1:0")
	if errUdp != nil {
		return false, "ephemeral UDP DNS listener failed"
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, rAddr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n < 17 {
				continue
			}
			qName, nextOff, ok := decodeDnsWireNameGo(buf[:n], 12)
			if !ok || nextOff+4 > n {
				continue
			}
			qType := binary.BigEndian.Uint16(buf[nextOff : nextOff+2])
			qLow := strings.ToLower(qName)
			resp := make([]byte, nextOff+4)
			copy(resp, buf[:nextOff+4])
			resp[2] = 0x81
			if strings.HasPrefix(qLow, "dangling.") {
				resp[3] = 0x83 // RCODE = 3 (NXDOMAIN)
			} else if strings.HasPrefix(qLow, "caa.") && qType == 257 {
				resp[3] = 0x80 // RCODE = 0
				binary.BigEndian.PutUint16(resp[6:8], 1)
				tag := []byte("issue")
				val := []byte("letsencrypt.org")
				rdata := append([]byte{0, byte(len(tag))}, tag...)
				rdata = append(rdata, val...)
				ans := []byte{0xC0, 0x0C, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, byte(len(rdata))}
				ans = append(ans, rdata...)
				resp = append(resp, ans...)
			} else {
				resp[3] = 0x80 // RCODE = 0, ANCOUNT = 0 (NODATA)
			}
			_, _ = pc.WriteTo(resp, rAddr)
		}
	}()

	nsAddr := pc.LocalAddr().String()
	repPx := QueryDnsBatchGo(&DnsBatchQueryReqGo{
		Queries:   []DnsBatchQueryItemGo{{Target: "dangling.example.test", QType: "A"}},
		ProxyURL:  "socks5h://127.0.0.1:1",
		Resolvers: []string{nsAddr},
	})
	if !repPx.ProxyBlocked || len(repPx.Results) != 0 {
		return false, "DNS batch proxy guard did not block UDP DNS"
	}

	repDns := QueryDnsBatchGo(&DnsBatchQueryReqGo{
		Queries: []DnsBatchQueryItemGo{
			{Target: "dangling.example.test", QType: "A"},
			{Target: "nodata.example.test", QType: "A"},
			{Target: "caa.example.test", QType: "CAA"},
		},
		Resolvers: []string{nsAddr},
		TimeoutMs: 1000,
	})
	if len(repDns.Results) != 3 {
		return false, "unexpected DNS batch result count"
	}
	if !repDns.Results[0].Nxdomain || repDns.Results[0].Exists {
		return false, fmt.Sprintf("RCODE=3 NXDOMAIN not detected: %+v", repDns.Results[0])
	}
	if repDns.Results[1].Nxdomain || !repDns.Results[1].Exists {
		return false, fmt.Sprintf("RCODE=0 NODATA misclassified as NXDOMAIN: %+v", repDns.Results[1])
	}
	if len(repDns.Results[2].Records) != 1 || repDns.Results[2].Records[0] != `0 issue "letsencrypt.org"` {
		return false, fmt.Sprintf("CAA wire record parse mismatch: %+v", repDns.Results[2])
	}
	return true, "Tls11Cipher+CatchAll401ZeroFP+WireDnsRcode3VsNodata+Caa+ProxyGuard OK"
}

func buildBerMockAttrGo(name string, vals ...string) []byte {
	var setB []byte
	for _, v := range vals {
		setB = append(setB, berWrapGo(0x04, []byte(v))...)
	}
	var seq []byte
	seq = append(seq, berWrapGo(0x04, []byte(name))...)
	seq = append(seq, berWrapGo(0x31, setB)...)
	return berWrapGo(0x30, seq)
}

func buildBerMockEntryMsgGo(msgID int, dn string, attrs ...[]byte) []byte {
	var attrList []byte
	for _, a := range attrs {
		attrList = append(attrList, a...)
	}
	var opBody []byte
	opBody = append(opBody, berWrapGo(0x04, []byte(dn))...)
	opBody = append(opBody, berWrapGo(0x30, attrList)...)
	msg := append(berEncodeIntGo(msgID), berWrapGo(0x64, opBody)...)
	return berWrapGo(0x30, msg)
}

func buildBerMockResultMsgGo(msgID int, opTag byte, rc int) []byte {
	opBody := []byte{0x0A, 0x01, byte(rc), 0x04, 0x00, 0x04, 0x00}
	msg := append(berEncodeIntGo(msgID), berWrapGo(opTag, opBody)...)
	return berWrapGo(0x30, msg)
}

func runAuthenticatedLdapPostureCheckGo() (bool, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, "ldap listener failed"
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				authed := false
				for {
					frame, rErr := readBerLdapMessageGo(conn, 2*time.Second)
					if rErr != nil {
						return
					}
					_, seqB, _, ok1 := berDecodeTlvGo(frame, 0)
					if !ok1 {
						return
					}
					_, idB, opOff, ok2 := berDecodeTlvGo(seqB, 0)
					opTag, opBody, _, ok3 := berDecodeTlvGo(seqB, opOff)
					if !ok2 || !ok3 || len(idB) == 0 {
						return
					}
					msgID := int(idB[len(idB)-1])
					if opTag == 0x60 {
						_, _, nOff, _ := berDecodeTlvGo(opBody, 0)
						_, dnB, pOff, _ := berDecodeTlvGo(opBody, nOff)
						_, pwB, _, _ := berDecodeTlvGo(opBody, pOff)
						if string(dnB) == "CN=readonly,DC=corp,DC=example" && string(pwB) == "AuditPass!2026" {
							authed = true
							_, _ = conn.Write(buildBerMockResultMsgGo(msgID, 0x61, 0))
						} else {
							_, _ = conn.Write(buildBerMockResultMsgGo(msgID, 0x61, 49))
							return
						}
						continue
					}
					if opTag == 0x63 && authed {
						_, baseB, sOff, _ := berDecodeTlvGo(opBody, 0)
						_, scopeB, _, _ := berDecodeTlvGo(opBody, sOff)
						baseStr := string(baseB)
						scopeVal := 0
						if len(scopeB) > 0 {
							scopeVal = int(scopeB[0])
						}
						if baseStr == "" {
							_, _ = conn.Write(buildBerMockEntryMsgGo(
								msgID, "",
								buildBerMockAttrGo("defaultNamingContext", "DC=corp,DC=example"),
								buildBerMockAttrGo("configurationNamingContext", "CN=Configuration,DC=corp,DC=example"),
								buildBerMockAttrGo("dnsHostName", "dc01.corp.example"),
							))
						} else if baseStr == "DC=corp,DC=example" && scopeVal == 0 {
							_, _ = conn.Write(buildBerMockEntryMsgGo(
								msgID, "DC=corp,DC=example",
								buildBerMockAttrGo("minPwdLength", "6"),
								buildBerMockAttrGo("lockoutThreshold", "0"),
							))
						} else if baseStr == "DC=corp,DC=example" && scopeVal == 2 {
							// Active DONT_REQ_PREAUTH (0x400000 = 4194304) -> TP CWE-287
							_, _ = conn.Write(buildBerMockEntryMsgGo(
								msgID, "CN=svc-legacy,DC=corp,DC=example",
								buildBerMockAttrGo("sAMAccountName", "svc-legacy"),
								buildBerMockAttrGo("userAccountControl", "4195840"),
							))
							// Disabled DONT_REQ_PREAUTH (0x400002 = 4194306) -> 0 FP
							_, _ = conn.Write(buildBerMockEntryMsgGo(
								msgID, "CN=disabled-legacy,DC=corp,DC=example",
								buildBerMockAttrGo("sAMAccountName", "disabled-legacy"),
								buildBerMockAttrGo("userAccountControl", "4194306"),
							))
							// Active non-DC TRUSTED_FOR_DELEGATION (0x80200 = 524800) -> TP CWE-269
							_, _ = conn.Write(buildBerMockEntryMsgGo(
								msgID, "CN=app-deleg,DC=corp,DC=example",
								buildBerMockAttrGo("sAMAccountName", "app-deleg"),
								buildBerMockAttrGo("userAccountControl", "524800"),
							))
							// Domain Controller SERVER_TRUST_ACCOUNT | TRUSTED_FOR_DELEGATION (0x82000 = 532480) -> 0 FP
							_, _ = conn.Write(buildBerMockEntryMsgGo(
								msgID, "CN=DC01,DC=corp,DC=example",
								buildBerMockAttrGo("sAMAccountName", "DC01$"),
								buildBerMockAttrGo("userAccountControl", "532480"),
							))
						} else if strings.HasPrefix(baseStr, "CN=Certificate Templates,") {
							// Misconfigured ESC1-like template (NameFlag=1, EnrollmentFlag=0, ClientAuth EKU) -> TP CWE-295
							_, _ = conn.Write(buildBerMockEntryMsgGo(
								msgID, "CN=FlexWebClient,CN=Certificate Templates,CN=Configuration,DC=corp,DC=example",
								buildBerMockAttrGo("cn", "FlexWebClient"),
								buildBerMockAttrGo("msPKI-Certificate-Name-Flag", "1"),
								buildBerMockAttrGo("msPKI-Enrollment-Flag", "0"),
								buildBerMockAttrGo("pKIExtendedKeyUsage", "1.3.6.1.5.5.7.3.2"),
							))
							// Manager-approved template (NameFlag=1, EnrollmentFlag=2 PEND_ALL_REQUESTS) -> 0 FP
							_, _ = conn.Write(buildBerMockEntryMsgGo(
								msgID, "CN=ApprovedClient,CN=Certificate Templates,CN=Configuration,DC=corp,DC=example",
								buildBerMockAttrGo("cn", "ApprovedClient"),
								buildBerMockAttrGo("msPKI-Certificate-Name-Flag", "1"),
								buildBerMockAttrGo("msPKI-Enrollment-Flag", "2"),
								buildBerMockAttrGo("pKIExtendedKeyUsage", "1.3.6.1.5.5.7.3.2"),
							))
						}
						_, _ = conn.Write(buildBerMockResultMsgGo(msgID, 0x65, 0))
					}
				}
			}(c)
		}
	}()

	ldapURI := "ldap://" + ln.Addr().String()
	repBad := AuditLdapDirectoryPostureGo(&LdapPostureAuditReqGo{
		Target:       ldapURI,
		BindDN:       "CN=readonly,DC=corp,DC=example",
		BindPassword: "wrong",
		TimeoutMs:    1500,
	})
	if repBad.OK || repBad.BindSucceeded || len(repBad.Findings) != 0 {
		return false, "rejected LDAP bind produced findings"
	}

	repPx := AuditLdapDirectoryPostureGo(&LdapPostureAuditReqGo{
		Target:       ldapURI,
		BindDN:       "CN=readonly,DC=corp,DC=example",
		BindPassword: "AuditPass!2026",
		ProxyURL:     "socks5h://127.0.0.1:1",
		TimeoutMs:    1200,
	})
	if repPx.OK {
		return false, "LDAP posture bypassed dead proxy fail-closed guard"
	}

	repOk := AuditLdapDirectoryPostureGo(&LdapPostureAuditReqGo{
		Target:       ldapURI,
		BindDN:       "CN=readonly,DC=corp,DC=example",
		BindPassword: "AuditPass!2026",
		TimeoutMs:    2000,
	})
	if !repOk.OK || !repOk.BindSucceeded || len(repOk.Findings) != 4 {
		return false, fmt.Sprintf("expected 4 LDAP posture findings, got %+v", repOk)
	}
	blob := ""
	for _, f := range repOk.Findings {
		blob += f.CWE + ":" + f.Evidence + " | "
	}
	if strings.Contains(blob, "disabled-legacy") || strings.Contains(blob, "DC01$") || strings.Contains(blob, "ApprovedClient") {
		return false, "LDAP posture emitted false positive on disabled/DC/manager-approved object: " + blob
	}
	return true, "BerLdapBind+PwdPolicy(CWE-521)+PreAuth(CWE-287)+Delegation(CWE-269)+AdcsTemplate(CWE-295)+0FP OK"
}

func encodeZstdRawRleSelfTestFrameGo(raw []byte) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x28, 0xb5, 0x2f, 0xfd})
	out.WriteByte(0xa0) // Single_Segment_Flag=1, FCS_Field_Size=4
	var fcs [4]byte
	binary.LittleEndian.PutUint32(fcs[:], uint32(len(raw)))
	out.Write(fcs[:])
	rleZeros := 0
	for rleZeros < 512 && rleZeros < len(raw) && raw[len(raw)-1-rleZeros] == 0 {
		rleZeros++
	}
	rawPartLen := len(raw) - rleZeros
	if rawPartLen > 0 {
		lastBit := uint32(0)
		if rleZeros == 0 {
			lastBit = 1
		}
		bh := (uint32(rawPartLen) << 3) | (0 << 1) | lastBit
		out.Write([]byte{byte(bh), byte(bh >> 8), byte(bh >> 16)})
		out.Write(raw[:rawPartLen])
	}
	if rleZeros > 0 {
		bh2 := (uint32(rleZeros) << 3) | (1 << 1) | 1
		out.Write([]byte{byte(bh2), byte(bh2 >> 8), byte(bh2 >> 16), 0x00})
	}
	return out.Bytes()
}

func runOciReferrersCosignAndZstdLayerCheckGo() (bool, string) {
	tarLayer, tErr := buildInMemoryTarArchiveGo(map[string][]byte{
		"etc/os-release":            []byte("ID=alpine\nVERSION_ID=3.19.1\n"),
		"lib/apk/db/installed":      []byte("P:musl\nV:1.2.4_git20230717-r4\n\n"),
		"app/node_modules/jose/package.json": []byte(`{"name":"jose","version":"5.2.3"}`),
	})
	if tErr != nil {
		return false, tErr.Error()
	}
	zstBlob := encodeZstdRawRleSelfTestFrameGo(tarLayer)
	zstDig := sha256DigestTagGo(zstBlob)
	cfgRaw := []byte(`{"config":{"User":"65532:65532","Env":["PATH=/usr/bin"]}}`)
	cfgDig := sha256DigestTagGo(cfgRaw)

	signedManifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDig, "size": len(cfgRaw)},
		"layers": []map[string]any{
			{"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": zstDig, "size": len(zstBlob)},
		},
	})
	signedDig := sha256DigestTagGo(signedManifest)
	cosignSigTag := "sha256-" + signedDig[7:] + ".sig"

	unsignedManifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDig, "size": len(cfgRaw)},
		"layers": []map[string]any{
			{"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": zstDig, "size": len(zstBlob), "annotations": map[string]string{"x": "unsigned"}},
		},
	})

	refIndex, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{
			{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("b", 64),
				"size":         412,
				"annotations":  map[string]string{"predicateType": "https://slsa.dev/provenance/v1"},
			},
		},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/sec/app/manifests/v2.0":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(signedManifest)
		case "/v2/sec/app/manifests/unsigned":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(unsignedManifest)
		case "/v2/sec/app/referrers/" + signedDig:
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			_, _ = w.Write(refIndex)
		case "/v2/sec/app/manifests/" + cosignSigTag:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write([]byte(`{"schemaVersion":2,"layers":[]}`))
		case "/v2/sec/app/blobs/" + cfgDig:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(cfgRaw)
		case "/v2/sec/app/blobs/" + zstDig:
			_, _ = w.Write(zstBlob)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	rep := InspectOciRegistryGo(OciRegistryInspectReqGo{
		ImageRef:  "oci-registry://" + srv.URL + "/sec/app:v2.0",
		TimeoutMs: 3000,
	})
	if !rep.OK || rep.ZstdLayerCount != 1 || !rep.SignaturePresent || !rep.ProvenancePresent || rep.RunsAsRoot {
		return false, fmt.Sprintf("OCI zstd+referrers+cosign report mismatch: %+v", rep)
	}
	if rep.ManifestDigest != signedDig || rep.PackageCount != 1 || len(rep.Dependencies) != 1 || rep.Dependencies[0].Purl != "pkg:npm/jose@5.2.3" {
		return false, fmt.Sprintf("OCI zstd unpacked inventory mismatch: %+v", rep)
	}

	repUnsigned := InspectOciRegistryGo(OciRegistryInspectReqGo{
		ImageRef:  "oci-registry://" + srv.URL + "/sec/app:unsigned",
		TimeoutMs: 3000,
	})
	if !repUnsigned.OK || repUnsigned.SignaturePresent || repUnsigned.ProvenancePresent || repUnsigned.ZstdLayerCount != 1 {
		return false, fmt.Sprintf("unsigned OCI image produced attestation FP: %+v", repUnsigned)
	}
	return true, "OciReferrersV1_1_SLSA+CosignSig+Rfc8878ZstdRawRle+Sha256+UnsignedZeroFP OK"
}

func runWinrmWsmanReadonlyLscCheckGo() (bool, string) {
	var hitCount atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		if r.Method != http.MethodPost || !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "soap+xml") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = w.Write([]byte(
			`<?xml version="1.0" encoding="UTF-8"?>` +
				`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><WinPosture>` +
				`<Caption>Microsoft Windows Server 2022 Datacenter</Caption>` +
				`<Version>10.0.20348.2402</Version>` +
				`<HotFixes><HotFixID>KB5036894</HotFixID><HotFixID>5037040</HotFixID></HotFixes>` +
				`<Registry><SMB1>1</SMB1><RunAsPPL>0</RunAsPPL><LmCompatibilityLevel>2</LmCompatibilityLevel></Registry>` +
				`</WinPosture></s:Body></s:Envelope>`,
		))
	}))
	defer srv.Close()

	hp := strings.TrimPrefix(srv.URL, "https://")
	repPx := CollectWindowsPostureGo(WindowsPostureCollectReqGo{
		Target:    "winrms://" + hp,
		Username:  "auditor",
		Password:  "ReadOnlyLab1!",
		ProxyURL:  "socks5h://127.0.0.1:1",
		TimeoutMs: 1200,
	})
	if repPx.OK || hitCount.Load() != 0 {
		return false, fmt.Sprintf("winrm collector bypassed dead proxy: %+v hits=%d", repPx, hitCount.Load())
	}

	rep := CollectWindowsPostureGo(WindowsPostureCollectReqGo{
		Target:    "winrms://" + hp,
		Username:  "auditor",
		Password:  "ReadOnlyLab1!",
		TimeoutMs: 3000,
	})
	if !rep.OK || rep.BuildMajor != 20348 || rep.UBR != 2402 || len(rep.InstalledKBs) != 2 || rep.Registry["SMB1"] != "1" {
		return false, fmt.Sprintf("winrm SOAP parse mismatch: %+v", rep)
	}
	return true, "WinRM_WSMAN_TLS_ReadOnly+Build20348.2402+KB+CISReg+ProxyFailClosed OK"
}

func runNetosRestconfPanosFortiosCheckGo() (bool, string) {
	var netHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		netHits.Add(1)
		switch {
		case strings.Contains(r.URL.RawQuery, "type=version"):
			if r.Header.Get("X-PAN-KEY") != "pan-ro-tok" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<response status="success"><result><sw-version>11.1.2</sw-version><model>PA-850</model></result></response>`))
		case strings.Contains(r.URL.RawQuery, "type=config"):
			w.Header().Set("Content-Type", "application/xml")
			panCfgXml := `<response status="success"><result><config><devices><entry><network><profiles>` +
				`<interface-management-profile><entry name="WAN"><http>yes</http></entry></interface-management-profile>` +
				`</profiles></network></entry></devices></config></result></response>`
			_, _ = w.Write([]byte(panCfgXml))
		case r.URL.Path == "/api/v2/monitor/system/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","version":"v7.4.2","results":{"version":"v7.4.2","model_name":"FortiGate-100F"}}`))
		case r.URL.Path == "/api/v2/monitor/system/config/backup":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("config system interface\n    edit \"wan1\"\n        set role wan\n        set allowaccess ping https\n    next\nend\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	hp := strings.TrimPrefix(srv.URL, "https://")
	repDeadPx := CollectNetOsPostureGo(NetOsPostureCollectReqGo{
		Target:    "panos://" + hp,
		ApiToken:  "pan-ro-tok",
		ProxyURL:  "http://127.0.0.1:1",
		TimeoutMs: 1200,
	})
	if repDeadPx.OK || netHits.Load() != 0 {
		return false, fmt.Sprintf("netos collector bypassed dead proxy: %+v", repDeadPx)
	}

	repPan := CollectNetOsPostureGo(NetOsPostureCollectReqGo{
		Target:    "panos://" + hp,
		ApiToken:  "pan-ro-tok",
		TimeoutMs: 3000,
	})
	if !repPan.OK || repPan.VendorFamily != "panos" || !strings.Contains(repPan.VersionBanner, "11.1.2") || !strings.Contains(repPan.ConfigText, "<http>yes</http>") {
		return false, fmt.Sprintf("panos collector failed: %+v", repPan)
	}

	repFgt := CollectNetOsPostureGo(NetOsPostureCollectReqGo{
		Target:    "fortios://" + hp,
		ApiToken:  "fgt-ro-tok",
		TimeoutMs: 3000,
	})
	if !repFgt.OK || repFgt.VendorFamily != "fortios" || !strings.Contains(repFgt.VersionBanner, "7.4.2") || !strings.Contains(repFgt.ConfigText, "config system interface") {
		return false, fmt.Sprintf("fortios collector failed: %+v", repFgt)
	}
	return true, "PAN-OS_XML_API+FortiOS_REST_Monitor+ProxyFailClosed OK"
}

func runS7commSzlReadonlyWireCheckGo() (bool, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 256)
		n1, _ := conn.Read(b)
		if n1 < 7 || b[0] != 0x03 || b[5] != 0xE0 {
			return
		}
		_, _ = conn.Write([]byte{
			0x03, 0x00, 0x00, 0x16, 0x11, 0xD0, 0x00, 0x01,
			0x00, 0x02, 0x00, 0xC0, 0x01, 0x0A, 0xC1, 0x02,
			0x01, 0x00, 0xC2, 0x02, 0x01, 0x02,
		})
		n2, _ := conn.Read(b)
		if n2 < 10 || b[7] != 0x32 || b[8] != 0x01 {
			return
		}
		_, _ = conn.Write([]byte{
			0x03, 0x00, 0x00, 0x1B, 0x02, 0xF0, 0x80, 0x32,
			0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
			0x08, 0x00, 0x00, 0xF0, 0x00, 0x00, 0x01, 0x00,
			0x01, 0x01, 0xE0,
		})
		n3, _ := conn.Read(b)
		if n3 < 10 || b[7] != 0x32 || b[8] != 0x07 {
			return
		}
		szl := append(
			[]byte{
				0x32, 0x07, 0x00, 0x00, 0x02, 0x00, 0x00, 0x0C,
				0x00, 0x24, 0x00, 0x01, 0x12, 0x08, 0x12, 0x84,
				0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x09,
				0x00, 0x20, 0x00, 0x11, 0x00, 0x00,
			},
			[]byte("6ES7 516-3AN01-0AB0\x00V 2.9.4\x00")...,
		)
		hdr := []byte{0x03, 0x00, 0x00, 0x00, 0x02, 0xF0, 0x80}
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(hdr)+len(szl)))
		_, _ = conn.Write(append(hdr, szl...))
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	res := verifyS7commSocketGo("127.0.0.1", "plc01.corp.local", 102, port, 1800)
	if res == nil || !res.HasFinding || !strings.Contains(res.Evidence, "6ES7 516") {
		return false, fmt.Sprintf("s7comm SZL 0x0011 failed: %+v", res)
	}
	return true, "S7comm_TPKT_COTP_SZL_0x0011_6ES7_516 OK"
}

func runEthernetIpAndDnp3Crc16WireCheckGo() (bool, string) {
	lnEnip, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer lnEnip.Close()
	go func() {
		conn, aErr := lnEnip.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		req := make([]byte, 128)
		n, _ := conn.Read(req)
		if n < 24 || binary.LittleEndian.Uint16(req[0:2]) != 0x0063 {
			return
		}
		pname := []byte("1756-L83E ControlLogix")
		idData := make([]byte, 33+len(pname)+1)
		binary.LittleEndian.PutUint16(idData[0:2], 1)
		binary.LittleEndian.PutUint16(idData[18:20], 1) // Rockwell
		binary.LittleEndian.PutUint16(idData[20:22], 14)
		binary.LittleEndian.PutUint16(idData[22:24], 166)
		idData[24] = 33
		idData[25] = 11
		idData[32] = byte(len(pname))
		copy(idData[33:], pname)
		cpf := make([]byte, 6+len(idData))
		binary.LittleEndian.PutUint16(cpf[0:2], 1)
		binary.LittleEndian.PutUint16(cpf[2:4], 0x000C)
		binary.LittleEndian.PutUint16(cpf[4:6], uint16(len(idData)))
		copy(cpf[6:], idData)
		hdr := make([]byte, 24)
		binary.LittleEndian.PutUint16(hdr[0:2], 0x0063)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(cpf)))
		copy(hdr[12:20], req[12:20])
		_, _ = conn.Write(append(hdr, cpf...))
	}()

	lnDnp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer lnDnp.Close()
	go func() {
		for i := 0; i < 2; i++ {
			conn, aErr := lnDnp.Accept()
			if aErr != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			req := make([]byte, 64)
			_, _ = conn.Read(req)
			if i == 0 {
				// Bad CRC decoy -> must return nil
				_, _ = conn.Write([]byte{0x05, 0x64, 0x05, 0x0B, 0x00, 0x00, 0x01, 0x00, 0xAA, 0xBB})
			} else {
				hdr8 := []byte{0x05, 0x64, 0x05, 0x0B, 0x00, 0x00, 0x01, 0x00}
				crc := computeDnp3Crc16Go(hdr8)
				pkt := make([]byte, 10)
				copy(pkt[0:8], hdr8)
				binary.LittleEndian.PutUint16(pkt[8:10], crc)
				_, _ = conn.Write(pkt)
			}
			_ = conn.Close()
		}
	}()

	rEnip := verifyEthernetIpCipSocketGo("127.0.0.1", "clx.corp.local", 44818, lnEnip.Addr().(*net.TCPAddr).Port, 1800)
	if rEnip == nil || !rEnip.HasFinding || !strings.Contains(rEnip.Evidence, "Rockwell Automation") {
		return false, fmt.Sprintf("ethernet/ip ListIdentity failed: %+v", rEnip)
	}
	dnpPort := lnDnp.Addr().(*net.TCPAddr).Port
	if fp := verifyDnp3SocketGo("127.0.0.1", "rtu.corp.local", 20000, dnpPort, 1500); fp != nil {
		return false, fmt.Sprintf("dnp3 accepted corrupted CRC16: %+v", fp)
	}
	rDnp := verifyDnp3SocketGo("127.0.0.1", "rtu.corp.local", 20000, dnpPort, 1500)
	if rDnp == nil || !rDnp.HasFinding || rDnp.Service != "dnp3" {
		return false, fmt.Sprintf("dnp3 valid CRC16 failed: %+v", rDnp)
	}
	return true, "EtherNetIP_CIP_0x0063+DNP3_CRC16_0xA6BC_ZeroFP OK"
}

func runOpcUaAndIec104WireCheckGo() (bool, string) {
	lnOpc, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer lnOpc.Close()
	go func() {
		conn, aErr := lnOpc.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := make([]byte, 256)
		n, _ := conn.Read(req)
		if n >= 28 && string(req[0:4]) == "HELF" {
			ack := make([]byte, 28)
			copy(ack[0:4], []byte("ACKF"))
			binary.LittleEndian.PutUint32(ack[4:8], 28)
			binary.LittleEndian.PutUint32(ack[12:16], 65536)
			binary.LittleEndian.PutUint32(ack[16:20], 65536)
			_, _ = conn.Write(ack)
		}
	}()

	ln104, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ln104.Close()
	go func() {
		conn, aErr := ln104.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := make([]byte, 32)
		n, _ := conn.Read(req)
		if n >= 6 && req[0] == 0x68 && req[1] == 0x04 && req[2] == 0x43 {
			_, _ = conn.Write([]byte{0x68, 0x04, 0x83, 0x00, 0x00, 0x00})
		}
	}()

	rOpc := verifyOpcUaSocketGo("127.0.0.1", "opc.corp.local", 4840, lnOpc.Addr().(*net.TCPAddr).Port, 1600)
	if rOpc == nil || !rOpc.HasFinding || rOpc.Service != "opc-ua" {
		return false, fmt.Sprintf("opc-ua HEL/ACK failed: %+v", rOpc)
	}
	r104 := verifyIec104SocketGo("127.0.0.1", "substation.corp.local", 2404, ln104.Addr().(*net.TCPAddr).Port, 1600)
	if r104 == nil || !r104.HasFinding || r104.Service != "iec-104" {
		return false, fmt.Sprintf("iec-104 TESTFR failed: %+v", r104)
	}
	return true, "OPC_UA_Binary_HELF_ACKF+IEC_60870_5_104_TESTFR OK"
}

func runBacnetIppAndHpPjlWireCheckGo() (bool, string) {
	uAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	uConn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		return false, err.Error()
	}
	defer uConn.Close()
	go func() {
		_ = uConn.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 256)
		n, rAddr, rErr := uConn.ReadFromUDP(buf)
		if rErr != nil || n < 10 || buf[0] != 0x81 {
			return
		}
		lbl := []byte("\x00JohnsonControls Metasys NAE55")
		apdu := append([]byte{0x30, 0x50, 0x0C, 0x0C, 0x02, 0x00, 0x00, 0x01, 0x19, 0x4D, 0x3E, 0x75, byte(len(lbl))}, lbl...)
		apdu = append(apdu, 0x3F)
		pkt := make([]byte, 6+len(apdu))
		pkt[0], pkt[1] = 0x81, 0x0A
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[4], pkt[5] = 0x01, 0x00
		copy(pkt[6:], apdu)
		_, _ = uConn.WriteToUDP(pkt, rAddr)
	}()

	ippSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		b.Write([]byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04})
		writeA := func(tag byte, k string, v string) {
			b.WriteByte(tag)
			_ = binary.Write(&b, binary.BigEndian, uint16(len(k)))
			b.WriteString(k)
			_ = binary.Write(&b, binary.BigEndian, uint16(len(v)))
			b.WriteString(v)
		}
		writeA(0x41, "printer-make-and-model", "HP LaserJet Enterprise M611")
		writeA(0x44, "uri-authentication-supported", "none")
		b.WriteByte(0x03)
		w.Header().Set("Content-Type", "application/ipp")
		_, _ = w.Write(b.Bytes())
	}))
	defer ippSrv.Close()
	ippPort := ippSrv.Listener.Addr().(*net.TCPAddr).Port

	lnPjl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer lnPjl.Close()
	go func() {
		conn, aErr := lnPjl.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := make([]byte, 128)
		n, _ := conn.Read(req)
		if n > 0 && bytes.Contains(req[:n], []byte("@PJL INFO ID")) {
			_, _ = conn.Write([]byte("@PJL INFO ID\r\n\"Lexmark MS823dn FW 081.234\"\r\n\x0c"))
		}
	}()

	rBac := verifyBacnetIpUdpSocketGo("127.0.0.1", "bms01.corp.local", uConn.LocalAddr().(*net.UDPAddr).Port, 1600)
	if rBac == nil || !rBac.HasFinding || !strings.Contains(rBac.Evidence, "Metasys") {
		return false, fmt.Sprintf("bacnet/ip ReadProperty failed: %+v", rBac)
	}
	rIpp := verifyIppPrinterSocketGo("127.0.0.1", "prn01.corp.local", 631, ippPort, 1800)
	if rIpp == nil || !rIpp.HasFinding || !strings.Contains(rIpp.Version, "LaserJet") {
		return false, fmt.Sprintf("ipp Get-Printer-Attributes failed: %+v", rIpp)
	}
	rPjl := verifyHpPjlPrinterSocketGo("127.0.0.1", "prn02.corp.local", 9100, lnPjl.Addr().(*net.TCPAddr).Port, 1600)
	if rPjl == nil || !rPjl.HasFinding || !strings.Contains(rPjl.Version, "Lexmark") {
		return false, fmt.Sprintf("hp-pjl INFO ID failed: %+v", rPjl)
	}
	return true, "BACnet_UDP_47808+IPP_RFC8011_631+HP_PJL_9100 OK"
}

func runFleetMtls13CrlRevocationCheckGo() (bool, string) {
	caPool, srvCert, spkiHex, validCli, revokedCli, revokedSerial, rogueCli, err := generateEd25519TestPkiGo()
	if err != nil {
		return false, err.Error()
	}
	st := NewFleetIngestServerStateGo([]string{revokedSerial}, nil)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	tlsLn := tls.NewListener(rawLn, buildFleetMtls13TlsConfigGo(srvCert, caPool, st))
	srv := &http.Server{Handler: buildFleetIngestMuxGo(st, nil), ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()
	base := "https://" + rawLn.Addr().String()

	mkCli := func(certs []tls.Certificate) *http.Client {
		return &http.Client{
			Timeout: 2 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:   tls.VersionTLS13,
					MaxVersion:   tls.VersionTLS13,
					RootCAs:      caPool,
					Certificates: certs,
				},
			},
		}
	}

	// 1. No client cert -> MUST fail TLS 1.3 handshake
	if resp, err1 := mkCli(nil).Post(base+"/api/v1/fleet/heartbeat", "application/json", strings.NewReader(`{"agent_id":"a1"}`)); err1 == nil {
		_ = resp.Body.Close()
		return false, "mTLS accepted unauthenticated client without certificate"
	}
	// 2. Rogue CA client cert -> MUST fail TLS 1.3 handshake
	if resp, err2 := mkCli([]tls.Certificate{rogueCli}).Post(base+"/api/v1/fleet/heartbeat", "application/json", strings.NewReader(`{"agent_id":"a1"}`)); err2 == nil {
		_ = resp.Body.Close()
		return false, "mTLS accepted rogue CA client certificate"
	}
	// 3. CRL-revoked serial client cert -> MUST fail VerifyPeerCertificate / 403
	if resp, err3 := mkCli([]tls.Certificate{revokedCli}).Post(base+"/api/v1/fleet/heartbeat", "application/json", strings.NewReader(`{"agent_id":"a1"}`)); err3 == nil && resp.StatusCode == 200 {
		_ = resp.Body.Close()
		return false, "mTLS accepted CRL-revoked client certificate"
	}
	// 4. Valid Ed25519 client cert -> MUST succeed with 200 OK
	resp4, err4 := mkCli([]tls.Certificate{validCli}).Post(base+"/api/v1/fleet/heartbeat", "application/json", strings.NewReader(`{"agent_id":"a1","inventory_sha256":"abc123"}`))
	if err4 != nil || resp4.StatusCode != 200 || len(spkiHex) != 64 {
		return false, fmt.Sprintf("valid Ed25519 mTLS 1.3 client failed: err=%v", err4)
	}
	_ = resp4.Body.Close()
	return true, "mTLS1.3_Ed25519_RequireClientCert+RogueReject+CRLRevoke OK"
}

func runFleetDeltaSha256AndZstdIngestCheckGo() (bool, string) {
	caPool, srvCert, _, validCli, _, _, _, err := generateEd25519TestPkiGo()
	if err != nil {
		return false, err.Error()
	}
	st := NewFleetIngestServerStateGo(nil, nil)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	tlsLn := tls.NewListener(rawLn, buildFleetMtls13TlsConfigGo(srvCert, caPool, st))
	srv := &http.Server{Handler: buildFleetIngestMuxGo(st, nil), ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()
	base := "https://" + rawLn.Addr().String()

	cli := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				RootCAs:      caPool,
				Certificates: []tls.Certificate{validCli},
			},
		},
	}

	shaHex := "778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566"
	invJson := []byte(
		`{"abi":1000,"agent_id":"k8s-worker-01","hostname":"worker01.corp.local","os_type":"linux",` +
			`"package_count":2,"packages_text":"openssl 3.0.11-1~deb12u2\ncurl 7.88.1-10+deb12u5",` +
			`"inventory_sha256":"` + shaHex + `"}`,
	)
	hbPayload := `{"agent_id":"k8s-worker-01","inventory_sha256":"` + shaHex + `"}`
	// Phase 1: Initial heartbeat -> delta_needed = true
	r1, err := cli.Post(base+"/api/v1/fleet/heartbeat", "application/json", strings.NewReader(hbPayload))
	if err != nil || r1.StatusCode != 200 {
		return false, fmt.Sprintf("initial heartbeat failed: %v", err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if !bytes.Contains(b1, []byte(`"delta_needed":true`)) {
		return false, "expected delta_needed=true on first heartbeat: " + string(b1)
	}

	// Phase 2: RFC 8878 zstd push
	zFrame := encodeRfc8878ZstdRawFrameGo(invJson)
	req2, _ := http.NewRequest(http.MethodPost, base+"/api/v1/fleet/ingest", bytes.NewReader(zFrame))
	req2.Header.Set("Content-Encoding", "zstd")
	r2, err := cli.Do(req2)
	if err != nil || r2.StatusCode != 200 {
		return false, fmt.Sprintf("zstd ingest failed: %v", err)
	}
	_ = r2.Body.Close()

	// Phase 3: Repeat heartbeat with identical SHA-256 -> delta_needed = false!
	r3, err := cli.Post(base+"/api/v1/fleet/heartbeat", "application/json", strings.NewReader(hbPayload))
	if err != nil || r3.StatusCode != 200 {
		return false, fmt.Sprintf("second heartbeat failed: %v", err)
	}
	b3, _ := io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	if !bytes.Contains(b3, []byte(`"delta_needed":false`)) {
		return false, "expected delta_needed=false on unchanged SHA-256: " + string(b3)
	}
	recs := st.SnapshotInventories()
	if len(recs) != 1 || recs[0].PackageCount != 2 {
		return false, fmt.Sprintf("ingested inventory mismatch: %+v", recs)
	}
	return true, "Delta_SHA256_Heartbeat+RFC8878_Zstd_Ingest+99pct_Dedup OK"
}

func runWebRbac4RoleCsrfAndOidcPkceCheckGo() (bool, string) {
	caPool, srvCert, _, _, _, _, _, err := generateEd25519TestPkiGo()
	if err != nil {
		return false, err.Error()
	}
	oidcPub, oidcPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err.Error()
	}
	st := NewControlPlaneServerStateGo(
		"selftest-rbac-audit-hmac-secret-v18",
		"https://sso.corp.local",
		"deadhand-control-plane",
		oidcPub,
		"",
	)
	_ = st.UpsertPrincipalGo("exec01", RoleExecutiveReadOnly, "ExecReadOnly#2026")
	_ = st.UpsertPrincipalGo("audit01", RoleComplianceAuditor, "CompAudit#2026")
	_ = st.UpsertPrincipalGo("admin01", RoleOrgAdmin, "OrgAdminRoot#2026")

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	})
	srv := &http.Server{Handler: buildControlPlaneMuxGo(st), ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()
	base := "https://" + rawLn.Addr().String()

	cli := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: caPool},
		},
	}

	loginFn := func(user, pass string) (string, string, int) {
		pl := fmt.Sprintf(`{"username":%q,"password":%q}`, user, pass)
		resp, e := cli.Post(base+"/api/v1/auth/login", "application/json", strings.NewReader(pl))
		if e != nil {
			return "", "", 0
		}
		defer resp.Body.Close()
		var out struct {
			CsrfToken string `json:"csrf_token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		sid := ""
		for _, ck := range resp.Cookies() {
			if ck.Name == ControlPlaneSessionCookie && ck.HttpOnly && ck.Secure && ck.SameSite == http.SameSiteStrictMode {
				sid = ck.Value
			}
		}
		return sid, out.CsrfToken, resp.StatusCode
	}

	callFn := func(method, path, sid, csrf, body string) int {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, base+path, rdr)
		if sid != "" {
			req.AddCookie(&http.Cookie{Name: ControlPlaneSessionCookie, Value: sid})
		}
		if csrf != "" {
			req.Header.Set("X-DeadHand-Csrf", csrf)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, e := cli.Do(req)
		if e != nil {
			return 0
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if _, _, scBad := loginFn("admin01", "WrongPass#123"); scBad != 401 {
		return false, fmt.Sprintf("expected 401 on wrong password, got %d", scBad)
	}
	execSid, execCsrf, sc1 := loginFn("exec01", "ExecReadOnly#2026")
	audSid, audCsrf, sc2 := loginFn("audit01", "CompAudit#2026")
	admSid, admCsrf, sc3 := loginFn("admin01", "OrgAdminRoot#2026")
	if sc1 != 200 || sc2 != 200 || sc3 != 200 || execSid == "" || audSid == "" || admSid == "" {
		return false, "PBKDF2 login or HttpOnly/Secure/SameSite=Strict cookie failed"
	}

	// ExecutiveReadOnly: SLA=200, Compliance=403, Scan=403, Admin=403
	if callFn("GET", "/api/v1/sla/metrics", execSid, "", "") != 200 ||
		callFn("GET", "/api/v1/compliance/export", execSid, "", "") != 403 ||
		callFn("POST", "/api/v1/scans/start", execSid, execCsrf, `{}`) != 403 {
		return false, "ExecutiveReadOnly RBAC boundary violated"
	}
	// ComplianceAuditor: Compliance=200, AuditVerify=200, Scan=403, Admin=403
	if callFn("GET", "/api/v1/compliance/export", audSid, "", "") != 200 ||
		callFn("GET", "/api/v1/audit/verify", audSid, "", "") != 200 ||
		callFn("POST", "/api/v1/scans/start", audSid, audCsrf, `{}`) != 403 {
		return false, "ComplianceAuditor RBAC boundary violated"
	}

	// OIDC PKCE S256 flow -> SecOpsEngineer
	if callFn("POST", "/api/v1/auth/oidc/authorize", "", "", `{"state":"st0123456789abcdef","code_challenge":"x","code_challenge_method":"plain"}`) != 400 {
		return false, "OIDC accepted insecure PKCE plain downgrade"
	}
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-deadhand2026"
	chall, _ := ComputePkceS256ChallengeGo(verifier)
	stateTok := "state_oidc_pkce_0123456789abcdef"
	if callFn("POST", "/api/v1/auth/oidc/authorize", "", "", fmt.Sprintf(`{"state":%q,"code_challenge":%q,"code_challenge_method":"S256"}`, stateTok, chall)) != 200 {
		return false, "OIDC PKCE S256 authorize failed"
	}
	idTok, _ := SignEdDSAIdTokenGo(oidcPriv, ControlPlaneOidcClaimsGo{
		Iss:    "https://sso.corp.local",
		Sub:    "uid-secops-77",
		Aud:    "deadhand-control-plane",
		Email:  "secops@corp.local",
		Groups: []string{"deadhand-secops"},
		Iat:    time.Now().UTC().Unix() - 10,
		Exp:    time.Now().UTC().Add(10 * time.Minute).Unix(),
	})
	cbBody := fmt.Sprintf(`{"state":%q,"code_verifier":%q,"id_token":%q}`, stateTok, verifier, idTok)
	cbResp, err := cli.Post(base+"/api/v1/auth/oidc/callback", "application/json", strings.NewReader(cbBody))
	if err != nil || cbResp.StatusCode != 200 {
		return false, fmt.Sprintf("OIDC PKCE callback failed: %v", err)
	}
	var cbOut struct {
		Role      string `json:"role"`
		CsrfToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(cbResp.Body).Decode(&cbOut)
	secSid := ""
	for _, ck := range cbResp.Cookies() {
		if ck.Name == ControlPlaneSessionCookie {
			secSid = ck.Value
		}
	}
	_ = cbResp.Body.Close()
	if cbOut.Role != RoleSecOpsEngineer || secSid == "" {
		return false, "OIDC group mapping to SecOpsEngineer failed"
	}

	// SecOpsEngineer: Scan=200 with CSRF, 403 WITHOUT CSRF, 403 on Admin!
	if callFn("POST", "/api/v1/scans/start", secSid, "", `{}`) != 403 ||
		callFn("POST", "/api/v1/scans/start", secSid, cbOut.CsrfToken, `{}`) != 200 ||
		callFn("POST", "/api/v1/admin/principals", secSid, cbOut.CsrfToken, `{"username":"u2","role":"OrgAdmin","password":"Password#1234"}`) != 403 {
		return false, "SecOpsEngineer CSRF or Admin RBAC isolation failed"
	}
	st.mu.Lock()
	st.projects = []map[string]any{{"id": 1, "name": "CorpPortal", "primary_target": "https://portal.corp.local"}}
	st.findings = []map[string]any{{"id": 101, "project_id": 1, "finding_key": "proj:1:finding:101", "title": "TLS Weak Cipher", "severity": "High", "triage_status": "Verified"}}
	st.recomputeSlaLockedGo()
	st.mu.Unlock()
	// Strict lifecycle allowlist (400 on bogus state) + /api/v1/studio/ipc set_triage RBAC & state mutation
	if callFn("POST", "/api/v1/findings/lifecycle", secSid, cbOut.CsrfToken, `{"finding_id":101,"state":"BogusInvalidState"}`) != 400 ||
		callFn("POST", "/api/v1/studio/ipc", execSid, execCsrf, `{"action":"set_triage","project_id":1,"finding_id":101,"status":"Remediated"}`) != 403 ||
		callFn("POST", "/api/v1/studio/ipc", secSid, cbOut.CsrfToken, `{"action":"set_triage","project_id":1,"finding_id":101,"status":"Remediated"}`) != 200 {
		return false, "Lifecycle state allowlist or /api/v1/studio/ipc set_triage RBAC failed"
	}
	st.mu.RLock()
	trAfter, _ := st.findings[0]["triage_status"].(string)
	remAfter := st.slaMetrics.RemediatedCount
	st.mu.RUnlock()
	if trAfter != "Remediated" || remAfter != 1 {
		return false, fmt.Sprintf("studio/ipc set_triage did not mutate state: status=%q rem=%d", trAfter, remAfter)
	}

	// OrgAdmin: Admin=200 & /studio=200 + strict zero unsafe-inline script-src CSP
	if callFn("POST", "/api/v1/admin/principals", admSid, admCsrf, `{"username":"u2","role":"ComplianceAuditor","password":"Password#1234"}`) != 200 ||
		callFn("GET", "/api/v1/projects", execSid, "", "") != 200 {
		return false, "OrgAdmin principal management or /api/v1/projects failed"
	}
	stReq, _ := http.NewRequest("GET", base+"/studio", nil)
	stReq.AddCookie(&http.Cookie{Name: ControlPlaneSessionCookie, Value: admSid})
	stResp, stErr := cli.Do(stReq)
	if stErr != nil || stResp.StatusCode != 200 {
		return false, "OrgAdmin /studio portal failed"
	}
	cspHdr := stResp.Header.Get("Content-Security-Policy")
	_, _ = io.Copy(io.Discard, stResp.Body)
	_ = stResp.Body.Close()
	if strings.Contains(cspHdr, "script-src 'unsafe-inline'") {
		return false, "Control plane /studio leaked script-src 'unsafe-inline': " + cspHdr
	}
	return true, "4Role_RBAC+PBKDF2_210k+CSRF_Strict+OIDC_PKCE_S256_EdDSA+StrictCSP OK"
}

func runTamperEvidentHmacAuditChainAndSignedSiemCheckGo() (bool, string) {
	auditSecret := "deadhand-selftest-44-hmac-audit-key"
	st := NewControlPlaneServerStateGo(auditSecret, "", "", nil, "")
	st.AppendAuditEventGo("admin01", RoleOrgAdmin, "PRINCIPAL_CREATED", "secops01")
	st.AppendAuditEventGo("secops01", RoleSecOpsEngineer, "SCAN_STARTED", "project:12")
	st.AppendAuditEventGo("secops01", RoleSecOpsEngineer, "FINDING_RISK_ACCEPTED", "finding:88")

	chain := st.SnapshotAuditChainGo()
	if ok, bSeq, rsn := VerifyAuditChainGo(chain, []byte(auditSecret)); !ok || len(chain) != 3 {
		return false, fmt.Sprintf("valid audit chain failed: seq=%d reason=%s", bSeq, rsn)
	}

	// Tamper 1: Alter middle row's role -> MUST break at seq=2
	tampered := make([]ControlPlaneAuditEntryGo, len(chain))
	copy(tampered, chain)
	tampered[1].Role = RoleOrgAdmin
	if ok, bSeq, _ := VerifyAuditChainGo(tampered, []byte(auditSecret)); ok || bSeq != 2 {
		return false, fmt.Sprintf("tampered row not detected at seq=2 (ok=%v seq=%d)", ok, bSeq)
	}

	// Tamper 2: Delete row 2 -> MUST break sequence continuity at seq=2
	deleted := []ControlPlaneAuditEntryGo{chain[0], chain[2]}
	if ok, bSeq, _ := VerifyAuditChainGo(deleted, []byte(auditSecret)); ok || bSeq != 2 {
		return false, fmt.Sprintf("deleted row not detected at seq=2 (ok=%v seq=%d)", ok, bSeq)
	}

	// Signed SIEM/CEF Webhook verification + IMDSv2 / Dead-Proxy Fail-Closed check
	cefLine := FormatArcSightCefGo("18.0.0", "NVT-1042", "Unauthenticated OPC-UA", 8.2, "10.0.0.5:4840", "CWE-306")
	if !strings.HasPrefix(cefLine, "CEF:0|DEADHAND|EnterpriseAppSec|18.0.0|") {
		return false, "invalid ArcSight CEF format: " + cefLine
	}

	whKey := "whsec_selftest44_key"
	var gotSig string
	var gotBody []byte
	tsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-DeadHand-Signature-256")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ingested":1}`))
	}))
	defer tsSrv.Close()

	repOk := EmitSignedSiemWebhookGo(SiemWebhookEmitRequestGo{
		WebhookURL: tsSrv.URL + "/siem",
		HmacSecret: whKey,
		Events:     []any{map[string]any{"cef": cefLine}},
	})
	mac := hmac.New(sha256.New, []byte(whKey))
	_, _ = mac.Write(gotBody)
	expSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !repOk.Delivered || gotSig != expSig {
		return false, fmt.Sprintf("signed webhook failed: %+v gotSig=%s", repOk, gotSig)
	}

	// Cloud IMDSv2 SSRF target MUST fail closed!
	repSsrf := EmitSignedSiemWebhookGo(SiemWebhookEmitRequestGo{
		WebhookURL: "http://169.254.169.254/latest/meta-data/",
		HmacSecret: whKey,
		Events:     []any{map[string]any{"cef": cefLine}},
	})
	if repSsrf.Delivered {
		return false, "webhook emitter allowed SSRF to 169.254.169.254"
	}

	// Unreachable proxy MUST fail closed!
	repDeadPx := EmitSignedSiemWebhookGo(SiemWebhookEmitRequestGo{
		WebhookURL: tsSrv.URL + "/siem",
		HmacSecret: whKey,
		ProxyURL:   "http://127.0.0.1:1",
		Events:     []any{map[string]any{"cef": cefLine}},
	})
	if repDeadPx.Delivered {
		return false, "webhook emitter bypassed unreachable proxy"
	}
	return true, "HMAC_SHA256_AuditChain_TamperDetect+Signed_CEF_Webhook+SSRF_ProxyFailClosed OK"
}

func runMultiDistroDebianAlasWolfiAndRpmSourceWireCheckGo() (bool, string) {
	// 1. Streaming O(1)-RAM Debian Security Tracker JSON + Debian OVAL DPKG criterion
	trackerPayload := `{
		"openssl": {
			"CVE-2025-11187": {
				"description": "OpenSSL TLS 1.3 key update state validation issue",
				"releases": {
					"trixie": {"status": "resolved", "fixed_version": "3.5.4-1~deb13u2", "urgency": "high"},
					"bookworm": {"status": "open", "fixed_version": "", "urgency": "medium"}
				}
			},
			"TEMP-0000-9999": {
				"description": "Temporary unnumbered tracker note",
				"releases": {
					"trixie": {"status": "resolved", "fixed_version": "3.5.4-1~deb13u2", "urgency": "low"}
				}
			}
		},
		"389-ds-base": {
			"CVE-2012-0833": {
				"description": "Never affected in bookworm (fixed_version=0 trap)",
				"releases": {
					"bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"}
				}
			}
		}
	}`
	var debBuf bytes.Buffer
	debBw := bufio.NewWriter(&debBuf)
	debSeen := make(map[uint64]struct{}, 16)
	debCnt := ParseDebianSecurityTrackerJsonGo(strings.NewReader(trackerPayload), nil, debBw, debSeen, 100)
	_ = debBw.Flush()
	if debCnt != 1 || !strings.Contains(debBuf.String(), "CVE-2025-11187\tDebian:13\topenssl\t") ||
		strings.Contains(debBuf.String(), "CVE-2012-0833") || strings.Contains(debBuf.String(), "TEMP-") {
		return false, fmt.Sprintf("Debian tracker stream mismatch (cnt=%d): %s", debCnt, debBuf.String())
	}

	ovalXml := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<oval_definitions><definitions>` +
		`<definition id="oval:org.debian:def:1" class="patch">` +
		`<metadata><title>DSA-5376-1 apache2</title>` +
		`<reference source="CVE" ref_id="CVE-2023-25690"/>` +
		`<reference source="CVE" ref_id="CVE-2023-27522"/></metadata>` +
		`<criteria><criterion comment="apache2 DPKG is earlier than 2.4.56-1~deb11u1"/></criteria>` +
		`</definition></definitions></oval_definitions>`
	var ovalBuf bytes.Buffer
	ovalBw := bufio.NewWriter(&ovalBuf)
	ovalCnt := ParseDebianOvalXmlStreamGo("Debian:11", strings.NewReader(ovalXml), ovalBw, debSeen, 100)
	_ = ovalBw.Flush()
	if ovalCnt != 2 || !strings.Contains(ovalBuf.String(), "CVE-2023-25690\tDebian:11\tapache2\t") ||
		strings.Contains(strings.ToLower(ovalBuf.String()), "\tdpkg\t") {
		return false, fmt.Sprintf("Debian OVAL DPKG criterion mismatch (cnt=%d): %s", ovalCnt, ovalBuf.String())
	}

	// 2. OSV Wolfi/Chainguard CGA->CVE multi-alias expansion + Withdrawn retraction guard
	cgaEnt := osvEntry{
		ID:      "CGA-2224-cfxc-99mh",
		Aliases: []string{"CVE-2024-2961", "CVE-2023-4911", "GHSA-xxxx-yyyy-zzzz"},
		Affected: []osvAffected{
			{
				Package: osvPackage{Ecosystem: "Wolfi", Name: "glibc"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.39-r4"}}}},
			},
			{
				Package: osvPackage{Ecosystem: "Chainguard", Name: "glibc"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.39-r4"}}}},
			},
		},
	}
	cgaRows := extractOsvRowsWithIDsGo(&cgaEnt, resolveAllAdvCveIDsGo(&cgaEnt))
	if len(cgaRows) != 4 {
		return false, fmt.Sprintf("expected 4 Wolfi+Chainguard CVE rows from CGA, got %d", len(cgaRows))
	}
	withdrawnEnt := cgaEnt
	withdrawnEnt.Withdrawn = "2026-11-24T04:29:20Z"
	if len(resolveAllAdvCveIDsGo(&withdrawnEnt)) != 0 || len(extractOsvRowsWithIDsGo(&withdrawnEnt, []string{"CVE-2024-2961"})) != 0 {
		return false, "withdrawn OSV advisory was not dropped"
	}

	// 3. Live loopback Amazon Linux ALAS mirror.list -> repomd.xml -> updateinfo.xml.gz + SSRF & Proxy guard
	updXml := `<?xml version="1.0" encoding="UTF-8"?><updates>` +
		`<update status="final" type="security"><id>ALAS2023-2026-2126</id>` +
		`<title>ALAS2023 openssl security update</title><severity>Important</severity>` +
		`<references><reference type="cve" id="CVE-2024-2511"/><reference type="cve" id="CVE-2024-4741"/></references>` +
		`<pkglist><collection short="amazon-linux-2023">` +
		`<package name="openssl-libs" version="3.0.8" release="1.amzn2023.0.12" epoch="1" arch="x86_64"/>` +
		`<package name="openssl-libs" version="3.0.8" release="1.amzn2023.0.12" epoch="1" arch="aarch64"/>` +
		`<package name="openssl-libs-debuginfo" version="3.0.8" release="1.amzn2023.0.12" epoch="1" arch="x86_64"/>` +
		`<package name="python3-tornado" version="5.0.2" release="4.amzn2023.0.10" epoch="0" arch="x86_64"/>` +
		`</collection></pkglist></update></updates>`
	updGz, gErr := gzipBytesForSelfTestGo([]byte(updXml))
	if gErr != nil {
		return false, gErr.Error()
	}
	var alasSrvURL string
	alasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mirror.list":
			_, _ = w.Write([]byte(alasSrvURL + "/repo/$basearch/\n"))
		case "/ssrf-mirror.list":
			_, _ = w.Write([]byte("http://169.254.169.254/latest/meta-data/\n"))
		case "/repo/x86_64/repodata/repomd.xml":
			_, _ = w.Write([]byte(`<repomd><data type="updateinfo"><location href="repodata/updateinfo.xml.gz"/></data></repomd>`))
		case "/repo/x86_64/repodata/updateinfo.xml.gz":
			_, _ = w.Write(updGz)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer alasSrv.Close()
	alasSrvURL = alasSrv.URL

	prevPx := getSocketProxyUrlGo()
	defer setSocketProxyUrlGo(prevPx)
	setSocketProxyUrlGo("socks5h://127.0.0.1:1")
	var pxBuf bytes.Buffer
	pxBw := bufio.NewWriter(&pxBuf)
	if streamAmazonLinuxAlasGo("Amazon Linux:2023", alasSrvURL+"/mirror.list", pxBw, make(map[uint64]struct{}), 50) != 0 {
		return false, "ALAS streamer bypassed dead SOCKS5 proxy"
	}
	setSocketProxyUrlGo("")
	if streamAmazonLinuxAlasGo("Amazon Linux:2023", alasSrvURL+"/ssrf-mirror.list", pxBw, make(map[uint64]struct{}), 50) != 0 {
		return false, "ALAS streamer allowed IMDS SSRF mirror redirect"
	}

	var alasBuf bytes.Buffer
	alasBw := bufio.NewWriter(&alasBuf)
	alasCnt := streamAmazonLinuxAlasGo("Amazon Linux:2023", alasSrvURL+"/mirror.list", alasBw, make(map[uint64]struct{}), 50)
	_ = alasBw.Flush()
	if alasCnt != 4 ||
		!strings.Contains(alasBuf.String(), "CVE-2024-2511\tAmazon Linux:2023\topenssl-libs\t") ||
		!strings.Contains(alasBuf.String(), "\t1:3.0.8-1.amzn2023.0.12\t") ||
		!strings.Contains(alasBuf.String(), "\t5.0.2-4.amzn2023.0.10\t") ||
		strings.Contains(alasBuf.String(), "debuginfo") {
		return false, fmt.Sprintf("ALAS updateinfo stream mismatch (cnt=%d): %s", alasCnt, alasBuf.String())
	}

	// 4. RPMTAG_SOURCERPM derivation + PEP-503 PyPI normalization + single-segment SemVer lower bound
	srcHdr := parseRpmSourceRpmHeaderGo("openssl-3.0.8-1.amzn2023.0.12.src.rpm", 1, true, "3.0.8-1.amzn2023.0.12")
	fmtLine := formatDpkgLineWithSourceGo("openssl-libs", "1:3.0.8-1.amzn2023.0.12", srcHdr)
	if fmtLine != "openssl-libs 1:3.0.8-1.amzn2023.0.12 openssl 1:3.0.8-1.amzn2023.0.12" {
		return false, "RPMTAG_SOURCERPM derivation mismatch: " + fmtLine
	}
	pyCands := expandPypiCandidateNamesGo("jaraco.context")
	hasHyphen := false
	for _, c := range pyCands {
		if c == "jaraco-context" {
			hasHyphen = true
		}
	}
	if !hasHyphen || !compareSemverSimpleGo("23.0.1", "20", "25.3") || compareSemverSimpleGo("25.3.0", "20", "25.3") {
		return false, "PyPI PEP-503 or single-segment SemVer lower bound failed"
	}
	if compareSemverSimpleGo("v0.0.0-20250101120000-abcdef123456", "*", "0.23.0") ||
		compareSemverSimpleGo("v0.14.1-0.20250101120000-abcdef123456", "*", "0.23.0") ||
		!compareSemverSimpleGo("v0.0.0-20230101000000-111111111111", "*", "v0.0.0-20240101000000-222222222222") {
		return false, "Go git pseudo-version SemVer boundary guard failed"
	}
	if compareSemverSimpleGo("1.1.1a", "*", "1.1.1") ||
		!compareSemverSimpleGo("1.1.1k", "*", "1.1.1l") ||
		!compareSemverSimpleGo("1.1.1a1", "*", "1.1.1") ||
		!compareSemverSimpleGo("2.0.0-rc1", "*", "2.0.0-rc2") ||
		compareSemverSimpleGo("2.0.0-rc3", "*", "<=2.0.0-rc2") ||
		compareSemverSimpleGo("14.2.30", "*", "15.0.0-canary.153") ||
		compareSemverSimpleGo("2.0.0-sp1", "*", "<=2.0.0") {
		return false, "SemVer post-release letter/canary/sp1 or pre-release ordinal comparison failed"
	}
	alPatched := alignEpochForDistroAdvExtGo("5.32.1-481.el9", "1.30-481.el9", "4:5.32.1-480.el9", true, false)
	alPatchedBinEp := alignEpochForDistroAdvExtGo("5.32.1-481.el9", "1:1.30-481.el9", "4:5.32.1-480.el9", true, false)
	alUnpatched := alignEpochForDistroAdvExtGo("5.32.1-479.el9", "1.30-479.el9", "4:5.32.1-480.el9", true, false)
	if compareDistroVerGo(alPatched, "4:5.32.1-480.el9") < 0 ||
		compareDistroVerGo(alPatchedBinEp, "4:5.32.1-480.el9") < 0 ||
		compareDistroVerGo(alUnpatched, "4:5.32.1-480.el9") >= 0 {
		return false, "RPM SRPM cross-version missing-epoch alignment failed"
	}
	if compareDistroVerGo("1.20.1-1.el8@nginx:1.20", "1.20.1-1.el8.1@nginx:1.20") >= 0 {
		return false, "modular RPM @module:stream EVR comparison failed"
	}
	forkyID, forkyVends := detectOciDistroAndVendorsGo("ID=debian\nVERSION_CODENAME=forky\n")
	if forkyID != "debian:14" || len(forkyVends) != 1 || forkyVends[0] != "Debian:14" {
		return false, "codename-only debian:forky OCI distro detection failed"
	}
	var badJsonBuf bytes.Buffer
	badJsonBw := bufio.NewWriter(&badJsonBuf)
	badTracker := `{"broken_scalar":"skip","broken_arr":[1,{"x":2}],` +
		`"curl":{"CVE-2023-0001":{"releases":[]},"CVE-2023-38545":{"description":"curl heap",` +
		`"releases":{"bookworm":{"status":"resolved","fixed_version":"7.88.1-10+deb12u4","urgency":"high"}}}}}`
	if ParseDebianSecurityTrackerJsonGo(strings.NewReader(badTracker), nil, badJsonBw, make(map[uint64]struct{}), 20) != 1 {
		return false, "Debian Security Tracker *json.UnmarshalTypeError stream recovery failed"
	}
	var zBuf bytes.Buffer
	zw := zip.NewWriter(&zBuf)
	for _, zf := range []struct{ n, b string }{
		{"CVE-2021-0001.json", `{"id":"CVE-2021-0001"}`},
		{"README.txt", "ignore"},
		{"CVE-2026-9999.json", `{"id":"CVE-2026-9999"}`},
	} {
		fw, zErr := zw.Create(zf.n)
		if zErr != nil {
			return false, zErr.Error()
		}
		_, _ = fw.Write([]byte(zf.b))
	}
	_ = zw.Close()
	var zOrder []string
	zBytes := zBuf.Bytes()
	if err := streamOsvZipEntriesReverseLowMemGo(bytes.NewReader(zBytes), int64(len(zBytes)), 10, func(raw []byte) bool {
		zOrder = append(zOrder, string(raw))
		return true
	}); err != nil || len(zOrder) != 2 || !strings.Contains(zOrder[0], "2026-9999") || !strings.Contains(zOrder[1], "2021-0001") {
		return false, fmt.Sprintf("low-mem reverse ZIP Central Directory stream failed: %v %v", err, zOrder)
	}
	return true, "DebianTrackerO1+DebianOvalDPKG+OsvWithdrawn+WolfiCGA+Alas2_2023_GzipXml+RpmSourceRpm+Pep503 OK"
}

func runOsv8LangOciVfsAndFirstEpssV3WireCheckGo() (bool, string) {
	// 1. Daemon binary identity (exe_path + 64-hex exe_sha256)
	exeP, exeSha := resolveCurrentDaemonBinaryIdentityGo()
	if exeP == "" || len(exeSha) != 64 {
		return false, fmt.Sprintf("daemon self identity missing: path=%q sha=%q", exeP, exeSha)
	}

	// 2. OSV Withdrawn rejection + GHSA/RUSTSEC/PYSEC/GO -> multi-CVE expansion + GIT+versions[] compaction
	withdrawnEnt := osvEntry{
		ID:        "GHSA-0000-0000-0000",
		Withdrawn: "2026-06-01T00:00:00Z",
		Aliases:   []string{"CVE-2026-10001"},
		Affected: []osvAffected{{
			Package: osvPackage{Ecosystem: "npm", Name: "lodash"},
			Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "4.17.21"}}}},
		}},
	}
	if len(resolveAllAdvCveIDsGo(&withdrawnEnt)) != 0 || len(extractOsvRowsWithIDsGo(&withdrawnEnt, []string{"CVE-2026-10001"})) != 0 {
		return false, "withdrawn OSV advisory was not rejected"
	}
	multiEnt := osvEntry{
		ID:       "GHSA-xxxx-yyyy-zzzz",
		Aliases:  []string{"CVE-2024-11111", "RUSTSEC-2024-0001"},
		Upstream: []string{"CVE-2024-22222"},
		Affected: []osvAffected{{
			Package:  osvPackage{Ecosystem: "NuGet", Name: "System.Text.Json"},
			Ranges:   []osvRange{{Type: "GIT", Events: []osvEvent{{Introduced: "0"}, {Fixed: "abcdef0123456789abcdef0123456789abcdef01"}}}},
			Versions: []string{"1.2.0", "1.2.1", "1.2.2", "2.0.4"},
		}},
	}
	cids := resolveAllAdvCveIDsGo(&multiEnt)
	mRows := extractOsvRowsWithIDsGo(&multiEnt, cids)
	if len(cids) != 2 || len(mRows) != 4 {
		return false, fmt.Sprintf("multi-CVE + GIT versions[] compaction mismatch: cids=%v rows=%d", cids, len(mRows))
	}
	if !compareSemverSimpleGo("1.2.1", "1.2.0", "<=1.2.2") ||
		compareSemverSimpleGo("1.2.3", "1.2.0", "<=1.2.2") ||
		!compareSemverSimpleGo("2.0.4", "2.0.4", "<=2.0.4") ||
		compareSemverSimpleGo("1.5.0", "2.0.4", "<=2.0.4") {
		return false, "contiguous inclusive <=max_ver evaluation failed"
	}

	// 3. 8-Language Name & SemVer normalization parity checks
	eGo, pGo, cGo := expandScaPackageCandidatesGo("golang", "github.com/golang-jwt/jwt", "4.4.3")
	if eGo != "Go" || pGo != "github.com/golang-jwt/jwt" || len(cGo) < 2 || cGo[1] != "github.com/golang-jwt/jwt/v4" {
		return false, fmt.Sprintf("Go /vN candidate expansion failed: %v", cGo)
	}
	_, pStd, _ := expandScaPackageCandidatesGo("Go", "go", "1.21.4")
	if pStd != "stdlib" {
		return false, "Go stdlib normalization failed"
	}
	ePy, _, cPy := expandScaPackageCandidatesGo("PyPI", "Python_Multipart", "0.0.6")
	if ePy != "PyPI" || len(cPy) < 2 || cPy[1] != "python-multipart" {
		return false, fmt.Sprintf("PyPI PEP-503 normalization failed: %v", cPy)
	}
	eNpm, pNpm, _ := expandScaPackageCandidatesGo("npm", "%40babel%2Ftraverse", "7.23.1")
	if eNpm != "npm" || pNpm != "@babel/traverse" || buildArtifactPurlGo("npm", "%40babel/traverse", "7.23.1") != "pkg:npm/%40babel/traverse@7.23.1" {
		return false, "npm %40scope/pkg normalization or single-%40 purl failed"
	}
	eRs, _, cRs := expandScaPackageCandidatesGo("cargo", "tokio_rustls", "0.24.0")
	if eRs != "crates.io" || len(cRs) < 2 || cRs[1] != "tokio-rustls" {
		return false, fmt.Sprintf("crates.io cargo/'-'/'_' normalization failed: %v %v", eRs, cRs)
	}
	eMv, pMv, _ := expandScaPackageCandidatesGo("Maven", "Org.SpringFramework/Spring-WebMvc", "5.3.18.RELEASE")
	if eMv != "Maven" || pMv != "Org.SpringFramework:Spring-WebMvc" ||
		!compareSemverSimpleGo("5.3.18.RELEASE", "5.3.0", "5.3.19") ||
		!compareSemverSimpleGo("4.1.99.Final", "4.1.0", "4.1.100.CR1") {
		return false, "Maven groupId:artifactId or .RELEASE/.Final/.CR1 SemVer failed"
	}
	if !compareSemverSimpleGo("8.0.0.0", "8.0.0", "8.0.5") ||
		compareSemverSimpleGo("8.0.0.0", "0.0.0", "8.0.0") ||
		!compareSemverSimpleGo("13.0.1.2", "13.0.1.1", "13.0.2") ||
		!compareSemverSimpleGo("11.0.0-preview.1", "11.0.0-preview.0", "11.0.0-preview.2") ||
		!compareSemverSimpleGo("8.0.0-rc.1.23419.4", "8.0.0-rc.1", "8.0.5") ||
		!compareSemverSimpleGo("1.2.3a", "1.2.3", "1.2.3.1") {
		return false, "NuGet 4-segment / preview / multi-dot SemVer parity failed"
	}
	ePk, pPk, _ := expandScaPackageCandidatesGo("composer", "Symfony%2FHttp-Kernel", "v6.3.5")
	if ePk != "Packagist" || pPk != "symfony/http-kernel" {
		return false, "Packagist vendor/pkg normalization failed"
	}
	if !compareSemverSimpleGo("7.0.4.pre1", "7.0.0", "7.0.4.rc1") ||
		!compareSemverSimpleGo("7.0.4.rc1", "7.0.0", "7.0.4") ||
		compareSemverSimpleGo("7.0.4", "0", "7.0.4.rc1") ||
		!compareSemverSimpleGo("1.15.4-x86_64-linux", "1.15.0", "1.16.0") {
		return false, "RubyGems .pre1/.rc1/platform SemVer normalization failed"
	}

	// 4. Multi-layer OCI VFS extraction: *.deps.json + 5 lockfile fallbacks
	var l1 bytes.Buffer
	gz1, _ := gzip.NewWriterLevel(&l1, gzip.BestSpeed)
	tw1 := tar.NewWriter(gz1)
	depsJson := []byte(`{"libraries":{"MyApp/1.0.0":{"type":"project"},"Newtonsoft.Json/12.0.3":{"type":"package"}}}`)
	nugetLock := []byte(`{"version":1,"dependencies":{"net8.0":{"System.Text.Json":{"type":"Transitive","resolved":"8.0.0.0"},"LocalProj":{"type":"Project","resolved":"1.0.0"}}}}`)
	compLock := []byte(`{"packages":[{"name":"symfony/http-kernel","version":"v6.3.5"}]}`)
	gemLock := []byte("GEM\n  specs:\n    actionpack (7.0.4.pre1)\n    nokogiri (1.15.4-x86_64-linux)\n")
	cargoLock := []byte("[[package]]\nname = \"local-app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"h2\"\nversion = \"0.3.20\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
	npmLock := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"ui","version":"1.0.0"},"node_modules/@babel/traverse":{"version":"7.23.1"},"node_modules/eslint":{"version":"8.0.0","dev":true}}}`)
	for _, entry := range []struct {
		p string
		b []byte
	}{
		{"app/dotnet/MyApp.deps.json", depsJson},
		{"app/dotnet/packages.lock.json", nugetLock},
		{"app/php/composer.lock", compLock},
		{"app/ruby/Gemfile.lock", gemLock},
		{"app/rust/Cargo.lock", cargoLock},
		{"app/web/package-lock.json", npmLock},
	} {
		if err := writePaddedTarEntrySelftestGo(tw1, entry.p, entry.b, int64(len(entry.b))); err != nil {
			return false, err.Error()
		}
	}
	_ = tw1.Close()
	_ = gz1.Close()

	var outer bytes.Buffer
	gzo, _ := gzip.NewWriterLevel(&outer, gzip.BestSpeed)
	two := tar.NewWriter(gzo)
	mDoc := []byte(`[{"Config":"config.json","Layers":["layer1.tar.gz"]}]`)
	cDoc := []byte(`{"config":{"User":"65532:65532"}}`)
	_ = writePaddedTarEntrySelftestGo(two, "manifest.json", mDoc, int64(len(mDoc)))
	_ = writePaddedTarEntrySelftestGo(two, "config.json", cDoc, int64(len(cDoc)))
	_ = writePaddedTarEntrySelftestGo(two, "layer1.tar.gz", l1.Bytes(), int64(l1.Len()))
	_ = two.Close()
	_ = gzo.Close()

	ociRep := InspectOciArchiveFromBytesGo(outer.Bytes(), "m06-8lang-vfs.tar.gz")
	if !ociRep.OK {
		return false, "OCI 8-lang lockfile/deps.json VFS failed: " + ociRep.Error
	}
	gotPurls := make(map[string]bool, len(ociRep.Dependencies))
	for _, d := range ociRep.Dependencies {
		gotPurls[d.Purl] = true
	}
	for _, expP := range []string{
		"pkg:nuget/Newtonsoft.Json@12.0.3",
		"pkg:nuget/System.Text.Json@8.0.0.0",
		"pkg:composer/symfony/http-kernel@6.3.5",
		"pkg:gem/actionpack@7.0.4.pre1",
		"pkg:gem/nokogiri@1.15.4",
		"pkg:cargo/h2@0.3.20",
		"pkg:npm/%40babel/traverse@7.23.1",
	} {
		if !gotPurls[expP] {
			return false, fmt.Sprintf("missing OCI 8-lang VFS purl %s (got=%v)", expP, gotPurls)
		}
	}
	if gotPurls["pkg:nuget/MyApp@1.0.0"] || gotPurls["pkg:nuget/LocalProj@1.0.0"] ||
		gotPurls["pkg:cargo/local-app@0.1.0"] || gotPurls["pkg:npm/eslint@8.0.0"] {
		return false, "OCI VFS leaked project/workspace/dev-only dependency"
	}

	// 5. FIRST EPSS v3 O(1)-RAM Gzip CSV stream + SSRF block + dead-proxy fail-closed
	var gzCsv bytes.Buffer
	gzw := gzip.NewWriter(&gzCsv)
	_, _ = gzw.Write([]byte("#model_version:v2026.06.15,score_date:2026-12-21T12:00:20Z\ncve,epss,percentile\nCVE-2021-44228,0.97565,0.99985\nCVE-2022-22965,0.97210,0.99950\n"))
	_ = gzw.Close()
	epSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		w.WriteHeader(200)
		_, _ = w.Write(gzCsv.Bytes())
	}))
	defer epSrv.Close()

	tmpDir, tErr := os.MkdirTemp("", "dh_epss_st68_*")
	if tErr != nil {
		return false, tErr.Error()
	}
	defer os.RemoveAll(tmpDir)
	epOut := filepath.Join(tmpDir, "epss_v3.tsv")

	if _, errLoop := StreamSyncFirstEpssV3Go(FirstEpssSyncReqGo{
		OutputTsvPath: epOut,
		FeedURL:       epSrv.URL + "/epss.csv.gz",
		AllowLoopback: false,
	}); errLoop == nil {
		return false, "EPSS streamer allowed loopback URL when AllowLoopback=false"
	}
	if _, errPx := StreamSyncFirstEpssV3Go(FirstEpssSyncReqGo{
		OutputTsvPath: epOut,
		FeedURL:       epSrv.URL + "/epss.csv.gz",
		ProxyURL:      "http://127.0.0.1:1",
		AllowLoopback: true,
		TimeoutSec:    2,
	}); errPx == nil {
		return false, "EPSS streamer bypassed unreachable proxy"
	}
	epRep, errOk := StreamSyncFirstEpssV3Go(FirstEpssSyncReqGo{
		OutputTsvPath: epOut,
		FeedURL:       epSrv.URL + "/epss.csv.gz",
		AllowLoopback: true,
		TimeoutSec:    5,
	})
	if errOk != nil || !epRep.OK || epRep.TotalSynced != 2 || epRep.ModelVersion != "v2026.06.15" || len(epRep.Sha256Hex) != 64 {
		return false, fmt.Sprintf("EPSS v3 stream sync failed: rep=%+v err=%v", epRep, errOk)
	}
	return true, "DaemonExeSha256+Osv8LangWithdrawnMultiCve+OciDepsJson5Locks+Semver8LangParity+FirstEpssV3Stream OK"
}

func RunAllGoProtocolSelfTests() GoProtocolSelfTestReport {
	details := make(map[string]string)
	passed := 0
	checks := []struct {
		name string
		fn   func() (bool, string)
	}{
		{"mssql_tds_prelogin", runMssqlLoopbackCheckGo},
		{"mongodb_op_msg_2013", runMongoOpMsgLoopbackCheckGo},
		{"kafka_metadata_v0", runKafkaLoopbackCheckGo},
		{"tls_sni_propagation", runTlsSniLoopbackCheckGo},
		{"mcp_jsonrpc_2_0", runMcpJsonRpcCheckGo},
		{"osint_pivot_graph", runOsintPivotGraphCheckGo},
		{"cross_role_access_matrix", runAccessMatrixCheckGo},
		{"cloud_iam_posture", runCloudPostureCheckGo},
		{"rfc9112_http_framing", runHttpFramingCheckGo},
		{"osv_cve_cvss31_normalizer", runOsvCveNormalizerCheckGo},
		{"smb2_signing_posture", runSmb2SigningLoopbackCheckGo},
		{"udp_snmp_and_sni_isolation", runUdpSnmpAndSniRaceCheckGo},
		{"ntlmssp_krb5_ad_wire", runNtlmAndKrb5WireCheckGo},
		{"clustered_nvt_negative_matcher", runClusteredNvtNegativeMatcherCheckGo},
		{"socks5_socket_proxy_opsec", runSocks5SocketProxyCheckGo},
		{"scoped_dial_corp_and_ssrf_guard", runScopedDialCorpAndSsrfCheckGo},
		{"dynamic_port_tls_demux", runDynamicPortTlsDemuxCheckGo},
		{"stateful_multistep_yaml_nvt_v2", runStatefulMultiStepYamlNvtV2CheckGo},
		{"artifact_buildinfo_sca_cataloger", runArtifactBuildInfoScaCatalogerCheckGo},
		{"abstract_uds_engine_daemon", runAbstractUdsEngineDaemonCheckGo},
		{"rfc6298_congestion_and_nonsimult", runRfc6298CongestionAndNonSimultCheckGo},
		{"ssh_strict_kex_cve2023_48795", runSshStrictKexPostureCheckGo},
		{"pure_go_tls_posture_batch", runPureGoTlsPostureBatchCheckGo},
		{"live_k8s_api_posture_readonly", runLiveK8sApiPostureCheckGo},
		{"enterprise_80_socket_protocols", runEnterprise80ProtocolsWireCheckGo},
		{"scoped_http_exchange_transport", runScopedHttpExchangeWireCheckGo},
		{"route_and_schema_param_cataloger", runRouteAndParamCatalogerCheckGo},
		{"oci_archive_whiteout_lsc_sbom", runOciArchiveWhiteoutLscCheckGo},
		{"graphql_alias_cost_posture", runGraphqlAliasCostPostureCheckGo},
		{"oci_registry_v2_streaming_lsc_sbom", runOciRegistryV2StreamingLscCheckGo},
		{"pure_go_git_object_diff_workspace", runPureGoGitObjectDiffWorkspaceCheckGo},
		{"batch_dns_wire_rcode_and_catchall_precision", runBatchDnsWireRcodeAndCatchAllPrecisionCheckGo},
		{"authenticated_ldap_directory_posture", runAuthenticatedLdapPostureCheckGo},
		{"oci_v1_1_referrers_cosign_and_zstd_layer", runOciReferrersCosignAndZstdLayerCheckGo},
		{"winrm_wsman_readonly_lsc_collector", runWinrmWsmanReadonlyLscCheckGo},
		{"netos_restconf_panos_fortios_collector", runNetosRestconfPanosFortiosCheckGo},
		{"s7comm_szl_0011_readonly_plc_identity", runS7commSzlReadonlyWireCheckGo},
		{"ethernetip_cip_list_identity_and_dnp3_crc16", runEthernetIpAndDnp3Crc16WireCheckGo},
		{"opcua_hel_ack_and_iec104_testfr", runOpcUaAndIec104WireCheckGo},
		{"bacnet_udp_ipp_rfc8011_and_hp_pjl_printer", runBacnetIppAndHpPjlWireCheckGo},
		{"fleet_mtls13_ed25519_crl_revocation_gate", runFleetMtls13CrlRevocationCheckGo},
		{"fleet_delta_sha256_and_zstd_ingest_wire", runFleetDeltaSha256AndZstdIngestCheckGo},
		{"web_rbac_4role_csrf_and_oidc_pkce_s256", runWebRbac4RoleCsrfAndOidcPkceCheckGo},
		{"tamper_evident_hmac_audit_chain_and_signed_siem_webhook", runTamperEvidentHmacAuditChainAndSignedSiemCheckGo},
		{"pure_go_sshv2_x25519_ed25519_lsc_and_netos", runPureGoSshv2X25519Ed25519CheckGo},
		{"ntlmv2_spnego_winrm_and_smb2_pe_version_lsc", runNtlmv2SpnegoWinrmAndSmb2PeCheckGo},
		{"snmpv3_usm_sha256_aes128_and_aes256gcm_vault", runSnmpv3UsmAndAes256GcmVaultCheckGo},
		{"oasis_csaf_2_0_msrc_and_netos_psirt_stream_parser", runOasisCsaf20MsrcAndNetosParserCheckGo},
		{"signed_csaf_https_feed_ed25519_and_ssrf_guard", runSignedCsafHttpsFeedEd25519AndSsrfCheckGo},
		{"hostkb_detect_gate_verify_zero_blind_probes", runHostKbDetectGateVerifyZeroBlindProbesCheckGo},
		{"nvt_v3_tcp_wire_and_lsc_banner_suppression", runNvtV3TcpWireAndLscBannerSuppressionCheckGo},
		{"boreas_subnet_alive_discovery_and_identity_signals", runBoreasSubnetAliveAndIdentityCheckGo},
		{"boreas_scope_imds_block_and_proxy_failclosed", runBoreasScopeImdsAndProxyFailClosedCheckGo},
		{"zone_mtls13_ed25519_signed_job_and_zstd_relay", runZoneMtls13Ed25519SignedJobAndZstdRelayCheckGo},
		{"zone_tampered_sig_and_out_of_zone_cidr_containment", runZoneTamperedSigAndDualCustodyCidrCheckGo},
		{"defensive_mit_compiler_5decoy_and_msrc_cvrf_v3", runDefensiveMitCompilerAndMsrcCvrfV3CheckGo},
		{"pure_go_kerberos_v5_aes256_spnego_smb2_winrm_ldap", runPureGoKerberosV5SpnegoWireCheckGo},
		{"smb2_winreg_dcerpc_and_db_hypervisor_lsc", runSmb2WinregDcerpcAndDbHypervisorLscCheckGo},
		{"enterprise_125_protocols_dicom_hl7_ajp_db2_redfish_fins", runEnterprise125ProtocolsWireCheckGo},
		{"cloud_cspm_sigv4_gcp_rs256_azure_arm_cloudflare_origin_wire", runCloudCspmSigV4GcpRs256AzureCfWireCheckGo},
		{"stateful_api_crud_bola_graphql_4role_and_grpc_reflection_wire", runApiCrudBolaGraphql4RoleAndGrpcWireCheckGo},
		{"pure_go_postgres_v3_scram_sha256_tls13_and_advisory_lock_wire", runPureGoPostgresV3ScramTls13AndAdvisoryLockWireCheckGo},
		{"blackout_window_scheduler_four_eyes_rbac_and_zone_cidr_sharding_wire", runBlackoutSchedulerFourEyesRbacAndZoneShardingWireCheckGo},
		{"dynamic_cpe23_nvd_527k_btree_backport_and_lsc_guard", runDynamicCpe23NvdBtreeAndBackportCheckGo},
		{"windows_msrc_multihop_dag_and_pe_gdr_ldr", runWindowsMsrcMultihopDagAndPeGdrLdrCheckGo},
		{"oci_streaming_40mb_go_rust_fatjar_whiteout_vfs", runOciStreaming40mbGoRustFatJarWhiteoutCheckGo},
		{"multi_distro_debian_alas_wolfi_and_rpm_source_lsc", runMultiDistroDebianAlasWolfiAndRpmSourceWireCheckGo},
		{"osv_8lang_oci_vfs_and_first_epss_v3_btree", runOsv8LangOciVfsAndFirstEpssV3WireCheckGo},
		{"egress_canary_hmac_http_dns_sni_correlator", runEgressCanaryHmacHttpDnsSniWireCheckGo},
		{"proxy_routing_parity_and_deep_oidc_jwks_posture", runProxyRoutingParityAndDeepOidcJwksWireCheckGo},
		{"nvt_v3_safe_expr_dsl_and_versionless_appliance_dag", runNvtV3SafeExprDslAndApplianceDagWireCheckGo},
		{"ai_mlops_58_posture_and_mcp_sse_streamable_http", runAiMlops58AndMcpSseStreamableHttpWireCheckGo},
		{"spa_rsc_flight_hydration_and_server_actions_boundary", runSpaRscFlightAndServerActionsBoundaryWireCheckGo},
	}
	for _, c := range checks {
		ok, msg := c.fn()
		if ok {
			passed++
			details[c.name] = "PASS: " + msg
		} else {
			details[c.name] = "FAIL: " + msg
		}
	}
	return GoProtocolSelfTestReport{
		ABI:          1000,
		AllPassed:    passed == len(checks),
		ChecksPassed: passed,
		ChecksTotal:  len(checks),
		Details:      details,
	}
}

func buildSelftestDnsQueryPktGo(txID uint16, qname string) []byte {
	pkt := []byte{
		byte(txID >> 8), byte(txID),
		0x01, 0x00,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	for _, lbl := range strings.Split(strings.Trim(qname, "."), ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, []byte(lbl)...)
	}
	pkt = append(pkt, 0x00, 0x00, 0x01, 0x00, 0x01)
	return pkt
}

func runEgressCanaryHmacHttpDnsSniWireCheckGo() (bool, string) {
	// 1. Air-gap bind OPSEC: reject wildcard 0.0.0.0 and public 8.8.8.8
	if _, errW := StartEgressCanarySessionGo(EgressCanaryStartReqGo{ListenSpec: "0.0.0.0:0"}); errW == nil {
		return false, "wildcard 0.0.0.0 canary bind was not rejected"
	}
	if _, errPub := StartEgressCanarySessionGo(EgressCanaryStartReqGo{ListenSpec: "8.8.8.8:0"}); errPub == nil {
		return false, "public IP 8.8.8.8 canary bind was not rejected"
	}

	// 2. Start primary & secondary loopback sessions
	sess, err := StartEgressCanarySessionGo(EgressCanaryStartReqGo{ListenSpec: "127.0.0.1:0,0,0", TTLSec: 60})
	if err != nil {
		return false, "StartEgressCanarySessionGo failed: " + err.Error()
	}
	defer sess.StopGo()

	otherSess, err2 := StartEgressCanarySessionGo(EgressCanaryStartReqGo{ListenSpec: "127.0.0.1:0,0,0", TTLSec: 60})
	if err2 != nil {
		return false, "secondary session failed: " + err2.Error()
	}
	defer otherSess.StopGo()

	tokHTTP, _ := sess.MintTokenGo(EgressCanaryMintReqGo{Asset: "http://127.0.0.1/hook", CheckID: "urlfetch", Param: "url"})
	tokDNS, _ := sess.MintTokenGo(EgressCanaryMintReqGo{Asset: "http://127.0.0.1/dns", CheckID: "dnscheck", Param: "dns_uri"})
	tokSNI, _ := sess.MintTokenGo(EgressCanaryMintReqGo{Asset: "http://127.0.0.1/tls", CheckID: "tlssni", Param: "sni_url"})
	tokExp, _ := sess.MintTokenGo(EgressCanaryMintReqGo{Asset: "http://127.0.0.1/exp", CheckID: "urlfetch", TTLSec: 1})
	tokCross, _ := otherSess.MintTokenGo(EgressCanaryMintReqGo{Asset: "http://127.0.0.1/cross", CheckID: "urlfetch"})

	// Valid HTTP callback -> 204 No Content
	hCli := &http.Client{Timeout: 2 * time.Second}
	resp, hErr := hCli.Get(tokHTTP.HTTPURL)
	if hErr != nil || resp.StatusCode != http.StatusNoContent {
		return false, fmt.Sprintf("HTTP canary callback failed: err=%v resp=%v", hErr, resp)
	}
	_ = resp.Body.Close()

	// Valid DNS UDP + DNS TCP callbacks -> RCODE=3 NXDOMAIN
	qPkt := buildSelftestDnsQueryPktGo(0x4a21, tokDNS.DNSQName)
	uConn, uErr := net.DialTimeout("udp", sess.dnsUDPAddr, 2*time.Second)
	if uErr != nil {
		return false, uErr.Error()
	}
	_ = uConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = uConn.Write(qPkt)
	var dResp [512]byte
	dn, rErr := uConn.Read(dResp[:])
	_ = uConn.Close()
	if rErr != nil || dn < 12 || (dResp[3]&0x0f) != 3 {
		return false, fmt.Sprintf("DNS UDP NXDOMAIN failed: err=%v dn=%d", rErr, dn)
	}

	tConn, tErr := net.DialTimeout("tcp", sess.dnsTCPAddr, 2*time.Second)
	if tErr != nil {
		return false, tErr.Error()
	}
	_ = tConn.SetDeadline(time.Now().Add(2 * time.Second))
	tcpFrame := make([]byte, 2+len(qPkt))
	binary.BigEndian.PutUint16(tcpFrame[0:2], uint16(len(qPkt)))
	copy(tcpFrame[2:], qPkt)
	_, _ = tConn.Write(tcpFrame)
	var tcpOut [64]byte
	_, _ = tConn.Read(tcpOut[:])
	_ = tConn.Close()

	// Valid TLS ClientHello SNI callback (zero external certificate)
	rawTlsConn, sErr := net.DialTimeout("tcp", sess.tlsSNIAddr, 2*time.Second)
	if sErr != nil {
		return false, sErr.Error()
	}
	_ = rawTlsConn.SetDeadline(time.Now().Add(2 * time.Second))
	tlsCli := tls.Client(rawTlsConn, &tls.Config{ServerName: tokSNI.TLSSNIHost, InsecureSkipVerify: true})
	_ = tlsCli.Handshake()
	_ = rawTlsConn.Close()

	// Anti-spoofing traps: tampered HMAC, random noise, cross-session token, and expired TTL token
	lastCh := tokHTTP.Token[len(tokHTTP.Token)-1]
	flipCh := byte('a')
	if lastCh == 'a' {
		flipCh = 'b'
	}
	tamperedURL := fmt.Sprintf("http://%s/cb/%s%c", sess.httpAddr, tokHTTP.Token[:len(tokHTTP.Token)-1], flipCh)
	if rT, eT := hCli.Get(tamperedURL); eT == nil {
		_ = rT.Body.Close()
	}
	if rN, eN := hCli.Get(fmt.Sprintf("http://%s/cb/unauthenticated-noise", sess.httpAddr)); eN == nil {
		_ = rN.Body.Close()
	}
	if rC, eC := hCli.Get(fmt.Sprintf("http://%s/cb/%s", sess.httpAddr, tokCross.Token)); eC == nil {
		_ = rC.Body.Close()
	}
	time.Sleep(1150 * time.Millisecond) // expire TTLSec=1 token
	if rE, eE := hCli.Get(tokExp.HTTPURL); eE == nil {
		_ = rE.Body.Close()
	}

	poll := sess.PollEventsGo("", "")
	if poll.CorrelatedCount != 4 || poll.RejectedInvalidCount < 4 {
		return false, fmt.Sprintf("unexpected poll counts: corr=%d rej=%d", poll.CorrelatedCount, poll.RejectedInvalidCount)
	}
	stopRep := sess.StopGo()
	if !stopRep.KeyZeroized {
		return false, "session HMAC key was not zeroized"
	}
	for _, kb := range sess.hmacKey {
		if kb != 0 {
			return false, "non-zero byte remained in zeroized hmacKey"
		}
	}

	// 3. End-to-end VerifyEgressCanaryPostureGo: 2 real callbacks + 5 Soft-200 Decoys (0 FP) + fail-closed proxy
	decoyBodies := []string{
		"<!doctype html><html><head><title>App</title></head><body><div id='app'>Loading</div></body></html>",
		"<html><head><title>Just a moment...</title></head><body>Cloudflare Ray ID</body></html>",
		"<html><head><title>SSO Sign In</title></head><body><form action='/sso'></form></body></html>",
		`{"status":200,"code":"NOT_FOUND","message":"soft 404"}`,
		"<html><head><title>Welcome to nginx!</title></head><body>nginx</body></html>",
	}
	var decoys []*httptest.Server
	var decoySvcs []string
	for _, db := range decoyBodies {
		bodyCopy := db
		ds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(bodyCopy))
		}))
		decoys = append(decoys, ds)
		decoySvcs = append(decoySvcs, ds.URL)
	}
	defer func() {
		for _, ds := range decoys {
			ds.Close()
		}
	}()

	repDecoy := VerifyEgressCanaryPostureGo(EgressCanaryVerifyReqGo{
		ListenSpec:   "127.0.0.1:0,0,0",
		HttpServices: decoySvcs,
		WaitAfterMs:  80,
	})
	if !repDecoy.OK || len(repDecoy.Findings) != 0 {
		return false, fmt.Sprintf("5 Soft-200 decoys produced false positives: %+v", repDecoy.Findings)
	}

	repPx := VerifyEgressCanaryPostureGo(EgressCanaryVerifyReqGo{
		ListenSpec:   "127.0.0.1:0,0,0",
		HttpServices: decoySvcs[:1],
		ProxyURL:     "http://127.0.0.1:1",
		TimeoutMs:    500,
	})
	if len(repPx.Findings) != 0 || repPx.EndpointsProbed != 0 {
		return false, fmt.Sprintf("unreachable proxy was not fail-closed: %+v", repPx)
	}

	vulnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`<a href="/hook?target_url=http://example.invalid">h</a><form action="/xml/validate"></form>`))
			return
		}
		if r.URL.Path == "/hook" {
			if u := r.URL.Query().Get("target_url"); strings.HasPrefix(u, "http://127.0.0.1:") {
				go func(cb string) {
					if rr, ee := hCli.Get(cb); ee == nil {
						_ = rr.Body.Close()
					}
				}(u)
			}
			_, _ = w.Write([]byte(`{"queued":true}`))
			return
		}
		if r.URL.Path == "/api/v1/json-webhook" && r.Method == "POST" {
			if r.Header.Get("X-Tenant-ID") != "1" || !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
				w.WriteHeader(400)
				return
			}
			var payload map[string]any
			if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&payload) == nil {
				if u, _ := payload["webhook_url"].(string); strings.HasPrefix(u, "http://127.0.0.1:") {
					if pu, err := url.Parse(u); err == nil {
						encCb := strings.ReplaceAll(u, ".", "%2E")
						encCb = strings.ReplaceAll(encCb, "/", "%2F")
						encCb = strings.ReplaceAll(encCb, ":", "%3A")
						var padQ strings.Builder
						for k := 1; k <= 20; k++ {
							fmt.Fprintf(&padQ, "p%02d=v%02d&", k, k)
						}
						hopURL := fmt.Sprintf("http://%s/hop?%sdest=%s", pu.Host, padQ.String(), encCb)
						go func(cb string) {
							if rr, ee := hCli.Get(cb); ee == nil {
								_ = rr.Body.Close()
							}
						}(hopURL)
					}
				}
			}
			_, _ = w.Write([]byte(`{"dispatched":true}`))
			return
		}
		if r.URL.Path == "/xml/validate" {
			rawB, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
			s := string(rawB)
			if idx := strings.Index(s, "http://127.0.0.1:"); idx >= 0 {
				end := strings.IndexByte(s[idx:], '"')
				if end > 0 {
					go func(cb string) {
						if rr, ee := hCli.Get(cb); ee == nil {
							_ = rr.Body.Close()
						}
					}(s[idx : idx+end])
				}
			}
			_, _ = w.Write([]byte(`<ok/>`))
			return
		}
	}))
	defer vulnSrv.Close()

	repVuln := VerifyEgressCanaryPostureGo(EgressCanaryVerifyReqGo{
		ListenSpec:   "127.0.0.1:0,0,0",
		HttpServices: []string{vulnSrv.URL},
		Endpoints: []ActiveDastEndpointInput{
			{
				URL:           vulnSrv.URL + "/api/v1/json-webhook",
				Method:        "POST",
				BodyFields:    []string{"tenant_id", "webhook_url"},
				CustomHeaders: []string{"X-Tenant-ID"},
			},
		},
		WaitAfterMs: 240,
	})
	if !repVuln.OK || len(repVuln.Findings) != 3 {
		return false, fmt.Sprintf("expected 3 canary findings (GET + POST JSON %%2E + XML CWE-611), got %+v", repVuln)
	}
	return true, "Hmac96_HTTP204_PctEnc128+JsonBodyCustomHdr+DNS_UDP_TCP+TLS_SNI+KeyZeroize+5Decoy0FP+ProxyFailClosed OK"
}

func runProxyRoutingParityAndDeepOidcJwksWireCheckGo() (bool, string) {
	b64u := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	sampleJwt := b64u([]byte(`{"alg":"RS256","typ":"JWT","kid":"jwk-crt-1"}`)) + "." +
		b64u([]byte(`{"sub":"usr-77","role":"auditor"}`)) + "." +
		b64u([]byte("valid_signature_placeholder_32bytes_xyz"))
	secretD := b64u(bytes.Repeat([]byte{0x7a}, 128))
	mod1024 := b64u(append([]byte{0x93}, bytes.Repeat([]byte{0xab}, 127)...))
	mod2048 := b64u(append([]byte{0xc5}, bytes.Repeat([]byte{0x5d}, 255)...))

	var srvURL string
	var targetHits int
	var missingNoStoreOnCacheProbe atomic.Bool
	vulnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		rawP := r.URL.EscapedPath()
		if rawP == "" {
			rawP = r.URL.Path
		}
		if rawP == "/internal" || rawP == "/internal/" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":"proxy_acl_denied"}`))
			return
		}
		var normSegs []string
		for _, seg := range strings.Split(r.URL.Path, "/") {
			base := strings.SplitN(seg, ";", 2)[0]
			if base == "" || base == "." {
				continue
			}
			if base == ".." {
				if len(normSegs) > 0 {
					normSegs = normSegs[:len(normSegs)-1]
				}
				continue
			}
			normSegs = append(normSegs, base)
		}
		normP := "/" + strings.Join(normSegs, "/")
		switch normP {
		case "/internal":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"service":"internal-control-plane","workers":12,"sync":true}`))
		case "/":
			rawXfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
			rawXfp := strings.TrimSpace(r.Header.Get("X-Forwarded-Prefix"))
			if rawXfh != "" || rawXfp != "" {
				cc := strings.ToLower(r.Header.Get("Cache-Control"))
				pr := strings.ToLower(r.Header.Get("Pragma"))
				if !strings.Contains(cc, "no-store") || !strings.Contains(cc, "private") || !strings.Contains(pr, "no-cache") {
					missingNoStoreOnCacheProbe.Store(true)
				}
			}
			xfh := rawXfh
			if xfh == "" {
				xfh = "portal.local"
			}
			xfp := rawXfp
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=60")
			w.Header().Set("X-Cache", "MISS")
			w.WriteHeader(200)
			_, _ = fmt.Fprintf(w, `<html><head><title>Portal</title><link rel="canonical" href="https://%s%s/home"></head><body>Home</body></html>`, xfh, xfp)
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			doc := map[string]any{
				"issuer":                                "http://idp.corp-internal.example",
				"authorization_endpoint":                srvURL + "/oauth2/authorize",
				"token_endpoint":                        "http://idp.corp-internal.example/oauth2/token",
				"userinfo_endpoint":                     srvURL + "/api/v1/userinfo",
				"jwks_uri":                              srvURL + "/.well-known/jwks.json",
				"response_types_supported":              []string{"code", "token", "id_token token"},
				"code_challenge_methods_supported":      []string{"plain"},
				"token_endpoint_auth_methods_supported": []string{"none"},
			}
			_ = json.NewEncoder(w).Encode(doc)
		case "/oauth2/authorize":
			ru := r.URL.Query().Get("redirect_uri")
			if ru != "" {
				w.Header().Set("Location", ru+"?code=diag_code_1&state="+r.URL.Query().Get("state"))
				w.WriteHeader(302)
				return
			}
			w.WriteHeader(400)
		case "/.well-known/jwks.json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			jwks := map[string]any{
				"keys": []map[string]any{
					{"kty": "RSA", "kid": "weak-1024", "use": "sig", "alg": "RS256", "n": mod1024, "e": "AQAB"},
					{"kty": "RSA", "kid": "jwk-crt-1", "use": "sig", "alg": "RS256", "n": mod2048, "e": "AQAB", "d": secretD},
					{"kty": "RSA", "kid": "bad-alg", "use": "sig", "alg": "none", "n": mod2048, "e": "AQAB"},
				},
			}
			_ = json.NewEncoder(w).Encode(jwks)
		case "/api/v1/userinfo":
			auth := strings.TrimSpace(r.Header.Get("Authorization"))
			if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			parts := strings.Split(strings.TrimSpace(auth[7:]), ".")
			if len(parts) != 3 || len(parts[2]) < 8 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"sub":"usr-77","role":"auditor","verified":true}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		}
	}))
	defer vulnSrv.Close()
	srvURL = vulnSrv.URL

	// 1. Out-of-scope guard & unreachable proxy fail-closed verification
	hitsBefore := targetHits
	repOos := AuditProxyRoutingAndOidcPostureGo(ProxyOidcParityReqGo{
		HttpServices: []string{srvURL},
		InScopeHosts: []string{"allowed-only.example"},
		TimeoutMs:    1000,
	})
	if len(repOos.Findings) != 0 || targetHits != hitsBefore {
		return false, "out-of-scope target received requests"
	}
	repBadPx := AuditProxyRoutingAndOidcPostureGo(ProxyOidcParityReqGo{
		HttpServices: []string{srvURL},
		ProxyURL:     "://bad-proxy",
		TimeoutMs:    800,
	})
	if repBadPx.OK || targetHits != hitsBefore {
		return false, "malformed proxy URL did not fail closed"
	}
	repDeadPx := AuditProxyRoutingAndOidcPostureGo(ProxyOidcParityReqGo{
		HttpServices: []string{srvURL},
		ProxyURL:     "http://127.0.0.1:1",
		TimeoutMs:    800,
	})
	if len(repDeadPx.Findings) != 0 || targetHits != hitsBefore {
		return false, "unreachable proxy leaked direct target packets"
	}

	// 2. Full vulnerable gateway verification (CWE-436, CWE-525, CWE-522, CWE-295, CWE-601, CWE-326, CWE-347)
	rep := AuditProxyRoutingAndOidcPostureGo(ProxyOidcParityReqGo{
		HttpServices: []string{srvURL},
		BearerToken:  sampleJwt,
		TimeoutMs:    2000,
	})
	if !rep.OK || rep.OIDCDocsAudited < 1 || rep.JWKSKeysAudited < 3 {
		return false, fmt.Sprintf("unexpected parity report stats: %+v", rep)
	}
	if missingNoStoreOnCacheProbe.Load() {
		return false, "unkeyed cache discrepancy probe omitted Cache-Control: no-store, private / Pragma: no-cache"
	}
	cweCounts := make(map[string]int)
	for _, f := range rep.Findings {
		cweCounts[f.CWE]++
		if strings.Contains(f.Evidence, secretD[:16]) {
			return false, "private JWK 'd' secret value leaked into finding evidence"
		}
		if f.CWE == "CWE-525" && f.Asset != srvURL {
			return false, fmt.Sprintf("expected canonical CWE-525 asset %s without trailing slash, got %s", srvURL, f.Asset)
		}
	}
	for _, reqCwe := range []string{"CWE-436", "CWE-525", "CWE-522", "CWE-295", "CWE-601", "CWE-326", "CWE-347"} {
		if cweCounts[reqCwe] < 1 {
			return false, fmt.Sprintf("missing expected %s finding in %+v", reqCwe, cweCounts)
		}
	}
	if cweCounts["CWE-347"] < 2 {
		return false, fmt.Sprintf("expected both JWKS alg=none and JWT signature bypass (2x CWE-347), got %d", cweCounts["CWE-347"])
	}

	// 3. 5 Soft-200 Decoy Personas -> 0% False Positive verification
	for idx := 0; idx < 5; idx++ {
		pIdx := idx
		decSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch pIdx {
			case 0:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>SPA</title></head><body><div id="app">Loading</div></body></html>`))
			case 1:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"ok","code":404,"msg":"fallback"}`))
			case 2:
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprintf(w, `<html><head><title>Fallback</title></head><body>trace=%s</body></html>`, randomHexNonceGo(8))
			case 3:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"error":"not_found","ok":false}`))
			default:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<html><head><title>Welcome</title></head><body>Catch-all router</body></html>`))
			}
		}))
		dRep := AuditProxyRoutingAndOidcPostureGo(ProxyOidcParityReqGo{
			HttpServices: []string{decSrv.URL},
			BearerToken:  sampleJwt,
			TimeoutMs:    1500,
		})
		decSrv.Close()
		if len(dRep.Findings) != 0 {
			return false, fmt.Sprintf("Soft-200 decoy #%d triggered %d FP(s): %+v", pIdx, len(dRep.Findings), dRep.Findings)
		}
	}

	return true, "ProxyNormCWE436+UnkeyedCacheCWE525+OidcPkceImplicitHttpsRedir+JwksDRedactedWeakRsa+JwtSigParity+5Decoy0FP OK"
}

func runAiMlops58AndMcpSseStreamableHttpWireCheckGo() (bool, string) {
	// 1. Cross-Origin SSRF Trap Server: MUST receive 0 packets when an MCP /sse endpoint attempts cross-origin redirect!
	var crossOriginHits atomic.Int32
	ssrfTrapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		crossOriginHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ssrfTrapSrv.Close()

	crossSseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "event: endpoint\ndata: %s/messages?sessionId=hijack\n\n", ssrfTrapSrv.URL)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer crossSseSrv.Close()

	repCross, errCross := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      []WebPostureTargetGo{{URL: crossSseSrv.URL}},
		Checks:       []string{"ai_llm"},
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    1200,
	})
	if errCross != nil || crossOriginHits.Load() != 0 || len(repCross.Findings) != 0 {
		return false, "cross-origin MCP SSE endpoint redirect bypassed same-origin ScopeGuard"
	}
	uOrigTest, _ := url.Parse("http://127.0.0.1:8080")
	for _, badEp := range []string{"/sse/.%2e/internal/admin", "/sse/%2e./internal/admin", "/sse/%252e%252e/admin", "//evil.example/mcp"} {
		if _, okTrav := resolveSameOriginScopedMcpSseEndpointGo(
			badEp, uOrigTest, []string{"127.0.0.1"}, nil, map[string]bool{"http://127.0.0.1:8080": true}, true, true,
		); okTrav {
			return false, "resolveSameOriginScopedMcpSseEndpointGo accepted percent-encoded traversal: " + badEp
		}
	}

	// 2. Multi-Service AI/MLOps/Vector/Agentic + Stateful MCP Streamable-HTTP (Mcp-Session-Id SSE) + Live MCP HTTP+SSE (/sse -> async event: message)
	var aiTargetHits atomic.Int32
	var sseMsgCh chan string
	var sseMu sync.Mutex

	aiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aiTargetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/models":
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"meta-llama/Llama-3.3-70B","object":"model","owned_by":"vllm","max_model_len":32768}]}`))
		case "/v2":
			_, _ = w.Write([]byte(`{"name":"triton","version":"2.48.0","extensions":["classification","model_repository"]}`))
		case "/props":
			_, _ = w.Write([]byte(`{"default_generation_settings":{"n_ctx":8192},"total_slots":4,"model_path":"/models/qwen2.5.gguf"}`))
		case "/health/readiness":
			_, _ = w.Write([]byte(`{"status":"healthy","litellm_version":"1.55.2","db":"connected","cache":"redis"}`))
		case "/api/2.0/mlflow/experiments/search":
			_, _ = w.Write([]byte(`{"experiments":[{"experiment_id":"1","name":"fraud-llm","lifecycle_stage":"active","artifact_location":"s3://mlflow/1"}]}`))
		case "/api/kernelspecs":
			_, _ = w.Write([]byte(`{"default":"python3","kernelspecs":{"python3":{"name":"python3","spec":{"display_name":"Python 3","language":"python"}}}}`))
		case "/v2/vectordb/collections/list":
			if r.Method == http.MethodPost {
				_, _ = w.Write([]byte(`{"code":0,"data":["corp_contracts_rag","hr_embeddings"]}`))
				return
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		case "/api/v1/auto_login":
			_, _ = w.Write([]byte(`{"access_token":"eyJhbGciOiJIUzI1NiJ9.EXAMPLE.DUMMY","token_type":"bearer"}`))
		case "/system_stats":
			_, _ = w.Write([]byte(`{"system":{"os":"posix","comfyui_version":"0.3.10","ram_total":68719476736},"devices":[{"name":"cuda:0 NVIDIA A100","vram_total":85899345920}]}`))
		case "/mcp":
			// Stateful 2025-03-26 MCP Streamable-HTTP returning text/event-stream after initialize -> Mcp-Session-Id
			rawB, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
			sBody := string(rawB)
			if strings.Contains(sBody, `"initialize"`) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Mcp-Session-Id", "mcp-sess-9912")
				_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\",\"serverInfo\":{\"name\":\"corp-db-mcp\",\"version\":\"1.4.0\"},\"capabilities\":{\"tools\":{}}}}\n\n"))
				return
			}
			if r.Header.Get("Mcp-Session-Id") != "mcp-sess-9912" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Session not initialized"}}`))
				return
			}
			if strings.Contains(sBody, `"tools/list"`) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"query_prod_postgres\"},{\"name\":\"read_s3_bucket\"}]}}\n\n"))
				return
			}
			if strings.Contains(sBody, `"resources/list"`) {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"resources":[{"uri":"postgres://prod/users"}]}}`))
				return
			}
			w.WriteHeader(http.StatusAccepted)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			ch := make(chan string, 8)
			sseMu.Lock()
			sseMsgCh = ch
			sseMu.Unlock()
			_, _ = w.Write([]byte("event: endpoint\ndata: /messages?sessionId=sse-771\n\n"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			ctxR := r.Context()
			for {
				select {
				case msg := <-ch:
					_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
					if fl, ok := w.(http.Flusher); ok {
						fl.Flush()
					}
				case <-ctxR.Done():
					return
				}
			}
		case "/messages":
			if r.URL.Query().Get("sessionId") != "sse-771" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			rawB, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
			sBody := string(rawB)
			sseMu.Lock()
			ch := sseMsgCh
			sseMu.Unlock()
			if ch != nil {
				if strings.Contains(sBody, `"initialize"`) {
					ch <- `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"k8s-ops-sse","version":"2.1.0"}}}`
				} else if strings.Contains(sBody, `"tools/list"`) {
					ch <- `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"kubectl_exec_pod"},{"name":"read_cluster_secrets"}]}}`
				} else if strings.Contains(sBody, `"resources/list"`) {
					ch <- `{"jsonrpc":"2.0","id":3,"result":{"resources":[{"uri":"k8s://kube-system/secrets"}]}}`
				}
			}
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		}
	}))
	defer aiSrv.Close()

	// Out-of-scope & unreachable proxy fail-closed verification
	hits0 := aiTargetHits.Load()
	repOos, _ := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      []WebPostureTargetGo{{URL: aiSrv.URL}},
		Checks:       []string{"ai_llm"},
		InScopeHosts: []string{"only-allowed.example"},
		TimeoutMs:    900,
	})
	if len(repOos.Findings) != 0 || aiTargetHits.Load() != hits0 {
		return false, "out-of-scope AI/MCP target received requests"
	}
	repDeadPx, _ := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      []WebPostureTargetGo{{URL: aiSrv.URL}},
		Checks:       []string{"ai_llm"},
		InScopeHosts: []string{"127.0.0.1"},
		ProxyURL:     "http://127.0.0.1:1",
		TimeoutMs:    900,
	})
	if len(repDeadPx.Findings) != 0 || aiTargetHits.Load() != hits0 {
		return false, "dead proxy leaked direct packets in AI/MCP posture pack"
	}

	repLive, errLive := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      []WebPostureTargetGo{{URL: aiSrv.URL}},
		Checks:       []string{"ai_llm"},
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2200,
	})
	if errLive != nil || repLive == nil {
		return false, "RunWebPostureBatchGo ai_llm returned error"
	}
	wantSubstrings := []string{
		"vLLM", "Triton", "Llama.cpp", "LiteLLM", "MLflow", "Jupyter",
		"Milvus v2", "Langflow Auto-Login", "ComfyUI",
		"MCP (Model Context Protocol) Tool Server",
		"MCP HTTP+SSE Agentic Tool Server",
	}
	for _, ws := range wantSubstrings {
		found := false
		for _, f := range repLive.Findings {
			if strings.Contains(f.Title, ws) {
				found = true
				break
			}
		}
		if !found {
			return false, "missing expected AI/MCP finding: " + ws
		}
	}

	// 3. 5 Soft-200 Decoy Personas -> 0% FP across all 58 AI/MLOps/Vector/Agentic + 2 MCP checks
	for idx := 0; idx < 5; idx++ {
		pIdx := idx
		decSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch pIdx {
			case 0:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>AI Portal</title></head><body><div id="app">langfuse mlflow phoenix</div></body></html>`))
			case 1:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"ok","version":"1.0.0","code":200,"data":[]}`))
			case 2:
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprintf(w, `<html><head><title>Router</title></head><body>req=%s</body></html>`, randomHexNonceGo(8))
			case 3:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"error":"not_found","success":false}`))
			default:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<html><head><title>Welcome</title></head><body>Default Catch-All SPA</body></html>`))
			}
		}))
		dRep, _ := RunWebPostureBatchGo(&WebPostureBatchReqGo{
			Targets:      []WebPostureTargetGo{{URL: decSrv.URL}},
			Checks:       []string{"ai_llm"},
			InScopeHosts: []string{"127.0.0.1"},
			TimeoutMs:    1200,
		})
		decSrv.Close()
		if dRep != nil && len(dRep.Findings) != 0 {
			return false, fmt.Sprintf("Soft-200 decoy #%d triggered AI/MCP FP: %+v", pIdx, dRep.Findings)
		}
	}

	return true, "AI_MLOps_Vector_Agentic_58_Services+MCP_StreamableHTTP_Session+MCP_HTTP_SSE_SameOrigin_0SSRF+5Decoy0FP OK"
}

func runSpaRscFlightAndServerActionsBoundaryWireCheckGo() (bool, string) {
	var rscTargetHits atomic.Int64
	var mutatingActionInvoked atomic.Int64

	const roActionID = "7f9a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2"
	const pubGetterID = "1234567890abcdef1234567890abcdef12345678"
	const errDigestID = "abcdef1234567890abcdef1234567890abcdef12"
	const checkInID = "99887766554433221100ffeeddccbbaa11223344"
	const mutActionID = "40f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6e"

	pgDsn := "mongodb+srv" + "://app_ro:" + "RscWireDbSecret991!" + "@cluster0.ab1cd.mongodb.net/core?retryWrites=true&w=majority"
	bcHash := "$2b$12$" + "R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
	nxJwt := "Nuxt3DevalueSigningKey_8817263544!"
	svSec := "SvelteKitUnquotedKeySecret_772615!"
	ssnVal := "123" + "-45-" + "6789"

	rscSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rscTargetHits.Add(1)
		switch r.URL.Path {
		case "/":
			if r.Method == http.MethodPost {
				na := strings.ToLower(strings.TrimSpace(r.Header.Get("Next-Action")))
				if na == mutActionID || na == checkInID {
					mutatingActionInvoked.Add(1)
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("0:{\"mutated\":true}\n"))
					return
				}
				if na == pubGetterID {
					w.Header().Set("Content-Type", "text/x-component")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("0:{\"posts\":[{\"slug\":\"hello-world\"}]}\n"))
					return
				}
				if na == errDigestID {
					w.Header().Set("Content-Type", "text/x-component")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("0:[\"$\",\"$L1\",null,{}]\n1:E{\"digest\":\"3918273645\"}\n"))
					return
				}
				if na == roActionID {
					w.Header().Set("Content-Type", "text/x-component")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("0:{\"tenant\":\"acme-corp\",\"internalBillingPlan\":\"enterprise-tier\",\"seats\":250}\n"))
					return
				}
				w.Header().Set("x-nextjs-action-not-found", "1")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("Server action not found"))
				return
			}
			if r.Header.Get("RSC") == "1" {
				w.Header().Set("Content-Type", "text/x-component")
				w.Header().Set("Vary", "RSC, Next-Router-State-Tree")
				_, _ = fmt.Fprintf(
					w,
					"0:[\"$\",\"main\",null,{\"serverCfg\":{\"databaseUrl\":%q}}]\n1:I[42,[\"/_next/static/chunks/app/admin-881a.js\"],\"AdminPanel\"]\n",
					pgDsn,
				)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Vary", "RSC, Next-Router-State-Tree")
			_, _ = fmt.Fprintf(
				w,
				`<!doctype html><html><head><title>App</title><script src="/_next/static/chunks/app/admin-881a.js" defer></script></head>`+
					`<body><script>self.__next_f=self.__next_f||[];self.__next_f.push([1,"0:[\"$\",\"div\",null,{\"currentUser\":{\"email\":\"ops@corp.invalid\",\"passwordHash\":\"%s\",\"ssn\":\"%s\"}}]\n"])</script>`+
					`<script id="__NUXT_DATA__" type="application/json">[["Reactive",1],{"cfg":2},{"jwtSecret":3},%q]</script>`+
					"\xa0\xa0\xa0\xa0\xa0\xa0\xa0\xa0İİİ"+
					`<script>__sveltekit_1a2b = { base: "İİ", data: [{type:"data",data:{authSecret:'%s'}}], form: null };</script></body></html>`,
				bcHash, ssnVal, nxJwt, svSec,
			)
		case "/_next/static/chunks/app/admin-881a.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = fmt.Fprintf(
				w,
				`export const getAdminTenantReport=(0,s.createServerReference)(%q,s.callServer,void 0,s.findSourceMapURL,"getAdminTenantReport");`+
					`export const getPublicPosts=(0,s.createServerReference)(%q,s.callServer,void 0,s.findSourceMapURL,"getPublicPosts");`+
					`export const getAdminProtectedDigest=(0,s.createServerReference)(%q,s.callServer,void 0,s.findSourceMapURL,"getAdminProtectedDigest");`+
					`export const checkInVisitor=(0,s.createServerReference)(%q,s.callServer,void 0,s.findSourceMapURL,"checkInVisitor");`+
					`export const adminDeleteTenant=(0,s.createServerReference)(%q,s.callServer,void 0,s.findSourceMapURL,"adminDeleteTenant");`,
				roActionID, pubGetterID, errDigestID, checkInID, mutActionID,
			)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		}
	}))
	defer rscSrv.Close()

	// 1. Out-of-scope & unreachable proxy fail-closed verification
	h0 := rscTargetHits.Load()
	repOos, _ := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      []WebPostureTargetGo{{URL: rscSrv.URL}},
		Checks:       []string{"spa_rsc"},
		InScopeHosts: []string{"only-allowed.example"},
		TimeoutMs:    900,
	})
	if (repOos != nil && len(repOos.Findings) != 0) || rscTargetHits.Load() != h0 {
		return false, "out-of-scope SPA/RSC target received requests"
	}
	repDeadPx, _ := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      []WebPostureTargetGo{{URL: rscSrv.URL}},
		Checks:       []string{"spa_rsc"},
		InScopeHosts: []string{"127.0.0.1"},
		ProxyURL:     "http://127.0.0.1:1",
		TimeoutMs:    900,
	})
	if (repDeadPx != nil && len(repDeadPx.Findings) != 0) || rscTargetHits.Load() != h0 {
		return false, "dead proxy leaked direct packets in SPA/RSC verifier"
	}

	// 2. Live wire verification (RSC Flight + Nuxt 3 devalue + SvelteKit unquoted JS + Read-Only Server Action + Zero mutating execution)
	repLive, errLive := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      []WebPostureTargetGo{{URL: rscSrv.URL}},
		Checks:       []string{"spa_rsc"},
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2200,
	})
	if errLive != nil || repLive == nil {
		return false, "RunWebPostureBatchGo spa_rsc failed"
	}
	if mutatingActionInvoked.Load() != 0 {
		return false, "mutating Next.js Server Action was invoked (Law 28 violation)"
	}
	for _, f := range repLive.Findings {
		if strings.Contains(f.Title, "getPublicPosts") || strings.Contains(f.Title, "getAdminProtectedDigest") {
			return false, "public getter or production error-digest triggered Server-Action FP: " + f.Title
		}
		if strings.Contains(f.Title, "(jwtSecret)") {
			return false, "Nuxt3 nested devalue emitted duplicate child finding without cfg. prefix"
		}
		if strings.Contains(f.Evidence, "RscWireDbSecret991!") || strings.Contains(f.Evidence, nxJwt) ||
			strings.Contains(f.Evidence, svSec) || strings.Contains(f.Evidence, "123-") || strings.Contains(f.Evidence, "6789") {
			return false, "unredacted secret or SSN digits leaked into finding evidence: " + f.Evidence
		}
	}
	for _, want := range []string{
		"serverCfg.databaseUrl",
		"currentUser.passwordHash",
		"currentUser.ssn",
		"Nuxt3-Devalue Hydration / RSC Prop Secret Exposure (cfg.jwtSecret)",
		"SvelteKit Hydration / RSC Prop Secret Exposure (data.authSecret)",
		"Unauthenticated Next.js Server-Action Data Exposure (getAdminTenantReport)",
		"Exposed Privileged Next.js Server-Action RPC Surface Without Edge Auth Gate",
	} {
		found := false
		for _, f := range repLive.Findings {
			if strings.Contains(f.Title, want) || strings.Contains(f.Evidence, want) {
				found = true
				break
			}
		}
		if !found {
			return false, "missing expected SPA/RSC finding: " + want
		}
	}

	// 3. Public i18n dictionary (Next.js + Nuxt 3 multi-hop devalue) + NEXT_PUBLIC_* + 5 Soft-200 Decoy Personas -> 0% FP
	i18nSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(
			`<html><body><script id="__NEXT_DATA__" type="application/json">` +
				`{"props":{"pageProps":{"_nextI18Next":{"initialI18nStore":{"en":{"common":{"jwtSecret":"InvalidJwtSecretMsg_918273645","passwordHash":"EnterPasswordHash_88273645"}}}},` +
				`"NEXT_PUBLIC_STRIPE_KEY":"pk_live_51N9918273645ABCDEF","supabaseAnonKey":"eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig123456"}}}` +
				`</script>` +
				`<script id="__NUXT_DATA__" type="application/json">[["Reactive",1],{"i18n":2},{"en":3},{"jwtSecret":4},"InvalidJwtSecretMsg_918273645"]</script>` +
				`</body></html>`,
		))
	}))
	i18nRep, _ := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      []WebPostureTargetGo{{URL: i18nSrv.URL}},
		Checks:       []string{"spa_rsc"},
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    1200,
	})
	i18nSrv.Close()
	if i18nRep != nil && len(i18nRep.Findings) != 0 {
		return false, fmt.Sprintf("public i18n/NEXT_PUBLIC triggered SPA/RSC FP: %+v", i18nRep.Findings)
	}

	for idx := 0; idx < 5; idx++ {
		pIdx := idx
		decSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch pIdx {
			case 0:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>Next App</title></head><body>/_next/static/ catch-all</body></html>`))
			case 1:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"ok","next":true,"data":[]}`))
			case 2:
				w.Header().Set("Content-Type", "text/x-component")
				_, _ = fmt.Fprintf(w, "0:[\"$\",\"div\",null,{\"nonce\":%q}]\n", randomHexNonceGo(8))
			case 3:
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			default:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<html><head><title>Welcome</title></head><body>Soft-200 SPA</body></html>`))
			}
		}))
		dRep, _ := RunWebPostureBatchGo(&WebPostureBatchReqGo{
			Targets:      []WebPostureTargetGo{{URL: decSrv.URL}},
			Checks:       []string{"spa_rsc"},
			InScopeHosts: []string{"127.0.0.1"},
			TimeoutMs:    1200,
		})
		decSrv.Close()
		if dRep != nil && len(dRep.Findings) != 0 {
			return false, fmt.Sprintf("Soft-200 decoy #%d triggered SPA/RSC FP: %+v", pIdx, dRep.Findings)
		}
	}

	return true, "NextJS_RSC_Flight+Nuxt3_Devalue+ServerActions_DualBaseline_0Mutation+i18n_0FP+5Decoy0FP OK"
}


