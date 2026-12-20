// DEADHAND Native Go 80+ Enterprise Read-Only Socket & UDP Protocol Verifiers (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func httpSocketProbeJsonPostSniGo(
	scheme string,
	host string,
	dispHost string,
	port int,
	path string,
	jsonBody string,
	extraHdrs map[string]string,
	timeoutMs int,
) (int, http.Header, string, error) {
	dur := time.Duration(timeoutMs) * time.Millisecond
	sni := resolveTlsServerNameForProbeGo(host, dispHost)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: sni},
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			return dialRawOrProxyTcpGo(addr, dur)
		},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{
		Transport: tr,
		Timeout:   dur,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	hostPort := net.JoinHostPort(cleanHost, strconv.Itoa(port))
	urlStr := fmt.Sprintf("%s://%s%s", scheme, hostPort, path)
	var bodyReader io.Reader
	if jsonBody != "" {
		bodyReader = strings.NewReader(jsonBody)
	}
	req, err := http.NewRequest("POST", urlStr, bodyReader)
	if err != nil {
		return 0, nil, "", err
	}
	if sni != "" && !strings.EqualFold(sni, cleanHost) {
		req.Host = normalizeHttpHostHeaderGo(sni, scheme, port)
	}
	req.Header.Set("User-Agent", "DEADHAND-Audit/0.1.0")
	if jsonBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for hk, hv := range extraHdrs {
		if hk != "" && hv != "" {
			if strings.EqualFold(hk, "Host") {
				req.Host = hv
			} else {
				req.Header.Set(hk, hv)
			}
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 49152))
	return resp.StatusCode, resp.Header, string(raw), nil
}

func isJsonContentTypeGo(hdr http.Header, body string) bool {
	ct := strings.ToLower(hdr.Get("Content-Type"))
	trimmed := strings.TrimSpace(body)
	if strings.Contains(ct, "text/html") || strings.HasPrefix(strings.ToLower(trimmed), "<!doctype") || strings.HasPrefix(strings.ToLower(trimmed), "<html") {
		return false
	}
	return strings.Contains(ct, "application/json") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}

func parseSSHKexInitDetailGo(raw []byte) (bool, []string, bool) {
	if len(raw) < 28 {
		return false, nil, false
	}
	idx := 0
	if bytes.HasPrefix(raw, []byte("SSH-")) {
		nl := bytes.IndexByte(raw, '\n')
		if nl < 0 {
			return false, nil, false
		}
		idx = nl + 1
	}
	weakSet := map[string]bool{
		"diffie-hellman-group1-sha1":         true,
		"diffie-hellman-group14-sha1":        true,
		"diffie-hellman-group-exchange-sha1": true,
		"ssh-dss":                            true,
		"3des-cbc":                           true,
		"aes128-cbc":                         true,
		"aes192-cbc":                         true,
		"aes256-cbc":                         true,
		"arcfour":                            true,
		"arcfour128":                         true,
		"arcfour256":                         true,
		"blowfish-cbc":                       true,
		"cast128-cbc":                        true,
		"hmac-md5":                           true,
		"hmac-md5-96":                        true,
		"hmac-sha1-96":                       true,
		"hmac-md5-etm@openssh.com":           true,
		"hmac-sha1-96-etm@openssh.com":       true,
	}
	for idx+22 <= len(raw) {
		pktLen := int(binary.BigEndian.Uint32(raw[idx : idx+4]))
		padLen := int(raw[idx+4])
		if pktLen >= 16 && pktLen <= 32768 && idx+4+pktLen <= len(raw) && 4+pktLen-padLen > 5 {
			payload := raw[idx+5 : idx+4+pktLen-padLen]
			if len(payload) > 17 && payload[0] == 20 {
				pos := 17
				var fields [6][]string
				fieldsParsed := 0
				for field := 0; field < 6 && pos+4 <= len(payload); field++ {
					slen := int(binary.BigEndian.Uint32(payload[pos : pos+4]))
					pos += 4
					if slen < 0 || pos+slen > len(payload) {
						break
					}
					for _, alg := range strings.Split(string(payload[pos:pos+slen]), ",") {
						a := strings.TrimSpace(alg)
						if a != "" {
							fields[field] = append(fields[field], a)
						}
					}
					pos += slen
					fieldsParsed++
				}
				if fieldsParsed < 6 {
					return false, nil, false
				}
				var found []string
				seen := map[string]bool{}
				hasStrictKex := false
				for _, kAlg := range fields[0] {
					if kAlg == "kex-strict-s-v00@openssh.com" {
						hasStrictKex = true
					}
				}
				hasChaCha := false
				cbcC2S, cbcS2C := false, false
				etmC2S, etmS2C := false, false
				for _, c := range fields[2] {
					if c == "chacha20-poly1305@openssh.com" || c == "chacha20-poly1305" {
						hasChaCha = true
					}
					if strings.HasSuffix(c, "-cbc") {
						cbcC2S = true
					}
				}
				for _, c := range fields[3] {
					if c == "chacha20-poly1305@openssh.com" || c == "chacha20-poly1305" {
						hasChaCha = true
					}
					if strings.HasSuffix(c, "-cbc") {
						cbcS2C = true
					}
				}
				for _, m := range fields[4] {
					if strings.HasSuffix(m, "-etm@openssh.com") {
						etmC2S = true
					}
				}
				for _, m := range fields[5] {
					if strings.HasSuffix(m, "-etm@openssh.com") {
						etmS2C = true
					}
				}
				strictKexRisk := !hasStrictKex && (hasChaCha || (cbcC2S && etmC2S) || (cbcS2C && etmS2C))
				if strictKexRisk {
					tag := "missing-kex-strict-s-v00@openssh.com (CVE-2023-48795)"
					seen[tag] = true
					found = append(found, tag)
				}
				for fIdx := 0; fIdx < 6; fIdx++ {
					for _, a := range fields[fIdx] {
						if weakSet[a] && !seen[a] {
							seen[a] = true
							found = append(found, a)
						}
					}
				}
				return true, found, strictKexRisk
			}
		}
		idx++
	}
	return false, nil, false
}

func verifyModbusTcpSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	mbap := []byte{0x53, 0x50, 0x00, 0x00, 0x00, 0x05, 0x01, 0x2b, 0x0e, 0x01, 0x00}
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{mbap}, tms, false, false)
	if err != nil || len(raw) < 9 || raw[0] != 0x53 || raw[1] != 0x50 || raw[2] != 0x00 || raw[3] != 0x00 {
		return nil
	}
	fn := raw[7]
	if fn != 0x2b && fn != 0xab {
		return nil
	}
	ver := "Modbus/TCP ICS"
	ev := fmt.Sprintf("Modbus MBAP tx=0x5350 fn=0x%02x accepted", fn)
	if fn == 0x2b && len(raw) >= 14 && raw[8] == 0x0e {
		numObj := int(raw[13])
		pos := 14
		var attrs []string
		for i := 0; i < numObj && i < 8 && pos+2 <= len(raw); i++ {
			oid := raw[pos]
			olen := int(raw[pos+1])
			pos += 2
			if olen <= 0 || pos+olen > len(raw) {
				break
			}
			val := truncStrGo(string(raw[pos:pos+olen]), 48)
			pos += olen
			if val != "" {
				attrs = append(attrs, fmt.Sprintf("Obj[0x%02x]=%s", oid, val))
			}
		}
		if len(attrs) > 0 {
			ver = "Modbus/TCP (" + strings.Join(attrs, " ") + ")"
			ev += " | MEI 0x0E: " + strings.Join(attrs, ", ")
		}
	}
	return makeFindingGo(disp, port, "modbus", truncStrGo(ver, 96), fmt.Sprintf("Modbus fn=0x%02x", fn),
		fmt.Sprintf("[CONFIRMED] Unauthenticated Industrial Modbus/TCP Endpoint (%s)", ap),
		"OT / ICS Protocol Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"Sanoat boshqaruv tizimi (Modbus/TCP MEI 0x2B/0x0E) autentifikatsiyasiz diagnostika so'rovlariga javob bermoqda.",
		"Modbus/TCP portini (`:502`) korporativ va internet tarmog'idan OT DMZ firewall orqali ajrating.", 99)
}

func verifyAmqpSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("AMQP\x00\x00\x09\x01")}, tms, false, useTLS)
	if err == nil && len(raw) > 12 && raw[0] == 0x01 {
		svc := "amqp"
		ver := "AMQP 0-9-1 Broker"
		if useTLS {
			svc = "amqps"
			ver = "AMQPS 0-9-1 TLS Broker"
		}
		if bytes.Contains(raw, []byte("RabbitMQ")) {
			ver += " (RabbitMQ)"
		}
		return &SocketProbeResult{Host: disp, Port: port, Service: svc, Version: ver, Banner: "AMQP Connection.Start", UseTLS: useTLS}
	}
	return nil
}

func verifyEpmdSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("\x00\x01n")}, tms, false, false)
	if err == nil && len(raw) >= 6 && bytes.Contains(raw[4:], []byte("name ")) && bytes.Contains(raw[4:], []byte("at port ")) {
		nodes := truncStrGo(strings.ReplaceAll(strings.TrimSpace(string(raw[4:])), "\n", "; "), 120)
		return makeFindingGo(disp, port, "epmd", "Erlang EPMD", nodes,
			fmt.Sprintf("[CONFIRMED] Exposed Erlang Port Mapper Daemon Node Directory (%s)", ap),
			"Cluster Coordination Exposure", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
			"CWE-200", "A05:2021 - Security Misconfiguration", ap, "EPMD_NAMES_REQ: "+nodes,
			"Erlang EPMD xizmati klaster ichidagi RabbitMQ/CouchDB tugun nomlari va portlarini ochiq qaytarmoqda.",
			"`ERL_EPMD_ADDRESS=127.0.0.1` o'rnating va `:4369` portini tashqi interfeysdan yoping.", 98)
	}
	return nil
}

func verifyCockroachDbSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	body := []byte("user\x00root\x00database\x00defaultdb\x00\x00")
	pkt := make([]byte, 8+len(body))
	binary.BigEndian.PutUint32(pkt[0:4], uint32(8+len(body)))
	binary.BigEndian.PutUint32(pkt[4:8], 196608)
	copy(pkt[8:], body)
	for _, useTLS := range []bool{false, true} {
		raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{pkt}, tms, false, useTLS)
		if err == nil && len(raw) >= 9 && raw[0] == 'R' && binary.BigEndian.Uint32(raw[1:5]) >= 8 && binary.BigEndian.Uint32(raw[1:5]) <= 1024 {
			ac := binary.BigEndian.Uint32(raw[5:9])
			if ac == 0 {
				res := makeFindingGo(disp, port, "cockroachdb", "CockroachDB (--insecure)", "PGWire AuthCode=0",
					fmt.Sprintf("[CONFIRMED] Unauthenticated CockroachDB Insecure Cluster Node (%s)", ap),
					"Database / Cache Exposure", "Critical", 9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					"CWE-306", "A05:2021 - Security Misconfiguration", ap, "CockroachDB PGWire AuthenticationOk (code=0, root)",
					"CockroachDB tuguni `--insecure` rejimida parolsiz `root` SQL ulanishiga ruxsat bermoqda.",
					"CockroachDB klasterini mTLS sertifikatlari (`cockroach cert`) bilan ishga tushiring.", 99)
				res.UseTLS = useTLS
				return res
			}
			return &SocketProbeResult{
				Host: disp, Port: port, Service: "cockroachdb", Version: "CockroachDB SQL",
				Banner: fmt.Sprintf("CockroachDB PGWire AuthCode=%d", ac), UseTLS: useTLS,
			}
		}
		if err == nil && len(raw) >= 5 && raw[0] == 'E' && (bytes.Contains(raw, []byte("SFATAL")) || bytes.Contains(raw, []byte("SERROR"))) {
			return &SocketProbeResult{Host: disp, Port: port, Service: "cockroachdb", Version: "CockroachDB SQL", Banner: "CockroachDB ErrorResponse", UseTLS: useTLS}
		}
	}
	return nil
}

func isValidJrmpProtocolAckGo(raw []byte) bool {
	if len(raw) < 7 || raw[0] != 0x4E {
		return false
	}
	hostLen := int(binary.BigEndian.Uint16(raw[1:3]))
	if hostLen < 1 || hostLen > 255 || len(raw) < 3+hostLen+4 {
		return false
	}
	for i := 0; i < hostLen; i++ {
		ch := raw[3+i]
		if ch < 0x21 || ch > 0x7E {
			return false
		}
	}
	ackPort := binary.BigEndian.Uint32(raw[3+hostLen : 3+hostLen+4])
	return ackPort >= 1 && ackPort <= 65535
}

func verifyJmxAdminSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("JRMI\x00\x02\x4b")}, tms, false, false)
	if err == nil && isValidJrmpProtocolAckGo(raw) {
		return makeFindingGo(disp, port, "jmx-rmi", "Java JMX Remote Admin", "JRMI ProtocolAck 0x4E",
			fmt.Sprintf("[CONFIRMED] Exposed Java JMX Remote Management Endpoint (%s)", ap),
			"RPC / Management Surface", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", ap, "JMX JRMP ProtocolAck (0x4E) on admin port",
			"Java JMX masofaviy boshqaruv soketi tashqi tarmoqqa ochiq qoldirilgan.",
			"`com.sun.management.jmxremote.authenticate=true`, `ssl=true` yoqing va `:9999` portini firewallda yoping.", 99)
	}
	return nil
}

func verifyEtcdPeerSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	for _, sch := range []string{"http", "https"} {
		code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/members", tms)
		if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"peerURLs"`) {
			res := makeFindingGo(disp, port, "etcd-peer", "etcd Peer API", truncStrGo(body, 140),
				fmt.Sprintf("[CONFIRMED] Unauthenticated etcd Peer Cluster API (%s)", ap),
				"Container / Cluster Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/members", sch, ap), "GET /members HTTP 200",
				"etcd peer transport API (`:2380`) mTLS mijoz sertifikatisiz klaster a'zolarini oshkor qilmoqda.",
				"`--peer-client-cert-auth=true` yoqing va `:2380` portini faqat control-plane tugunlariga cheklang.", 99)
			res.UseTLS = sch == "https"
			return res
		}
	}
	return verifyEtcdSocketGo(host, disp, port, cp, tms, false)
}

func verifyQdrantSocketGo(host string, disp string, port int, cp int, tms int, useTLS ...bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	tlsFlag := len(useTLS) > 0 && useTLS[0]
	sch := "http"
	if tlsFlag {
		sch = "https"
	}
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/collections", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"collections"`) && strings.Contains(body, `"result"`) {
		res := makeFindingGo(disp, port, "qdrant", "Qdrant Vector DB", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Qdrant AI Vector Database API (%s)", ap),
			"AI / Vector Database Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", sch+"://"+ap+"/collections", "GET /collections HTTP 200",
			"Qdrant vektor ma'lumotlar bazasi API kalitisiz kolleksiyalar ro'yxatini ochiq qaytarmoqda.",
			"Qdrant konfiguratsiyasida `service.api_key` va TLS shifrlashni yoqing.", 99)
		res.UseTLS = tlsFlag
		return res
	}
	return nil
}

func verifyTemporalSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	code, hdr, body, err := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/api/v1/namespaces", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"namespaces"`) {
		return makeFindingGo(disp, port, "temporal", "Temporal Frontend API", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Temporal Workflow Namespaces API (%s)", ap),
			"Workflow Orchestration Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", "http://"+ap+"/api/v1/namespaces", "GET /api/v1/namespaces HTTP 200",
			"Temporal Frontend API JWT/mTLS autentifikatsiyasiz ishchi namespace'lar ro'yxatini qaytarmoqda.",
			"Temporal Frontend da mTLS va `authorization.authorizer` JWT tekshiruvini yoqing.", 98)
	}
	h2Preface := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00)
	raw, gErr := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{h2Preface}, tms, false, false)
	if gErr == nil && len(raw) >= 9 && raw[3] == 0x04 {
		return &SocketProbeResult{Host: disp, Port: port, Service: "temporal", Version: "Temporal gRPC Frontend", Banner: "Temporal HTTP/2 gRPC SETTINGS"}
	}
	return nil
}

func verifyTritonOrChromaHttpSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	code, hdr, body, err := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/v2", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"extensions"`) && strings.Contains(body, `"version"`) {
		return makeFindingGo(disp, port, "triton-inference", "NVIDIA Triton Server", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated NVIDIA Triton AI Inference Server (%s)", ap),
			"AI / ML Inference Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", "http://"+ap+"/v2", "GET /v2 KServe v2 Metadata HTTP 200",
			"NVIDIA Triton AI Inference Server KServe v2 REST API autentifikatsiyasiz ochiq qoldirilgan.",
			"`--grpc-restricted-protocol` / API gateway autentifikatsiyasi va tarmoq izolyatsiyasini yoqing.", 98)
	}
	cCode, cHdr, cBody, cErr := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/api/v1/collections", tms)
	if cErr == nil && cCode == 200 && isJsonContentTypeGo(cHdr, cBody) && strings.HasPrefix(strings.TrimSpace(cBody), "[") && strings.Contains(cBody, `"dimension"`) {
		return makeFindingGo(disp, port, "chromadb", "ChromaDB Vector Store", truncStrGo(cBody, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated ChromaDB AI Vector Store (%s)", ap),
			"AI / Vector Database Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", "http://"+ap+"/api/v1/collections", "GET /api/v1/collections HTTP 200",
			"ChromaDB RAG vektor bazasi token autentifikatsiyasiz kolleksiyalarni qaytarmoqda.",
			"`CHROMA_SERVER_AUTHN_PROVIDER` token autentifikatsiyasini yoqing.", 98)
	}
	return nil
}

func verifyTritonGrpcOrKongAdminSocketGo(host string, disp string, port int, cp int, tms int, useTLS ...bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	tlsFlag := len(useTLS) > 0 && useTLS[0]
	sch := "http"
	if tlsFlag {
		sch = "https"
	}
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(strings.ToLower(body), `"welcome to kong"`) && strings.Contains(body, `"configuration"`) {
		res := makeFindingGo(disp, port, "kong-admin", "Kong API Gateway Admin", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Kong API Gateway Admin Interface (%s)", ap),
			"Gateway / Infrastructure Exposure", "Critical", 9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", sch+"://"+ap+"/", "GET / Kong Admin Configuration HTTP 200",
			"Kong API Gateway ma'muriy boshqaruv porti (`:8001`) tashqi tarmoqqa parolsiz ochiq qoldirilgan.",
			"`admin_listen = 127.0.0.1:8001` o'rnating va Kong RBAC yoqing.", 99)
		res.UseTLS = tlsFlag
		return res
	}
	h2Preface := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00)
	raw, gErr := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{h2Preface}, tms, false, tlsFlag)
	if gErr == nil && len(raw) >= 9 && raw[3] == 0x04 {
		return &SocketProbeResult{Host: disp, Port: port, Service: "triton-grpc", Version: "Triton gRPC Inference", Banner: "HTTP/2 gRPC SETTINGS", UseTLS: tlsFlag}
	}
	return nil
}

func verifyPrometheusServerSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	code, hdr, body, err := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/api/v1/status/buildinfo", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"status":"success"`) && strings.Contains(body, `"version"`) {
		return makeFindingGo(disp, port, "prometheus", "Prometheus Server", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Prometheus Server Query API (%s)", ap),
			"Monitoring / Telemetry Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", "http://"+ap+"/api/v1/status/buildinfo", "GET /api/v1/status/buildinfo HTTP 200",
			"Prometheus Server PromQL API autentifikatsiyasiz monitoring va klaster metama'lumotlarini qaytarmoqda.",
			"Prometheus `--web.config.file` da TLS + BasicAuth yoqing va `:9090` portini ichki tarmoqqa cheklang.", 99)
	}
	return nil
}

func verifyAlertmanagerSocketGo(host string, disp string, port int, cp int, tms int, useTLS ...bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	tlsFlag := len(useTLS) > 0 && useTLS[0]
	sch := "http"
	if tlsFlag {
		sch = "https"
	}
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/api/v2/status", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"versionInfo"`) && strings.Contains(body, `"config"`) {
		res := makeFindingGo(disp, port, "alertmanager", "Prometheus Alertmanager", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Prometheus Alertmanager API (%s)", ap),
			"Monitoring / Telemetry Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", sch+"://"+ap+"/api/v2/status", "GET /api/v2/status HTTP 200",
			"Prometheus Alertmanager v2 API autentifikatsiyasiz konfiguratsiya va xabarnoma kanallarini oshkor qilmoqda.",
			"Alertmanager `--web.config.file` orqali BasicAuth/mTLS o'rnating va `:9093` portini yoping.", 99)
		res.UseTLS = tlsFlag
		return res
	}
	return nil
}

func verifyVmwareWso2ConsoleSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	code, hdr, body, err := httpSocketProbeSniGo("https", host, disp, cp, "GET", "/carbon/admin/login.jsp", tms)
	if err == nil && code == 200 && (strings.Contains(body, "WSO2") || strings.Contains(hdr.Get("Server"), "WSO2")) {
		return &SocketProbeResult{Host: disp, Port: port, Service: "wso2-carbon", Version: "WSO2 Management Console", Banner: "HTTPS 200 WSO2 Carbon", UseTLS: true}
	}
	vCode, _, vBody, vErr := httpSocketProbeSniGo("https", host, disp, cp, "GET", "/ui/", tms)
	if vErr == nil && (vCode == 200 || vCode == 302) && (strings.Contains(vBody, "vSphere") || strings.Contains(vBody, "VMware")) {
		return &SocketProbeResult{Host: disp, Port: port, Service: "vmware-vsphere", Version: "VMware vSphere Console", Banner: fmt.Sprintf("HTTPS %d vSphere UI", vCode), UseTLS: true}
	}
	return nil
}

func verifyKubeletReadOnlySocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	code, hdr, body, err := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/pods", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) &&
		(strings.Contains(body, `"PodList"`) || strings.Contains(body, `"apiVersion"`)) &&
		strings.Contains(body, `"items"`) && strings.Contains(body, `"metadata"`) {
		return makeFindingGo(disp, port, "kubelet-readonly", "Kubernetes Kubelet RO", "Kubelet :10255 /pods 200",
			fmt.Sprintf("[CONFIRMED] Unauthenticated Kubernetes Kubelet Read-Only Port (%s)", ap),
			"Container / Cluster Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			"CWE-200", "A05:2021 - Security Misconfiguration", "http://"+ap+"/pods", "GET /pods HTTP 200 (PodList)",
			"Kubelet eskirgan read-only HTTP porti (`--read-only-port=10255`) autentifikatsiyasiz Pod va muhit metama'lumotlarini oshkor qilmoqda.",
			"Kubelet konfiguratsiyasida `readOnlyPort: 0` (`--read-only-port=0`) o'rnating.", 99)
	}
	return nil
}

func verifyOllamaSocketGo(host string, disp string, port int, cp int, tms int, useTLS ...bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	tlsFlag := len(useTLS) > 0 && useTLS[0]
	sch := "http"
	if tlsFlag {
		sch = "https"
	}
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/api/tags", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"models"`) {
		res := makeFindingGo(disp, port, "ollama", "Ollama LLM Runtime", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Ollama LLM Model Runtime API (%s)", ap),
			"AI / ML Inference Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", sch+"://"+ap+"/api/tags", "GET /api/tags HTTP 200",
			"Ollama LLM xizmati tashqi interfeysda autentifikatsiyasiz modellarni boshqarishga ruxsat bermoqda.",
			"`OLLAMA_HOST=127.0.0.1:11434` o'rnating va reverse-proxy ustida Bearer autentifikatsiya qo'llang.", 99)
		res.UseTLS = tlsFlag
		return res
	}
	return nil
}

func verifyMilvusSocketGo(host string, disp string, port int, cp int, tms int, useTLS ...bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	tlsFlag := len(useTLS) > 0 && useTLS[0]
	sch := "http"
	if tlsFlag {
		sch = "https"
	}
	code, hdr, body, err := httpSocketProbeJsonPostSniGo(sch, host, disp, cp, "/v2/vectordb/collections/list", "{}", nil, tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) {
		var mObj map[string]any
		if json.Unmarshal([]byte(body), &mObj) == nil {
			codeNum, okC := mObj["code"].(float64)
			_, okArr := mObj["data"].([]any)
			if okC && int(codeNum) == 0 && okArr {
				res := makeFindingGo(disp, port, "milvus", "Milvus Vector DB", truncStrGo(body, 140),
					fmt.Sprintf("[CONFIRMED] Unauthenticated Milvus AI Vector Database API (%s)", ap),
					"AI / Vector Database Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
					"CWE-306", "A05:2021 - Security Misconfiguration", sch+"://"+ap+"/v2/vectordb/collections/list", truncStrGo(body, 120),
					"Milvus vektor ma'lumotlar bazasi autentifikatsiyasiz (`common.security.authorizationEnabled: false`) RAG kolleksiyalarini qaytarmoqda.",
					"`milvus.yaml` ichida `authorizationEnabled: true` va TLS shifrlashni yoqing.", 99)
				res.UseTLS = tlsFlag
				return res
			}
		}
	}
	h2Preface := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00)
	if raw, gErr := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{h2Preface}, tms, false, tlsFlag); gErr == nil && len(raw) >= 9 && raw[3] == 0x04 {
		return &SocketProbeResult{Host: disp, Port: port, Service: "milvus", Version: "Milvus gRPC", Banner: "Milvus HTTP/2 gRPC SETTINGS", UseTLS: tlsFlag}
	}
	return nil
}

func hasValidGrpcReflectionListRespGo(body string) bool {
	raw := []byte(strings.TrimSpace(body))
	if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body)); err == nil && len(dec) >= 6 {
		raw = dec
	}
	if len(raw) < 7 || raw[0] != 0x00 {
		return false
	}
	msgLen := int(binary.BigEndian.Uint32(raw[1:5]))
	if msgLen < 2 || msgLen > 65536 || len(raw) < 5+msgLen {
		return false
	}
	msg := raw[5 : 5+msgLen]
	// ServerReflectionResponse.list_services_response is field 6 wire-type 2 (0x32), containing printable service name
	if !bytes.Contains(msg, []byte{0x32}) && !bytes.Contains(msg, []byte("grpc.reflection")) {
		return false
	}
	printableRun := 0
	for _, b := range msg {
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' {
			printableRun++
			if printableRun >= 4 {
				return true
			}
		} else {
			printableRun = 0
		}
	}
	return false
}

func verifyGrpcReflectionSocketGo(host string, disp string, port int, cp int, tms int, useTLS ...bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	tlsFlag := len(useTLS) > 0 && useTLS[0]
	sch := "http"
	if tlsFlag {
		sch = "https"
	}
	reflHdrs := map[string]string{
		"X-Grpc-Web":   "1",
		"Content-Type": "application/grpc-web-text",
		"Accept":       "application/grpc-web-text",
	}
	// gRPC-Web-Text base64 frame for ServerReflectionRequest{list_services: "*"} ([0x00, 0x00,0x00,0x00,0x03, 0x3a,0x01,0x2a])
	code, hdr, body, err := httpSocketProbeJsonPostSniGo(
		sch, host, disp, cp,
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
		"AAAAAAM6ASo=", reflHdrs, minIntGo(tms, 900),
	)
	grpcSt := strings.TrimSpace(hdr.Get("Grpc-Status"))
	if err == nil && code == 200 && strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "application/grpc") &&
		(grpcSt == "" || grpcSt == "0") && hasValidGrpcReflectionListRespGo(body) {
		res := makeFindingGo(disp, port, "grpc", "gRPC ServerReflection", "gRPC Reflection Active",
			fmt.Sprintf("[CONFIRMED] Unauthenticated gRPC Server Reflection API (%s)", ap),
			"RPC / Schema Exposure", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
			"CWE-200", "A05:2021 - Security Misconfiguration", ap, "gRPC ServerReflectionInfo HTTP 200",
			"gRPC xizmatida `ServerReflection` autentifikatsiyasiz protobuf servis va metod sxemalarini oshkor qilmoqda.",
			"Production muhitida `reflection.Register(...)` ni o'chiring va mTLS / JWT interceptor yoqing.", 95)
		res.UseTLS = tlsFlag
		return res
	}
	h2Preface := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00)
	raw, hErr := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{h2Preface}, tms, false, tlsFlag)
	if hErr == nil && len(raw) >= 9 && raw[3] == 0x04 && raw[5] == 0x00 && raw[6] == 0x00 && raw[7] == 0x00 && raw[8] == 0x00 {
		verLbl := "gRPC HTTP/2 (h2c)"
		if tlsFlag {
			verLbl = "gRPC HTTP/2 (TLS)"
		}
		return &SocketProbeResult{Host: disp, Port: port, Service: "grpc", Version: verLbl, Banner: "HTTP/2 SETTINGS Frame Confirmed", UseTLS: tlsFlag}
	}
	return nil
}

func probeEnterprise80TcpSocketsGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	switch port {
	case 465:
		return verifySmtpSocketGo(host, disp, port, cp, tms, true)
	case 990:
		return verifyFtpSocketGo(host, disp, port, cp, tms, true)
	case 993:
		return verifyImapSocketGo(host, disp, port, cp, tms, true)
	case 995:
		return verifyPop3SocketGo(host, disp, port, cp, tms, true)
	case 2380:
		return verifyEtcdPeerSocketGo(host, disp, port, cp, tms)
	case 4369:
		return verifyEpmdSocketGo(host, disp, port, cp, tms)
	case 5671:
		return verifyAmqpSocketGo(host, disp, port, cp, tms, true)
	case 6333:
		return verifyQdrantSocketGo(host, disp, port, cp, tms)
	case 7233:
		return verifyTemporalSocketGo(host, disp, port, cp, tms)
	case 8000:
		return verifyTritonOrChromaHttpSocketGo(host, disp, port, cp, tms)
	case 8001:
		return verifyTritonGrpcOrKongAdminSocketGo(host, disp, port, cp, tms)
	case 9090:
		return verifyPrometheusServerSocketGo(host, disp, port, cp, tms)
	case 9093:
		return verifyAlertmanagerSocketGo(host, disp, port, cp, tms)
	case 9443:
		return verifyVmwareWso2ConsoleSocketGo(host, disp, port, cp, tms)
	case 9999:
		return verifyJmxAdminSocketGo(host, disp, port, cp, tms)
	case 10255:
		return verifyKubeletReadOnlySocketGo(host, disp, port, cp, tms)
	case 11434:
		return verifyOllamaSocketGo(host, disp, port, cp, tms)
	case 15671:
		return verifyRabbitmqMgmtSocketGo(host, disp, port, cp, tms, true)
	case 26257:
		return verifyCockroachDbSocketGo(host, disp, port, cp, tms)
	}
	return probeOtIcsAndPrinterSocketsGo(host, disp, port, cp, tms)
}

func verifyTftpUdpSocketGo(host string, disp string, connectPort int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, 69) + "/udp"
	rrq := []byte("\x00\x01deadhand_diag_nonexistent_99182\x00octet\x00")
	raw, err := udpExchangeSingleGo(host, connectPort, rrq, tms)
	if err == nil && len(raw) >= 4 && raw[0] == 0x00 && (raw[1] == 0x05 || raw[1] == 0x03) {
		errCode := binary.BigEndian.Uint16(raw[2:4])
		ev := fmt.Sprintf("RFC 1350 TFTP Opcode=%d Code=%d on sentinel RRQ", raw[1], errCode)
		return makeFindingGo(disp, 69, "tftp", "TFTP UDP Server", ev,
			fmt.Sprintf("[CONFIRMED] Exposed Unauthenticated TFTP File Transfer Service (%s)", ap),
			"Unauthenticated File Transfer Exposure", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
			"TFTP (`69/udp`) xizmati autentifikatsiyasiz tarmoq interfeysida javob bermoqda.",
			"TFTP xizmatini o'chiring yoki faqat izolyatsiyalangan PXE provisioning VLAN ichiga cheklang.", 95)
	}
	return nil
}

func verifyIkev2UdpSocketGo(host string, disp string, connectPort int, tms int) *SocketProbeResult {
	pkt := make([]byte, 28)
	copy(pkt[0:8], []byte("SPCTIKE2"))
	pkt[16] = 0x00 // NextPayload: None (header capability ping)
	pkt[17] = 0x20 // IKEv2 Major=2 Minor=0
	pkt[18] = 34   // ExchangeType: IKE_SA_INIT
	pkt[19] = 0x08 // Flags: Initiator
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	raw, err := udpExchangeSingleGo(host, connectPort, pkt, tms)
	if err == nil && len(raw) >= 28 && bytes.Equal(raw[0:8], []byte("SPCTIKE2")) && (raw[17]>>4) == 2 && raw[18] == 34 {
		return &SocketProbeResult{Host: disp, Port: 500, Service: "isakmp", Version: "IKEv2 VPN Gateway", Banner: "RFC 7296 IKE_SA_INIT Responder"}
	}
	return nil
}

func verifyIpmiUdpSocketGo(host string, disp string, connectPort int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, 623) + "/udp"
	rmcpPing := []byte{0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x80, 0x00, 0x00, 0x00}
	pongOk := false
	pongSup := ""
	if raw, err := udpExchangeSingleGo(host, connectPort, rmcpPing, tms); err == nil && len(raw) >= 20 && raw[0] == 0x06 && raw[3] == 0x06 && raw[8] == 0x40 {
		pongOk = true
		if len(raw) >= 22 {
			pongSup = fmt.Sprintf("Entities=0x%02x Interactions=0x%02x", raw[20], raw[21])
		}
	}
	// IPMI v2.0 RMCP+ Open Session Request proposing Cipher Suite 0 (RAKP-None / Integrity-None / Conf-None)
	openSess := []byte{
		0x06, 0x00, 0xff, 0x07, 0x06, 0x10,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20, 0x00,
		0x50, 0x00, 0x00, 0x00, 0x54, 0x43, 0x50, 0x53,
		0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
	}
	cipher0Accepted := false
	c0Tms := minIntGo(tms, 350)
	if c0Tms < 150 {
		c0Tms = 150
	}
	if rPlus, pErr := udpExchangeSingleGo(host, connectPort, openSess, c0Tms); pErr == nil && len(rPlus) >= 20 && rPlus[0] == 0x06 && rPlus[3] == 0x07 && rPlus[4] == 0x06 && (rPlus[5]&0x3f) == 0x11 && rPlus[17] == 0x00 {
		cipher0Accepted = true
	}
	if cipher0Accepted {
		ev := "UDP 623 RMCP+ OpenSession Status=0x00 (RAKP Cipher-0 Accepted)"
		if pongSup != "" {
			ev += " | " + pongSup
		}
		return makeFindingGo(disp, 623, "asf-rmcp", "IPMI v2.0 BMC (Cipher-0)", ev,
			fmt.Sprintf("[CONFIRMED] IPMI v2.0 BMC Accepts Unauthenticated RAKP Cipher-0 (%s)", ap),
			"Out-of-Band Management Exposure", "Critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			"CWE-284", "A05:2021 - Security Misconfiguration", ap, ev,
			"IPMI v2.0 BMC apparat interfeysi autentifikatsiyasiz Cipher Suite 0 (`RAKP-None`) rejimini qabul qilmoqda.",
			"BMC konfiguratsiyasida Cipher Suite 0 ni o'chiring va IPMI portini izolyatsiyalangan OOB VLAN ortiga oling.", 99)
	}
	if pongOk {
		ev := "UDP 623 RMCP ASF Presence Pong (0x40)"
		if pongSup != "" {
			ev += " | " + pongSup
		}
		return makeFindingGo(disp, 623, "asf-rmcp", "IPMI v2.0 BMC", "RMCP ASF Presence Pong",
			fmt.Sprintf("[CONFIRMED] Exposed Out-of-Band IPMI BMC Management Interface (%s)", ap),
			"Out-of-Band Management Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-284", "A05:2021 - Security Misconfiguration", ap, ev,
			"Serverning apparat darajasidagi boshqaruv interfeysi (IPMI / iDRAC / iLO BMC) ochiq tarmoqda javob bermoqda.",
			"BMC/IPMI interfeysini alohida izolyatsiyalangan OOB management VLAN ortiga o'tkazing.", 99)
	}
	return nil
}

func verifyCoapUdpSocketGo(host string, disp string, connectPort int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, 5683) + "/udp"
	coapReq := append([]byte{0x40, 0x01, 0x53, 0x50, 0xbb}, []byte(".well-known")...)
	coapReq = append(coapReq, 0x04)
	coapReq = append(coapReq, []byte("core")...)
	raw, err := udpExchangeSingleGo(host, connectPort, coapReq, tms)
	if err == nil && len(raw) >= 6 && (raw[0]>>6) == 1 && raw[1] == 0x45 && bytes.Contains(raw, []byte("</")) {
		links := ""
		if idx := bytes.IndexByte(raw, 0xff); idx >= 0 && idx+1 < len(raw) {
			links = truncStrGo(string(raw[idx+1:]), 120)
		}
		ev := "RFC 7252 CoAP 2.05 Content /.well-known/core"
		if links != "" {
			ev += ": " + links
		}
		return makeFindingGo(disp, 5683, "coap", "CoAP v1 Server", ev,
			fmt.Sprintf("[CONFIRMED] Unauthenticated CoAP IoT Resource Directory (%s)", ap),
			"IoT / Protocol Exposure", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
			"CoAP (`5683/udp`) IoT xizmati DTLS autentifikatsiyasisiz `/.well-known/core` resurslar katalogini ochiq qaytarmoqda.",
			"CoAPS (`5684/udp` DTLS) rejimiga o'ting va `:5683/udp` portini tashqi tarmoqdan yoping.", 96)
	}
	return nil
}
