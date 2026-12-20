// DEADHAND Clean-Room Read-Only OT / ICS / SCADA & Enterprise Printer Wire Verifiers (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func computeDnp3Crc16Go(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if (crc & 1) != 0 {
				crc = (crc >> 1) ^ 0xA6BC
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

func extractPrintableTokensGo(raw []byte, minLen int, maxItems int) []string {
	var out []string
	var cur []byte
	seen := make(map[string]bool)
	flush := func() {
		if len(cur) >= minLen {
			s := strings.TrimSpace(string(cur))
			if len(s) >= minLen && !seen[s] && len(out) < maxItems {
				seen[s] = true
				out = append(out, truncStrGo(s, 56))
			}
		}
		cur = cur[:0]
	}
	for _, b := range raw {
		if b >= 0x20 && b <= 0x7E {
			cur = append(cur, b)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func verifyS7commSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	conn, err := dialSocketTargetGo(host, disp, cp, tms, false)
	if err != nil {
		return nil
	}
	defer conn.Close()

	cotpCr := []byte{
		0x03, 0x00, 0x00, 0x16, 0x11, 0xE0, 0x00, 0x00,
		0x00, 0x01, 0x00, 0xC1, 0x02, 0x01, 0x00, 0xC2,
		0x02, 0x01, 0x02, 0xC0, 0x01, 0x0A,
	}
	if _, err = conn.Write(cotpCr); err != nil {
		return nil
	}
	r1 := make([]byte, 256)
	n1, err := conn.Read(r1)
	if err != nil || n1 < 7 || r1[0] != 0x03 || r1[1] != 0x00 || r1[5] != 0xD0 {
		return nil
	}

	s7Setup := []byte{
		0x03, 0x00, 0x00, 0x19, 0x02, 0xF0, 0x80,
		0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
		0x00, 0x00, 0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0,
	}
	if _, err = conn.Write(s7Setup); err != nil {
		return nil
	}
	r2 := make([]byte, 256)
	n2, err := conn.Read(r2)
	if err != nil || n2 < 12 || r2[0] != 0x03 || r2[7] != 0x32 || (r2[8] != 0x03 && r2[8] != 0x02) {
		return nil
	}

	szl0011 := []byte{
		0x03, 0x00, 0x00, 0x21, 0x02, 0xF0, 0x80,
		0x32, 0x07, 0x00, 0x00, 0x02, 0x00, 0x00, 0x08,
		0x00, 0x08, 0x00, 0x01, 0x12, 0x04, 0x11, 0x44,
		0x01, 0x00, 0xFF, 0x09, 0x00, 0x04, 0x00, 0x11, 0x00, 0x00,
	}
	ver := "Siemens SIMATIC S7 PLC"
	ev := "ISO-on-TCP COTP CC (0xD0) + S7comm SetupAck (0x32)"
	if _, wErr := conn.Write(szl0011); wErr == nil {
		r3 := make([]byte, 1024)
		if n3, rErr := conn.Read(r3); rErr == nil && n3 > 24 && r3[0] == 0x03 && r3[7] == 0x32 {
			toks := extractPrintableTokensGo(r3[20:n3], 4, 4)
			if len(toks) > 0 {
				joined := strings.Join(toks, " ")
				ver = "SIMATIC S7 (" + truncStrGo(joined, 64) + ")"
				ev += " | SZL 0x0011: " + joined
			}
		}
	}
	return makeFindingGo(
		disp, port, "s7comm", ver, ev,
		fmt.Sprintf("[CONFIRMED] Unauthenticated Industrial Siemens S7comm PLC Endpoint (%s)", ap),
		"OT / ICS Protocol Exposure", "Critical", 9.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"Sanoat Siemens SIMATIC S7 PLC kontrolleri (`TCP/102`) autentifikatsiyasiz ISO-on-TCP S7comm sessiyasi va SZL identifikatsiya so'rovlariga javob bermoqda.",
		"S7comm (`:102`) portini korporativ/internet tarmog'idan OT DMZ firewall orqali ajrating va TIA Portal CPU Protection (`Full protection`) darajasini yoqing.",
		99,
	)
}

func cipVendorNameGo(vid uint16) string {
	switch vid {
	case 1:
		return "Rockwell Automation"
	case 47:
		return "Omron"
	case 283:
		return "Schneider Electric"
	default:
		return fmt.Sprintf("CIP-Vendor-%d", vid)
	}
}

func verifyEthernetIpCipSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	req := make([]byte, 24)
	binary.LittleEndian.PutUint16(req[0:2], 0x0063) // ListIdentity
	copy(req[12:20], []byte("SPCTOT16"))

	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{req}, tms, false, false)
	if err != nil || len(raw) < 30 {
		return nil
	}
	if binary.LittleEndian.Uint16(raw[0:2]) != 0x0063 || !bytes.Equal(raw[12:20], []byte("SPCTOT16")) {
		return nil
	}
	itemCnt := binary.LittleEndian.Uint16(raw[24:26])
	if itemCnt < 1 || len(raw) < 30 {
		return nil
	}
	itemType := binary.LittleEndian.Uint16(raw[26:28])
	itemLen := int(binary.LittleEndian.Uint16(raw[28:30]))
	if itemType != 0x000C || itemLen < 26 || 30+itemLen > len(raw) {
		return nil
	}
	idData := raw[30 : 30+itemLen]
	vendorID := binary.LittleEndian.Uint16(idData[18:20])
	revMaj := idData[24]
	revMin := idData[25]
	prodName := "EtherNet/IP CIP Controller"
	if len(idData) >= 33 {
		nLen := int(idData[32])
		if nLen > 0 && 33+nLen <= len(idData) {
			cand := strings.TrimSpace(string(idData[33 : 33+nLen]))
			if cand != "" {
				prodName = truncStrGo(cand, 64)
			}
		}
	}
	vName := cipVendorNameGo(vendorID)
	ver := fmt.Sprintf("%s %s Firmware %d.%d", vName, prodName, revMaj, revMin)
	ev := fmt.Sprintf("EtherNet/IP ListIdentity (0x0063) | Vendor=%s | Product=%s | Rev=%d.%d", vName, prodName, revMaj, revMin)
	return makeFindingGo(
		disp, port, "ethernet-ip", truncStrGo(ver, 96), ev,
		fmt.Sprintf("[CONFIRMED] Unauthenticated Industrial EtherNet/IP CIP Identity Endpoint (%s)", ap),
		"OT / ICS Protocol Exposure", "High", 8.6,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"EtherNet/IP CIP sanoat kontrolleri (`TCP/44818`) autentifikatsiyasiz `ListIdentity` diagnostika va qurilma reviziyasi so'rovlariga ochiq.",
		"EtherNet/IP (`:44818`) interfeysini Purdue Level 1/2 OT VLAN ichiga izolyatsiya qiling va CIP Security (TLS/DTLS) yoqing.",
		99,
	)
}

func verifyOpcUaSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	epUrl := fmt.Sprintf("opc.tcp://%s", ap)
	msgLen := 32 + len(epUrl)
	hel := make([]byte, msgLen)
	copy(hel[0:4], []byte("HELF"))
	binary.LittleEndian.PutUint32(hel[4:8], uint32(msgLen))
	binary.LittleEndian.PutUint32(hel[8:12], 0)
	binary.LittleEndian.PutUint32(hel[12:16], 65536)
	binary.LittleEndian.PutUint32(hel[16:20], 65536)
	binary.LittleEndian.PutUint32(hel[20:24], 0)
	binary.LittleEndian.PutUint32(hel[24:28], 0)
	binary.LittleEndian.PutUint32(hel[28:32], uint32(len(epUrl)))
	copy(hel[32:], []byte(epUrl))

	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{hel}, tms, false, false)
	if err != nil || len(raw) < 28 || !bytes.Equal(raw[0:4], []byte("ACKF")) {
		return nil
	}
	ackLen := binary.LittleEndian.Uint32(raw[4:8])
	if ackLen < 28 || ackLen > 4096 {
		return nil
	}
	protoVer := binary.LittleEndian.Uint32(raw[8:12])
	recvBuf := binary.LittleEndian.Uint32(raw[12:16])
	ev := fmt.Sprintf("OPC-UA Binary ACKF (proto=%d recvBuf=%d endpoint=%s)", protoVer, recvBuf, epUrl)
	return makeFindingGo(
		disp, port, "opc-ua", "OPC-UA Binary Server", ev,
		fmt.Sprintf("[CONFIRMED] Exposed Industrial OPC-UA Binary Endpoint (%s)", ap),
		"OT / ICS Protocol Exposure", "High", 8.2,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"OPC-UA sanoat telemetriya serveri (`TCP/4840`) ochiq tarmoqdan `HEL/ACK` transport sessiyasini qabul qilmoqda.",
		"OPC-UA serverda `SecurityPolicy#None` va `Anonymous` token rejimini o'chiring, `Basic256Sha256` (`SignAndEncrypt`) hamda OT DMZ ACL qo'llang.",
		98,
	)
}

func verifyIec104SocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	testFrAct := []byte{0x68, 0x04, 0x43, 0x00, 0x00, 0x00}
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{testFrAct}, tms, false, false)
	if err != nil || len(raw) < 6 {
		return nil
	}
	if raw[0] != 0x68 || raw[1] != 0x04 || raw[2] != 0x83 || raw[3] != 0x00 || raw[4] != 0x00 || raw[5] != 0x00 {
		return nil
	}
	ev := "IEC 60870-5-104 APCI U-Frame TESTFR con (0x68 0x04 0x83)"
	return makeFindingGo(
		disp, port, "iec-104", "IEC 60870-5-104 RTU", ev,
		fmt.Sprintf("[CONFIRMED] Unauthenticated IEC 60870-5-104 Substation Telecontrol Port (%s)", ap),
		"OT / ICS Protocol Exposure", "Critical", 9.4,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"Elektr podstansiyasi teleboshqaruv protokoli (`IEC 60870-5-104`, `TCP/2404`) shifrlash va autentifikatsiyasiz ochiq holatda javob bermoqda.",
		"`IEC 62351-3` TLS himoyasini yoqing va `:2404` portini qat'iy SCADA RTU IP-allowlist ortiga izolyatsiya qiling.",
		99,
	)
}

func verifyDnp3SocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	hdr := []byte{0x05, 0x64, 0x05, 0xC9, 0x01, 0x00, 0x00, 0x00}
	crc := computeDnp3Crc16Go(hdr)
	frame := make([]byte, 10)
	copy(frame[0:8], hdr)
	binary.LittleEndian.PutUint16(frame[8:10], crc)

	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{frame}, tms, false, false)
	if err != nil || len(raw) < 10 || raw[0] != 0x05 || raw[1] != 0x64 {
		return nil
	}
	gotCrc := binary.LittleEndian.Uint16(raw[8:10])
	if gotCrc != computeDnp3Crc16Go(raw[0:8]) {
		return nil
	}
	fnCode := raw[3] & 0x0F
	if fnCode != 0x0B && fnCode != 0x00 && fnCode != 0x0F {
		return nil
	}
	srcAddr := binary.LittleEndian.Uint16(raw[6:8])
	ev := fmt.Sprintf("IEEE 1815 DNP3 Link-Status Reply (fn=0x%02x src=%d crc16=0x%04x verified)", fnCode, srcAddr, gotCrc)
	return makeFindingGo(
		disp, port, "dnp3", "IEEE 1815 DNP3 Outstation", ev,
		fmt.Sprintf("[CONFIRMED] Exposed Industrial DNP3 SCADA Outstation (%s)", ap),
		"OT / ICS Protocol Exposure", "Critical", 9.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"DNP3 SCADA outstation (`TCP/20000`) ochiq tarmoqdan haqiqiy CRC-16 tasdiqlangan Data-Link status so'rovlariga javob bermoqda.",
		"DNP3 Secure Authentication v5 (`DNP3-SA`) + TLS o'rnating va `:20000` portini tashqi tarmoqdan OT firewallda yoping.",
		99,
	)
}

func extractFoxKvGo(body string, key string) string {
	needle := key + "=s:"
	idx := strings.Index(body, needle)
	if idx < 0 {
		return ""
	}
	rest := body[idx+len(needle):]
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	return truncStrGo(strings.TrimSpace(rest), 48)
}

func verifyNiagaraFoxSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	hello := []byte("fox a 0 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n")
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{hello}, tms, false, useTLS)
	if err != nil || len(raw) < 16 {
		return nil
	}
	out := string(raw)
	if !strings.HasPrefix(out, "fox a ") || !strings.Contains(out, "fox.version=") {
		return nil
	}
	fVer := extractFoxKvGo(out, "fox.version")
	appVer := extractFoxKvGo(out, "app.version")
	stName := extractFoxKvGo(out, "station.name")
	ver := "Tridium Niagara"
	if appVer != "" {
		ver = "Tridium Niagara " + appVer
	} else if fVer != "" {
		ver = "Tridium Niagara Fox " + fVer
	}
	if useTLS {
		return &SocketProbeResult{Host: disp, Port: port, Service: "niagara-foxs", Version: ver, Banner: truncStrGo(out, 120), UseTLS: true}
	}
	ev := fmt.Sprintf("Cleartext Niagara Fox hello (%s station=%s)", ver, stName)
	return makeFindingGo(
		disp, port, "niagara-fox", ver, ev,
		fmt.Sprintf("[CONFIRMED] Cleartext Tridium Niagara Fox Building Controller Disclosure (%s)", ap),
		"OT / ICS Protocol Exposure", "High", 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		"CWE-319", "A02:2021 - Cryptographic Failures", ap, ev,
		"Tridium Niagara Fox (`TCP/1911`) shifrlanmagan kanalda BMS kontroller versiyasi va stansiya ma'lumotlarini oshkor qilmoqda.",
		"Shifrlanmagan Fox (`:1911`) portini o'chirib, faqat TLS bilan himoyalangan FoxS (`:4911`) rejimini qoldiring.",
		98,
	)
}

func buildIppGetPrinterAttributesReqGo(printerURI string) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01})
	writeAttr := func(tag byte, name string, val string) {
		b.WriteByte(tag)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(name)))
		b.WriteString(name)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(val)))
		b.WriteString(val)
	}
	writeAttr(0x47, "attributes-charset", "utf-8")
	writeAttr(0x48, "attributes-natural-language", "en")
	writeAttr(0x45, "printer-uri", printerURI)
	b.WriteByte(0x03)
	return b.Bytes()
}

func parseIppStringAttributesGo(raw []byte) map[string]string {
	attrs := make(map[string]string)
	if len(raw) < 9 {
		return attrs
	}
	pos := 8
	lastName := ""
	for pos < len(raw) {
		tag := raw[pos]
		pos++
		if tag == 0x03 {
			break
		}
		if tag <= 0x0F {
			continue
		}
		if pos+2 > len(raw) {
			break
		}
		nLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		if nLen < 0 || pos+nLen+2 > len(raw) {
			break
		}
		name := string(raw[pos : pos+nLen])
		pos += nLen
		if name != "" {
			lastName = strings.ToLower(name)
		}
		vLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		if vLen < 0 || pos+vLen > len(raw) {
			break
		}
		val := raw[pos : pos+vLen]
		pos += vLen
		if lastName != "" && (tag == 0x41 || tag == 0x42 || tag == 0x44 || tag == 0x45 || tag == 0x46 || tag == 0x47 || tag == 0x48) {
			s := strings.TrimSpace(string(val))
			if s != "" {
				if prev := attrs[lastName]; prev != "" {
					attrs[lastName] = prev + "," + s
				} else {
					attrs[lastName] = s
				}
			}
		}
	}
	return attrs
}

func verifyIppPrinterSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	dur := time.Duration(tms) * time.Millisecond
	sni := resolveTlsServerNameForProbeGo(host, disp)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: sni},
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			return dialRawOrProxyTcpGo(addr, dur)
		},
	}
	cli := &http.Client{
		Transport: tr,
		Timeout:   dur,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()

	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	hp := net.JoinHostPort(cleanHost, strconv.Itoa(cp))
	printerURI := fmt.Sprintf("ipp://%s/ipp/print", ap)
	ippPayload := buildIppGetPrinterAttributesReqGo(printerURI)

	req, err := http.NewRequest(http.MethodPost, "http://"+hp+"/ipp/print", bytes.NewReader(ippPayload))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/ipp")
	req.Header.Set("User-Agent", "DEADHAND-Audit/0.1.0")
	resp, err := cli.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return &SocketProbeResult{
			Host: disp, Port: port, Service: "ipp", Version: "IPP Service (Auth Required)",
			Banner: fmt.Sprintf("IPP HTTP %d", resp.StatusCode),
		}
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(ct, "application/ipp") || len(body) < 9 {
		return nil
	}
	if body[0] != 0x01 && body[0] != 0x02 {
		return nil
	}
	ippStatus := binary.BigEndian.Uint16(body[2:4])
	if ippStatus > 0x00FF {
		return nil
	}
	attrs := parseIppStringAttributesGo(body)
	model := attrs["printer-make-and-model"]
	fw := attrs["printer-firmware-string-version"]
	authSup := strings.ToLower(attrs["uri-authentication-supported"])
	srvHdr := strings.TrimSpace(resp.Header.Get("Server"))
	ver := "IPP Network Printer"
	if model != "" {
		ver = model
		if fw != "" {
			ver += " FW " + fw
		}
	} else if srvHdr != "" {
		ver = srvHdr
	}
	if authSup != "" && !strings.Contains(authSup, "none") {
		return &SocketProbeResult{Host: disp, Port: port, Service: "ipp", Version: truncStrGo(ver, 88), Banner: "IPP Auth=" + authSup}
	}
	ev := fmt.Sprintf("RFC 8011 IPP Get-Printer-Attributes 0x%04x (%s | auth=%s)", ippStatus, truncStrGo(ver, 72), authSup)
	return makeFindingGo(
		disp, port, "ipp", truncStrGo(ver, 88), ev,
		fmt.Sprintf("[CONFIRMED] Unauthenticated IPP Network Printer Service (%s)", ap),
		"Enterprise Printer / IoT Exposure", "High", 7.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"Korporativ tarmoq printeri (`IPP TCP/631`) autentifikatsiyasiz (`uri-authentication-supported=none`) qurilma holati va chop etish navbatini qabul qilmoqda.",
		"CUPS / Printer boshqaruv panelida IPP autentifikatsiyasini (`AuthType Default`) va IPPS TLS (`RequireEncryption`) rejimini yoqing hamda `:631` ni Print-Server VLAN'ga cheklang.",
		97,
	)
}

func verifyHpPjlPrinterSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	pjlProbe := []byte("\x1b%-12345X@PJL INFO ID\r\n\x1b%-12345X")
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{pjlProbe}, tms, false, false)
	if err != nil || len(raw) < 12 || bytes.Contains(raw, []byte("\x1b%-12345X")) ||
		!bytes.HasPrefix(bytes.TrimLeft(bytes.ToUpper(raw), "\r\n\x00 "), []byte("@PJL INFO ID")) {
		return nil
	}
	model := "HP JetDirect PJL Printer"
	for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n") {
		t := strings.Trim(strings.TrimSpace(ln), "\"\x0c")
		if t == "" || strings.HasPrefix(strings.ToUpper(t), "@PJL") {
			continue
		}
		model = truncStrGo(t, 76)
		break
	}
	ev := "Read-Only @PJL INFO ID: " + model
	return makeFindingGo(
		disp, port, "hp-pjl", model, ev,
		fmt.Sprintf("[CONFIRMED] Unauthenticated HP JetDirect PJL Printer Control Port (%s)", ap),
		"Enterprise Printer / IoT Exposure", "High", 8.2,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"Tarmoq printerining JetDirect PJL (`TCP/9100`) boshqaruv soketi autentifikatsiyasiz PJL so'rovlariga ochiq qoldirilgan.",
		"Printer Embedded Web Server (EWS) sozlamalarida `9100 Raw Printing / PJL Password` himoyasini yoqing va faqat markaziy Print-Server IP manziliga ACL ruxsat bering.",
		99,
	)
}

func verifyBacnetIpUdpSocketGo(host string, disp string, connectPort int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, 47808) + "/udp"
	// BVLC Original-Unicast-NPDU (0x81 0x0A) + NPDU (0x01 0x04) + ReadProperty Device(0x3FFFFF) object-name(77)
	bacReq := []byte{
		0x81, 0x0A, 0x00, 0x11,
		0x01, 0x04,
		0x00, 0x05, 0x50, 0x0C,
		0x0C, 0x02, 0x3F, 0xFF, 0xFF,
		0x19, 0x4D,
	}
	raw, err := udpExchangeSingleGo(host, connectPort, bacReq, tms)
	if err != nil || len(raw) < 12 || raw[0] != 0x81 || (raw[1] != 0x0A && raw[1] != 0x0B) {
		return nil
	}
	bvlcLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if bvlcLen < 10 || bvlcLen > len(raw) {
		return nil
	}
	payload := raw[4:bvlcLen]
	if len(payload) < 6 || payload[0] != 0x01 {
		return nil
	}
	// Locate Complex-ACK (0x30) with matching InvokeID 0x50 and ReadProperty (0x0C)
	ackIdx := bytes.Index(payload, []byte{0x30, 0x50, 0x0C})
	if ackIdx < 0 {
		return nil
	}
	devDesc := "BACnet/IP Controller"
	if csIdx := bytes.IndexByte(payload[ackIdx:], 0x75); csIdx >= 0 {
		absIdx := ackIdx + csIdx
		if absIdx+2 < len(payload) {
			sLen := int(payload[absIdx+1])
			start := absIdx + 2
			if sLen > 1 && start+sLen <= len(payload) {
				// First byte inside BACnet CharacterString is encoding (0x00 = UTF-8)
				rawStr := payload[start+1 : start+sLen]
				toks := extractPrintableTokensGo(rawStr, 3, 2)
				if len(toks) > 0 {
					devDesc = strings.Join(toks, " ")
				}
			}
		}
	}
	ev := "BACnet/IP BVLC 0x81 Complex-ACK ReadProperty(Device.object-name): " + devDesc
	return makeFindingGo(
		disp, 47808, "bacnet", truncStrGo(devDesc, 84), ev,
		fmt.Sprintf("[CONFIRMED] Unauthenticated BACnet/IP Building Automation Controller (%s)", ap),
		"OT / ICS Protocol Exposure", "High", 8.2,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
		"BACnet/IP bino avtomatizatsiyasi kontrolleri (`47808/udp`) autentifikatsiyasiz ReadProperty telemetriya so'rovlariga javob bermoqda.",
		"BACnet/SC (TLS 1.3 Secure Connect) arxitekturasiga o'ting va `:47808/udp` portini BMS VLAN ichiga firewall orqali cheklang.",
		98,
	)
}

func probeOtIcsAndPrinterSocketsGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	switch port {
	case 102:
		return verifyS7commSocketGo(host, disp, port, cp, tms)
	case 631:
		return verifyIppPrinterSocketGo(host, disp, port, cp, tms)
	case 1911:
		return verifyNiagaraFoxSocketGo(host, disp, port, cp, tms, false)
	case 2404:
		return verifyIec104SocketGo(host, disp, port, cp, tms)
	case 4840:
		return verifyOpcUaSocketGo(host, disp, port, cp, tms)
	case 4911:
		return verifyNiagaraFoxSocketGo(host, disp, port, cp, tms, true)
	case 20000:
		return verifyDnp3SocketGo(host, disp, port, cp, tms)
	case 44818:
		return verifyEthernetIpCipSocketGo(host, disp, port, cp, tms)
	}
	return probeEnterprise125SocketsGo(host, disp, port, cp, tms)
}
