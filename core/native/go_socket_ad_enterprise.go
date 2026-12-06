// SPECTRE v10.0 Enterprise AD/SMB/LDAP/Kerberos/RPC, Cloud-Native & UDP Verifiers
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var reLdapDnCtxGo = regexp.MustCompile(`(?i)DC=[A-Za-z0-9\-]+(?:,DC=[A-Za-z0-9\-]+)+`)

func buildBerLdapRootDseReqGo() []byte {
	// Clean-room RFC 4511 SearchRequest(msgID=1, base="", scope=baseObject(0), filter=(objectClass=*))
	attrs := [][]byte{
		[]byte("defaultNamingContext"),
		[]byte("dnsHostName"),
		[]byte("domainFunctionality"),
		[]byte("vendorVersion"),
	}
	var attrSeq []byte
	for _, a := range attrs {
		attrSeq = append(attrSeq, 0x04, byte(len(a)))
		attrSeq = append(attrSeq, a...)
	}
	attrWrap := append([]byte{0x30, byte(len(attrSeq))}, attrSeq...)
	objCls := []byte("objectClass")
	filterPresent := append([]byte{0x87, byte(len(objCls))}, objCls...)
	body := []byte{
		0x04, 0x00, // baseObject ""
		0x0a, 0x01, 0x00, // scope: baseObject (0)
		0x0a, 0x01, 0x00, // derefAliases: neverDerefAliases (0)
		0x02, 0x01, 0x00, // sizeLimit: 0
		0x02, 0x01, 0x05, // timeLimit: 5
		0x01, 0x01, 0x00, // typesOnly: FALSE
	}
	body = append(body, filterPresent...)
	body = append(body, attrWrap...)
	searchOp := append([]byte{0x63, byte(len(body))}, body...)
	msg := append([]byte{0x02, 0x01, 0x01}, searchOp...)
	return append([]byte{0x30, byte(len(msg))}, msg...)
}

func buildBerLdapAnonProbeSearchGo(baseDN string) []byte {
	dnBytes := []byte(baseDN)
	attrDn := []byte("dn")
	attrSeq := append([]byte{0x04, byte(len(attrDn))}, attrDn...)
	attrWrap := append([]byte{0x30, byte(len(attrSeq))}, attrSeq...)
	objCls := []byte("objectClass")
	filterPresent := append([]byte{0x87, byte(len(objCls))}, objCls...)
	body := append([]byte{0x04, byte(len(dnBytes))}, dnBytes...)
	body = append(body,
		0x0a, 0x01, 0x01, // scope: singleLevel (1)
		0x0a, 0x01, 0x00, // derefAliases: never (0)
		0x02, 0x01, 0x01, // sizeLimit: 1
		0x02, 0x01, 0x04, // timeLimit: 4
		0x01, 0x01, 0x00, // typesOnly: FALSE
	)
	body = append(body, filterPresent...)
	body = append(body, attrWrap...)
	searchOp := append([]byte{0x63, byte(len(body))}, body...)
	msg := append([]byte{0x02, 0x01, 0x03}, searchOp...)
	return append([]byte{0x30, byte(len(msg))}, msg...)
}

func buildBerLdapMaqSearchGo(baseDN string) []byte {
	dnBytes := []byte(baseDN)
	attrMaq := []byte("ms-DS-MachineAccountQuota")
	attrSeq := append([]byte{0x04, byte(len(attrMaq))}, attrMaq...)
	attrWrap := append([]byte{0x30, byte(len(attrSeq))}, attrSeq...)
	objCls := []byte("objectClass")
	filterPresent := append([]byte{0x87, byte(len(objCls))}, objCls...)
	body := append([]byte{0x04, byte(len(dnBytes))}, dnBytes...)
	body = append(body,
		0x0a, 0x01, 0x00, // scope: baseObject (0)
		0x0a, 0x01, 0x00, // derefAliases: never (0)
		0x02, 0x01, 0x01, // sizeLimit: 1
		0x02, 0x01, 0x03, // timeLimit: 3
		0x01, 0x01, 0x00, // typesOnly: FALSE
	)
	body = append(body, filterPresent...)
	body = append(body, attrWrap...)
	searchOp := append([]byte{0x63, byte(len(body))}, body...)
	msg := append([]byte{0x02, 0x01, 0x04}, searchOp...)
	return append([]byte{0x30, byte(len(msg))}, msg...)
}

func extractBerMaqValueGo(raw []byte) string {
	idx := bytes.Index(bytes.ToLower(raw), []byte("ms-ds-machineaccountquota"))
	if idx < 0 {
		return ""
	}
	sub := raw[idx+25:]
	for i := 0; i+2 < len(sub) && i < 16; i++ {
		if sub[i] == 0x04 && sub[i+1] >= 1 && sub[i+1] <= 4 && i+2+int(sub[i+1]) <= len(sub) {
			val := string(sub[i+2 : i+2+int(sub[i+1])])
			if _, err := strconv.Atoi(val); err == nil {
				return val
			}
		}
	}
	return ""
}

func probeLdapAndRootDseGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	return probeLdapAndRootDseWithTlsGo(host, disp, port, cp, tms, port == 636 || port == 3269)
}

func probeLdapAndRootDseWithTlsGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	svc := "ldap"
	if port == 636 || (useTLS && port != 3269) {
		svc = "ldaps"
	} else if port == 3268 {
		svc = "msft-gc"
	} else if port == 3269 {
		svc = "msft-gc-ssl"
	}

	conn, err := dialSocketSniGo(host, disp, cp, tms, useTLS)
	if err != nil {
		return nil
	}
	defer conn.Close()

	var namingCtx string
	_, _ = conn.Write(buildBerLdapRootDseReqGo())
	rbuf := make([]byte, 4096)
	if rn, rErr := conn.Read(rbuf); rErr == nil && rn >= 10 {
		if m := reLdapDnCtxGo.Find(rbuf[:rn]); len(m) > 0 && len(m) <= 96 {
			namingCtx = string(m)
		}
	}

	// RFC 4511 Simple BindRequest (msgID=2, version=3, name="", simple="")
	anonBind := []byte{0x30, 0x0c, 0x02, 0x01, 0x02, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}
	_, _ = conn.Write(anonBind)
	bbuf := make([]byte, 1024)
	bn, bErr := conn.Read(bbuf)
	bindOk := bErr == nil && bn >= 7 && bytes.IndexByte(bbuf[:minIntGo(bn, 6)], 0x61) >= 0 && bytes.Contains(bbuf[:minIntGo(bn, 14)], []byte{0x0a, 0x01, 0x00})
	if bindOk {
		searchBase := namingCtx
		if searchBase == "" {
			searchBase = "dc=local"
		}
		_, _ = conn.Write(buildBerLdapAnonProbeSearchGo(searchBase))
		sbuf := make([]byte, 4096)
		sn, sErr := conn.Read(sbuf)
		hasEntry := sErr == nil && sn >= 7 && bytes.IndexByte(sbuf[:minIntGo(sn, 10)], 0x64) >= 0 &&
			!bytes.Contains(sbuf[:sn], []byte("000004DC")) && !bytes.Contains(bytes.ToLower(sbuf[:sn]), []byte("successful bind must be completed"))
		if hasEntry {
			ev := "LDAPv3 Anonymous Bind + singleLevel Search returned SearchResultEntry (0x64)"
			if namingCtx != "" {
				ev += " | BaseDN=" + namingCtx
				_, _ = conn.Write(buildBerLdapMaqSearchGo(namingCtx))
				mbuf := make([]byte, 1024)
				if mn, mErr := conn.Read(mbuf); mErr == nil && mn > 25 {
					if maqV := extractBerMaqValueGo(mbuf[:mn]); maqV != "" {
						ev += " | ms-DS-MachineAccountQuota=" + maqV
					}
				}
			}
			return makeFindingGo(disp, port, svc, "LDAPv3", ev,
				fmt.Sprintf("[CONFIRMED] LDAP Anonymous Directory Browse Permitted (%s)", ap),
				"Directory Service Misconfiguration", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				"CWE-284", "A01:2021 - Broken Access Control", ap, ev,
				"LDAP/AD katalog xizmati autentifikatsiyasiz katalog yozuvlarini (`SearchResultEntry`) o'qishga ruxsat bermoqda.",
				"OpenLDAP (`disallow bind_anon`) yoki Active Directory (`dsHeuristics` anonim o'qishni o'chirish) va LDAP Signing yoqing.", 99)
		}
	}
	if namingCtx != "" {
		return &SocketProbeResult{Host: disp, Port: port, Service: svc, Version: "LDAPv3 (" + namingCtx + ")", Banner: "RootDSE " + namingCtx}
	}
	return nil
}

func buildSmb2NegotiatePacketGo() []byte {
	// Clean-room MS-SMB2 Section 2.2.3 + 2.2.3.1.1 SMB2_PREAUTH_INTEGRITY_CAPABILITIES (SHA-512)
	smb := make([]byte, 158)
	copy(smb[0:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(smb[4:6], 64)
	binary.LittleEndian.PutUint16(smb[14:16], 1)
	binary.LittleEndian.PutUint16(smb[64:66], 36)
	binary.LittleEndian.PutUint16(smb[66:68], 5)
	binary.LittleEndian.PutUint16(smb[68:70], 1)
	copy(smb[76:92], []byte("SPECTRE10SMBDIAG"))
	binary.LittleEndian.PutUint32(smb[92:96], 112) // NegotiateContextOffset (8-byte aligned)
	binary.LittleEndian.PutUint16(smb[96:98], 1)   // NegotiateContextCount = 1
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}
	for i, dl := range dialects {
		binary.LittleEndian.PutUint16(smb[100+i*2:102+i*2], dl)
	}
	binary.LittleEndian.PutUint16(smb[112:114], 0x0001) // SMB2_PREAUTH_INTEGRITY_CAPABILITIES
	binary.LittleEndian.PutUint16(smb[114:116], 38)     // DataLength = 38
	binary.LittleEndian.PutUint16(smb[120:122], 1)      // HashAlgorithmCount = 1
	binary.LittleEndian.PutUint16(smb[122:124], 32)     // SaltLength = 32
	binary.LittleEndian.PutUint16(smb[124:126], 0x0001) // SHA-512
	for s := 0; s < 32; s++ {
		smb[126+s] = byte(s + 1)
	}
	nbt := make([]byte, 4+len(smb))
	binary.BigEndian.PutUint32(nbt[0:4], uint32(len(smb))&0x00ffffff)
	copy(nbt[4:], smb)
	return nbt
}

func buildNetbiosSessionReqGo() []byte {
	// RFC 1002 NetBIOS Session Request (0x81) for "*SMBSERVER" -> "SPECTRE"
	called := []byte(" CKFDENECFDEFFCFGEFFCCACACACACACA") // "*SMBSERVER      "
	calling := []byte(" FDFADFCFFEFECACACACACACACACACACA") // "SPECTRE         "
	called[0], calling[0] = 0x20, 0x20
	body := append(append(called, 0x00), append(calling, 0x00)...)
	pkt := make([]byte, 4+len(body))
	pkt[0] = 0x81
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(body)))
	copy(pkt[4:], body)
	return pkt
}

func exchangeSmbOnPortGo(host string, cp int, logicalPort int, pkt []byte, tms int) ([]byte, error) {
	if logicalPort == 139 {
		return tcpExchangeMultiGo(host, cp, [][]byte{buildNetbiosSessionReqGo(), pkt}, tms, false, false)
	}
	return tcpExchangeMultiGo(host, cp, [][]byte{pkt}, tms, false, false)
}

func buildSmb1NegotiateCheckGo() []byte {
	// Clean-room MS-CIFS SMB_COM_NEGOTIATE (0x72) testing legacy NT LM 0.12 acceptance
	dialect := []byte("\x02NT LM 0.12\x00")
	smb1 := make([]byte, 32+3+len(dialect))
	copy(smb1[0:4], []byte{0xff, 'S', 'M', 'B'})
	smb1[4] = 0x72
	smb1[9] = 0x18
	binary.LittleEndian.PutUint16(smb1[10:12], 0xc801)
	binary.LittleEndian.PutUint16(smb1[33:35], uint16(len(dialect)))
	copy(smb1[35:], dialect)
	nbt := make([]byte, 4+len(smb1))
	binary.BigEndian.PutUint32(nbt[0:4], uint32(len(smb1))&0x00ffffff)
	copy(nbt[4:], smb1)
	return nbt
}

func probeSmbDialectAndSigningGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	canonPort := port
	if port == 139 || port == 445 {
		canonPort = 445
	}
	smbAsset := joinDispHostPortGo(disp, canonPort)
	smbTitle := fmt.Sprintf("[CONFIRMED] SMB Signing Not Required / Legacy SMBv1 (%s)", smbAsset)
	raw2, err2 := exchangeSmbOnPortGo(host, cp, port, buildSmb2NegotiatePacketGo(), tms)
	smb1Accepted := false
	if raw1, err1 := exchangeSmbOnPortGo(host, cp, port, buildSmb1NegotiateCheckGo(), tms); err1 == nil && len(raw1) >= 36 {
		if idx1 := bytes.Index(raw1, []byte{0xff, 'S', 'M', 'B'}); idx1 >= 0 && idx1+37 <= len(raw1) && raw1[idx1+4] == 0x72 {
			errStatus := binary.LittleEndian.Uint32(raw1[idx1+5 : idx1+9])
			dialectIdx := binary.LittleEndian.Uint16(raw1[idx1+33 : idx1+35])
			if errStatus == 0 && dialectIdx != 0xffff {
				smb1Accepted = true
			}
		}
	}

	if err2 == nil && len(raw2) >= 74 {
		idx := bytes.Index(raw2, []byte{0xfe, 'S', 'M', 'B'})
		if idx >= 0 && idx+72 <= len(raw2) &&
			binary.LittleEndian.Uint32(raw2[idx+8:idx+12]) == 0 &&
			binary.LittleEndian.Uint16(raw2[idx+64:idx+66]) == 65 {
			secMode := binary.LittleEndian.Uint16(raw2[idx+66 : idx+68])
			dialect := binary.LittleEndian.Uint16(raw2[idx+68 : idx+70])
			dName := fmt.Sprintf("SMB 0x%04x", dialect)
			switch dialect {
			case 0x0202:
				dName = "SMBv2.0.2"
			case 0x0210:
				dName = "SMBv2.1"
			case 0x0300:
				dName = "SMBv3.0"
			case 0x0302:
				dName = "SMBv3.0.2"
			case 0x0311:
				dName = "SMBv3.1.1"
			}
			signReq := (secMode & 0x0002) != 0
			if smb1Accepted || !signReq {
				sev := "Medium"
				cvss := 6.5
				reasons := []string{}
				if !signReq {
					reasons = append(reasons, fmt.Sprintf("SecurityMode=0x%02x (Signing NOT Required)", secMode))
				}
				if smb1Accepted {
					sev = "High"
					cvss = 8.1
					reasons = append(reasons, "Legacy SMBv1 (NT LM 0.12) Accepted")
				}
				ev := fmt.Sprintf("Port %d/tcp | %s | %s", port, dName, strings.Join(reasons, " + "))
				return makeFindingGo(disp, port, "microsoft-ds", dName, ev,
					smbTitle,
					"Network Protocol Misconfiguration", sev, cvss, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
					"CWE-300", "A05:2021 - Security Misconfiguration", smbAsset, ev,
					"SMB fayl xizmatida paket imzolash majburiy emas (NTLM Relay xavfi) yoki eskirgan SMBv1 protokoli yoqilgan.",
					"GPO (`Microsoft network server: Digitally sign communications (always) = Enabled`) yoki `server signing = mandatory` va `SMB1 = Disabled` o'rnating.", 99)
			}
			return &SocketProbeResult{Host: disp, Port: port, Service: "microsoft-ds", Version: dName + " (Signing: Required)", Banner: dName + " SigningRequired=true"}
		}
	}
	if smb1Accepted {
		ev1 := fmt.Sprintf("Port %d/tcp | SMBv1 NT LM 0.12 Dialect Selected", port)
		return makeFindingGo(disp, port, "microsoft-ds", "SMBv1 (NT LM 0.12)", "SMBv1 Negotiate OK",
			smbTitle,
			"Network Protocol Misconfiguration", "High", 8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			"CWE-300", "A05:2021 - Security Misconfiguration", smbAsset, ev1,
			"Serverda kriptografik jihatdan eskirgan SMBv1 (`NT LM 0.12`) protokoli yoqib qo'yilgan.",
			"SMBv1 protokolini o'chiring va `SMBv3 + Signing Required` siyosatini o'rnating.", 99)
	}
	return nil
}

func probeAdAndCloudNativeSocketsGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	switch port {
	case 445, 139:
		return probeSmbDialectAndSigningGo(host, disp, port, cp, tms)
	case 135:
		// Clean-room DCE/RPC v5.0 Bind PDU for MS-RPCE Endpoint Mapper (UUID e1af8308-5d1f-11c9-91a4-08002b14a0fa v3.0)
		bindPdu := []byte{
			0x05, 0x00, 0x0b, 0x03, 0x10, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
			0xb8, 0x10, 0xb8, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
			0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa,
			0x03, 0x00, 0x00, 0x00, 0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00,
			0x2b, 0x10, 0x48, 0x60, 0x02, 0x00, 0x00, 0x00,
		}
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{bindPdu}, tms, false, false)
		if err == nil && len(raw) >= 16 && raw[0] == 0x05 && raw[1] == 0x00 && raw[2] == 0x0c {
			return &SocketProbeResult{Host: disp, Port: 135, Service: "msrpc", Version: "Microsoft DCE/RPC Endpoint Mapper", Banner: "DCE/RPC v5.0 Bind_ack"}
		}
	case 88:
		// Minimal RFC 4120 TCP-framed KRB_AS_REQ (pvno=5, msg-type=10) diagnostic probe
		asnBody := []byte{
			0x6a, 0x28, 0x30, 0x26, 0xa1, 0x03, 0x02, 0x01, 0x05, 0xa2, 0x03, 0x02, 0x01, 0x0a,
			0xa4, 0x1a, 0x30, 0x18, 0xa0, 0x07, 0x03, 0x05, 0x00, 0x40, 0x81, 0x00, 0x10,
			0xa2, 0x06, 0x1b, 0x04, 'C', 'O', 'R', 'P', 0xa7, 0x05, 0x02, 0x03, 0x01, 0x33, 0x9f,
		}
		krbTcp := make([]byte, 4+len(asnBody))
		binary.BigEndian.PutUint32(krbTcp[0:4], uint32(len(asnBody)))
		copy(krbTcp[4:], asnBody)
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{krbTcp}, tms, false, false)
		if err == nil && len(raw) >= 12 {
			bodyKrb := raw[4:]
			realmStr := extractKerberosRealmGo(bodyKrb)
			if bodyKrb[0] == 0x6b &&
				bytes.Contains(bodyKrb, []byte{0xa0, 0x03, 0x02, 0x01, 0x05}) &&
				bytes.Contains(bodyKrb, []byte{0xa1, 0x03, 0x02, 0x01, 0x0b}) &&
				bytes.IndexByte(bodyKrb, 0xa6) > 0 {
				evKrb := "RFC 4120 KRB-AS-REP (0x6b) issued without PA-ENC-TIMESTAMP pre-auth"
				if realmStr != "" {
					evKrb += " | Realm=" + realmStr
				}
				return makeFindingGo(disp, 88, "kerberos-sec", "Kerberos v5 KDC", evKrb,
					fmt.Sprintf("[CONFIRMED] Kerberos v5 KDC Issues AS-REP Without Pre-Authentication (%s)", ap),
					"Directory / Identity Misconfiguration", "High", 8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
					"CWE-287", "A07:2021 - Identification and Authentication Failures", ap, evKrb,
					"Kerberos KDC dastlabki timestamp autentifikatsiyasisiz (`UF_DONT_REQUIRE_PREAUTH`) shifrlangan AS-REP chiptasini qaytarmoqda.",
					"Active Directory / KDC hisoblarida `Do not require Kerberos preauthentication` bayrog'ini o'chiring va AES256-CTS-HMAC-SHA1 majburiy qiling.", 99)
			}
			if bodyKrb[0] == 0x7e || bytes.Contains(raw, []byte("krbtgt")) {
				verK := "Kerberos v5 KDC"
				if realmStr != "" {
					verK += " (Realm: " + realmStr + ")"
				}
				return &SocketProbeResult{Host: disp, Port: 88, Service: "kerberos-sec", Version: verK, Banner: "RFC 4120 KRB5 KDC Active"}
			}
		}
	case 502:
		// Clean-room Modbus/TCP MBAP + Function 0x2B (MEI 0x0E Read Device Identification, Read-Only)
		mbap := []byte{0x53, 0x50, 0x00, 0x00, 0x00, 0x05, 0x01, 0x2b, 0x0e, 0x01, 0x00}
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{mbap}, tms, false, false)
		if err == nil && len(raw) >= 9 && raw[0] == 0x53 && raw[1] == 0x50 && raw[2] == 0x00 && raw[3] == 0x00 && (raw[7] == 0x2b || raw[7] == 0xab) {
			return makeFindingGo(disp, 502, "modbus", "Modbus/TCP ICS", fmt.Sprintf("Modbus fn=0x%02x", raw[7]),
				fmt.Sprintf("[CONFIRMED] Unauthenticated Industrial Modbus/TCP Endpoint (%s)", ap),
				"OT / ICS Protocol Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", ap, fmt.Sprintf("Modbus MBAP tx=0x5350 fn=0x%02x accepted", raw[7]),
				"Sanoat boshqaruv tizimi (Modbus/TCP) autentifikatsiyasiz ochiq tarmoqdan buyruqlarni qabul qilmoqda.",
				"Modbus/TCP portini (`:502`) korporativ va internet tarmog'idan OT DMZ firewall orqali ajrating.", 99)
		}
	}
	return probeCloudNativeDbAndGrpcGo(host, disp, port, cp, tms)
}

func verifyCouchdbSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, _, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/_all_dbs", tms)
	if err == nil && code == 200 && strings.HasPrefix(strings.TrimSpace(body), "[") && !strings.Contains(strings.ToLower(body), `"error"`) {
		res := makeFindingGo(disp, port, "couchdb", "Apache CouchDB", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Apache CouchDB Database Listing (%s)", ap),
			"Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/_all_dbs", sch, ap), "GET /_all_dbs HTTP 200: "+truncStrGo(body, 100),
			"Apache CouchDB serverida autentifikatsiyasiz `GET /_all_dbs` orqali bazalar ro'yxati ochiq qoldirilgan.",
			"`local.ini` faylida `[chttpd] require_valid_user = true` va kuchli admin parolini o'rnating.", 99)
		res.UseTLS = useTLS
		return res
	}
	if rCode, _, rBody, rErr := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/", tms); rErr == nil && rCode == 200 && strings.Contains(rBody, `"couchdb"`) {
		return &SocketProbeResult{Host: disp, Port: port, Service: "couchdb", Version: "Apache CouchDB", Banner: truncStrGo(rBody, 120), UseTLS: useTLS}
	}
	return nil
}

func verifyVaultSocketGo(host string, disp string, port int, cp int, tms int, tlsKnown bool, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	schemes := []string{"http", "https"}
	if tlsKnown {
		schemes = []string{httpSchemeGo(useTLS)}
	}
	for _, sch := range schemes {
		code, _, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/v1/sys/health", tms)
		if err == nil && strings.Contains(body, `"initialized"`) && strings.Contains(body, `"sealed"`) {
			var vObj map[string]any
			_ = json.Unmarshal([]byte(body), &vObj)
			ver, _ := vObj["version"].(string)
			if initVal, ok := vObj["initialized"].(bool); ok && !initVal {
				res := makeFindingGo(disp, port, "vault", "HashiCorp Vault "+ver, truncStrGo(body, 140),
					fmt.Sprintf("[CONFIRMED] Uninitialized HashiCorp Vault Cluster Exposed (%s)", ap),
					"Secrets Management Exposure", "Critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
					"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/v1/sys/health", sch, ap), "Vault initialized=false ("+ver+")",
					"HashiCorp Vault klasteri hali ishga tushirilmagan (`initialized=false`) holatda tarmoqqa ochiq qoldirilgan.",
					"`vault operator init` bajarib root kalitlarni himoyalang va Vault portini ichki tarmoqqa yoping.", 99)
				res.UseTLS = sch == "https"
				return res
			}
			return &SocketProbeResult{Host: disp, Port: port, Service: "vault", Version: "HashiCorp Vault " + ver, Banner: fmt.Sprintf("Vault %s (HTTP %d)", ver, code), UseTLS: sch == "https"}
		}
	}
	return nil
}

func probeCloudNativeDbAndGrpcGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	switch port {
	case 5984:
		return verifyCouchdbSocketGo(host, disp, port, cp, tms, false)
	case 7687:
		boltInit := []byte{
			0x60, 0x60, 0xb0, 0x17,
			0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x04, 0x04,
			0x00, 0x00, 0x03, 0x04, 0x00, 0x00, 0x00, 0x04,
		}
		boltHello := []byte{
			0x00, 0x26, 0xb1, 0x01, 0xa2,
			0x8a, 'u', 's', 'e', 'r', '_', 'a', 'g', 'e', 'n', 't', 0x8a, 'S', 'P', 'E', 'C', 'T', 'R', 'E', '/', '1', '0',
			0x86, 's', 'c', 'h', 'e', 'm', 'e', 0x84, 'n', 'o', 'n', 'e',
			0x00, 0x00,
		}
		conn, err := dialSocketGo(host, cp, tms, false)
		if err == nil {
			defer conn.Close()
			_, _ = conn.Write(boltInit)
			verBuf := make([]byte, 4)
			if n, rErr := conn.Read(verBuf); rErr == nil && n == 4 && binary.BigEndian.Uint32(verBuf) != 0 {
				vStr := fmt.Sprintf("Neo4j Bolt v%d.%d", verBuf[3], verBuf[2])
				_, _ = conn.Write(boltHello)
				msgBuf := make([]byte, 256)
				mn, mErr := conn.Read(msgBuf)
				isBoltSuccess := mErr == nil && mn >= 6 && binary.BigEndian.Uint16(msgBuf[0:2]) > 0 && (msgBuf[2]&0xf0) == 0xb0 && msgBuf[3] == 0x70
				if isBoltSuccess {
					return makeFindingGo(disp, 7687, "neo4j-bolt", vStr, vStr+" (Auth Disabled)",
						fmt.Sprintf("[CONFIRMED] Unauthenticated Neo4j Bolt Graph Database (%s)", ap),
						"Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
						"CWE-306", "A05:2021 - Security Misconfiguration", ap, vStr+" HELLO(scheme=none) -> SUCCESS (0xB1 0x70)",
						"Neo4j Bolt protokolida autentifikatsiya (`dbms.security.auth_enabled=false`) o'chirib qo'yilgan.",
						"`neo4j.conf` ichida `dbms.security.auth_enabled=true` sozlamasini yoqing.", 99)
				}
				return &SocketProbeResult{Host: disp, Port: 7687, Service: "neo4j-bolt", Version: vStr, Banner: vStr}
			}
		}
	}
	return probeVaultTraefikMilvusGrpcGo(host, disp, port, cp, tms)
}

func probeVaultTraefikMilvusGrpcGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	switch port {
	case 8081:
		code, _, body, err := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/api/overview", tms)
		if err == nil && code == 200 && strings.Contains(body, `"http"`) && strings.Contains(body, `"routers"`) && strings.Contains(body, `"services"`) {
			return makeFindingGo(disp, 8081, "traefik-api", "Traefik Proxy API", truncStrGo(body, 140),
				fmt.Sprintf("[CONFIRMED] Unauthenticated Traefik Reverse-Proxy Dashboard API (%s)", ap),
				"Gateway / Infrastructure Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", "http://"+ap+"/api/overview", "HTTP 200 /api/overview",
				"Traefik `--api.insecure=true` rejimida barcha ichki marshrut va servislarni autentifikatsiyasiz oshkor qilmoqda.",
				"`--api.insecure=false` o'rnating va Traefik dashboard ustiga BasicAuth/ForwardAuth middleware qo'ying.", 99)
		}
	case 8200:
		return verifyVaultSocketGo(host, disp, port, cp, tms, false, false)
	case 19530:
		code, _, body, err := httpSocketProbeSniGo("http", host, disp, cp, "POST", "/v2/vectordb/collections/list", tms)
		if err == nil && code == 200 && strings.Contains(body, `"code"`) && strings.Contains(body, `"data"`) && !strings.Contains(strings.ToLower(body), "unauth") {
			return makeFindingGo(disp, 19530, "milvus", "Milvus Vector DB", truncStrGo(body, 140),
				fmt.Sprintf("[CONFIRMED] Unauthenticated Milvus AI Vector Database API (%s)", ap),
				"AI / Vector Database Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", "http://"+ap+"/v2/vectordb/collections/list", truncStrGo(body, 120),
				"Milvus vektor ma'lumotlar bazasi autentifikatsiyasiz (`common.security.authorizationEnabled: false`) RAG kolleksiyalarini qaytarmoqda.",
				"`milvus.yaml` ichida `authorizationEnabled: true` va TLS shifrlashni yoqing.", 99)
		}
	case 50051:
		h2Preface := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00)
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{h2Preface}, tms, false, false)
		if err == nil && len(raw) >= 9 && raw[3] == 0x04 && raw[5] == 0x00 && raw[6] == 0x00 && raw[7] == 0x00 && raw[8] == 0x00 {
			return &SocketProbeResult{Host: disp, Port: 50051, Service: "grpc", Version: "gRPC HTTP/2 (h2c)", Banner: "HTTP/2 SETTINGS Frame Confirmed"}
		}
	}
	return nil
}

func udpExchangeSingleGo(host string, port int, payload []byte, timeoutMs int) ([]byte, error) {
	if getSocketProxyUrlGo() != "" {
		return nil, fmt.Errorf("udp_blocked_under_proxy")
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if isCloudMetadataAddrGo(cleanHost) {
		return nil, errors.New("cloud metadata target blocked")
	}
	dur := time.Duration(timeoutMs) * time.Millisecond
	addr := net.JoinHostPort(cleanHost, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", addr, dur)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dur))
	if _, wErr := conn.Write(payload); wErr != nil {
		return nil, wErr
	}
	buf := make([]byte, 2048)
	n, rErr := conn.Read(buf)
	if rErr != nil || n <= 0 {
		return nil, fmt.Errorf("udp_no_reply")
	}
	return buf[:n], nil
}

func probeSingleUdpPortGo(host string, disp string, logicalPort int, connectPort int, tms int) *SocketProbeResult {
	if connectPort <= 0 {
		connectPort = logicalPort
	}
	ap := joinDispHostPortGo(disp, logicalPort) + "/udp"
	switch logicalPort {
	case 161:
		snmpGet := []byte{
			0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
			0xa0, 0x1c, 0x02, 0x04, 0x53, 0x50, 0x01, 0x61, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
			0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
		}
		if raw, err := udpExchangeSingleGo(host, connectPort, snmpGet, tms); err == nil && len(raw) >= 22 && raw[0] == 0x30 && bytes.Contains(raw, []byte("public")) {
			pduIdx := bytes.IndexByte(raw, 0xa2)
			if pduIdx > 0 && bytes.Contains(raw[pduIdx:], []byte{0x02, 0x04, 0x53, 0x50, 0x01, 0x61, 0x02, 0x01, 0x00}) &&
				!bytes.Contains(raw[pduIdx:], []byte{0x80, 0x00}) && !bytes.Contains(raw[pduIdx:], []byte{0x81, 0x00}) {
				return makeFindingGo(disp, 161, "snmp", "SNMPv2c (public)", truncStrGo(string(raw), 120),
					fmt.Sprintf("[CONFIRMED] SNMPv2c Default 'public' Community Read Access (%s)", ap),
					"Network Management / Default Credential", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					"CWE-798", "A07:2021 - Identification and Authentication Failures", ap, "SNMPv2c GetResponse(sysDescr.0, err=0) accepted 'public'",
					"SNMP xizmati standart 'public' community satri orqali tizim tavsifi va tarmoq konfiguratsiyasini ochiq qaytarmoqda.",
					"SNMPv1/v2c ni o'chiring, shifrlangan SNMPv3 (`authPriv`) ga o'ting va `:161/udp` portini firewallda yoping.", 99)
			}
		}
	case 623:
		rmcpPing := []byte{0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x80, 0x00, 0x00, 0x00}
		if raw, err := udpExchangeSingleGo(host, connectPort, rmcpPing, tms); err == nil && len(raw) >= 20 && raw[0] == 0x06 && raw[3] == 0x06 && raw[8] == 0x40 {
			return makeFindingGo(disp, 623, "asf-rmcp", "IPMI v2.0 BMC", "RMCP ASF Presence Pong",
				fmt.Sprintf("[CONFIRMED] Exposed Out-of-Band IPMI BMC Management Interface (%s)", ap),
				"Out-of-Band Management Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				"CWE-284", "A05:2021 - Security Misconfiguration", ap, "UDP 623 RMCP ASF Presence Pong (0x40)",
				"Serverning apparat darajasidagi boshqaruv interfeysi (IPMI / iDRAC / iLO BMC) ochiq tarmoqda javob bermoqda.",
				"BMC/IPMI interfeysini alohida izolyatsiyalangan OOB management VLAN ortiga o'tkazing.", 99)
		}
	}
	return probeUdpAmpAndDiscoveryGo(host, disp, logicalPort, connectPort, tms)
}

func probeUdpAmpAndDiscoveryGo(host string, disp string, logicalPort int, connectPort int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, logicalPort) + "/udp"
	switch logicalPort {
	case 11211:
		mcUdp := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 's', 't', 'a', 't', 's', '\r', '\n'}
		if raw, err := udpExchangeSingleGo(host, connectPort, mcUdp, tms); err == nil && bytes.Contains(raw, []byte("STAT ")) {
			return makeFindingGo(disp, 11211, "memcached-udp", "Memcached UDP", "UDP STAT active",
				fmt.Sprintf("[CONFIRMED] Unauthenticated UDP Memcached Amplification Surface (%s)", ap),
				"Database / Amplification Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H",
				"CWE-406", "A05:2021 - Security Misconfiguration", ap, "UDP 11211 stats returned STAT payload",
				"Memcached UDP porti parolsiz ochiq qoldirilgan (ma'lumot sizishi va DRDoS kuchaytirish xavfi).",
				"Memcached da `-U 0` va `-l 127.0.0.1` parametrlarini o'rnating.", 99)
		}
	case 123:
		ntpMon := make([]byte, 48)
		ntpMon[0], ntpMon[1], ntpMon[2], ntpMon[3] = 0x17, 0x00, 0x03, 0x2a
		if raw, err := udpExchangeSingleGo(host, connectPort, ntpMon, tms); err == nil && len(raw) >= 16 && (raw[0]&0x07) == 7 && raw[3] == 0x2a {
			return makeFindingGo(disp, 123, "ntp", "NTP Mode-7", "REQ_MON_GETLIST active",
				fmt.Sprintf("[CONFIRMED] NTP Mode-7 'monlist' Disclosure & Amplification (%s)", ap),
				"Network Amplification / Information Disclosure", "Medium", 5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:L",
				"CWE-406", "A05:2021 - Security Misconfiguration", ap, "NTPv2 Mode-7 monlist reply received",
				"NTP xizmati Mode-7 `monlist` so'rovlariga so'nggi ulangan xostlar ro'yxatini qaytarmoqda.",
				"`ntp.conf` ichida `disable monitor` va `restrict default kod nomodify notrap nopeer noquery` o'rnating.", 96)
		}
	case 53:
		dnsBind := []byte{
			0x53, 0x50, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x07, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0x04, 'b', 'i', 'n', 'd', 0x00,
			0x00, 0x10, 0x00, 0x03,
		}
		if raw, err := udpExchangeSingleGo(host, connectPort, dnsBind, tms); err == nil && len(raw) >= 12 && raw[0] == 0x53 && raw[1] == 0x50 && (raw[2]&0x80) != 0 {
			return &SocketProbeResult{Host: disp, Port: 53, Service: "domain", Version: "DNS UDP Service", Banner: "DNS CH TXT Responded"}
		}
	case 1900:
		ssdp := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
		if raw, err := udpExchangeSingleGo(host, connectPort, ssdp, tms); err == nil && bytes.HasPrefix(bytes.ToUpper(raw), []byte("HTTP/1.1 200")) {
			return &SocketProbeResult{Host: disp, Port: 1900, Service: "upnp", Version: "UPnP SSDP", Banner: truncStrGo(string(raw), 120)}
		}
	}
	return nil
}

func ProbeUdpPortsConcurrentGo(host string, dispHost string, specs []SocketProbeSpec, timeoutMs int) []SocketProbeResult {
	if timeoutMs <= 0 {
		timeoutMs = 1500
	}
	if dispHost == "" {
		dispHost = host
	}
	specs = dedupSocketProbeSpecsGo(specs)
	var out []SocketProbeResult
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, sp := range specs {
		wg.Add(1)
		go func(s SocketProbeSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if r := probeSingleUdpPortGo(host, dispHost, s.LogicalPort, s.ConnectPort, timeoutMs); r != nil {
				mu.Lock()
				out = append(out, *r)
				mu.Unlock()
			}
		}(sp)
	}
	wg.Wait()
	return out
}

func extractKerberosRealmGo(asn []byte) string {
	for i := 0; i+2 < len(asn); i++ {
		if asn[i] == 0x1b {
			ln := int(asn[i+1])
			if ln >= 3 && ln <= 64 && i+2+ln <= len(asn) {
				cand := string(asn[i+2 : i+2+ln])
				if strings.EqualFold(cand, "krbtgt") || strings.EqualFold(cand, "audit") {
					continue
				}
				valid := true
				for j := 0; j < len(cand); j++ {
					c := cand[j]
					if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
						valid = false
						break
					}
				}
				if valid {
					return cand
				}
			}
		}
	}
	return ""
}

type NtlmChallengeInfoGo struct {
	NetbiosDomain   string
	NetbiosComputer string
	DnsDomain       string
	DnsComputer     string
	DnsTree         string
	OSMajor         uint8
	OSMinor         uint8
	OSBuild         uint16
}

func (ni *NtlmChallengeInfoGo) OSBuildString() string {
	if ni == nil || ni.OSMajor == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", ni.OSMajor, ni.OSMinor, ni.OSBuild)
}

func (ni *NtlmChallengeInfoGo) IsEolWindowsServer() bool {
	if ni == nil || ni.OSMajor == 0 {
		return false
	}
	if ni.OSMajor == 5 || (ni.OSMajor == 6 && ni.OSMinor <= 3) {
		return true
	}
	return ni.OSMajor == 10 && ni.OSBuild > 0 && ni.OSBuild < 14393
}

func decodeUtf16LeSafeGo(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		ch := binary.LittleEndian.Uint16(b[i : i+2])
		if ch >= 0x20 && ch <= 0x7e {
			sb.WriteByte(byte(ch))
		}
	}
	return strings.TrimSpace(sb.String())
}

func parseNtlmType2ChallengeGo(authValues []string) *NtlmChallengeInfoGo {
	for _, rawVal := range authValues {
		for _, part := range strings.Split(rawVal, ",") {
			p := strings.TrimSpace(part)
			var b64 string
			if len(p) > 10 && strings.EqualFold(p[:10], "negotiate ") {
				b64 = strings.TrimSpace(p[10:])
			} else if len(p) > 5 && strings.EqualFold(p[:5], "ntlm ") {
				b64 = strings.TrimSpace(p[5:])
			}
			if b64 == "" {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil || len(raw) < 48 || !bytes.Equal(raw[0:8], []byte("NTLMSSP\x00")) {
				continue
			}
			if binary.LittleEndian.Uint32(raw[8:12]) != 2 {
				continue
			}
			info := &NtlmChallengeInfoGo{}
			if len(raw) >= 56 && raw[55] == 0x0f {
				info.OSMajor = raw[48]
				info.OSMinor = raw[49]
				info.OSBuild = binary.LittleEndian.Uint16(raw[50:52])
			}
			tiLen := int(binary.LittleEndian.Uint16(raw[40:42]))
			tiOff := int(binary.LittleEndian.Uint32(raw[44:48]))
			if tiLen >= 4 && tiOff >= 48 && tiOff+tiLen <= len(raw) {
				sub := raw[tiOff : tiOff+tiLen]
				pos := 0
				for pos+4 <= len(sub) {
					avID := binary.LittleEndian.Uint16(sub[pos : pos+2])
					avLn := int(binary.LittleEndian.Uint16(sub[pos+2 : pos+4]))
					pos += 4
					if avID == 0 || pos+avLn > len(sub) {
						break
					}
					val := decodeUtf16LeSafeGo(sub[pos : pos+avLn])
					pos += avLn
					switch avID {
					case 1:
						info.NetbiosComputer = val
					case 2:
						info.NetbiosDomain = val
					case 3:
						info.DnsComputer = val
					case 4:
						info.DnsDomain = val
					case 5:
						info.DnsTree = val
					}
				}
			}
			return info
		}
	}
	return nil
}

func probeNtlmHttpChallengeGo(scheme string, host string, disp string, port int, path string, tms int) *NtlmChallengeInfoGo {
	ntlmType1 := map[string]string{
		"Authorization": "Negotiate TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==",
	}
	_, hdr, _, err := httpSocketProbeWithHdrSniGo(scheme, host, disp, port, "POST", path, ntlmType1, tms)
	if err != nil || hdr == nil {
		return nil
	}
	return parseNtlmType2ChallengeGo(hdr.Values("WWW-Authenticate"))
}






