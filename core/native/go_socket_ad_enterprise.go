// DEADHAND Enterprise AD/SMB/LDAP/Kerberos/RPC, Cloud-Native & UDP Verifiers
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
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
		attrSeq = append(attrSeq, berWrapGo(0x04, a)...)
	}
	attrWrap := berWrapGo(0x30, attrSeq)
	filterPresent := berWrapGo(0x87, []byte("objectClass"))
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
	searchOp := berWrapGo(0x63, body)
	msg := append([]byte{0x02, 0x01, 0x01}, searchOp...)
	return berWrapGo(0x30, msg)
}

func buildBerLdapAnonProbeSearchGo(baseDN string) []byte {
	attrSeq := berWrapGo(0x04, []byte("dn"))
	attrWrap := berWrapGo(0x30, attrSeq)
	filterPresent := berWrapGo(0x87, []byte("objectClass"))
	body := berWrapGo(0x04, []byte(baseDN))
	body = append(body,
		0x0a, 0x01, 0x01, // scope: singleLevel (1)
		0x0a, 0x01, 0x00, // derefAliases: never (0)
		0x02, 0x01, 0x01, // sizeLimit: 1
		0x02, 0x01, 0x04, // timeLimit: 4
		0x01, 0x01, 0x00, // typesOnly: FALSE
	)
	body = append(body, filterPresent...)
	body = append(body, attrWrap...)
	searchOp := berWrapGo(0x63, body)
	msg := append([]byte{0x02, 0x01, 0x03}, searchOp...)
	return berWrapGo(0x30, msg)
}

func buildBerLdapMaqSearchGo(baseDN string) []byte {
	attrSeq := berWrapGo(0x04, []byte("ms-DS-MachineAccountQuota"))
	attrWrap := berWrapGo(0x30, attrSeq)
	filterPresent := berWrapGo(0x87, []byte("objectClass"))
	body := berWrapGo(0x04, []byte(baseDN))
	body = append(body,
		0x0a, 0x01, 0x00, // scope: baseObject (0)
		0x0a, 0x01, 0x00, // derefAliases: never (0)
		0x02, 0x01, 0x01, // sizeLimit: 1
		0x02, 0x01, 0x03, // timeLimit: 3
		0x01, 0x01, 0x00, // typesOnly: FALSE
	)
	body = append(body, filterPresent...)
	body = append(body, attrWrap...)
	searchOp := berWrapGo(0x63, body)
	msg := append([]byte{0x02, 0x01, 0x04}, searchOp...)
	return berWrapGo(0x30, msg)
}

func extractBerMaqValueGo(raw []byte) string {
	idx := bytes.Index(asciiLowerBytesGo(raw), []byte("ms-ds-machineaccountquota"))
	if idx < 0 || idx+25 > len(raw) {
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

func probeRootDseNamingCtxGo(conn net.Conn, stepDur time.Duration) string {
	_ = conn.SetWriteDeadline(time.Now().Add(stepDur))
	if _, err := conn.Write(buildBerLdapRootDseReqGo()); err != nil {
		return ""
	}
	var rootRaw []byte
	tmp := make([]byte, 4096)
	drainDur := 90 * time.Millisecond
	for len(rootRaw) < 65536 {
		rdDur := stepDur
		if len(rootRaw) > 0 {
			rdDur = drainDur
		}
		_ = conn.SetReadDeadline(time.Now().Add(rdDur))
		n, err := conn.Read(tmp)
		if n > 0 {
			rootRaw = append(rootRaw, tmp[:n]...)
			// Check whether all BER frames received so far include SearchResultDone (0x65)
			off := 0
			sawDone := false
			for off < len(rootRaw) {
				tSeq, seqBody, nextOff, okS := berDecodeTlvGo(rootRaw, off)
				if !okS || tSeq != 0x30 {
					break
				}
				off = nextOff
				if _, _, opOff, okId := berDecodeTlvGo(seqBody, 0); okId {
					if opTag, _, _, okOp := berDecodeTlvGo(seqBody, opOff); okOp && opTag == 0x65 {
						sawDone = true
					}
				}
			}
			if sawDone && off == len(rootRaw) {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if len(rootRaw) == 0 {
		return ""
	}
	off := 0
	for off < len(rootRaw) {
		tSeq, seqBody, nextOff, okS := berDecodeTlvGo(rootRaw, off)
		if !okS || tSeq != 0x30 {
			break
		}
		off = nextOff
		_, _, opOff, okId := berDecodeTlvGo(seqBody, 0)
		if !okId {
			continue
		}
		opTag, opBody, _, okOp := berDecodeTlvGo(seqBody, opOff)
		if !okOp || opTag != 0x64 {
			continue
		}
		if ent, okE := parseBerSearchEntryBodyGo(opBody); okE {
			if v := firstLdapAttrGo(ent, "defaultnamingcontext"); v != "" && len(v) <= 128 {
				return v
			}
			for _, nc := range ent.Attrs["namingcontexts"] {
				if strings.Contains(strings.ToLower(nc), "dc=") && len(nc) <= 128 {
					return nc
				}
			}
		}
	}
	if bytes.IndexByte(rootRaw, 0x64) >= 0 {
		if m := reLdapDnCtxGo.Find(rootRaw); len(m) > 0 && len(m) <= 128 {
			return string(m)
		}
	}
	return ""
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

	dur := time.Duration(tms) * time.Millisecond
	stepDur := dur / 2
	if stepDur < 300*time.Millisecond {
		stepDur = 300 * time.Millisecond
	}
	if stepDur > dur {
		stepDur = dur
	}
	namingCtx := probeRootDseNamingCtxGo(conn, stepDur)

	// RFC 4511 Simple BindRequest (msgID=2, version=3, name="", simple="")
	anonBind := []byte{0x30, 0x0c, 0x02, 0x01, 0x02, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}
	_ = conn.SetWriteDeadline(time.Now().Add(stepDur))
	_, wErr := conn.Write(anonBind)
	bindOk := false
	if wErr == nil {
		if bFrame, bErr := readBerLdapMessageGo(conn, stepDur); bErr == nil {
			if _, seqBody, _, okS := berDecodeTlvGo(bFrame, 0); okS {
				if _, _, opOff, okId := berDecodeTlvGo(seqBody, 0); okId {
					if opTag, opBody, _, okOp := berDecodeTlvGo(seqBody, opOff); okOp && opTag == 0x61 {
						bindOk = parseBerResultCodeGo(opBody) == 0
					}
				}
			}
		}
	}
	if bindOk {
		searchBase := namingCtx
		if searchBase == "" {
			searchBase = "dc=local"
		}
		sEntries, _, sErr := runBerSearchSessionGo(conn, buildBerLdapAnonProbeSearchGo(searchBase), stepDur)
		hasEntry := (sErr == nil || len(sEntries) > 0) && len(sEntries) > 0
		if hasEntry {
			ev := "LDAPv3 Anonymous Bind + singleLevel Search returned SearchResultEntry (0x64)"
			if namingCtx != "" {
				ev += " | BaseDN=" + namingCtx
				if mEntries, _, mErr := runBerSearchSessionGo(conn, buildBerLdapMaqSearchGo(namingCtx), 250*time.Millisecond); mErr == nil && len(mEntries) > 0 {
					if maqV := firstLdapAttrGo(mEntries[0], "ms-ds-machineaccountquota"); maqV != "" {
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
	copy(smb[76:92], []byte("DEADHAND0SMBDIAG"))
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
	// RFC 1002 NetBIOS Session Request (0x81) for "*SMBSERVER" -> "DEADHAND"
	called := []byte(" CKFDENECFDEFFCFGEFFCCACACACACACA") // "*SMBSERVER      "
	calling := []byte(" EEEFEBEEEIEBEOEECACACACACACACACA") // "DEADHAND        "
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
				dName = "SMBv2.0.2 (0x0202)"
			case 0x0210:
				dName = "SMBv2.1 (0x0210)"
			case 0x0300:
				dName = "SMBv3.0 (0x0300)"
			case 0x0302:
				dName = "SMBv3.0.2 (0x0302)"
			case 0x0311:
				dName = "SMBv3.1.1 (0x0311)"
			}
			signEnabled := (secMode & 0x0001) != 0
			signReq := (secMode & 0x0002) != 0
			var capTags []string
			if idx+80 <= len(raw2) {
				caps := binary.LittleEndian.Uint32(raw2[idx+76 : idx+80])
				if (caps & 0x00000040) != 0 {
					capTags = append(capTags, "SMB3_ENCRYPTION_CAP")
				}
				secOff := int(binary.LittleEndian.Uint16(raw2[idx+72 : idx+74]))
				secLen := int(binary.LittleEndian.Uint16(raw2[idx+74 : idx+76]))
				if secOff >= 64 && secLen > 0 && idx+secOff+secLen <= len(raw2) {
					spnego := raw2[idx+secOff : idx+secOff+secLen]
					if bytes.Contains(spnego, []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}) || bytes.Contains(spnego, []byte("NTLMSSP")) {
						capTags = append(capTags, "SPNEGO:NTLMSSP")
					}
					if bytes.Contains(spnego, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}) {
						capTags = append(capTags, "SPNEGO:Kerberos")
					}
				}
			}
			if smb1Accepted || !signReq {
				sev := "Medium"
				cvss := 6.5
				reasons := []string{}
				if !signReq {
					reasons = append(reasons, fmt.Sprintf("SecurityMode=0x%02x (SMB2_NEGOTIATE_SIGNING_ENABLED=%v, SMB2_NEGOTIATE_SIGNING_REQUIRED=false)", secMode, signEnabled))
				}
				if smb1Accepted {
					sev = "High"
					cvss = 8.1
					reasons = append(reasons, "Legacy SMBv1 (NT LM 0.12) Accepted")
				}
				if len(capTags) > 0 {
					reasons = append(reasons, strings.Join(capTags, ","))
				}
				ev := fmt.Sprintf("Port %d/tcp | Dialect=%s | %s", port, dName, strings.Join(reasons, " + "))
				return makeFindingGo(disp, port, "microsoft-ds", dName, ev,
					smbTitle,
					"Network Protocol Misconfiguration", sev, cvss, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
					"CWE-300", "A05:2021 - Security Misconfiguration", smbAsset, ev,
					"SMB fayl xizmatida paket imzolash majburiy emas (`SMB2_NEGOTIATE_SIGNING_REQUIRED=0`, CWE-300/CWE-345 NTLM Relay xavfi) yoki eskirgan SMBv1 protokoli yoqilgan.",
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
		return verifyModbusTcpSocketGo(host, disp, port, cp, tms)
	}
	return probeCloudNativeDbAndGrpcGo(host, disp, port, cp, tms)
}

func verifyCouchdbSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	rCode, rHdr, rBody, rErr := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/", tms)
	isCouchRoot := rErr == nil && rCode == 200 && isJsonContentTypeGo(rHdr, rBody) && strings.Contains(strings.ToLower(rBody), `"couchdb"`)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/_all_dbs", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) {
		var dbs []string
		if json.Unmarshal([]byte(body), &dbs) == nil && len(dbs) > 0 {
			hasCouchDbSig := isCouchRoot || strings.Contains(strings.ToLower(hdr.Get("Server")), "couchdb")
			if !hasCouchDbSig {
				for _, dbName := range dbs {
					if dbName == "_users" || dbName == "_replicator" || dbName == "_global_changes" {
						hasCouchDbSig = true
						break
					}
				}
			}
			if hasCouchDbSig {
				res := makeFindingGo(disp, port, "couchdb", "Apache CouchDB", truncStrGo(body, 140),
					fmt.Sprintf("[CONFIRMED] Unauthenticated Apache CouchDB Database Listing (%s)", ap),
					"Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
					"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/_all_dbs", sch, ap), "GET /_all_dbs HTTP 200: "+truncStrGo(body, 100),
					"Apache CouchDB serverida autentifikatsiyasiz `GET /_all_dbs` orqali bazalar ro'yxati ochiq qoldirilgan.",
					"`local.ini` faylida `[chttpd] require_valid_user = true` va kuchli admin parolini o'rnating.", 99)
				res.UseTLS = useTLS
				return res
			}
		}
	}
	if isCouchRoot {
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
		code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/v1/sys/health", tms)
		if err == nil && (code == 200 || code == 429 || code == 472 || code == 473 || code == 501 || code == 503) &&
			isJsonContentTypeGo(hdr, body) {
			var vObj map[string]any
			if json.Unmarshal([]byte(body), &vObj) != nil {
				continue
			}
			_, hasSealed := vObj["sealed"].(bool)
			initVal, hasInit := vObj["initialized"].(bool)
			if !hasSealed || !hasInit {
				continue
			}
			ver, _ := vObj["version"].(string)
			if !initVal {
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
		code, hdr, body, err := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/api/overview", tms)
		if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) {
			var tObj map[string]any
			if json.Unmarshal([]byte(body), &tObj) == nil {
				if httpMap, ok := tObj["http"].(map[string]any); ok && (httpMap["routers"] != nil || httpMap["services"] != nil) {
					return makeFindingGo(disp, 8081, "traefik-api", "Traefik Proxy API", truncStrGo(body, 140),
						fmt.Sprintf("[CONFIRMED] Unauthenticated Traefik Reverse-Proxy Dashboard API (%s)", ap),
						"Gateway / Infrastructure Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
						"CWE-306", "A05:2021 - Security Misconfiguration", "http://"+ap+"/api/overview", "HTTP 200 /api/overview",
						"Traefik `--api.insecure=true` rejimida barcha ichki marshrut va servislarni autentifikatsiyasiz oshkor qilmoqda.",
						"`--api.insecure=false` o'rnating va Traefik dashboard ustiga BasicAuth/ForwardAuth middleware qo'ying.", 99)
				}
			}
		}
	case 8200:
		return verifyVaultSocketGo(host, disp, port, cp, tms, false, false)
	case 19530:
		return verifyMilvusSocketGo(host, disp, port, cp, tms)
	case 50051:
		return verifyGrpcReflectionSocketGo(host, disp, port, cp, tms)
	}
	return probeEnterprise80TcpSocketsGo(host, disp, port, cp, tms)
}

func udpExchangeSingleGo(host string, port int, payload []byte, timeoutMs int) ([]byte, error) {
	if getSocketProxyUrlGo() != "" {
		return nil, fmt.Errorf("udp_blocked_under_proxy")
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if isCloudMetadataAddrGo(cleanHost) {
		return nil, errors.New("cloud metadata target blocked")
	}
	if litIP := net.ParseIP(cleanHost); litIP != nil && isSpecialNonRoutableIPGo(litIP) {
		return nil, errors.New("non-routable target blocked")
	}
	dur := time.Duration(timeoutMs) * time.Millisecond
	dialHost := cleanHost
	if net.ParseIP(cleanHost) == nil {
		rCtx, cancel := context.WithTimeout(context.Background(), dur)
		ips, lErr := net.DefaultResolver.LookupIPAddr(rCtx, cleanHost)
		cancel()
		if lErr != nil || len(ips) == 0 {
			return nil, errors.New("udp_dns_failed")
		}
		dialHost = ""
		for _, ipa := range ips {
			ip := ipa.IP
			if ip == nil || isSpecialNonRoutableIPGo(ip) || isCloudMetadataAddrGo(ip.String()) {
				return nil, errors.New("cloud metadata target blocked")
			}
			if dialHost == "" {
				dialHost = ip.String()
			}
		}
	}
	addr := net.JoinHostPort(dialHost, strconv.Itoa(port))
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
		return verifyIpmiUdpSocketGo(host, disp, connectPort, tms)
	}
	return probeUdpAmpAndDiscoveryGo(host, disp, logicalPort, connectPort, tms)
}

func probeUdpAmpAndDiscoveryGo(host string, disp string, logicalPort int, connectPort int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, logicalPort) + "/udp"
	switch logicalPort {
	case 69:
		return verifyTftpUdpSocketGo(host, disp, connectPort, tms)
	case 500:
		return verifyIkev2UdpSocketGo(host, disp, connectPort, tms)
	case 5683:
		return verifyCoapUdpSocketGo(host, disp, connectPort, tms)
	case 47808:
		return verifyBacnetIpUdpSocketGo(host, disp, connectPort, tms)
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
	return probeEnterprise125UdpSocketsGo(host, disp, logicalPort, connectPort, tms)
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

type LdapPostureAuditReqGo struct {
	Target       string `json:"target"`
	Host         string `json:"host,omitempty"`
	Port         int    `json:"port,omitempty"`
	UseTLS       bool   `json:"use_tls"`
	VerifyTLS    bool   `json:"verify_tls"`
	SNI          string `json:"sni,omitempty"`
	BindDN       string `json:"bind_dn,omitempty"`
	BindPassword string `json:"bind_password,omitempty"`
	AuthMode     string `json:"auth_mode,omitempty"` // "auto" | "kerberos" | "simple"
	Realm        string `json:"realm,omitempty"`
	KdcHostPort  string `json:"kdc_host_port,omitempty"`
	Aes256Hex    string `json:"aes256_key_hex,omitempty"`
	BaseDN       string `json:"base_dn,omitempty"`
	ProxyURL     string `json:"proxy_url,omitempty"`
	TimeoutMs    int    `json:"timeout_ms,omitempty"`
}

type LdapPostureFindingGo struct {
	Agent       string  `json:"agent"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	Vector      string  `json:"vector"`
	CWE         string  `json:"cwe"`
	OWASP       string  `json:"owasp"`
	Asset       string  `json:"asset"`
	Evidence    string  `json:"evidence"`
	Description string  `json:"description"`
	Remediation string  `json:"remediation"`
	QoD         int     `json:"qod"`
}

type LdapPostureAuditReportGo struct {
	ABI              int                    `json:"abi"`
	OK               bool                   `json:"ok"`
	AssetURI         string                 `json:"asset_uri"`
	Host             string                 `json:"host"`
	Port             int                    `json:"port"`
	UseTLS           bool                   `json:"use_tls"`
	BindSucceeded    bool                   `json:"bind_succeeded"`
	AuthProtocolUsed string                 `json:"auth_protocol_used,omitempty"`
	BaseDN           string                 `json:"base_dn,omitempty"`
	ConfigDN         string                 `json:"config_dn,omitempty"`
	DnsHostName      string                 `json:"dns_host_name,omitempty"`
	EntriesInspected int                    `json:"entries_inspected"`
	Error            string                 `json:"error,omitempty"`
	Findings         []LdapPostureFindingGo `json:"findings,omitempty"`
}

type ldapBerEntryGo struct {
	DN    string
	Attrs map[string][]string
}

func berEncodeLenGo(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n <= 0xFF {
		return []byte{0x81, byte(n)}
	}
	if n <= 0xFFFF {
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

func berWrapGo(tag byte, body []byte) []byte {
	hdr := append([]byte{tag}, berEncodeLenGo(len(body))...)
	return append(hdr, body...)
}

func berEncodeIntGo(val int) []byte {
	v := int64(val)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(v))
	start := 0
	if v >= 0 {
		for start < 7 && b[start] == 0x00 && (b[start+1]&0x80) == 0 {
			start++
		}
	} else {
		for start < 7 && b[start] == 0xFF && (b[start+1]&0x80) != 0 {
			start++
		}
	}
	payload := b[start:]
	out := make([]byte, 0, 2+len(payload))
	out = append(out, 0x02, byte(len(payload)))
	out = append(out, payload...)
	return out
}

func berDecodeTlvGo(buf []byte, off int) (byte, []byte, int, bool) {
	if off < 0 || off+2 > len(buf) {
		return 0, nil, len(buf), false
	}
	tag := buf[off]
	b1 := buf[off+1]
	pos := off + 2
	var length int
	if (b1 & 0x80) == 0 {
		length = int(b1)
	} else {
		numBytes := int(b1 & 0x7F)
		// Windows Active Directory DCs routinely encode BER definite lengths in 4 octets (0x84).
		if numBytes == 0 || numBytes > 4 || pos+numBytes > len(buf) {
			return 0, nil, len(buf), false
		}
		var len64 uint64
		for i := 0; i < numBytes; i++ {
			len64 = (len64 << 8) | uint64(buf[pos+i])
		}
		if len64 > 262144 {
			return 0, nil, len(buf), false
		}
		length = int(len64)
		pos += numBytes
	}
	if length < 0 || pos+length > len(buf) {
		return 0, nil, len(buf), false
	}
	return tag, buf[pos : pos+length], pos + length, true
}

func readBerLdapMessageGo(conn net.Conn, dur time.Duration) ([]byte, error) {
	_ = conn.SetDeadline(time.Now().Add(dur))
	var hdr [2]byte
	if _, err := readFullExactGo(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x30 {
		return nil, errors.New("invalid_ldap_ber_sequence")
	}
	raw := []byte{hdr[0], hdr[1]}
	var bodyLen int
	if (hdr[1] & 0x80) == 0 {
		bodyLen = int(hdr[1])
	} else {
		nb := int(hdr[1] & 0x7F)
		if nb == 0 || nb > 4 {
			return nil, errors.New("unsupported_ldap_ber_length")
		}
		lenBytes := make([]byte, nb)
		if _, err := readFullExactGo(conn, lenBytes); err != nil {
			return nil, err
		}
		raw = append(raw, lenBytes...)
		var len64 uint64
		for _, b := range lenBytes {
			len64 = (len64 << 8) | uint64(b)
		}
		if len64 > 262144 {
			return nil, errors.New("ldap_frame_size_exceeded")
		}
		bodyLen = int(len64)
	}
	if bodyLen < 0 || bodyLen > 262144 {
		return nil, errors.New("ldap_frame_size_exceeded")
	}
	body := make([]byte, bodyLen)
	if bodyLen > 0 {
		if _, err := readFullExactGo(conn, body); err != nil {
			return nil, err
		}
	}
	return append(raw, body...), nil
}

func readFullExactGo(r net.Conn, dst []byte) (int, error) {
	total := 0
	for total < len(dst) {
		n, err := r.Read(dst[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func buildBerSimpleBindReqGo(msgID int, bindDN string, bindPassword string) []byte {
	var bindBody []byte
	bindBody = append(bindBody, berEncodeIntGo(3)...)
	bindBody = append(bindBody, berWrapGo(0x04, []byte(bindDN))...)
	bindBody = append(bindBody, berWrapGo(0x80, []byte(bindPassword))...)
	msgBody := append(berEncodeIntGo(msgID), berWrapGo(0x60, bindBody)...)
	return berWrapGo(0x30, msgBody)
}

func buildBerEqFilterGo(attr string, val string) []byte {
	var body []byte
	body = append(body, berWrapGo(0x04, []byte(attr))...)
	body = append(body, berWrapGo(0x04, []byte(val))...)
	return berWrapGo(0xA3, body)
}

func buildBerPresentFilterGo(attr string) []byte {
	return berWrapGo(0x87, []byte(attr))
}

func buildBerSearchReqFullGo(msgID int, baseDN string, scope int, sizeLim int, filterRaw []byte, attrs []string) []byte {
	var attrSeq []byte
	for _, a := range attrs {
		attrSeq = append(attrSeq, berWrapGo(0x04, []byte(a))...)
	}
	var body []byte
	body = append(body, berWrapGo(0x04, []byte(baseDN))...)
	body = append(body, 0x0A, 0x01, byte(scope))
	body = append(body, 0x0A, 0x01, 0x00)
	body = append(body, berEncodeIntGo(sizeLim)...)
	body = append(body, berEncodeIntGo(5)...)
	body = append(body, 0x01, 0x01, 0x00)
	body = append(body, filterRaw...)
	body = append(body, berWrapGo(0x30, attrSeq)...)
	msgBody := append(berEncodeIntGo(msgID), berWrapGo(0x63, body)...)
	return berWrapGo(0x30, msgBody)
}

func parseBerResultCodeGo(opBody []byte) int {
	tag, val, _, ok := berDecodeTlvGo(opBody, 0)
	if !ok || tag != 0x0A || len(val) == 0 || len(val) > 4 || (val[0]&0x80) != 0 {
		return -1
	}
	rc := 0
	for _, b := range val {
		rc = (rc << 8) | int(b)
	}
	return rc
}

func parseBerSearchEntryBodyGo(opBody []byte) (ldapBerEntryGo, bool) {
	out := ldapBerEntryGo{Attrs: make(map[string][]string)}
	tagDn, dnBytes, nextOff, ok := berDecodeTlvGo(opBody, 0)
	if !ok || tagDn != 0x04 {
		return out, false
	}
	out.DN = strings.TrimSpace(string(dnBytes))
	tagAttrs, attrsBody, _, ok2 := berDecodeTlvGo(opBody, nextOff)
	if !ok2 || tagAttrs != 0x30 {
		return out, true
	}
	pos := 0
	for pos < len(attrsBody) {
		tSeq, seqVal, nPos, okS := berDecodeTlvGo(attrsBody, pos)
		if !okS {
			break
		}
		pos = nPos
		if tSeq != 0x30 {
			continue
		}
		tType, nameB, vOff, okN := berDecodeTlvGo(seqVal, 0)
		if !okN || tType != 0x04 {
			continue
		}
		attrKey := strings.ToLower(strings.TrimSpace(string(nameB)))
		tSet, setVal, _, okV := berDecodeTlvGo(seqVal, vOff)
		if !okV || (tSet != 0x31 && tSet != 0x30) {
			continue
		}
		vPos := 0
		for vPos < len(setVal) {
			tItem, itemB, nvPos, okI := berDecodeTlvGo(setVal, vPos)
			if !okI {
				break
			}
			vPos = nvPos
			if tItem == 0x04 {
				out.Attrs[attrKey] = append(out.Attrs[attrKey], strings.TrimSpace(string(itemB)))
			}
		}
	}
	return out, true
}

func runBerSearchSessionGo(conn net.Conn, pkt []byte, dur time.Duration) ([]ldapBerEntryGo, int, error) {
	_ = conn.SetDeadline(time.Now().Add(dur))
	if _, err := conn.Write(pkt); err != nil {
		return nil, -1, err
	}
	var entries []ldapBerEntryGo
	for len(entries) < 96 {
		frame, err := readBerLdapMessageGo(conn, dur)
		if err != nil {
			return entries, -1, err
		}
		_, seqBody, _, ok := berDecodeTlvGo(frame, 0)
		if !ok {
			return entries, -1, errors.New("malformed_ldap_sequence")
		}
		_, _, opOff, okId := berDecodeTlvGo(seqBody, 0)
		if !okId {
			return entries, -1, errors.New("malformed_ldap_msgid")
		}
		opTag, opBody, _, okOp := berDecodeTlvGo(seqBody, opOff)
		if !okOp {
			return entries, -1, errors.New("malformed_ldap_op")
		}
		switch opTag {
		case 0x64:
			if ent, okE := parseBerSearchEntryBodyGo(opBody); okE {
				entries = append(entries, ent)
			}
		case 0x65:
			return entries, parseBerResultCodeGo(opBody), nil
		case 0x73:
			continue
		default:
			return entries, -1, nil
		}
	}
	return entries, 0, nil
}

func firstLdapAttrGo(ent ldapBerEntryGo, key string) string {
	vals := ent.Attrs[strings.ToLower(key)]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func parseSignedIntAttrGo(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func resolveLdapTargetSpecGo(req *LdapPostureAuditReqGo) (string, int, bool, string, string) {
	host := strings.TrimSpace(req.Host)
	port := req.Port
	useTLS := req.UseTLS
	baseDN := strings.TrimSpace(req.BaseDN)
	rawTgt := strings.TrimSpace(req.Target)
	if rawTgt != "" {
		if strings.HasPrefix(strings.ToLower(rawTgt), "ldap://") || strings.HasPrefix(strings.ToLower(rawTgt), "ldaps://") {
			if u, err := url.Parse(rawTgt); err == nil && u.Hostname() != "" {
				host = u.Hostname()
				if strings.EqualFold(u.Scheme, "ldaps") {
					useTLS = true
				}
				if pNum, pErr := strconv.Atoi(u.Port()); pErr == nil && pNum > 0 {
					port = pNum
				}
				cleanPath := strings.Trim(u.Path, "/")
				if baseDN == "" && strings.Contains(strings.ToUpper(cleanPath), "DC=") {
					baseDN = cleanPath
				}
			}
		} else if host == "" {
			if h, pStr, err := net.SplitHostPort(rawTgt); err == nil {
				host = h
				if pNum, pErr := strconv.Atoi(pStr); pErr == nil && pNum > 0 {
					port = pNum
				}
			} else {
				host = rawTgt
			}
		}
	}
	host = stripBracketsAndZoneGo(host)
	if port <= 0 {
		if useTLS {
			port = 636
		} else {
			port = 389
		}
	}
	if port == 636 || port == 3269 {
		useTLS = true
	}
	scheme := "ldap"
	if useTLS {
		scheme = "ldaps"
	}
	assetURI := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
	return host, port, useTLS, baseDN, assetURI
}

func AuditLdapDirectoryPostureGo(req *LdapPostureAuditReqGo) *LdapPostureAuditReportGo {
	if req == nil {
		return &LdapPostureAuditReportGo{ABI: 1000, Error: "nil_request"}
	}
	host, port, useTLS, baseDN, assetURI := resolveLdapTargetSpecGo(req)
	rep := &LdapPostureAuditReportGo{
		ABI:      1000,
		AssetURI: assetURI,
		Host:     host,
		Port:     port,
		UseTLS:   useTLS,
		BaseDN:   baseDN,
	}
	if host == "" || port < 1 || port > 65535 || isCloudMetadataAddrGo(host) {
		rep.Error = "invalid_ldap_host_or_port"
		return rep
	}
	tms := req.TimeoutMs
	if tms < 500 || tms > 15000 {
		tms = 4000
	}
	dur := time.Duration(tms) * time.Millisecond
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	rawConn, dErr := dialExplicitOrGlobalProxyTcpGo(addr, strings.TrimSpace(req.ProxyURL), dur)
	if dErr != nil {
		rep.Error = "dial_failed: " + dErr.Error()
		return rep
	}
	var conn net.Conn = rawConn
	if useTLS {
		sni := stripBracketsAndZoneGo(req.SNI)
		if sni == "" && parseNormalizedIPGo(host) == nil {
			sni = host
		}
		_ = rawConn.SetDeadline(time.Now().Add(dur))
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: !req.VerifyTLS,
			MinVersion:         tls.VersionTLS12,
		})
		if hErr := tlsConn.Handshake(); hErr != nil {
			_ = rawConn.Close()
			rep.Error = "tls_handshake_failed: " + hErr.Error()
			return rep
		}
		conn = tlsConn
	}
	defer func() { _ = conn.Close() }()

	// Step 1: Read-Only RFC 4511 Simple Bind or SASL GSS-SPNEGO Kerberos v5 Bind
	authMode := strings.ToLower(strings.TrimSpace(req.AuthMode))
	if authMode == "" {
		authMode = "auto"
	}
	var bindReq []byte
	authUsed := "ldap_simple_bind"
	tryKrb := authMode == "kerberos" || (authMode == "auto" && (strings.TrimSpace(req.KdcHostPort) != "" || strings.TrimSpace(req.Aes256Hex) != ""))
	if tryKrb {
		dom, usr := splitDomainAndUserCredGo(req.BindDN, req.Realm)
		realm := strings.TrimSpace(req.Realm)
		if realm == "" {
			realm = dom
		}
		krbTok, krbSign, kErr := BuildSpnegoKerberosApReqTokenGo(
			KerberosAuthSpecGo{
				Realm:       realm,
				KdcHostPort: req.KdcHostPort,
				Principal:   usr,
				Password:    req.BindPassword,
				Aes256Hex:   req.Aes256Hex,
				TargetSPN:   "ldap/" + host,
				ProxyURL:    req.ProxyURL,
				TimeoutMs:   tms,
			},
			host, nil, nil,
		)
		wipeBytesGo(krbSign[:])
		if kErr != nil {
			if authMode == "kerberos" {
				rep.Error = kErr.Error()
				return rep
			}
		} else {
			bindReq = buildBerSaslSpnegoBindReqGo(1, krbTok)
			authUsed = "kerberos_v5_sasl_spnego"
		}
	}
	if len(bindReq) == 0 {
		bindReq = buildBerSimpleBindReqGo(1, strings.TrimSpace(req.BindDN), req.BindPassword)
	}
	_ = conn.SetDeadline(time.Now().Add(dur))
	if _, err := conn.Write(bindReq); err != nil {
		rep.Error = "bind_write_failed"
		return rep
	}
	bindFrame, bErr := readBerLdapMessageGo(conn, dur)
	if bErr != nil {
		rep.Error = "bind_read_failed"
		return rep
	}
	_, bSeq, _, okSeq := berDecodeTlvGo(bindFrame, 0)
	if !okSeq {
		rep.Error = "malformed_bind_response"
		return rep
	}
	_, _, opOff, okId := berDecodeTlvGo(bSeq, 0)
	opTag, opBody, _, okOp := berDecodeTlvGo(bSeq, opOff)
	if !okId || !okOp || opTag != 0x61 || parseBerResultCodeGo(opBody) != 0 {
		rep.Error = "ldap_bind_rejected"
		return rep
	}
	rep.BindSucceeded = true
	rep.AuthProtocolUsed = authUsed
	rep.OK = true

	// Step 2: Query RootDSE for defaultNamingContext & configurationNamingContext
	rootPkt := buildBerSearchReqFullGo(
		2, "", 0, 1, buildBerPresentFilterGo("objectClass"),
		[]string{"defaultNamingContext", "configurationNamingContext", "dnsHostName"},
	)
	if rootEntries, rcRoot, errR := runBerSearchSessionGo(conn, rootPkt, dur); errR == nil && rcRoot == 0 && len(rootEntries) > 0 {
		rep.EntriesInspected += len(rootEntries)
		if rep.BaseDN == "" {
			rep.BaseDN = firstLdapAttrGo(rootEntries[0], "defaultNamingContext")
		}
		rep.ConfigDN = firstLdapAttrGo(rootEntries[0], "configurationNamingContext")
		rep.DnsHostName = firstLdapAttrGo(rootEntries[0], "dnsHostName")
	}
	if rep.BaseDN == "" {
		return rep
	}
	if rep.ConfigDN == "" && strings.Contains(strings.ToUpper(rep.BaseDN), "DC=") {
		rep.ConfigDN = "CN=Configuration," + rep.BaseDN
	}

	// Step 3: Domain Password & Lockout Policy Posture (CWE-521)
	polPkt := buildBerSearchReqFullGo(
		3, rep.BaseDN, 0, 1, buildBerPresentFilterGo("objectClass"),
		[]string{"minPwdLength", "lockoutThreshold", "ms-DS-MachineAccountQuota"},
	)
	if polEntries, rcPol, errP := runBerSearchSessionGo(conn, polPkt, dur); errP == nil && rcPol == 0 && len(polEntries) > 0 {
		rep.EntriesInspected += len(polEntries)
		minLenStr := firstLdapAttrGo(polEntries[0], "minPwdLength")
		lockStr := firstLdapAttrGo(polEntries[0], "lockoutThreshold")
		minLen, hasMin := parseSignedIntAttrGo(minLenStr)
		lockVal, hasLock := parseSignedIntAttrGo(lockStr)
		var polIssues []string
		if hasMin && minLen < 8 {
			polIssues = append(polIssues, fmt.Sprintf("minPwdLength=%d (< 8)", minLen))
		}
		if hasMin && hasLock && lockVal == 0 {
			polIssues = append(polIssues, "lockoutThreshold=0 (Disabled)")
		}
		if len(polIssues) > 0 {
			rep.Findings = append(rep.Findings, LdapPostureFindingGo{
				Agent: "DEADHAND-Socket-NVT",
				Title: fmt.Sprintf("[CONFIRMED] Weak Directory Password or Lockout Policy (%s)", host),
				Category: "Directory Service Posture (LDAP)", Severity: "Medium", CVSS: 6.5,
				Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", CWE: "CWE-521",
				OWASP: "A07:2021 - Identification and Authentication Failures",
				Asset: assetURI,
				Evidence: fmt.Sprintf("BaseDN=%s | %s", rep.BaseDN, strings.Join(polIssues, " | ")),
				Description: "Active Directory domen ildiz siyosatida minimal parol uzunligi me'yordan past yoki hisobni bloklash chegarasi (`lockoutThreshold=0`) o'chirib qo'yilgan.",
				Remediation: "Default Domain Policy GPO orqali `Minimum password length >= 14` va `Account lockout threshold = 5` qiymatlarini o'rnating.",
				QoD: 97,
			})
		}
	}

	// Step 4: Principal Account Control Hygiene (PreAuth / DES -> CWE-287; Non-DC Unconstrained Delegation -> CWE-269)
	usrPkt := buildBerSearchReqFullGo(
		4, rep.BaseDN, 2, 64, buildBerEqFilterGo("objectClass", "user"),
		[]string{"sAMAccountName", "userAccountControl", "servicePrincipalName"},
	)
	if usrEntries, rcUsr, errU := runBerSearchSessionGo(conn, usrPkt, dur); errU == nil && (rcUsr == 0 || rcUsr == 4) {
		rep.EntriesInspected += len(usrEntries)
		var preAuthAccts []string
		var unconstAccts []string
		for _, ent := range usrEntries {
			uac, okU := parseSignedIntAttrGo(firstLdapAttrGo(ent, "userAccountControl"))
			if !okU || (uac&0x2) != 0 {
				continue // Skip disabled accounts (ACCOUNTDISABLE = 0x2)
			}
			sam := firstLdapAttrGo(ent, "sAMAccountName")
			if sam == "" {
				sam = ent.DN
			}
			if (uac&0x400000) != 0 || (uac&0x200000) != 0 {
				var flags []string
				if (uac & 0x400000) != 0 {
					flags = append(flags, "DONT_REQ_PREAUTH")
				}
				if (uac & 0x200000) != 0 {
					flags = append(flags, "USE_DES_KEY_ONLY")
				}
				if len(preAuthAccts) < 8 {
					preAuthAccts = append(preAuthAccts, fmt.Sprintf("%s (%s)", sam, strings.Join(flags, "+")))
				}
			}
			isDC := (uac & 0x2000) != 0 // SERVER_TRUST_ACCOUNT
			if !isDC && (uac&0x80000) != 0 && len(unconstAccts) < 8 {
				unconstAccts = append(unconstAccts, fmt.Sprintf("%s (TRUSTED_FOR_DELEGATION)", sam))
			}
		}
		if len(preAuthAccts) > 0 {
			rep.Findings = append(rep.Findings, LdapPostureFindingGo{
				Agent: "DEADHAND-Socket-NVT",
				Title: fmt.Sprintf("[CONFIRMED] Directory Principals Without Kerberos Pre-Authentication (%s)", host),
				Category: "Directory Service Posture (Kerberos/LDAP)", Severity: "High", CVSS: 7.5,
				Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", CWE: "CWE-287",
				OWASP: "A07:2021 - Identification and Authentication Failures",
				Asset: assetURI,
				Evidence: fmt.Sprintf("Principals (%d): %s", len(preAuthAccts), strings.Join(preAuthAccts, ", ")),
				Description: "Katalogdagi faol hisoblarda Kerberos dastlabki tasdiqlovi (`DONT_REQ_PREAUTH`) o'chirilgan yoki eskirgan `DES` shifri yoqilgan.",
				Remediation: "Ko'rsatilgan hisoblarda Kerberos Pre-Authentication va faqat AES128/AES256-SHA1 shifrlashni majburiy yoqing.",
				QoD: 97,
			})
		}
		if len(unconstAccts) > 0 {
			rep.Findings = append(rep.Findings, LdapPostureFindingGo{
				Agent: "DEADHAND-Socket-NVT",
				Title: fmt.Sprintf("[CONFIRMED] Unconstrained Kerberos Delegation on Non-DC Principals (%s)", host),
				Category: "Directory Service Posture (Kerberos/LDAP)", Severity: "High", CVSS: 8.1,
				Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", CWE: "CWE-269",
				OWASP: "A01:2021 - Broken Access Control",
				Asset: assetURI,
				Evidence: fmt.Sprintf("Non-DC Principals (%d): %s", len(unconstAccts), strings.Join(unconstAccts, ", ")),
				Description: "Domain Controller bo'lmagan xizmat/kompyuter hisoblarida cheklanmagan Kerberos delegatsiyasi (`TRUSTED_FOR_DELEGATION`) yoqilgan.",
				Remediation: "`TRUSTED_FOR_DELEGATION` bayrog'ini o'chiring va Constrained Delegation (`msDS-AllowedToDelegateTo`) ga o'tkazing.",
				QoD: 97,
			})
		}
	}

	// Step 5: ADCS Certificate Template Hygiene (Enrollee-Supplies-Subject + Client Auth EKU without Manager Approval -> CWE-295)
	if rep.ConfigDN != "" {
		tplBase := "CN=Certificate Templates,CN=Public Key Services,CN=Services," + rep.ConfigDN
		tplPkt := buildBerSearchReqFullGo(
			5, tplBase, 1, 64, buildBerEqFilterGo("objectClass", "pKICertificateTemplate"),
			[]string{"cn", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "pKIExtendedKeyUsage"},
		)
		if tplEntries, rcTpl, errT := runBerSearchSessionGo(conn, tplPkt, dur); errT == nil && (rcTpl == 0 || rcTpl == 4) {
			rep.EntriesInspected += len(tplEntries)
			var riskyTpls []string
			for _, ent := range tplEntries {
				nameFlag, okN := parseSignedIntAttrGo(firstLdapAttrGo(ent, "msPKI-Certificate-Name-Flag"))
				if !okN || (nameFlag&0x1) == 0 {
					continue // CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT not set
				}
				enrFlag, _ := parseSignedIntAttrGo(firstLdapAttrGo(ent, "msPKI-Enrollment-Flag"))
				if (enrFlag & 0x2) != 0 {
					continue // CT_FLAG_PEND_ALL_REQUESTS (manager approval required) suppresses FP
				}
				hasClientAuthEku := false
				for _, oid := range ent.Attrs["pkiextendedkeyusage"] {
					if oid == "1.3.6.1.5.5.7.3.2" || oid == "1.3.6.1.4.1.311.20.2.2" || oid == "1.3.6.1.5.2.3.4" || oid == "2.5.29.37.0" {
						hasClientAuthEku = true
						break
					}
				}
				if hasClientAuthEku && len(riskyTpls) < 8 {
					cn := firstLdapAttrGo(ent, "cn")
					if cn == "" {
						cn = ent.DN
					}
					riskyTpls = append(riskyTpls, fmt.Sprintf("%s (NameFlag=%d, EnrollmentFlag=%d)", cn, nameFlag, enrFlag))
				}
			}
			if len(riskyTpls) > 0 {
				rep.Findings = append(rep.Findings, LdapPostureFindingGo{
					Agent: "DEADHAND-Socket-NVT",
					Title: fmt.Sprintf("[CONFIRMED] ADCS Certificate Template Allows Enrollee-Supplied Subject (%s)", host),
					Category: "PKI / Certificate Services Posture (ADCS)", Severity: "High", CVSS: 8.8,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", CWE: "CWE-295",
					OWASP: "A02:2021 - Cryptographic Failures",
					Asset: assetURI,
					Evidence: fmt.Sprintf("Templates (%d): %s", len(riskyTpls), strings.Join(riskyTpls, ", ")),
					Description: "ADCS sertifikat shabloni mijoz autentifikatsiyasi EKU bilan birga ixtiyoriy SAN ko'rsatishga (`ENROLLEE_SUPPLIES_SUBJECT`) menejer tasdig'isiz ruxsat bermoqda.",
					Remediation: "Shablonda `Supply in the request` opsiyasini o'chirib `Build from this Active Directory information` rejimiga o'tkazing yoki `CA certificate manager approval` yoqing.",
					QoD: 97,
				})
			}
		}
	}
	return rep
}

func AuditLdapDirectoryPostureFromBytesGo(raw []byte) (*LdapPostureAuditReportGo, error) {
	var req LdapPostureAuditReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return AuditLdapDirectoryPostureGo(&req), nil
}

func AuditLdapDirectoryPostureFromFileGo(path string) (*LdapPostureAuditReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return nil, err
	}
	return AuditLdapDirectoryPostureFromBytesGo(raw)
}






