// DEADHAND Pure-Go NTLMv2 SPNEGO, Read-Only Authenticated SMB2/3 PE Version Reader & SNMPv3 USM Collector (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// --- Clean-Room RFC 1320 MD4 & [MS-NLMP] NTLMv2 / SPNEGO Authenticator ---

func md4SumCredGo(msg []byte) [16]byte {
	origLenBits := uint64(len(msg)) * 8
	padded := make([]byte, len(msg)+1)
	copy(padded, msg)
	padded[len(msg)] = 0x80
	for (len(padded) % 64) != 56 {
		padded = append(padded, 0x00)
	}
	var lenB [8]byte
	binary.LittleEndian.PutUint64(lenB[:], origLenBits)
	padded = append(padded, lenB[:]...)

	var a uint32 = 0x67452301
	var b uint32 = 0xefcdab89
	var c uint32 = 0x98badcfe
	var d uint32 = 0x10325476

	r1Shift := [4]int{3, 7, 11, 19}
	r2Order := [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
	r2Shift := [4]int{3, 5, 9, 13}
	r3Order := [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
	r3Shift := [4]int{3, 9, 11, 15}

	var x [16]uint32
	for blkOff := 0; blkOff < len(padded); blkOff += 64 {
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(padded[blkOff+i*4 : blkOff+i*4+4])
		}
		aa, bb, cc, dd := a, b, c, d

		for i := 0; i < 16; i++ {
			f := (b & c) | ((^b) & d)
			t := a + f + x[i]
			s := r1Shift[i&3]
			a, d, c, b = d, c, b, bits.RotateLeft32(t, s)
		}
		for i := 0; i < 16; i++ {
			g := (b & c) | (b & d) | (c & d)
			t := a + g + x[r2Order[i]] + 0x5a827999
			s := r2Shift[i&3]
			a, d, c, b = d, c, b, bits.RotateLeft32(t, s)
		}
		for i := 0; i < 16; i++ {
			h := b ^ c ^ d
			t := a + h + x[r3Order[i]] + 0x6ed9eba1
			s := r3Shift[i&3]
			a, d, c, b = d, c, b, bits.RotateLeft32(t, s)
		}
		a += aa
		b += bb
		c += cc
		d += dd
	}
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], a)
	binary.LittleEndian.PutUint32(out[4:8], b)
	binary.LittleEndian.PutUint32(out[8:12], c)
	binary.LittleEndian.PutUint32(out[12:16], d)
	return out
}

func utf16LeCredGo(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

func splitDomainAndUserCredGo(rawUser string, explicitDomain string) (string, string) {
	u := strings.TrimSpace(rawUser)
	d := strings.TrimSpace(explicitDomain)
	if idx := strings.Index(u, `\`); idx > 0 {
		if d == "" {
			d = u[:idx]
		}
		u = u[idx+1:]
	} else if idx := strings.Index(u, "@"); idx > 0 {
		if d == "" {
			d = u[idx+1:]
		}
		u = u[:idx]
	}
	return d, u
}

func ntowfV2CredGo(domain, user, password string) [16]byte {
	ntHash := md4SumCredGo(utf16LeCredGo(password))
	defer wipeBytesGo(ntHash[:])
	mac := hmac.New(md5.New, ntHash[:])
	mac.Write(utf16LeCredGo(strings.ToUpper(user) + domain))
	var out [16]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func wrapSpnegoNegTokenInitGo(ntlmType1 []byte) []byte {
	oidSpnego := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNtlm := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mechList := berWrapGo(0xa0, berWrapGo(0x30, oidNtlm))
	mechTok := berWrapGo(0xa2, berWrapGo(0x04, ntlmType1))
	negInit := berWrapGo(0xa0, berWrapGo(0x30, append(mechList, mechTok...)))
	return berWrapGo(0x60, append(oidSpnego, negInit...))
}

func wrapSpnegoNegTokenRespGo(ntlmType3 []byte) []byte {
	respTok := berWrapGo(0xa2, berWrapGo(0x04, ntlmType3))
	return berWrapGo(0xa1, berWrapGo(0x30, respTok))
}

func buildNtlmType1NegotiateGo(spnego bool) []byte {
	var buf [32]byte
	copy(buf[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(buf[8:12], 1)
	// UNICODE | OEM | REQUEST_TARGET | NTLM | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY | 128 | 56 (KEY_EXCH cleared because EncryptedRandomSessionKey is empty)
	const flags = 0xa2088297
	binary.LittleEndian.PutUint32(buf[12:16], flags)
	if spnego {
		return wrapSpnegoNegTokenInitGo(buf[:])
	}
	return buf[:]
}

func parseNtlmType2ChallengeCredGo(rawToken []byte) ([8]byte, []byte, uint64, bool) {
	var srvChal [8]byte
	idx := bytes.Index(rawToken, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	if idx < 0 {
		return srvChal, nil, 0, false
	}
	msg := rawToken[idx:]
	if len(msg) < 32 {
		return srvChal, nil, 0, false
	}
	copy(srvChal[:], msg[24:32])
	var targetInfo []byte
	var srvTime uint64
	if len(msg) >= 48 {
		tiLen := int(binary.LittleEndian.Uint16(msg[40:42]))
		tiOff := int(binary.LittleEndian.Uint32(msg[44:48]))
		if tiLen > 0 && tiLen <= 8192 && tiOff >= 32 && tiOff <= len(msg) && tiLen <= len(msg)-tiOff {
			targetInfo = append([]byte(nil), msg[tiOff:tiOff+tiLen]...)
			pos := 0
			for pos <= len(targetInfo)-4 {
				avID := binary.LittleEndian.Uint16(targetInfo[pos : pos+2])
				avLen := int(binary.LittleEndian.Uint16(targetInfo[pos+2 : pos+4]))
				pos += 4
				if avID == 0 || avLen < 0 || avLen > len(targetInfo)-pos {
					break
				}
				if avID == 7 && avLen == 8 {
					srvTime = binary.LittleEndian.Uint64(targetInfo[pos : pos+8])
				}
				pos += avLen
			}
		}
	}
	return srvChal, targetInfo, srvTime, true
}

func buildNtlmType3AuthGo(
	domain string,
	user string,
	password string,
	workstation string,
	srvChallenge [8]byte,
	targetInfo []byte,
	srvTimestamp uint64,
	spnego bool,
) ([]byte, [16]byte, error) {
	var sessionBaseKey [16]byte
	var clientNonce [8]byte
	if _, err := io.ReadFull(rand.Reader, clientNonce[:]); err != nil {
		return nil, sessionBaseKey, err
	}
	ts := srvTimestamp
	if ts == 0 {
		// Windows FILETIME: 100-ns intervals since 1601-01-01
		ts = (uint64(time.Now().Unix()) + 11644473600) * 10000000
	}
	ti := targetInfo
	if len(ti) == 0 {
		ti = []byte{0, 0, 0, 0}
	}

	var blob bytes.Buffer
	blob.Write([]byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	var tsB [8]byte
	binary.LittleEndian.PutUint64(tsB[:], ts)
	blob.Write(tsB[:])
	blob.Write(clientNonce[:])
	blob.Write([]byte{0, 0, 0, 0})
	blob.Write(ti)
	blob.Write([]byte{0, 0, 0, 0})
	tempBlob := blob.Bytes()

	respKeyNT := ntowfV2CredGo(domain, user, password)
	defer wipeBytesGo(respKeyNT[:])

	macProof := hmac.New(md5.New, respKeyNT[:])
	macProof.Write(srvChallenge[:])
	macProof.Write(tempBlob)
	ntProof := macProof.Sum(nil)

	ntResp := make([]byte, 16+len(tempBlob))
	copy(ntResp[0:16], ntProof)
	copy(ntResp[16:], tempBlob)

	macSess := hmac.New(md5.New, respKeyNT[:])
	macSess.Write(ntProof)
	copy(sessionBaseKey[:], macSess.Sum(nil))

	domB := utf16LeCredGo(domain)
	usrB := utf16LeCredGo(user)
	wksB := utf16LeCredGo(workstation)
	lmResp := make([]byte, 24)

	const hdrLen = 72
	off := hdrLen
	putSecBuf := func(hdr []byte, pos int, data []byte) {
		binary.LittleEndian.PutUint16(hdr[pos:pos+2], uint16(len(data)))
		binary.LittleEndian.PutUint16(hdr[pos+2:pos+4], uint16(len(data)))
		binary.LittleEndian.PutUint32(hdr[pos+4:pos+8], uint32(off))
		off += len(data)
	}

	hdr := make([]byte, hdrLen)
	copy(hdr[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(hdr[8:12], 3)
	putSecBuf(hdr, 12, lmResp)
	putSecBuf(hdr, 20, ntResp)
	putSecBuf(hdr, 28, domB)
	putSecBuf(hdr, 36, usrB)
	putSecBuf(hdr, 44, wksB)
	putSecBuf(hdr, 52, nil)
	binary.LittleEndian.PutUint32(hdr[60:64], 0xa2088295)
	hdr[64], hdr[65] = 10, 0
	binary.LittleEndian.PutUint16(hdr[66:68], 20348)
	hdr[71] = 15

	var full bytes.Buffer
	full.Write(hdr)
	full.Write(lmResp)
	full.Write(ntResp)
	full.Write(domB)
	full.Write(usrB)
	full.Write(wksB)
	type3 := full.Bytes()
	if spnego {
		return wrapSpnegoNegTokenRespGo(type3), sessionBaseKey, nil
	}
	return type3, sessionBaseKey, nil
}

func doWinrmSpnegoNegotiateGo(
	cli *http.Client,
	httpURL string,
	soapBody string,
	rawUser string,
	password string,
) (int, []byte, error) {
	dom, usr := splitDomainAndUserCredGo(rawUser, "")
	scheme := "Negotiate"
	type1 := buildNtlmType1NegotiateGo(true)

	req1, err := http.NewRequest(http.MethodPost, httpURL, bytes.NewReader(nil))
	if err != nil {
		return 0, nil, err
	}
	req1.Header.Set("User-Agent", "Microsoft WinRM Client")
	req1.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req1.Header.Set("Connection", "Keep-Alive")
	req1.Header.Set("Authorization", scheme+" "+base64.StdEncoding.EncodeToString(type1))

	resp1, err1 := cli.Do(req1)
	if err1 != nil {
		return 0, nil, err1
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp1.Body, 65536))
	_ = resp1.Body.Close()

	var chalB64 string
	useSpnego := true
	for _, hv := range resp1.Header.Values("WWW-Authenticate") {
		for _, part := range strings.Split(hv, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(strings.ToLower(p), "negotiate ") {
				chalB64 = strings.TrimSpace(p[10:])
				scheme = "Negotiate"
				useSpnego = true
				break
			}
			if strings.HasPrefix(strings.ToLower(p), "ntlm ") {
				chalB64 = strings.TrimSpace(p[5:])
				scheme = "NTLM"
				useSpnego = false
				break
			}
		}
		if chalB64 != "" {
			break
		}
	}
	if chalB64 == "" {
		// Retry directly with raw NTLM Type-1 if server only advertised bare "NTLM"
		rawT1 := buildNtlmType1NegotiateGo(false)
		reqN, _ := http.NewRequest(http.MethodPost, httpURL, bytes.NewReader(nil))
		reqN.Header.Set("User-Agent", "Microsoft WinRM Client")
		reqN.Header.Set("Connection", "Keep-Alive")
		reqN.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(rawT1))
		respN, errN := cli.Do(reqN)
		if errN != nil {
			return resp1.StatusCode, nil, errN
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(respN.Body, 65536))
		_ = respN.Body.Close()
		for _, hv := range respN.Header.Values("WWW-Authenticate") {
			p := strings.TrimSpace(hv)
			if strings.HasPrefix(strings.ToLower(p), "ntlm ") {
				chalB64 = strings.TrimSpace(p[5:])
				scheme = "NTLM"
				useSpnego = false
				break
			}
		}
		if chalB64 == "" {
			return respN.StatusCode, nil, errors.New("winrm_spnego_challenge_missing")
		}
	}

	chalBytes, dErr := base64.StdEncoding.DecodeString(chalB64)
	if dErr != nil {
		return 401, nil, dErr
	}
	srvChal, targetInfo, srvTs, ok := parseNtlmType2ChallengeCredGo(chalBytes)
	if !ok {
		return 401, nil, errors.New("winrm_invalid_ntlm_type2")
	}
	type3, sessKey, t3Err := buildNtlmType3AuthGo(dom, usr, password, "DEADHAND", srvChal, targetInfo, srvTs, useSpnego)
	wipeBytesGo(sessKey[:])
	if t3Err != nil {
		return 401, nil, t3Err
	}

	req3, err3 := http.NewRequest(http.MethodPost, httpURL, strings.NewReader(soapBody))
	if err3 != nil {
		return 0, nil, err3
	}
	req3.Header.Set("User-Agent", "Microsoft WinRM Client")
	req3.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req3.Header.Set("Connection", "Keep-Alive")
	req3.Header.Set("Authorization", scheme+" "+base64.StdEncoding.EncodeToString(type3))
	resp3, doErr := cli.Do(req3)
	if doErr != nil {
		return 0, nil, doErr
	}
	defer resp3.Body.Close()
	b3, ioErr := io.ReadAll(io.LimitReader(resp3.Body, 2*1024*1024))
	return resp3.StatusCode, b3, ioErr
}

// --- Read-Only Authenticated SMB2/3 (445/tcp) File & PE VS_FIXEDFILEINFO Version Reader ---

type Smb2PostureCollectReqGo struct {
	Target        string            `json:"target"`
	Domain        string            `json:"domain,omitempty"`
	Username      string            `json:"username"`
	Password      string            `json:"password"`
	AuthMode      string            `json:"auth_mode,omitempty"` // "auto" | "kerberos" | "ntlmv2"
	Realm         string            `json:"realm,omitempty"`
	KdcHostPort   string            `json:"kdc_host_port,omitempty"`
	Aes256Hex     string            `json:"aes256_key_hex,omitempty"`
	CollectWinreg bool              `json:"collect_winreg,omitempty"`
	ShareName     string            `json:"share_name,omitempty"`
	InspectPath   string            `json:"inspect_path,omitempty"`
	ProxyURL      string            `json:"proxy_url,omitempty"`
	VHostIPMap    map[string]string `json:"vhost_ip_map,omitempty"`
	InScopeHosts  []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope    []string          `json:"out_of_scope,omitempty"`
	TimeoutMs     int               `json:"timeout_ms,omitempty"`
}

type Smb2PostureCollectReportGo struct {
	ABI              int                       `json:"abi"`
	OK               bool                      `json:"ok"`
	AssetURI         string                    `json:"asset_uri"`
	Host             string                    `json:"host"`
	Port             int                       `json:"port"`
	DialectHex       string                    `json:"dialect_hex,omitempty"`
	SigningRequired  bool                      `json:"signing_required"`
	AuthProtocolUsed string                    `json:"auth_protocol_used,omitempty"`
	ProductName      string                    `json:"product_name,omitempty"`
	FileInspected    string                    `json:"file_inspected,omitempty"`
	FileVersion      string                    `json:"file_version,omitempty"`
	BuildBranch      string                    `json:"build_branch,omitempty"`
	BuildLabEx       string                    `json:"build_lab_ex,omitempty"`
	RebootPending    bool                      `json:"reboot_pending,omitempty"`
	BuildMajor       int                       `json:"build_major"`
	UBR              int                       `json:"ubr"`
	InstalledKBs     []string                  `json:"installed_kbs,omitempty"`
	InstalledApps    []InstalledSoftwareItemGo `json:"installed_apps,omitempty"`
	Registry         map[string]string         `json:"registry,omitempty"`
	Error            string                    `json:"error,omitempty"`
}

func extractPeVersionAsciiStringsGo(window []byte) []string {
	var out []string
	// 1. UTF-16LE printable ASCII runs (VS_VERSION_INFO StringFileInfo on Windows NT)
	for off := 0; off < 2; off++ {
		var cur []byte
		for i := off; i+1 < len(window); i += 2 {
			b0, b1 := window[i], window[i+1]
			if b1 == 0 && b0 >= 0x20 && b0 <= 0x7e {
				cur = append(cur, b0)
			} else {
				if len(cur) >= 4 && len(cur) <= 192 {
					out = append(out, string(cur))
				}
				cur = cur[:0]
			}
		}
		if len(cur) >= 4 && len(cur) <= 192 {
			out = append(out, string(cur))
		}
	}
	// 2. Narrow ASCII printable runs
	var acur []byte
	for i := 0; i < len(window); i++ {
		b := window[i]
		if b >= 0x20 && b <= 0x7e {
			acur = append(acur, b)
		} else {
			if len(acur) >= 5 && len(acur) <= 192 {
				out = append(out, string(acur))
			}
			acur = acur[:0]
		}
	}
	if len(acur) >= 5 && len(acur) <= 192 {
		out = append(out, string(acur))
	}
	return out
}

func extractPeFixedFileVersionAndBranchGo(buf []byte) (int, int, int, int, string, string, bool) {
	// VS_FIXEDFILEINFO magic 0xFEEF04BD (little-endian: bd 04 ef fe) + StrucVersion 0x00010000
	sig := []byte{0xbd, 0x04, 0xef, 0xfe, 0x00, 0x00, 0x01, 0x00}
	idx := bytes.Index(buf, sig)
	if idx < 0 || idx+16 > len(buf) {
		return 0, 0, 0, 0, "", "", false
	}
	ms := binary.LittleEndian.Uint32(buf[idx+8 : idx+12])
	ls := binary.LittleEndian.Uint32(buf[idx+12 : idx+16])
	maj := int(ms >> 16)
	minV := int(ms & 0xffff)
	bld := int(ls >> 16)
	ubr := int(ls & 0xffff)
	if maj <= 0 || bld <= 0 {
		return 0, 0, 0, 0, "", "", false
	}
	// VS_FIXEDFILEINFO dwFileFlagsMask [24..28] & dwFileFlags [28..32]
	// VS_FF_PRIVATEBUILD (0x08) | VS_FF_SPECIALBUILD (0x20) = 0x28 marks LDR/QFE private servicing binaries
	pePrivateOrSpecial := false
	if idx+32 <= len(buf) {
		fMask := binary.LittleEndian.Uint32(buf[idx+24 : idx+28])
		fFlags := binary.LittleEndian.Uint32(buf[idx+28 : idx+32])
		if ((fFlags & fMask) & 0x00000028) != 0 {
			pePrivateOrSpecial = true
		}
	}
	wStart := idx - 128
	if wStart < 0 {
		wStart = 0
	}
	wEnd := idx + 8192
	if wEnd > len(buf) {
		wEnd = len(buf)
	}
	strs := extractPeVersionAsciiStringsGo(buf[wStart:wEnd])
	var buildLab string
	branchHint := ""
	for _, s := range strs {
		ts := strings.TrimSpace(s)
		low := strings.ToLower(ts)
		if buildLab == "" && (strings.Contains(low, "_ldr") ||
			strings.Contains(low, "_qfe") ||
			strings.Contains(low, "_gdr") ||
			strings.Contains(low, ".ldr.") ||
			strings.Contains(low, ".qfe.") ||
			strings.Contains(low, ".gdr.") ||
			strings.Contains(low, "svc_hotpatch") ||
			strings.Contains(low, "release_svc") ||
			strings.Contains(low, "winbuild")) {
			if len(ts) > 128 {
				buildLab = ts[:128]
			} else {
				buildLab = ts
			}
		}
		if strings.Contains(low, "_ldr") ||
			strings.Contains(low, "_qfe") ||
			strings.Contains(low, ".ldr.") ||
			strings.Contains(low, ".qfe.") ||
			strings.Contains(low, "svc_hotpatch") {
			branchHint = "LDR"
		} else if branchHint == "" && (strings.Contains(low, "_gdr") || strings.Contains(low, ".gdr.")) {
			branchHint = "GDR"
		}
	}
	if branchHint == "" && pePrivateOrSpecial {
		branchHint = "LDR"
	}
	effBuild := normalizeWinServicingBuildGo(bld, "")
	role := detectWinEditionRoleGo("", effBuild, ubr)
	branch := detectHostServicingBranchGo(effBuild, ubr, role, branchHint, buildLab)
	return maj, minV, bld, ubr, branch, buildLab, true
}

func extractPeFixedFileVersionGo(buf []byte) (int, int, int, int, bool) {
	maj, minV, bld, ubr, _, _, ok := extractPeFixedFileVersionAndBranchGo(buf)
	return maj, minV, bld, ubr, ok
}

func buildSmb2HeaderGo(cmd uint16, msgID uint64, treeID uint32, sessionID uint64, signKey []byte, body []byte) []byte {
	pkt := make([]byte, 64+len(body))
	copy(pkt[0:4], "\xfeSMB")
	binary.LittleEndian.PutUint16(pkt[4:6], 64)
	binary.LittleEndian.PutUint16(pkt[12:14], cmd)
	binary.LittleEndian.PutUint16(pkt[14:16], 31)
	if len(signKey) == 16 {
		binary.LittleEndian.PutUint32(pkt[16:20], 0x00000008) // SMB2_FLAGS_SIGNED
	}
	binary.LittleEndian.PutUint64(pkt[24:32], msgID)
	binary.LittleEndian.PutUint32(pkt[36:40], treeID)
	binary.LittleEndian.PutUint64(pkt[40:48], sessionID)
	copy(pkt[64:], body)
	if len(signKey) == 16 {
		mac := hmac.New(sha256.New, signKey)
		mac.Write(pkt)
		copy(pkt[48:64], mac.Sum(nil)[:16])
	}
	frame := make([]byte, 4+len(pkt))
	frame[0] = 0x00
	frame[1] = byte((len(pkt) >> 16) & 0xff)
	frame[2] = byte((len(pkt) >> 8) & 0xff)
	frame[3] = byte(len(pkt) & 0xff)
	copy(frame[4:], pkt)
	return frame
}

func readSmb2PacketGo(br *bufio.Reader, conn net.Conn, dur time.Duration) ([]byte, uint32, error) {
	_ = conn.SetReadDeadline(time.Now().Add(dur))
	var nbHdr [4]byte
	if _, err := io.ReadFull(br, nbHdr[:]); err != nil {
		return nil, 0, err
	}
	ln := (int(nbHdr[1]) << 16) | (int(nbHdr[2]) << 8) | int(nbHdr[3])
	if ln < 64 || ln > 2*1024*1024 {
		return nil, 0, errors.New("smb2_invalid_nbss_length")
	}
	pkt := make([]byte, ln)
	if _, err := io.ReadFull(br, pkt); err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(pkt[0:4], []byte("\xfeSMB")) {
		return nil, 0, errors.New("smb2_invalid_magic")
	}
	status := binary.LittleEndian.Uint32(pkt[8:12])
	return pkt, status, nil
}

func parseSmbEndpointTargetGo(raw string) (string, int, string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", 0, "", errors.New("empty_smb_target")
	}
	if strings.HasPrefix(strings.ToLower(t), "smb://") {
		t = t[6:]
	}
	if idx := strings.Index(t, "/"); idx > 0 {
		t = t[:idx]
	}
	if at := strings.LastIndex(t, "@"); at >= 0 {
		t = t[at+1:]
	}
	hostOnly := t
	portNum := 445
	if h, p, err := net.SplitHostPort(t); err == nil {
		hostOnly = h
		pn, e2 := strconv.Atoi(p)
		if e2 != nil || pn < 1 || pn > 65535 {
			return "", 0, "", errors.New("invalid_smb_port")
		}
		portNum = pn
	}
	hostClean := normalizeHostTokenGo(strings.Trim(hostOnly, "[]"))
	if hostClean == "" {
		return "", 0, "", errors.New("empty_smb_hostname")
	}
	return hostClean, portNum, "smb://" + net.JoinHostPort(hostClean, strconv.Itoa(portNum)), nil
}

func CollectSmb2PostureGo(req Smb2PostureCollectReqGo) Smb2PostureCollectReportGo {
	rep := Smb2PostureCollectReportGo{ABI: 1000, Registry: make(map[string]string)}
	hostClean, portNum, assetURI, pErr := parseSmbEndpointTargetGo(req.Target)
	if pErr != nil {
		rep.Error = pErr.Error()
		return rep
	}
	rep.Host = hostClean
	rep.Port = portNum
	rep.AssetURI = assetURI
	dom, usr := splitDomainAndUserCredGo(req.Username, req.Domain)
	if usr == "" {
		rep.Error = "smb2_username_required"
		return rep
	}

	tMs := req.TimeoutMs
	if tMs < 500 || tMs > 30000 {
		tMs = 6000
	}
	tDur := time.Duration(tMs) * time.Millisecond
	conn, dErr := dialScopedCredentialedTcpGo(hostClean, portNum, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, tDur)
	if dErr != nil {
		rep.Error = dErr.Error()
		return rep
	}
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 131072)

	// 1. SMB2 NEGOTIATE (dialects 0x0202, 0x0210)
	var negBody [40]byte
	binary.LittleEndian.PutUint16(negBody[0:2], 36)
	binary.LittleEndian.PutUint16(negBody[2:4], 2)
	binary.LittleEndian.PutUint16(negBody[4:6], 1) // Signing enabled
	_, _ = io.ReadFull(rand.Reader, negBody[12:28])
	binary.LittleEndian.PutUint16(negBody[36:38], 0x0202)
	binary.LittleEndian.PutUint16(negBody[38:40], 0x0210)
	_ = conn.SetWriteDeadline(time.Now().Add(tDur))
	if _, err := conn.Write(buildSmb2HeaderGo(0x0000, 0, 0, 0, nil, negBody[:])); err != nil {
		rep.Error = err.Error()
		return rep
	}
	negResp, st0, err0 := readSmb2PacketGo(br, conn, tDur)
	if err0 != nil || st0 != 0 || len(negResp) < 72 {
		rep.Error = "smb2_negotiate_failed"
		return rep
	}
	secMode := binary.LittleEndian.Uint16(negResp[66:68])
	dialect := binary.LittleEndian.Uint16(negResp[68:70])
	rep.DialectHex = fmt.Sprintf("0x%04x", dialect)
	rep.SigningRequired = (secMode & 0x0002) != 0

	// 2. SMB2 SESSION_SETUP (Pure-Go Kerberos v5 AES256 SPNEGO or NTLMv2 SPNEGO)
	var sessID uint64
	var activeSessKey [16]byte
	defer wipeBytesGo(activeSessKey[:])
	nextMsgID := uint64(0)
	authMode := strings.ToLower(strings.TrimSpace(req.AuthMode))
	if authMode == "" {
		authMode = "auto"
	}
	realm := strings.TrimSpace(req.Realm)
	if realm == "" {
		realm = dom
	}
	tryKrb := authMode == "kerberos" || (authMode == "auto" && (strings.TrimSpace(req.KdcHostPort) != "" || strings.TrimSpace(req.Aes256Hex) != ""))
	krbDone := false
	if tryKrb {
		krbTok, krbSign, kErr := BuildSpnegoKerberosApReqTokenGo(
			KerberosAuthSpecGo{
				Realm:       realm,
				KdcHostPort: req.KdcHostPort,
				Principal:   usr,
				Password:    req.Password,
				Aes256Hex:   req.Aes256Hex,
				TargetSPN:   "cifs/" + hostClean,
				ProxyURL:    req.ProxyURL,
				TimeoutMs:   tMs,
			},
			hostClean, req.InScopeHosts, req.OutOfScope,
		)
		if kErr != nil {
			if authMode == "kerberos" {
				rep.Error = kErr.Error()
				return rep
			}
		} else {
			defer wipeBytesGo(krbSign[:])
			nextMsgID++
			ssKBody := make([]byte, 24+len(krbTok))
			binary.LittleEndian.PutUint16(ssKBody[0:2], 25)
			ssKBody[3] = 1
			binary.LittleEndian.PutUint16(ssKBody[12:14], 64+24)
			binary.LittleEndian.PutUint16(ssKBody[14:16], uint16(len(krbTok)))
			copy(ssKBody[24:], krbTok)
			if _, err := conn.Write(buildSmb2HeaderGo(0x0001, nextMsgID, 0, 0, nil, ssKBody)); err != nil {
				rep.Error = err.Error()
				return rep
			}
			ssKResp, stK, errK := readSmb2PacketGo(br, conn, tDur)
			if errK != nil || stK != 0 || len(ssKResp) < 64 {
				rep.Error = fmt.Sprintf("smb2_kerberos_auth_rejected_0x%08x", stK)
				return rep
			}
			sessID = binary.LittleEndian.Uint64(ssKResp[40:48])
			activeSessKey = krbSign
			rep.AuthProtocolUsed = "kerberos_v5_aes256"
			krbDone = true
		}
	}

	if !krbDone {
		spnegoT1 := buildNtlmType1NegotiateGo(true)
		ss1Body := make([]byte, 24+len(spnegoT1))
		binary.LittleEndian.PutUint16(ss1Body[0:2], 25)
		ss1Body[3] = 1
		binary.LittleEndian.PutUint16(ss1Body[12:14], 64+24)
		binary.LittleEndian.PutUint16(ss1Body[14:16], uint16(len(spnegoT1)))
		copy(ss1Body[24:], spnegoT1)
		nextMsgID++
		if _, err := conn.Write(buildSmb2HeaderGo(0x0001, nextMsgID, 0, 0, nil, ss1Body)); err != nil {
			rep.Error = err.Error()
			return rep
		}
		ss1Resp, st1, err1 := readSmb2PacketGo(br, conn, tDur)
		if err1 != nil || st1 != 0xc0000016 || len(ss1Resp) < 72 {
			rep.Error = fmt.Sprintf("smb2_session_setup1_status_0x%08x", st1)
			return rep
		}
		sessID = binary.LittleEndian.Uint64(ss1Resp[40:48])
		secOff1 := int(binary.LittleEndian.Uint16(ss1Resp[68:70]))
		secLen1 := int(binary.LittleEndian.Uint16(ss1Resp[70:72]))
		if secOff1 < 64 || secLen1 <= 0 || secOff1 > len(ss1Resp) || secLen1 > len(ss1Resp)-secOff1 {
			rep.Error = "smb2_invalid_type2_security_buffer"
			return rep
		}
		srvChal, targetInfo, srvTs, okT2 := parseNtlmType2ChallengeCredGo(ss1Resp[secOff1 : secOff1+secLen1])
		if !okT2 {
			rep.Error = "smb2_ntlm_type2_parse_failed"
			return rep
		}

		// 3. SMB2 SESSION_SETUP Round 2 (SPNEGO NTLMv2 Type-3)
		spnegoT3, sessKey, t3Err := buildNtlmType3AuthGo(dom, usr, req.Password, "DEADHAND", srvChal, targetInfo, srvTs, true)
		defer wipeBytesGo(sessKey[:])
		if t3Err != nil {
			rep.Error = t3Err.Error()
			return rep
		}
		ss2Body := make([]byte, 24+len(spnegoT3))
		binary.LittleEndian.PutUint16(ss2Body[0:2], 25)
		ss2Body[3] = 1
		binary.LittleEndian.PutUint16(ss2Body[12:14], 64+24)
		binary.LittleEndian.PutUint16(ss2Body[14:16], uint16(len(spnegoT3)))
		copy(ss2Body[24:], spnegoT3)
		nextMsgID++
		if _, err := conn.Write(buildSmb2HeaderGo(0x0001, nextMsgID, 0, sessID, nil, ss2Body)); err != nil {
			rep.Error = err.Error()
			return rep
		}
		_, st2, err2 := readSmb2PacketGo(br, conn, tDur)
		if err2 != nil || st2 != 0 {
			rep.Error = fmt.Sprintf("smb2_auth_rejected_0x%08x", st2)
			return rep
		}
		activeSessKey = sessKey
		rep.AuthProtocolUsed = "ntlmv2_spnego"
	}

	var signKey []byte
	if rep.SigningRequired {
		signKey = activeSessKey[:]
	}

	if req.CollectWinreg || strings.EqualFold(strings.TrimSpace(req.InspectPath), "winreg") {
		nextMsgID = collectSmb2WinregInventoryOverSessionGo(conn, br, hostClean, sessID, signKey, nextMsgID, tDur, &rep)
		if strings.EqualFold(strings.TrimSpace(req.InspectPath), "winreg") {
			if rep.BuildMajor > 0 || len(rep.InstalledApps) > 0 || len(rep.Registry) > 0 {
				rep.FileInspected = `IPC$\winreg`
				rep.OK = true
			} else {
				rep.Error = "smb2_winreg_empty_inventory"
			}
			return rep
		}
	}

	// 4. SMB2 TREE_CONNECT (\\<host>\ADMIN$)
	share := strings.TrimSpace(req.ShareName)
	if share == "" {
		share = "ADMIN$"
	}
	if strings.Contains(share, "..") || strings.ContainsAny(share, `\/:`) || hasVaultDelimiterGo(share) {
		rep.Error = "smb2_unsafe_share_name"
		return rep
	}
	uncUtf16 := utf16LeCredGo(`\\` + hostClean + `\` + share)
	tcBody := make([]byte, 8+len(uncUtf16))
	binary.LittleEndian.PutUint16(tcBody[0:2], 9)
	binary.LittleEndian.PutUint16(tcBody[4:6], 64+8)
	binary.LittleEndian.PutUint16(tcBody[6:8], uint16(len(uncUtf16)))
	copy(tcBody[8:], uncUtf16)
	nextMsgID++
	if _, err := conn.Write(buildSmb2HeaderGo(0x0003, nextMsgID, 0, sessID, signKey, tcBody)); err != nil {
		rep.Error = err.Error()
		return rep
	}
	tcResp, st3, err3 := readSmb2PacketGo(br, conn, tDur)
	if err3 != nil || st3 != 0 || len(tcResp) < 68 {
		rep.Error = fmt.Sprintf("smb2_tree_connect_failed_0x%08x", st3)
		return rep
	}
	treeID := binary.LittleEndian.Uint32(tcResp[36:40])

	// 5. Read-Only SMB2 CREATE (FILE_READ_DATA | FILE_READ_ATTRIBUTES = 0x81, FILE_OPEN = 1)
	relPath := strings.TrimSpace(req.InspectPath)
	if relPath == "" {
		relPath = `System32\ntoskrnl.exe`
	}
	relPath = strings.TrimLeft(strings.ReplaceAll(relPath, "/", `\`), `\`)
	if relPath == "" || strings.Contains(relPath, "..") || strings.ContainsRune(relPath, ':') {
		rep.Error = "smb2_unsafe_inspect_path"
		return rep
	}
	for i := 0; i < len(relPath); i++ {
		if relPath[i] < 0x20 || relPath[i] == 0x7f {
			rep.Error = "smb2_unsafe_inspect_path"
			return rep
		}
	}
	rep.FileInspected = relPath
	pathUtf16 := utf16LeCredGo(relPath)
	crBody := make([]byte, 56+len(pathUtf16))
	binary.LittleEndian.PutUint16(crBody[0:2], 57)
	binary.LittleEndian.PutUint32(crBody[4:8], 0x00000002)  // Impersonation
	binary.LittleEndian.PutUint32(crBody[24:28], 0x00000081) // Read-Only
	binary.LittleEndian.PutUint32(crBody[32:36], 0x00000007) // Share R/W/D
	binary.LittleEndian.PutUint32(crBody[36:40], 0x00000001) // FILE_OPEN (never creates/modifies)
	binary.LittleEndian.PutUint32(crBody[40:44], 0x00000040) // FILE_NON_DIRECTORY_FILE
	binary.LittleEndian.PutUint16(crBody[44:46], 64+56)
	binary.LittleEndian.PutUint16(crBody[46:48], uint16(len(pathUtf16)))
	copy(crBody[56:], pathUtf16)
	nextMsgID++
	if _, err := conn.Write(buildSmb2HeaderGo(0x0005, nextMsgID, treeID, sessID, signKey, crBody)); err != nil {
		rep.Error = err.Error()
		return rep
	}
	crResp, st4, err4 := readSmb2PacketGo(br, conn, tDur)
	if err4 != nil || st4 != 0 || len(crResp) < 144 {
		rep.Error = fmt.Sprintf("smb2_readonly_open_failed_0x%08x", st4)
		return rep
	}
	endOfFile := binary.LittleEndian.Uint64(crResp[112:120])
	fileID := append([]byte(nil), crResp[128:144]...)

	// 6. SMB2 READ (tail resource region where VS_VERSION_INFO resides)
	readLen := uint32(131072)
	var readOff uint64
	if endOfFile > 0 && endOfFile <= uint64(readLen) {
		readLen = uint32(endOfFile)
	} else if endOfFile > uint64(readLen) {
		readOff = endOfFile - uint64(readLen)
	}
	var rdBody [49]byte
	binary.LittleEndian.PutUint16(rdBody[0:2], 49)
	binary.LittleEndian.PutUint32(rdBody[4:8], readLen)
	binary.LittleEndian.PutUint64(rdBody[8:16], readOff)
	copy(rdBody[16:32], fileID)
	nextMsgID++
	if _, err := conn.Write(buildSmb2HeaderGo(0x0008, nextMsgID, treeID, sessID, signKey, rdBody[:])); err != nil {
		rep.Error = err.Error()
		return rep
	}
	rdResp, st5, err5 := readSmb2PacketGo(br, conn, tDur)

	// Cleanly close read-only handle
	var clBody [24]byte
	binary.LittleEndian.PutUint16(clBody[0:2], 24)
	copy(clBody[8:24], fileID)
	nextMsgID++
	_, _ = conn.Write(buildSmb2HeaderGo(0x0006, nextMsgID, treeID, sessID, signKey, clBody[:]))

	if err5 != nil || st5 != 0 || len(rdResp) < 80 {
		rep.Error = fmt.Sprintf("smb2_read_failed_0x%08x", st5)
		return rep
	}
	dataOff := int(rdResp[66])
	dataLen := int(binary.LittleEndian.Uint32(rdResp[68:72]))
	if dataOff < 64 || dataLen <= 0 || dataOff > len(rdResp) || dataLen > len(rdResp)-dataOff {
		rep.Error = "smb2_read_invalid_slice"
		return rep
	}
	fileChunk := rdResp[dataOff : dataOff+dataLen]
	maj, min, bld, ubr, peBranch, peLab, okPe := extractPeFixedFileVersionAndBranchGo(fileChunk)
	if !okPe {
		var tmpW WindowsPostureCollectReportGo
		parseWsmanSoapPostureXmlGo(fileChunk, &tmpW)
		if tmpW.BuildMajor > 0 {
			rep.BuildMajor = tmpW.BuildMajor
			rep.UBR = tmpW.UBR
			if rep.ProductName == "" {
				rep.ProductName = tmpW.ProductName
			}
			if rep.BuildBranch == "" {
				rep.BuildBranch = tmpW.BuildBranch
			}
			if rep.BuildLabEx == "" {
				rep.BuildLabEx = tmpW.BuildLabEx
			}
			if tmpW.RebootPending {
				rep.RebootPending = true
			}
			rep.InstalledKBs = tmpW.InstalledKBs
			if len(tmpW.InstalledApps) > 0 {
				rep.InstalledApps = append(rep.InstalledApps, tmpW.InstalledApps...)
			}
			rep.Registry = tmpW.Registry
			rep.FileVersion = fmt.Sprintf("10.0.%d.%d", rep.BuildMajor, rep.UBR)
			rep.OK = true
			return rep
		}
		rep.Error = "smb2_pe_version_resource_not_found"
		return rep
	}
	rep.BuildMajor = bld
	if rep.UBR == 0 || (!rep.RebootPending && ubr > rep.UBR) {
		rep.UBR = ubr
	}
	rep.FileVersion = fmt.Sprintf("%d.%d.%d.%d", maj, min, bld, ubr)
	if rep.BuildLabEx == "" && peLab != "" {
		rep.BuildLabEx = peLab
	}
	if rep.BuildBranch == "" || peBranch == "LDR" {
		rep.BuildBranch = peBranch
	}
	if rep.ProductName == "" {
		rep.ProductName = fmt.Sprintf("Microsoft Windows NT Kernel (%s)", rep.FileVersion)
	}
	rep.OK = true
	return rep
}

func CollectSmb2PostureFromBytesGo(raw []byte) (Smb2PostureCollectReportGo, error) {
	var req Smb2PostureCollectReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return Smb2PostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectSmb2PostureGo(req), nil
}

func CollectSmb2PostureFromFileGo(path string) (Smb2PostureCollectReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return Smb2PostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectSmb2PostureFromBytesGo(raw)
}

// --- Pure-Go Read-Only SNMPv2c & SNMPv3 USM (HMAC-SHA-256-192 + AES-128-CFB) MIB Collector ---

type SnmpPostureCollectReqGo struct {
	Target        string   `json:"target"`
	Version       string   `json:"version,omitempty"` // "v3" (default) or "v2c"
	Community     string   `json:"community,omitempty"`
	Username      string   `json:"username,omitempty"`
	AuthPassword  string   `json:"auth_password,omitempty"`
	PrivPassword  string   `json:"priv_password,omitempty"`
	SecurityLevel string   `json:"security_level,omitempty"` // "authPriv" (default), "authNoPriv"
	ProxyURL      string   `json:"proxy_url,omitempty"`
	InScopeHosts  []string `json:"in_scope_hosts,omitempty"`
	OutOfScope    []string `json:"out_of_scope,omitempty"`
	TimeoutMs     int      `json:"timeout_ms,omitempty"`
}

type SnmpPostureCollectReportGo struct {
	ABI                     int      `json:"abi"`
	OK                      bool     `json:"ok"`
	AssetURI                string   `json:"asset_uri"`
	Host                    string   `json:"host"`
	Port                    int      `json:"port"`
	ProtocolVersion         string   `json:"protocol_version"`
	SecurityLevel           string   `json:"security_level,omitempty"`
	EngineIDHex             string   `json:"engine_id_hex,omitempty"`
	SysDescr                string   `json:"sys_descr,omitempty"`
	SysObjectID             string   `json:"sys_object_id,omitempty"`
	SysName                 string   `json:"sys_name,omitempty"`
	VendorFamily            string   `json:"vendor_family,omitempty"`
	InstalledPackages       []string `json:"installed_packages,omitempty"`
	DefaultCommunityExposed bool     `json:"default_community_exposed"`
	Error                   string   `json:"error,omitempty"`
}

func snmpUsmKeySha256Go(password string, engineID []byte) [32]byte {
	var out [32]byte
	pw := []byte(password)
	if len(pw) == 0 {
		return out
	}
	h := sha256.New()
	const targetBytes = 1048576 // RFC 3414 / RFC 7860 1 MiB expansion
	written := 0
	var ring [64]byte
	for written < targetBytes {
		for i := 0; i < 64; i++ {
			ring[i] = pw[(written+i)%len(pw)]
		}
		h.Write(ring[:])
		written += 64
	}
	ku := h.Sum(nil)
	defer wipeBytesGo(ku)

	loc := sha256.New()
	loc.Write(ku)
	loc.Write(engineID)
	loc.Write(ku)
	copy(out[:], loc.Sum(nil))
	return out
}

func berEncodeOidGo(oidStr string) []byte {
	parts := strings.Split(strings.Trim(oidStr, "."), ".")
	if len(parts) < 2 {
		return []byte{0x06, 0x01, 0x00}
	}
	p0, _ := strconv.Atoi(parts[0])
	p1, _ := strconv.Atoi(parts[1])
	body := []byte{byte(p0*40 + p1)}
	for i := 2; i < len(parts); i++ {
		val, err := strconv.ParseUint(parts[i], 10, 64)
		if err != nil {
			val = 0
		}
		if val == 0 {
			body = append(body, 0)
			continue
		}
		var tmp [10]byte
		n := 0
		for val > 0 {
			tmp[n] = byte(val & 0x7f)
			if n > 0 {
				tmp[n] |= 0x80
			}
			val >>= 7
			n++
		}
		for j := n - 1; j >= 0; j-- {
			body = append(body, tmp[j])
		}
	}
	return berWrapGo(0x06, body)
}

func berDecodeOidGo(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	first := int(raw[0])
	var parts []string
	if first < 40 {
		parts = append(parts, "0", strconv.Itoa(first))
	} else if first < 80 {
		parts = append(parts, "1", strconv.Itoa(first-40))
	} else {
		parts = append(parts, "2", strconv.Itoa(first-80))
	}
	var cur uint64
	for i := 1; i < len(raw); i++ {
		cur = (cur << 7) | uint64(raw[i]&0x7f)
		if (raw[i] & 0x80) == 0 {
			parts = append(parts, strconv.FormatUint(cur, 10))
			cur = 0
		}
	}
	return strings.Join(parts, ".")
}

func berDecodeIntGo(raw []byte) int {
	if len(raw) == 0 || len(raw) > 8 || (raw[0]&0x80) != 0 {
		return -1
	}
	var v uint64
	for _, b := range raw {
		v = (v << 8) | uint64(b)
	}
	if v > 0x7fffffff {
		return -1
	}
	return int(v)
}

func buildSnmpGetPduGo(reqID int, oids []string) []byte {
	var vbs []byte
	for _, oid := range oids {
		vb := append(berEncodeOidGo(oid), 0x05, 0x00)
		vbs = append(vbs, berWrapGo(0x30, vb)...)
	}
	var pduBody []byte
	pduBody = append(pduBody, berEncodeIntGo(reqID)...)
	pduBody = append(pduBody, berEncodeIntGo(0)...)
	pduBody = append(pduBody, berEncodeIntGo(0)...)
	pduBody = append(pduBody, berWrapGo(0x30, vbs)...)
	return berWrapGo(0xa0, pduBody)
}

func parseSnmpVarBindsGo(pduBytes []byte) map[string]string {
	out := make(map[string]string)
	_, _, reqIDEnd, ok1 := berDecodeTlvGo(pduBytes, 0)
	if !ok1 {
		return out
	}
	errTag, errVal, errStEnd, ok2 := berDecodeTlvGo(pduBytes, reqIDEnd)
	if !ok2 || errTag != 0x02 || len(errVal) == 0 {
		return out
	}
	for _, eb := range errVal {
		if eb != 0 {
			return out
		}
	}
	_, _, errIdxEnd, ok3 := berDecodeTlvGo(pduBytes, errStEnd)
	if !ok3 {
		return out
	}
	vbTag, vbList, _, ok4 := berDecodeTlvGo(pduBytes, errIdxEnd)
	if !ok4 || vbTag != 0x30 {
		return out
	}
	pos := 0
	for pos < len(vbList) {
		tItem, itemBody, nextPos, okI := berDecodeTlvGo(vbList, pos)
		if !okI {
			break
		}
		pos = nextPos
		if tItem != 0x30 {
			continue
		}
		oTag, oVal, vOff, okO := berDecodeTlvGo(itemBody, 0)
		if !okO || oTag != 0x06 {
			continue
		}
		vTag, vVal, _, okV := berDecodeTlvGo(itemBody, vOff)
		if !okV {
			continue
		}
		oidS := berDecodeOidGo(oVal)
		switch vTag {
		case 0x04:
			out[oidS] = strings.TrimSpace(string(vVal))
		case 0x06:
			out[oidS] = berDecodeOidGo(vVal)
		}
	}
	return out
}

func parseSnmpEndpointTargetGo(raw string) (string, int, string, string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", 0, "", "", errors.New("empty_snmp_target")
	}
	verHint := ""
	low := strings.ToLower(t)
	switch {
	case strings.HasPrefix(low, "snmpv3://"):
		verHint = "v3"
		t = t[9:]
	case strings.HasPrefix(low, "snmpv2c://"):
		verHint = "v2c"
		t = t[10:]
	case strings.HasPrefix(low, "snmp://"):
		t = t[7:]
	}
	if at := strings.LastIndex(t, "@"); at >= 0 {
		t = t[at+1:]
	}
	hostOnly := t
	portNum := 161
	if h, p, err := net.SplitHostPort(t); err == nil {
		hostOnly = h
		pn, e2 := strconv.Atoi(p)
		if e2 != nil || pn < 1 || pn > 65535 {
			return "", 0, "", "", errors.New("invalid_snmp_port")
		}
		portNum = pn
	}
	hostClean := normalizeHostTokenGo(strings.Trim(hostOnly, "[]"))
	if hostClean == "" {
		return "", 0, "", "", errors.New("invalid_snmp_hostname")
	}
	return hostClean, portNum, verHint, "snmp://" + net.JoinHostPort(hostClean, strconv.Itoa(portNum)), nil
}

func buildSnmpV3MessageGo(
	msgID int,
	msgFlags byte,
	engineID []byte,
	boots int,
	engTime int,
	user string,
	authKey []byte,
	privSalt []byte,
	scopedPduOrEnc []byte,
) ([]byte, error) {
	var hdrBody []byte
	hdrBody = append(hdrBody, berEncodeIntGo(msgID)...)
	hdrBody = append(hdrBody, berEncodeIntGo(65507)...)
	hdrBody = append(hdrBody, berWrapGo(0x04, []byte{msgFlags})...)
	hdrBody = append(hdrBody, berEncodeIntGo(3)...) // USM = 3
	globalData := berWrapGo(0x30, hdrBody)

	authPlaceholder := make([]byte, 24)
	if (msgFlags & 0x01) == 0 {
		authPlaceholder = nil
	} else if len(engineID) < 5 || len(engineID) > 32 {
		return nil, errors.New("snmpv3_invalid_engine_id_length")
	}
	privWrapped := berWrapGo(0x04, privSalt)
	var usmInner []byte
	usmInner = append(usmInner, berWrapGo(0x04, engineID)...)
	usmInner = append(usmInner, berEncodeIntGo(boots)...)
	usmInner = append(usmInner, berEncodeIntGo(engTime)...)
	usmInner = append(usmInner, berWrapGo(0x04, []byte(user))...)
	usmInner = append(usmInner, berWrapGo(0x04, authPlaceholder)...)
	usmInner = append(usmInner, privWrapped...)
	usmOctet := berWrapGo(0x04, berWrapGo(0x30, usmInner))

	var msgInner []byte
	msgInner = append(msgInner, berEncodeIntGo(3)...) // SNMPv3
	msgInner = append(msgInner, globalData...)
	msgInner = append(msgInner, usmOctet...)
	msgInner = append(msgInner, scopedPduOrEnc...)
	whole := berWrapGo(0x30, msgInner)

	if (msgFlags & 0x01) != 0 {
		if len(authKey) < 32 {
			return nil, errors.New("snmpv3_missing_auth_key")
		}
		authValOff := len(whole) - len(scopedPduOrEnc) - len(privWrapped) - 24
		if authValOff < 2 || whole[authValOff-2] != 0x04 || whole[authValOff-1] != 0x18 {
			return nil, errors.New("snmpv3_auth_slot_not_found")
		}
		mac := hmac.New(sha256.New, authKey[:32])
		mac.Write(whole)
		tag24 := mac.Sum(nil)[:24]
		copy(whole[authValOff:authValOff+24], tag24)
	}
	return whole, nil
}

func parseSnmpV3MessageGo(raw []byte, authKey []byte, privKey []byte) ([]byte, int, int, []byte, error) {
	t0, top, topEnd, ok0 := berDecodeTlvGo(raw, 0)
	if !ok0 || t0 != 0x30 || topEnd < len(top) {
		return nil, 0, 0, nil, errors.New("snmpv3_invalid_top_sequence")
	}
	topStartInRaw := topEnd - len(top)
	_, vVal, off1, ok1 := berDecodeTlvGo(top, 0)
	if !ok1 || berDecodeIntGo(vVal) != 3 {
		return nil, 0, 0, nil, errors.New("snmpv3_version_mismatch")
	}
	_, gBody, off2, ok2 := berDecodeTlvGo(top, off1)
	if !ok2 {
		return nil, 0, 0, nil, errors.New("snmpv3_invalid_global_data")
	}
	_, _, gOff1, _ := berDecodeTlvGo(gBody, 0)
	_, _, gOff2, _ := berDecodeTlvGo(gBody, gOff1)
	_, flagsB, _, okFl := berDecodeTlvGo(gBody, gOff2)
	msgFlags := byte(0)
	if okFl && len(flagsB) > 0 {
		msgFlags = flagsB[0]
	}

	uOctTag, uOctVal, off3, ok3 := berDecodeTlvGo(top, off2)
	if !ok3 || uOctTag != 0x04 {
		return nil, 0, 0, nil, errors.New("snmpv3_invalid_usm_octet")
	}
	uSeqTag, uSeq, _, okU := berDecodeTlvGo(uOctVal, 0)
	if !okU || uSeqTag != 0x30 {
		return nil, 0, 0, nil, errors.New("snmpv3_invalid_usm_seq")
	}
	_, engID, u1, okE1 := berDecodeTlvGo(uSeq, 0)
	_, bootsB, u2, okE2 := berDecodeTlvGo(uSeq, u1)
	_, timeB, u3, okE3 := berDecodeTlvGo(uSeq, u2)
	_, _, u4, okE4 := berDecodeTlvGo(uSeq, u3)
	_, authParam, u5, okE5 := berDecodeTlvGo(uSeq, u4)
	_, privSalt, _, okE6 := berDecodeTlvGo(uSeq, u5)
	if !okE1 || !okE2 || !okE3 || !okE4 || !okE5 || !okE6 {
		return nil, 0, 0, nil, errors.New("snmpv3_truncated_usm_fields")
	}
	boots := berDecodeIntGo(bootsB)
	engTime := berDecodeIntGo(timeB)

	if len(engID) > 0 && (len(engID) < 5 || len(engID) > 32) {
		return nil, 0, 0, nil, errors.New("snmpv3_invalid_engine_id_length")
	}
	if len(engID) > 0 && len(authKey) >= 32 {
		if (msgFlags & 0x01) == 0 {
			return nil, 0, 0, nil, errors.New("snmpv3_unauthenticated_response_rejected")
		}
		if len(authParam) != 24 {
			return nil, 0, 0, nil, errors.New("snmpv3_invalid_hmac256_len")
		}
		uOctStartInRaw := topStartInRaw + (off3 - len(uOctVal))
		uOctEndInRaw := topStartInRaw + off3
		if uOctStartInRaw < 0 || uOctEndInRaw > len(raw) || uOctStartInRaw >= uOctEndInRaw {
			return nil, 0, 0, nil, errors.New("snmpv3_auth_offset_mismatch")
		}
		needle := append([]byte{0x04, 0x18}, authParam...)
		relIdx := bytes.Index(raw[uOctStartInRaw:uOctEndInRaw], needle)
		if relIdx < 0 {
			return nil, 0, 0, nil, errors.New("snmpv3_auth_offset_mismatch")
		}
		idx := uOctStartInRaw + relIdx
		clone := append([]byte(nil), raw...)
		for k := 0; k < 24; k++ {
			clone[idx+2+k] = 0
		}
		mac := hmac.New(sha256.New, authKey[:32])
		mac.Write(clone)
		exp24 := mac.Sum(nil)[:24]
		if subtle.ConstantTimeCompare(authParam, exp24) != 1 {
			return nil, 0, 0, nil, errors.New("snmpv3_usm_hmac_authentication_failed")
		}
	}
	if len(engID) > 0 && len(privKey) >= 16 && (msgFlags&0x02) == 0 {
		return nil, 0, 0, nil, errors.New("snmpv3_unencrypted_response_rejected")
	}

	sTag, sBody, _, okS := berDecodeTlvGo(top, off3)
	if !okS {
		return nil, 0, 0, nil, errors.New("snmpv3_missing_scoped_pdu")
	}
	scopedRaw := berWrapGo(sTag, sBody)
	if (msgFlags & 0x02) != 0 {
		if sTag != 0x04 || len(privKey) < 16 || len(privSalt) != 8 {
			return nil, 0, 0, nil, errors.New("snmpv3_invalid_aes128_priv_params")
		}
		var iv [16]byte
		binary.BigEndian.PutUint32(iv[0:4], uint32(boots))
		binary.BigEndian.PutUint32(iv[4:8], uint32(engTime))
		copy(iv[8:16], privSalt)
		blk, bErr := aes.NewCipher(privKey[:16])
		if bErr != nil {
			return nil, 0, 0, nil, bErr
		}
		dec := make([]byte, len(sBody))
		cipher.NewCFBDecrypter(blk, iv[:]).XORKeyStream(dec, sBody)
		scopedRaw = dec
	}

	spTag, spInner, _, okSp := berDecodeTlvGo(scopedRaw, 0)
	if !okSp || spTag != 0x30 {
		return nil, 0, 0, nil, errors.New("snmpv3_corrupt_decrypted_scoped_pdu")
	}
	_, _, p1, okP1 := berDecodeTlvGo(spInner, 0)
	_, _, p2, okP2 := berDecodeTlvGo(spInner, p1)
	_, pduBody, _, okP3 := berDecodeTlvGo(spInner, p2)
	if !okP1 || !okP2 || !okP3 {
		return nil, 0, 0, nil, errors.New("snmpv3_missing_inner_pdu")
	}
	return engID, boots, engTime, pduBody, nil
}

func CollectSnmpPostureGo(req SnmpPostureCollectReqGo) SnmpPostureCollectReportGo {
	rep := SnmpPostureCollectReportGo{ABI: 1000}
	hostClean, portNum, verHint, assetURI, pErr := parseSnmpEndpointTargetGo(req.Target)
	if pErr != nil {
		rep.Error = pErr.Error()
		return rep
	}
	rep.Host = hostClean
	rep.Port = portNum
	rep.AssetURI = assetURI

	pxClean := strings.TrimSpace(req.ProxyURL)
	if pxClean == "" {
		pxClean = getSocketProxyUrlGo()
	}
	if pxClean != "" {
		rep.Error = "snmp_udp_fail_closed_under_active_proxy"
		return rep
	}

	ver := strings.ToLower(strings.TrimSpace(req.Version))
	if ver == "" {
		ver = verHint
	}
	if ver == "" {
		if strings.TrimSpace(req.Username) != "" {
			ver = "v3"
		} else {
			ver = "v2c"
		}
	}
	rep.ProtocolVersion = ver

	tMs := req.TimeoutMs
	if tMs < 400 || tMs > 20000 {
		tMs = 3000
	}
	tDur := time.Duration(tMs) * time.Millisecond

	allowLoopback := isLoopbackExplicitlyAllowedReconGo(req.InScopeHosts) || hostClean == "127.0.0.1" || hostClean == "::1" || hostClean == "localhost"
	if len(req.InScopeHosts) > 0 && !isLoopbackExplicitlyAllowedReconGo(req.InScopeHosts) && (hostClean == "127.0.0.1" || hostClean == "::1" || hostClean == "localhost") {
		allowLoopback = false
	}
	hop0 := req.InScopeHosts
	if len(hop0) == 0 && hostClean != "" && !strings.HasSuffix(hostClean, ".internal") {
		hop0 = []string{hostClean}
	}
	pseudoURL := "https://" + net.JoinHostPort(hostClean, strconv.Itoa(portNum))
	if isUnsafeTargetReconGo(pseudoURL, hop0, req.OutOfScope, allowLoopback, false) {
		rep.Error = "target_blocked_by_scope_or_ssrf"
		return rep
	}

	var resolvedIPs []net.IP
	if litIP := parseNormalizedIPGo(hostClean); litIP != nil {
		resolvedIPs = []net.IP{litIP}
	} else {
		rCtx, rCancel := context.WithTimeout(context.Background(), tDur)
		ipAddrs, lErr := net.DefaultResolver.LookupIPAddr(rCtx, hostClean)
		rCancel()
		if lErr != nil || len(ipAddrs) == 0 {
			rep.Error = "snmp_dns_resolution_failed"
			return rep
		}
		for _, ipa := range ipAddrs {
			if ipa.IP != nil {
				resolvedIPs = append(resolvedIPs, ipa.IP)
			}
		}
		if len(resolvedIPs) == 0 {
			rep.Error = "snmp_dns_resolution_failed"
			return rep
		}
	}
	for _, candIP := range resolvedIPs {
		effIP := unwrapEmbeddedIPv4OrSelfGo(candIP)
		if effIP == nil || isCloudMetadataAddrGo(candIP.String()) || isCloudMetadataAddrGo(effIP.String()) ||
			isSpecialNonRoutableIPGo(candIP) || isSpecialNonRoutableIPGo(effIP) {
			rep.Error = "target_blocked_by_scope_or_ssrf"
			return rep
		}
		if !allowLoopback && (candIP.IsLoopback() || effIP.IsLoopback()) {
			rep.Error = "loopback_blocked_outside_scope"
			return rep
		}
		for _, oRule := range req.OutOfScope {
			if hostMatchesBoreasRuleGo(candIP.String(), oRule) || hostMatchesBoreasRuleGo(effIP.String(), oRule) {
				rep.Error = "target_blocked_by_scope_or_ssrf"
				return rep
			}
		}
		if parseNormalizedIPGo(hostClean) == nil && (isPrivateRFC1918OrULAGo(candIP.String()) || isPrivateRFC1918OrULAGo(effIP.String())) &&
			!isPrivateAllowedForDialHostGo(hostClean, effIP.String(), hop0, req.OutOfScope, map[string]bool{hostClean: true}) {
			rep.Error = "dns_rebinding_to_private_ip_blocked"
			return rep
		}
	}
	udpAddr := &net.UDPAddr{IP: resolvedIPs[0], Port: portNum}
	uConn, cErr := net.DialUDP("udp", nil, udpAddr)
	if cErr != nil {
		rep.Error = cErr.Error()
		return rep
	}
	defer uConn.Close()

	oids := []string{
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.2.1.1.2.0",
		"1.3.6.1.2.1.1.5.0",
		"1.3.6.1.2.1.25.6.3.1.2.1",
		"1.3.6.1.2.1.25.6.3.1.2.2",
		"1.3.6.1.2.1.25.6.3.1.2.3",
		"1.3.6.1.2.1.25.6.3.1.2.4",
	}

	var vbs map[string]string
	if ver == "v2c" {
		comm := strings.TrimSpace(req.Community)
		if comm == "" {
			comm = "public"
		}
		pdu := buildSnmpGetPduGo(1001, oids)
		var msg []byte
		msg = append(msg, berEncodeIntGo(1)...)
		msg = append(msg, berWrapGo(0x04, []byte(comm))...)
		msg = append(msg, pdu...)
		pkt := berWrapGo(0x30, msg)
		_ = uConn.SetDeadline(time.Now().Add(tDur))
		if _, err := uConn.Write(pkt); err != nil {
			rep.Error = err.Error()
			return rep
		}
		buf := make([]byte, 65535)
		n, err := uConn.Read(buf)
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		t0, top, _, ok0 := berDecodeTlvGo(buf[:n], 0)
		if !ok0 || t0 != 0x30 {
			rep.Error = "snmpv2c_invalid_response"
			return rep
		}
		_, _, o1, ok1 := berDecodeTlvGo(top, 0)
		_, _, o2, ok2 := berDecodeTlvGo(top, o1)
		pTag, pBody, _, ok3 := berDecodeTlvGo(top, o2)
		if !ok1 || !ok2 || !ok3 || pTag != 0xa2 {
			rep.Error = "snmpv2c_missing_getresponse"
			return rep
		}
		vbs = parseSnmpVarBindsGo(pBody)
		if len(vbs) > 0 && (comm == "public" || comm == "private") {
			rep.DefaultCommunityExposed = true
		}
	} else {
		secLvl := strings.ToLower(strings.TrimSpace(req.SecurityLevel))
		if secLvl == "" {
			if req.PrivPassword != "" {
				secLvl = "authpriv"
			} else {
				secLvl = "authnopriv"
			}
		}
		rep.SecurityLevel = secLvl
		if secLvl != "noauthnopriv" && len(strings.TrimSpace(req.AuthPassword)) < 8 {
			rep.Error = "snmpv3_auth_password_too_short_rfc3414"
			return rep
		}
		if secLvl == "authpriv" && len(strings.TrimSpace(req.PrivPassword)) < 8 {
			rep.Error = "snmpv3_priv_password_too_short_rfc3414"
			return rep
		}

		// Step 1: USM AuthoritativeEngineID Discovery
		emptyScoped := berWrapGo(0x30, append([]byte{0x04, 0x00, 0x04, 0x00}, buildSnmpGetPduGo(2001, nil)...))
		discPkt, bErr := buildSnmpV3MessageGo(2001, 0x04, nil, 0, 0, "", nil, nil, emptyScoped)
		if bErr != nil {
			rep.Error = bErr.Error()
			return rep
		}
		_ = uConn.SetDeadline(time.Now().Add(tDur))
		if _, err := uConn.Write(discPkt); err != nil {
			rep.Error = err.Error()
			return rep
		}
		buf := make([]byte, 65535)
		n, err := uConn.Read(buf)
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		engID, boots, engTime, _, dErr := parseSnmpV3MessageGo(buf[:n], nil, nil)
		if dErr != nil || len(engID) == 0 {
			rep.Error = "snmpv3_engine_discovery_failed"
			return rep
		}
		engID = append([]byte(nil), engID...)
		rep.EngineIDHex = fmt.Sprintf("%x", engID)

		// Step 2: Localized USM SHA-256 + AES-128-CFB MIB Query
		authKul := snmpUsmKeySha256Go(req.AuthPassword, engID)
		defer wipeBytesGo(authKul[:])
		var privKul [32]byte
		usePriv := secLvl == "authpriv" && req.PrivPassword != ""
		if usePriv {
			privKul = snmpUsmKeySha256Go(req.PrivPassword, engID)
			defer wipeBytesGo(privKul[:])
		}

		var scopedInner []byte
		scopedInner = append(scopedInner, berWrapGo(0x04, engID)...)
		scopedInner = append(scopedInner, 0x04, 0x00)
		scopedInner = append(scopedInner, buildSnmpGetPduGo(2002, oids)...)
		scopedPlain := berWrapGo(0x30, scopedInner)

		flags := byte(0x05) // auth + reportable
		var privSalt []byte
		scopedWire := scopedPlain
		if usePriv {
			flags = 0x07 // priv + auth + reportable
			privSalt = make([]byte, 8)
			_, _ = io.ReadFull(rand.Reader, privSalt)
			var iv [16]byte
			binary.BigEndian.PutUint32(iv[0:4], uint32(boots))
			binary.BigEndian.PutUint32(iv[4:8], uint32(engTime))
			copy(iv[8:16], privSalt)
			blk, aErr := aes.NewCipher(privKul[:16])
			if aErr != nil {
				rep.Error = aErr.Error()
				return rep
			}
			enc := make([]byte, len(scopedPlain))
			cipher.NewCFBEncrypter(blk, iv[:]).XORKeyStream(enc, scopedPlain)
			scopedWire = berWrapGo(0x04, enc)
		}

		qPkt, qErr := buildSnmpV3MessageGo(2002, flags, engID, boots, engTime, req.Username, authKul[:], privSalt, scopedWire)
		if qErr != nil {
			rep.Error = qErr.Error()
			return rep
		}
		_ = uConn.SetDeadline(time.Now().Add(tDur))
		if _, err := uConn.Write(qPkt); err != nil {
			rep.Error = err.Error()
			return rep
		}
		n2, err2 := uConn.Read(buf)
		if err2 != nil {
			rep.Error = err2.Error()
			return rep
		}
		var privKeyArg []byte
		if usePriv {
			privKeyArg = privKul[:16]
		}
		respEngID, _, _, pduBody, vErr := parseSnmpV3MessageGo(buf[:n2], authKul[:], privKeyArg)
		if vErr != nil {
			rep.Error = vErr.Error()
			return rep
		}
		if !bytes.Equal(respEngID, engID) {
			rep.Error = "snmpv3_engine_id_mismatch"
			return rep
		}
		vbs = parseSnmpVarBindsGo(pduBody)
	}

	if len(vbs) == 0 {
		rep.Error = "snmp_empty_mib_response"
		return rep
	}
	rep.SysDescr = vbs["1.3.6.1.2.1.1.1.0"]
	rep.SysObjectID = vbs["1.3.6.1.2.1.1.2.0"]
	rep.SysName = vbs["1.3.6.1.2.1.1.5.0"]
	for k, v := range vbs {
		if strings.HasPrefix(k, "1.3.6.1.2.1.25.6.3.1.2.") && strings.TrimSpace(v) != "" {
			rep.InstalledPackages = append(rep.InstalledPackages, strings.TrimSpace(v))
		}
	}
	sdLow := strings.ToLower(rep.SysDescr)
	switch {
	case strings.Contains(sdLow, "cisco ios"):
		rep.VendorFamily = "iosxe"
	case strings.Contains(sdLow, "fortigate") || strings.Contains(sdLow, "fortios"):
		rep.VendorFamily = "fortios"
	case strings.Contains(sdLow, "palo alto") || strings.Contains(sdLow, "pan-os"):
		rep.VendorFamily = "panos"
	case strings.Contains(sdLow, "juniper") || strings.Contains(sdLow, "junos"):
		rep.VendorFamily = "junos"
	case strings.Contains(sdLow, "linux"):
		rep.VendorFamily = "linux"
	case strings.Contains(sdLow, "windows"):
		rep.VendorFamily = "windows"
	}
	rep.OK = true
	return rep
}

func CollectSnmpPostureFromBytesGo(raw []byte) (SnmpPostureCollectReportGo, error) {
	var req SnmpPostureCollectReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return SnmpPostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectSnmpPostureGo(req), nil
}

func CollectSnmpPostureFromFileGo(path string) (SnmpPostureCollectReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return SnmpPostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectSnmpPostureFromBytesGo(raw)
}
