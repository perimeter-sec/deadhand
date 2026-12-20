// DEADHAND Go Wire Self-Tests #57-#58: Pure-Go Kerberos v5 AES256-CTS SPNEGO (SMB2/WinRM/LDAP),
// Agentless SMB2 IPC$ \pipe\winreg DCE/RPC [MS-RRP] & PostgreSQL/MySQL/ESXi/Proxmox LSC (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
	"unicode/utf16"
)

func buildMockKrb5TicketGo(realm string, snameParts []string, serviceKey []byte, sessKey32 []byte) ([]byte, error) {
	// EncTicketPart [APPLICATION 3] (0x63) ::= SEQUENCE { flags [0], key [1] EncryptionKey, crealm [2], cname [3] }
	var keySeq []byte
	keySeq = append(keySeq, krb5CtxWrapGo(0, berEncodeIntGo(krb5EtypeAes256CtsHmacSha196))...)
	keySeq = append(keySeq, krb5CtxWrapGo(1, berWrapGo(0x04, sessKey32))...)

	var encPartBody []byte
	// Note: extractEncKdcRepSessionKeyGo inspects [0] EncryptionKey in EncKdcRepPart AND EncTicketPart
	encPartBody = append(encPartBody, krb5CtxWrapGo(0, berWrapGo(0x30, keySeq))...)
	encPartBody = append(encPartBody, krb5CtxWrapGo(1, krb5GenStringGo(realm))...)
	encPlain := krb5AppWrapGo(3, berWrapGo(0x30, encPartBody))

	cipherBytes, err := Krb5Aes256CtsEncryptGo(serviceKey, krb5KeyUsageKdcRepTicket, encPlain)
	if err != nil {
		return nil, err
	}
	var tktSeq []byte
	tktSeq = append(tktSeq, krb5CtxWrapGo(0, berEncodeIntGo(5))...)
	tktSeq = append(tktSeq, krb5CtxWrapGo(1, krb5GenStringGo(realm))...)
	tktSeq = append(tktSeq, krb5CtxWrapGo(2, buildKrb5PrincipalNameGo(2, snameParts))...)
	tktSeq = append(tktSeq, krb5CtxWrapGo(3, buildKrb5EncryptedDataGo(krb5EtypeAes256CtsHmacSha196, cipherBytes))...)
	return krb5AppWrapGo(1, berWrapGo(0x30, tktSeq)), nil
}

func buildMockKdcRepGo(
	appNum byte,
	encAppNum byte,
	realm string,
	clientParts []string,
	ticketRaw []byte,
	replyKey []byte,
	replyUsage uint32,
	sessKey32 []byte,
) ([]byte, error) {
	var keySeq []byte
	keySeq = append(keySeq, krb5CtxWrapGo(0, berEncodeIntGo(krb5EtypeAes256CtsHmacSha196))...)
	keySeq = append(keySeq, krb5CtxWrapGo(1, berWrapGo(0x04, sessKey32))...)

	var encBody []byte
	encBody = append(encBody, krb5CtxWrapGo(0, berWrapGo(0x30, keySeq))...)
	encBody = append(encBody, krb5CtxWrapGo(2, berEncodeIntGo(123456))...)
	encBody = append(encBody, krb5CtxWrapGo(4, krb5BitString32Go(0x40810000))...)
	encBody = append(encBody, krb5CtxWrapGo(7, krb5GenTimeGo(time.Now().UTC().Add(8*time.Hour)))...)
	encBody = append(encBody, krb5CtxWrapGo(9, krb5GenStringGo(realm))...)
	encPlain := berWrapGo(0x60|encAppNum, berWrapGo(0x30, encBody))

	encCipher, err := Krb5Aes256CtsEncryptGo(replyKey, replyUsage, encPlain)
	if err != nil {
		return nil, err
	}
	var repSeq []byte
	repSeq = append(repSeq, krb5CtxWrapGo(0, berEncodeIntGo(5))...)
	repSeq = append(repSeq, krb5CtxWrapGo(1, berEncodeIntGo(int(appNum)))...)
	repSeq = append(repSeq, krb5CtxWrapGo(3, krb5GenStringGo(realm))...)
	repSeq = append(repSeq, krb5CtxWrapGo(4, buildKrb5PrincipalNameGo(1, clientParts))...)
	repSeq = append(repSeq, krb5CtxWrapGo(5, ticketRaw)...)
	repSeq = append(repSeq, krb5CtxWrapGo(6, buildKrb5EncryptedDataGo(krb5EtypeAes256CtsHmacSha196, encCipher))...)
	return krb5AppWrapGo(appNum, berWrapGo(0x30, repSeq)), nil
}

func extractMockAsReqPaEncTsCipherGo(asReq []byte) ([]byte, bool) {
	_, appBody, _, okA := berDecodeTlvGo(asReq, 0)
	if !okA {
		return nil, false
	}
	_, seqBody, _, okS := berDecodeTlvGo(appBody, 0)
	if !okS {
		return nil, false
	}
	off := 0
	for off < len(seqBody) {
		t, v, nOff, okF := berDecodeTlvGo(seqBody, off)
		if !okF {
			break
		}
		off = nOff
		if t == 0xA3 { // padata [3] SEQUENCE OF PA-DATA
			_, paList, _, okL := berDecodeTlvGo(v, 0)
			if !okL {
				return nil, false
			}
			pOff := 0
			for pOff < len(paList) {
				pt, pv, npOff, okP := berDecodeTlvGo(paList, pOff)
				if !okP {
					break
				}
				pOff = npOff
				if pt == 0x30 {
					var paType int
					var paVal []byte
					fOff := 0
					for fOff < len(pv) {
						ft, fv, nfOff, okPF := berDecodeTlvGo(pv, fOff)
						if !okPF {
							break
						}
						fOff = nfOff
						if ft == 0xA1 {
							if it, iv, _, okI := berDecodeTlvGo(fv, 0); okI && it == 0x02 && len(iv) == 1 {
								paType = int(iv[0])
							}
						} else if ft == 0xA2 {
							if ot, ov, _, okO := berDecodeTlvGo(fv, 0); okO && ot == 0x04 {
								paVal = ov
							}
						}
					}
					if paType == 2 && len(paVal) > 0 {
						_, edBody, _, okE := berDecodeTlvGo(paVal, 0)
						if !okE {
							return nil, false
						}
						eOff := 0
						for eOff < len(edBody) {
							et, ev, neOff, okEF := berDecodeTlvGo(edBody, eOff)
							if !okEF {
								break
							}
							eOff = neOff
							if et == 0xA2 {
								if ot, ov, _, okO := berDecodeTlvGo(ev, 0); okO && ot == 0x04 {
									return ov, true
								}
							}
						}
					}
				}
			}
		}
	}
	return nil, false
}

func startEphemeralMockKdcGo(realm string, user string, password string, serviceKey [32]byte) (net.Listener, error) {
	// Non-default AD custom salt (simulating renamed AD account / service account where guessed salt would fail!)
	customSalt := []byte(strings.ToUpper(realm) + "host_renamed_ad_" + user)
	customIter := 4096
	userKey, err := Krb5StringToKeyAes256CustomSaltGo(password, customSalt, customIter)
	if err != nil {
		return nil, err
	}
	var krbtgtKey [32]byte
	_, _ = io.ReadFull(rand.Reader, krbtgtKey[:])
	var fixedTgtSessKey [32]byte
	_, _ = io.ReadFull(rand.Reader, fixedTgtSessKey[:])

	var s2kB [4]byte
	binary.BigEndian.PutUint32(s2kB[:], uint32(customIter))
	var etypeEntry []byte
	etypeEntry = append(etypeEntry, krb5CtxWrapGo(0, berEncodeIntGo(krb5EtypeAes256CtsHmacSha196))...)
	etypeEntry = append(etypeEntry, krb5CtxWrapGo(1, krb5GenStringGo(string(customSalt)))...)
	etypeEntry = append(etypeEntry, krb5CtxWrapGo(2, berWrapGo(0x04, s2kB[:]))...)
	etypeInfo2Val := berWrapGo(0x30, berWrapGo(0x30, etypeEntry))
	methodData := berWrapGo(0x30, buildKrb5PaDataGo(19, etypeInfo2Val)) // PA-ETYPE-INFO2 = 19

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				var lenB [4]byte
				if _, rErr := io.ReadFull(conn, lenB[:]); rErr != nil {
					return
				}
				n := int(binary.BigEndian.Uint32(lenB[:]) & 0x7fffffff)
				if n < 8 || n > 131072 {
					return
				}
				reqPdu := make([]byte, n)
				if _, rErr := io.ReadFull(conn, reqPdu); rErr != nil {
					return
				}
				var respPdu []byte
				switch reqPdu[0] {
				case 0x6A: // AS-REQ
					paCipher, okPa := extractMockAsReqPaEncTsCipherGo(reqPdu)
					if !okPa {
						// KDC_ERR_PREAUTH_REQUIRED (25) with e-data [12] containing PA-ETYPE-INFO2 custom AD salt
						var errBody []byte
						errBody = append(errBody, krb5CtxWrapGo(6, berEncodeIntGo(25))...)
						errBody = append(errBody, krb5CtxWrapGo(12, berWrapGo(0x04, methodData))...)
						respPdu = krb5AppWrapGo(30, berWrapGo(0x30, errBody))
						break
					}
					if _, decErr := Krb5Aes256CtsDecryptGo(userKey[:], krb5KeyUsageAsReqPaEncTs, paCipher); decErr != nil {
						// KDC_ERR_PREAUTH_FAILED (24)
						respPdu = krb5AppWrapGo(30, berWrapGo(0x30, krb5CtxWrapGo(6, berEncodeIntGo(24))))
						break
					}
					tgtRaw, _ := buildMockKrb5TicketGo(realm, []string{"krbtgt", realm}, krbtgtKey[:], fixedTgtSessKey[:])
					respPdu, _ = buildMockKdcRepGo(11, 25, realm, []string{user}, tgtRaw, userKey[:], krb5KeyUsageAsRepEncPart, fixedTgtSessKey[:])
				case 0x6C: // TGS-REQ
					var svcSessKey [32]byte
					_, _ = io.ReadFull(rand.Reader, svcSessKey[:])
					svcTkt, _ := buildMockKrb5TicketGo(realm, []string{"svc", "127.0.0.1"}, serviceKey[:], svcSessKey[:])
					respPdu, _ = buildMockKdcRepGo(13, 26, realm, []string{user}, svcTkt, fixedTgtSessKey[:], krb5KeyUsageTgsRepEncPart, svcSessKey[:])
				default:
					respPdu = krb5AppWrapGo(30, berWrapGo(0x30, krb5CtxWrapGo(6, berEncodeIntGo(60))))
				}
				out := make([]byte, 4+len(respPdu))
				binary.BigEndian.PutUint32(out[0:4], uint32(len(respPdu)))
				copy(out[4:], respPdu)
				_, _ = conn.Write(out)
			}(c)
		}
	}()
	return ln, nil
}

func runPureGoKerberosV5SpnegoWireCheckGo() (bool, string) {
	// 1. RFC 3961 Appendix A.1 n-fold("kerberos", 128) test vector
	nf := krb5NfoldGo([]byte("kerberos"), 128)
	if hex.EncodeToString(nf) != "6b65726265726f737b9b5b2b93132b93" {
		return false, "RFC 3961 128-bit n-fold('kerberos') mismatch: " + hex.EncodeToString(nf)
	}

	// 2. AES256-CTS-HMAC-SHA1-96 round-trip & tamper rejection across non-block-aligned payload
	var testKey [32]byte
	_, _ = io.ReadFull(rand.Reader, testKey[:])
	samplePlain := []byte("DEADHAND-KRB5-AES256-CTS-VERIFY-37B!!")
	ct, eEnc := Krb5Aes256CtsEncryptGo(testKey[:], 11, samplePlain)
	if eEnc != nil {
		return false, "AES256-CTS encrypt failed: " + eEnc.Error()
	}
	pt, eDec := Krb5Aes256CtsDecryptGo(testKey[:], 11, ct)
	if eDec != nil || !bytes.Equal(pt, samplePlain) {
		return false, "AES256-CTS decrypt round-trip mismatch"
	}
	ctTampered := append([]byte(nil), ct...)
	ctTampered[len(ctTampered)-1] ^= 0x55
	if _, tErr := Krb5Aes256CtsDecryptGo(testKey[:], 11, ctTampered); tErr == nil {
		return false, "AES256-CTS failed to reject tampered HMAC-SHA1-96 tag"
	}

	// 3. Ephemeral TCP KDC + WinRM Kerberos SPNEGO + LDAPv3 SASL GSS-SPNEGO
	var svcKey [32]byte
	_, _ = io.ReadFull(rand.Reader, svcKey[:])
	kdcLn, kErr := startEphemeralMockKdcGo("CORP.EXAMPLE.INTERNAL", "sec_auditor", "Krb5#Enterprise2026!", svcKey)
	if kErr != nil {
		return false, "mock KDC listen failed: " + kErr.Error()
	}
	defer kdcLn.Close()
	kdcAddr := kdcLn.Addr().String()

	winrmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(auth, "Negotiate ") {
			w.Header().Set("WWW-Authenticate", "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		spnegoTok, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[10:]))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, _, vErr := VerifyIncomingSpnegoKerberosApReqGo(spnegoTok, svcKey[:]); vErr != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = w.Write([]byte(
			`<Envelope><Body><Caption>Microsoft Windows Server 2022</Caption>` +
				`<Version>10.0.20348.2527</Version><HotFixID>KB5039227</HotFixID>` +
				`<Software name="Google Chrome" version="121.0.6167.85" publisher="Google LLC"/>` +
				`<Registry><SMB1>0</SMB1></Registry></Body></Envelope>`,
		))
	}))
	defer winrmSrv.Close()

	wHostPort := strings.TrimPrefix(winrmSrv.URL, "http://")
	repW := CollectWindowsPostureGo(WindowsPostureCollectReqGo{
		Target:       "winrm://" + wHostPort,
		Username:     "sec_auditor",
		Password:     "Krb5#Enterprise2026!",
		AuthMode:     "kerberos",
		Realm:        "CORP.EXAMPLE.INTERNAL",
		KdcHostPort:  kdcAddr,
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    4000,
	})
	if !repW.OK || repW.AuthProtocolUsed != "kerberos_v5_aes256" || len(repW.InstalledApps) != 1 || repW.InstalledApps[0].DisplayName != "Google Chrome" {
		return false, fmt.Sprintf("WinRM Kerberos SPNEGO failed: %+v", repW)
	}

	// Wrong password MUST fail closed (KRB-ERROR 24) without NTLM downgrade
	repWBad := CollectWindowsPostureGo(WindowsPostureCollectReqGo{
		Target:       "winrm://" + wHostPort,
		Username:     "sec_auditor",
		Password:     "WrongPass!",
		AuthMode:     "kerberos",
		Realm:        "CORP.EXAMPLE.INTERNAL",
		KdcHostPort:  kdcAddr,
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    3000,
	})
	if repWBad.OK {
		return false, "WinRM Kerberos accepted invalid preauth password"
	}

	// Dead proxy MUST fail closed on 88/tcp KDC connection
	repWDeadPx := CollectWindowsPostureGo(WindowsPostureCollectReqGo{
		Target:       "winrm://" + wHostPort,
		Username:     "sec_auditor",
		Password:     "Krb5#Enterprise2026!",
		AuthMode:     "kerberos",
		Realm:        "CORP.EXAMPLE.INTERNAL",
		KdcHostPort:  kdcAddr,
		ProxyURL:     "http://127.0.0.1:1",
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    1500,
	})
	if repWDeadPx.OK {
		return false, "WinRM Kerberos bypassed unreachable proxy"
	}

	// LDAPv3 SASL GSS-SPNEGO Kerberos bind verification
	ldapLn, lErr := net.Listen("tcp", "127.0.0.1:0")
	if lErr != nil {
		return false, lErr.Error()
	}
	defer ldapLn.Close()
	go func() {
		c, aErr := ldapLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		frame, rErr := readBerLdapMessageGo(c, 3*time.Second)
		if rErr != nil {
			return
		}
		// Verify SASL GSS-SPNEGO token inside BindRequest
		if _, _, vErr := VerifyIncomingSpnegoKerberosApReqGo(frame, svcKey[:]); vErr != nil {
			return
		}
		// BindResponse (0x61) resultCode=0
		bindOkBody := []byte{0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
		respMsg := berWrapGo(0x30, append(berEncodeIntGo(1), berWrapGo(0x61, bindOkBody)...))
		_, _ = c.Write(respMsg)
		// Drain RootDSE SearchRequest and return SearchResultDone (0x65) empty BaseDN
		if _, sErr := readBerLdapMessageGo(c, 2*time.Second); sErr == nil {
			doneMsg := berWrapGo(0x30, append(berEncodeIntGo(2), berWrapGo(0x65, bindOkBody)...))
			_, _ = c.Write(doneMsg)
		}
	}()

	repL := AuditLdapDirectoryPostureGo(&LdapPostureAuditReqGo{
		Target:       "ldap://" + ldapLn.Addr().String(),
		BindDN:       "sec_auditor@CORP.EXAMPLE.INTERNAL",
		BindPassword: "Krb5#Enterprise2026!",
		AuthMode:     "kerberos",
		Realm:        "CORP.EXAMPLE.INTERNAL",
		KdcHostPort:  kdcAddr,
		TimeoutMs:    4000,
	})
	if !repL.OK || !repL.BindSucceeded || repL.AuthProtocolUsed != "kerberos_v5_sasl_spnego" {
		return false, fmt.Sprintf("LDAP SASL GSS-SPNEGO Kerberos bind failed: %+v", repL)
	}
	return true, "RFC3961_Nfold+AES256_CTS_HMAC_SHA1_96+KDC_AS_TGS+WinRM_SPNEGO+LDAP_SASL_KRB5+ProxyFailClosed OK"
}

func encodeWinregQueryRespGo(valType uint32, rawBytes []byte) []byte {
	var b bytes.Buffer
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0x00020004)
	binary.LittleEndian.PutUint32(hdr[4:8], valType)
	binary.LittleEndian.PutUint32(hdr[8:12], 0x00020008)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(rawBytes)))
	binary.LittleEndian.PutUint32(hdr[16:20], 0)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(rawBytes)))
	b.Write(hdr[:])
	b.Write(rawBytes)
	ndrPad4Go(&b)
	// lpcbData + lpcbLen + ErrorCode(0)
	var tail [20]byte
	binary.LittleEndian.PutUint32(tail[0:4], 0x0002000C)
	binary.LittleEndian.PutUint32(tail[4:8], uint32(len(rawBytes)))
	binary.LittleEndian.PutUint32(tail[8:12], 0x00020010)
	binary.LittleEndian.PutUint32(tail[12:16], uint32(len(rawBytes)))
	binary.LittleEndian.PutUint32(tail[16:20], 0)
	b.Write(tail[:])
	return b.Bytes()
}

func encodeWinregRegSzRespGo(s string) []byte {
	u16 := append(utf16.Encode([]rune(s)), 0)
	raw := make([]byte, len(u16)*2)
	for i, ch := range u16 {
		binary.LittleEndian.PutUint16(raw[i*2:i*2+2], ch)
	}
	return encodeWinregQueryRespGo(1, raw)
}

func encodeWinregDwordRespGo(v uint32) []byte {
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], v)
	return encodeWinregQueryRespGo(4, raw[:])
}

func runSmb2WinregDcerpcAndDbHypervisorLscCheckGo() (bool, string) {
	// 1. Authenticated SMB2 (Kerberos v5 + SigningRequired) IPC$ \pipe\winreg DCE/RPC [MS-RRP]
	var svcKey [32]byte
	_, _ = io.ReadFull(rand.Reader, svcKey[:])
	kdcLn, kErr := startEphemeralMockKdcGo("CORP.EXAMPLE.INTERNAL", "winreg_auditor", "Smb2#Winreg2026!", svcKey)
	if kErr != nil {
		return false, kErr.Error()
	}
	defer kdcLn.Close()

	smbLn, sErr := net.Listen("tcp", "127.0.0.1:0")
	if sErr != nil {
		return false, sErr.Error()
	}
	defer smbLn.Close()

	go func() {
		conn, aErr := smbLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var signKey [16]byte
		hasSign := false
		keyHandles := map[uint32]string{1: "HKLM"}
		nextH := uint32(2)

		for step := 0; step < 64; step++ {
			pkt, _, rErr := readSmb2PacketGo(br, conn, 4*time.Second)
			if rErr != nil || len(pkt) < 64 {
				return
			}
			cmd := binary.LittleEndian.Uint16(pkt[12:14])
			msgID := binary.LittleEndian.Uint64(pkt[24:32])
			treeID := binary.LittleEndian.Uint32(pkt[36:40])
			sessID := binary.LittleEndian.Uint64(pkt[40:48])

			if hasSign && cmd != 0x0000 && cmd != 0x0001 {
				gotSig := append([]byte(nil), pkt[48:64]...)
				zeroed := append([]byte(nil), pkt...)
				for z := 48; z < 64; z++ {
					zeroed[z] = 0
				}
				mac := hmac.New(sha256.New, signKey[:])
				_, _ = mac.Write(zeroed)
				if subtle.ConstantTimeCompare(gotSig, mac.Sum(nil)[:16]) != 1 {
					return
				}
			}

			writeReply := func(status uint32, tID uint32, sID uint64, body []byte) {
				var sk []byte
				if hasSign && cmd != 0x0000 && cmd != 0x0001 {
					sk = signKey[:]
				}
				raw := buildSmb2HeaderGo(cmd, msgID, tID, sID, nil, body)
				binary.LittleEndian.PutUint32(raw[4+8:4+12], status)
				if len(sk) == 16 {
					binary.LittleEndian.PutUint32(raw[4+16:4+20], 0x00000008)
					mac := hmac.New(sha256.New, sk)
					_, _ = mac.Write(raw[4:])
					copy(raw[4+48:4+64], mac.Sum(nil)[:16])
				}
				_, _ = conn.Write(raw)
			}

			switch cmd {
			case 0x0000: // NEGOTIATE -> SigningRequired=true (0x0003)
				var neg [65]byte
				binary.LittleEndian.PutUint16(neg[0:2], 65)
				binary.LittleEndian.PutUint16(neg[2:4], 0x0003)
				binary.LittleEndian.PutUint16(neg[4:6], 0x0210)
				writeReply(0, 0, 0, neg[:])
			case 0x0001: // SESSION_SETUP (1-round Kerberos SPNEGO)
				sk, _, vErr := VerifyIncomingSpnegoKerberosApReqGo(pkt[64:], svcKey[:])
				if vErr != nil {
					writeReply(0xc000006d, 0, 0, make([]byte, 9))
					return
				}
				signKey = sk
				hasSign = true
				var ss [9]byte
				binary.LittleEndian.PutUint16(ss[0:2], 9)
				writeReply(0, 0, 0x77889900, ss[:])
			case 0x0003: // TREE_CONNECT IPC$
				var tc [16]byte
				binary.LittleEndian.PutUint16(tc[0:2], 16)
				tc[2] = 0x02 // SMB2_SHARE_TYPE_PIPE
				writeReply(0, 0x55, sessID, tc[:])
			case 0x0005: // CREATE winreg
				var cr [89]byte
				binary.LittleEndian.PutUint16(cr[0:2], 89)
				copy(cr[64:80], []byte("WINREGPIPEHANDLE"))
				writeReply(0, treeID, sessID, cr[:])
			case 0x0006, 0x0004: // CLOSE / TREE_DISCONNECT
				var cl [60]byte
				binary.LittleEndian.PutUint16(cl[0:2], 60)
				writeReply(0, treeID, sessID, cl[:])
			case 0x000B: // IOCTL FSCTL_PIPE_TRANSCEIVE
				inOff := int(binary.LittleEndian.Uint32(pkt[64+24 : 64+28]))
				inLen := int(binary.LittleEndian.Uint32(pkt[64+28 : 64+32]))
				if inOff < 64 || inOff+inLen > len(pkt) || inLen < 24 {
					return
				}
				pdu := pkt[inOff : inOff+inLen]
				callID := binary.LittleEndian.Uint32(pdu[12:16])
				var rpcOut []byte
				if pdu[2] == dcerpcPktBind {
					rpcOut = make([]byte, 68)
					rpcOut[0], rpcOut[1], rpcOut[2], rpcOut[3] = 5, 0, dcerpcPktBindAck, 0x03
					binary.LittleEndian.PutUint32(rpcOut[4:8], 0x10)
					binary.LittleEndian.PutUint16(rpcOut[8:10], 68)
					binary.LittleEndian.PutUint32(rpcOut[12:16], callID)
				} else {
					opnum := binary.LittleEndian.Uint16(pdu[22:24])
					stubIn := pdu[24:]
					var stubOut []byte
					switch opnum {
					case winregOpOpenHklm:
						var hOut [24]byte
						binary.LittleEndian.PutUint32(hOut[0:4], 1)
						stubOut = hOut[:]
					case winregOpOpenKey:
						// Decode requested subkey UTF16 string from stubIn[20:] (8B hdr + 12B arrHdr -> ActualCount at [36:40], chars at [40:])
						subTxt := ""
						if len(stubIn) >= 40 {
							cnt := int(binary.LittleEndian.Uint32(stubIn[36:40]))
							if cnt > 0 && 40+cnt*2 <= len(stubIn) {
								subTxt = decodeUtf16LeCleanGo(stubIn[40 : 40+cnt*2])
							}
						}
						parentID := binary.LittleEndian.Uint32(stubIn[0:4])
						fullK := keyHandles[parentID] + `\` + subTxt
						var hOut [24]byte
						if strings.Contains(fullK, `WOW6432Node`) || strings.Contains(fullK, `ExchangeServer`) || strings.Contains(fullK, `Web Server Extensions`) {
							binary.LittleEndian.PutUint32(hOut[20:24], 2) // ERROR_FILE_NOT_FOUND
						} else {
							id := nextH
							nextH++
							keyHandles[id] = fullK
							binary.LittleEndian.PutUint32(hOut[0:4], id)
						}
						stubOut = hOut[:]
					case winregOpEnumKey:
						pID := binary.LittleEndian.Uint32(stubIn[0:4])
						idx := binary.LittleEndian.Uint32(stubIn[20:24])
						if strings.HasSuffix(keyHandles[pID], `\Uninstall`) && idx == 0 {
							u16 := append(utf16.Encode([]rune("7-Zip")), 0)
							var b bytes.Buffer
							var hdr [20]byte
							binary.LittleEndian.PutUint16(hdr[0:2], uint16(len(u16)*2))
							binary.LittleEndian.PutUint16(hdr[2:4], 512)
							binary.LittleEndian.PutUint32(hdr[4:8], 0x00020004)
							binary.LittleEndian.PutUint32(hdr[8:12], 256)
							binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(u16)))
							b.Write(hdr[:])
							for _, ch := range u16 {
								var cb [2]byte
								binary.LittleEndian.PutUint16(cb[:], ch)
								b.Write(cb[:])
							}
							ndrPad4Go(&b)
							b.Write([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) // lpClass NULL + lpft NULL + Ret=0
							stubOut = b.Bytes()
						} else {
							var eOut [12]byte
							binary.LittleEndian.PutUint32(eOut[8:12], 259) // ERROR_NO_MORE_ITEMS
							stubOut = eOut[:]
						}
					case winregOpQueryValue:
						pID := binary.LittleEndian.Uint32(stubIn[0:4])
						vName := ""
						if len(stubIn) >= 40 {
							cnt := int(binary.LittleEndian.Uint32(stubIn[36:40]))
							if cnt > 0 && 40+cnt*2 <= len(stubIn) {
								vName = decodeUtf16LeCleanGo(stubIn[40 : 40+cnt*2])
							}
						}
						kPath := keyHandles[pID]
						switch {
						case strings.HasSuffix(kPath, `\CurrentVersion`) && strings.Contains(kPath, `Windows NT`):
							switch vName {
							case "ProductName":
								stubOut = encodeWinregRegSzRespGo("Windows Server 2022 Datacenter")
							case "CurrentBuildNumber":
								stubOut = encodeWinregRegSzRespGo("20348")
							case "UBR":
								stubOut = encodeWinregDwordRespGo(2402)
							}
						case strings.HasSuffix(kPath, `\Parameters`) && vName == "SMB1":
							stubOut = encodeWinregDwordRespGo(0)
						case strings.HasSuffix(kPath, `\7-Zip`):
							switch vName {
							case "DisplayName":
								stubOut = encodeWinregRegSzRespGo("7-Zip 22.01 (x64)")
							case "DisplayVersion":
								stubOut = encodeWinregRegSzRespGo("22.01")
							case "Publisher":
								stubOut = encodeWinregRegSzRespGo("Igor Pavlov")
							}
						case strings.Contains(kPath, `MSSQLServer`) && vName == "CurrentVersion":
							stubOut = encodeWinregRegSzRespGo("15.0.4153.1")
						}
						if len(stubOut) == 0 {
							var nf [12]byte
							binary.LittleEndian.PutUint32(nf[8:12], 2)
							stubOut = nf[:]
						}
					case winregOpCloseKey:
						var cOut [24]byte
						stubOut = cOut[:]
					}
					rpcOut = make([]byte, 24+len(stubOut))
					rpcOut[0], rpcOut[1], rpcOut[2], rpcOut[3] = 5, 0, dcerpcPktResponse, 0x03
					binary.LittleEndian.PutUint32(rpcOut[4:8], 0x10)
					binary.LittleEndian.PutUint16(rpcOut[8:10], uint16(len(rpcOut)))
					binary.LittleEndian.PutUint32(rpcOut[12:16], callID)
					binary.LittleEndian.PutUint32(rpcOut[16:20], uint32(len(stubOut)))
					copy(rpcOut[24:], stubOut)
				}
				ioctlResp := make([]byte, 48+len(rpcOut))
				binary.LittleEndian.PutUint16(ioctlResp[0:2], 49)
				binary.LittleEndian.PutUint32(ioctlResp[4:8], smb2IoctlPipeTransc)
				binary.LittleEndian.PutUint32(ioctlResp[28:32], 64+48)
				binary.LittleEndian.PutUint32(ioctlResp[32:36], uint32(len(rpcOut)))
				copy(ioctlResp[48:], rpcOut)
				writeReply(0, treeID, sessID, ioctlResp)
			}
		}
	}()

	repSmb := CollectSmb2PostureGo(Smb2PostureCollectReqGo{
		Target:        "smb://" + smbLn.Addr().String(),
		Username:      "winreg_auditor",
		Password:      "Smb2#Winreg2026!",
		AuthMode:      "kerberos",
		Realm:         "CORP.EXAMPLE.INTERNAL",
		KdcHostPort:   kdcLn.Addr().String(),
		InspectPath:   "winreg",
		CollectWinreg: true,
		InScopeHosts:  []string{"127.0.0.1"},
		TimeoutMs:     4000,
	})
	if !repSmb.OK || repSmb.AuthProtocolUsed != "kerberos_v5_aes256" || repSmb.BuildMajor != 20348 || len(repSmb.InstalledApps) != 2 {
		return false, fmt.Sprintf("SMB2 Kerberos+Signed Winreg DCE/RPC failed: %+v", repSmb)
	}

	// 2. PostgreSQL v3 SCRAM-SHA-256 Read-Only LSC
	pgLn, pErr := net.Listen("tcp", "127.0.0.1:0")
	if pErr != nil {
		return false, pErr.Error()
	}
	defer pgLn.Close()
	go func() {
		c, aErr := pgLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		// Read StartupMessage (len u32 + body)
		var lHdr [4]byte
		if _, err := io.ReadFull(br, lHdr[:]); err != nil {
			return
		}
		sLen := int(binary.BigEndian.Uint32(lHdr[:]))
		if sLen < 8 || sLen > 8192 {
			return
		}
		_, _ = io.ReadFull(br, make([]byte, sLen-4))
		// Request SCRAM-SHA-256 (AuthenticationSASL = 10)
		var saslReq bytes.Buffer
		saslReq.Write([]byte{0, 0, 0, 10})
		saslReq.WriteString("SCRAM-SHA-256\x00\x00")
		_ = writePgMsgGo(c, 'R', saslReq.Bytes())

		mt1, mb1, e1 := readPgMsgGo(br, c, 3*time.Second)
		if e1 != nil || mt1 != 'p' {
			return
		}
		idxN := bytes.Index(mb1, []byte("n=,r="))
		if idxN < 0 {
			return
		}
		cFirstBare := string(mb1[idxN:])
		cNonce := strings.TrimPrefix(cFirstBare, "n=,r=")
		salt := []byte("deadhandscrm16B!")
		srvFirst := fmt.Sprintf("r=%sSRVNONCE,s=%s,i=4096", cNonce, base64.StdEncoding.EncodeToString(salt))
		var sfBuf bytes.Buffer
		sfBuf.Write([]byte{0, 0, 0, 11})
		sfBuf.WriteString(srvFirst)
		_ = writePgMsgGo(c, 'R', sfBuf.Bytes())

		mt2, mb2, e2 := readPgMsgGo(br, c, 3*time.Second)
		if e2 != nil || mt2 != 'p' {
			return
		}
		cFinal := string(mb2)
		pIdx := strings.Index(cFinal, ",p=")
		if pIdx < 0 {
			return
		}
		authMsg := cFirstBare + "," + srvFirst + "," + cFinal[:pIdx]
		saltedPw := pbkdf2HmacSha256Go([]byte("Pg#Scram2026!"), salt, 4096, 32)
		macSk := hmac.New(sha256.New, saltedPw)
		_, _ = macSk.Write([]byte("Server Key"))
		srvKey := macSk.Sum(nil)
		macSv := hmac.New(sha256.New, srvKey)
		_, _ = macSv.Write([]byte(authMsg))
		var finBuf bytes.Buffer
		finBuf.Write([]byte{0, 0, 0, 12})
		finBuf.WriteString("v=" + base64.StdEncoding.EncodeToString(macSv.Sum(nil)))
		_ = writePgMsgGo(c, 'R', finBuf.Bytes())
		_ = writePgMsgGo(c, 'R', []byte{0, 0, 0, 0})
		_ = writePgMsgGo(c, 'S', []byte("server_version\x0015.3 (Debian 15.3-1)\x00"))
		_ = writePgMsgGo(c, 'Z', []byte{'I'})

		// Read SELECT pg_settings query
		if qT, _, qE := readPgMsgGo(br, c, 2*time.Second); qE == nil && qT == 'Q' {
			sendRow := func(k, v string) {
				var rb bytes.Buffer
				rb.Write([]byte{0, 2})
				var l1, l2 [4]byte
				binary.BigEndian.PutUint32(l1[:], uint32(len(k)))
				rb.Write(l1[:])
				rb.WriteString(k)
				binary.BigEndian.PutUint32(l2[:], uint32(len(v)))
				rb.Write(l2[:])
				rb.WriteString(v)
				_ = writePgMsgGo(c, 'D', rb.Bytes())
			}
			sendRow("ssl", "off")
			sendRow("password_encryption", "scram-sha-256")
			_ = writePgMsgGo(c, 'Z', []byte{'I'})
		}
	}()

	repPg := CollectDbHypervisorLscGo(DbHypervisorLscReqGo{
		Target:       "postgres://" + pgLn.Addr().String(),
		Username:     "auditor",
		Password:     "Pg#Scram2026!",
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    3000,
	})
	if !repPg.OK || repPg.Version != "15.3" || len(repPg.CisFindings) != 1 || repPg.CisFindings[0].RuleID != "CIS-PGSQL-SSL-OFF" {
		return false, fmt.Sprintf("PostgreSQL SCRAM-SHA-256 LSC failed: %+v", repPg)
	}

	// 3. MySQL v10 Wire LSC
	myLn, mErr := net.Listen("tcp", "127.0.0.1:0")
	if mErr != nil {
		return false, mErr.Error()
	}
	defer myLn.Close()
	go func() {
		c, aErr := myLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		scram := []byte("12345678901234567890")
		var greet bytes.Buffer
		greet.WriteByte(0x0a)
		greet.WriteString("8.0.33-mysql\x00")
		greet.Write([]byte{1, 0, 0, 0})
		greet.Write(scram[:8])
		greet.WriteByte(0)
		greet.Write([]byte{0xff, 0xf7, 0x21, 0x02, 0x00, 0x0f, 0x80, 0x15})
		greet.Write(make([]byte, 10))
		greet.Write(scram[8:20])
		greet.WriteByte(0)
		greet.WriteString("mysql_native_password\x00")
		_ = writeMysqlPktGo(c, 0, greet.Bytes())
		_, hs, e1 := readMysqlPktGo(br, c, 2*time.Second)
		if e1 != nil {
			return
		}
		expTok := mysqlNativePasswordTokenGo("My#Audit2026!", scram)
		if !bytes.Contains(hs, expTok) || sha1.Size != 20 {
			_ = writeMysqlPktGo(c, 2, []byte{0xff, 0x15, 0x04})
			return
		}
		_ = writeMysqlPktGo(c, 2, []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00})
		if _, qp, e2 := readMysqlPktGo(br, c, 2*time.Second); e2 == nil && len(qp) > 0 && qp[0] == 0x03 {
			_ = writeMysqlPktGo(c, 1, []byte{3})
			for k := 0; k < 4; k++ {
				_ = writeMysqlPktGo(c, byte(2+k), []byte{0xfe, 0, 0, 2, 0})
			}
			var row bytes.Buffer
			for _, cell := range []string{"8.0.33", "ON", "YES"} {
				row.WriteByte(byte(len(cell)))
				row.WriteString(cell)
			}
			_ = writeMysqlPktGo(c, 6, row.Bytes())
		}
	}()

	repMy := CollectDbHypervisorLscGo(DbHypervisorLscReqGo{
		Target:       "mysql://" + myLn.Addr().String(),
		Username:     "auditor",
		Password:     "My#Audit2026!",
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    3000,
	})
	if !repMy.OK || repMy.Version != "8.0.33" || len(repMy.CisFindings) != 1 || repMy.CisFindings[0].RuleID != "CIS-MYSQL-LOCAL-INFILE" {
		return false, fmt.Sprintf("MySQL v10 LSC failed: %+v", repMy)
	}

	// 4. VMware ESXi vim25 SOAP & Proxmox VE Hypervisor LSC
	hvSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api2/json/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"version":"8.1.3","release":"8.1","repoid":"b46aac3b"}}`))
			return
		}
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		_, _ = w.Write([]byte(
			`<soapenv:Envelope><soapenv:Body><RetrieveServiceContentResponse><returnval><about>` +
				`<fullName>VMware ESXi 7.0.3 build-21424296</fullName><version>7.0.3</version>` +
				`<build>21424296</build><apiType>HostAgent</apiType>` +
				`</about></returnval></RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>`,
		))
	}))
	defer hvSrv.Close()
	hvAddr := strings.TrimPrefix(hvSrv.URL, "https://")

	repEsxi := CollectDbHypervisorLscGo(DbHypervisorLscReqGo{
		Target: "esxi://" + hvAddr, InScopeHosts: []string{"127.0.0.1"}, TimeoutMs: 3000,
	})
	repPve := CollectDbHypervisorLscGo(DbHypervisorLscReqGo{
		Target: "proxmox://" + hvAddr, ApiToken: "auditor@pam!ro=secret", InScopeHosts: []string{"127.0.0.1"}, TimeoutMs: 3000,
	})
	if !repEsxi.OK || repEsxi.Build != "21424296" || !repPve.OK || repPve.Version != "8.1.3" {
		return false, fmt.Sprintf("Hypervisor LSC failed esxi=%+v pve=%+v", repEsxi, repPve)
	}

	// 5. PostgreSQL v3 SSLRequest (80877103) -> TLS 1.3 Upgrade + Fail-Closed 'N' Refusal Check
	pgTlsLn, ptErr := net.Listen("tcp", "127.0.0.1:0")
	if ptErr != nil {
		return false, ptErr.Error()
	}
	defer pgTlsLn.Close()
	srvTlsCfg := hvSrv.TLS.Clone()
	go func() {
		// Connection 1: Accept SSLRequest -> 'S' -> TLS handshake -> Cleartext/AuthOk -> pg_settings
		if c1, e1 := pgTlsLn.Accept(); e1 == nil {
			func() {
				defer c1.Close()
				_ = c1.SetDeadline(time.Now().Add(4 * time.Second))
				var sslHdr [8]byte
				if _, err := io.ReadFull(c1, sslHdr[:]); err != nil || binary.BigEndian.Uint32(sslHdr[4:8]) != 80877103 {
					return
				}
				_, _ = c1.Write([]byte{'S'})
				tc := tls.Server(c1, srvTlsCfg)
				if tc.Handshake() != nil {
					return
				}
				brT := bufio.NewReader(tc)
				var stLenB [4]byte
				if _, err := io.ReadFull(brT, stLenB[:]); err != nil {
					return
				}
				stLen := int(binary.BigEndian.Uint32(stLenB[:]))
				if stLen >= 8 && stLen <= 8192 {
					_, _ = io.ReadFull(brT, make([]byte, stLen-4))
				}
				_ = writePgMsgGo(tc, 'R', []byte{0, 0, 0, 0})
				_ = writePgMsgGo(tc, 'S', []byte("server_version\x0016.4\x00"))
				_ = writePgMsgGo(tc, 'Z', []byte{'I'})
				if qT, _, qE := readPgMsgGo(brT, tc, 2*time.Second); qE == nil && qT == 'Q' {
					_ = writePgMsgGo(tc, 'Z', []byte{'I'})
				}
			}()
		}
		// Connection 2: Refuse SSLRequest with 'N' -> client must fail-closed on postgres+tls://
		if c2, e2 := pgTlsLn.Accept(); e2 == nil {
			defer c2.Close()
			_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
			var sslHdr [8]byte
			_, _ = io.ReadFull(c2, sslHdr[:])
			_, _ = c2.Write([]byte{'N'})
		}
	}()
	repPgTls := CollectDbHypervisorLscGo(DbHypervisorLscReqGo{
		Target: "postgres+tls://" + pgTlsLn.Addr().String(), Username: "auditor",
		InScopeHosts: []string{"127.0.0.1"}, TimeoutMs: 3000,
	})
	if !repPgTls.OK || repPgTls.Version != "16.4" || repPgTls.Settings["wire_tls"] != "true" {
		return false, fmt.Sprintf("PostgreSQL SSLRequest TLS upgrade LSC failed: %+v", repPgTls)
	}
	repPgRefused := CollectDbHypervisorLscGo(DbHypervisorLscReqGo{
		Target: "postgres+tls://" + pgTlsLn.Addr().String(), Username: "auditor",
		InScopeHosts: []string{"127.0.0.1"}, TimeoutMs: 3000,
	})
	if repPgRefused.OK || repPgRefused.Error != "pg_lsc_server_refused_tls" {
		return false, fmt.Sprintf("PostgreSQL TLS refusal failed to fail-closed: %+v", repPgRefused)
	}
	return true, "SMB2_KRB5_PA_ETYPE_INFO2_Winreg_DCERPC+PGSQL_TLS_SCRAM_SHA256+MySQL_v10+VMware_vim25+Proxmox_VE OK"
}
