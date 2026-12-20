// DEADHAND Go Wire Self-Tests #45-#47: Pure-Go SSHv2, WinRM/SMB2 NTLMv2 SPNEGO, SNMPv3 USM & AES-256-GCM Vault
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
)

func verifyIncomingNtlmType3Go(rawTok []byte, expectedDom, expectedUser, expectedPass string, srvChal [8]byte) ([16]byte, bool) {
	var zeroKey [16]byte
	idx := bytes.Index(rawTok, []byte("NTLMSSP\x00\x03\x00\x00\x00"))
	if idx < 0 {
		return zeroKey, false
	}
	msg := rawTok[idx:]
	if len(msg) < 64 {
		return zeroKey, false
	}
	ntLen := int(binary.LittleEndian.Uint16(msg[20:22]))
	ntOff := int(binary.LittleEndian.Uint32(msg[24:28]))
	if ntLen < 32 || ntOff < 64 || ntOff+ntLen > len(msg) {
		return zeroKey, false
	}
	ntResp := msg[ntOff : ntOff+ntLen]
	gotProof := ntResp[:16]
	clientBlob := ntResp[16:]

	respKey := ntowfV2CredGo(expectedDom, expectedUser, expectedPass)
	defer wipeBytesGo(respKey[:])
	mac := hmac.New(md5.New, respKey[:])
	mac.Write(srvChal[:])
	mac.Write(clientBlob)
	expProof := mac.Sum(nil)
	if subtle.ConstantTimeCompare(gotProof, expProof) != 1 {
		return zeroKey, false
	}
	macS := hmac.New(md5.New, respKey[:])
	macS.Write(gotProof)
	var sessKey [16]byte
	copy(sessKey[:], macS.Sum(nil))
	return sessKey, true
}

func buildMockNtlmType2TokenGo(srvChal [8]byte, spnego bool) []byte {
	var ti bytes.Buffer
	// MsvAvNbDomainName (2) = "CORP"
	domB := utf16LeCredGo("CORP")
	var avHdr [4]byte
	binary.LittleEndian.PutUint16(avHdr[0:2], 2)
	binary.LittleEndian.PutUint16(avHdr[2:4], uint16(len(domB)))
	ti.Write(avHdr[:])
	ti.Write(domB)
	// MsvAvTimestamp (7)
	binary.LittleEndian.PutUint16(avHdr[0:2], 7)
	binary.LittleEndian.PutUint16(avHdr[2:4], 8)
	ti.Write(avHdr[:])
	var tsB [8]byte
	binary.LittleEndian.PutUint64(tsB[:], 133784352000000000)
	ti.Write(tsB[:])
	// MsvAvEOL (0)
	ti.Write([]byte{0, 0, 0, 0})
	tiBytes := ti.Bytes()

	msg := make([]byte, 56+len(tiBytes))
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 2)
	binary.LittleEndian.PutUint32(msg[20:24], 0xe2888295)
	copy(msg[24:32], srvChal[:])
	binary.LittleEndian.PutUint16(msg[40:42], uint16(len(tiBytes)))
	binary.LittleEndian.PutUint16(msg[42:44], uint16(len(tiBytes)))
	binary.LittleEndian.PutUint32(msg[44:48], 56)
	copy(msg[56:], tiBytes)
	if !spnego {
		return msg
	}
	respTok := berWrapGo(0xa2, berWrapGo(0x04, msg))
	return berWrapGo(0xa1, berWrapGo(0x30, respTok))
}

func runPureGoSshv2X25519Ed25519CheckGo() (bool, string) {
	hostPub, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err.Error()
	}
	cliPub, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err.Error()
	}
	var ksBuf bytes.Buffer
	sshPutStringGo(&ksBuf, "ssh-ed25519")
	sshPutBytesGo(&ksBuf, hostPub)
	ksBlob := ksBuf.Bytes()
	fpSum := sha256.Sum256(ksBlob)
	expectedFp := "SHA256:" + base64.RawStdEncoding.EncodeToString(fpSum[:])

	ln, lErr := net.Listen("tcp", "127.0.0.1:0")
	if lErr != nil {
		return false, lErr.Error()
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				br := bufio.NewReader(conn)
				cBannerLn, bErr := br.ReadString('\n')
				if bErr != nil {
					return
				}
				cBanner := strings.TrimRight(cBannerLn, "\r\n")
				const sBanner = "SSH-2.0-OpenSSH_9.6p1"
				_, _ = conn.Write([]byte(sBanner + "\r\n"))

				tr := &sshTransportConnGo{conn: conn, blockSz: 8, deadline: 4 * time.Second}
				icPkt, e1 := tr.readPacket(br)
				if e1 != nil || len(icPkt) < 17 || icPkt[0] != sshMsgKexInit {
					return
				}
				var isBuf bytes.Buffer
				isBuf.WriteByte(sshMsgKexInit)
				var ck [16]byte
				_, _ = io.ReadFull(rand.Reader, ck[:])
				isBuf.Write(ck[:])
				sshPutStringGo(&isBuf, "curve25519-sha256")
				sshPutStringGo(&isBuf, "ssh-ed25519")
				sshPutStringGo(&isBuf, "aes128-ctr")
				sshPutStringGo(&isBuf, "aes128-ctr")
				sshPutStringGo(&isBuf, "hmac-sha2-256")
				sshPutStringGo(&isBuf, "hmac-sha2-256")
				sshPutStringGo(&isBuf, "none")
				sshPutStringGo(&isBuf, "none")
				sshPutStringGo(&isBuf, "")
				sshPutStringGo(&isBuf, "")
				isBuf.WriteByte(0)
				isBuf.Write([]byte{0, 0, 0, 0})
				isPkt := isBuf.Bytes()
				if tr.writePacket(isPkt) != nil {
					return
				}

				ecdhInit, e2 := tr.readPacket(br)
				if e2 != nil || len(ecdhInit) < 5 || ecdhInit[0] != sshMsgEcdhInit {
					return
				}
				qc, _, okQ := sshReadBytesGo(ecdhInit, 1)
				if !okQ || len(qc) != 32 {
					return
				}
				curve := ecdh.X25519()
				sEph, _ := curve.GenerateKey(rand.Reader)
				qs := sEph.PublicKey().Bytes()
				cPubKey, e3 := curve.NewPublicKey(qc)
				if e3 != nil {
					return
				}
				shared, e4 := sEph.ECDH(cPubKey)
				if e4 != nil {
					return
				}
				var kMp bytes.Buffer
				sshPutMpintGo(&kMp, shared)
				kMpBytes := kMp.Bytes()

				var hBuf bytes.Buffer
				sshPutStringGo(&hBuf, cBanner)
				sshPutStringGo(&hBuf, sBanner)
				sshPutBytesGo(&hBuf, icPkt)
				sshPutBytesGo(&hBuf, isPkt)
				sshPutBytesGo(&hBuf, ksBlob)
				sshPutBytesGo(&hBuf, qc)
				sshPutBytesGo(&hBuf, qs)
				hBuf.Write(kMpBytes)
				hSum := sha256.Sum256(hBuf.Bytes())
				sessID := hSum[:]

				sigRaw := ed25519.Sign(hostPriv, sessID)
				var sigBlob bytes.Buffer
				sshPutStringGo(&sigBlob, "ssh-ed25519")
				sshPutBytesGo(&sigBlob, sigRaw)

				var repBuf bytes.Buffer
				repBuf.WriteByte(sshMsgEcdhReply)
				sshPutBytesGo(&repBuf, ksBlob)
				sshPutBytesGo(&repBuf, qs)
				sshPutBytesGo(&repBuf, sigBlob.Bytes())
				if tr.writePacket(repBuf.Bytes()) != nil {
					return
				}
				if tr.writePacket([]byte{sshMsgNewKeys}) != nil {
					return
				}
				nk, e5 := tr.readPacket(br)
				if e5 != nil || len(nk) == 0 || nk[0] != sshMsgNewKeys {
					return
				}

				ivC2S := deriveSshKeyGo(kMpBytes, sessID, 'A', sessID, 16)
				ivS2C := deriveSshKeyGo(kMpBytes, sessID, 'B', sessID, 16)
				keyC2S := deriveSshKeyGo(kMpBytes, sessID, 'C', sessID, 16)
				keyS2C := deriveSshKeyGo(kMpBytes, sessID, 'D', sessID, 16)
				macC2S := deriveSshKeyGo(kMpBytes, sessID, 'E', sessID, 32)
				macS2C := deriveSshKeyGo(kMpBytes, sessID, 'F', sessID, 32)
				bRecv, _ := aes.NewCipher(keyC2S)
				bSend, _ := aes.NewCipher(keyS2C)
				tr.encRecv = cipher.NewCTR(bRecv, ivC2S)
				tr.encSend = cipher.NewCTR(bSend, ivS2C)
				tr.macRecv = macC2S
				tr.macSend = macS2C
				tr.blockSz = 16

				svReq, e6 := tr.readPacket(br)
				if e6 != nil || len(svReq) < 2 || svReq[0] != sshMsgServiceRequest {
					return
				}
				var svAcc bytes.Buffer
				svAcc.WriteByte(sshMsgServiceAccept)
				sshPutStringGo(&svAcc, "ssh-userauth")
				_ = tr.writePacket(svAcc.Bytes())

				ua, e7 := tr.readPacket(br)
				if e7 != nil || len(ua) < 10 || ua[0] != sshMsgUserauthRequest {
					return
				}
				uName, o1, _ := sshReadBytesGo(ua, 1)
				_, o2, _ := sshReadBytesGo(ua, o1)
				mName, o3, _ := sshReadBytesGo(ua, o2)
				authOK := false
				if string(mName) == "publickey" && o3 < len(ua) && ua[o3] == 1 {
					algB, o4, _ := sshReadBytesGo(ua, o3+1)
					pkBlob, o5, _ := sshReadBytesGo(ua, o4)
					sigOuter, _, _ := sshReadBytesGo(ua, o5)
					_, sOff, _ := sshReadBytesGo(sigOuter, 0)
					sRaw, _, _ := sshReadBytesGo(sigOuter, sOff)
					_, pkOff, _ := sshReadBytesGo(pkBlob, 0)
					pubRaw, _, _ := sshReadBytesGo(pkBlob, pkOff)
					if bytes.Equal(pubRaw, cliPub) && len(sRaw) == ed25519.SignatureSize {
						var sd bytes.Buffer
						sshPutBytesGo(&sd, sessID)
						sd.WriteByte(sshMsgUserauthRequest)
						sshPutBytesGo(&sd, uName)
						sshPutStringGo(&sd, "ssh-connection")
						sshPutStringGo(&sd, "publickey")
						sd.WriteByte(1)
						sshPutBytesGo(&sd, algB)
						sshPutBytesGo(&sd, pkBlob)
						authOK = ed25519.Verify(cliPub, sd.Bytes(), sRaw)
					}
				} else if string(mName) == "password" && o3 < len(ua) {
					pwB, _, _ := sshReadBytesGo(ua, o3+1)
					authOK = string(uName) == "netadmin" && string(pwB) == "Forti#Compliance2026!"
				}
				if !authOK {
					var failP bytes.Buffer
					failP.WriteByte(sshMsgUserauthFailure)
					sshPutStringGo(&failP, "publickey,password")
					failP.WriteByte(0)
					_ = tr.writePacket(failP.Bytes())
					return
				}
				_ = tr.writePacket([]byte{sshMsgUserauthSuccess})

				chO, e8 := tr.readPacket(br)
				if e8 != nil || len(chO) < 12 || chO[0] != sshMsgChannelOpen {
					return
				}
				var chC bytes.Buffer
				chC.WriteByte(sshMsgChannelOpenConf)
				chC.Write([]byte{0, 0, 0, 0, 0, 0, 0, 7, 0, 32, 0, 0, 0, 0, 128, 0})
				_ = tr.writePacket(chC.Bytes())

				chR, e9 := tr.readPacket(br)
				if e9 != nil || len(chR) < 12 || chR[0] != sshMsgChannelRequest {
					return
				}
				_, rOff1, _ := sshReadBytesGo(chR, 5)
				cmdB, _, _ := sshReadBytesGo(chR, rOff1+1)
				_ = tr.writePacket([]byte{sshMsgChannelSuccess, 0, 0, 0, 0})

				var outText string
				if strings.Contains(string(cmdB), "show full-configuration") {
					outText = "Version: FortiGate-VM64 v7.2.4,build1396\nconfig system global\n    set admin-sport 8443\n    set admin-telnet enable\nend\n"
				} else {
					outText = "Linux 5.15.0-91-generic\n===OS===\nID=ubuntu\nVERSION_ID=\"22.04\"\n" +
						"PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\n===LP===\n\n===PERM===\n" +
						"/etc/shadow:644\n/etc/passwd:644\n===SSHD===\nPermitRootLogin yes\n" +
						"===SYSCTL===\nkernel.randomize_va_space = 2\n===PKGS===\n" +
						"openssl 3.0.2-0ubuntu1.10\nopenssh-server 1:8.9p1-3ubuntu0.4\n"
				}
				var dPkt bytes.Buffer
				dPkt.WriteByte(sshMsgChannelData)
				dPkt.Write([]byte{0, 0, 0, 0})
				sshPutStringGo(&dPkt, outText)
				_ = tr.writePacket(dPkt.Bytes())
				_ = tr.writePacket([]byte{sshMsgChannelEof, 0, 0, 0, 0})
				_ = tr.writePacket([]byte{sshMsgChannelClose, 0, 0, 0, 0})
			}(c)
		}
	}()

	seedHex := hex.EncodeToString(cliPriv.Seed())
	addr := ln.Addr().String()
	repLnx := CollectSshPostureGo(SshPostureCollectReqGo{
		Target:                "ssh://secops@" + addr,
		PrivateKeyPEM:         seedHex,
		ExpectedHostKeySHA256: expectedFp,
		InScopeHosts:          []string{"127.0.0.1"},
		TimeoutMs:             3000,
	})
	if !repLnx.OK || !repLnx.ShadowWorldRead || repLnx.PackageCount != 2 || repLnx.HostKeySHA256 != expectedFp {
		return false, "SSHv2 Ed25519 Linux LSC failed: " + repLnx.Error
	}

	// HostKey pin mismatch MUST fail closed!
	repBadPin := CollectSshPostureGo(SshPostureCollectReqGo{
		Target:                "ssh://secops@" + addr,
		PrivateKeyPEM:         seedHex,
		ExpectedHostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		InScopeHosts:          []string{"127.0.0.1"},
		TimeoutMs:             2000,
	})
	if repBadPin.OK || repBadPin.Error != "ssh_hostkey_pin_mismatch" {
		return false, "SSHv2 failed to reject mismatched hostkey pin"
	}

	// NetOS SSH CLI transport via CollectNetOsPostureGo (fortios://ssh://...)
	repNet := CollectNetOsPostureGo(NetOsPostureCollectReqGo{
		Target:       "fortios://ssh://" + addr,
		Username:     "netadmin",
		Password:     "Forti#Compliance2026!",
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    3000,
	})
	if !repNet.OK || repNet.VendorFamily != "fortios" || !strings.Contains(repNet.ConfigText, "set admin-telnet enable") {
		return false, "NetOS SSH CLI FortiOS collection failed: " + repNet.Error
	}
	return true, "PureGo_SSHv2_X25519_AES128CTR_Ed25519+NetOS_CLI+HostKeyPin OK"
}

func runNtlmv2SpnegoWinrmAndSmb2PeCheckGo() (bool, string) {
	// RFC 1320 MD4 sanity vector ("a")
	md4A := md4SumCredGo([]byte("a"))
	if hex.EncodeToString(md4A[:]) != "bde52cb31de33e46245e05fbdbd6fb24" {
		return false, "MD4 RFC 1320 test vector mismatch"
	}

	srvChal := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

	// 1. Active Directory WinRM server disabling Basic Auth and requiring SPNEGO NTLMv2
	winrmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(auth, "Negotiate ") {
			w.Header().Set("WWW-Authenticate", "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tok, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[10:]))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if bytes.Contains(tok, []byte("NTLMSSP\x00\x01\x00\x00\x00")) {
			t2 := buildMockNtlmType2TokenGo(srvChal, true)
			w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(t2))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if _, ok := verifyIncomingNtlmType3Go(tok, "CORP", "svc_winrm", "WinRM#Spnego2026!", srvChal); !ok {
			w.Header().Set("WWW-Authenticate", "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = w.Write([]byte(
			`<Envelope><Body><Caption>Microsoft Windows Server 2022 Datacenter</Caption>` +
				`<Version>10.0.20348.2402</Version><HotFixID>KB5036894</HotFixID>` +
				`<Registry><SMB1>0</SMB1></Registry></Body></Envelope>`,
		))
	}))
	defer winrmSrv.Close()

	wHostPort := strings.TrimPrefix(winrmSrv.URL, "http://")
	repW := CollectWindowsPostureGo(WindowsPostureCollectReqGo{
		Target:       "winrm://" + wHostPort,
		Username:     `CORP\svc_winrm`,
		Password:     "WinRM#Spnego2026!",
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    3000,
	})
	if !repW.OK || repW.BuildMajor != 20348 || repW.UBR != 2402 {
		return false, "WinRM SPNEGO NTLMv2 3-leg handshake failed: " + repW.Error
	}
	repWBad := CollectWindowsPostureGo(WindowsPostureCollectReqGo{
		Target:       "winrm://" + wHostPort,
		Username:     `CORP\svc_winrm`,
		Password:     "WrongPassword!",
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2000,
	})
	if repWBad.OK {
		return false, "WinRM SPNEGO accepted wrong NTLMv2 password"
	}

	// 2. Authenticated SMB2 (0x0210, Signing Required) serving PE VS_FIXEDFILEINFO (10.0.20348.2655)
	smbLn, sErr := net.Listen("tcp", "127.0.0.1:0")
	if sErr != nil {
		return false, sErr.Error()
	}
	defer smbLn.Close()

	go func() {
		for {
			c, err := smbLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var sessKey [16]byte
				const sessID uint64 = 0x55aa00112233
				const treeID uint32 = 0x00000007
				for step := 0; step < 8; step++ {
					pkt, _, rErr := readSmb2PacketGo(br, conn, 3*time.Second)
					if rErr != nil {
						return
					}
					cmd := binary.LittleEndian.Uint16(pkt[12:14])
					msgID := binary.LittleEndian.Uint64(pkt[24:32])

					// Verify SMB2 HMAC-SHA256 signature once authenticated (cmd >= 0x0003)
					if cmd >= 0x0003 {
						gotSig := append([]byte(nil), pkt[48:64]...)
						clone := append([]byte(nil), pkt...)
						for z := 48; z < 64; z++ {
							clone[z] = 0
						}
						mac := hmac.New(sha256.New, sessKey[:])
						mac.Write(clone)
						if subtle.ConstantTimeCompare(gotSig, mac.Sum(nil)[:16]) != 1 {
							return
						}
					}

					sendResp := func(status uint32, body []byte) {
						resp := make([]byte, 64+len(body))
						copy(resp[0:4], "\xfeSMB")
						binary.LittleEndian.PutUint16(resp[4:6], 64)
						binary.LittleEndian.PutUint32(resp[8:12], status)
						binary.LittleEndian.PutUint16(resp[12:14], cmd)
						binary.LittleEndian.PutUint16(resp[14:16], 1)
						binary.LittleEndian.PutUint32(resp[16:20], 1)
						binary.LittleEndian.PutUint64(resp[24:32], msgID)
						binary.LittleEndian.PutUint32(resp[36:40], treeID)
						binary.LittleEndian.PutUint64(resp[40:48], sessID)
						copy(resp[64:], body)
						frame := make([]byte, 4+len(resp))
						frame[1] = byte((len(resp) >> 16) & 0xff)
						frame[2] = byte((len(resp) >> 8) & 0xff)
						frame[3] = byte(len(resp) & 0xff)
						copy(frame[4:], resp)
						_, _ = conn.Write(frame)
					}

					switch cmd {
					case 0x0000: // NEGOTIATE
						body := make([]byte, 64)
						binary.LittleEndian.PutUint16(body[0:2], 65)
						binary.LittleEndian.PutUint16(body[2:4], 0x0003) // Signing Required!
						binary.LittleEndian.PutUint16(body[4:6], 0x0210)
						sendResp(0, body)
					case 0x0001: // SESSION_SETUP
						secOff := int(binary.LittleEndian.Uint16(pkt[64+12 : 64+14]))
						secLen := int(binary.LittleEndian.Uint16(pkt[64+14 : 64+16]))
						if secOff < 64 || secOff+secLen > len(pkt) {
							return
						}
						tok := pkt[secOff : secOff+secLen]
						if bytes.Contains(tok, []byte("NTLMSSP\x00\x01\x00\x00\x00")) {
							t2 := buildMockNtlmType2TokenGo(srvChal, true)
							body := make([]byte, 8+len(t2))
							binary.LittleEndian.PutUint16(body[0:2], 9)
							binary.LittleEndian.PutUint16(body[4:6], 64+8)
							binary.LittleEndian.PutUint16(body[6:8], uint16(len(t2)))
							copy(body[8:], t2)
							sendResp(0xc0000016, body)
						} else {
							sk, ok := verifyIncomingNtlmType3Go(tok, "CORP", "svc_smb", "Smb2#Verify2026!", srvChal)
							if !ok {
								sendResp(0xc000006d, make([]byte, 8))
								return
							}
							sessKey = sk
							body := make([]byte, 8)
							binary.LittleEndian.PutUint16(body[0:2], 9)
							sendResp(0, body)
						}
					case 0x0003: // TREE_CONNECT
						body := make([]byte, 16)
						binary.LittleEndian.PutUint16(body[0:2], 16)
						body[2] = 0x01
						sendResp(0, body)
					case 0x0005: // CREATE (Read-Only)
						acc := binary.LittleEndian.Uint32(pkt[64+24 : 64+28])
						disp := binary.LittleEndian.Uint32(pkt[64+36 : 64+40])
						if disp != 1 || (acc&0x00000002) != 0 { // Reject any write/create disposition!
							sendResp(0xc0000022, make([]byte, 8))
							return
						}
						body := make([]byte, 88)
						binary.LittleEndian.PutUint16(body[0:2], 89)
						binary.LittleEndian.PutUint64(body[48:56], 256)
						copy(body[64:80], []byte("DEADHAND_RO_FD01"))
						sendResp(0, body)
					case 0x0008: // READ -> return PE block containing VS_FIXEDFILEINFO for 10.0.20348.2655
						pe := make([]byte, 128)
						copy(pe[0:2], "MZ")
						copy(pe[32:40], []byte{0xbd, 0x04, 0xef, 0xfe, 0x00, 0x00, 0x01, 0x00})
						binary.LittleEndian.PutUint32(pe[40:44], (10<<16)|0)
						binary.LittleEndian.PutUint32(pe[44:48], (20348<<16)|2655)
						body := make([]byte, 16+len(pe))
						binary.LittleEndian.PutUint16(body[0:2], 17)
						body[2] = 64 + 16
						binary.LittleEndian.PutUint32(body[4:8], uint32(len(pe)))
						copy(body[16:], pe)
						sendResp(0, body)
					case 0x0006: // CLOSE
						body := make([]byte, 60)
						binary.LittleEndian.PutUint16(body[0:2], 60)
						sendResp(0, body)
						return
					}
				}
			}(c)
		}
	}()

	smbAddr := smbLn.Addr().String()
	repSmb := CollectSmb2PostureGo(Smb2PostureCollectReqGo{
		Target:       "smb://" + smbAddr,
		Domain:       "CORP",
		Username:     "svc_smb",
		Password:     "Smb2#Verify2026!",
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    3000,
	})
	if !repSmb.OK || !repSmb.SigningRequired || repSmb.BuildMajor != 20348 || repSmb.UBR != 2655 {
		return false, "SMB2 NTLMv2 signed PE version read failed: " + repSmb.Error
	}
	repSmbBad := CollectSmb2PostureGo(Smb2PostureCollectReqGo{
		Target:       "smb://" + smbAddr,
		Domain:       "CORP",
		Username:     "svc_smb",
		Password:     "InvalidPass!",
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2000,
	})
	if repSmbBad.OK {
		return false, "SMB2 accepted invalid NTLMv2 credentials"
	}
	return true, "WinRM_SPNEGO_NTLMv2+SMB2_Signed_ReadOnly_PE_VS_FIXEDFILEINFO(10.0.20348.2655) OK"
}

func runSnmpv3UsmAndAes256GcmVaultCheckGo() (bool, string) {
	// 1. AES-256-GCM Envelope Credential Vault + Cross-Scope AAD Tamper Rejection
	sealed := SealCredentialVaultGo(VaultSealRequestGo{
		VaultID:       "cred-core-sw01",
		Protocol:      "snmpv3",
		AllowedScope:  "corp.local",
		MasterSecret:  "DeadHand#VaultMasterKey2026!",
		SecretPayload: map[string]string{"username": "snmp_poller", "auth_pw": "Auth#Sha256Key!", "priv_pw": "Priv#Aes128Key!"},
	})
	if !sealed.OK || !strings.HasPrefix(sealed.EnvelopeToken, "spvault1$") {
		return false, "Vault seal failed: " + sealed.Error
	}
	unsealed := UnsealCredentialVaultGo(VaultUnsealRequestGo{
		VaultID:       "cred-core-sw01",
		Protocol:      "snmpv3",
		AllowedScope:  "corp.local",
		MasterSecret:  "DeadHand#VaultMasterKey2026!",
		EnvelopeToken: sealed.EnvelopeToken,
	})
	if !unsealed.OK || unsealed.SecretPayload["auth_pw"] != "Auth#Sha256Key!" {
		return false, "Vault unseal failed: " + unsealed.Error
	}
	tamperedScope := UnsealCredentialVaultGo(VaultUnsealRequestGo{
		VaultID:       "cred-core-sw01",
		Protocol:      "snmpv3",
		AllowedScope:  "evil.local",
		MasterSecret:  "DeadHand#VaultMasterKey2026!",
		EnvelopeToken: sealed.EnvelopeToken,
	})
	if tamperedScope.OK {
		return false, "Vault failed to block cross-scope AAD tampering"
	}

	// 2. Loopback UDP SNMPv3 USM (HMAC-SHA-256-192 + AES-128-CFB) Agent
	engID := []byte{0x80, 0x00, 0x1f, 0x88, 0x80, 0xaa, 0xbb, 0xcc, 0xdd}
	const boots = 9
	const engTime = 45678
	authKul := snmpUsmKeySha256Go("Auth#Sha256Key!", engID)
	privKul := snmpUsmKeySha256Go("Priv#Aes128Key!", engID)

	uAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	uSrv, uErr := net.ListenUDP("udp", uAddr)
	if uErr != nil {
		return false, uErr.Error()
	}
	defer uSrv.Close()

	go func() {
		buf := make([]byte, 65535)
		for i := 0; i < 6; i++ {
			_ = uSrv.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, rAddr, err := uSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			gotEng, _, _, _, dErr := parseSnmpV3MessageGo(pkt, authKul[:], privKul[:16])
			if dErr != nil {
				continue
			}
			if len(gotEng) == 0 {
				var vb []byte
				vb = append(vb, berEncodeOidGo("1.3.6.1.6.3.15.1.1.4.0")...)
				vb = append(vb, berEncodeIntGo(1)...)
				var pdu []byte
				pdu = append(pdu, berEncodeIntGo(2001)...)
				pdu = append(pdu, berEncodeIntGo(0)...)
				pdu = append(pdu, berEncodeIntGo(0)...)
				pdu = append(pdu, berWrapGo(0x30, berWrapGo(0x30, vb))...)
				repPdu := berWrapGo(0xa8, pdu)
				scoped := berWrapGo(0x30, append(append(berWrapGo(0x04, engID), 0x04, 0x00), repPdu...))
				outPkt, _ := buildSnmpV3MessageGo(2001, 0x00, engID, boots, engTime, "", nil, nil, scoped)
				_, _ = uSrv.WriteToUDP(outPkt, rAddr)
				continue
			}
			vb1 := berWrapGo(0x30, append(berEncodeOidGo("1.3.6.1.2.1.1.1.0"), berWrapGo(0x04, []byte("Cisco IOS XE Software, Version 17.09.03a"))...))
			vb2 := berWrapGo(0x30, append(berEncodeOidGo("1.3.6.1.2.1.1.5.0"), berWrapGo(0x04, []byte("core-rtr01.corp.local"))...))
			vb3 := berWrapGo(0x30, append(berEncodeOidGo("1.3.6.1.2.1.25.6.3.1.2.1"), berWrapGo(0x04, []byte("iosxe-webui 17.9.3a"))...))
			var pduBody []byte
			pduBody = append(pduBody, berEncodeIntGo(2002)...)
			pduBody = append(pduBody, berEncodeIntGo(0)...)
			pduBody = append(pduBody, berEncodeIntGo(0)...)
			pduBody = append(pduBody, berWrapGo(0x30, append(append(vb1, vb2...), vb3...))...)
			getResp := berWrapGo(0xa2, pduBody)
			scopedPlain := berWrapGo(0x30, append(append(berWrapGo(0x04, engID), 0x04, 0x00), getResp...))

			salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			var iv [16]byte
			binary.BigEndian.PutUint32(iv[0:4], uint32(boots))
			binary.BigEndian.PutUint32(iv[4:8], uint32(engTime))
			copy(iv[8:16], salt)
			blk, _ := aes.NewCipher(privKul[:16])
			enc := make([]byte, len(scopedPlain))
			cipher.NewCFBEncrypter(blk, iv[:]).XORKeyStream(enc, scopedPlain)
			outPkt, _ := buildSnmpV3MessageGo(2002, 0x03, engID, boots, engTime, "snmp_poller", authKul[:], salt, berWrapGo(0x04, enc))
			_, _ = uSrv.WriteToUDP(outPkt, rAddr)
		}
	}()

	snmpTarget := "snmpv3://" + uSrv.LocalAddr().String()
	repSnmp := CollectSnmpPostureGo(SnmpPostureCollectReqGo{
		Target:        snmpTarget,
		Username:      unsealed.SecretPayload["username"],
		AuthPassword:  unsealed.SecretPayload["auth_pw"],
		PrivPassword:  unsealed.SecretPayload["priv_pw"],
		SecurityLevel: "authPriv",
		InScopeHosts:  []string{"127.0.0.1"},
		TimeoutMs:     2500,
	})
	if !repSnmp.OK || repSnmp.VendorFamily != "iosxe" || len(repSnmp.InstalledPackages) != 1 {
		return false, "SNMPv3 USM SHA256+AES128 MIB query failed: " + repSnmp.Error
	}
	repSnmpPx := CollectSnmpPostureGo(SnmpPostureCollectReqGo{
		Target:       snmpTarget,
		Username:     "snmp_poller",
		AuthPassword: "Auth#Sha256Key!",
		ProxyURL:     "socks5h://127.0.0.1:9050",
		InScopeHosts: []string{"127.0.0.1"},
	})
	if repSnmpPx.OK {
		return false, "SNMPv3 UDP collector bypassed active proxy fail-closed law"
	}
	return true, "SNMPv3_USM_SHA256_AES128_MIB+AES256GCM_Vault_AAD OK"
}
