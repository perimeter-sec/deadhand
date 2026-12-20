// DEADHAND Native Go Wire Self-Tests #52 & #53: Boreas Subnet Alive Discovery & Scope/IMDS/Proxy Guard
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func runBoreasSubnetAliveAndIdentityCheckGo() (bool, string) {
	// 1. Ephemeral TLS service with known leaf SPKI & SAN FQDN
	privTls, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, err.Error()
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(220052),
		Subject:      pkix.Name{CommonName: "erp-prod-01.corp.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"erp-prod-01.corp.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &privTls.PublicKey, privTls)
	if err != nil {
		return false, err.Error()
	}
	parsedCert, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err.Error()
	}
	expSpkiSum := sha256.Sum256(parsedCert.RawSubjectPublicKeyInfo)
	expSpkiHex := hex.EncodeToString(expSpkiSum[:])

	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: privTls}},
	})
	if err != nil {
		return false, err.Error()
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, aErr := tlsLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	// 2. Ephemeral SSHv2 service speaking KEXINIT + ECDH_REPLY with known Ed25519 hostkey
	pubEd, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err.Error()
	}
	var ksBuf bytes.Buffer
	sshPutStringGo(&ksBuf, "ssh-ed25519")
	sshPutBytesGo(&ksBuf, pubEd)
	ksSum := sha256.Sum256(ksBuf.Bytes())
	expSshFp := "SHA256:" + base64.RawStdEncoding.EncodeToString(ksSum[:])

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer sshLn.Close()
	go func() {
		for {
			c, aErr := sshLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"))
				br := bufio.NewReader(conn)
				cLine, rErr := br.ReadString('\n')
				if rErr != nil || !strings.HasPrefix(cLine, "SSH-2.0-") {
					return
				}
				tc := &sshTransportConnGo{conn: conn, blockSz: 8, deadline: 2 * time.Second}
				if _, e1 := tc.readPacket(br); e1 != nil {
					return
				}
				var cookie [16]byte
				var kex bytes.Buffer
				kex.WriteByte(sshMsgKexInit)
				kex.Write(cookie[:])
				sshPutStringGo(&kex, "curve25519-sha256")
				sshPutStringGo(&kex, "ssh-ed25519")
				sshPutStringGo(&kex, "aes128-ctr")
				sshPutStringGo(&kex, "aes128-ctr")
				sshPutStringGo(&kex, "hmac-sha2-256")
				sshPutStringGo(&kex, "hmac-sha2-256")
				sshPutStringGo(&kex, "none")
				sshPutStringGo(&kex, "none")
				sshPutStringGo(&kex, "")
				sshPutStringGo(&kex, "")
				kex.WriteByte(0)
				kex.Write([]byte{0, 0, 0, 0})
				if tc.writePacket(kex.Bytes()) != nil {
					return
				}
				if _, e2 := tc.readPacket(br); e2 != nil {
					return
				}
				var rep bytes.Buffer
				rep.WriteByte(sshMsgEcdhReply)
				sshPutBytesGo(&rep, ksBuf.Bytes())
				sshPutBytesGo(&rep, make([]byte, 32))
				sshPutBytesGo(&rep, make([]byte, 64))
				_ = tc.writePacket(rep.Bytes())
			}(c)
		}
	}()

	// 3. Allocate 2 guaranteed closed ports
	deadLn1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	deadPort1 := deadLn1.Addr().(*net.TCPAddr).Port
	_ = deadLn1.Close()

	deadLn2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	deadPort2 := deadLn2.Addr().(*net.TCPAddr).Port
	_ = deadLn2.Close()

	tlsTarget := tlsLn.Addr().String()
	sshTarget := sshLn.Addr().String()
	dead1 := net.JoinHostPort("127.0.0.1", strconv.Itoa(deadPort1))
	dead2 := net.JoinHostPort("127.0.0.1", strconv.Itoa(deadPort2))

	rep := RunBoreasAliveDiscoveryGo(BoreasAliveRequestGo{
		Targets:         []string{tlsTarget, sshTarget, dead1, dead2},
		InScopeHosts:    []string{"127.0.0.0/8"},
		CollectIdentity: true,
		TimeoutMs:       1200,
	})
	if !rep.OK || rep.AliveCount != 2 || rep.DeadCount != 2 {
		return false, fmt.Sprintf("alive/dead mismatch: alive=%d dead=%d err=%s", rep.AliveCount, rep.DeadCount, rep.Error)
	}

	gotSpki := false
	gotSshFp := false
	for _, h := range rep.AliveHosts {
		if h.Target == tlsTarget && h.TlsSpkiSHA256 == expSpkiHex && h.FQDN == "erp-prod-01.corp.example" {
			gotSpki = true
		}
		if h.Target == sshTarget && h.SshHostKeySHA256 == expSshFp && strings.Contains(h.OsHint, "Ubuntu") {
			gotSshFp = true
		}
	}
	if !gotSpki || !gotSshFp {
		return false, fmt.Sprintf("identity signal mismatch: tlsSpki=%v sshFp=%v", gotSpki, gotSshFp)
	}
	return true, "Boreas_Alive_2_of_4+TLS_SPKI_SHA256+SSHv2_HostKey_SHA256 OK"
}

func runBoreasScopeImdsAndProxyFailClosedCheckGo() (bool, string) {
	var hitCount atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			hitCount.Add(1)
			_ = c.Close()
		}
	}()

	// 1. IMDS link-local 169.254.169.254 and out-of-scope CIDR must be blocked before socket creation
	repScope := RunBoreasAliveDiscoveryGo(BoreasAliveRequestGo{
		Targets:      []string{"169.254.169.254/32", "198.51.100.10", "10.99.8.0/30"},
		InScopeHosts: []string{"10.20.0.0/16"},
		OutOfScope:   []string{"198.51.100.0/24"},
		TimeoutMs:    400,
	})
	if !repScope.OK || repScope.ExpandedTargets != 0 || repScope.BlockedOutOfScope < 3 {
		return false, fmt.Sprintf("scope/IMDS guard failed: expanded=%d blocked=%d", repScope.ExpandedTargets, repScope.BlockedOutOfScope)
	}

	// 2. Unreachable proxy must fail closed with 0 direct packets reaching local listener
	deadPxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	deadPxPort := deadPxLn.Addr().(*net.TCPAddr).Port
	_ = deadPxLn.Close()

	repPx := RunBoreasAliveDiscoveryGo(BoreasAliveRequestGo{
		Targets:      []string{ln.Addr().String()},
		InScopeHosts: []string{"127.0.0.1"},
		ProxyURL:     fmt.Sprintf("socks5://127.0.0.1:%d", deadPxPort),
		TimeoutMs:    400,
	})
	if repPx.AliveCount != 0 || hitCount.Load() != 0 {
		return false, fmt.Sprintf("proxy fail-closed violated: alive=%d hits=%d", repPx.AliveCount, hitCount.Load())
	}
	return true, "IMDS_169.254_Blocked+CIDR_ScopeGuard+Proxy_FailClosed_0Leak OK"
}
