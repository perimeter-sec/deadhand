// DEADHAND Native Go Wire Self-Tests #54 & #55: Outbound mTLS 1.3 Signed Zone Scanner Relay & Dual-Custody Guard
// SPDX-License-Identifier: MIT
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

func buildZoneMtlsPkiFixtureGo() (tls.Certificate, tls.Certificate, *x509.CertPool, string, string, error) {
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, nil, "", "", err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(230001),
		Subject:               pkix.Name{CommonName: "DEADHAND-Zone-Root-CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, nil, "", "", err
	}
	caCert, err := x509.ParseCertificate(caDer)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, nil, "", "", err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, nil, "", "", err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(230002),
		Subject:      pkix.Name{CommonName: "zone-hub.deadhand.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDer, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, srvPub, caPriv)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, nil, "", "", err
	}
	srvParsed, err := x509.ParseCertificate(srvDer)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, nil, "", "", err
	}
	spkiSum := sha256.Sum256(srvParsed.RawSubjectPublicKeyInfo)
	spkiHex := hex.EncodeToString(spkiSum[:])

	cliPub, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, nil, "", "", err
	}
	cliSerial := big.NewInt(230777)
	cliTmpl := &x509.Certificate{
		SerialNumber: cliSerial,
		Subject:      pkix.Name{CommonName: "dmz-zone-sensor-01"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDer, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, cliPub, caPriv)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, nil, "", "", err
	}

	return tls.Certificate{Certificate: [][]byte{srvDer}, PrivateKey: srvPriv},
		tls.Certificate{Certificate: [][]byte{cliDer}, PrivateKey: cliPriv},
		pool, spkiHex, cliSerial.String(), nil
}

func runZoneMtls13Ed25519SignedJobAndZstdRelayCheckGo() (bool, string) {
	srvCert, cliCert, caPool, spkiHex, cliSerial, err := buildZoneMtlsPkiFixtureGo()
	if err != nil {
		return false, err.Error()
	}
	jobPub, jobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err.Error()
	}

	// Internal isolated DMZ target service + closed dead port
	dmzLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer dmzLn.Close()
	dmzPort := dmzLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := dmzLn.Accept()
			if aErr != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.7p1 Debian-7\r\n"))
			_ = c.Close()
		}
	}()

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	aliveSpec := net.JoinHostPort("127.0.0.1", strconv.Itoa(dmzPort))
	deadSpec := net.JoinHostPort("127.0.0.1", strconv.Itoa(deadPort))
	job := ZoneScanJobGo{
		ABI:             1000,
		JobID:           "zjob-23-001",
		ZoneID:          "dmz-pci-vlan40",
		AuthorizedCIDRs: []string{"127.0.0.0/8"},
		Targets:         []string{aliveSpec, deadSpec},
		TcpPorts:        []int{dmzPort, deadPort},
		TimeoutMs:       900,
	}
	if sErr := SignZoneScanJobEd25519Go(&job, jobPriv); sErr != nil {
		return false, sErr.Error()
	}

	st := NewZoneRelayHubStateGo(nil, []ZoneScanJobGo{job})
	rawHubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	tlsHubLn := tls.NewListener(rawHubLn, buildFleetMtls13TlsConfigGo(srvCert, caPool, st.fleetAuth))
	hubSrv := &http.Server{
		Handler:  BuildZoneRelayMuxGo(st, nil),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = hubSrv.Serve(tlsHubLn) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = hubSrv.Shutdown(ctx)
	}()

	cli, err := BuildPinnedMtls13ZoneClientGo(cliCert, caPool, spkiHex, 5*time.Second)
	if err != nil {
		return false, err.Error()
	}
	hubURL := "https://" + rawHubLn.Addr().String()
	gotRes, err := RunZoneRelayPollAndSubmitOnceGo(
		cli, hubURL, "sensor-dmz-01", "dmz-pci-vlan40", []string{"127.0.0.0/8"}, jobPub,
	)
	if err != nil || gotRes == nil {
		return false, fmt.Sprintf("zone relay poll/submit failed: %v", err)
	}
	if !gotRes.VerifiedSig || gotRes.AliveCount != 1 || gotRes.ScannedTargets != 2 {
		return false, fmt.Sprintf("zone relay result mismatch: %+v", *gotRes)
	}

	st.mu.Lock()
	hubResults := append([]ZoneScanResultGo{}, st.results...)
	st.mu.Unlock()
	if len(hubResults) != 1 || hubResults[0].CertSerial != cliSerial || hubResults[0].AliveCount != 1 {
		return false, fmt.Sprintf("hub ingested result mismatch: %+v", hubResults)
	}

	// Revoke sensor certificate in CRL -> next poll must fail mTLS 1.3 handshake/request
	st.fleetAuth.RevokeSerial(cliSerial)
	cliRev, _ := BuildPinnedMtls13ZoneClientGo(cliCert, caPool, spkiHex, 2*time.Second)
	if _, revErr := RunZoneRelayPollAndSubmitOnceGo(
		cliRev, hubURL, "sensor-dmz-01", "dmz-pci-vlan40", []string{"127.0.0.0/8"}, jobPub,
	); revErr == nil {
		return false, "CRL-revoked zone sensor was not rejected"
	}
	return true, "Zone_mTLS1.3+Ed25519_Signed_Job+RFC8878_Zstd_Submit+CRL_Revoke OK"
}

func runZoneTamperedSigAndDualCustodyCidrCheckGo() (bool, string) {
	jobPub, jobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err.Error()
	}

	var forbiddenHits atomic.Int32
	forbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer forbLn.Close()
	forbPort := forbLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := forbLn.Accept()
			if aErr != nil {
				return
			}
			forbiddenHits.Add(1)
			_ = c.Close()
		}
	}()
	forbTarget := net.JoinHostPort("127.0.0.1", strconv.Itoa(forbPort))

	// 1. Tampered job target list after Ed25519 signing -> 0 packets sent!
	tampered := ZoneScanJobGo{
		ABI:             1000,
		JobID:           "zjob-tamper-01",
		ZoneID:          "ot-vlan-90",
		AuthorizedCIDRs: []string{"127.0.0.0/8"},
		Targets:         []string{"127.0.0.2"},
		TcpPorts:        []int{forbPort},
		TimeoutMs:       400,
	}
	_ = SignZoneScanJobEd25519Go(&tampered, jobPriv)
	tampered.Targets = []string{forbTarget}
	if _, tErr := ExecuteVerifiedZoneScanJobGo(
		tampered, jobPub, "ot-vlan-90", []string{"127.0.0.0/8"}, "sensor-ot",
	); tErr == nil {
		return false, "tampered Ed25519 zone job was accepted"
	}
	if forbiddenHits.Load() != 0 {
		return false, "tampered job leaked packets to target"
	}

	// 2. Validly signed job attempting to scan outside sensor's local allowed CIDR (10.50.0.0/16 vs 127.0.0.1 & 169.254.169.254)
	escapeJob := ZoneScanJobGo{
		ABI:             1000,
		JobID:           "zjob-escape-02",
		ZoneID:          "ot-vlan-90",
		AuthorizedCIDRs: []string{"127.0.0.0/8", "169.254.0.0/16", "10.50.0.0/16"},
		Targets:         []string{forbTarget, "169.254.169.254"},
		TcpPorts:        []int{forbPort, 80},
		TimeoutMs:       400,
	}
	_ = SignZoneScanJobEd25519Go(&escapeJob, jobPriv)
	escRes, escErr := ExecuteVerifiedZoneScanJobGo(
		escapeJob, jobPub, "ot-vlan-90", []string{"10.50.0.0/16"}, "sensor-ot",
	)
	if escErr != nil {
		return false, fmt.Sprintf("unexpected dual-custody error: %v", escErr)
	}
	if escRes.ScannedTargets != 0 || escRes.BlockedOutOfZone != 2 || forbiddenHits.Load() != 0 {
		return false, fmt.Sprintf("dual-custody CIDR escape! res=%+v hits=%d", escRes, forbiddenHits.Load())
	}
	if !ipContainedInCidrListZoneGo(net.ParseIP("2001:db8:42::10"), []string{"2001:db8:42::10"}) {
		return false, "authorized pure-IPv6 host rejected"
	}
	for _, badV6 := range []string{"fd00:ec2::254", "fd00:ec2::23", "2001:db8:99::1", "::1"} {
		if ipContainedInCidrListZoneGo(net.ParseIP(badV6), []string{"2001:db8:42::10", "fd00:ec2::/32"}) {
			return false, "pure-IPv6 CIDR/IMDS containment bypass: " + badV6
		}
	}
	return true, "Ed25519_Tamper_Reject+DualCustody_LocalCIDR_Containment+0_IMDS_Leak OK"
}
