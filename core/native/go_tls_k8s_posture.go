// DEADHAND Pure-Go TLS 1.0-1.3 Cipher/Chain Auditor & Live Kubernetes API Posture Verifier (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

func dialSocketWithProxyGo(addr string, proxyURL string, dur time.Duration) (net.Conn, error) {
	return dialExplicitOrGlobalProxyTcpGo(addr, proxyURL, dur)
}

type TlsPostureTargetGo struct {
	URL         string `json:"url,omitempty"`
	Host        string `json:"host,omitempty"`
	ConnectHost string `json:"connect_host,omitempty"`
	Port        int    `json:"port,omitempty"`
	SNI         string `json:"sni,omitempty"`
}

type TlsPostureBatchReqGo struct {
	Targets     []TlsPostureTargetGo `json:"targets"`
	VhostIPMap  map[string]string    `json:"vhost_ip_map,omitempty"`
	ProxyURL    string               `json:"proxy_url,omitempty"`
	InScope     []string             `json:"in_scope_hosts,omitempty"`
	OutOfScope  []string             `json:"out_of_scope,omitempty"`
	TimeoutMs   int                  `json:"timeout_ms,omitempty"`
	Concurrency int                  `json:"concurrency,omitempty"`
}

type TlsHostPostureResultGo struct {
	URL                 string   `json:"url"`
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	Reachable           bool     `json:"reachable"`
	TLSVersion          string   `json:"tls_version,omitempty"`
	CipherSuite         string   `json:"cipher_suite,omitempty"`
	ALPN                string   `json:"alpn,omitempty"`
	DeprecatedProtocols []string `json:"deprecated_protocols,omitempty"`
	DeprecatedCipher    string   `json:"deprecated_cipher,omitempty"`
	WeakCiphers         []string `json:"weak_ciphers,omitempty"`
	CbcNegotiated       bool     `json:"cbc_negotiated,omitempty"`
	SubjectCN           string   `json:"subject_cn,omitempty"`
	IssuerCN            string   `json:"issuer_cn,omitempty"`
	SANs                []string `json:"sans,omitempty"`
	NotBefore           string   `json:"not_before,omitempty"`
	NotAfter            string   `json:"not_after,omitempty"`
	DaysRemaining       int      `json:"days_remaining"`
	Expired             bool     `json:"expired"`
	ExpiringSoon        bool     `json:"expiring_soon"`
	SelfSigned          bool     `json:"self_signed"`
	HostnameMismatch    bool     `json:"hostname_mismatch"`
	UntrustedChain      bool     `json:"untrusted_chain"`
	KeyAlgorithm        string   `json:"key_algorithm,omitempty"`
	KeyBits             int      `json:"key_bits,omitempty"`
	WeakKey             bool     `json:"weak_key"`
	SignatureAlgorithm  string   `json:"signature_algorithm,omitempty"`
	WeakSignature       bool     `json:"weak_signature"`
	VerifyError         string   `json:"verify_error,omitempty"`
}

type TlsPostureFindingGo struct {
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

type TlsPostureBatchReportGo struct {
	ABI      int                      `json:"abi"`
	Results  []TlsHostPostureResultGo `json:"results"`
	Findings []TlsPostureFindingGo    `json:"findings"`
}

func buildTls10And11ProbeCiphersGo() []uint16 {
	var ids []uint16
	seen := map[uint16]bool{}
	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		for _, v := range cs.SupportedVersions {
			if (v == tls.VersionTLS10 || v == tls.VersionTLS11) && !seen[cs.ID] {
				seen[cs.ID] = true
				ids = append(ids, cs.ID)
			}
		}
	}
	return ids
}

func buildWeak3DesRc4CipherIdsGo() []uint16 {
	var ids []uint16
	for _, cs := range tls.InsecureCipherSuites() {
		up := strings.ToUpper(cs.Name)
		if strings.Contains(up, "3DES") || strings.Contains(up, "RC4") || strings.Contains(up, "NULL") || strings.Contains(up, "EXPORT") {
			ids = append(ids, cs.ID)
		}
	}
	return ids
}

func isWeakTlsCipherNameGo(name string) bool {
	up := strings.ToUpper(name)
	return strings.Contains(up, "3DES") || strings.Contains(up, "RC4") || strings.Contains(up, "DES_") ||
		strings.Contains(up, "NULL") || strings.Contains(up, "EXPORT") || strings.Contains(up, "MD5")
}

func isWeakX509SigAlgGo(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

func resolveTlsTargetFieldsGo(t TlsPostureTargetGo, vhostMap map[string]string, proxyURL string) (string, string, string, int, string) {
	rawURL := strings.TrimSpace(t.URL)
	dispHost := strings.TrimSpace(t.Host)
	port := t.Port
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			if dispHost == "" {
				dispHost = u.Hostname()
			}
			if port <= 0 {
				if pStr := u.Port(); pStr != "" {
					if pn, pErr := strconv.Atoi(pStr); pErr == nil && pn > 0 {
						port = pn
					}
				} else if strings.EqualFold(u.Scheme, "http") {
					port = 80
				} else {
					port = 443
				}
			}
		}
	}
	dispHost = stripBracketsAndZoneGo(dispHost)
	if port <= 0 {
		port = 443
	}
	if rawURL == "" && dispHost != "" {
		hFmt := dispHost
		if strings.Contains(hFmt, ":") {
			hFmt = "[" + hFmt + "]"
		}
		if port == 443 {
			rawURL = "https://" + hFmt
		} else {
			rawURL = fmt.Sprintf("https://%s:%d", hFmt, port)
		}
	}
	sni := strings.TrimSpace(t.SNI)
	if sni == "" && dispHost != "" && parseNormalizedIPGo(dispHost) == nil {
		sni = dispHost
	}
	connHost := strings.TrimSpace(t.ConnectHost)
	if connHost == "" && strings.TrimSpace(proxyURL) == "" && len(vhostMap) > 0 && dispHost != "" {
		if mapped := strings.TrimSpace(vhostMap[strings.ToLower(dispHost)]); mapped != "" {
			connHost = stripBracketsAndZoneGo(mapped)
		}
	}
	if connHost == "" {
		connHost = dispHost
	}
	return rawURL, dispHost, connHost, port, sni
}

func auditSingleTlsTargetGo(
	t TlsPostureTargetGo,
	vhostMap map[string]string,
	proxyURL string,
	inScope []string,
	outOfScope []string,
	timeoutMs int,
) *TlsHostPostureResultGo {
	rawURL, dispHost, connHost, port, sni := resolveTlsTargetFieldsGo(t, vhostMap, proxyURL)
	if dispHost == "" || connHost == "" || port <= 0 || port > 65535 {
		return nil
	}
	if isCloudMetadataAddrGo(dispHost) || isCloudMetadataAddrGo(connHost) || isCloudMetadataAddrGo(sni) {
		return nil
	}
	if (len(inScope) > 0 || len(outOfScope) > 0) && !isHostInScopeReconGo(normalizeHostTokenGo(dispHost), inScope, outOfScope) {
		return nil
	}
	dur := time.Duration(timeoutMs) * time.Millisecond
	addr := net.JoinHostPort(connHost, strconv.Itoa(port))
	res := &TlsHostPostureResultGo{URL: rawURL, Host: dispHost, Port: port}

	rawConn, err := dialSocketWithProxyGo(addr, proxyURL, dur)
	if err != nil {
		return res
	}
	_ = rawConn.SetDeadline(time.Now().Add(dur))
	tlsConn := tls.Client(rawConn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sni,
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"h2", "http/1.1", "grpc"},
	})
	if hErr := tlsConn.Handshake(); hErr != nil {
		_ = rawConn.Close()
		return res
	}
	st := tlsConn.ConnectionState()
	_ = tlsConn.Close()

	res.Reachable = true
	res.TLSVersion = tlsVersionNameGo(st.Version)
	res.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	res.ALPN = st.NegotiatedProtocol
	if st.Version == tls.VersionTLS10 || st.Version == tls.VersionTLS11 {
		res.DeprecatedProtocols = append(res.DeprecatedProtocols, res.TLSVersion)
		res.DeprecatedCipher = res.CipherSuite
	}
	if isWeakTlsCipherNameGo(res.CipherSuite) {
		res.WeakCiphers = append(res.WeakCiphers, res.CipherSuite)
	}
	if strings.Contains(strings.ToUpper(res.CipherSuite), "_CBC_") {
		res.CbcNegotiated = true
	}

	now := time.Now().UTC()
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		res.SubjectCN = truncStrGo(leaf.Subject.CommonName, 120)
		res.IssuerCN = truncStrGo(leaf.Issuer.CommonName, 120)
		res.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
		res.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
		res.DaysRemaining = int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24.0))
		if now.After(leaf.NotAfter) {
			res.Expired = true
		} else if leaf.NotAfter.Sub(now) <= 14*24*time.Hour {
			res.ExpiringSoon = true
		}
		for _, dn := range leaf.DNSNames {
			if len(res.SANs) < 16 {
				res.SANs = append(res.SANs, dn)
			}
		}
		for _, ipSan := range leaf.IPAddresses {
			if len(res.SANs) < 16 {
				res.SANs = append(res.SANs, ipSan.String())
			}
		}
		verifyHost := sni
		if verifyHost == "" {
			verifyHost = dispHost
		}
		if verifyHost != "" {
			if hErr := leaf.VerifyHostname(verifyHost); hErr != nil {
				res.HostnameMismatch = true
				res.VerifyError = truncStrGo(hErr.Error(), 160)
			}
		}
		if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && (len(st.PeerCertificates) == 1 || leaf.CheckSignatureFrom(leaf) == nil) {
			res.SelfSigned = true
			res.UntrustedChain = true
		}
		interPool := x509.NewCertPool()
		for _, ic := range st.PeerCertificates[1:] {
			interPool.AddCert(ic)
		}
		if _, vErr := leaf.Verify(x509.VerifyOptions{DNSName: sni, Intermediates: interPool, CurrentTime: now}); vErr != nil {
			res.UntrustedChain = true
			if res.VerifyError == "" {
				res.VerifyError = truncStrGo(vErr.Error(), 160)
			}
		}
		switch pub := leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			res.KeyAlgorithm = "RSA"
			res.KeyBits = pub.N.BitLen()
			if res.KeyBits > 0 && res.KeyBits < 2048 {
				res.WeakKey = true
			}
		case *ecdsa.PublicKey:
			res.KeyAlgorithm = "ECDSA"
			if pub.Curve != nil && pub.Curve.Params() != nil {
				res.KeyBits = pub.Curve.Params().BitSize
				if res.KeyBits > 0 && res.KeyBits < 224 {
					res.WeakKey = true
				}
			}
		case ed25519.PublicKey:
			res.KeyAlgorithm = "Ed25519"
			res.KeyBits = 256
		}
		res.SignatureAlgorithm = leaf.SignatureAlgorithm.String()
		for idx, cert := range st.PeerCertificates {
			if idx > 0 && cert.IsCA && bytes.Equal(cert.RawIssuer, cert.RawSubject) {
				continue
			}
			if isWeakX509SigAlgGo(cert.SignatureAlgorithm) {
				res.WeakSignature = true
				res.SignatureAlgorithm = cert.SignatureAlgorithm.String()
				break
			}
		}
	}
	probeSubTlsCapabilitiesGo(res, addr, sni, proxyURL, timeoutMs, st.Version)
	return res
}

func probeSubTlsCapabilitiesGo(
	res *TlsHostPostureResultGo,
	addr string,
	sni string,
	proxyURL string,
	timeoutMs int,
	primaryVer uint16,
) {
	subDur := time.Duration(minIntGo(maxIntDemuxGo(450, timeoutMs/2), 1200)) * time.Millisecond
	if primaryVer >= tls.VersionTLS12 {
		legCiphers := buildTls10And11ProbeCiphersGo()
		if lRaw, err := dialSocketWithProxyGo(addr, proxyURL, subDur); err == nil {
			_ = lRaw.SetDeadline(time.Now().Add(subDur))
			lTls := tls.Client(lRaw, &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         sni,
				MinVersion:         tls.VersionTLS10,
				MaxVersion:         tls.VersionTLS11,
				CipherSuites:       legCiphers,
			})
			if lTls.Handshake() == nil {
				lSt := lTls.ConnectionState()
				lv := tlsVersionNameGo(lSt.Version)
				res.DeprecatedProtocols = append(res.DeprecatedProtocols, lv)
				if lc := tls.CipherSuiteName(lSt.CipherSuite); lc != "" {
					res.DeprecatedCipher = lc
				}
			}
			_ = lTls.Close()
		}
	}
	if len(res.WeakCiphers) == 0 {
		weakIds := buildWeak3DesRc4CipherIdsGo()
		if len(weakIds) > 0 {
			if wRaw, err := dialSocketWithProxyGo(addr, proxyURL, subDur); err == nil {
				_ = wRaw.SetDeadline(time.Now().Add(subDur))
				wTls := tls.Client(wRaw, &tls.Config{
					InsecureSkipVerify: true,
					ServerName:         sni,
					MinVersion:         tls.VersionTLS10,
					MaxVersion:         tls.VersionTLS12,
					CipherSuites:       weakIds,
				})
				if wTls.Handshake() == nil {
					res.WeakCiphers = append(res.WeakCiphers, tls.CipherSuiteName(wTls.ConnectionState().CipherSuite))
				}
				_ = wTls.Close()
			}
		}
	}
}

func buildTlsBatchFindingsGo(results []TlsHostPostureResultGo) []TlsPostureFindingGo {
	var findings []TlsPostureFindingGo
	var expHosts, soonHosts, depHosts, weakCryptoHosts, trustHosts []string
	var expEv, soonEv, depEv, weakCryptoEv, trustEv []string
	var expAsset, soonAsset, depAsset, weakCryptoAsset, trustAsset string

	for _, r := range results {
		if !r.Reachable {
			continue
		}
		hp := joinDispHostPortGo(r.Host, r.Port)
		if r.Expired {
			if expAsset == "" {
				expAsset = r.URL
			}
			expHosts = append(expHosts, hp)
			expEv = append(expEv, fmt.Sprintf("%s: Expired on %s (%dd ago)", hp, r.NotAfter, int(math.Abs(float64(r.DaysRemaining)))))
		} else if r.ExpiringSoon {
			if soonAsset == "" {
				soonAsset = r.URL
			}
			soonHosts = append(soonHosts, hp)
			soonEv = append(soonEv, fmt.Sprintf("%s: Expires in %dd (%s)", hp, r.DaysRemaining, r.NotAfter))
		}
		if len(r.DeprecatedProtocols) > 0 {
			if depAsset == "" {
				depAsset = r.URL
			}
			depHosts = append(depHosts, hp)
			depCiph := r.DeprecatedCipher
			if depCiph == "" {
				depCiph = r.CipherSuite
			}
			depEv = append(depEv, fmt.Sprintf("%s (%s / %s)", hp, strings.Join(r.DeprecatedProtocols, ","), depCiph))
		}
		var wcReasons []string
		if len(r.WeakCiphers) > 0 {
			wcReasons = append(wcReasons, "WeakCipher="+strings.Join(r.WeakCiphers, ","))
		}
		if r.WeakKey {
			wcReasons = append(wcReasons, fmt.Sprintf("WeakKey=%s-%d", r.KeyAlgorithm, r.KeyBits))
		}
		if r.WeakSignature {
			wcReasons = append(wcReasons, "WeakSig="+r.SignatureAlgorithm)
		}
		if len(wcReasons) > 0 {
			if weakCryptoAsset == "" {
				weakCryptoAsset = r.URL
			}
			weakCryptoHosts = append(weakCryptoHosts, hp)
			weakCryptoEv = append(weakCryptoEv, fmt.Sprintf("%s (%s)", hp, strings.Join(wcReasons, ", ")))
		}
		if r.SelfSigned || r.HostnameMismatch || r.UntrustedChain {
			if trustAsset == "" {
				trustAsset = r.URL
			}
			var trTags []string
			if r.SelfSigned {
				trTags = append(trTags, "Self-Signed")
			}
			if r.HostnameMismatch {
				trTags = append(trTags, "SAN-Mismatch")
			}
			if r.UntrustedChain && !r.SelfSigned {
				trTags = append(trTags, "Untrusted-Issuer")
			}
			trustHosts = append(trustHosts, hp)
			trustEv = append(trustEv, fmt.Sprintf("%s [%s]", hp, strings.Join(trTags, "+")))
		}
	}

	lblFor := func(hosts []string, noun string) string {
		if len(hosts) == 1 {
			return hosts[0]
		}
		return fmt.Sprintf("%d %s", len(hosts), noun)
	}
	capSlice := func(items []string, n int) []string {
		if len(items) > n {
			return items[:n]
		}
		return items
	}
	if len(expHosts) > 0 {
		findings = append(findings, TlsPostureFindingGo{
			Agent: "DEADHAND-TLS-Audit", Title: fmt.Sprintf("Expired SSL/TLS Certificate (%s)", lblFor(expHosts, "HTTPS Hosts")),
			Category: "Cryptographic Failure (TLS)", Severity: "Medium", CVSS: 5.3,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", CWE: "CWE-298", OWASP: "A02:2021 - Cryptographic Failures",
			Asset: expAsset, Evidence: strings.Join(capSlice(expEv, 8), " | "),
			Description: "Serverning SSL/TLS sertifikati amal qilish muddati tugagan.",
			Remediation: "ACME / CA orqali SSL/TLS sertifikatni darhol yangilang.", QoD: 98,
		})
	}
	if len(depHosts) > 0 {
		findings = append(findings, TlsPostureFindingGo{
			Agent: "DEADHAND-TLS-Audit", Title: fmt.Sprintf("Deprecated TLS Protocol Enabled (%s)", lblFor(depHosts, "HTTPS Hosts")),
			Category: "Cryptographic Failure (TLS)", Severity: "Medium", CVSS: 5.3,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", CWE: "CWE-326", OWASP: "A02:2021 - Cryptographic Failures",
			Asset: depAsset, Evidence: strings.Join(capSlice(depEv, 8), " | "),
			Description: "Serverda eskirgan TLS 1.0 yoki TLS 1.1 kriptografik protokollari yoqilgan.",
			Remediation: "Faqat TLSv1.2 va TLSv1.3 protokollariga ruxsat bering.", QoD: 98,
		})
	}
	if len(weakCryptoHosts) > 0 {
		findings = append(findings, TlsPostureFindingGo{
			Agent: "DEADHAND-TLS-Audit", Title: fmt.Sprintf("Weak TLS Cipher Suite or Certificate Cryptography (%s)", lblFor(weakCryptoHosts, "HTTPS Hosts")),
			Category: "Cryptographic Failure (TLS)", Severity: "Medium", CVSS: 5.9,
			Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", CWE: "CWE-327", OWASP: "A02:2021 - Cryptographic Failures",
			Asset: weakCryptoAsset, Evidence: strings.Join(capSlice(weakCryptoEv, 8), " | "),
			Description: "Server zaif TLS shifr (RC4/3DES), RSA < 2048-bit kalit yoki eskirgan SHA-1/MD5 imzo algoritmidan foydalanmoqda.",
			Remediation: "AEAD shifrlarga (AES-GCM / ChaCha20-Poly1305) va RSA-2048+ / ECDSA P-256 SHA-256 sertifikatga o'ting.", QoD: 96,
		})
	}
	if len(soonHosts) > 0 {
		findings = append(findings, TlsPostureFindingGo{
			Agent: "DEADHAND-TLS-Audit", Title: fmt.Sprintf("SSL/TLS Certificate Expiring Within 14 Days (%s)", lblFor(soonHosts, "HTTPS Hosts")),
			Category: "Certificate Lifecycle Warning", Severity: "Low", CVSS: 3.1,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", CWE: "CWE-298", OWASP: "A02:2021 - Cryptographic Failures",
			Asset: soonAsset, Evidence: strings.Join(capSlice(soonEv, 8), " | "),
			Description: "SSL/TLS sertifikatining amal qilish muddati 14 kundan kam qolgan.",
			Remediation: "ACME / Certbot avto-yangilanish xizmatini tekshiring va sertifikatni oldindan yangilang.", QoD: 95,
		})
	}
	if len(trustHosts) > 0 {
		findings = append(findings, TlsPostureFindingGo{
			Agent: "DEADHAND-TLS-Audit", Title: fmt.Sprintf("Untrusted / Self-Signed / Mismatched SSL Certificate (%s)", lblFor(trustHosts, "Subdomains")),
			Category: "Cryptographic / Certificate Misconfiguration", Severity: "Low", CVSS: 3.7,
			Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", CWE: "CWE-295", OWASP: "A02:2021 - Cryptographic Failures",
			Asset: trustAsset, Evidence: fmt.Sprintf("Affected Hosts (%d): %s", len(trustHosts), strings.Join(capSlice(trustEv, 8), ", ")),
			Description: "Serverda o'z-o'ziga imzolangan (Self-Signed), ishonchsiz CA yoki SAN ro'yxatiga mos kelmaydigan SSL sertifikat o'rnatilgan.",
			Remediation: "Rasmiy CA tomonidan imzolangan va barcha subdomenlarni (SAN) qamrab oluvchi sertifikat o'rnating.", QoD: 96,
		})
	}
	return findings
}

func AuditTlsPostureBatchGo(req *TlsPostureBatchReqGo) (*TlsPostureBatchReportGo, error) {
	if req == nil || len(req.Targets) == 0 {
		return &TlsPostureBatchReportGo{ABI: 1000, Results: []TlsHostPostureResultGo{}, Findings: []TlsPostureFindingGo{}}, nil
	}
	tms := req.TimeoutMs
	if tms <= 0 {
		tms = 2800
	}
	conc := req.Concurrency
	if conc <= 0 || conc > 16 {
		conc = 8
	}
	px := strings.TrimSpace(req.ProxyURL)
	if px == "" {
		px = getSocketProxyUrlGo()
	}

	results := make([]TlsHostPostureResultGo, len(req.Targets))
	valid := make([]bool, len(req.Targets))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for idx, tgt := range req.Targets {
		wg.Add(1)
		go func(i int, item TlsPostureTargetGo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if r := auditSingleTlsTargetGo(item, req.VhostIPMap, px, req.InScope, req.OutOfScope, tms); r != nil {
				results[i] = *r
				valid[i] = true
			}
		}(idx, tgt)
	}
	wg.Wait()

	compact := make([]TlsHostPostureResultGo, 0, len(req.Targets))
	for i, ok := range valid {
		if ok {
			compact = append(compact, results[i])
		}
	}
	findings := buildTlsBatchFindingsGo(compact)
	if findings == nil {
		findings = []TlsPostureFindingGo{}
	}
	return &TlsPostureBatchReportGo{ABI: 1000, Results: compact, Findings: findings}, nil
}

func AuditTlsPostureBatchFromBytesGo(raw []byte) (*TlsPostureBatchReportGo, error) {
	var req TlsPostureBatchReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return AuditTlsPostureBatchGo(&req)
}

func RunTlsPostureBatchFromFileGo(jsonPath string) (*TlsPostureBatchReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	return AuditTlsPostureBatchFromBytesGo(raw)
}

type K8sLiveTargetGo struct {
	URL         string `json:"url"`
	BearerToken string `json:"bearer_token,omitempty"`
}

type K8sLiveAuditReqGo struct {
	Targets              []K8sLiveTargetGo `json:"targets,omitempty"`
	URL                  string            `json:"url,omitempty"`
	BearerToken          string            `json:"bearer_token,omitempty"`
	InspectRuntimeOci    bool              `json:"inspect_runtime_oci,omitempty"`
	RegistryBearerToken  string            `json:"registry_bearer_token,omitempty"`
	RegistryInsecureHTTP bool              `json:"registry_insecure_http,omitempty"`
	ProxyURL             string            `json:"proxy_url,omitempty"`
	VhostIPMap           map[string]string `json:"vhost_ip_map,omitempty"`
	InScope              []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope           []string          `json:"out_of_scope,omitempty"`
	TimeoutMs            int               `json:"timeout_ms,omitempty"`
}

type K8sWorkloadLineageGo struct {
	Pod              string `json:"pod"`
	Container        string `json:"container"`
	Image            string `json:"image"`
	ImageID          string `json:"image_id,omitempty"`
	ImageDigest      string `json:"image_digest,omitempty"`
	OciRegistryRef   string `json:"oci_registry_ref,omitempty"`
	OciInspected     bool   `json:"oci_inspected"`
	PackageCount     int    `json:"package_count,omitempty"`
	OsRelease        string `json:"os_release,omitempty"`
	RunsAsRoot       bool   `json:"runs_as_root,omitempty"`
	SignaturePresent bool   `json:"signature_present,omitempty"`
	GitRevision      string `json:"git_revision,omitempty"`
	GitRepository    string `json:"git_repository,omitempty"`
}

type K8sClusterPostureResultGo struct {
	URL                   string                 `json:"url"`
	Reachable             bool                   `json:"reachable"`
	Soft200DecoyRejected  bool                   `json:"soft200_decoy_rejected,omitempty"`
	GitVersion            string                 `json:"git_version,omitempty"`
	AnonymousNamespaces   bool                   `json:"anonymous_namespaces"`
	AnonymousRbac         bool                   `json:"anonymous_rbac"`
	AnonymousPods         bool                   `json:"anonymous_pods"`
	Namespaces            []string               `json:"namespaces,omitempty"`
	WildcardAdminBindings []string               `json:"wildcard_admin_bindings,omitempty"`
	PrivilegedPods        []string               `json:"privileged_pods,omitempty"`
	WorkloadLineage       []K8sWorkloadLineageGo `json:"workload_lineage,omitempty"`
}

type K8sLiveAuditReportGo struct {
	ABI      int                         `json:"abi"`
	Clusters []K8sClusterPostureResultGo `json:"clusters"`
	Findings []TlsPostureFindingGo       `json:"findings"`
}

type k8sVersionDocGo struct {
	Major      string `json:"major"`
	Minor      string `json:"minor"`
	GitVersion string `json:"gitVersion"`
	Platform   string `json:"platform"`
}

type k8sMetaGo struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type k8sNamespaceListDocGo struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Items      []struct {
		Metadata k8sMetaGo `json:"metadata"`
	} `json:"items"`
}

type k8sClusterRoleBindingListDocGo struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Items      []struct {
		Metadata k8sMetaGo `json:"metadata"`
		RoleRef  struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"roleRef"`
		Subjects []struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"subjects"`
	} `json:"items"`
}

type k8sContainerSpecGo struct {
	Name            string `json:"name"`
	Image           string `json:"image,omitempty"`
	SecurityContext *struct {
		Privileged               *bool `json:"privileged"`
		AllowPrivilegeEscalation *bool `json:"allowPrivilegeEscalation"`
	} `json:"securityContext"`
}

type k8sPodListDocGo struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Items      []struct {
		Metadata k8sMetaGo `json:"metadata"`
		Spec     struct {
			HostNetwork    bool                 `json:"hostNetwork"`
			HostPID        bool                 `json:"hostPID"`
			HostIPC        bool                 `json:"hostIPC"`
			Containers     []k8sContainerSpecGo `json:"containers"`
			InitContainers []k8sContainerSpecGo `json:"initContainers"`
			Volumes        []struct {
				Name     string `json:"name"`
				HostPath *struct {
					Path string `json:"path"`
				} `json:"hostPath"`
			} `json:"volumes"`
		} `json:"spec"`
		Status struct {
			ContainerStatuses []struct {
				Name    string `json:"name"`
				Image   string `json:"image"`
				ImageID string `json:"imageID"`
			} `json:"containerStatuses"`
		} `json:"status"`
	} `json:"items"`
}

func resolveK8sContainerOciRefGo(specImg string, statusImg string, imageID string) (string, string) {
	extractDigest := func(s string) string {
		low := strings.ToLower(strings.TrimSpace(s))
		idx := strings.Index(low, "sha256:")
		if idx < 0 || idx+71 > len(low) {
			return ""
		}
		cand := low[idx : idx+71]
		if isValidOciTagOrDigestGo(cand) {
			return cand
		}
		return ""
	}
	digest := extractDigest(imageID)
	if digest == "" {
		digest = extractDigest(statusImg)
	}
	if digest == "" {
		digest = extractDigest(specImg)
	}

	stripRuntimePfx := func(s string) string {
		t := strings.TrimSpace(s)
		for _, pfx := range []string{"docker-pullable://", "containerd://", "cri-o://", "oci-registry://", "https://", "http://"} {
			if strings.HasPrefix(strings.ToLower(t), pfx) {
				t = t[len(pfx):]
			}
		}
		return strings.TrimSpace(t)
	}

	candRef := stripRuntimePfx(imageID)
	if !strings.Contains(candRef, "/") {
		candRef = stripRuntimePfx(statusImg)
	}
	if !strings.Contains(candRef, "/") {
		candRef = stripRuntimePfx(specImg)
	}
	if !strings.Contains(candRef, "/") {
		return digest, ""
	}
	repoBase := candRef
	if atIdx := strings.IndexByte(repoBase, '@'); atIdx > 0 {
		repoBase = repoBase[:atIdx]
	} else if slashIdx := strings.IndexByte(repoBase, '/'); slashIdx > 0 {
		afterHost := repoBase[slashIdx:]
		if colIdx := strings.LastIndexByte(afterHost, ':'); colIdx > 0 {
			repoBase = repoBase[:slashIdx+colIdx]
		}
	}
	firstSeg := repoBase[:strings.IndexByte(repoBase, '/')]
	if !strings.Contains(firstSeg, ".") && !strings.Contains(firstSeg, ":") && firstSeg != "localhost" {
		repoBase = "registry-1.docker.io/" + repoBase
	}
	if digest != "" {
		return digest, "oci-registry://" + repoBase + "@" + digest
	}
	return "", "oci-registry://" + candRef
}

func isStrictK8sApiJsonGo(status int, hdr http.Header, body []byte, soft200 bool, baseLen int, jitterThr int, basePrefix string) bool {
	if status != 200 || len(body) < 16 {
		return false
	}
	ct := strings.ToLower(hdr.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") || strings.Contains(ct, "text/html") {
		return false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 16 || trimmed[0] != '{' {
		return false
	}
	lowPfx := strings.ToLower(string(trimmed[:minIntGo(len(trimmed), 96)]))
	if strings.Contains(lowPfx, "<html") || strings.Contains(lowPfx, "<!doctype") {
		return false
	}
	if soft200 {
		diff := len(trimmed) - baseLen
		if diff < 0 {
			diff = -diff
		}
		if diff <= jitterThr && basePrefix != "" && strings.HasPrefix(lowPfx, basePrefix) {
			return false
		}
	}
	return true
}

func k8sReadOnlyGetGo(cli *http.Client, baseURL string, hostHdr string, path string, bearer string) (int, http.Header, []byte, error) {
	req, err := http.NewRequest("GET", baseURL+path, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	if hostHdr != "" {
		req.Host = hostHdr
	}
	req.Header.Set("User-Agent", "DEADHAND-K8s-Audit/0.1.0")
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(bearer) != "" {
		tok := strings.TrimSpace(bearer)
		if !strings.HasPrefix(strings.ToLower(tok), "bearer ") {
			tok = "Bearer " + tok
		}
		req.Header.Set("Authorization", tok)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
	return resp.StatusCode, resp.Header, raw, nil
}

func auditSingleK8sLiveTargetGo(
	tgt K8sLiveTargetGo,
	vhostMap map[string]string,
	proxyURL string,
	inScope []string,
	outOfScope []string,
	timeoutMs int,
) (*K8sClusterPostureResultGo, []TlsPostureFindingGo) {
	cleanRaw := strings.TrimRight(strings.TrimSpace(tgt.URL), "/")
	if cleanRaw == "" {
		return nil, nil
	}
	if !strings.Contains(cleanRaw, "://") {
		if !strings.HasPrefix(cleanRaw, "[") && parseNormalizedIPGo(cleanRaw) != nil && strings.Contains(cleanRaw, ":") {
			cleanRaw = "[" + stripBracketsAndZoneGo(cleanRaw) + "]"
		}
		cleanRaw = "https://" + cleanRaw
	}
	pu, err := url.Parse(cleanRaw)
	if err != nil || pu.Hostname() == "" {
		return nil, nil
	}
	sch := strings.ToLower(pu.Scheme)
	if sch != "http" && sch != "https" {
		return nil, nil
	}
	dispHost := stripBracketsAndZoneGo(pu.Hostname())
	port := 6443
	if pStr := pu.Port(); pStr != "" {
		if pn, pErr := strconv.Atoi(pStr); pErr == nil && pn > 0 {
			port = pn
		}
	} else if sch == "https" {
		port = 443
	} else {
		port = 80
	}
	connHost := dispHost
	if strings.TrimSpace(proxyURL) == "" && len(vhostMap) > 0 {
		if mapped := strings.TrimSpace(vhostMap[strings.ToLower(dispHost)]); mapped != "" {
			connHost = stripBracketsAndZoneGo(mapped)
		}
	}
	if isCloudMetadataAddrGo(dispHost) || isCloudMetadataAddrGo(connHost) {
		return nil, nil
	}
	if (len(inScope) > 0 || len(outOfScope) > 0) && !isHostInScopeReconGo(normalizeHostTokenGo(dispHost), inScope, outOfScope) {
		return nil, nil
	}

	dur := time.Duration(timeoutMs) * time.Millisecond
	sni := resolveTlsServerNameForProbeGo(connHost, dispHost)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: sni},
		DisableKeepAlives: false,
		MaxIdleConns:      4,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			return dialSocketWithProxyGo(addr, proxyURL, dur)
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

	dialBase := fmt.Sprintf("%s://%s", sch, net.JoinHostPort(connHost, strconv.Itoa(port)))
	dispBase := fmt.Sprintf("%s://%s", sch, joinDispHostPortGo(dispHost, port))
	hostHdr := ""
	if !strings.EqualFold(connHost, dispHost) {
		hostHdr = normalizeHttpHostHeaderGo(dispHost, sch, port)
	}

	out := &K8sClusterPostureResultGo{URL: dispBase}
	var findings []TlsPostureFindingGo

	// Dual-Baseline Soft-200 Calibration on 2 deterministic nonexistent routes
	st1, hdr1, b1, e1 := k8sReadOnlyGetGo(cli, dialBase, hostHdr, "/deadhand-k8s-nonexistent-99182-a", "")
	if e1 != nil {
		return out, nil
	}
	out.Reachable = true
	st2, _, b2, _ := k8sReadOnlyGetGo(cli, dialBase, hostHdr, "/deadhand-k8s-nonexistent-99182-b", "")
	t1 := bytes.TrimSpace(b1)
	t2 := bytes.TrimSpace(b2)
	baseJitter := len(t1) - len(t2)
	if baseJitter < 0 {
		baseJitter = -baseJitter
	}
	jitterThr := maxIntDemuxGo(500, maxIntDemuxGo(baseJitter*4, int(float64(len(t1))*0.12)))
	soft200 := st1 == 200 && st2 == 200
	basePfx := ""
	if len(t1) > 0 {
		basePfx = strings.ToLower(string(t1[:minIntGo(len(t1), 32)]))
	}
	if soft200 && (strings.Contains(strings.ToLower(hdr1.Get("Content-Type")), "text/html") || strings.Contains(basePfx, "<html") || strings.Contains(basePfx, "<!doctype")) {
		out.Soft200DecoyRejected = true
	}

	inspectK8sEndpointsGo(cli, dialBase, dispBase, hostHdr, tgt.BearerToken, soft200, len(t1), jitterThr, basePfx, out, &findings)
	return out, findings
}

func inspectK8sEndpointsGo(
	cli *http.Client,
	dialBase string,
	dispBase string,
	hostHdr string,
	bearer string,
	soft200 bool,
	baseLen int,
	jitterThr int,
	basePfx string,
	out *K8sClusterPostureResultGo,
	findings *[]TlsPostureFindingGo,
) {
	// 1. /version
	vSt, vHdr, vBody, vErr := k8sReadOnlyGetGo(cli, dialBase, hostHdr, "/version", "")
	if (vErr != nil || vSt != 200) && strings.TrimSpace(bearer) != "" {
		vSt, vHdr, vBody, vErr = k8sReadOnlyGetGo(cli, dialBase, hostHdr, "/version", bearer)
	}
	if vErr == nil && isStrictK8sApiJsonGo(vSt, vHdr, vBody, soft200, baseLen, jitterThr, basePfx) {
		var vd k8sVersionDocGo
		if json.Unmarshal(vBody, &vd) == nil && strings.HasPrefix(vd.GitVersion, "v") && (vd.Major != "" || vd.Platform != "") {
			out.GitVersion = truncStrGo(vd.GitVersion, 48)
		}
	}

	// 2. /api/v1/namespaces (strictly anonymous posture verification)
	nsSt, nsHdr, nsBody, nsErr := k8sReadOnlyGetGo(cli, dialBase, hostHdr, "/api/v1/namespaces", "")
	if nsErr == nil && isStrictK8sApiJsonGo(nsSt, nsHdr, nsBody, soft200, baseLen, jitterThr, basePfx) {
		var nsDoc k8sNamespaceListDocGo
		if json.Unmarshal(nsBody, &nsDoc) == nil && nsDoc.APIVersion == "v1" && nsDoc.Kind == "NamespaceList" && nsDoc.Items != nil {
			out.AnonymousNamespaces = true
			for _, it := range nsDoc.Items {
				if it.Metadata.Name != "" && len(out.Namespaces) < 12 {
					out.Namespaces = append(out.Namespaces, it.Metadata.Name)
				}
			}
			nsEv := fmt.Sprintf("Anonymous GET /api/v1/namespaces -> HTTP 200 (apiVersion=v1, kind=NamespaceList, count=%d: %s)", len(nsDoc.Items), strings.Join(out.Namespaces, ","))
			*findings = append(*findings, TlsPostureFindingGo{
				Agent: "DEADHAND-Cloud-K8s", Title: fmt.Sprintf("[CONFIRMED] Anonymous Kubernetes API Server Access (%s)", dispBase),
				Category: "Container / Cluster Exposure", Severity: "Critical", CVSS: 9.6,
				Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", CWE: "CWE-306", OWASP: "A05:2021 - Security Misconfiguration",
				Asset: dispBase + "/api/v1/namespaces", Evidence: truncStrGo(nsEv, 220),
				Description: "Kubernetes API Server `--anonymous-auth=true` va noto'g'ri RBAC sababli autentifikatsiyasiz klaster namespace'larini qaytarmoqda.",
				Remediation: "`kube-apiserver` da `--anonymous-auth=false` va `--authorization-mode=Node,RBAC` sozlamalarini yoqing.", QoD: 99,
			})
		}
	}

	// 3. /apis/rbac.authorization.k8s.io/v1/clusterrolebindings
	rbPath := "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
	rbAnon := true
	rbSt, rbHdr, rbBody, rbErr := k8sReadOnlyGetGo(cli, dialBase, hostHdr, rbPath, "")
	if (rbErr != nil || rbSt != 200) && strings.TrimSpace(bearer) != "" {
		rbAnon = false
		rbSt, rbHdr, rbBody, rbErr = k8sReadOnlyGetGo(cli, dialBase, hostHdr, rbPath, bearer)
	}
	if rbErr == nil && isStrictK8sApiJsonGo(rbSt, rbHdr, rbBody, soft200, baseLen, jitterThr, basePfx) {
		var rbDoc k8sClusterRoleBindingListDocGo
		if json.Unmarshal(rbBody, &rbDoc) == nil && strings.HasPrefix(rbDoc.APIVersion, "rbac.authorization.k8s.io/") && rbDoc.Kind == "ClusterRoleBindingList" && rbDoc.Items != nil {
			if rbAnon {
				out.AnonymousRbac = true
			}
			for _, b := range rbDoc.Items {
				roleName := strings.TrimSpace(b.RoleRef.Name)
				if roleName != "cluster-admin" && roleName != "*" && !strings.HasSuffix(roleName, ":admin") {
					continue
				}
				for _, subj := range b.Subjects {
					sn := strings.TrimSpace(subj.Name)
					sk := strings.TrimSpace(subj.Kind)
					overbroad := sn == "system:anonymous" || sn == "system:unauthenticated" ||
						sn == "system:authenticated" || sn == "system:serviceaccounts" ||
						strings.HasPrefix(sn, "system:serviceaccounts:") ||
						(strings.EqualFold(sk, "ServiceAccount") && sn == "default")
					if overbroad {
						descB := fmt.Sprintf("%s -> %s (%s:%s)", b.Metadata.Name, roleName, sk, sn)
						if len(out.WildcardAdminBindings) < 12 {
							out.WildcardAdminBindings = append(out.WildcardAdminBindings, descB)
						}
					}
				}
			}
			if len(out.WildcardAdminBindings) > 0 {
				*findings = append(*findings, TlsPostureFindingGo{
					Agent: "DEADHAND-Cloud-K8s", Title: fmt.Sprintf("[CONFIRMED] Over-Permissive Kubernetes cluster-admin RBAC Binding (%s)", dispBase),
					Category: "Kubernetes RBAC Privilege Escalation", Severity: "Critical", CVSS: 9.8,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", CWE: "CWE-269", OWASP: "A01:2021 - Broken Access Control",
					Asset: dispBase + rbPath, Evidence: "ClusterRoleBindingList: " + truncStrGo(strings.Join(out.WildcardAdminBindings, "; "), 200),
					Description: "Kubernetes klasterida `cluster-admin` roli anonim, autentifikatsiyalangan umumiy guruh yoki `default` ServiceAccount ga bog'langan.",
					Remediation: "Ortiqcha `cluster-admin` `ClusterRoleBinding` yozuvlarini olib tashlang va namespace-cheklangan `RoleBinding` qo'llang.", QoD: 99,
				})
			} else if rbAnon && !out.AnonymousNamespaces {
				*findings = append(*findings, TlsPostureFindingGo{
					Agent: "DEADHAND-Cloud-K8s", Title: fmt.Sprintf("[CONFIRMED] Anonymous Kubernetes RBAC Policy Disclosure (%s)", dispBase),
					Category: "Kubernetes RBAC Misconfiguration", Severity: "High", CVSS: 8.2,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CWE: "CWE-284", OWASP: "A01:2021 - Broken Access Control",
					Asset: dispBase + rbPath, Evidence: fmt.Sprintf("Anonymous GET %s -> HTTP 200 (count=%d)", rbPath, len(rbDoc.Items)),
					Description: "Kubernetes RBAC `ClusterRoleBindingList` siyosatlari anonim so'rovlar uchun ochiq qoldirilgan.",
					Remediation: "`system:anonymous` va `system:unauthenticated` subyektlaridan RBAC o'qish ruxsatlarini olib tashlang.", QoD: 98,
				})
			}
		}
	}
	inspectK8sPodsEndpointGo(cli, dialBase, dispBase, hostHdr, bearer, soft200, baseLen, jitterThr, basePfx, out, findings)
}

func inspectK8sPodsEndpointGo(
	cli *http.Client,
	dialBase string,
	dispBase string,
	hostHdr string,
	bearer string,
	soft200 bool,
	baseLen int,
	jitterThr int,
	basePfx string,
	out *K8sClusterPostureResultGo,
	findings *[]TlsPostureFindingGo,
) {
	podPath := "/api/v1/pods?limit=5"
	podAnon := true
	pSt, pHdr, pBody, pErr := k8sReadOnlyGetGo(cli, dialBase, hostHdr, podPath, "")
	if (pErr != nil || pSt != 200) && strings.TrimSpace(bearer) != "" {
		podAnon = false
		pSt, pHdr, pBody, pErr = k8sReadOnlyGetGo(cli, dialBase, hostHdr, podPath, bearer)
	}
	if pErr != nil || !isStrictK8sApiJsonGo(pSt, pHdr, pBody, soft200, baseLen, jitterThr, basePfx) {
		return
	}
	var podDoc k8sPodListDocGo
	if json.Unmarshal(pBody, &podDoc) != nil || podDoc.APIVersion != "v1" || podDoc.Kind != "PodList" || podDoc.Items == nil {
		return
	}
	if podAnon {
		out.AnonymousPods = true
		if !out.AnonymousNamespaces && !out.AnonymousRbac {
			*findings = append(*findings, TlsPostureFindingGo{
				Agent: "DEADHAND-Cloud-K8s", Title: fmt.Sprintf("[CONFIRMED] Anonymous Kubernetes Pod Inventory Access (%s)", dispBase),
				Category: "Container / Cluster Exposure", Severity: "Critical", CVSS: 9.4,
				Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", CWE: "CWE-306", OWASP: "A05:2021 - Security Misconfiguration",
				Asset: dispBase + podPath, Evidence: fmt.Sprintf("Anonymous GET %s -> HTTP 200 (kind=PodList, items=%d)", podPath, len(podDoc.Items)),
				Description: "Kubernetes API Server autentifikatsiyasiz Pod spetsifikatsiyalarini qaytarmoqda.",
				Remediation: "`--anonymous-auth=false` o'rnating va RBAC orqali Pod o'qish huquqlarini cheklang.", QoD: 99,
			})
		}
	}
	for _, pod := range podDoc.Items {
		ns := pod.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		podRef := ns + "/" + pod.Metadata.Name
		var reasons []string
		if pod.Spec.HostPID {
			reasons = append(reasons, "hostPID=true")
		}
		if pod.Spec.HostNetwork && ns != "kube-system" {
			reasons = append(reasons, "hostNetwork=true")
		}
		for _, c := range append(pod.Spec.Containers, pod.Spec.InitContainers...) {
			if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				reasons = append(reasons, "privileged=true("+c.Name+")")
			}
		}
		for _, v := range pod.Spec.Volumes {
			if v.HostPath != nil && v.HostPath.Path != "" {
				hp := strings.TrimSpace(v.HostPath.Path)
				isBenignEtc := hp == "/etc/localtime" || hp == "/etc/timezone" || hp == "/etc/os-release" || hp == "/etc/hosts" || hp == "/etc/resolv.conf"
				if hp == "/" || hp == "/etc" || (strings.HasPrefix(hp, "/etc/") && !isBenignEtc) ||
					hp == "/root" || strings.HasPrefix(hp, "/root/") || strings.HasPrefix(hp, "/var/lib/kubelet") ||
					strings.Contains(hp, "docker.sock") || strings.Contains(hp, "containerd.sock") {
					reasons = append(reasons, "hostPath="+hp)
				}
			}
		}
		if len(reasons) > 0 && len(out.PrivilegedPods) < 12 {
			out.PrivilegedPods = append(out.PrivilegedPods, fmt.Sprintf("%s [%s]", podRef, strings.Join(reasons, ",")))
		}
		annRev, annRepo := extractOciSourceLineageGo(nil, pod.Metadata.Annotations)
		statusByName := make(map[string][2]string, len(pod.Status.ContainerStatuses))
		for _, cs := range pod.Status.ContainerStatuses {
			statusByName[cs.Name] = [2]string{cs.Image, cs.ImageID}
		}
		for _, c := range pod.Spec.Containers {
			if len(out.WorkloadLineage) >= 24 {
				break
			}
			stPair := statusByName[c.Name]
			dig, ociRef := resolveK8sContainerOciRefGo(c.Image, stPair[0], stPair[1])
			imgVal := c.Image
			if imgVal == "" {
				imgVal = stPair[0]
			}
			if imgVal == "" && stPair[1] == "" {
				continue
			}
			out.WorkloadLineage = append(out.WorkloadLineage, K8sWorkloadLineageGo{
				Pod:            podRef,
				Container:      c.Name,
				Image:          imgVal,
				ImageID:        stPair[1],
				ImageDigest:    dig,
				OciRegistryRef: ociRef,
				GitRevision:    annRev,
				GitRepository:  annRepo,
			})
		}
	}
	if len(out.PrivilegedPods) > 0 {
		*findings = append(*findings, TlsPostureFindingGo{
			Agent: "DEADHAND-Cloud-K8s", Title: fmt.Sprintf("[CONFIRMED] Privileged Kubernetes Pod Workload Detected (%s)", dispBase),
			Category: "Kubernetes Pod Security Posture", Severity: "High", CVSS: 8.8,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", CWE: "CWE-250", OWASP: "A05:2021 - Security Misconfiguration",
			Asset: dispBase + podPath, Evidence: "PodList Privileged Specs: " + truncStrGo(strings.Join(out.PrivilegedPods, "; "), 200),
			Description: "Kubernetes klasterida `privileged: true`, `hostPID: true` yoki host runtime soketiga bog'langan Pod ishlamoqda.",
			Remediation: "Kubernetes Pod Security Admission (`enforce=restricted`) yoqing va `privileged: false` o'rnating.", QoD: 98,
		})
	}
}

func AuditK8sLivePostureGo(req *K8sLiveAuditReqGo) (*K8sLiveAuditReportGo, error) {
	if req == nil {
		return &K8sLiveAuditReportGo{ABI: 1000, Clusters: []K8sClusterPostureResultGo{}, Findings: []TlsPostureFindingGo{}}, nil
	}
	targets := make([]K8sLiveTargetGo, 0, len(req.Targets)+1)
	if strings.TrimSpace(req.URL) != "" {
		targets = append(targets, K8sLiveTargetGo{URL: req.URL, BearerToken: req.BearerToken})
	}
	for _, t := range req.Targets {
		if strings.TrimSpace(t.URL) != "" {
			tok := t.BearerToken
			if tok == "" {
				tok = req.BearerToken
			}
			targets = append(targets, K8sLiveTargetGo{URL: t.URL, BearerToken: tok})
		}
	}
	if len(targets) == 0 {
		return &K8sLiveAuditReportGo{ABI: 1000, Clusters: []K8sClusterPostureResultGo{}, Findings: []TlsPostureFindingGo{}}, nil
	}
	tms := req.TimeoutMs
	if tms <= 0 {
		tms = 3200
	}
	px := strings.TrimSpace(req.ProxyURL)
	if px == "" {
		px = getSocketProxyUrlGo()
	}
	var clusters []K8sClusterPostureResultGo
	var findings []TlsPostureFindingGo
	for _, t := range targets {
		cl, fs := auditSingleK8sLiveTargetGo(t, req.VhostIPMap, px, req.InScope, req.OutOfScope, tms)
		if cl != nil {
			if req.InspectRuntimeOci && len(cl.WorkloadLineage) > 0 {
				ociCache := make(map[string]OciArchiveIndeadhandportGo)
				for i := range cl.WorkloadLineage {
					wl := &cl.WorkloadLineage[i]
					if wl.OciRegistryRef == "" {
						continue
					}
					ociRep, cached := ociCache[wl.OciRegistryRef]
					if !cached {
						ociRep = InspectOciRegistryGo(OciRegistryIndeadhandqGo{
							ImageRef:     wl.OciRegistryRef,
							BearerToken:  req.RegistryBearerToken,
							ProxyURL:     px,
							VHostIPMap:   req.VhostIPMap,
							InScopeHosts: req.InScope,
							OutOfScope:   req.OutOfScope,
							InsecureHTTP: req.RegistryInsecureHTTP,
							TimeoutMs:    tms,
						})
						ociCache[wl.OciRegistryRef] = ociRep
					}
					if ociRep.OK {
						wl.OciInspected = true
						wl.PackageCount = ociRep.PackageCount
						wl.OsRelease = truncStrGo(strings.ReplaceAll(ociRep.OsRelease, "\n", "; "), 120)
						wl.RunsAsRoot = ociRep.RunsAsRoot
						wl.SignaturePresent = ociRep.SignaturePresent
						if ociRep.SourceRevision != "" {
							wl.GitRevision = ociRep.SourceRevision
						}
						if ociRep.SourceRepository != "" {
							wl.GitRepository = ociRep.SourceRepository
						}
					}
				}
			}
			clusters = append(clusters, *cl)
		}
		if len(fs) > 0 {
			findings = append(findings, fs...)
		}
	}
	if clusters == nil {
		clusters = []K8sClusterPostureResultGo{}
	}
	if findings == nil {
		findings = []TlsPostureFindingGo{}
	}
	return &K8sLiveAuditReportGo{ABI: 1000, Clusters: clusters, Findings: findings}, nil
}

func AuditK8sLiveFromBytesGo(raw []byte) (*K8sLiveAuditReportGo, error) {
	var req K8sLiveAuditReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return AuditK8sLivePostureGo(&req)
}

func RunK8sLiveFromFileGo(jsonPath string) (*K8sLiveAuditReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	return AuditK8sLiveFromBytesGo(raw)
}
