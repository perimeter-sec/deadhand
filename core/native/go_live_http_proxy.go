// SPECTRE Native Local HTTP/HTTPS Intercepting Proxy Engine (v12.0.0, ABI=1000)
// SPDX-License-Identifier: MIT
// Loopback-only (127.0.0.1) diagnostic proxy with optional local ECDSA P-256 CA TLS inspection.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type ProxyCaptureEvent struct {
	Type        string   `json:"type"`
	Seq         uint64   `json:"seq,omitempty"`
	Timestamp   string   `json:"ts,omitempty"`
	Addr        string   `json:"addr,omitempty"`
	Mitm        bool     `json:"mitm,omitempty"`
	CACertPath  string   `json:"ca_cert,omitempty"`
	Method      string   `json:"method,omitempty"`
	URL         string   `json:"url,omitempty"`
	Host        string   `json:"host,omitempty"`
	Status      int      `json:"status,omitempty"`
	Length      int64    `json:"length,omitempty"`
	DurationMs  int64    `json:"duration_ms,omitempty"`
	ContentType string   `json:"content_type,omitempty"`
	Params      []string `json:"params,omitempty"`
	ReqHeaders  string   `json:"req_headers,omitempty"`
	ReqBody     string   `json:"req_body,omitempty"`
	RespPreview string   `json:"resp_preview,omitempty"`
}

type localProxyCA struct {
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	certPath string
	leafMap  sync.Map
	leafCnt  atomic.Int32
}

func loadOrCreateLocalProxyCA(caDir string) (*localProxyCA, error) {
	if strings.TrimSpace(caDir) == "" {
		caDir = os.TempDir()
	}
	if err := os.MkdirAll(caDir, 0700); err != nil {
		return nil, err
	}
	crtPath := filepath.Join(caDir, "spectre_proxy_ca.crt")
	keyPath := filepath.Join(caDir, "spectre_proxy_ca.key")

	if crtPem, e1 := os.ReadFile(crtPath); e1 == nil {
		if keyPem, e2 := os.ReadFile(keyPath); e2 == nil {
			pair, e3 := tls.X509KeyPair(crtPem, keyPem)
			if e3 == nil && len(pair.Certificate) > 0 {
				parsed, e4 := x509.ParseCertificate(pair.Certificate[0])
				if e4 == nil {
					if ecKey, ok := pair.PrivateKey.(*ecdsa.PrivateKey); ok {
						return &localProxyCA{cert: parsed, key: ecKey, certPath: crtPath}, nil
					}
				}
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "SPECTRE Studio Local Inspection Root CA",
			Organization: []string{"SPECTRE Workstation Local Diagnostics"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDer, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	crtBuf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBuf := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})
	if err := os.WriteFile(crtPath, crtBuf, 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyBuf, 0600); err != nil {
		return nil, err
	}
	return &localProxyCA{cert: parsed, key: priv, certPath: crtPath}, nil
}

func (ca *localProxyCA) issueLeafCert(hostOnly string) (*tls.Certificate, error) {
	cleanHost := strings.ToLower(strings.Trim(hostOnly, "[]"))
	if cleanHost == "" {
		cleanHost = "localhost"
	}
	if cached, ok := ca.leafMap.Load(cleanHost); ok {
		return cached.(*tls.Certificate), nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cleanHost},
		NotBefore:    now,
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{cleanHost}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &priv.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  priv,
		Leaf:        tmpl,
	}
	if ca.leafCnt.Add(1) <= 512 {
		ca.leafMap.Store(cleanHost, leaf)
	}
	return leaf, nil
}

type liveProxyServer struct {
	listenAddr    string
	listenPort    string
	upstreamProxy string
	mitm          bool
	ca            *localProxyCA
	transport     *http.Transport
	emitMu        sync.Mutex
	seq           atomic.Uint64
}

type readCloserPair struct {
	io.Reader
	io.Closer
}

func (p *liveProxyServer) isBlockedIP(ip net.IP, port string) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	ipStr := strings.ToLower(ip.String())
	if ip.IsLinkLocalUnicast() || ipStr == "169.254.169.254" || ipStr == "100.100.100.200" || ipStr == "fd00:ec2::254" {
		return true
	}
	if ip.IsLoopback() && port == p.listenPort {
		return true
	}
	return false
}

func (p *liveProxyServer) emit(ev ProxyCaptureEvent) {
	p.emitMu.Lock()
	defer p.emitMu.Unlock()
	if b, err := json.Marshal(ev); err == nil {
		_, _ = os.Stdout.Write(append(b, '\n'))
	}
}

func isNoisyBinaryAssetGo(u *url.URL, ct string) bool {
	ctLow := strings.ToLower(ct)
	if strings.HasPrefix(ctLow, "image/") || strings.HasPrefix(ctLow, "font/") || strings.HasPrefix(ctLow, "video/") || strings.HasPrefix(ctLow, "audio/") {
		return true
	}
	pathLow := strings.ToLower(u.Path)
	for _, sfx := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3"} {
		if strings.HasSuffix(pathLow, sfx) {
			return true
		}
	}
	return false
}

func stripHopHeadersGo(h http.Header) {
	for _, k := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(k)
	}
}

func formatHeaderPreviewGo(h http.Header, skipHost bool) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		if skipHost && strings.EqualFold(k, "Host") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		vals := h.Values(k)
		line := k + ": " + strings.Join(vals, "; ")
		if sb.Len()+len(line) > 3072 {
			break
		}
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(line)
	}
	return sb.String()
}

func ensureHostPortGo(rawHost string, defaultPort string) string {
	t := strings.TrimSpace(rawHost)
	if t == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(t); err == nil {
		return t
	}
	clean := strings.Trim(t, "[]")
	return net.JoinHostPort(clean, defaultPort)
}

func (p *liveProxyServer) isBlockedTarget(hostPort string) bool {
	h, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		h = hostPort
	}
	hLow := strings.ToLower(strings.Trim(h, "[]"))
	if hLow == "169.254.169.254" || hLow == "100.100.100.200" || hLow == "fd00:ec2::254" || hLow == "metadata.google.internal" {
		return true
	}
	if hLow == "localhost" && port == p.listenPort {
		return true
	}
	if ip := net.ParseIP(hLow); ip != nil {
		return p.isBlockedIP(ip, port)
	}
	return false
}

func (p *liveProxyServer) dialSafeUpstream(ctx context.Context, addr string) (net.Conn, error) {
	if p.isBlockedTarget(addr) {
		return nil, errors.New("proxy target blocked by loopback/metadata guard")
	}
	h, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	cleanH := strings.Trim(h, "[]")
	if strings.TrimSpace(p.upstreamProxy) != "" {
		return dialExplicitOrGlobalProxyTcpGo(addr, p.upstreamProxy, 8*time.Second)
	}
	d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	if parsedIP := net.ParseIP(cleanH); parsedIP != nil {
		if p.isBlockedIP(parsedIP, port) {
			return nil, errors.New("proxy target ip blocked by loopback/metadata guard")
		}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(parsedIP.String(), port))
	}
	ips, rErr := net.DefaultResolver.LookupIPAddr(ctx, cleanH)
	if rErr != nil || len(ips) == 0 {
		return nil, errors.New("dns resolution failed")
	}
	hLow := strings.ToLower(cleanH)
	isExplicitLocalhost := hLow == "localhost" || strings.HasSuffix(hLow, ".localhost")
	for _, ipa := range ips {
		if (!isExplicitLocalhost && ipa.IP.IsLoopback()) || p.isBlockedIP(ipa.IP, port) {
			return nil, errors.New("dns rebinding to loopback/metadata blocked")
		}
	}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].IP.String(), port))
}

func extractQueryKeysGo(u *url.URL) []string {
	if u == nil || u.RawQuery == "" {
		return nil
	}
	q := u.Query()
	out := make([]string, 0, len(q))
	for k := range q {
		if len(k) > 0 && len(k) <= 64 {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}

func (p *liveProxyServer) roundTripAndCapture(req *http.Request, schemeOverride string, hostOverride string) (*http.Response, error) {
	t0 := time.Now()
	outURL := *req.URL
	if schemeOverride != "" {
		outURL.Scheme = schemeOverride
	}
	if outURL.Scheme == "" {
		outURL.Scheme = "http"
	}
	if hostOverride != "" {
		outURL.Host = hostOverride
	} else if outURL.Host == "" {
		outURL.Host = req.Host
	}
	defPort := "80"
	if outURL.Scheme == "https" {
		defPort = "443"
	}
	hpCheck := ensureHostPortGo(outURL.Host, defPort)
	if p.isBlockedTarget(hpCheck) {
		return nil, errors.New("proxy target blocked by loopback/metadata guard")
	}

	var reqPreview []byte
	var rawBody []byte
	if req.Body != nil {
		rawBody, _ = io.ReadAll(io.LimitReader(req.Body, 2*1024*1024))
		_ = req.Body.Close()
		if len(rawBody) > 8192 {
			reqPreview = rawBody[:8192]
		} else {
			reqPreview = rawBody
		}
	}

	var reqReader io.Reader
	if len(rawBody) > 0 {
		reqReader = bytes.NewReader(rawBody)
	}
	upReq, err := http.NewRequest(req.Method, outURL.String(), reqReader)
	if err != nil {
		return nil, err
	}
	upReq.ContentLength = int64(len(rawBody))
	upReq.Header = req.Header.Clone()
	stripHopHeadersGo(upReq.Header)
	upReq.Header.Del("Accept-Encoding")
	reqHdrText := formatHeaderPreviewGo(upReq.Header, true)

	resp, err := p.transport.RoundTrip(upReq)
	if err != nil {
		return nil, err
	}
	origBody := resp.Body
	respBytes, _ := io.ReadAll(io.LimitReader(origBody, 4*1024*1024+1))
	stripHopHeadersGo(resp.Header)
	bodyLenReport := int64(len(respBytes))
	if len(respBytes) <= 4*1024*1024 {
		_ = origBody.Close()
		resp.ContentLength = int64(len(respBytes))
		resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(respBytes)))
		resp.Body = io.NopCloser(bytes.NewReader(respBytes))
	} else {
		if resp.ContentLength > 0 {
			bodyLenReport = resp.ContentLength
		} else {
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
		}
		resp.Body = readCloserPair{
			Reader: io.MultiReader(bytes.NewReader(respBytes), origBody),
			Closer: origBody,
		}
	}

	ct := resp.Header.Get("Content-Type")
	if !isNoisyBinaryAssetGo(&outURL, ct) {
		prevStr := truncateValidUTF8Go(string(respBytes), 6144)
		respFull := fmt.Sprintf("HTTP/1.1 %s\n%s\n\n%s", resp.Status, formatHeaderPreviewGo(resp.Header, false), prevStr)
		p.emit(ProxyCaptureEvent{
			Type:        "proxy_entry",
			Seq:         p.seq.Add(1),
			Timestamp:   time.Now().Format("15:04:05"),
			Method:      req.Method,
			URL:         outURL.String(),
			Host:        outURL.Hostname(),
			Status:      resp.StatusCode,
			Length:      bodyLenReport,
			DurationMs:  time.Since(t0).Milliseconds(),
			ContentType: ct,
			Params:      extractQueryKeysGo(&outURL),
			ReqHeaders:  reqHdrText,
			ReqBody:     string(reqPreview),
			RespPreview: respFull,
		})
	}
	return resp, nil
}
func (p *liveProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := ensureHostPortGo(r.Host, "443")
	if p.isBlockedTarget(target) {
		http.Error(w, "Blocked by SPECTRE Loopback/Metadata Guard", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}

	if !p.mitm || p.ca == nil {
		ctxT, cancelT := context.WithTimeout(r.Context(), 8*time.Second)
		upConn, err := p.dialSafeUpstream(ctxT, target)
		cancelT()
		if err != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			_ = clientConn.Close()
			return
		}
		_ = clientConn.SetDeadline(time.Now().Add(60 * time.Second))
		_ = upConn.SetDeadline(time.Now().Add(60 * time.Second))
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		hostOnly, _, _ := net.SplitHostPort(target)
		p.emit(ProxyCaptureEvent{
			Type:        "proxy_entry",
			Seq:         p.seq.Add(1),
			Timestamp:   time.Now().Format("15:04:05"),
			Method:      "CONNECT",
			URL:         "https://" + target,
			Host:        hostOnly,
			Status:      200,
			ContentType: "tls/tunnel",
			RespPreview: "TLS Tunnel Pass-Through (" + target + "). Enable TLS MITM + Local CA to inspect encrypted HTTPS routes.",
		})
		go func() {
			defer clientConn.Close()
			defer upConn.Close()
			_, _ = io.Copy(upConn, clientConn)
		}()
		go func() {
			defer clientConn.Close()
			defer upConn.Close()
			_, _ = io.Copy(clientConn, upConn)
		}()
		return
	}

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	hostOnly, portOnly, err := net.SplitHostPort(target)
	if err != nil {
		hostOnly = target
		portOnly = "443"
	}
	leafCert, err := p.ca.issueLeafCert(hostOnly)
	if err != nil {
		_ = clientConn.Close()
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	br := bufio.NewReader(tlsConn)
	hostHeader := hostOnly
	if portOnly != "443" {
		hostHeader = net.JoinHostPort(hostOnly, portOnly)
	}
	for reqIdx := 0; reqIdx < 32; reqIdx++ {
		_ = tlsConn.SetReadDeadline(time.Now().Add(30 * time.Second))
		subReq, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		resp, err := p.roundTripAndCapture(subReq, "https", hostHeader)
		_ = tlsConn.SetWriteDeadline(time.Now().Add(45 * time.Second))
		if err != nil {
			_, _ = tlsConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		wErr := resp.Write(tlsConn)
		_ = resp.Body.Close()
		if wErr != nil {
			return
		}
	}
}

func (p *liveProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.Method, http.MethodConnect) {
		p.handleConnect(w, r)
		return
	}
	resp, err := p.roundTripAndCapture(r, "", "")
	if err != nil {
		http.Error(w, "Upstream proxy error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func RunLiveHttpProxyGo(addr string, enableMitm bool, caDir string, upstreamProxy string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return err
	}
	if host != "127.0.0.1" && host != "localhost" {
		return errors.New("live proxy must bind strictly to 127.0.0.1 loopback")
	}
	bindAddr := net.JoinHostPort("127.0.0.1", port)
	var ca *localProxyCA
	caCertPath := ""
	if enableMitm {
		ca, err = loadOrCreateLocalProxyCA(caDir)
		if err != nil {
			return err
		}
		caCertPath = ca.certPath
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return err
	}
	srv := &liveProxyServer{
		listenAddr:    ln.Addr().String(),
		listenPort:    port,
		upstreamProxy: strings.TrimSpace(upstreamProxy),
		mitm:          enableMitm,
		ca:            ca,
	}
	_, actualPort, _ := net.SplitHostPort(srv.listenAddr)
	srv.listenPort = actualPort
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, dialAddr string) (net.Conn, error) {
			if strings.TrimSpace(srv.upstreamProxy) != "" {
				return (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}).DialContext(ctx, "tcp", dialAddr)
			}
			return srv.dialSafeUpstream(ctx, dialAddr)
		},
		ResponseHeaderTimeout: 12 * time.Second,
		MaxIdleConns:          64,
		IdleConnTimeout:       30 * time.Second,
	}
	configureTransportProxyFailClosedGo(tr, srv.upstreamProxy)
	srv.transport = tr
	srv.emit(ProxyCaptureEvent{
		Type:       "proxy_ready",
		Addr:       srv.listenAddr,
		Mitm:       enableMitm,
		CACertPath: caCertPath,
	})
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = ln.Close()
	}()
	err = httpSrv.Serve(ln)
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}


