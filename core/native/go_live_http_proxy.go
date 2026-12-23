// DEADHAND Native Local HTTP/HTTPS Intercepting Proxy Engine (v12.0.0, ABI=1000)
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
	"strconv"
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

var errProxyReqBodyTooLarge = errors.New("request body exceeds 2 MiB proxy capture limit")

func writeAtomic0600FileGo(targetPath string, data []byte) error {
	cleanPath := filepath.Clean(strings.TrimSpace(targetPath))
	if cleanPath == "" || cleanPath == "." || cleanPath == "/" {
		return errors.New("invalid atomic write target path")
	}
	if fi, err := os.Lstat(cleanPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return errors.New("refusing to overwrite symlink or non-regular file")
		}
	}
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	dirFi, err := os.Lstat(dir)
	if err != nil || dirFi.Mode()&os.ModeSymlink != 0 || !dirFi.IsDir() {
		return errors.New("parent directory must be a non-symlink directory")
	}
	tmpF, err := os.CreateTemp(dir, ".deadhand_tmp_*")
	if err != nil {
		return err
	}
	tmpName := tmpF.Name()
	if err := tmpF.Chmod(0600); err != nil {
		_ = tmpF.Close()
		return err
	}
	if _, err := tmpF.Write(data); err != nil {
		_ = tmpF.Close()
		return err
	}
	if err := tmpF.Sync(); err != nil {
		_ = tmpF.Close()
		return err
	}
	if err := tmpF.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, cleanPath)
}

func readBoundedRegularFileGo(targetPath string, maxBytes int64) ([]byte, os.FileInfo, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(targetPath))
	fi, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, nil, errors.New("refusing to read symlink or non-regular file")
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, nil, errors.New("file exceeds bounded read ceiling")
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fStat, err := f.Stat()
	if err != nil || !os.SameFile(fi, fStat) || !fStat.Mode().IsRegular() {
		return nil, nil, errors.New("file identity changed during open")
	}
	limit := maxBytes
	if limit <= 0 {
		limit = 16 * 1024 * 1024
	}
	buf, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(buf)) > limit {
		return nil, nil, errors.New("file stream exceeded bounded read ceiling")
	}
	return buf, fStat, nil
}

func resolveDefaultProxyCaDirGo() string {
	xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if xdg != "" {
		if fi, err := os.Lstat(xdg); err == nil && fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 && isOwnedByCurrentUidGo(fi) {
			return filepath.Join(xdg, "deadhand", "proxy_ca")
		}
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("deadhand-proxy-ca-%d", os.Getuid()))
}

func loadOrCreateLocalProxyCA(caDir string) (*localProxyCA, error) {
	if strings.TrimSpace(caDir) == "" {
		caDir = resolveDefaultProxyCaDirGo()
	}
	caDir = filepath.Clean(strings.TrimSpace(caDir))
	if err := os.MkdirAll(caDir, 0700); err != nil {
		return nil, err
	}
	dirFi, err := os.Lstat(caDir)
	if err != nil || dirFi.Mode()&os.ModeSymlink != 0 || !dirFi.IsDir() || !isOwnedByCurrentUidGo(dirFi) {
		return nil, errors.New("proxy CA directory must be a non-symlink directory owned by current UID")
	}
	if caDir != "/tmp" && caDir != filepath.Clean(os.TempDir()) {
		if err := os.Chmod(caDir, 0700); err != nil {
			return nil, err
		}
	}
	crtPath := filepath.Join(caDir, "deadhand_proxy_ca.crt")
	keyPath := filepath.Join(caDir, "deadhand_proxy_ca.key")

	if crtPem, crtFi, e1 := readBoundedRegularFileGo(crtPath, 65536); e1 == nil && isOwnedByCurrentUidGo(crtFi) {
		if keyPem, keyFi, e2 := readBoundedRegularFileGo(keyPath, 65536); e2 == nil && isOwnedByCurrentUidGo(keyFi) && keyFi.Mode().Perm()&0077 == 0 {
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
			CommonName:   "DEADHAND Studio Local Inspection Root CA",
			Organization: []string{"DEADHAND Workstation Local Diagnostics"},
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
	if err := writeAtomic0600FileGo(keyPath, keyBuf); err != nil {
		return nil, err
	}
	if err := writeAtomic0600FileGo(crtPath, crtBuf); err != nil {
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
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  priv,
		Leaf:        parsedLeaf,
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
	onEvent       func(ProxyCaptureEvent)
	emitMu        sync.Mutex
	seq           atomic.Uint64
}

type readCloserPair struct {
	io.Reader
	io.Closer
}

func sameListenPortGo(portA string, portB string) bool {
	aTrim := strings.TrimSpace(portA)
	bTrim := strings.TrimSpace(portB)
	if aTrim == "" || bTrim == "" {
		return false
	}
	if aTrim == bTrim {
		return true
	}
	na, errA := strconv.Atoi(aTrim)
	nb, errB := strconv.Atoi(bTrim)
	return errA == nil && errB == nil && na > 0 && na == nb
}

func (p *liveProxyServer) isBlockedIP(ip net.IP, port string) bool {
	if ip == nil {
		return false
	}
	if isSpecialNonRoutableIPGo(ip) || isCloudMetadataAddrGo(ip.String()) {
		return true
	}
	if ip.IsLoopback() && sameListenPortGo(port, p.listenPort) {
		return true
	}
	if v4 := unwrapEmbeddedIPv4Go(ip); v4 != nil && v4.IsLoopback() && sameListenPortGo(port, p.listenPort) {
		return true
	}
	return false
}

func (p *liveProxyServer) emit(ev ProxyCaptureEvent) {
	p.emitMu.Lock()
	defer p.emitMu.Unlock()
	if p.onEvent != nil {
		p.onEvent(ev)
		return
	}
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
	hNorm := normalizeHostTokenGo(strings.Trim(h, "[]"))
	if hNorm == "" || isCloudMetadataAddrGo(hNorm) {
		return true
	}
	if (hNorm == "localhost" || strings.HasSuffix(hNorm, ".localhost")) && sameListenPortGo(port, p.listenPort) {
		return true
	}
	if ip := parseNormalizedIPGo(hNorm); ip != nil {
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
	cleanH := normalizeHostTokenGo(strings.Trim(h, "[]"))
	if cleanH == "" {
		return nil, errors.New("empty proxy upstream host")
	}
	if strings.TrimSpace(p.upstreamProxy) != "" {
		return dialExplicitOrGlobalProxyTcpGo(addr, p.upstreamProxy, 8*time.Second)
	}
	d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	if parsedIP := parseNormalizedIPGo(cleanH); parsedIP != nil {
		if p.isBlockedIP(parsedIP, port) {
			return nil, errors.New("proxy target ip blocked by loopback/metadata guard")
		}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(parsedIP.String(), port))
	}
	ips, rErr := net.DefaultResolver.LookupIPAddr(ctx, cleanH)
	if rErr != nil || len(ips) == 0 {
		return nil, errors.New("dns resolution failed")
	}
	isExplicitLocalhost := cleanH == "localhost" || strings.HasSuffix(cleanH, ".localhost")
	allowInternalPriv := isInternalCorpOrLabHostGo(cleanH) || isSafeSingleLabelExplicitHostGo(cleanH)
	for _, ipa := range ips {
		if (!isExplicitLocalhost && isLoopbackHostOrIPGo(ipa.IP.String())) || p.isBlockedIP(ipa.IP, port) {
			return nil, errors.New("dns rebinding to loopback/metadata blocked")
		}
		if !isExplicitLocalhost && !allowInternalPriv && isPrivateRFC1918OrULAGo(ipa.IP.String()) {
			return nil, errors.New("public domain dns rebinding to private network blocked")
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
	outURL.Scheme = strings.ToLower(strings.TrimSpace(outURL.Scheme))
	if outURL.Scheme == "" {
		outURL.Scheme = "http"
	}
	if outURL.Scheme != "http" && outURL.Scheme != "https" {
		return nil, errors.New("unsupported upstream proxy scheme")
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
		rawBody, _ = io.ReadAll(io.LimitReader(req.Body, 2*1024*1024+1))
		_ = req.Body.Close()
		if len(rawBody) > 2*1024*1024 {
			return nil, errProxyReqBodyTooLarge
		}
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
		isBodyless := strings.EqualFold(req.Method, http.MethodHead) ||
			resp.StatusCode == http.StatusNoContent ||
			resp.StatusCode == http.StatusNotModified ||
			(resp.StatusCode >= 100 && resp.StatusCode < 200)
		if !isBodyless || len(respBytes) > 0 {
			resp.ContentLength = int64(len(respBytes))
			resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(respBytes)))
		}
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
		respHeadSlice := respBytes
		if len(respHeadSlice) > 6148 {
			respHeadSlice = respHeadSlice[:6148]
		}
		reqHeadSlice := reqPreview
		if len(reqHeadSlice) > 8196 {
			reqHeadSlice = reqHeadSlice[:8196]
		}
		prevStr := strings.ToValidUTF8(truncateValidUTF8Go(string(respHeadSlice), 6144), "\uFFFD")
		reqBodySafe := strings.ToValidUTF8(truncateValidUTF8Go(string(reqHeadSlice), 8192), "\uFFFD")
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
			ReqBody:     reqBodySafe,
			RespPreview: respFull,
		})
	}
	return resp, nil
}
func (p *liveProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := ensureHostPortGo(r.Host, "443")
	if p.isBlockedTarget(target) {
		http.Error(w, "Blocked by DEADHAND Loopback/Metadata Guard", http.StatusForbidden)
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
	} else if strings.Contains(hostOnly, ":") && !strings.HasPrefix(hostOnly, "[") {
		hostHeader = "[" + hostOnly + "]"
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
			if errors.Is(err, errProxyReqBodyTooLarge) {
				_, _ = tlsConn.Write([]byte("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			} else {
				_, _ = tlsConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			}
			return
		}
		wErr := resp.Write(tlsConn)
		_ = resp.Body.Close()
		if wErr != nil || subReq.Close || resp.Close || (resp.ContentLength < 0 && len(resp.TransferEncoding) == 0) {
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
		if errors.Is(err, errProxyReqBodyTooLarge) {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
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
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 64*1024*1024))
}

func buildLiveProxyInstanceGo(
	addr string,
	enableMitm bool,
	caDir string,
	upstreamProxy string,
	onEvent func(ProxyCaptureEvent),
) (net.Listener, *http.Server, *http.Transport, ProxyCaptureEvent, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return nil, nil, nil, ProxyCaptureEvent{}, err
	}
	if host != "127.0.0.1" && host != "localhost" {
		return nil, nil, nil, ProxyCaptureEvent{}, errors.New("live proxy must bind strictly to 127.0.0.1 loopback")
	}
	bindAddr := net.JoinHostPort("127.0.0.1", port)
	var ca *localProxyCA
	caCertPath := ""
	if enableMitm {
		ca, err = loadOrCreateLocalProxyCA(caDir)
		if err != nil {
			return nil, nil, nil, ProxyCaptureEvent{}, err
		}
		caCertPath = ca.certPath
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, nil, nil, ProxyCaptureEvent{}, err
	}
	srv := &liveProxyServer{
		listenAddr:    ln.Addr().String(),
		listenPort:    port,
		upstreamProxy: strings.TrimSpace(upstreamProxy),
		mitm:          enableMitm,
		ca:            ca,
		onEvent:       onEvent,
	}
	_, actualPort, _ := net.SplitHostPort(srv.listenAddr)
	srv.listenPort = actualPort
	upstreamProxyHP := ""
	if srv.upstreamProxy != "" {
		upstreamProxyHP = resolveProxyHostPortGo(srv.upstreamProxy)
		if upstreamProxyHP == "" || sameCanonicalHostPortGo(upstreamProxyHP, srv.listenAddr) {
			_ = ln.Close()
			return nil, nil, nil, ProxyCaptureEvent{}, errors.New("invalid or self-referential upstream proxy URL for live proxy (fail-closed)")
		}
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, dialAddr string) (net.Conn, error) {
			if srv.upstreamProxy != "" {
				if upstreamProxyHP == "" || !sameCanonicalHostPortGo(dialAddr, upstreamProxyHP) {
					return nil, errors.New("upstream proxy dial mismatch blocked (fail-closed)")
				}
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
	readyEv := ProxyCaptureEvent{
		Type:       "proxy_ready",
		Addr:       srv.listenAddr,
		Mitm:       enableMitm,
		CACertPath: caCertPath,
	}
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    65536,
	}
	return ln, httpSrv, tr, readyEv, nil
}

func RunLiveHttpProxyGo(addr string, enableMitm bool, caDir string, upstreamProxy string) error {
	ln, httpSrv, tr, readyEv, err := buildLiveProxyInstanceGo(addr, enableMitm, caDir, upstreamProxy, nil)
	if err != nil {
		return err
	}
	defer tr.CloseIdleConnections()
	if srvH, ok := httpSrv.Handler.(*liveProxyServer); ok {
		srvH.emit(readyEv)
	}
	sigCh := make(chan os.Signal, 1)
	doneCh := make(chan struct{})
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer func() {
		signal.Stop(sigCh)
		close(doneCh)
	}()
	go func() {
		select {
		case <-sigCh:
			_ = ln.Close()
		case <-doneCh:
		}
	}()
	err = httpSrv.Serve(ln)
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type DaemonLiveProxyStartReqGo struct {
	ListenAddr    string `json:"listen_addr"`
	Mitm          bool   `json:"mitm"`
	CADir         string `json:"ca_dir"`
	UpstreamProxy string `json:"upstream_proxy,omitempty"`
}

type daemonLiveProxyManagerGo struct {
	mu      sync.Mutex
	running bool
	addr    string
	mitm    bool
	caCert  string
	ln      net.Listener
	tr      *http.Transport
	events  []ProxyCaptureEvent
}

var GlobalDaemonLiveProxyGo = &daemonLiveProxyManagerGo{}

func (m *daemonLiveProxyManagerGo) StartGo(req DaemonLiveProxyStartReqGo) (map[string]any, error) {
	m.StopGo()
	addr := strings.TrimSpace(req.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:8088"
	}
	ln, httpSrv, tr, readyEv, err := buildLiveProxyInstanceGo(addr, req.Mitm, req.CADir, req.UpstreamProxy, func(ev ProxyCaptureEvent) {
		if ev.Type != "proxy_entry" {
			return
		}
		m.mu.Lock()
		m.events = append(m.events, ev)
		if len(m.events) > 512 {
			m.events = append([]ProxyCaptureEvent(nil), m.events[len(m.events)-512:]...)
		}
		m.mu.Unlock()
	})
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.running = true
	m.addr = readyEv.Addr
	m.mitm = readyEv.Mitm
	m.caCert = readyEv.CACertPath
	m.ln = ln
	m.tr = tr
	m.events = nil
	m.mu.Unlock()
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	return map[string]any{
		"running": true,
		"addr":    readyEv.Addr,
		"mitm":    readyEv.Mitm,
		"ca_cert": readyEv.CACertPath,
	}, nil
}

func (m *daemonLiveProxyManagerGo) PollGo() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.events
	m.events = nil
	if out == nil {
		out = []ProxyCaptureEvent{}
	}
	return map[string]any{
		"running": m.running,
		"addr":    m.addr,
		"mitm":    m.mitm,
		"ca_cert": m.caCert,
		"entries": out,
	}
}

func (m *daemonLiveProxyManagerGo) StopGo() map[string]any {
	m.mu.Lock()
	wasRunning := m.running
	ln := m.ln
	tr := m.tr
	m.running = false
	m.addr = ""
	m.mitm = false
	m.caCert = ""
	m.ln = nil
	m.tr = nil
	m.events = nil
	m.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if tr != nil {
		tr.CloseIdleConnections()
	}
	return map[string]any{"running": false, "was_running": wasRunning}
}


