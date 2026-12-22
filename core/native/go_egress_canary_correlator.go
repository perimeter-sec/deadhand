// DEADHAND Air-Gapped Self-Hosted Egress Callback Telemetry & HMAC-SHA256 Correlator (M-07, ABI=1000)
// SPDX-License-Identifier: MIT
// Pure-Go (CGO_ENABLED=0) multi-protocol loopback/self-hosted callback listener (HTTP/1.1 204,
// RFC 1035 UDP/TCP wire DNS QNAME NXDOMAIN responder, and RFC 6066 TLS ClientHello SNI reader)
// with per-session 256-bit CSPRNG HMAC-SHA256 constant-time token verification (0 external cloud bytes).
package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	canaryDefaultTTLSec      = 120
	canaryMaxEventsPerSess   = 4096
	canaryMaxMintedPerSess   = 16384
	canaryDefaultBaseDomain  = "canary.deadhand.local"
	canaryMacTruncBytes      = 12 // 96-bit HMAC-SHA256 (24 lowercase hex chars, fits single DNS label)
	canaryNonceTotalHexChars = 20 // 8-hex unix_sec + 12-hex CSPRNG
)

type EgressCanaryStartReqGo struct {
	SessionID     string `json:"session_id,omitempty"`
	ListenSpec    string `json:"listen_spec,omitempty"`
	TTLSec        int    `json:"ttl_sec,omitempty"`
	DNSBaseDomain string `json:"dns_base_domain,omitempty"`
}

type EgressCanaryStartRespGo struct {
	ABI           int    `json:"abi"`
	OK            bool   `json:"ok"`
	Error         string `json:"error,omitempty"`
	SessionID     string `json:"session_id"`
	BindHost      string `json:"bind_host"`
	HTTPAddr      string `json:"http_addr"`
	DNSUDPAddr    string `json:"dns_udp_addr"`
	DNSTCPAddr    string `json:"dns_tcp_addr"`
	TLSSNIAddr    string `json:"tls_sni_addr"`
	DNSBaseDomain string `json:"dns_base_domain"`
	TTLSec        int    `json:"ttl_sec"`
}

type EgressCanaryMintReqGo struct {
	SessionID string `json:"session_id"`
	Asset     string `json:"asset"`
	CheckID   string `json:"check_id"`
	Method    string `json:"method,omitempty"`
	Delivery  string `json:"delivery,omitempty"`
	Param     string `json:"param,omitempty"`
	TTLSec    int    `json:"ttl_sec,omitempty"`
}

type EgressCanaryMintRespGo struct {
	ABI         int    `json:"abi"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	SessionID   string `json:"session_id"`
	Token       string `json:"token"`
	HyphenToken string `json:"hyphen_token"`
	AssetTag    string `json:"asset_tag"`
	CheckID     string `json:"check_id"`
	HTTPURL     string `json:"http_url"`
	DNSQName    string `json:"dns_qname"`
	DNSURI      string `json:"dns_uri"`
	TLSSNIHost  string `json:"tls_sni_host"`
	TLSSNIURL   string `json:"tls_sni_url"`
	IssuedUnix  int64  `json:"issued_unix"`
	ExpiresUnix int64  `json:"expires_unix"`
}

type EgressCanaryEventGo struct {
	SessionID      string `json:"session_id"`
	Token          string `json:"token"`
	Protocol       string `json:"protocol"`
	Method         string `json:"method,omitempty"`
	Delivery       string `json:"delivery,omitempty"`
	Asset          string `json:"asset"`
	AssetTag       string `json:"asset_tag"`
	CheckID        string `json:"check_id"`
	Param          string `json:"param,omitempty"`
	RemoteAddr     string `json:"remote_addr"`
	ObservedTarget string `json:"observed_target"`
	ObservedAtUnix int64  `json:"observed_at_unix"`
}

type EgressCanaryPollReqGo struct {
	SessionID string `json:"session_id"`
	Token     string `json:"token,omitempty"`
	Asset     string `json:"asset,omitempty"`
}

type EgressCanaryPollRespGo struct {
	ABI                  int                   `json:"abi"`
	OK                   bool                  `json:"ok"`
	Error                string                `json:"error,omitempty"`
	SessionID            string                `json:"session_id"`
	Events               []EgressCanaryEventGo `json:"events"`
	CorrelatedCount      int                   `json:"correlated_count"`
	RejectedInvalidCount uint64                `json:"rejected_invalid_count"`
}

type EgressCanaryStopRespGo struct {
	ABI                  int    `json:"abi"`
	OK                   bool   `json:"ok"`
	Error                string `json:"error,omitempty"`
	SessionID            string `json:"session_id"`
	CorrelatedCount      int    `json:"correlated_count"`
	RejectedInvalidCount uint64 `json:"rejected_invalid_count"`
	KeyZeroized          bool   `json:"key_zeroized"`
}

type canaryMintedMetaGo struct {
	asset         string
	assetTag      string
	checkID       string
	method        string
	delivery      string
	param         string
	issuedUnixMs  int64
	expiresUnixMs int64
}

type EgressCanarySessionGo struct {
	sessionID     string
	bindHost      string
	httpAddr      string
	dnsUDPAddr    string
	dnsTCPAddr    string
	tlsSNIAddr    string
	dnsBaseDomain string
	ttlSec        int

	mu      sync.Mutex
	hmacKey [32]byte
	minted  map[string]canaryMintedMetaGo
	events  []EgressCanaryEventGo
	seenEv  map[string]bool
	stopped bool

	rejectedCount atomic.Uint64
	httpSrv       *http.Server
	httpLn        net.Listener
	dnsUDPConn    net.PacketConn
	dnsTCPLn      net.Listener
	tlsSNILn      net.Listener
	wg            sync.WaitGroup
}

type EgressCanaryManagerGo struct {
	mu       sync.Mutex
	sessions map[string]*EgressCanarySessionGo
}

var GlobalEgressCanaryManagerGo = &EgressCanaryManagerGo{
	sessions: make(map[string]*EgressCanarySessionGo),
}

func isAllowedSelfHostedCanaryBindHostGo(host string) (string, error) {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" || strings.EqualFold(h, "auto") || strings.EqualFold(h, "localhost") {
		return "127.0.0.1", nil
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return "", fmt.Errorf("canary_bind_host_must_be_local_ip: %s", h)
	}
	if ip.IsUnspecified() {
		return "", errors.New("canary_wildcard_bind_forbidden_use_loopback_or_private_ip")
	}
	if ip.Equal(net.ParseIP("169.254.169.254")) || ip.Equal(net.ParseIP("168.63.129.16")) {
		return "", errors.New("canary_imds_bind_forbidden")
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return ip.String(), nil
	}
	return "", fmt.Errorf("canary_public_bind_forbidden_airgap_only: %s", h)
}

func parseCanaryListenSpecGo(spec string) (string, int, int, int, error) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.EqualFold(s, "auto") {
		return "127.0.0.1", 0, 0, 0, nil
	}
	hostPart := "127.0.0.1"
	portsPart := "0,0,0"
	if strings.HasPrefix(s, "[") {
		rb := strings.IndexByte(s, ']')
		if rb <= 1 {
			return "", 0, 0, 0, errors.New("invalid_ipv6_canary_listen_spec")
		}
		hostPart = s[1:rb]
		rest := strings.TrimSpace(s[rb+1:])
		if strings.HasPrefix(rest, ":") {
			portsPart = rest[1:]
		}
	} else if idx := strings.LastIndexByte(s, ':'); idx >= 0 {
		hostPart = s[:idx]
		portsPart = s[idx+1:]
	} else {
		hostPart = s
	}
	cleanHost, err := isAllowedSelfHostedCanaryBindHostGo(hostPart)
	if err != nil {
		return "", 0, 0, 0, err
	}
	pTokens := strings.Split(portsPart, ",")
	parseP := func(tok string) (int, error) {
		t := strings.TrimSpace(tok)
		if t == "" {
			return 0, nil
		}
		n, pErr := strconv.Atoi(t)
		if pErr != nil || n < 0 || n > 65535 {
			return 0, fmt.Errorf("invalid_canary_port: %s", tok)
		}
		return n, nil
	}
	var hp, dp, tp int
	var pErr error
	if len(pTokens) >= 1 {
		if hp, pErr = parseP(pTokens[0]); pErr != nil {
			return "", 0, 0, 0, pErr
		}
	}
	if len(pTokens) >= 2 {
		if dp, pErr = parseP(pTokens[1]); pErr != nil {
			return "", 0, 0, 0, pErr
		}
	}
	if len(pTokens) >= 3 {
		if tp, pErr = parseP(pTokens[2]); pErr != nil {
			return "", 0, 0, 0, pErr
		}
	}
	return cleanHost, hp, dp, tp, nil
}

func sanitizeCanaryLabelGo(raw string, fallback string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < maxLen; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c = c + ('a' - 'A')
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	if b.Len() < 2 {
		return fallback
	}
	return b.String()
}

func deriveCanaryAssetTagGo(asset string) string {
	trimmed := strings.TrimSpace(asset)
	if len(trimmed) >= 4 && len(trimmed) <= 16 && isStrictLowerAlnumGo(trimmed) {
		return trimmed
	}
	sum := sha256.Sum256([]byte(trimmed))
	return "a" + hex.EncodeToString(sum[:6])[:11]
}

func isStrictLowerAlnumGo(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isStrictLowerHexGo(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func computeCanaryMac96Go(key *[32]byte, sessionID, nonceHex, assetTag, checkID string) [canaryMacTruncBytes]byte {
	mac := hmac.New(sha256.New, key[:])
	_, _ = io.WriteString(mac, sessionID)
	_, _ = io.WriteString(mac, "|")
	_, _ = io.WriteString(mac, nonceHex)
	_, _ = io.WriteString(mac, "|")
	_, _ = io.WriteString(mac, assetTag)
	_, _ = io.WriteString(mac, "|")
	_, _ = io.WriteString(mac, checkID)
	full := mac.Sum(nil)
	var out [canaryMacTruncBytes]byte
	copy(out[:], full[:canaryMacTruncBytes])
	return out
}

func StartEgressCanarySessionGo(req EgressCanaryStartReqGo) (*EgressCanarySessionGo, error) {
	bindHost, httpPort, dnsPort, tlsPort, err := parseCanaryListenSpecGo(req.ListenSpec)
	if err != nil {
		return nil, err
	}
	ttl := req.TTLSec
	if ttl == 0 {
		ttl = canaryDefaultTTLSec
	}
	if ttl < 1 {
		ttl = 1
	} else if ttl > 3600 {
		ttl = 3600
	}
	baseDom := strings.Trim(strings.ToLower(strings.TrimSpace(req.DNSBaseDomain)), ".")
	if baseDom == "" {
		baseDom = canaryDefaultBaseDomain
	}

	var keyBytes [32]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return nil, err
	}
	sessID := sanitizeCanaryLabelGo(req.SessionID, "", 24)
	if sessID == "" {
		var sidRaw [8]byte
		if _, err := rand.Read(sidRaw[:]); err != nil {
			return nil, err
		}
		sessID = "cs" + hex.EncodeToString(sidRaw[:])
	}

	httpLn, err := net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(httpPort)))
	if err != nil {
		return nil, fmt.Errorf("canary_http_listen_failed: %w", err)
	}
	dnsUDPConn, err := net.ListenPacket("udp", net.JoinHostPort(bindHost, strconv.Itoa(dnsPort)))
	if err != nil {
		_ = httpLn.Close()
		return nil, fmt.Errorf("canary_dns_udp_listen_failed: %w", err)
	}
	effDnsPort := dnsPort
	if udpAddr, ok := dnsUDPConn.LocalAddr().(*net.UDPAddr); ok && effDnsPort == 0 {
		effDnsPort = udpAddr.Port
	}
	dnsTCPLn, err := net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(effDnsPort)))
	if err != nil {
		dnsTCPLn, err = net.Listen("tcp", net.JoinHostPort(bindHost, "0"))
		if err != nil {
			_ = dnsUDPConn.Close()
			_ = httpLn.Close()
			return nil, fmt.Errorf("canary_dns_tcp_listen_failed: %w", err)
		}
	}
	tlsSNILn, err := net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(tlsPort)))
	if err != nil {
		_ = dnsTCPLn.Close()
		_ = dnsUDPConn.Close()
		_ = httpLn.Close()
		return nil, fmt.Errorf("canary_tls_sni_listen_failed: %w", err)
	}

	sess := &EgressCanarySessionGo{
		sessionID:     sessID,
		bindHost:      bindHost,
		httpAddr:      httpLn.Addr().String(),
		dnsUDPAddr:    dnsUDPConn.LocalAddr().String(),
		dnsTCPAddr:    dnsTCPLn.Addr().String(),
		tlsSNIAddr:    tlsSNILn.Addr().String(),
		dnsBaseDomain: baseDom,
		ttlSec:        ttl,
		hmacKey:       keyBytes,
		minted:        make(map[string]canaryMintedMetaGo, 64),
		seenEv:        make(map[string]bool, 64),
		httpLn:        httpLn,
		dnsUDPConn:    dnsUDPConn,
		dnsTCPLn:      dnsTCPLn,
		tlsSNILn:      tlsSNILn,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", sess.handleHTTPRequestGo)
	sess.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       3 * time.Second,
		WriteTimeout:      2 * time.Second,
		IdleTimeout:       2 * time.Second,
		MaxHeaderBytes:    8192,
	}

	sess.wg.Add(4)
	go func() {
		defer sess.wg.Done()
		_ = sess.httpSrv.Serve(httpLn)
	}()
	go func() {
		defer sess.wg.Done()
		sess.serveDNSUDPGo()
	}()
	go func() {
		defer sess.wg.Done()
		sess.serveDNSTCPGo()
	}()
	go func() {
		defer sess.wg.Done()
		sess.serveTLSSNIGo()
	}()

	return sess, nil
}

func (s *EgressCanarySessionGo) ToStartRespGo() EgressCanaryStartRespGo {
	return EgressCanaryStartRespGo{
		ABI:           1000,
		OK:            true,
		SessionID:     s.sessionID,
		BindHost:      s.bindHost,
		HTTPAddr:      s.httpAddr,
		DNSUDPAddr:    s.dnsUDPAddr,
		DNSTCPAddr:    s.dnsTCPAddr,
		TLSSNIAddr:    s.tlsSNIAddr,
		DNSBaseDomain: s.dnsBaseDomain,
		TTLSec:        s.ttlSec,
	}
}

func (s *EgressCanarySessionGo) MintTokenGo(req EgressCanaryMintReqGo) (EgressCanaryMintRespGo, error) {
	nowMs := time.Now().UnixMilli()
	nowUnix := nowMs / 1000
	var tsBuf [4]byte
	binary.BigEndian.PutUint32(tsBuf[:], uint32(nowUnix))
	var rndBuf [6]byte
	if _, err := rand.Read(rndBuf[:]); err != nil {
		return EgressCanaryMintRespGo{}, err
	}
	nonceHex := hex.EncodeToString(tsBuf[:]) + hex.EncodeToString(rndBuf[:])
	assetRaw := strings.TrimSpace(req.Asset)
	if assetRaw == "" {
		assetRaw = "unspecified_asset"
	}
	assetTag := deriveCanaryAssetTagGo(assetRaw)
	checkID := sanitizeCanaryLabelGo(req.CheckID, "egress", 16)
	effTTL := req.TTLSec
	if effTTL <= 0 {
		effTTL = s.ttlSec
	}
	if effTTL > 3600 {
		effTTL = 3600
	}
	expMs := nowMs + int64(effTTL)*1000
	expUnix := expMs / 1000

	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return EgressCanaryMintRespGo{}, errors.New("canary_session_stopped")
	}
	if len(s.minted) >= canaryMaxMintedPerSess {
		for k, m := range s.minted {
			if m.expiresUnixMs < nowMs {
				delete(s.minted, k)
			}
		}
	}
	mac96 := computeCanaryMac96Go(&s.hmacKey, s.sessionID, nonceHex, assetTag, checkID)
	macHex := hex.EncodeToString(mac96[:])
	dotTok := nonceHex + "." + assetTag + "." + checkID + "." + macHex
	hyphTok := nonceHex + "-" + assetTag + "-" + checkID + "-" + macHex
	s.minted[dotTok] = canaryMintedMetaGo{
		asset:         assetRaw,
		assetTag:      assetTag,
		checkID:       checkID,
		method:        strings.ToUpper(strings.TrimSpace(req.Method)),
		delivery:      strings.ToLower(strings.TrimSpace(req.Delivery)),
		param:         strings.TrimSpace(req.Param),
		issuedUnixMs:  nowMs,
		expiresUnixMs: expMs,
	}
	s.mu.Unlock()

	_, tlsPortStr, _ := net.SplitHostPort(s.tlsSNIAddr)
	sniHost := dotTok + "." + s.dnsBaseDomain
	dnsQName := dotTok + "." + s.dnsBaseDomain
	return EgressCanaryMintRespGo{
		ABI:         1000,
		OK:          true,
		SessionID:   s.sessionID,
		Token:       dotTok,
		HyphenToken: hyphTok,
		AssetTag:    assetTag,
		CheckID:     checkID,
		HTTPURL:     fmt.Sprintf("http://%s/cb/%s", s.httpAddr, dotTok),
		DNSQName:    dnsQName,
		DNSURI:      fmt.Sprintf("dns://%s/%s", s.dnsUDPAddr, dnsQName),
		TLSSNIHost:  sniHost,
		TLSSNIURL:   fmt.Sprintf("https://%s:%s/", sniHost, tlsPortStr),
		IssuedUnix:  nowUnix,
		ExpiresUnix: expUnix,
	}, nil
}

func (s *EgressCanarySessionGo) verifyAndRecordPartsGo(
	nonceHex, assetTag, checkID, macHex, proto, remoteAddr, observed string,
) bool {
	if len(nonceHex) != canaryNonceTotalHexChars || !isStrictLowerHexGo(nonceHex) {
		return false
	}
	if len(macHex) != canaryMacTruncBytes*2 || !isStrictLowerHexGo(macHex) {
		return false
	}
	if len(assetTag) < 4 || len(assetTag) > 20 || !isStrictLowerAlnumGo(assetTag) {
		return false
	}
	if len(checkID) < 2 || len(checkID) > 16 || !isStrictLowerAlnumGo(checkID) {
		return false
	}
	var gotMac [canaryMacTruncBytes]byte
	if _, err := hex.Decode(gotMac[:], []byte(macHex)); err != nil {
		return false
	}
	nowMs := time.Now().UnixMilli()
	nowUnix := nowMs / 1000

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return false
	}
	expMac := computeCanaryMac96Go(&s.hmacKey, s.sessionID, nonceHex, assetTag, checkID)
	if !hmac.Equal(gotMac[:], expMac[:]) {
		return false
	}
	dotTok := nonceHex + "." + assetTag + "." + checkID + "." + macHex
	meta, ok := s.minted[dotTok]
	if !ok {
		return false
	}
	if nowMs > meta.expiresUnixMs || nowMs+5000 < meta.issuedUnixMs {
		return false
	}
	evKey := dotTok + "|" + proto
	if !s.seenEv[evKey] && len(s.events) < canaryMaxEventsPerSess {
		s.seenEv[evKey] = true
		obsTrim := observed
		if len(obsTrim) > 180 {
			obsTrim = obsTrim[:180]
		}
		s.events = append(s.events, EgressCanaryEventGo{
			SessionID:      s.sessionID,
			Token:          dotTok,
			Protocol:       proto,
			Method:         meta.method,
			Delivery:       meta.delivery,
			Asset:          meta.asset,
			AssetTag:       meta.assetTag,
			CheckID:        meta.checkID,
			Param:          meta.param,
			RemoteAddr:     remoteAddr,
			ObservedTarget: obsTrim,
			ObservedAtUnix: nowUnix,
		})
	}
	return true
}

func decodeHexNibbleCanaryGo(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func unescapePercentHexOnceCanaryGo(s string) (string, bool) {
	if len(s) > 4096 {
		s = s[:4096]
	}
	if strings.IndexByte(s, '%') < 0 {
		return s, false
	}
	var sb strings.Builder
	sb.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := decodeHexNibbleCanaryGo(s[i+1])
			lo, ok2 := decodeHexNibbleCanaryGo(s[i+2])
			if ok1 && ok2 {
				sb.WriteByte((hi << 4) | lo)
				i += 2
				changed = true
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String(), changed
}

func (s *EgressCanarySessionGo) scanAlnumRunsForTokenGo(low, rawObserved, proto, remoteAddr string) bool {
	if low == "" {
		return false
	}
	if len(low) > 4096 {
		low = low[:4096]
	}
	const maxCanaryParts = 2048
	var parts []string
	start := -1
	for i := 0; i < len(low); i++ {
		c := low[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlnum {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			parts = append(parts, low[start:i])
			start = -1
			if len(parts) >= maxCanaryParts {
				break
			}
		}
	}
	if start >= 0 && len(parts) < maxCanaryParts {
		parts = append(parts, low[start:])
	}
	for i := 0; i+3 < len(parts); i++ {
		if len(parts[i]) == canaryNonceTotalHexChars && len(parts[i+3]) == canaryMacTruncBytes*2 {
			if s.verifyAndRecordPartsGo(parts[i], parts[i+1], parts[i+2], parts[i+3], proto, remoteAddr, rawObserved) {
				return true
			}
		}
	}
	return false
}

func (s *EgressCanarySessionGo) inspectTextForTokenGo(raw, proto, remoteAddr string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if len(trimmed) > 4096 {
		trimmed = trimmed[:4096]
	}
	if s.scanAlnumRunsForTokenGo(strings.ToLower(trimmed), trimmed, proto, remoteAddr) {
		return true
	}
	if strings.IndexByte(trimmed, '%') >= 0 {
		dec1, ch1 := unescapePercentHexOnceCanaryGo(trimmed)
		if ch1 {
			if s.scanAlnumRunsForTokenGo(strings.ToLower(dec1), trimmed, proto, remoteAddr) {
				return true
			}
			if strings.IndexByte(dec1, '%') >= 0 {
				dec2, ch2 := unescapePercentHexOnceCanaryGo(dec1)
				if ch2 && s.scanAlnumRunsForTokenGo(strings.ToLower(dec2), trimmed, proto, remoteAddr) {
					return true
				}
			}
		}
	}
	return false
}

func (s *EgressCanarySessionGo) handleHTTPRequestGo(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
	_ = r.Body.Close()
	matched := false
	for _, surf := range []string{
		r.URL.EscapedPath(),
		r.URL.Path,
		r.URL.RawQuery,
		r.Host,
		r.Header.Get("Referer"),
		r.Header.Get("X-Original-URL"),
	} {
		if surf != "" && s.inspectTextForTokenGo(surf, "http", r.RemoteAddr) {
			matched = true
			break
		}
	}
	if !matched {
		s.rejectedCount.Add(1)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusNoContent)
}

func parseDnsWireQueryQnameGo(pkt []byte) (uint16, string, int, bool) {
	if len(pkt) < 17 {
		return 0, "", 0, false
	}
	txID := binary.BigEndian.Uint16(pkt[0:2])
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if (flags & 0x8000) != 0 { // must be QR == 0 (query)
		return 0, "", 0, false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount < 1 {
		return 0, "", 0, false
	}
	pos := 12
	var sb strings.Builder
	labels := 0
	for {
		if pos >= len(pkt) || labels > 32 {
			return 0, "", 0, false
		}
		l := int(pkt[pos])
		pos++
		if l == 0 {
			break
		}
		if (l&0xC0) != 0 || l > 63 || pos+l > len(pkt) || sb.Len()+l+1 > 253 {
			return 0, "", 0, false
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		for k := 0; k < l; k++ {
			c := pkt[pos+k]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			sb.WriteByte(c)
		}
		pos += l
		labels++
	}
	if pos+4 > len(pkt) {
		return 0, "", 0, false
	}
	return txID, sb.String(), pos + 4, true
}

func buildDnsNxdomainRespGo(queryPkt []byte, txID uint16, qEnd int, dst []byte) int {
	qSecLen := qEnd - 12
	if qSecLen <= 0 || 12+qSecLen > len(dst) || qEnd > len(queryPkt) {
		return 0
	}
	binary.BigEndian.PutUint16(dst[0:2], txID)
	reqRD := binary.BigEndian.Uint16(queryPkt[2:4]) & 0x0100
	binary.BigEndian.PutUint16(dst[2:4], 0x8403|reqRD) // QR=1, AA=1, RCODE=3 (NXDOMAIN)
	binary.BigEndian.PutUint16(dst[4:6], 1)
	binary.BigEndian.PutUint16(dst[6:8], 0)
	binary.BigEndian.PutUint16(dst[8:10], 0)
	binary.BigEndian.PutUint16(dst[10:12], 0)
	copy(dst[12:12+qSecLen], queryPkt[12:qEnd])
	return 12 + qSecLen
}

func (s *EgressCanarySessionGo) serveDNSUDPGo() {
	var inBuf [512]byte
	var outBuf [512]byte
	for {
		n, rAddr, err := s.dnsUDPConn.ReadFrom(inBuf[:])
		if err != nil {
			return
		}
		txID, qname, qEnd, ok := parseDnsWireQueryQnameGo(inBuf[:n])
		if !ok {
			s.rejectedCount.Add(1)
			continue
		}
		if !s.inspectTextForTokenGo(qname, "dns_udp", rAddr.String()) {
			s.rejectedCount.Add(1)
		}
		if respLen := buildDnsNxdomainRespGo(inBuf[:n], txID, qEnd, outBuf[:]); respLen > 0 {
			_ = s.dnsUDPConn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = s.dnsUDPConn.WriteTo(outBuf[:respLen], rAddr)
		}
	}
}

func (s *EgressCanarySessionGo) serveDNSTCPGo() {
	for {
		conn, err := s.dnsTCPLn.Accept()
		if err != nil {
			return
		}
		go s.handleDNSTCPConnGo(conn)
	}
}

func (s *EgressCanarySessionGo) handleDNSTCPConnGo(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		s.rejectedCount.Add(1)
		return
	}
	mLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if mLen < 17 || mLen > 1024 {
		s.rejectedCount.Add(1)
		return
	}
	inBuf := make([]byte, mLen)
	if _, err := io.ReadFull(conn, inBuf); err != nil {
		s.rejectedCount.Add(1)
		return
	}
	txID, qname, qEnd, ok := parseDnsWireQueryQnameGo(inBuf)
	if !ok {
		s.rejectedCount.Add(1)
		return
	}
	if !s.inspectTextForTokenGo(qname, "dns_tcp", conn.RemoteAddr().String()) {
		s.rejectedCount.Add(1)
	}
	var outBuf [514]byte
	if respLen := buildDnsNxdomainRespGo(inBuf, txID, qEnd, outBuf[2:]); respLen > 0 {
		binary.BigEndian.PutUint16(outBuf[0:2], uint16(respLen))
		_, _ = conn.Write(outBuf[:2+respLen])
	}
}

func extractTlsClientHelloSniGo(buf []byte) (string, bool) {
	if len(buf) < 44 || buf[0] != 0x16 || buf[1] != 0x03 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	endRec := 5 + recLen
	if endRec > len(buf) {
		endRec = len(buf)
	}
	hs := buf[5:endRec]
	if len(hs) < 39 || hs[0] != 0x01 { // HandshakeType client_hello (1)
		return "", false
	}
	hsLen := (int(hs[1]) << 16) | (int(hs[2]) << 8) | int(hs[3])
	ch := hs[4:]
	if hsLen < len(ch) {
		ch = ch[:hsLen]
	}
	if len(ch) < 35 { // 2B version + 32B random + 1B session_id_len
		return "", false
	}
	pos := 34
	sidLen := int(ch[pos])
	pos += 1 + sidLen
	if pos+2 > len(ch) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(ch) {
		return "", false
	}
	compLen := int(ch[pos])
	pos += 1 + compLen
	if pos+2 > len(ch) {
		return "", false
	}
	extTotal := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(ch) {
		extEnd = len(ch)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(ch[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(ch[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return "", false
		}
		if extType == 0x0000 && extLen >= 5 { // RFC 6066 server_name
			extData := ch[pos : pos+extLen]
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if 2+listLen > len(extData) {
				listLen = len(extData) - 2
			}
			ep := 2
			for ep+3 <= 2+listLen {
				nType := extData[ep]
				nLen := int(binary.BigEndian.Uint16(extData[ep+1 : ep+3]))
				ep += 3
				if ep+nLen > 2+listLen {
					return "", false
				}
				if nType == 0x00 && nLen > 0 && nLen <= 253 {
					return strings.ToLower(string(extData[ep : ep+nLen])), true
				}
				ep += nLen
			}
		}
		pos += extLen
	}
	return "", false
}

func (s *EgressCanarySessionGo) serveTLSSNIGo() {
	for {
		conn, err := s.tlsSNILn.Accept()
		if err != nil {
			return
		}
		go s.handleTLSSNIConnGo(conn)
	}
}

func (s *EgressCanarySessionGo) handleTLSSNIConnGo(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var buf [4096]byte
	n, err := conn.Read(buf[:])
	if n <= 0 || (err != nil && !errors.Is(err, io.EOF)) {
		s.rejectedCount.Add(1)
		return
	}
	sniHost, ok := extractTlsClientHelloSniGo(buf[:n])
	if !ok || !s.inspectTextForTokenGo(sniHost, "tls_sni", conn.RemoteAddr().String()) {
		s.rejectedCount.Add(1)
	}
	// Send minimal TLS fatal alert unrecognized_name (112) and close without external certificate
	_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70})
}

func (s *EgressCanarySessionGo) PollEventsGo(tokenFilter, assetFilter string) EgressCanaryPollRespGo {
	tf := strings.TrimSpace(strings.ToLower(tokenFilter))
	af := strings.TrimSpace(assetFilter)
	s.mu.Lock()
	var out []EgressCanaryEventGo
	for _, ev := range s.events {
		if tf != "" && ev.Token != tf {
			continue
		}
		if af != "" && ev.Asset != af {
			continue
		}
		out = append(out, ev)
	}
	s.mu.Unlock()
	if out == nil {
		out = []EgressCanaryEventGo{}
	}
	return EgressCanaryPollRespGo{
		ABI:                  1000,
		OK:                   true,
		SessionID:            s.sessionID,
		Events:               out,
		CorrelatedCount:      len(out),
		RejectedInvalidCount: s.rejectedCount.Load(),
	}
}

func (s *EgressCanarySessionGo) StopGo() EgressCanaryStopRespGo {
	s.mu.Lock()
	already := s.stopped
	s.stopped = true
	corrCnt := len(s.events)
	for i := range s.hmacKey {
		s.hmacKey[i] = 0
	}
	s.mu.Unlock()

	if !already {
		if s.httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			_ = s.httpSrv.Shutdown(ctx)
			cancel()
		}
		if s.httpLn != nil {
			_ = s.httpLn.Close()
		}
		if s.dnsUDPConn != nil {
			_ = s.dnsUDPConn.Close()
		}
		if s.dnsTCPLn != nil {
			_ = s.dnsTCPLn.Close()
		}
		if s.tlsSNILn != nil {
			_ = s.tlsSNILn.Close()
		}
		s.wg.Wait()
	}
	return EgressCanaryStopRespGo{
		ABI:                  1000,
		OK:                   true,
		SessionID:            s.sessionID,
		CorrelatedCount:      corrCnt,
		RejectedInvalidCount: s.rejectedCount.Load(),
		KeyZeroized:          true,
	}
}

func (m *EgressCanaryManagerGo) StartSessionGo(req EgressCanaryStartReqGo) (EgressCanaryStartRespGo, error) {
	sess, err := StartEgressCanarySessionGo(req)
	if err != nil {
		return EgressCanaryStartRespGo{ABI: 1000, OK: false, Error: err.Error()}, err
	}
	m.mu.Lock()
	if prev, exists := m.sessions[sess.sessionID]; exists && prev != nil {
		go prev.StopGo()
	}
	m.sessions[sess.sessionID] = sess
	m.mu.Unlock()
	return sess.ToStartRespGo(), nil
}

func (m *EgressCanaryManagerGo) GetSessionGo(sessionID string) (*EgressCanarySessionGo, bool) {
	sid := strings.TrimSpace(sessionID)
	m.mu.Lock()
	defer m.mu.Unlock()
	if sid == "" && len(m.sessions) == 1 {
		for _, v := range m.sessions {
			return v, true
		}
	}
	s, ok := m.sessions[sid]
	return s, ok
}

func (m *EgressCanaryManagerGo) StopSessionGo(sessionID string) EgressCanaryStopRespGo {
	sid := strings.TrimSpace(sessionID)
	m.mu.Lock()
	if sid == "" {
		var last EgressCanaryStopRespGo
		for k, s := range m.sessions {
			delete(m.sessions, k)
			if s != nil {
				last = s.StopGo()
			}
		}
		m.mu.Unlock()
		last.ABI = 1000
		last.OK = true
		return last
	}
	s, ok := m.sessions[sid]
	if ok {
		delete(m.sessions, sid)
	}
	m.mu.Unlock()
	if !ok || s == nil {
		return EgressCanaryStopRespGo{ABI: 1000, OK: false, SessionID: sid, Error: "canary_session_not_found"}
	}
	return s.StopGo()
}

type EgressCanaryVerifyReqGo struct {
	ListenSpec   string                    `json:"listen_spec,omitempty"`
	TTLSec       int                       `json:"ttl_sec,omitempty"`
	WaitAfterMs  int                       `json:"wait_after_ms,omitempty"`
	TimeoutMs    int                       `json:"timeout_ms,omitempty"`
	HttpServices []string                  `json:"http_services,omitempty"`
	Endpoints    []ActiveDastEndpointInput `json:"endpoints,omitempty"`
	VHostIPMap   map[string]string         `json:"vhost_ip_map,omitempty"`
	AuthHeaders  map[string]string         `json:"auth_headers,omitempty"`
	InScopeHosts []string                  `json:"in_scope_hosts,omitempty"`
	OutOfScope   []string                  `json:"out_of_scope,omitempty"`
	ProxyURL     string                    `json:"proxy_url,omitempty"`
}

type EgressCanaryVerifyReportGo struct {
	ABI                  int                   `json:"abi"`
	OK                   bool                  `json:"ok"`
	Error                string                `json:"error,omitempty"`
	SessionID            string                `json:"session_id"`
	HTTPAddr             string                `json:"http_addr"`
	DNSUDPAddr           string                `json:"dns_udp_addr"`
	TLSSNIAddr           string                `json:"tls_sni_addr"`
	EndpointsProbed      int                   `json:"endpoints_probed"`
	TokensMinted         int                   `json:"tokens_minted"`
	CorrelatedEvents     []EgressCanaryEventGo `json:"correlated_events"`
	RejectedInvalidCount uint64                `json:"rejected_invalid_count"`
	Findings             []ActiveDastFinding   `json:"findings"`
}

var (
	reCanaryHtmlHrefGo = regexp.MustCompile(`(?is)\b(?:href|action)\s*=\s*["']([^"'#]{1,240})["']`)
	canaryUrlParamKwGo = []string{
		"url", "uri", "target", "webhook", "callback", "dest", "redirect",
		"feed", "source", "endpoint", "proxy", "sni", "dns", "fetch", "load", "schema", "xsd",
	}
)

func isCandidateEgressParamGo(paramName string) bool {
	low := strings.ToLower(strings.TrimSpace(paramName))
	if low == "" {
		return false
	}
	for _, kw := range canaryUrlParamKwGo {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func classifyParamCanaryChannelGo(paramName string) string {
	low := strings.ToLower(strings.TrimSpace(paramName))
	switch {
	case strings.Contains(low, "dns"):
		return "dns"
	case strings.Contains(low, "sni") || strings.Contains(low, "tls"):
		return "tls_sni"
	default:
		return "http"
	}
}

func extractCanaryEndpointHeadersGo(ep ActiveDastEndpointInput) (map[string]string, []string) {
	baseHdrs := make(map[string]string)
	var egressHdrs []string
	seen := make(map[string]bool)
	isForbidden := func(hl string) bool {
		switch hl {
		case "authorization", "cookie", "host", "content-type", "content-length", "proxy-authorization":
			return true
		default:
			return false
		}
	}
	registerRaw := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
			return
		}
		hName := trimmed
		hVal := ""
		hasExplicitVal := false
		if k, v, hasCol := strings.Cut(trimmed, ":"); hasCol {
			hName = strings.TrimSpace(k)
			hVal = strings.TrimSpace(v)
			hasExplicitVal = true
		}
		if len(hName) < 3 || len(hName) > 64 || strings.ContainsAny(hName, " \t:") {
			return
		}
		hl := strings.ToLower(hName)
		if isForbidden(hl) || seen[hl] {
			return
		}
		seen[hl] = true
		if !hasExplicitVal || hVal == "" {
			if isSchemaIdentifierFieldGo(hName) {
				hVal = "1"
			} else {
				hVal = "deadhand_diag"
			}
		}
		baseHdrs[hName] = hVal
		if isCandidateEgressParamGo(hName) && len(egressHdrs) < 6 {
			egressHdrs = append(egressHdrs, hName)
		}
	}
	for _, h := range ep.CustomHeaders {
		registerRaw(h)
	}
	for _, rt := range ep.RiskTags {
		if len(rt) > 4 && strings.EqualFold(rt[:4], "hdr:") {
			registerRaw(rt[4:])
		}
	}
	if len(baseHdrs) == 0 {
		return nil, egressHdrs
	}
	return baseHdrs, egressHdrs
}

func assignCanaryJsonFieldGo(root map[string]any, fieldPath string, val any) {
	f := strings.TrimSpace(fieldPath)
	if f == "" {
		return
	}
	segs := strings.Split(f, ".")
	if len(segs) == 1 || len(segs) > 4 {
		root[f] = val
		return
	}
	cur := root
	for i := 0; i < len(segs)-1; i++ {
		k := strings.TrimSpace(segs[i])
		if k == "" {
			root[f] = val
			return
		}
		nxt, ok := cur[k].(map[string]any)
		if !ok {
			nxt = make(map[string]any)
			cur[k] = nxt
		}
		cur = nxt
	}
	leaf := strings.TrimSpace(segs[len(segs)-1])
	if leaf == "" {
		root[f] = val
		return
	}
	cur[leaf] = val
}

func buildCanaryJsonPayloadGo(allFields []string, targetField string, probeVal string) ([]byte, bool) {
	obj := make(map[string]any, len(allFields)+1)
	for _, rawF := range allFields {
		fn := strings.TrimSpace(rawF)
		if fn == "" {
			continue
		}
		defVal := "deadhand_diag"
		if isSchemaIdentifierFieldGo(fn) {
			defVal = "1"
		}
		assignCanaryJsonFieldGo(obj, fn, defVal)
	}
	if strings.TrimSpace(targetField) != "" {
		assignCanaryJsonFieldGo(obj, targetField, probeVal)
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return raw, true
}

func VerifyEgressCanaryPostureGo(req EgressCanaryVerifyReqGo) EgressCanaryVerifyReportGo {
	prevGC := debug.SetGCPercent(50)
	defer func() {
		runtime.GC()
		debug.SetGCPercent(prevGC)
	}()

	tMs := req.TimeoutMs
	if tMs < 300 || tMs > 10000 {
		tMs = 2500
	}
	waitMs := req.WaitAfterMs
	if waitMs <= 0 {
		waitMs = 220
	} else if waitMs > 3000 {
		waitMs = 3000
	}

	var explicitTargets []string
	explicitTargets = append(explicitTargets, req.HttpServices...)
	for _, ep := range req.Endpoints {
		if strings.TrimSpace(ep.URL) != "" {
			explicitTargets = append(explicitTargets, strings.TrimSpace(ep.URL))
		}
	}
	if len(explicitTargets) == 0 {
		return EgressCanaryVerifyReportGo{
			ABI:              1000,
			OK:               true,
			CorrelatedEvents: []EgressCanaryEventGo{},
			Findings:         []ActiveDastFinding{},
		}
	}

	dialer := &net.Dialer{Timeout: time.Duration(tMs) * time.Millisecond, KeepAlive: 2 * time.Second}
	dialFn, rawPx, hasProxy, _, _ := buildScopedSafeDialContextGo(
		dialer, req.ProxyURL, req.InScopeHosts, req.OutOfScope, explicitTargets, req.VHostIPMap,
	)
	tr := &http.Transport{
		DialContext:           dialFn,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   2,
		ResponseHeaderTimeout: time.Duration(tMs) * time.Millisecond,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()

	if hasProxy && resolveProxyHostPortGo(rawPx) == "" {
		return EgressCanaryVerifyReportGo{
			ABI:              1000,
			OK:               false,
			Error:            "proxy_fail_closed: invalid_proxy_url",
			CorrelatedEvents: []EgressCanaryEventGo{},
			Findings:         []ActiveDastFinding{},
		}
	}
	configureTransportProxyFailClosedGo(tr, rawPx)

	client := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(tMs) * time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	sess, err := StartEgressCanarySessionGo(EgressCanaryStartReqGo{
		ListenSpec: req.ListenSpec,
		TTLSec:     req.TTLSec,
	})
	if err != nil {
		return EgressCanaryVerifyReportGo{
			ABI:              1000,
			OK:               false,
			Error:            err.Error(),
			CorrelatedEvents: []EgressCanaryEventGo{},
			Findings:         []ActiveDastFinding{},
		}
	}
	defer sess.StopGo()

	doSafeReq := func(method, targetURL, ctype string, bodyBytes []byte, extraHdr map[string]string) ([]byte, int) {
		puChk, pErr := url.Parse(strings.TrimSpace(targetURL))
		if pErr != nil || puChk == nil || puChk.Host == "" {
			return nil, 0
		}
		hl := normalizeHostTokenGo(strings.Trim(puChk.Hostname(), "[]"))
		if hl == "" || isCloudMetadataAddrGo(hl) {
			return nil, 0
		}
		if (len(req.InScopeHosts) > 0 || len(req.OutOfScope) > 0) &&
			!isHostInScopeReconGo(hl, req.InScopeHosts, req.OutOfScope) {
			return nil, 0
		}
		var bodyRd io.Reader
		if len(bodyBytes) > 0 {
			bodyRd = strings.NewReader(string(bodyBytes))
		}
		hReq, rErr := http.NewRequest(method, targetURL, bodyRd)
		if rErr != nil {
			return nil, 0
		}
		hReq.Header.Set("User-Agent", "DEADHAND-CanaryVerifier/0.1.0")
		hReq.Header.Set("Cache-Control", "no-store")
		if ctype != "" {
			hReq.Header.Set("Content-Type", ctype)
		}
		for hk, hv := range extraHdr {
			if strings.TrimSpace(hk) != "" && strings.TrimSpace(hv) != "" {
				hReq.Header.Set(hk, hv)
			}
		}
		for hk, hv := range req.AuthHeaders {
			if strings.TrimSpace(hk) != "" && strings.TrimSpace(hv) != "" {
				hReq.Header.Set(hk, hv)
			}
		}
		resp, dErr := client.Do(hReq)
		if dErr != nil {
			return nil, 0
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 80000))
		return b, resp.StatusCode
	}

	candEndpoints := make([]ActiveDastEndpointInput, 0, len(req.Endpoints)+8)
	seenEpKey := make(map[string]bool)
	addCandEp := func(ep ActiveDastEndpointInput) {
		uTrim := strings.TrimSpace(ep.URL)
		if uTrim == "" {
			return
		}
		mUp := strings.ToUpper(strings.TrimSpace(ep.Method))
		if mUp == "" {
			mUp = "GET"
		}
		ep.Method = mUp
		k := mUp + "|" + uTrim
		if !seenEpKey[k] && len(candEndpoints) < 48 {
			seenEpKey[k] = true
			candEndpoints = append(candEndpoints, ep)
		}
	}
	for _, ep := range req.Endpoints {
		addCandEp(ep)
	}

	probed := 0
	mintedCnt := 0
	// Discover same-origin links/forms from provided HttpServices (<= 80 KB per Law 6) + Referer header check
	for _, svcURL := range req.HttpServices {
		baseU, pErr := url.Parse(strings.TrimSpace(svcURL))
		if pErr != nil || baseU.Scheme == "" || baseU.Host == "" {
			continue
		}
		svcAsset := baseU.String()
		if origSvc := canonicalOriginKeyGo(baseU); origSvc != "" {
			if baseU.Path != "" && baseU.Path != "/" {
				svcAsset = origSvc + baseU.Path
			} else {
				svcAsset = origSvc
			}
		}
		var hdrProbe map[string]string
		if hdrTok, hErr := sess.MintTokenGo(EgressCanaryMintReqGo{
			Asset:    svcAsset,
			CheckID:  "hdrref",
			Method:   "GET",
			Delivery: "header",
			Param:    "Header:Referer",
		}); hErr == nil {
			mintedCnt++
			hdrProbe = map[string]string{"Referer": hdrTok.HTTPURL}
		}
		htmlBytes, st := doSafeReq("GET", baseU.String(), "", nil, hdrProbe)
		if st <= 0 || len(htmlBytes) == 0 {
			continue
		}
		probed++
		matches := reCanaryHtmlHrefGo.FindAllSubmatch(htmlBytes, 32)
		for _, m := range matches {
			refRaw := strings.TrimSpace(string(m[1]))
			refU, rErr := baseU.Parse(refRaw)
			if rErr != nil || !strings.EqualFold(refU.Host, baseU.Host) {
				continue
			}
			var qParams []string
			for qk := range refU.Query() {
				qParams = append(qParams, qk)
			}
			mth := "GET"
			lowPath := strings.ToLower(refU.Path)
			if strings.Contains(lowPath, "/xml") {
				mth = "POST"
			}
			addCandEp(ActiveDastEndpointInput{
				URL:    refU.String(),
				Method: mth,
				Params: qParams,
			})
		}
	}

	for _, ep := range candEndpoints {
		uParsed, err := url.Parse(ep.URL)
		if err != nil || uParsed.Scheme == "" || uParsed.Host == "" {
			continue
		}
		origClean := canonicalOriginKeyGo(uParsed)
		if origClean == "" {
			origClean = uParsed.Scheme + "://" + uParsed.Host
		}
		baseClean := origClean + uParsed.Path
		origQuery := uParsed.Query()
		paramSet := make(map[string]bool)
		var params []string
		for _, pn := range ep.Params {
			pt := strings.TrimSpace(pn)
			if pt != "" && !paramSet[pt] {
				paramSet[pt] = true
				params = append(params, pt)
			}
		}
		for qk := range origQuery {
			if qk != "" && !paramSet[qk] {
				paramSet[qk] = true
				params = append(params, qk)
			}
		}

		baseHdrs, egressHdrs := extractCanaryEndpointHeadersGo(ep)
		isBodyMethod := ep.Method == "POST" || ep.Method == "PUT" || ep.Method == "PATCH"
		jsonFieldSet := make(map[string]bool)
		var jsonFields []string
		for _, bf := range ep.BodyFields {
			bt := strings.TrimSpace(bf)
			if bt != "" && !jsonFieldSet[bt] && len(jsonFields) < 12 {
				jsonFieldSet[bt] = true
				jsonFields = append(jsonFields, bt)
			}
		}
		if isBodyMethod && len(jsonFields) == 0 {
			for _, pn := range ep.Params {
				pt := strings.TrimSpace(pn)
				if pt != "" && origQuery.Get(pt) == "" && !jsonFieldSet[pt] && len(jsonFields) < 12 {
					jsonFieldSet[pt] = true
					jsonFields = append(jsonFields, pt)
				}
			}
		}

		mintProbeForName := func(paramLabel, rawName, reqMethod, delivery string) (string, bool) {
			chanKind := classifyParamCanaryChannelGo(rawName)
			checkTag := "urlfetch"
			if chanKind == "dns" {
				checkTag = "dnscheck"
			} else if chanKind == "tls_sni" {
				checkTag = "tlssni"
			}
			minted, mErr := sess.MintTokenGo(EgressCanaryMintReqGo{
				Asset:    baseClean,
				CheckID:  checkTag,
				Method:   reqMethod,
				Delivery: delivery,
				Param:    paramLabel,
			})
			if mErr != nil {
				return "", false
			}
			mintedCnt++
			if chanKind == "dns" {
				return minted.DNSURI, true
			}
			if chanKind == "tls_sni" {
				return minted.TLSSNIURL, true
			}
			return minted.HTTPURL, true
		}

		defBody := []byte(`{}`)
		if len(jsonFields) > 0 {
			if jb, okJ := buildCanaryJsonPayloadGo(jsonFields, "", ""); okJ {
				defBody = jb
			}
		}

		epProbed := false
		for _, pn := range params {
			if !isCandidateEgressParamGo(pn) {
				continue
			}
			if isBodyMethod && jsonFieldSet[pn] && origQuery.Get(pn) == "" {
				continue
			}
			qMethod := "GET"
			if isBodyMethod {
				qMethod = ep.Method
			}
			probeVal, okM := mintProbeForName(pn, pn, qMethod, "query")
			if !okM {
				continue
			}
			qCopy := uParsed.Query()
			qCopy.Set(pn, probeVal)
			uProbe := *uParsed
			uProbe.RawQuery = qCopy.Encode()
			if isBodyMethod {
				_, _ = doSafeReq(qMethod, uProbe.String(), "application/json", defBody, baseHdrs)
			} else {
				_, _ = doSafeReq("GET", uProbe.String(), "", nil, baseHdrs)
			}
			epProbed = true
		}

		if len(jsonFields) > 0 {
			jsonMethod := ep.Method
			if !isBodyMethod {
				jsonMethod = "POST"
			}
			for _, bf := range jsonFields {
				if !isCandidateEgressParamGo(bf) {
					continue
				}
				probeVal, okM := mintProbeForName(bf, bf, jsonMethod, "json")
				if !okM {
					continue
				}
				if jsonBytes, okJ := buildCanaryJsonPayloadGo(jsonFields, bf, probeVal); okJ {
					_, _ = doSafeReq(jsonMethod, uParsed.String(), "application/json", jsonBytes, baseHdrs)
					epProbed = true
				}
			}
		}

		for _, hn := range egressHdrs {
			hMethod := "GET"
			if isBodyMethod {
				hMethod = ep.Method
			}
			probeVal, okM := mintProbeForName("Header:"+hn, hn, hMethod, "header")
			if !okM {
				continue
			}
			hdrProbe := make(map[string]string, len(baseHdrs)+1)
			for k, v := range baseHdrs {
				hdrProbe[k] = v
			}
			hdrProbe[hn] = probeVal
			if isBodyMethod {
				_, _ = doSafeReq(ep.Method, uParsed.String(), "application/json", defBody, hdrProbe)
			} else {
				_, _ = doSafeReq("GET", uParsed.String(), "", nil, hdrProbe)
			}
			epProbed = true
		}

		lowPath := strings.ToLower(uParsed.Path)
		if strings.Contains(lowPath, "/xml") || strings.Contains(lowPath, "/schema") || strings.Contains(lowPath, "/soap") {
			mthXml := ep.Method
			if mthXml != "POST" && mthXml != "PUT" {
				mthXml = "POST"
			}
			mintedXml, mErr := sess.MintTokenGo(EgressCanaryMintReqGo{
				Asset:    baseClean,
				CheckID:  "xmlschema",
				Method:   mthXml,
				Delivery: "xml",
				Param:    "xsi:noNamespaceSchemaLocation",
			})
			if mErr == nil {
				mintedCnt++
				schemaURL := fmt.Sprintf("http://%s/xsd/%s.xsd", sess.httpAddr, mintedXml.Token)
				xmlDoc := `<?xml version="1.0" encoding="UTF-8"?>` +
					`<dhPostureCheck xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ` +
					fmt.Sprintf(`xsi:noNamespaceSchemaLocation="%s"><status>ping</status></dhPostureCheck>`, schemaURL)
				_, _ = doSafeReq(mthXml, baseClean, "application/xml; charset=utf-8", []byte(xmlDoc), baseHdrs)
				epProbed = true
			}
		}
		if epProbed {
			probed++
		}
	}

	if mintedCnt > 0 {
		deadline := time.Now().Add(time.Duration(waitMs) * time.Millisecond)
		for time.Now().Before(deadline) {
			polled := sess.PollEventsGo("", "")
			if polled.CorrelatedCount >= mintedCnt {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	polled := sess.PollEventsGo("", "")
	var findings []ActiveDastFinding
	seenFindKey := make(map[string]bool)
	for _, ev := range polled.Events {
		fk := ev.Asset + "|" + ev.CheckID + "|" + ev.Param + "|" + ev.Protocol
		if seenFindKey[fk] {
			continue
		}
		seenFindKey[fk] = true
		if ev.CheckID == "xmlschema" {
			findings = append(findings, ActiveDastFinding{
				Agent:    "DEADHAND-Canary",
				Title:    "Confirmed External XML Schema Network Resolution via Local Canary Callback",
				Category: "XML Parser Configuration Posture (Canary Verified)",
				Severity: "High",
				CVSS:     8.2,
				Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
				CWE:      "CWE-611",
				OWASP:    "A05:2021 - Security Misconfiguration",
				Asset:    ev.Asset,
				Evidence: fmt.Sprintf(
					"Protocol=%s | Param=%s | VerifiedHMACToken=%s | Listener=%s | Remote=%s",
					ev.Protocol, ev.Param, ev.Token, sess.httpAddr, ev.RemoteAddr,
				),
				RootCause: "XML processor resolved an external network schema URI reference instead of enforcing offline no-network parsing.",
				Remediation: "Disable external network URI resolution (no_network=True / ACCESS_EXTERNAL_SCHEMA=\"\") in the XML parser configuration.",
				QoD:         98,
			})
		} else {
			titleLabel := strings.ToUpper(ev.Protocol)
			if strings.TrimSpace(ev.Param) != "" {
				titleLabel = fmt.Sprintf("%s, %s", titleLabel, strings.TrimSpace(ev.Param))
			}
			findings = append(findings, ActiveDastFinding{
				Agent:    "DEADHAND-Canary",
				Title:    fmt.Sprintf("Confirmed Outbound URL Fetch Discrepancy via Local Canary (%s)", titleLabel),
				Category: "Outbound Egress Posture (Canary Verified)",
				Severity: "High",
				CVSS:     8.6,
				Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
				CWE:      "CWE-918",
				OWASP:    "A10:2021 - Server-Side Request Forgery (SSRF)",
				Asset:    ev.Asset,
				Evidence: fmt.Sprintf(
					"Protocol=%s | Method=%s | Delivery=%s | Param=%s | VerifiedHMACToken=%s | Observed=%s | Remote=%s",
					ev.Protocol,
					func() string {
						if ev.Method != "" {
							return ev.Method
						}
						return "GET"
					}(),
					func() string {
						if ev.Delivery != "" {
							return ev.Delivery
						}
						if strings.HasPrefix(ev.Param, "Header:") {
							return "header"
						}
						return "query"
					}(),
					ev.Param, ev.Token, ev.ObservedTarget, ev.RemoteAddr,
				),
				RootCause: "Endpoint initiated an unrestricted outbound network connection to a caller-supplied URI confirmed via HMAC-SHA256 loopback telemetry.",
				Remediation: "Enforce a strict outbound hostname allowlist and block loopback, RFC 1918, link-local, and cloud metadata IP ranges in the HTTP/DNS dialer.",
				QoD:         98,
			})
		}
	}
	if findings == nil {
		findings = []ActiveDastFinding{}
	}

	return EgressCanaryVerifyReportGo{
		ABI:                  1000,
		OK:                   true,
		SessionID:            sess.sessionID,
		HTTPAddr:             sess.httpAddr,
		DNSUDPAddr:           sess.dnsUDPAddr,
		TLSSNIAddr:           sess.tlsSNIAddr,
		EndpointsProbed:      probed,
		TokensMinted:         mintedCnt,
		CorrelatedEvents:     polled.Events,
		RejectedInvalidCount: polled.RejectedInvalidCount,
		Findings:             findings,
	}
}
