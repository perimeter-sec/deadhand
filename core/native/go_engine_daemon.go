// DEADHAND Native Persistent Engine Daemon, Unified HostKB & RFC 6298 Congestion Scheduler (ABI=1000)
// SPDX-License-Identifier: MIT
// Linux Abstract Namespace AF_UNIX (@deadhand_engine_...) or 0600 UDS RPC server with
// kernel SO_PEERCRED UID verification, constant-time session token handshake,
// unified per-host KB, RFC 6298 SRTT/RTTVAR adaptive timeout clamping, and non_simult_ports semaphores.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DaemonMaxFrameBytes            = 33554432 // 32 MiB frame ceiling
	DaemonHeavyFrameThresholdBytes = 262144   // 256 KiB pre-auth & concurrency threshold
	DaemonMaxTrackedHosts          = 8192
	DaemonMaxFactsPerHost          = 512
	DaemonMaxValuesPerFact         = 512
	DaemonMinAdaptiveTimeoutMs     = 600
	DaemonMaxAdaptiveTimeoutMs     = 8000
	DaemonDefaultAdaptiveTimeoutMs = 2400
	DaemonMaxConcurrentHeavyPorts  = 2
)

var NonSimultHeavyPortsGo = []int{22, 102, 139, 445, 389, 502, 636, 1433, 1521, 2404, 3389, 20000, 44818}

func IsNonSimultHeavyPortGo(port int) bool {
	switch port {
	case 22, 102, 139, 445, 389, 502, 636, 1433, 1521, 2404, 3389, 20000, 44818:
		return true
	}
	return false
}

func normalizeDaemonHostKeyGo(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.TrimRight(strings.Trim(strings.ToLower(u.Hostname()), "[]"), ".")
		}
	}
	if slash := strings.IndexAny(s, "/?#"); slash >= 0 {
		s = s[:slash]
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return strings.TrimRight(strings.Trim(h, "[]"), ".")
	}
	return strings.TrimRight(strings.Trim(s, "[]"), ".")
}

type HostCongestionSnapshot struct {
	Host                    string  `json:"host"`
	Initialized             bool    `json:"initialized"`
	SRTTMs                  float64 `json:"srtt_ms"`
	RTTVARMs                float64 `json:"rttvar_ms"`
	AdaptiveTimeoutMs       int     `json:"adaptive_timeout_ms"`
	BackoffMult             float64 `json:"backoff_mult"`
	Samples                 uint64  `json:"samples"`
	ThrottleEvents          uint64  `json:"throttle_events"`
	ActiveHeavyPorts        int32   `json:"active_heavy_ports"`
	MaxObservedHeavyPorts   int32   `json:"max_observed_heavy_ports"`
	MaxConcurrentHeavyLimit int     `json:"max_concurrent_heavy_limit"`
}

type hostCongestionNode struct {
	mu               sync.Mutex
	initialized      bool
	srttMs           float64
	rttvarMs         float64
	adaptiveMs       int
	backoffMult      float64
	samples          uint64
	throttleEvents   uint64
	heavySem         chan struct{}
	activeHeavy      atomic.Int32
	maxObservedHeavy atomic.Int32
}

type HostCongestionScheduler struct {
	mu    sync.RWMutex
	hosts map[string]*hostCongestionNode
}

func NewHostCongestionScheduler() *HostCongestionScheduler {
	return &HostCongestionScheduler{
		hosts: make(map[string]*hostCongestionNode),
	}
}

func (s *HostCongestionScheduler) getOrCreateNode(host string) (string, *hostCongestionNode) {
	h := normalizeDaemonHostKeyGo(host)
	if h == "" {
		h = "project_global"
	}
	s.mu.RLock()
	node, ok := s.hosts[h]
	s.mu.RUnlock()
	if ok {
		return h, node
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, exists := s.hosts[h]; exists {
		return h, existing
	}
	if len(s.hosts) >= DaemonMaxTrackedHosts {
		for k, n := range s.hosts {
			if n.activeHeavy.Load() <= 0 {
				delete(s.hosts, k)
				break
			}
		}
	}
	node = &hostCongestionNode{
		adaptiveMs:  DaemonDefaultAdaptiveTimeoutMs,
		backoffMult: 1.0,
		heavySem:    make(chan struct{}, DaemonMaxConcurrentHeavyPorts),
	}
	s.hosts[h] = node
	return h, node
}

func clampAdaptiveTimeoutMsGo(rto float64) int {
	ms := int(math.Round(rto))
	if ms < DaemonMinAdaptiveTimeoutMs {
		return DaemonMinAdaptiveTimeoutMs
	}
	if ms > DaemonMaxAdaptiveTimeoutMs {
		return DaemonMaxAdaptiveTimeoutMs
	}
	return ms
}

func snapshotNodeLockedGo(h string, node *hostCongestionNode) HostCongestionSnapshot {
	return HostCongestionSnapshot{
		Host:                    h,
		Initialized:             node.initialized,
		SRTTMs:                  math.Round(node.srttMs*100.0) / 100.0,
		RTTVARMs:                math.Round(node.rttvarMs*100.0) / 100.0,
		AdaptiveTimeoutMs:       node.adaptiveMs,
		BackoffMult:             math.Round(node.backoffMult*1000.0) / 1000.0,
		Samples:                 node.samples,
		ThrottleEvents:          node.throttleEvents,
		ActiveHeavyPorts:        node.activeHeavy.Load(),
		MaxObservedHeavyPorts:   node.maxObservedHeavy.Load(),
		MaxConcurrentHeavyLimit: DaemonMaxConcurrentHeavyPorts,
	}
}

func (s *HostCongestionScheduler) RecordRtt(host string, rttMs float64, httpStatus int) HostCongestionSnapshot {
	h, node := s.getOrCreateNode(host)
	node.mu.Lock()
	defer node.mu.Unlock()

	if rttMs > 0 && !math.IsNaN(rttMs) && !math.IsInf(rttMs, 0) {
		if !node.initialized {
			node.srttMs = rttMs
			node.rttvarMs = rttMs / 2.0
			node.initialized = true
		} else {
			// RFC 6298 Section 2.3: alpha = 1/8 (0.125), beta = 1/4 (0.25)
			diff := math.Abs(node.srttMs - rttMs)
			node.rttvarMs = 0.75*node.rttvarMs + 0.25*diff
			node.srttMs = 0.875*node.srttMs + 0.125*rttMs
		}
		node.samples++
	}

	if httpStatus == 429 || httpStatus == 503 {
		node.throttleEvents++
		node.backoffMult *= 1.5
		if node.backoffMult > 4.0 {
			node.backoffMult = 4.0
		}
	} else if httpStatus >= 200 && httpStatus < 400 && node.backoffMult > 1.0 {
		node.backoffMult = math.Max(1.0, node.backoffMult*0.85)
	}

	baseRto := float64(DaemonDefaultAdaptiveTimeoutMs)
	if node.initialized {
		baseRto = node.srttMs + 4.0*node.rttvarMs
	}
	node.adaptiveMs = clampAdaptiveTimeoutMsGo(baseRto * node.backoffMult)
	return snapshotNodeLockedGo(h, node)
}

func (s *HostCongestionScheduler) AdaptiveTimeoutForHost(host string) int {
	h := normalizeDaemonHostKeyGo(host)
	if h == "" {
		return DaemonDefaultAdaptiveTimeoutMs
	}
	s.mu.RLock()
	node, ok := s.hosts[h]
	s.mu.RUnlock()
	if !ok {
		return DaemonDefaultAdaptiveTimeoutMs
	}
	node.mu.Lock()
	ms := node.adaptiveMs
	node.mu.Unlock()
	return ms
}

func (s *HostCongestionScheduler) AcquirePortPermit(
	ctx context.Context,
	host string,
	port int,
) (func(), int64, error) {
	if !IsNonSimultHeavyPortGo(port) {
		return func() {}, 0, nil
	}
	_, node := s.getOrCreateNode(host)
	t0 := time.Now()
	select {
	case node.heavySem <- struct{}{}:
		waited := time.Since(t0).Milliseconds()
		cur := node.activeHeavy.Add(1)
		for {
			prevMax := node.maxObservedHeavy.Load()
			if cur <= prevMax || node.maxObservedHeavy.CompareAndSwap(prevMax, cur) {
				break
			}
		}
		var once sync.Once
		release := func() {
			once.Do(func() {
				node.activeHeavy.Add(-1)
				<-node.heavySem
			})
		}
		return release, waited, nil
	case <-ctx.Done():
		return nil, time.Since(t0).Milliseconds(), ctx.Err()
	}
}

func (s *HostCongestionScheduler) SnapshotHost(host string) HostCongestionSnapshot {
	h := normalizeDaemonHostKeyGo(host)
	if h == "" {
		h = "project_global"
	}
	s.mu.RLock()
	node, ok := s.hosts[h]
	s.mu.RUnlock()
	if !ok {
		return HostCongestionSnapshot{
			Host:                    h,
			Initialized:             false,
			AdaptiveTimeoutMs:       DaemonDefaultAdaptiveTimeoutMs,
			BackoffMult:             1.0,
			MaxConcurrentHeavyLimit: DaemonMaxConcurrentHeavyPorts,
		}
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	return snapshotNodeLockedGo(h, node)
}

func resetCongestionNodeLockedGo(n *hostCongestionNode) {
	n.mu.Lock()
	n.initialized = false
	n.srttMs = 0
	n.rttvarMs = 0
	n.adaptiveMs = DaemonDefaultAdaptiveTimeoutMs
	n.backoffMult = 1.0
	n.samples = 0
	n.throttleEvents = 0
	n.mu.Unlock()
}

func (s *HostCongestionScheduler) ClearHost(host string) {
	h := normalizeDaemonHostKeyGo(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	if h != "" {
		if n, ok := s.hosts[h]; ok {
			if n.activeHeavy.Load() > 0 {
				resetCongestionNodeLockedGo(n)
			} else {
				delete(s.hosts, h)
			}
		}
	} else {
		for k, n := range s.hosts {
			if n.activeHeavy.Load() > 0 {
				resetCongestionNodeLockedGo(n)
			} else {
				delete(s.hosts, k)
			}
		}
	}
}

func (s *HostCongestionScheduler) SnapshotAll() map[string]HostCongestionSnapshot {
	s.mu.RLock()
	keys := make([]string, 0, len(s.hosts))
	nodes := make([]*hostCongestionNode, 0, len(s.hosts))
	for k, n := range s.hosts {
		keys = append(keys, k)
		nodes = append(nodes, n)
	}
	s.mu.RUnlock()

	out := make(map[string]HostCongestionSnapshot, len(keys))
	for i, k := range keys {
		n := nodes[i]
		n.mu.Lock()
		out[k] = snapshotNodeLockedGo(k, n)
		n.mu.Unlock()
	}
	return out
}

type EngineDaemonState struct {
	kbMu       sync.RWMutex
	hostKB     map[string]map[string][]string
	Congestion *HostCongestionScheduler
	startedAt  time.Time
	rpcCount   atomic.Uint64
}

func NewEngineDaemonState() *EngineDaemonState {
	return &EngineDaemonState{
		hostKB:     make(map[string]map[string][]string),
		Congestion: NewHostCongestionScheduler(),
		startedAt:  time.Now(),
	}
}

var GlobalEngineDaemonStateGo = NewEngineDaemonState()

func mergeUniqueStringsGo(existing []string, incoming []string) []string {
	if len(incoming) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, v := range existing {
		t := strings.TrimSpace(v)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; !ok {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	for _, v := range incoming {
		if len(out) >= DaemonMaxValuesPerFact {
			break
		}
		t := strings.TrimSpace(v)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; !ok {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

func (st *EngineDaemonState) UpsertHostFacts(host string, facts map[string][]string) (string, int, int) {
	h := normalizeDaemonHostKeyGo(host)
	if h == "" {
		h = "project_global"
	}
	st.kbMu.Lock()
	defer st.kbMu.Unlock()
	hMap, ok := st.hostKB[h]
	if !ok {
		if len(st.hostKB) >= DaemonMaxTrackedHosts {
			for k := range st.hostKB {
				if k != "project_global" {
					delete(st.hostKB, k)
					break
				}
			}
		}
		hMap = make(map[string][]string)
		st.hostKB[h] = hMap
	}
	updatedKeys := 0
	for rawK, vals := range facts {
		k := strings.TrimSpace(strings.ToLower(rawK))
		if k == "" || len(vals) == 0 {
			continue
		}
		if _, exists := hMap[k]; !exists && len(hMap) >= DaemonMaxFactsPerHost {
			continue
		}
		hMap[k] = mergeUniqueStringsGo(hMap[k], vals)
		updatedKeys++
	}
	return h, updatedKeys, len(st.hostKB)
}

func (st *EngineDaemonState) QueryHostFacts(host string, key string) (string, map[string][]string) {
	h := normalizeDaemonHostKeyGo(host)
	if h == "" {
		h = "project_global"
	}
	kNorm := strings.TrimSpace(strings.ToLower(key))
	st.kbMu.RLock()
	defer st.kbMu.RUnlock()
	hMap, ok := st.hostKB[h]
	if !ok {
		return h, map[string][]string{}
	}
	out := make(map[string][]string)
	if kNorm != "" {
		if vals, exists := hMap[kNorm]; exists {
			cp := make([]string, len(vals))
			copy(cp, vals)
			out[kNorm] = cp
		}
		return h, out
	}
	for k, vals := range hMap {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return h, out
}

func (st *EngineDaemonState) SnapshotKB() map[string]map[string][]string {
	st.kbMu.RLock()
	defer st.kbMu.RUnlock()
	out := make(map[string]map[string][]string, len(st.hostKB))
	for h, hMap := range st.hostKB {
		cpMap := make(map[string][]string, len(hMap))
		for k, vals := range hMap {
			cpVals := make([]string, len(vals))
			copy(cpVals, vals)
			cpMap[k] = cpVals
		}
		out[h] = cpMap
	}
	return out
}

func (st *EngineDaemonState) ClearKB(host string) int {
	h := normalizeDaemonHostKeyGo(host)
	st.kbMu.Lock()
	if h != "" {
		delete(st.hostKB, h)
	} else {
		st.hostKB = make(map[string]map[string][]string)
	}
	rem := len(st.hostKB)
	st.kbMu.Unlock()
	if st.Congestion != nil {
		st.Congestion.ClearHost(h)
	}
	return rem
}

func (st *EngineDaemonState) ActiveHostCount() int {
	st.kbMu.RLock()
	n := len(st.hostKB)
	st.kbMu.RUnlock()
	return n
}

type daemonProxyGroupGate struct {
	mu           sync.Mutex
	cond         *sync.Cond
	inFlight     int
	activeProxy  string
	defaultProxy string
}

func newDaemonProxyGroupGate(defaultProxy string) *daemonProxyGroupGate {
	g := &daemonProxyGroupGate{defaultProxy: strings.TrimSpace(defaultProxy)}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *daemonProxyGroupGate) Enter(proxyURL string) func() {
	px := strings.TrimSpace(proxyURL)
	g.mu.Lock()
	for g.inFlight > 0 && g.activeProxy != px {
		g.cond.Wait()
	}
	if g.inFlight == 0 {
		g.activeProxy = px
		setSocketProxyUrlGo(px)
	}
	g.inFlight++
	g.mu.Unlock()

	return func() {
		g.mu.Lock()
		g.inFlight--
		if g.inFlight == 0 {
			g.activeProxy = g.defaultProxy
			setSocketProxyUrlGo(g.defaultProxy)
			g.cond.Broadcast()
		}
		g.mu.Unlock()
	}
}

type DaemonRpcRequest struct {
	ID       string              `json:"id,omitempty"`
	Method   string              `json:"method"`
	Token    string              `json:"token,omitempty"`
	ProxyURL string              `json:"proxy_url,omitempty"`
	Host     string              `json:"host,omitempty"`
	Key      string              `json:"key,omitempty"`
	Values   []string            `json:"values,omitempty"`
	Facts    map[string][]string `json:"facts,omitempty"`
	Port     int                 `json:"port,omitempty"`
	HoldMs   int                 `json:"hold_ms,omitempty"`
	RttMs    float64             `json:"rtt_ms,omitempty"`
	Status   int                 `json:"status,omitempty"`
	TimeoutS float64             `json:"timeout_s,omitempty"`
	Payload  json.RawMessage     `json:"payload,omitempty"`
}

type DaemonRpcResponse struct {
	ABI    int             `json:"abi"`
	ID     string          `json:"id,omitempty"`
	OK     bool            `json:"ok"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

var (
	daemonSelfIdentityOnceGo sync.Once
	daemonSelfExePathGo      string
	daemonSelfExeSha256Go    string
)

func resolveCurrentDaemonBinaryIdentityGo() (string, string) {
	daemonSelfIdentityOnceGo.Do(func() {
		exeP, err := os.Executable()
		if err != nil || strings.TrimSpace(exeP) == "" {
			return
		}
		if realP, rErr := filepath.EvalSymlinks(exeP); rErr == nil && strings.TrimSpace(realP) != "" {
			exeP = realP
		}
		daemonSelfExePathGo = filepath.Clean(exeP)
		f, oErr := os.Open(daemonSelfExePathGo)
		if oErr != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, cErr := io.Copy(h, f); cErr == nil {
			daemonSelfExeSha256Go = hex.EncodeToString(h.Sum(nil))
		}
	})
	return daemonSelfExePathGo, daemonSelfExeSha256Go
}

type EngineDaemonServer struct {
	socketAddr    string
	ipcMode       string
	expectedToken string
	exePath       string
	exeSha256     string
	listener      net.Listener
	State         *EngineDaemonState
	proxyGate     *daemonProxyGroupGate
	connSem       chan struct{}
	heavyFrameSem chan struct{}
	closed        atomic.Bool
	doneCh        chan struct{}
}

func parseDaemonTransportAddrGo(raw string) (string, string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return "", "", errors.New("empty -engine-daemon socket address")
	}
	if strings.HasPrefix(strings.ToLower(addr), "tcp://") {
		hp := strings.TrimSpace(addr[len("tcp://"):])
		h, _, err := net.SplitHostPort(hp)
		if err != nil {
			return "", "", err
		}
		ip := net.ParseIP(strings.Trim(h, "[]"))
		if ip == nil || !ip.IsLoopback() {
			return "", "", errors.New("daemon TCP transport restricted strictly to loopback")
		}
		return "tcp", hp, nil
	}
	return "unix", addr, nil
}

func readDaemonFrameGo(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	frameLen := binary.BigEndian.Uint32(lenBuf[:])
	if frameLen == 0 || frameLen > DaemonMaxFrameBytes {
		return nil, fmt.Errorf("invalid daemon frame length: %d", frameLen)
	}
	if frameLen <= 65536 {
		payload := make([]byte, int(frameLen))
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		return payload, nil
	}
	payload, err := io.ReadAll(io.LimitReader(r, int64(frameLen)))
	if err != nil {
		return nil, err
	}
	if uint32(len(payload)) != frameLen {
		return nil, io.ErrUnexpectedEOF
	}
	return payload, nil
}

func writeDaemonFrameGo(w io.Writer, resp DaemonRpcResponse) error {
	if resp.ABI == 0 {
		resp.ABI = 1000
	}
	body, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if len(body) == 0 || len(body) > DaemonMaxFrameBytes {
		return fmt.Errorf("response frame exceeds ceiling: %d", len(body))
	}
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(body)))
	copy(frame[4:], body)
	_, err = w.Write(frame)
	return err
}

func CallEngineDaemonRpcGo(
	socketAddr string,
	req DaemonRpcRequest,
	timeout time.Duration,
) (*DaemonRpcResponse, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	netProto, dialTarget, addrErr := parseDaemonTransportAddrGo(socketAddr)
	if addrErr != nil {
		return nil, addrErr
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial(netProto, dialTarget)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if len(reqBytes) == 0 || len(reqBytes) > DaemonMaxFrameBytes {
		return nil, errors.New("daemon_client_frame_size_invalid")
	}
	frame := make([]byte, 4+len(reqBytes))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(reqBytes)))
	copy(frame[4:], reqBytes)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	respBytes, err := readDaemonFrameGo(conn)
	if err != nil {
		return nil, err
	}
	var resp DaemonRpcResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func StartEngineDaemonServerGo(
	socketAddr string,
	expectedToken string,
	state *EngineDaemonState,
) (*EngineDaemonServer, error) {
	netProto, bindAddr, addrErr := parseDaemonTransportAddrGo(socketAddr)
	if addrErr != nil {
		return nil, addrErr
	}
	tokClean := strings.TrimSpace(expectedToken)
	if tokClean == "" {
		return nil, errors.New("empty daemon auth token forbidden (fail-closed)")
	}
	isAbstract := runtime.GOOS == "linux" && netProto == "unix" && (strings.HasPrefix(bindAddr, "@") || strings.HasPrefix(bindAddr, "\x00"))
	if netProto == "unix" && !isAbstract {
		bindAddr = filepath.Clean(bindAddr)
		parent := filepath.Dir(bindAddr)
		if parent != "" && parent != "." {
			if err := os.MkdirAll(parent, 0o700); err != nil {
				return nil, err
			}
			pFi, pErr := os.Lstat(parent)
			if pErr != nil || pFi.Mode()&os.ModeSymlink != 0 || !pFi.IsDir() || !isOwnedByCurrentUidGo(pFi) {
				return nil, errors.New("daemon UDS parent must be a non-symlink directory owned by current UID")
			}
			if parent != "/tmp" && parent != filepath.Clean(os.TempDir()) {
				_ = os.Chmod(parent, 0o700)
			}
		}
		if fi, lErr := os.Lstat(bindAddr); lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || fi.Mode().IsRegular() || fi.IsDir() {
				return nil, errors.New("refusing to bind daemon UDS over existing file, directory, or symlink")
			}
		}
	}
	ln, err := net.Listen(netProto, bindAddr)
	if err != nil {
		return nil, err
	}
	if netProto == "unix" && !isAbstract {
		if err := os.Chmod(bindAddr, 0o600); err != nil {
			_ = ln.Close()
			return nil, err
		}
	}
	effAddr := bindAddr
	effIpc := daemonDefaultIpcModeGo()
	if netProto == "tcp" {
		effAddr = "tcp://" + ln.Addr().String()
		effIpc = "LOOPBACK_TCP_TOKEN"
	}
	if state == nil {
		state = GlobalEngineDaemonStateGo
	}
	defPx := strings.TrimSpace(getSocketProxyUrlGo())
	pGate := globalDaemonProxyGateGo
	if defPx != "" {
		pGate = newDaemonProxyGroupGate(defPx)
	}
	selfExePath, selfExeSha := resolveCurrentDaemonBinaryIdentityGo()
	srv := &EngineDaemonServer{
		socketAddr:    effAddr,
		ipcMode:       effIpc,
		expectedToken: tokClean,
		exePath:       selfExePath,
		exeSha256:     selfExeSha,
		listener:      ln,
		State:         state,
		proxyGate:     pGate,
		connSem:       make(chan struct{}, 128),
		heavyFrameSem: make(chan struct{}, 2),
		doneCh:        make(chan struct{}),
	}
	go srv.acceptLoopGo()
	return srv, nil
}

func (srv *EngineDaemonServer) Close() error {
	if srv.closed.Swap(true) {
		return nil
	}
	err := srv.listener.Close()
	<-srv.doneCh
	return err
}

func (srv *EngineDaemonServer) Wait() {
	<-srv.doneCh
}

func (srv *EngineDaemonServer) acceptLoopGo() {
	defer close(srv.doneCh)
	for {
		conn, err := srv.listener.Accept()
		if err != nil {
			if srv.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if srv.connSem != nil {
			select {
			case srv.connSem <- struct{}{}:
			case <-time.After(10 * time.Second):
				_ = conn.Close()
				continue
			}
		}
		go srv.handleConnGo(conn)
	}
}

func (srv *EngineDaemonServer) verifyTokenGo(candidate string) bool {
	if srv.expectedToken == "" || candidate == "" {
		return false
	}
	hCand := sha256.Sum256([]byte(candidate))
	hExp := sha256.Sum256([]byte(srv.expectedToken))
	return subtle.ConstantTimeCompare(hCand[:], hExp[:]) == 1
}

func (srv *EngineDaemonServer) readDaemonFrameBoundedGo(r io.Reader) ([]byte, func(), error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, func() {}, err
	}
	frameLen := binary.BigEndian.Uint32(lenBuf[:])
	if frameLen == 0 || frameLen > DaemonMaxFrameBytes {
		return nil, func() {}, fmt.Errorf("invalid daemon frame length: %d", frameLen)
	}
	releaseHeavy := func() {}
	if frameLen > DaemonHeavyFrameThresholdBytes && srv.heavyFrameSem != nil {
		select {
		case srv.heavyFrameSem <- struct{}{}:
		case <-srv.doneCh:
			return nil, func() {}, net.ErrClosed
		case <-time.After(30 * time.Second):
			return nil, func() {}, errors.New("daemon heavy-frame semaphore timeout")
		}
		var once sync.Once
		releaseHeavy = func() {
			once.Do(func() { <-srv.heavyFrameSem })
		}
	}
	if frameLen <= 65536 {
		payload := make([]byte, int(frameLen))
		if _, err := io.ReadFull(r, payload); err != nil {
			releaseHeavy()
			return nil, func() {}, err
		}
		return payload, releaseHeavy, nil
	}
	payload, err := io.ReadAll(io.LimitReader(r, int64(frameLen)))
	if err != nil {
		releaseHeavy()
		return nil, func() {}, err
	}
	if uint32(len(payload)) != frameLen {
		releaseHeavy()
		return nil, func() {}, io.ErrUnexpectedEOF
	}
	return payload, releaseHeavy, nil
}

func (srv *EngineDaemonServer) handleConnGo(conn net.Conn) {
	if srv.connSem != nil {
		defer func() { <-srv.connSem }()
	}
	defer func() { _ = recover() }()
	defer conn.Close()
	if _, err := verifyDaemonPeerCredGo(conn); err != nil {
		return
	}

	authenticated := false
	processFrame := func() bool {
		readWait := 15 * time.Second
		if authenticated {
			readWait = 5 * time.Minute
		}
		_ = conn.SetReadDeadline(time.Now().Add(readWait))
		rawReq, releaseHeavy, err := srv.readDaemonFrameBoundedGo(conn)
		if err != nil {
			return false
		}
		defer releaseHeavy()
		if len(rawReq) > DaemonHeavyFrameThresholdBytes {
			var preAuth struct {
				ID    string `json:"id"`
				Token string `json:"token"`
			}
			if err := json.Unmarshal(rawReq, &preAuth); err != nil {
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				_ = writeDaemonFrameGo(conn, DaemonRpcResponse{
					ABI:   1000,
					OK:    false,
					Error: "ERR_INVALID_RPC_JSON: " + err.Error(),
				})
				return false
			}
			if !srv.verifyTokenGo(preAuth.Token) {
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				_ = writeDaemonFrameGo(conn, DaemonRpcResponse{
					ABI:   1000,
					ID:    preAuth.ID,
					OK:    false,
					Error: "ERR_UNAUTHORIZED_DAEMON_TOKEN",
				})
				return false
			}
		}
		var req DaemonRpcRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_ = writeDaemonFrameGo(conn, DaemonRpcResponse{
				ABI:   1000,
				OK:    false,
				Error: "ERR_INVALID_RPC_JSON: " + err.Error(),
			})
			return false
		}
		if !srv.verifyTokenGo(req.Token) {
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_ = writeDaemonFrameGo(conn, DaemonRpcResponse{
				ABI:   1000,
				ID:    req.ID,
				OK:    false,
				Error: "ERR_UNAUTHORIZED_DAEMON_TOKEN",
			})
			return false
		}
		authenticated = true
		rawReq = nil

		resp, shouldShutdown := srv.dispatchRpcGo(&req)
		releaseHeavy()
		_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		wErr := writeDaemonFrameGo(conn, resp)
		if shouldShutdown {
			go func() { _ = srv.Close() }()
			return false
		}
		return wErr == nil
	}
	for processFrame() {
	}
}

func extractPayloadProxyUrlGo(raw json.RawMessage) string {
	if len(raw) < 2 || raw[0] != '{' {
		return ""
	}
	var holder struct {
		ProxyURL string `json:"proxy_url"`
	}
	if err := json.Unmarshal(raw, &holder); err == nil {
		return strings.TrimSpace(holder.ProxyURL)
	}
	return ""
}

func injectProxyIntoRawObjectGo(raw json.RawMessage, proxyURL string) json.RawMessage {
	px := strings.TrimSpace(proxyURL)
	if px == "" || len(raw) < 2 || raw[0] != '{' {
		return raw
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return raw
	}
	pxBytes, err := json.Marshal(px)
	if err != nil {
		return raw
	}
	obj["proxy_url"] = pxBytes
	merged, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return merged
}

func marshalRpcSuccessGo(id string, v any) DaemonRpcResponse {
	b, err := json.Marshal(v)
	if err != nil {
		return DaemonRpcResponse{ABI: 1000, ID: id, OK: false, Error: err.Error()}
	}
	return DaemonRpcResponse{ABI: 1000, ID: id, OK: true, Result: b}
}

func normalizeRpcMethodGo(raw string) string {
	m := strings.TrimSpace(strings.ToLower(raw))
	m = strings.TrimLeft(m, "-")
	m = strings.ReplaceAll(m, "-", "_")
	return m
}

func (srv *EngineDaemonServer) enrichStateFromReconDnsGo(rep *ReconDnsReportGo) {
	if rep == nil {
		return
	}
	for _, node := range rep.ResolvedDomains {
		if node.Domain == "" {
			continue
		}
		facts := make(map[string][]string)
		if len(node.IPv4) > 0 {
			facts["host/ipv4"] = node.IPv4
		}
		if len(node.IPv6) > 0 {
			facts["host/ipv6"] = node.IPv6
		}
		if node.CdnWaf != "" {
			facts["host/waf"] = []string{node.CdnWaf}
		}
		if len(facts) > 0 {
			srv.State.UpsertHostFacts(node.Domain, facts)
		}
	}
}

func (srv *EngineDaemonServer) enrichStateFromHttpProbeBatchGo(rep *ReconHttpBatchReportGo) {
	if rep == nil {
		return
	}
	for _, svc := range rep.Services {
		hostKey := svc.Domain
		if hostKey == "" {
			hostKey = svc.URL
		}
		facts := make(map[string][]string)
		if svc.URL != "" {
			facts["services/www"] = []string{svc.URL}
		}
		if len(svc.TechStack) > 0 {
			facts["tech/stack"] = svc.TechStack
		}
		if svc.Server != "" {
			facts["tech/stack"] = append(facts["tech/stack"], svc.Server)
		}
		if svc.WAF != "" {
			facts["host/waf"] = []string{svc.WAF}
		} else if svc.CdnWAF != "" {
			facts["host/waf"] = []string{svc.CdnWAF}
		}
		if len(facts) > 0 {
			srv.State.UpsertHostFacts(hostKey, facts)
		}
		if svc.StatusCode == 429 || svc.StatusCode == 503 {
			srv.State.Congestion.RecordRtt(hostKey, 0, svc.StatusCode)
		}
	}
}

func (srv *EngineDaemonServer) enrichStateFromSocketDemuxGo(hostHint string, rep *SocketDemuxBatchReportGo) {
	if rep == nil {
		return
	}
	var ports []string
	var tech []string
	for _, cs := range rep.ClassifiedServices {
		if cs.Port > 0 {
			ports = append(ports, strconv.Itoa(cs.Port))
		}
		if cs.Version != "" {
			tech = append(tech, cs.Version)
		} else if cs.Protocol != "" {
			tech = append(tech, cs.Protocol)
		}
	}
	if len(ports) > 0 || len(tech) > 0 {
		sort.Strings(ports)
		srv.State.UpsertHostFacts(hostHint, map[string][]string{
			"ports/tcp":     ports,
			"cpe/inventory": tech,
		})
	}
}

func (srv *EngineDaemonServer) mergeStoredHostKbForBatchGo(hostHint string, incoming map[string]string) map[string]string {
	if srv == nil || srv.State == nil {
		return incoming
	}
	_, stored := srv.State.QueryHostFacts(hostHint, "")
	if len(stored) == 0 {
		return incoming
	}
	merged := make(map[string]string, len(incoming)+len(stored))
	for k, vals := range stored {
		if len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
			merged[k] = strings.TrimSpace(vals[0])
		}
	}
	for k, v := range incoming {
		merged[k] = v
	}
	return merged
}

func (srv *EngineDaemonServer) dispatchRpcGo(req *DaemonRpcRequest) (DaemonRpcResponse, bool) {
	rpcSeq := srv.State.rpcCount.Add(1)
	method := normalizeRpcMethodGo(req.Method)

	switch method {
	case "ping":
		congAll := srv.State.Congestion.SnapshotAll()
		ipcVal := srv.ipcMode
		if ipcVal == "" {
			ipcVal = daemonDefaultIpcModeGo()
		}
		return marshalRpcSuccessGo(req.ID, map[string]any{
			"abi":                1000,
			"engine":             "deadhand-go-engine-daemon",
			"ipc":                ipcVal,
			"socket_addr":        srv.socketAddr,
			"exe_path":           srv.exePath,
			"exe_sha256":         srv.exeSha256,
			"pid":                os.Getpid(),
			"uid":                os.Getuid(),
			"uptime_ms":          time.Since(srv.State.startedAt).Milliseconds(),
			"active_hosts":       srv.State.ActiveHostCount(),
			"rpc_count":          rpcSeq,
			"non_simult_ports":   NonSimultHeavyPortsGo,
			"congestion_hosts":   len(congAll),
			"congestion_summary": congAll,
		}), false

	case "shutdown":
		GlobalEgressCanaryManagerGo.StopSessionGo("")
		GlobalDaemonLiveProxyGo.StopGo()
		return marshalRpcSuccessGo(req.ID, map[string]any{
			"shutting_down": true,
			"pid":           os.Getpid(),
			"rpc_count":     rpcSeq,
		}), true

	case "kb_upsert":
		facts := make(map[string][]string)
		for k, v := range req.Facts {
			facts[k] = v
		}
		if req.Key != "" && len(req.Values) > 0 {
			facts[req.Key] = append(facts[req.Key], req.Values...)
		}
		hostArg := req.Host
		if len(req.Payload) > 0 {
			var pl struct {
				Host  string                         `json:"host"`
				Key   string                         `json:"key"`
				Vals  []string                       `json:"values"`
				Facts map[string][]string            `json:"facts"`
				Hosts map[string]map[string][]string `json:"hosts"`
			}
			if json.Unmarshal(req.Payload, &pl) == nil {
				if hostArg == "" {
					hostArg = pl.Host
				}
				for k, v := range pl.Facts {
					facts[k] = append(facts[k], v...)
				}
				if pl.Key != "" && len(pl.Vals) > 0 {
					facts[pl.Key] = append(facts[pl.Key], pl.Vals...)
				}
				if len(pl.Hosts) > 0 {
					totalUpdated := 0
					totalHosts := 0
					for hName, hFacts := range pl.Hosts {
						_, upd, th := srv.State.UpsertHostFacts(hName, hFacts)
						totalUpdated += upd
						totalHosts = th
					}
					if len(facts) == 0 {
						return marshalRpcSuccessGo(req.ID, map[string]any{
							"keys_updated": totalUpdated,
							"total_hosts":  totalHosts,
						}), false
					}
				}
			}
		}
		normH, upd, totalH := srv.State.UpsertHostFacts(hostArg, facts)
		return marshalRpcSuccessGo(req.ID, map[string]any{
			"host":         normH,
			"keys_updated": upd,
			"total_hosts":  totalH,
		}), false

	case "kb_query":
		normH, facts := srv.State.QueryHostFacts(req.Host, req.Key)
		if req.Key != "" {
			kLow := strings.TrimSpace(strings.ToLower(req.Key))
			vals := facts[kLow]
			if vals == nil {
				vals = []string{}
			}
			return marshalRpcSuccessGo(req.ID, map[string]any{
				"host":   normH,
				"key":    kLow,
				"values": vals,
				"facts":  facts,
			}), false
		}
		return marshalRpcSuccessGo(req.ID, map[string]any{
			"host":  normH,
			"facts": facts,
		}), false

	case "kb_snapshot":
		snap := srv.State.SnapshotKB()
		return marshalRpcSuccessGo(req.ID, map[string]any{
			"total_hosts": len(snap),
			"hosts":       snap,
		}), false

	case "kb_clear":
		rem := srv.State.ClearKB(req.Host)
		return marshalRpcSuccessGo(req.ID, map[string]any{
			"cleared":         true,
			"remaining_hosts": rem,
		}), false

	case "congestion_record_rtt":
		snap := srv.State.Congestion.RecordRtt(req.Host, req.RttMs, req.Status)
		return marshalRpcSuccessGo(req.ID, snap), false

	case "congestion_acquire_port":
		tSec := req.TimeoutS
		if math.IsNaN(tSec) || math.IsInf(tSec, 0) || tSec <= 0 {
			tSec = 5.0
		} else if tSec > 60.0 {
			tSec = 60.0
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(tSec*float64(time.Second)))
		defer cancel()
		rel, waitedMs, err := srv.State.Congestion.AcquirePortPermit(ctx, req.Host, req.Port)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: "ERR_CONGESTION_SEMAPHORE_TIMEOUT: " + err.Error()}, false
		}
		holdMs := req.HoldMs
		if holdMs > 2000 {
			holdMs = 2000
		}
		if holdMs > 0 {
			time.Sleep(time.Duration(holdMs) * time.Millisecond)
		}
		snap := srv.State.Congestion.SnapshotHost(req.Host)
		rel()
		return marshalRpcSuccessGo(req.ID, map[string]any{
			"host":                   snap.Host,
			"port":                   req.Port,
			"is_heavy_non_simult":    IsNonSimultHeavyPortGo(req.Port),
			"waited_ms":              waitedMs,
			"adaptive_timeout_ms":    snap.AdaptiveTimeoutMs,
			"max_observed_heavy":     snap.MaxObservedHeavyPorts,
			"max_concurrent_heavy":   DaemonMaxConcurrentHeavyPorts,
		}), false

	case "congestion_stats":
		if strings.TrimSpace(req.Host) != "" {
			return marshalRpcSuccessGo(req.ID, srv.State.Congestion.SnapshotHost(req.Host)), false
		}
		all := srv.State.Congestion.SnapshotAll()
		return marshalRpcSuccessGo(req.ID, map[string]any{
			"total_hosts":      len(all),
			"non_simult_ports": NonSimultHeavyPortsGo,
			"hosts":            all,
		}), false

	case "diff_git_workspace":
		rep, err := DiffGitWorkspaceFromJsonBytesGo(req.Payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false
	}

	// Engine Batch Multiplexing with Shared-Proxy Group Isolation (0% Real-IP Leak)
	effProxy := strings.TrimSpace(req.ProxyURL)
	if effProxy == "" {
		effProxy = extractPayloadProxyUrlGo(req.Payload)
	}
	if effProxy == "" {
		effProxy = srv.proxyGate.defaultProxy
	}
	payload := injectProxyIntoRawObjectGo(req.Payload, effProxy)
	leaveProxy := srv.proxyGate.Enter(effProxy)
	defer leaveProxy()

	switch method {
	case "recon_dns":
		var r ReconDnsRequestGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := RunStandaloneReconDnsGo(r)
		srv.enrichStateFromReconDnsGo(&rep)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "query_dns_batch":
		rep, err := QueryDnsBatchFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "audit_ldap_posture":
		rep, err := AuditLdapDirectoryPostureFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "collect_windows_posture":
		rep, err := CollectWindowsPostureFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "collect_netos_posture":
		rep, err := CollectNetOsPostureFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "collect_ssh_posture":
		rep, err := CollectSshPostureFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		if rep.OK && rep.Host != "" {
			srv.State.UpsertHostFacts(rep.Host, map[string][]string{"lsc/verified": {"true"}})
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "collect_smb_posture":
		rep, err := CollectSmb2PostureFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		if rep.OK && rep.Host != "" {
			srv.State.UpsertHostFacts(rep.Host, map[string][]string{"lsc/verified": {"true"}})
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "collect_snmp_posture":
		rep, err := CollectSnmpPostureFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "collect_db_hypervisor_lsc":
		rep, err := CollectDbHypervisorLscFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		if rep.OK && rep.Host != "" {
			srv.State.UpsertHostFacts(rep.Host, map[string][]string{"lsc/verified": {"true"}})
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "collect_cloud_cspm":
		rep, err := CollectCloudCspmFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "audit_api_crud_bola":
		rep, err := RunApiCrudBolaFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "sync_csaf_feeds":
		rep, err := SyncCsafFeedsFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "discover_subnet_alive":
		rep, err := RunBoreasAliveDiscoveryFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "run_nvt_v3_dag":
		var r NvtV3DagRequestGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		_, daemonFacts := srv.State.QueryHostFacts(r.Host, "")
		if len(daemonFacts) > 0 {
			if r.InitialHostKB == nil {
				r.InitialHostKB = make(map[string][]string)
			}
			for fk, fv := range daemonFacts {
				r.InitialHostKB[fk] = append(r.InitialHostKB[fk], fv...)
			}
		}
		rep := RunNvtV3DagGo(r)
		if rep.OK && rep.Host != "" && len(rep.DetectedFacts) > 0 {
			srv.State.UpsertHostFacts(rep.Host, rep.DetectedFacts)
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "probe_http_batch":
		var r ReconHttpBatchReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep, err := RunReconHttpProbeBatchGo(&r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		srv.enrichStateFromHttpProbeBatchGo(rep)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "http_exchange":
		rep, err := RunHttpExchangeFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		if rep != nil && rep.Host != "" && rep.RttMs > 0 {
			srv.State.Congestion.RecordRtt(rep.Host, rep.RttMs, rep.StatusCode)
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "catalog_web_routes":
		rep, err := CatalogWebRoutesFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "inspect_oci_archive":
		rep, err := InspectOciArchiveFromJsonBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "inspect_oci_registry":
		rep, err := InspectOciRegistryFromJsonBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "fetch_js_batch":
		var r ReconJsFetchBatchReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep, err := RunReconJsFetchBatchGo(&r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "crawl_bfs":
		var r WebBfsCrawlRequest
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep, err := RunStandaloneWebBfsCrawlerGo(&r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "classify_sockets":
		var r SocketDemuxBatchReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		hHint := strings.TrimSpace(r.DispHost)
		if hHint == "" {
			hHint = strings.TrimSpace(r.Host)
		}
		r.HostKB = srv.mergeStoredHostKbForBatchGo(hHint, r.HostKB)
		rep, dispH, err := RunSocketDemuxBatchGo(&r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		srv.enrichStateFromSocketDemuxGo(dispH, rep)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "run_web_posture_batch":
		var r WebPostureBatchReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		hHint := strings.TrimSpace(r.CanonHost)
		if hHint == "" && len(r.Targets) > 0 {
			hHint = r.Targets[0].URL
		}
		r.HostKB = srv.mergeStoredHostKbForBatchGo(hHint, r.HostKB)
		rep, err := RunWebPostureBatchGo(&r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "run_nvt_batch":
		var r NvtBatchRequestGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep, err := RunClusteredNvtBatchGo(&r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "dast_verify":
		var r ActiveDastRequest
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := RunStandaloneActiveDastGo(r)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "authz_verify":
		var r AuthzEngineRequest
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := RunStandaloneAuthzEngineGo(r)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "verify_bola_live":
		var r LiveBolaReplayRequestGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep, err := RunLiveBolaReplayGo(&r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "catalog_artifacts_sca", "scan_artifact_sca":
		var r ArtifactScaCatalogReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := CatalogArtifactsScaGo(r)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "osint_pivot":
		var nodes []OsintAssetNode
		if err := json.Unmarshal(req.Payload, &nodes); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := BuildOsintPivotGraphGo(nodes)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "verify_access_matrix":
		var probes []AccessMatrixProbe
		if err := json.Unmarshal(req.Payload, &probes); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		hits := EvaluateAccessMatrixGo(probes)
		if hits == nil {
			hits = []AccessMatrixFinding{}
		}
		return marshalRpcSuccessGo(req.ID, hits), false

	case "audit_cloud_posture":
		var items []CloudPostureInput
		if err := json.Unmarshal(req.Payload, &items); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		hits := AuditCloudPostureGo(items)
		if hits == nil {
			hits = []CloudPostureFinding{}
		}
		return marshalRpcSuccessGo(req.ID, hits), false

	case "audit_http_framing":
		var items []HttpFramingInput
		if err := json.Unmarshal(req.Payload, &items); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		hits := AuditHttpRfc9112FramingGo(items)
		if hits == nil {
			hits = []HttpFramingFinding{}
		}
		return marshalRpcSuccessGo(req.ID, hits), false

	case "audit_tls_posture":
		rep, err := AuditTlsPostureBatchFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		for _, tr := range rep.Results {
			if tr.Reachable && tr.Host != "" {
				facts := map[string][]string{}
				if tr.TLSVersion != "" {
					facts["tls/version"] = []string{tr.TLSVersion}
				}
				if tr.ALPN != "" {
					facts["tls/alpn"] = []string{tr.ALPN}
				}
				if len(facts) > 0 {
					srv.State.UpsertHostFacts(tr.Host, facts)
				}
			}
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "audit_k8s_live":
		rep, err := AuditK8sLiveFromBytesGo(payload)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "collect_local_lsc":
		rootPfx := "/"
		if len(req.Payload) > 0 {
			var holder struct {
				RootPrefix string `json:"root_prefix"`
			}
			if json.Unmarshal(req.Payload, &holder) == nil && holder.RootPrefix != "" {
				rootPfx = holder.RootPrefix
			}
		}
		snap := CollectLocalLscSnapshotGo(rootPfx)
		return marshalRpcSuccessGo(req.ID, snap), false

	case "postgres_wire_rpc":
		var r PostgresWireRpcReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := RunPostgresWireRpcGo(r)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "eval_scan_window":
		var r ScanWindowEvalReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := EvaluateScanWindowAndZoneShardsGo(r)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "canary_start":
		var r EgressCanaryStartReqGo
		if len(payload) > 0 {
			if err := json.Unmarshal(payload, &r); err != nil {
				return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
			}
		}
		rep, err := GlobalEgressCanaryManagerGo.StartSessionGo(r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "canary_mint_token":
		var r EgressCanaryMintReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		sess, ok := GlobalEgressCanaryManagerGo.GetSessionGo(r.SessionID)
		if !ok || sess == nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: "canary_session_not_found"}, false
		}
		rep, err := sess.MintTokenGo(r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "canary_poll":
		var r EgressCanaryPollReqGo
		if len(payload) > 0 {
			if err := json.Unmarshal(payload, &r); err != nil {
				return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
			}
		}
		sess, ok := GlobalEgressCanaryManagerGo.GetSessionGo(r.SessionID)
		if !ok || sess == nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: "canary_session_not_found"}, false
		}
		rep := sess.PollEventsGo(r.Token, r.Asset)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "canary_stop":
		var r struct {
			SessionID string `json:"session_id"`
		}
		if len(payload) > 0 {
			_ = json.Unmarshal(payload, &r)
		}
		rep := GlobalEgressCanaryManagerGo.StopSessionGo(r.SessionID)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "verify_egress_canary", "canary_verify":
		var r EgressCanaryVerifyReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := VerifyEgressCanaryPostureGo(r)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "audit_proxy_oidc_parity", "proxy_oidc_parity":
		var r ProxyOidcParityReqGo
		if err := json.Unmarshal(payload, &r); err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		rep := AuditProxyRoutingAndOidcPostureGo(r)
		return marshalRpcSuccessGo(req.ID, rep), false

	case "live_proxy_start":
		var r DaemonLiveProxyStartReqGo
		if len(payload) > 0 {
			if err := json.Unmarshal(payload, &r); err != nil {
				return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
			}
		}
		if strings.TrimSpace(r.UpstreamProxy) == "" && strings.TrimSpace(req.ProxyURL) != "" {
			r.UpstreamProxy = strings.TrimSpace(req.ProxyURL)
		}
		rep, err := GlobalDaemonLiveProxyGo.StartGo(r)
		if err != nil {
			return DaemonRpcResponse{ABI: 1000, ID: req.ID, OK: false, Error: err.Error()}, false
		}
		return marshalRpcSuccessGo(req.ID, rep), false

	case "live_proxy_poll":
		return marshalRpcSuccessGo(req.ID, GlobalDaemonLiveProxyGo.PollGo()), false

	case "live_proxy_stop":
		return marshalRpcSuccessGo(req.ID, GlobalDaemonLiveProxyGo.StopGo()), false

	default:
		return DaemonRpcResponse{
			ABI:   1000,
			ID:    req.ID,
			OK:    false,
			Error: "ERR_UNKNOWN_DAEMON_METHOD: " + req.Method,
		}, false
	}
}

func RunEngineDaemonGo(socketAddr string, expectedToken string) error {
	srv, err := StartEngineDaemonServerGo(socketAddr, expectedToken, GlobalEngineDaemonStateGo)
	if err != nil {
		return err
	}
	srv.Wait()
	return nil
}
