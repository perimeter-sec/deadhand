// DEADHAND Enterprise Credentialed Vault (AES-256-GCM) & Pure-Go RFC 4253/8731 SSHv2 Client Transport (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	sshMsgDisconnect      = 1
	sshMsgIgnore          = 2
	sshMsgUnimplemented   = 3
	sshMsgDebug           = 4
	sshMsgServiceRequest  = 5
	sshMsgServiceAccept   = 6
	sshMsgKexInit         = 20
	sshMsgNewKeys         = 21
	sshMsgEcdhInit        = 30
	sshMsgEcdhReply       = 31
	sshMsgUserauthRequest = 50
	sshMsgUserauthFailure = 51
	sshMsgUserauthSuccess = 52
	sshMsgUserauthBanner  = 53
	sshMsgGlobalRequest   = 80
	sshMsgChannelOpen     = 90
	sshMsgChannelOpenConf = 91
	sshMsgChannelOpenFail = 92
	sshMsgChannelWinAdj   = 93
	sshMsgChannelData     = 94
	sshMsgChannelExtData  = 95
	sshMsgChannelEof      = 96
	sshMsgChannelClose    = 97
	sshMsgChannelRequest  = 98
	sshMsgChannelSuccess  = 99
	sshMsgChannelFailure  = 100
)

type VaultSealRequestGo struct {
	VaultID       string            `json:"vault_id"`
	Protocol      string            `json:"protocol"`
	AllowedScope  string            `json:"allowed_scope"`
	MasterSecret  string            `json:"master_secret"`
	SecretPayload map[string]string `json:"secret_payload"`
}

type VaultSealReportGo struct {
	ABI           int    `json:"abi"`
	OK            bool   `json:"ok"`
	VaultID       string `json:"vault_id"`
	EnvelopeToken string `json:"envelope_token,omitempty"`
	Error         string `json:"error,omitempty"`
}

type VaultUnsealRequestGo struct {
	VaultID       string `json:"vault_id"`
	Protocol      string `json:"protocol"`
	AllowedScope  string `json:"allowed_scope"`
	MasterSecret  string `json:"master_secret"`
	EnvelopeToken string `json:"envelope_token"`
}

type VaultUnsealReportGo struct {
	ABI           int               `json:"abi"`
	OK            bool              `json:"ok"`
	VaultID       string            `json:"vault_id"`
	SecretPayload map[string]string `json:"secret_payload,omitempty"`
	Error         string            `json:"error,omitempty"`
}

func buildVaultAadBytesGo(vaultID, protocol, allowedScope string) []byte {
	return []byte("deadhand-vault-v1|" + strings.TrimSpace(vaultID) + "|" +
		strings.ToLower(strings.TrimSpace(protocol)) + "|" +
		strings.ToLower(strings.TrimSpace(allowedScope)))
}

func wipeBytesGo(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func hasVaultDelimiterGo(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '|' || ch == '\r' || ch == '\n' || ch < 0x20 || ch == 0x7f {
			return true
		}
	}
	return false
}

func SealCredentialVaultGo(req VaultSealRequestGo) VaultSealReportGo {
	rep := VaultSealReportGo{ABI: 1000, VaultID: strings.TrimSpace(req.VaultID)}
	proto := strings.TrimSpace(req.Protocol)
	if rep.VaultID == "" || proto == "" || hasVaultDelimiterGo(rep.VaultID) || hasVaultDelimiterGo(proto) ||
		hasVaultDelimiterGo(req.AllowedScope) || len(req.MasterSecret) < 12 || len(req.SecretPayload) == 0 {
		rep.Error = "invalid_vault_seal_parameters"
		return rep
	}
	plainBytes, jErr := json.Marshal(req.SecretPayload)
	if jErr != nil {
		rep.Error = jErr.Error()
		return rep
	}
	defer wipeBytesGo(plainBytes)

	var salt [16]byte
	var nonce [12]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		rep.Error = "csprng_salt_failed"
		return rep
	}
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		rep.Error = "csprng_nonce_failed"
		return rep
	}
	kek := pbkdf2HmacSha256Go([]byte(req.MasterSecret), salt[:], 210000, 32)
	defer wipeBytesGo(kek)

	blk, bErr := aes.NewCipher(kek)
	if bErr != nil {
		rep.Error = bErr.Error()
		return rep
	}
	gcm, gErr := cipher.NewGCM(blk)
	if gErr != nil {
		rep.Error = gErr.Error()
		return rep
	}
	aad := buildVaultAadBytesGo(rep.VaultID, req.Protocol, req.AllowedScope)
	ct := gcm.Seal(nil, nonce[:], plainBytes, aad)
	rep.OK = true
	rep.EnvelopeToken = "spvault1$" + hex.EncodeToString(salt[:]) + "$" + hex.EncodeToString(nonce[:]) + "$" + hex.EncodeToString(ct)
	return rep
}

func UnsealCredentialVaultGo(req VaultUnsealRequestGo) VaultUnsealReportGo {
	rep := VaultUnsealReportGo{ABI: 1000, VaultID: strings.TrimSpace(req.VaultID)}
	proto := strings.TrimSpace(req.Protocol)
	if rep.VaultID == "" || proto == "" || hasVaultDelimiterGo(rep.VaultID) || hasVaultDelimiterGo(proto) ||
		hasVaultDelimiterGo(req.AllowedScope) || len(req.MasterSecret) < 12 {
		rep.Error = "invalid_vault_unseal_parameters"
		return rep
	}
	parts := strings.Split(strings.TrimSpace(req.EnvelopeToken), "$")
	if len(parts) != 4 || parts[0] != "spvault1" {
		rep.Error = "malformed_vault_envelope"
		return rep
	}
	salt, e1 := hex.DecodeString(parts[1])
	nonce, e2 := hex.DecodeString(parts[2])
	ct, e3 := hex.DecodeString(parts[3])
	if e1 != nil || e2 != nil || e3 != nil || len(salt) != 16 || len(nonce) != 12 || len(ct) < 17 {
		rep.Error = "invalid_vault_hex_fields"
		return rep
	}
	kek := pbkdf2HmacSha256Go([]byte(req.MasterSecret), salt, 210000, 32)
	defer wipeBytesGo(kek)

	blk, bErr := aes.NewCipher(kek)
	if bErr != nil {
		rep.Error = bErr.Error()
		return rep
	}
	gcm, gErr := cipher.NewGCM(blk)
	if gErr != nil {
		rep.Error = gErr.Error()
		return rep
	}
	aad := buildVaultAadBytesGo(rep.VaultID, req.Protocol, req.AllowedScope)
	plain, oErr := gcm.Open(nil, nonce, ct, aad)
	if oErr != nil {
		rep.Error = "vault_aead_authentication_failed"
		return rep
	}
	defer wipeBytesGo(plain)

	var out map[string]string
	if uErr := json.Unmarshal(plain, &out); uErr != nil {
		rep.Error = "vault_payload_corrupt"
		return rep
	}
	rep.OK = true
	rep.SecretPayload = out
	return rep
}

func SealCredentialVaultFromFileGo(path string) (VaultSealReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return VaultSealReportGo{ABI: 1000, Error: err.Error()}, err
	}
	var req VaultSealRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return VaultSealReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return SealCredentialVaultGo(req), nil
}

func UnsealCredentialVaultFromFileGo(path string) (VaultUnsealReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return VaultUnsealReportGo{ABI: 1000, Error: err.Error()}, err
	}
	var req VaultUnsealRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return VaultUnsealReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return UnsealCredentialVaultGo(req), nil
}

// --- Pure-Go RFC 4253 / RFC 8731 / RFC 4252 / RFC 4254 SSHv2 Client Transport ---

type SshPostureCollectReqGo struct {
	Target                string            `json:"target"`
	Username              string            `json:"username,omitempty"`
	Password              string            `json:"password,omitempty"`
	PrivateKeyPEM         string            `json:"private_key_pem,omitempty"`
	PrivateKeyPath        string            `json:"private_key_path,omitempty"`
	ExpectedHostKeySHA256 string            `json:"expected_hostkey_sha256,omitempty"`
	Mode                  string            `json:"mode,omitempty"` // "linux", "netos", "custom_readonly"
	VendorHint            string            `json:"vendor_hint,omitempty"`
	ProxyURL              string            `json:"proxy_url,omitempty"`
	VHostIPMap            map[string]string `json:"vhost_ip_map,omitempty"`
	InScopeHosts          []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope            []string          `json:"out_of_scope,omitempty"`
	TimeoutMs             int               `json:"timeout_ms,omitempty"`
}

type SshPostureCollectReportGo struct {
	ABI              int      `json:"abi"`
	OK               bool     `json:"ok"`
	AssetURI         string   `json:"asset_uri"`
	Host             string   `json:"host"`
	Port             int      `json:"port"`
	ServerBanner     string   `json:"server_banner,omitempty"`
	HostKeyAlgo      string   `json:"hostkey_algo,omitempty"`
	HostKeySHA256    string   `json:"hostkey_sha256,omitempty"`
	Mode             string   `json:"mode,omitempty"`
	VendorFamily     string   `json:"vendor_family,omitempty"`
	KernelVersion    string   `json:"kernel_version,omitempty"`
	OsRelease        string   `json:"os_release,omitempty"`
	LivepatchActive  bool     `json:"livepatch_active"`
	ShadowWorldRead  bool     `json:"shadow_world_read"`
	PasswdWorldWrite bool     `json:"passwd_world_write"`
	DockerSockOpen   bool     `json:"docker_sock_open"`
	SshdConfig       string   `json:"sshd_config,omitempty"`
	SysctlText       string   `json:"sysctl_text,omitempty"`
	PackagesText     string   `json:"packages_text,omitempty"`
	PackageCount     int      `json:"package_count"`
	VersionBanner    string   `json:"version_banner,omitempty"`
	ConfigText       string   `json:"config_text,omitempty"`
	RawOutput        string   `json:"raw_output,omitempty"`
	RiskySuidBins    []string `json:"risky_suid_bins,omitempty"`
	Error            string   `json:"error,omitempty"`
}

func sshPutBytesGo(dst *bytes.Buffer, b []byte) {
	var ln [4]byte
	binary.BigEndian.PutUint32(ln[:], uint32(len(b)))
	dst.Write(ln[:])
	dst.Write(b)
}

func sshPutStringGo(dst *bytes.Buffer, s string) {
	sshPutBytesGo(dst, []byte(s))
}

func sshPutMpintGo(dst *bytes.Buffer, raw []byte) {
	i := 0
	for i < len(raw) && raw[i] == 0 {
		i++
	}
	trimmed := raw[i:]
	if len(trimmed) == 0 {
		dst.Write([]byte{0, 0, 0, 0})
		return
	}
	if (trimmed[0] & 0x80) != 0 {
		var ln [4]byte
		binary.BigEndian.PutUint32(ln[:], uint32(len(trimmed)+1))
		dst.Write(ln[:])
		dst.WriteByte(0)
		dst.Write(trimmed)
		return
	}
	sshPutBytesGo(dst, trimmed)
}

func sshReadBytesGo(buf []byte, off int) ([]byte, int, bool) {
	if off < 0 || off > len(buf)-4 {
		return nil, len(buf), false
	}
	ln := int(binary.BigEndian.Uint32(buf[off : off+4]))
	if ln < 0 || ln > len(buf)-off-4 {
		return nil, len(buf), false
	}
	return buf[off+4 : off+4+ln], off + 4 + ln, true
}

type sshTransportConnGo struct {
	conn     net.Conn
	seqSend  uint32
	seqRecv  uint32
	encSend  cipher.Stream
	encRecv  cipher.Stream
	macSend  []byte
	macRecv  []byte
	blockSz  int
	deadline time.Duration
}

func (t *sshTransportConnGo) writePacket(payload []byte) error {
	bSz := t.blockSz
	if bSz < 8 {
		bSz = 8
	}
	unpadded := 4 + 1 + len(payload)
	padLen := bSz - (unpadded % bSz)
	if padLen < 4 {
		padLen += bSz
	}
	pktLen := 1 + len(payload) + padLen
	plain := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(plain[0:4], uint32(pktLen))
	plain[4] = byte(padLen)
	copy(plain[5:5+len(payload)], payload)
	if _, err := io.ReadFull(rand.Reader, plain[5+len(payload):]); err != nil {
		return err
	}

	var macTag []byte
	if len(t.macSend) > 0 {
		h := hmac.New(sha256.New, t.macSend)
		var seqB [4]byte
		binary.BigEndian.PutUint32(seqB[:], t.seqSend)
		h.Write(seqB[:])
		h.Write(plain)
		macTag = h.Sum(nil)
	}
	t.seqSend++

	wire := plain
	if t.encSend != nil {
		wire = make([]byte, len(plain))
		t.encSend.XORKeyStream(wire, plain)
	}
	if len(macTag) > 0 {
		wire = append(wire, macTag...)
	}
	_ = t.conn.SetWriteDeadline(time.Now().Add(t.deadline))
	_, err := t.conn.Write(wire)
	return err
}

func (t *sshTransportConnGo) readPacket(br *bufio.Reader) ([]byte, error) {
	ignoredCnt := 0
	for {
		_ = t.conn.SetReadDeadline(time.Now().Add(t.deadline))
		bSz := t.blockSz
		if bSz < 8 {
			bSz = 8
		}
		firstEnc := make([]byte, bSz)
		if _, err := io.ReadFull(br, firstEnc); err != nil {
			return nil, err
		}
		firstPlain := make([]byte, bSz)
		if t.encRecv != nil {
			t.encRecv.XORKeyStream(firstPlain, firstEnc)
		} else {
			copy(firstPlain, firstEnc)
		}
		pktLen := int(binary.BigEndian.Uint32(firstPlain[0:4]))
		if pktLen < 5 || pktLen > 1048576 || ((4+pktLen)%bSz) != 0 {
			return nil, errors.New("ssh_invalid_packet_length")
		}
		totalLen := 4 + pktLen
		fullPlain := make([]byte, totalLen)
		copy(fullPlain[0:bSz], firstPlain)
		if totalLen > bSz {
			remEnc := make([]byte, totalLen-bSz)
			if _, err := io.ReadFull(br, remEnc); err != nil {
				return nil, err
			}
			if t.encRecv != nil {
				t.encRecv.XORKeyStream(fullPlain[bSz:], remEnc)
			} else {
				copy(fullPlain[bSz:], remEnc)
			}
		}
		if len(t.macRecv) > 0 {
			gotMac := make([]byte, 32)
			if _, err := io.ReadFull(br, gotMac); err != nil {
				return nil, err
			}
			h := hmac.New(sha256.New, t.macRecv)
			var seqB [4]byte
			binary.BigEndian.PutUint32(seqB[:], t.seqRecv)
			h.Write(seqB[:])
			h.Write(fullPlain)
			expMac := h.Sum(nil)
			if subtle.ConstantTimeCompare(gotMac, expMac) != 1 {
				return nil, errors.New("ssh_hmac_verification_failed")
			}
		}
		t.seqRecv++
		padLen := int(fullPlain[4])
		if padLen < 4 || 1+padLen > pktLen {
			return nil, errors.New("ssh_invalid_padding_length")
		}
		payload := fullPlain[5 : 4+pktLen-padLen]
		if len(payload) == 0 {
			ignoredCnt++
			if ignoredCnt > 32 {
				return nil, errors.New("ssh_excessive_ignored_packets")
			}
			continue
		}
		if payload[0] == sshMsgIgnore || payload[0] == sshMsgDebug || payload[0] == sshMsgUserauthBanner || payload[0] == sshMsgGlobalRequest {
			ignoredCnt++
			if ignoredCnt > 32 {
				return nil, errors.New("ssh_excessive_ignored_packets")
			}
			continue
		}
		if payload[0] == sshMsgDisconnect {
			return nil, errors.New("ssh_peer_disconnected")
		}
		return payload, nil
	}
}

func deriveSshKeyGo(kMpintBytes []byte, h []byte, letter byte, sessionID []byte, needLen int) []byte {
	d := sha256.New()
	d.Write(kMpintBytes)
	d.Write(h)
	d.Write([]byte{letter})
	d.Write(sessionID)
	out := d.Sum(nil)
	for len(out) < needLen {
		d2 := sha256.New()
		d2.Write(kMpintBytes)
		d2.Write(h)
		d2.Write(out)
		out = append(out, d2.Sum(nil)...)
	}
	return out[:needLen]
}

func parseOpenSshEd25519PrivateKeyGo(rawKey string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	s := strings.TrimSpace(rawKey)
	if s == "" {
		return nil, nil, errors.New("empty_ssh_key")
	}
	if !strings.Contains(s, "BEGIN") {
		if b, err := hex.DecodeString(s); err == nil {
			defer wipeBytesGo(b)
			if len(b) == ed25519.SeedSize {
				priv := ed25519.NewKeyFromSeed(b)
				return priv, priv.Public().(ed25519.PublicKey), nil
			}
			if len(b) == ed25519.PrivateKeySize {
				derived := ed25519.NewKeyFromSeed(b[:ed25519.SeedSize])
				if subtle.ConstantTimeCompare(derived[ed25519.SeedSize:], b[ed25519.SeedSize:]) != 1 {
					wipeBytesGo(derived)
					return nil, nil, errors.New("ed25519_seed_pubkey_mismatch")
				}
				pubCopy := append(ed25519.PublicKey(nil), derived[ed25519.SeedSize:]...)
				return derived, pubCopy, nil
			}
		}
		return nil, nil, errors.New("unsupported_raw_ed25519_key")
	}
	var b64Lines []string
	inBody := false
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "-----BEGIN ") {
			inBody = true
			continue
		}
		if strings.HasPrefix(ln, "-----END ") {
			break
		}
		if inBody && ln != "" && !strings.Contains(ln, ":") {
			b64Lines = append(b64Lines, ln)
		}
	}
	blob, err := base64.StdEncoding.DecodeString(strings.Join(b64Lines, ""))
	if err != nil {
		return nil, nil, err
	}
	defer wipeBytesGo(blob)
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(blob, []byte(magic)) {
		return nil, nil, errors.New("unsupported_ssh_key_format_requires_openssh_ed25519")
	}
	pos := len(magic)
	cipherName, pos, ok1 := sshReadBytesGo(blob, pos)
	kdfName, pos, ok2 := sshReadBytesGo(blob, pos)
	_, pos, ok3 := sshReadBytesGo(blob, pos)
	if !ok1 || !ok2 || !ok3 || string(cipherName) != "none" || string(kdfName) != "none" {
		return nil, nil, errors.New("encrypted_openssh_key_requires_unsealed_vault_key")
	}
	if pos+4 > len(blob) {
		return nil, nil, errors.New("truncated_openssh_key")
	}
	nKeys := binary.BigEndian.Uint32(blob[pos : pos+4])
	pos += 4
	if nKeys < 1 {
		return nil, nil, errors.New("openssh_key_no_entries")
	}
	_, pos, okPub := sshReadBytesGo(blob, pos)
	privSec, _, okPriv := sshReadBytesGo(blob, pos)
	if !okPub || !okPriv || len(privSec) < 16 {
		return nil, nil, errors.New("truncated_openssh_private_section")
	}
	c1 := binary.BigEndian.Uint32(privSec[0:4])
	c2 := binary.BigEndian.Uint32(privSec[4:8])
	if c1 != c2 {
		return nil, nil, errors.New("openssh_key_checkint_mismatch")
	}
	pOff := 8
	kType, pOff, okT := sshReadBytesGo(privSec, pOff)
	pubBytes, pOff, okP := sshReadBytesGo(privSec, pOff)
	privBytes, _, okS := sshReadBytesGo(privSec, pOff)
	if !okT || !okP || !okS || string(kType) != "ssh-ed25519" || len(pubBytes) != ed25519.PublicKeySize || len(privBytes) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("openssh_key_not_ed25519")
	}
	derived := ed25519.NewKeyFromSeed(privBytes[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(derived[ed25519.SeedSize:], pubBytes) != 1 ||
		subtle.ConstantTimeCompare(derived[ed25519.SeedSize:], privBytes[ed25519.SeedSize:]) != 1 {
		wipeBytesGo(derived)
		return nil, nil, errors.New("openssh_ed25519_pubkey_mismatch")
	}
	pubCopy := append(ed25519.PublicKey(nil), pubBytes...)
	return derived, pubCopy, nil
}

func verifySshHostKeySigGo(ksBlob []byte, sigBlob []byte, exchHash []byte) (string, string, error) {
	kTypeB, off, ok := sshReadBytesGo(ksBlob, 0)
	if !ok {
		return "", "", errors.New("invalid_hostkey_blob")
	}
	kType := string(kTypeB)
	sTypeB, sOff, sOk := sshReadBytesGo(sigBlob, 0)
	if !sOk {
		return "", "", errors.New("invalid_hostkey_sig_blob")
	}
	rawSig, _, sOk2 := sshReadBytesGo(sigBlob, sOff)
	if !sOk2 {
		return "", "", errors.New("truncated_hostkey_sig")
	}
	fpSum := sha256.Sum256(ksBlob)
	fpStr := "SHA256:" + base64.RawStdEncoding.EncodeToString(fpSum[:])

	switch kType {
	case "ssh-ed25519":
		pubB, _, okP := sshReadBytesGo(ksBlob, off)
		if !okP || len(pubB) != ed25519.PublicKeySize || string(sTypeB) != "ssh-ed25519" || len(rawSig) != ed25519.SignatureSize {
			return "", "", errors.New("invalid_ed25519_hostkey_params")
		}
		if !ed25519.Verify(ed25519.PublicKey(pubB), exchHash, rawSig) {
			return "", "", errors.New("ssh_hostkey_ed25519_sig_invalid")
		}
		return kType, fpStr, nil
	case "ssh-rsa":
		eB, off2, okE := sshReadBytesGo(ksBlob, off)
		nB, _, okN := sshReadBytesGo(ksBlob, off2)
		if !okE || !okN || len(eB) == 0 || len(eB) > 8 || len(nB) == 0 || len(nB) > 1025 {
			return "", "", errors.New("invalid_rsa_hostkey_params")
		}
		eBig := new(big.Int).SetBytes(eB)
		nBig := new(big.Int).SetBytes(nB)
		if !eBig.IsInt64() || eBig.Int64() <= 1 || eBig.Int64() > 0x7fffffff || nBig.BitLen() < 1024 || nBig.BitLen() > 8192 || nBig.Bit(0) == 0 {
			return "", "", errors.New("invalid_rsa_exponent_or_modulus")
		}
		pub := &rsa.PublicKey{N: nBig, E: int(eBig.Int64())}
		if string(sTypeB) != "rsa-sha2-256" {
			return "", "", errors.New("unsupported_rsa_sig_alg_requires_sha256")
		}
		h256 := sha256.Sum256(exchHash)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h256[:], rawSig); err != nil {
			return "", "", errors.New("ssh_hostkey_rsa_sig_invalid")
		}
		return "rsa-sha2-256", fpStr, nil
	default:
		return "", "", errors.New("unsupported_hostkey_type:" + kType)
	}
}

func parseSshEndpointTargetGo(raw string, defUser string) (string, string, int, string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", "", 0, "", errors.New("empty_ssh_target")
	}
	if strings.HasPrefix(strings.ToLower(t), "ssh://") {
		t = t[6:]
	}
	user := strings.TrimSpace(defUser)
	hostPort := t
	if at := strings.LastIndex(t, "@"); at > 0 {
		if user == "" {
			user = strings.TrimSpace(t[:at])
		}
		hostPort = strings.TrimSpace(t[at+1:])
	}
	if user == "" {
		user = "root"
	}
	hostOnly := hostPort
	portNum := 22
	if strings.HasPrefix(hostPort, "[") {
		if strings.HasSuffix(hostPort, "]") {
			hostOnly = strings.Trim(hostPort, "[]")
		} else if h, p, err := net.SplitHostPort(hostPort); err == nil {
			hostOnly = h
			pn, e2 := strconv.Atoi(p)
			if e2 != nil || pn < 1 || pn > 65535 {
				return "", "", 0, "", errors.New("invalid_ssh_port")
			}
			portNum = pn
		} else {
			return "", "", 0, "", errors.New("invalid_ssh_port")
		}
	} else if strings.Count(hostPort, ":") == 1 {
		h, p, err := net.SplitHostPort(hostPort)
		if err == nil {
			hostOnly = h
			pn, e2 := strconv.Atoi(p)
			if e2 != nil || pn < 1 || pn > 65535 {
				return "", "", 0, "", errors.New("invalid_ssh_port")
			}
			portNum = pn
		}
	}
	hostClean := normalizeHostTokenGo(strings.Trim(hostOnly, "[]"))
	if hostClean == "" {
		return "", "", 0, "", errors.New("invalid_ssh_hostname")
	}
	assetURI := "ssh://" + net.JoinHostPort(hostClean, strconv.Itoa(portNum))
	return user, hostClean, portNum, assetURI, nil
}

func buildReadonlyLinuxLscProbeCmdGo() string {
	return "uname -sr; echo '===OS==='; (cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release 2>/dev/null) | head -n 16; " +
		"echo '===LP==='; (ls -A /sys/kernel/livepatch 2>/dev/null; canonical-livepatch status 2>/dev/null | head -n 4; kpatch list 2>/dev/null | head -n 4); " +
		"echo '===PERM==='; stat -c '%n:%a' /etc/shadow /etc/passwd /var/run/docker.sock 2>/dev/null; " +
		"echo '===SSHD==='; grep -hEv '^[[:space:]]*(#|$)' /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null; " +
		"echo '===SYSCTL==='; sysctl -a 2>/dev/null | grep -E '^(kernel\\.randomize_va_space|net\\.ipv4\\.ip_forward|net\\.ipv4\\.conf\\.all\\.accept_redirects|fs\\.suid_dumpable)' | head -n 16; " +
		"echo '===PKGS==='; (dpkg-query -W -f='${Package} ${Version} ${source:Package} ${source:Version}\\n' 2>/dev/null || " +
		"rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n' 2>/dev/null || " +
		"apk info -v 2>/dev/null | sed -E 's/-([0-9]+\\.[0-9]+.*)/ \\1/') | head -n 4500"
}

func buildReadonlyNetosSshCmdGo(vendorHint string) string {
	switch strings.ToLower(strings.TrimSpace(vendorHint)) {
	case "fortios":
		return "get system status\nshow full-configuration"
	case "junos":
		return "show version | no-more\nshow configuration | display set | no-more"
	case "panos":
		return "set cli pager off\nshow system info\nshow config running"
	default:
		return "terminal length 0\nshow version\nshow running-config"
	}
}

func dialScopedCredentialedTcpGo(
	hostClean string,
	portNum int,
	rawProxy string,
	inScope []string,
	outScope []string,
	vhostMap map[string]string,
	timeoutDur time.Duration,
) (net.Conn, error) {
	pxClean := strings.TrimSpace(rawProxy)
	if pxClean == "" {
		pxClean = getSocketProxyUrlGo()
	}
	if pxClean != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(pxClean); !ok {
			return nil, errors.New("invalid_proxy_url")
		}
	}
	targetAddr := net.JoinHostPort(hostClean, strconv.Itoa(portNum))
	pseudoURL := "https://" + targetAddr
	dialer := &net.Dialer{Timeout: timeoutDur, KeepAlive: 5 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, pxClean, inScope, outScope, []string{pseudoURL}, vhostMap,
	)
	hop0 := inScope
	if len(hop0) == 0 && hostClean != "" && !strings.HasSuffix(hostClean, ".internal") {
		hop0 = []string{hostClean}
	}
	if isUnsafeTargetReconGo(pseudoURL, hop0, outScope, allowLoopback, hasProxy) {
		return nil, errors.New("target_blocked_by_scope_or_ssrf")
	}
	if hasProxy && px != "" {
		return dialSocketWithProxyGo(targetAddr, px, timeoutDur)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeoutDur)
	defer cancel()
	return dialFn(ctx, "tcp", targetAddr)
}

func CollectSshPostureGo(req SshPostureCollectReqGo) SshPostureCollectReportGo {
	rep := SshPostureCollectReportGo{ABI: 1000}
	user, hostClean, portNum, assetURI, pErr := parseSshEndpointTargetGo(req.Target, req.Username)
	if pErr != nil {
		rep.Error = pErr.Error()
		return rep
	}
	rep.Host = hostClean
	rep.Port = portNum
	rep.AssetURI = assetURI
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		if strings.TrimSpace(req.VendorHint) != "" {
			mode = "netos"
		} else {
			mode = "linux"
		}
	}
	rep.Mode = mode
	rep.VendorFamily = strings.ToLower(strings.TrimSpace(req.VendorHint))

	tMs := req.TimeoutMs
	if tMs < 500 || tMs > 30000 {
		tMs = 8000
	}
	tDur := time.Duration(tMs) * time.Millisecond

	keyPem := strings.TrimSpace(req.PrivateKeyPEM)
	if keyPem == "" && strings.TrimSpace(req.PrivateKeyPath) != "" {
		if kb, _, kErr := readBoundedRegularFileGo(strings.TrimSpace(req.PrivateKeyPath), 262144); kErr == nil {
			keyPem = string(kb)
			wipeBytesGo(kb)
		} else {
			rep.Error = "ssh_key_read_failed"
			return rep
		}
	}

	conn, dErr := dialScopedCredentialedTcpGo(hostClean, portNum, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, tDur)
	if dErr != nil {
		rep.Error = dErr.Error()
		return rep
	}
	defer conn.Close()

	const clientBanner = "SSH-2.0-DEADHAND_Compliance_19.0"
	_ = conn.SetDeadline(time.Now().Add(tDur))
	if _, err := conn.Write([]byte(clientBanner + "\r\n")); err != nil {
		rep.Error = err.Error()
		return rep
	}
	br := bufio.NewReaderSize(conn, 65536)
	var serverBanner string
	for lines := 0; lines < 8; lines++ {
		lnBytes, err := br.ReadSlice('\n')
		if err != nil {
			rep.Error = "ssh_banner_read_failed"
			return rep
		}
		if len(lnBytes) > 1024 {
			rep.Error = "ssh_banner_line_too_long"
			return rep
		}
		lnTrim := strings.TrimRight(string(lnBytes), "\r\n")
		if strings.HasPrefix(lnTrim, "SSH-2.0-") || strings.HasPrefix(lnTrim, "SSH-1.99-") {
			serverBanner = lnTrim
			break
		}
	}
	if serverBanner == "" {
		rep.Error = "ssh2_banner_not_offered"
		return rep
	}
	rep.ServerBanner = serverBanner

	tr := &sshTransportConnGo{conn: conn, blockSz: 8, deadline: tDur}

	var cookie [16]byte
	if _, err := io.ReadFull(rand.Reader, cookie[:]); err != nil {
		rep.Error = "csprng_failed"
		return rep
	}
	var icBuf bytes.Buffer
	icBuf.WriteByte(sshMsgKexInit)
	icBuf.Write(cookie[:])
	sshPutStringGo(&icBuf, "curve25519-sha256,curve25519-sha256@libssh.org")
	sshPutStringGo(&icBuf, "ssh-ed25519,rsa-sha2-256")
	sshPutStringGo(&icBuf, "aes128-ctr")
	sshPutStringGo(&icBuf, "aes128-ctr")
	sshPutStringGo(&icBuf, "hmac-sha2-256")
	sshPutStringGo(&icBuf, "hmac-sha2-256")
	sshPutStringGo(&icBuf, "none")
	sshPutStringGo(&icBuf, "none")
	sshPutStringGo(&icBuf, "")
	sshPutStringGo(&icBuf, "")
	icBuf.WriteByte(0)
	icBuf.Write([]byte{0, 0, 0, 0})
	icPayload := icBuf.Bytes()

	if err := tr.writePacket(icPayload); err != nil {
		rep.Error = err.Error()
		return rep
	}
	isPayload, err := tr.readPacket(br)
	if err != nil || len(isPayload) < 17 || isPayload[0] != sshMsgKexInit {
		rep.Error = "ssh_kexinit_failed"
		return rep
	}

	curve := ecdh.X25519()
	ephPriv, gErr := curve.GenerateKey(rand.Reader)
	if gErr != nil {
		rep.Error = gErr.Error()
		return rep
	}
	qcBytes := ephPriv.PublicKey().Bytes()
	var ecdhInit bytes.Buffer
	ecdhInit.WriteByte(sshMsgEcdhInit)
	sshPutBytesGo(&ecdhInit, qcBytes)
	if err := tr.writePacket(ecdhInit.Bytes()); err != nil {
		rep.Error = err.Error()
		return rep
	}

	replyPkt, rErr := tr.readPacket(br)
	if rErr != nil || len(replyPkt) < 12 || replyPkt[0] != sshMsgEcdhReply {
		rep.Error = "ssh_ecdh_reply_failed"
		return rep
	}
	ksBlob, off1, ok1 := sshReadBytesGo(replyPkt, 1)
	qsBytes, off2, ok2 := sshReadBytesGo(replyPkt, off1)
	sigBlob, _, ok3 := sshReadBytesGo(replyPkt, off2)
	if !ok1 || !ok2 || !ok3 || len(qsBytes) != 32 {
		rep.Error = "ssh_ecdh_malformed_reply"
		return rep
	}
	peerPub, pPubErr := curve.NewPublicKey(qsBytes)
	if pPubErr != nil {
		rep.Error = "ssh_ecdh_invalid_peer_key"
		return rep
	}
	sharedSecret, dhErr := ephPriv.ECDH(peerPub)
	if dhErr != nil {
		rep.Error = "ssh_ecdh_compute_failed"
		return rep
	}
	defer wipeBytesGo(sharedSecret)

	var kMpintBuf bytes.Buffer
	sshPutMpintGo(&kMpintBuf, sharedSecret)
	kMpintBytes := kMpintBuf.Bytes()

	var hBuf bytes.Buffer
	sshPutStringGo(&hBuf, clientBanner)
	sshPutStringGo(&hBuf, serverBanner)
	sshPutBytesGo(&hBuf, icPayload)
	sshPutBytesGo(&hBuf, isPayload)
	sshPutBytesGo(&hBuf, ksBlob)
	sshPutBytesGo(&hBuf, qcBytes)
	sshPutBytesGo(&hBuf, qsBytes)
	hBuf.Write(kMpintBytes)
	hSum := sha256.Sum256(hBuf.Bytes())
	sessionID := hSum[:]

	hkAlgo, hkFp, vErr := verifySshHostKeySigGo(ksBlob, sigBlob, sessionID)
	if vErr != nil {
		rep.Error = vErr.Error()
		return rep
	}
	rep.HostKeyAlgo = hkAlgo
	rep.HostKeySHA256 = hkFp
	if expPin := strings.TrimSpace(req.ExpectedHostKeySHA256); expPin != "" {
		if subtle.ConstantTimeCompare([]byte(hkFp), []byte(expPin)) != 1 {
			rep.Error = "ssh_hostkey_pin_mismatch"
			return rep
		}
	}

	if err := tr.writePacket([]byte{sshMsgNewKeys}); err != nil {
		rep.Error = err.Error()
		return rep
	}
	nkPkt, nkErr := tr.readPacket(br)
	if nkErr != nil || len(nkPkt) < 1 || nkPkt[0] != sshMsgNewKeys {
		rep.Error = "ssh_newkeys_failed"
		return rep
	}

	ivC2S := deriveSshKeyGo(kMpintBytes, sessionID, 'A', sessionID, 16)
	ivS2C := deriveSshKeyGo(kMpintBytes, sessionID, 'B', sessionID, 16)
	keyC2S := deriveSshKeyGo(kMpintBytes, sessionID, 'C', sessionID, 16)
	keyS2C := deriveSshKeyGo(kMpintBytes, sessionID, 'D', sessionID, 16)
	macC2S := deriveSshKeyGo(kMpintBytes, sessionID, 'E', sessionID, 32)
	macS2C := deriveSshKeyGo(kMpintBytes, sessionID, 'F', sessionID, 32)
	defer func() {
		wipeBytesGo(keyC2S)
		wipeBytesGo(keyS2C)
		wipeBytesGo(macC2S)
		wipeBytesGo(macS2C)
	}()

	blkSend, _ := aes.NewCipher(keyC2S)
	blkRecv, _ := aes.NewCipher(keyS2C)
	tr.encSend = cipher.NewCTR(blkSend, ivC2S)
	tr.encRecv = cipher.NewCTR(blkRecv, ivS2C)
	tr.macSend = macC2S
	tr.macRecv = macS2C
	tr.blockSz = 16

	var svcReq bytes.Buffer
	svcReq.WriteByte(sshMsgServiceRequest)
	sshPutStringGo(&svcReq, "ssh-userauth")
	if err := tr.writePacket(svcReq.Bytes()); err != nil {
		rep.Error = err.Error()
		return rep
	}
	svcAcc, saErr := tr.readPacket(br)
	if saErr != nil || len(svcAcc) < 1 || svcAcc[0] != sshMsgServiceAccept {
		rep.Error = "ssh_userauth_service_rejected"
		return rep
	}

	authed := false
	if keyPem != "" {
		privEd, pubEd, kErr := parseOpenSshEd25519PrivateKeyGo(keyPem)
		if kErr != nil {
			rep.Error = kErr.Error()
			return rep
		}
		defer wipeBytesGo(privEd)
		var pkBlobBuf bytes.Buffer
		sshPutStringGo(&pkBlobBuf, "ssh-ed25519")
		sshPutBytesGo(&pkBlobBuf, pubEd)
		pkBlob := pkBlobBuf.Bytes()

		var signData bytes.Buffer
		sshPutBytesGo(&signData, sessionID)
		signData.WriteByte(sshMsgUserauthRequest)
		sshPutStringGo(&signData, user)
		sshPutStringGo(&signData, "ssh-connection")
		sshPutStringGo(&signData, "publickey")
		signData.WriteByte(1)
		sshPutStringGo(&signData, "ssh-ed25519")
		sshPutBytesGo(&signData, pkBlob)
		rawSig := ed25519.Sign(privEd, signData.Bytes())

		var sigBlobBuf bytes.Buffer
		sshPutStringGo(&sigBlobBuf, "ssh-ed25519")
		sshPutBytesGo(&sigBlobBuf, rawSig)

		var uaReq bytes.Buffer
		uaReq.WriteByte(sshMsgUserauthRequest)
		sshPutStringGo(&uaReq, user)
		sshPutStringGo(&uaReq, "ssh-connection")
		sshPutStringGo(&uaReq, "publickey")
		uaReq.WriteByte(1)
		sshPutStringGo(&uaReq, "ssh-ed25519")
		sshPutBytesGo(&uaReq, pkBlob)
		sshPutBytesGo(&uaReq, sigBlobBuf.Bytes())
		if err := tr.writePacket(uaReq.Bytes()); err != nil {
			rep.Error = err.Error()
			return rep
		}
		uaResp, uErr := tr.readPacket(br)
		if uErr == nil && len(uaResp) > 0 && uaResp[0] == sshMsgUserauthSuccess {
			authed = true
		}
	}
	if !authed && req.Password != "" {
		var uaPw bytes.Buffer
		uaPw.WriteByte(sshMsgUserauthRequest)
		sshPutStringGo(&uaPw, user)
		sshPutStringGo(&uaPw, "ssh-connection")
		sshPutStringGo(&uaPw, "password")
		uaPw.WriteByte(0)
		sshPutStringGo(&uaPw, req.Password)
		if err := tr.writePacket(uaPw.Bytes()); err != nil {
			rep.Error = err.Error()
			return rep
		}
		uaResp, uErr := tr.readPacket(br)
		if uErr == nil && len(uaResp) > 0 && uaResp[0] == sshMsgUserauthSuccess {
			authed = true
		}
	}
	if !authed {
		rep.Error = "ssh_authentication_failed"
		return rep
	}

	var chOpen bytes.Buffer
	chOpen.WriteByte(sshMsgChannelOpen)
	sshPutStringGo(&chOpen, "session")
	var openParams [12]byte
	binary.BigEndian.PutUint32(openParams[0:4], 0)
	binary.BigEndian.PutUint32(openParams[4:8], 2097152)
	binary.BigEndian.PutUint32(openParams[8:12], 32768)
	chOpen.Write(openParams[:])
	if err := tr.writePacket(chOpen.Bytes()); err != nil {
		rep.Error = err.Error()
		return rep
	}
	chConf, cErr := tr.readPacket(br)
	if cErr != nil || len(chConf) < 17 || chConf[0] != sshMsgChannelOpenConf {
		rep.Error = "ssh_channel_open_rejected"
		return rep
	}
	peerChanID := binary.BigEndian.Uint32(chConf[5:9])

	execCmd := buildReadonlyLinuxLscProbeCmdGo()
	if mode == "netos" {
		execCmd = buildReadonlyNetosSshCmdGo(rep.VendorFamily)
	}
	var chReq bytes.Buffer
	chReq.WriteByte(sshMsgChannelRequest)
	var peerChB [4]byte
	binary.BigEndian.PutUint32(peerChB[:], peerChanID)
	chReq.Write(peerChB[:])
	sshPutStringGo(&chReq, "exec")
	chReq.WriteByte(1)
	sshPutStringGo(&chReq, execCmd)
	if err := tr.writePacket(chReq.Bytes()); err != nil {
		rep.Error = err.Error()
		return rep
	}

	var outBuf bytes.Buffer
	sawEofOrClose := false
	var winConsumed uint32
	for pktIdx := 0; pktIdx < 4096 && outBuf.Len() < 4*1024*1024; pktIdx++ {
		pkt, pErr := tr.readPacket(br)
		if pErr != nil {
			if !sawEofOrClose && outBuf.Len() < 4*1024*1024 {
				rep.Error = "ssh_stream_truncated"
				return rep
			}
			break
		}
		switch pkt[0] {
		case sshMsgChannelData:
			if dataB, _, ok := sshReadBytesGo(pkt, 5); ok {
				outBuf.Write(dataB)
				winConsumed += uint32(len(dataB))
				if winConsumed >= 524288 && outBuf.Len() < 4*1024*1024 {
					var winAdj [9]byte
					winAdj[0] = sshMsgChannelWinAdj
					binary.BigEndian.PutUint32(winAdj[1:5], peerChanID)
					binary.BigEndian.PutUint32(winAdj[5:9], winConsumed)
					_ = tr.writePacket(winAdj[:])
					winConsumed = 0
				}
			}
		case sshMsgChannelExtData:
			if extB, _, ok := sshReadBytesGo(pkt, 9); ok {
				winConsumed += uint32(len(extB))
				if winConsumed >= 524288 && outBuf.Len() < 4*1024*1024 {
					var winAdj [9]byte
					winAdj[0] = sshMsgChannelWinAdj
					binary.BigEndian.PutUint32(winAdj[1:5], peerChanID)
					binary.BigEndian.PutUint32(winAdj[5:9], winConsumed)
					_ = tr.writePacket(winAdj[:])
					winConsumed = 0
				}
			}
		case sshMsgChannelWinAdj, sshMsgChannelSuccess, sshMsgChannelRequest:
			continue
		case sshMsgChannelFailure:
			rep.Error = "ssh_exec_rejected"
			return rep
		case sshMsgChannelEof, sshMsgChannelClose:
			sawEofOrClose = true
			pktIdx = 999999
		}
	}

	var chClose bytes.Buffer
	chClose.WriteByte(sshMsgChannelClose)
	chClose.Write(peerChB[:])
	_ = tr.writePacket(chClose.Bytes())

	rawText := outBuf.String()
	if strings.TrimSpace(rawText) == "" {
		rep.Error = "ssh_empty_command_output"
		return rep
	}
	rep.RawOutput = rawText
	if mode == "netos" {
		populateNetosFromSshOutputGo(rawText, &rep)
	} else {
		populateLinuxLscFromSshOutputGo(rawText, &rep)
	}
	rep.OK = true
	return rep
}

func populateLinuxLscFromSshOutputGo(out string, rep *SshPostureCollectReportGo) {
	partsOs := strings.SplitN(out, "===OS===", 2)
	rep.KernelVersion = strings.TrimSpace(partsOs[0])
	if len(rep.KernelVersion) > 96 {
		rep.KernelVersion = truncateValidUTF8Go(rep.KernelVersion, 96)
	}
	rest := ""
	if len(partsOs) == 2 {
		rest = partsOs[1]
	}
	spLp := strings.SplitN(rest, "===LP===", 2)
	rep.OsRelease = strings.TrimSpace(spLp[0])
	restLp := ""
	if len(spLp) == 2 {
		restLp = spLp[1]
	}
	spPerm := strings.SplitN(restLp, "===PERM===", 2)
	lpTxt := strings.TrimSpace(spPerm[0])
	restPerm := ""
	if len(spPerm) == 2 {
		restPerm = spPerm[1]
	}
	spSshd := strings.SplitN(restPerm, "===SSHD===", 2)
	permTxt := strings.TrimSpace(spSshd[0])
	restSshd := ""
	if len(spSshd) == 2 {
		restSshd = spSshd[1]
	}
	var sysctlTxt, pkgsTxt string
	if strings.Contains(restSshd, "===SYSCTL===") {
		spSys := strings.SplitN(restSshd, "===SYSCTL===", 2)
		rep.SshdConfig = strings.TrimSpace(spSys[0])
		spPk := strings.SplitN(spSys[1], "===PKGS===", 2)
		sysctlTxt = strings.TrimSpace(spPk[0])
		if len(spPk) == 2 {
			pkgsTxt = strings.TrimSpace(spPk[1])
		}
	} else {
		spPk := strings.SplitN(restSshd, "===PKGS===", 2)
		rep.SshdConfig = strings.TrimSpace(spPk[0])
		if len(spPk) == 2 {
			pkgsTxt = strings.TrimSpace(spPk[1])
		}
	}
	rep.SysctlText = sysctlTxt
	rep.PackagesText = pkgsTxt
	if pkgsTxt != "" {
		cnt := 0
		for _, ln := range strings.Split(pkgsTxt, "\n") {
			if strings.TrimSpace(ln) != "" {
				cnt++
			}
		}
		rep.PackageCount = cnt
	}
	kLow := strings.ToLower(rep.KernelVersion)
	rep.LivepatchActive = lpTxt != "" || strings.Contains(kLow, "kpatch") || strings.Contains(kLow, "ksplice") || strings.Contains(kLow, "livepatch")
	for _, ln := range strings.Split(permTxt, "\n") {
		ln = strings.TrimSpace(ln)
		idx := strings.LastIndex(ln, ":")
		if idx <= 0 || idx+1 >= len(ln) {
			continue
		}
		fPath := ln[:idx]
		octStr := ln[idx+1:]
		modeVal, err := strconv.ParseUint(octStr, 8, 32)
		if err != nil {
			continue
		}
		modeVal &= 0o7777
		switch fPath {
		case "/etc/shadow":
			if (modeVal & 0o006) != 0 {
				rep.ShadowWorldRead = true
			}
		case "/etc/passwd":
			if (modeVal & 0o002) != 0 {
				rep.PasswdWorldWrite = true
			}
		case "/var/run/docker.sock":
			if (modeVal & 0o006) != 0 {
				rep.DockerSockOpen = true
			}
		}
	}
}

func populateNetosFromSshOutputGo(out string, rep *SshPostureCollectReportGo) {
	rep.ConfigText = out
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "fortios") || strings.Contains(low, "fortigate") || strings.Contains(low, "config system global"):
		if rep.VendorFamily == "" {
			rep.VendorFamily = "fortios"
		}
	case strings.Contains(low, "cisco ios") || strings.Contains(low, "ios xe") || strings.Contains(low, "nx-os"):
		if rep.VendorFamily == "" {
			rep.VendorFamily = "iosxe"
		}
	case strings.Contains(low, "junos:") || strings.Contains(low, "set system services"):
		if rep.VendorFamily == "" {
			rep.VendorFamily = "junos"
		}
	case strings.Contains(low, "sw-version:") || strings.Contains(low, "pan-os"):
		if rep.VendorFamily == "" {
			rep.VendorFamily = "panos"
		}
	}
	for _, ln := range strings.Split(out, "\n") {
		t := strings.TrimSpace(ln)
		tl := strings.ToLower(t)
		if strings.HasPrefix(tl, "version:") || strings.HasPrefix(tl, "cisco ios") || strings.HasPrefix(tl, "junos:") || strings.HasPrefix(tl, "sw-version:") {
			rep.VersionBanner = t
			break
		}
	}
}

func CollectSshPostureFromBytesGo(raw []byte) (SshPostureCollectReportGo, error) {
	var req SshPostureCollectReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return SshPostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectSshPostureGo(req), nil
}

func CollectSshPostureFromFileGo(path string) (SshPostureCollectReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return SshPostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectSshPostureFromBytesGo(raw)
}
