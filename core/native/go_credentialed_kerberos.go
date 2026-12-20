// DEADHAND Pure-Go Kerberos v5 (RFC 4120 / RFC 3962 AES256-CTS-HMAC-SHA1-96 / RFC 4121 GSS / RFC 4178 SPNEGO)
// Read-Only Enterprise Credentialed Transport Authenticator (ABI=1000, CGO_ENABLED=0)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	krb5EtypeAes256CtsHmacSha196 = 18
	krb5KeyUsageAsReqPaEncTs     = 1
	krb5KeyUsageKdcRepTicket     = 2
	krb5KeyUsageAsRepEncPart     = 3
	krb5KeyUsageTgsReqAuthCksum  = 6
	krb5KeyUsageTgsReqAuth       = 7
	krb5KeyUsageTgsRepEncPart    = 8
	krb5KeyUsageTgsRepSubkey     = 9
	krb5KeyUsageApReqAuthCksum   = 10
	krb5KeyUsageApReqAuth        = 11
)

var (
	oidSpnegoMechGo    = []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}                         // 1.3.6.1.5.5.2
	oidKrb5MechGo      = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}       // 1.2.840.113554.1.2.2
	oidMsKrb5MechGo    = []byte{0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02}       // 1.2.840.48018.1.2.2
)

type KerberosAuthSpecGo struct {
	Realm       string `json:"realm"`
	KdcHostPort string `json:"kdc_host_port,omitempty"`
	Principal   string `json:"principal"`
	Password    string `json:"password,omitempty"`
	Aes256Hex   string `json:"aes256_key_hex,omitempty"`
	TargetSPN   string `json:"target_spn"`
	ProxyURL    string `json:"proxy_url,omitempty"`
	TimeoutMs   int    `json:"timeout_ms,omitempty"`
}

func gcdIntGo(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// RFC 3961 Section 5.1 n-fold(k-bits)
func krb5NfoldGo(inBytes []byte, outBits int) []byte {
	inLen := len(inBytes)
	outLen := outBits / 8
	if inLen == 0 || outLen <= 0 {
		return make([]byte, maxIntKrbGo(outLen, 1))
	}
	lcm := (inLen * outLen) / gcdIntGo(inLen, outLen)
	buf := make([]byte, lcm)
	inBits := inLen * 8
	for i := 0; i < lcm/inLen; i++ {
		rotBits := (13 * i) % inBits
		rot := make([]byte, inLen)
		for bitIdx := 0; bitIdx < inBits; bitIdx++ {
			srcByte := bitIdx / 8
			srcBit := 7 - (bitIdx % 8)
			val := (inBytes[srcByte] >> uint(srcBit)) & 1
			dstIdx := (bitIdx + rotBits) % inBits
			dstByte := dstIdx / 8
			dstBit := 7 - (dstIdx % 8)
			if val == 1 {
				rot[dstByte] |= (1 << uint(dstBit))
			}
		}
		copy(buf[i*inLen:(i+1)*inLen], rot)
	}
	out := make([]byte, outLen)
	for blk := 0; blk < lcm/outLen; blk++ {
		chunk := buf[blk*outLen : (blk+1)*outLen]
		carry := uint16(0)
		for j := outLen - 1; j >= 0; j-- {
			sum := uint16(out[j]) + uint16(chunk[j]) + carry
			out[j] = byte(sum & 0xff)
			carry = sum >> 8
		}
		for carry > 0 {
			for j := outLen - 1; j >= 0 && carry > 0; j-- {
				sum := uint16(out[j]) + carry
				out[j] = byte(sum & 0xff)
				carry = sum >> 8
			}
		}
	}
	return out
}

func maxIntKrbGo(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func pbkdf2HmacSha1Krb5Go(password, salt []byte, iter, keyLen int) []byte {
	if iter < 1 {
		iter = 1
	}
	numBlocks := (keyLen + sha1.Size - 1) / sha1.Size
	dk := make([]byte, 0, numBlocks*sha1.Size)
	var blockBuf [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		prf := hmac.New(sha1.New, password)
		_, _ = prf.Write(salt)
		_, _ = prf.Write(blockBuf[:])
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 2; i <= iter; i++ {
			prf.Reset()
			_, _ = prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// RFC 3961 DK(Key, Constant) for AES-256 (32-byte key, 16-byte block)
func krb5DkAes256Go(baseKey []byte, constant []byte) ([32]byte, error) {
	var out [32]byte
	if len(baseKey) != 32 {
		return out, errors.New("krb5_invalid_aes256_key_length")
	}
	blk, err := aes.NewCipher(baseKey)
	if err != nil {
		return out, err
	}
	folded := krb5NfoldGo(constant, 128)
	var k1 [16]byte
	var k2 [16]byte
	blk.Encrypt(k1[:], folded)
	blk.Encrypt(k2[:], k1[:])
	copy(out[0:16], k1[:])
	copy(out[16:32], k2[:])
	wipeBytesGo(k1[:])
	wipeBytesGo(k2[:])
	return out, nil
}

// RFC 3962 StringToKey for AES256-CTS-HMAC-SHA1-96 with explicit KDC salt and iteration count
func Krb5StringToKeyAes256CustomSaltGo(password string, salt []byte, iterCount int) ([32]byte, error) {
	if iterCount <= 0 {
		iterCount = 4096
	} else if iterCount > 262144 {
		iterCount = 262144
	}
	pwBytes := []byte(password)
	defer wipeBytesGo(pwBytes)
	tKey := pbkdf2HmacSha1Krb5Go(pwBytes, salt, iterCount, 32)
	defer wipeBytesGo(tKey)
	return krb5DkAes256Go(tKey, []byte("kerberos"))
}

// RFC 3962 StringToKey for AES256-CTS-HMAC-SHA1-96 (default UPPER(realm)+principal salt)
func Krb5StringToKeyAes256Go(password, realm string, principalParts []string) ([32]byte, error) {
	var saltBuf strings.Builder
	saltBuf.WriteString(strings.ToUpper(strings.TrimSpace(realm)))
	for _, p := range principalParts {
		saltBuf.WriteString(strings.TrimSpace(p))
	}
	return Krb5StringToKeyAes256CustomSaltGo(password, []byte(saltBuf.String()), 4096)
}

func krb5DeriveKeKiAes256Go(baseKey []byte, usage uint32) ([32]byte, [32]byte, error) {
	var cKe [5]byte
	var cKi [5]byte
	binary.BigEndian.PutUint32(cKe[0:4], usage)
	cKe[4] = 0xAA
	binary.BigEndian.PutUint32(cKi[0:4], usage)
	cKi[4] = 0x55
	ke, err1 := krb5DkAes256Go(baseKey, cKe[:])
	if err1 != nil {
		return ke, [32]byte{}, err1
	}
	ki, err2 := krb5DkAes256Go(baseKey, cKi[:])
	if err2 != nil {
		wipeBytesGo(ke[:])
		return [32]byte{}, ki, err2
	}
	return ke, ki, nil
}

// RFC 3962 Section 5/6 AES256-CTS-HMAC-SHA1-96 (CBC-CS3) Encrypt
func Krb5Aes256CtsEncryptGo(protocolKey []byte, usage uint32, plaintext []byte) ([]byte, error) {
	ke, ki, err := krb5DeriveKeKiAes256Go(protocolKey, usage)
	if err != nil {
		return nil, err
	}
	defer wipeBytesGo(ke[:])
	defer wipeBytesGo(ki[:])

	var conf [16]byte
	if _, rErr := io.ReadFull(rand.Reader, conf[:]); rErr != nil {
		return nil, errors.New("krb5_csprng_failed")
	}
	msg := make([]byte, 16+len(plaintext))
	copy(msg[0:16], conf[:])
	copy(msg[16:], plaintext)
	defer wipeBytesGo(msg)

	blk, bErr := aes.NewCipher(ke[:])
	if bErr != nil {
		return nil, bErr
	}

	var ct []byte
	if len(msg) == 16 {
		ct = make([]byte, 16)
		blk.Encrypt(ct, msg)
	} else {
		numFull := (len(msg) - 1) / 16 // at least 1, last chunk has 1..16 bytes
		lastLen := len(msg) - numFull*16
		ct = make([]byte, len(msg))
		var prev [16]byte
		var cur [16]byte
		for i := 0; i < numFull-1; i++ {
			for j := 0; j < 16; j++ {
				cur[j] = msg[i*16+j] ^ prev[j]
			}
			blk.Encrypt(prev[:], cur[:])
			copy(ct[i*16:(i+1)*16], prev[:])
		}
		// Penultimate full block
		var ePrev [16]byte
		pIdx := (numFull - 1) * 16
		for j := 0; j < 16; j++ {
			cur[j] = msg[pIdx+j] ^ prev[j]
		}
		blk.Encrypt(ePrev[:], cur[:])

		// Last partial (or full 16B) block zero-padded XOR ePrev
		var lastPad [16]byte
		copy(lastPad[:], msg[numFull*16:])
		for j := 0; j < 16; j++ {
			cur[j] = lastPad[j] ^ ePrev[j]
		}
		var eLast [16]byte
		blk.Encrypt(eLast[:], cur[:])
		// CBC-CS3 swap: output eLast (16B) followed by ePrev[:lastLen]
		copy(ct[pIdx:pIdx+16], eLast[:])
		copy(ct[pIdx+16:pIdx+16+lastLen], ePrev[:lastLen])
	}

	mac := hmac.New(sha1.New, ki[:])
	_, _ = mac.Write(msg)
	tag12 := mac.Sum(nil)[:12]
	return append(ct, tag12...), nil
}

// RFC 3962 Section 5/6 AES256-CTS-HMAC-SHA1-96 (CBC-CS3) Decrypt
func Krb5Aes256CtsDecryptGo(protocolKey []byte, usage uint32, cipherWithHmac []byte) ([]byte, error) {
	if len(cipherWithHmac) < 16+12 {
		return nil, errors.New("krb5_ciphertext_too_short")
	}
	ke, ki, err := krb5DeriveKeKiAes256Go(protocolKey, usage)
	if err != nil {
		return nil, err
	}
	defer wipeBytesGo(ke[:])
	defer wipeBytesGo(ki[:])

	ct := cipherWithHmac[:len(cipherWithHmac)-12]
	gotTag := cipherWithHmac[len(cipherWithHmac)-12:]

	blk, bErr := aes.NewCipher(ke[:])
	if bErr != nil {
		return nil, bErr
	}

	msg := make([]byte, len(ct))
	if len(ct) == 16 {
		blk.Decrypt(msg, ct)
	} else {
		numFull := (len(ct) - 1) / 16
		lastLen := len(ct) - numFull*16
		var prev [16]byte
		var dec [16]byte
		for i := 0; i < numFull-1; i++ {
			cBlk := ct[i*16 : (i+1)*16]
			blk.Decrypt(dec[:], cBlk)
			for j := 0; j < 16; j++ {
				msg[i*16+j] = dec[j] ^ prev[j]
			}
			copy(prev[:], cBlk)
		}
		pIdx := (numFull - 1) * 16
		eLast := ct[pIdx : pIdx+16]
		ePrevHead := ct[pIdx+16 : pIdx+16+lastLen]

		var dLast [16]byte
		blk.Decrypt(dLast[:], eLast)
		var ePrev [16]byte
		copy(ePrev[0:lastLen], ePrevHead)
		if lastLen < 16 {
			copy(ePrev[lastLen:16], dLast[lastLen:16])
		}
		for j := 0; j < lastLen; j++ {
			msg[numFull*16+j] = dLast[j] ^ ePrev[j]
		}
		var dPrev [16]byte
		blk.Decrypt(dPrev[:], ePrev[:])
		for j := 0; j < 16; j++ {
			msg[pIdx+j] = dPrev[j] ^ prev[j]
		}
	}

	mac := hmac.New(sha1.New, ki[:])
	_, _ = mac.Write(msg)
	expTag := mac.Sum(nil)[:12]
	if subtle.ConstantTimeCompare(gotTag, expTag) != 1 {
		wipeBytesGo(msg)
		return nil, errors.New("krb5_hmac_integrity_mismatch")
	}
	out := make([]byte, len(msg)-16)
	copy(out, msg[16:])
	wipeBytesGo(msg)
	return out, nil
}

// --- ASN.1 DER Helpers for RFC 4120 Kerberos v5 ---

func krb5CtxWrapGo(ctxNum byte, inner []byte) []byte {
	return berWrapGo(0xA0|ctxNum, inner)
}

func krb5AppWrapGo(appNum byte, inner []byte) []byte {
	return berWrapGo(0x60|appNum, inner)
}

func krb5GenStringGo(s string) []byte {
	return berWrapGo(0x1B, []byte(s))
}

func krb5GenTimeGo(t time.Time) []byte {
	return berWrapGo(0x18, []byte(t.UTC().Format("20060102150405Z")))
}

func krb5BitString32Go(flags uint32) []byte {
	var b [5]byte
	b[0] = 0x00 // 0 unused bits
	binary.BigEndian.PutUint32(b[1:5], flags)
	return berWrapGo(0x03, b[:])
}

func buildKrb5PrincipalNameGo(nameType int, parts []string) []byte {
	var strSeq []byte
	for _, p := range parts {
		strSeq = append(strSeq, krb5GenStringGo(p)...)
	}
	var body []byte
	body = append(body, krb5CtxWrapGo(0, berEncodeIntGo(nameType))...)
	body = append(body, krb5CtxWrapGo(1, berWrapGo(0x30, strSeq))...)
	return berWrapGo(0x30, body)
}

func buildKrb5EncryptedDataGo(etype int, cipherBytes []byte) []byte {
	var body []byte
	body = append(body, krb5CtxWrapGo(0, berEncodeIntGo(etype))...)
	body = append(body, krb5CtxWrapGo(2, berWrapGo(0x04, cipherBytes))...)
	return berWrapGo(0x30, body)
}

func buildKrb5PaDataGo(paType int, paVal []byte) []byte {
	var body []byte
	body = append(body, krb5CtxWrapGo(1, berEncodeIntGo(paType))...)
	body = append(body, krb5CtxWrapGo(2, berWrapGo(0x04, paVal))...)
	return berWrapGo(0x30, body)
}

func parseKrb5PrincipalPartsGo(raw string, realmHint string) ([]string, string) {
	s := strings.TrimSpace(raw)
	realm := strings.ToUpper(strings.TrimSpace(realmHint))
	if at := strings.LastIndexByte(s, '@'); at > 0 {
		if realm == "" {
			realm = strings.ToUpper(strings.TrimSpace(s[at+1:]))
		}
		s = s[:at]
	}
	if bs := strings.IndexByte(s, '\\'); bs > 0 {
		if realm == "" {
			realm = strings.ToUpper(strings.TrimSpace(s[:bs]))
		}
		s = s[bs+1:]
	}
	var parts []string
	for _, seg := range strings.Split(s, "/") {
		seg = strings.TrimSpace(seg)
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	return parts, realm
}

func buildKrb5PreauthProbeAsReqGo(realm string, clientParts []string, now time.Time) []byte {
	var nonceB [4]byte
	_, _ = io.ReadFull(rand.Reader, nonceB[:])
	nonce := int(binary.BigEndian.Uint32(nonceB[:]) & 0x7fffffff)
	if nonce == 0 {
		nonce = 1048573
	}
	// Pre-auth-less AS-REQ: requests PA-ETYPE-INFO2 salt/s2kparams from KDC without risking AD badPwdCount increment
	var reqBody []byte
	reqBody = append(reqBody, krb5CtxWrapGo(0, krb5BitString32Go(0x40810000))...)
	reqBody = append(reqBody, krb5CtxWrapGo(1, buildKrb5PrincipalNameGo(1, clientParts))...)
	reqBody = append(reqBody, krb5CtxWrapGo(2, krb5GenStringGo(realm))...)
	reqBody = append(reqBody, krb5CtxWrapGo(3, buildKrb5PrincipalNameGo(2, []string{"krbtgt", realm}))...)
	reqBody = append(reqBody, krb5CtxWrapGo(5, krb5GenTimeGo(now.Add(8*time.Hour)))...)
	reqBody = append(reqBody, krb5CtxWrapGo(7, berEncodeIntGo(nonce))...)
	reqBody = append(reqBody, krb5CtxWrapGo(8, berWrapGo(0x30, berEncodeIntGo(krb5EtypeAes256CtsHmacSha196)))...)

	var kdcReq []byte
	kdcReq = append(kdcReq, krb5CtxWrapGo(1, berEncodeIntGo(5))...)
	kdcReq = append(kdcReq, krb5CtxWrapGo(2, berEncodeIntGo(10))...)
	kdcReq = append(kdcReq, krb5CtxWrapGo(4, berWrapGo(0x30, reqBody))...)
	return krb5AppWrapGo(10, berWrapGo(0x30, kdcReq))
}

func decodeBerSignedIntGo(v []byte) int {
	if len(v) == 0 || len(v) > 4 {
		return 0
	}
	res := int(int8(v[0]))
	for i := 1; i < len(v); i++ {
		res = (res << 8) | int(v[i])
	}
	return res
}

// Parses RFC 4120 KRB-ERROR [APPLICATION 30] (0x7E) -> error-code [6] and e-data [12] METHOD-DATA -> PA-ETYPE-INFO2 (19)
func parseKrbErrorPreauthEtypeInfo2Go(raw []byte) (int, []byte, bool, int, bool) {
	if len(raw) < 8 || raw[0] != 0x7E {
		return 0, nil, false, 4096, false
	}
	_, appBody, _, okA := berDecodeTlvGo(raw, 0)
	if !okA {
		return 0, nil, false, 4096, false
	}
	sTag, seqBody, _, okS := berDecodeTlvGo(appBody, 0)
	if !okS || sTag != 0x30 {
		return 0, nil, false, 4096, false
	}
	errCode := -1
	var eData []byte
	off := 0
	for off < len(seqBody) {
		t, v, nOff, okF := berDecodeTlvGo(seqBody, off)
		if !okF {
			break
		}
		off = nOff
		if t == 0xA6 { // error-code [6] Int32
			if it, iv, _, okI := berDecodeTlvGo(v, 0); okI && it == 0x02 {
				errCode = decodeBerSignedIntGo(iv)
			}
		} else if t == 0xAC { // e-data [12] OCTET STRING
			if ot, ov, _, okO := berDecodeTlvGo(v, 0); okO && ot == 0x04 {
				eData = ov
			}
		}
	}
	iterCount := 4096
	var learnedSalt []byte
	hasSalt := false
	if len(eData) > 0 {
		mTag, mBody, _, okM := berDecodeTlvGo(eData, 0)
		if okM && mTag == 0x30 {
			mOff := 0
			for mOff < len(mBody) {
				pt, pv, nmOff, okP := berDecodeTlvGo(mBody, mOff)
				if !okP {
					break
				}
				mOff = nmOff
				if pt != 0x30 {
					continue
				}
				paType := 0
				var paVal []byte
				fOff := 0
				for fOff < len(pv) {
					ft, fv, nfOff, okPF := berDecodeTlvGo(pv, fOff)
					if !okPF {
						break
					}
					fOff = nfOff
					if ft == 0xA1 {
						if it, iv, _, okI := berDecodeTlvGo(fv, 0); okI && it == 0x02 {
							paType = decodeBerSignedIntGo(iv)
						}
					} else if ft == 0xA2 {
						if ot, ov, _, okO := berDecodeTlvGo(fv, 0); okO && ot == 0x04 {
							paVal = ov
						}
					}
				}
				if paType == 19 && len(paVal) > 0 { // PA-ETYPE-INFO2
					etTag, etSeq, _, okET := berDecodeTlvGo(paVal, 0)
					if okET && etTag == 0x30 {
						eOff := 0
						for eOff < len(etSeq) {
							entTag, entVal, neOff, okEnt := berDecodeTlvGo(etSeq, eOff)
							if !okEnt {
								break
							}
							eOff = neOff
							if entTag != 0x30 {
								continue
							}
							etypeVal := -1
							var candSalt []byte
							candHasSalt := false
							candIter := 4096
							iOff := 0
							for iOff < len(entVal) {
								it, iv, niOff, okIF := berDecodeTlvGo(entVal, iOff)
								if !okIF {
									break
								}
								iOff = niOff
								switch it {
								case 0xA0:
									if xt, xv, _, okX := berDecodeTlvGo(iv, 0); okX && xt == 0x02 {
										etypeVal = decodeBerSignedIntGo(xv)
									}
								case 0xA1:
									if st, sv, _, okSt := berDecodeTlvGo(iv, 0); okSt && (st == 0x1B || st == 0x04 || st == 0x0C) {
										candSalt = append([]byte(nil), sv...)
										candHasSalt = true
									}
								case 0xA2:
									if pt2, pv2, _, okP2 := berDecodeTlvGo(iv, 0); okP2 && pt2 == 0x04 && len(pv2) == 4 {
										n := int(binary.BigEndian.Uint32(pv2))
										if n >= 1 && n <= 262144 {
											candIter = n
										}
									}
								}
							}
							if etypeVal == krb5EtypeAes256CtsHmacSha196 {
								learnedSalt = candSalt
								hasSalt = candHasSalt
								iterCount = candIter
								break
							}
						}
					}
				}
			}
		}
	}
	return errCode, learnedSalt, hasSalt, iterCount, true
}

func buildKrb5AsReqGo(realm string, clientParts []string, userKey []byte, now time.Time) ([]byte, error) {
	// PA-ENC-TS-ENC ::= SEQUENCE { patimestamp [0] KerberosTime, pausec [1] Microseconds OPTIONAL }
	usec := now.Nanosecond() / 1000
	var tsBody []byte
	tsBody = append(tsBody, krb5CtxWrapGo(0, krb5GenTimeGo(now))...)
	tsBody = append(tsBody, krb5CtxWrapGo(1, berEncodeIntGo(usec))...)
	paEncTsPlain := berWrapGo(0x30, tsBody)

	encTsCipher, err := Krb5Aes256CtsEncryptGo(userKey, krb5KeyUsageAsReqPaEncTs, paEncTsPlain)
	if err != nil {
		return nil, err
	}
	paEncTsVal := buildKrb5EncryptedDataGo(krb5EtypeAes256CtsHmacSha196, encTsCipher)
	paSeq := buildKrb5PaDataGo(2, paEncTsVal) // PA-ENC-TIMESTAMP = 2

	var nonceB [4]byte
	_, _ = io.ReadFull(rand.Reader, nonceB[:])
	nonce := int(binary.BigEndian.Uint32(nonceB[:]) & 0x7fffffff)
	if nonce == 0 {
		nonce = 1048573
	}

	// KDC-REQ-BODY: forwardable(0x40000000) | renewable(0x00800000) | canonicalize(0x00010000)
	var reqBody []byte
	reqBody = append(reqBody, krb5CtxWrapGo(0, krb5BitString32Go(0x40810000))...)
	reqBody = append(reqBody, krb5CtxWrapGo(1, buildKrb5PrincipalNameGo(1, clientParts))...)
	reqBody = append(reqBody, krb5CtxWrapGo(2, krb5GenStringGo(realm))...)
	reqBody = append(reqBody, krb5CtxWrapGo(3, buildKrb5PrincipalNameGo(2, []string{"krbtgt", realm}))...)
	reqBody = append(reqBody, krb5CtxWrapGo(5, krb5GenTimeGo(now.Add(8*time.Hour)))...)
	reqBody = append(reqBody, krb5CtxWrapGo(7, berEncodeIntGo(nonce))...)
	reqBody = append(reqBody, krb5CtxWrapGo(8, berWrapGo(0x30, berEncodeIntGo(krb5EtypeAes256CtsHmacSha196)))...)

	var kdcReq []byte
	kdcReq = append(kdcReq, krb5CtxWrapGo(1, berEncodeIntGo(5))...)
	kdcReq = append(kdcReq, krb5CtxWrapGo(2, berEncodeIntGo(10))...)
	kdcReq = append(kdcReq, krb5CtxWrapGo(3, berWrapGo(0x30, paSeq))...)
	kdcReq = append(kdcReq, krb5CtxWrapGo(4, berWrapGo(0x30, reqBody))...)
	return krb5AppWrapGo(10, berWrapGo(0x30, kdcReq)), nil
}

func buildKrb5AuthenticatorAndApReqGo(
	realm string,
	clientParts []string,
	ticketRaw []byte,
	sessionKey []byte,
	authUsage uint32,
	includeGssCksum bool,
	now time.Time,
) ([]byte, error) {
	var authBody []byte
	authBody = append(authBody, krb5CtxWrapGo(0, berEncodeIntGo(5))...)
	authBody = append(authBody, krb5CtxWrapGo(1, krb5GenStringGo(realm))...)
	authBody = append(authBody, krb5CtxWrapGo(2, buildKrb5PrincipalNameGo(1, clientParts))...)
	if includeGssCksum {
		// RFC 4121 Section 4.1.1 0x8003 Authenticator Checksum (24 bytes: Lgth=16, Bnd=0..0, Flags=0x22 Mutual/Integ)
		var gssCksum [24]byte
		binary.LittleEndian.PutUint32(gssCksum[0:4], 16)
		binary.LittleEndian.PutUint32(gssCksum[20:24], 0x00000022)
		var ckSeq []byte
		ckSeq = append(ckSeq, krb5CtxWrapGo(0, berEncodeIntGo(0x8003))...)
		ckSeq = append(ckSeq, krb5CtxWrapGo(1, berWrapGo(0x04, gssCksum[:]))...)
		authBody = append(authBody, krb5CtxWrapGo(3, berWrapGo(0x30, ckSeq))...)
	}
	authBody = append(authBody, krb5CtxWrapGo(4, berEncodeIntGo(now.Nanosecond()/1000))...)
	authBody = append(authBody, krb5CtxWrapGo(5, krb5GenTimeGo(now))...)
	authPlain := krb5AppWrapGo(2, berWrapGo(0x30, authBody))

	authCipher, err := Krb5Aes256CtsEncryptGo(sessionKey, authUsage, authPlain)
	if err != nil {
		return nil, err
	}
	encAuth := buildKrb5EncryptedDataGo(krb5EtypeAes256CtsHmacSha196, authCipher)

	var apBody []byte
	apBody = append(apBody, krb5CtxWrapGo(0, berEncodeIntGo(5))...)
	apBody = append(apBody, krb5CtxWrapGo(1, berEncodeIntGo(14))...)
	apBody = append(apBody, krb5CtxWrapGo(2, krb5BitString32Go(0))...)
	apBody = append(apBody, krb5CtxWrapGo(3, ticketRaw)...)
	apBody = append(apBody, krb5CtxWrapGo(4, encAuth)...)
	return krb5AppWrapGo(14, berWrapGo(0x30, apBody)), nil
}

func buildKrb5TgsReqGo(
	realm string,
	clientParts []string,
	spnParts []string,
	tgtRaw []byte,
	tgtSessionKey []byte,
	now time.Time,
) ([]byte, error) {
	apReq, err := buildKrb5AuthenticatorAndApReqGo(realm, clientParts, tgtRaw, tgtSessionKey, krb5KeyUsageTgsReqAuth, false, now)
	if err != nil {
		return nil, err
	}
	paSeq := buildKrb5PaDataGo(1, apReq) // PA-TGS-REQ = 1

	var nonceB [4]byte
	_, _ = io.ReadFull(rand.Reader, nonceB[:])
	nonce := int(binary.BigEndian.Uint32(nonceB[:]) & 0x7fffffff)
	if nonce == 0 {
		nonce = 2097143
	}

	var reqBody []byte
	reqBody = append(reqBody, krb5CtxWrapGo(0, krb5BitString32Go(0x40810000))...)
	reqBody = append(reqBody, krb5CtxWrapGo(2, krb5GenStringGo(realm))...)
	reqBody = append(reqBody, krb5CtxWrapGo(3, buildKrb5PrincipalNameGo(2, spnParts))...)
	reqBody = append(reqBody, krb5CtxWrapGo(5, krb5GenTimeGo(now.Add(8*time.Hour)))...)
	reqBody = append(reqBody, krb5CtxWrapGo(7, berEncodeIntGo(nonce))...)
	reqBody = append(reqBody, krb5CtxWrapGo(8, berWrapGo(0x30, berEncodeIntGo(krb5EtypeAes256CtsHmacSha196)))...)

	var kdcReq []byte
	kdcReq = append(kdcReq, krb5CtxWrapGo(1, berEncodeIntGo(5))...)
	kdcReq = append(kdcReq, krb5CtxWrapGo(2, berEncodeIntGo(12))...)
	kdcReq = append(kdcReq, krb5CtxWrapGo(3, berWrapGo(0x30, paSeq))...)
	kdcReq = append(kdcReq, krb5CtxWrapGo(4, berWrapGo(0x30, reqBody))...)
	return krb5AppWrapGo(12, berWrapGo(0x30, kdcReq)), nil
}

func extractKdcRepTicketAndCipherGo(kdcRepRaw []byte, expectedAppTag byte) ([]byte, []byte, error) {
	if len(kdcRepRaw) < 8 {
		return nil, nil, errors.New("krb5_empty_kdc_response")
	}
	if kdcRepRaw[0] == 0x7E { // APPLICATION 30 = KRB-ERROR
		return nil, nil, errors.New("krb5_kdc_returned_krb_error")
	}
	appTag, appBody, _, okA := berDecodeTlvGo(kdcRepRaw, 0)
	if !okA || appTag != expectedAppTag {
		return nil, nil, fmt.Errorf("krb5_unexpected_app_tag_0x%02x", appTag)
	}
	seqTag, seqBody, _, okS := berDecodeTlvGo(appBody, 0)
	if !okS || seqTag != 0x30 {
		return nil, nil, errors.New("krb5_invalid_kdcrep_sequence")
	}
	var ticketRaw []byte
	var encPartSeq []byte
	off := 0
	for off < len(seqBody) {
		cTag, cVal, nextOff, okF := berDecodeTlvGo(seqBody, off)
		if !okF {
			break
		}
		off = nextOff
		switch cTag {
		case 0xA5: // ticket [5] Ticket (APPLICATION 1 = 0x61)
			ticketRaw = append([]byte(nil), cVal...)
		case 0xA6: // enc-part [6] EncryptedData
			encPartSeq = cVal
		}
	}
	if len(ticketRaw) == 0 || len(encPartSeq) == 0 {
		return nil, nil, errors.New("krb5_missing_ticket_or_encpart")
	}
	_, encBody, _, okE := berDecodeTlvGo(encPartSeq, 0)
	if !okE {
		return nil, nil, errors.New("krb5_invalid_encrypted_data")
	}
	var cipherBytes []byte
	eOff := 0
	for eOff < len(encBody) {
		fTag, fVal, nOff, okEF := berDecodeTlvGo(encBody, eOff)
		if !okEF {
			break
		}
		eOff = nOff
		if fTag == 0xA2 { // cipher [2] OCTET STRING
			oTag, oVal, _, okO := berDecodeTlvGo(fVal, 0)
			if okO && oTag == 0x04 {
				cipherBytes = append([]byte(nil), oVal...)
			}
		}
	}
	if len(cipherBytes) == 0 {
		return nil, nil, errors.New("krb5_empty_encpart_cipher")
	}
	return ticketRaw, cipherBytes, nil
}

func extractEncKdcRepSessionKeyGo(plain []byte) ([]byte, error) {
	// EncASRepPart (0x79) or EncTGSRepPart (0x7A) -> SEQUENCE -> [0] EncryptionKey { [0] keytype, [1] keyvalue }
	_, appBody, _, okA := berDecodeTlvGo(plain, 0)
	if !okA {
		return nil, errors.New("krb5_invalid_enckdcrep_app")
	}
	seqTag, seqBody, _, okS := berDecodeTlvGo(appBody, 0)
	if !okS || seqTag != 0x30 {
		return nil, errors.New("krb5_invalid_enckdcrep_seq")
	}
	off := 0
	for off < len(seqBody) {
		cTag, cVal, nOff, okC := berDecodeTlvGo(seqBody, off)
		if !okC {
			break
		}
		off = nOff
		if cTag == 0xA0 { // key [0] EncryptionKey
			kSeqTag, kSeqBody, _, okK := berDecodeTlvGo(cVal, 0)
			if !okK || kSeqTag != 0x30 {
				return nil, errors.New("krb5_invalid_encryption_key_seq")
			}
			kOff := 0
			for kOff < len(kSeqBody) {
				fTag, fVal, nkOff, okKF := berDecodeTlvGo(kSeqBody, kOff)
				if !okKF {
					break
				}
				kOff = nkOff
				if fTag == 0xA1 { // keyvalue [1] OCTET STRING
					oTag, oVal, _, okO := berDecodeTlvGo(fVal, 0)
					if okO && oTag == 0x04 && len(oVal) == 32 {
						return append([]byte(nil), oVal...), nil
					}
				}
			}
		}
	}
	return nil, errors.New("krb5_session_key_not_found")
}

func exchangeKrb5TcpFrameGo(kdcHost string, kdcPort int, proxyURL string, inScope, outScope []string, dur time.Duration, reqPdu []byte) ([]byte, error) {
	conn, err := dialScopedCredentialedTcpGo(kdcHost, kdcPort, proxyURL, inScope, outScope, nil, dur)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dur))

	frame := make([]byte, 4+len(reqPdu))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(reqPdu)))
	copy(frame[4:], reqPdu)
	if _, wErr := conn.Write(frame); wErr != nil {
		return nil, wErr
	}

	var lenHdr [4]byte
	if _, rErr := io.ReadFull(conn, lenHdr[:]); rErr != nil {
		return nil, rErr
	}
	respLen := int(binary.BigEndian.Uint32(lenHdr[:]) & 0x7fffffff)
	if respLen < 8 || respLen > 524288 {
		return nil, errors.New("krb5_invalid_tcp_frame_length")
	}
	resp := make([]byte, respLen)
	if _, rErr := io.ReadFull(conn, resp); rErr != nil {
		return nil, rErr
	}
	return resp, nil
}

func wrapSpnegoKrb5ApReqGo(apReq []byte) []byte {
	// RFC 4121 InitialContextToken: [APPLICATION 0] (0x60) { OID(krb5) || 0x01 0x00 || AP-REQ }
	var gssInner []byte
	gssInner = append(gssInner, berWrapGo(0x06, oidKrb5MechGo)...)
	gssInner = append(gssInner, 0x01, 0x00)
	gssInner = append(gssInner, apReq...)
	gssToken := berWrapGo(0x60, gssInner)

	// RFC 4178 NegTokenInit: SEQUENCE { mechTypes [0] SEQUENCE OF OID, mechToken [2] OCTET STRING }
	var mechList []byte
	mechList = append(mechList, berWrapGo(0x06, oidKrb5MechGo)...)
	mechList = append(mechList, berWrapGo(0x06, oidMsKrb5MechGo)...)
	var negInit []byte
	negInit = append(negInit, krb5CtxWrapGo(0, berWrapGo(0x30, mechList))...)
	negInit = append(negInit, krb5CtxWrapGo(2, berWrapGo(0x04, gssToken))...)
	spnegoBody := append(berWrapGo(0x06, oidSpnegoMechGo), krb5CtxWrapGo(0, berWrapGo(0x30, negInit))...)
	return berWrapGo(0x60, spnegoBody)
}

func resolveKdcHostAndPortGo(spec KerberosAuthSpecGo, realm string, fallbackHost string) (string, int, error) {
	raw := strings.TrimSpace(spec.KdcHostPort)
	if raw == "" {
		effPx := strings.TrimSpace(spec.ProxyURL)
		if effPx == "" {
			effPx = getSocketProxyUrlGo()
		}
		if effPx == "" && strings.TrimSpace(realm) != "" {
			if _, srvs, srvErr := net.LookupSRV("kerberos", "tcp", strings.ToLower(strings.TrimSpace(realm))); srvErr == nil && len(srvs) > 0 {
				srvHost := normalizeHostTokenGo(strings.TrimRight(srvs[0].Target, "."))
				srvPort := int(srvs[0].Port)
				if srvHost != "" && srvPort >= 1 && srvPort <= 65535 {
					return srvHost, srvPort, nil
				}
			}
		}
		if strings.TrimSpace(fallbackHost) == "" {
			return "", 0, errors.New("krb5_missing_kdc_host")
		}
		return normalizeHostTokenGo(strings.Trim(fallbackHost, "[]")), 88, nil
	}
	if h, pStr, err := net.SplitHostPort(raw); err == nil {
		pNum, pErr := strconv.Atoi(pStr)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return "", 0, errors.New("krb5_invalid_kdc_port")
		}
		return normalizeHostTokenGo(strings.Trim(h, "[]")), pNum, nil
	}
	return normalizeHostTokenGo(strings.Trim(raw, "[]")), 88, nil
}

// BuildSpnegoKerberosApReqTokenGo executes 2-step PA-ETYPE-INFO2 pre-auth negotiation + AS-REQ/AS-REP + TGS-REQ/TGS-REP
// against an RFC 4120 TCP KDC and returns (SPNEGO NegTokenInit wrapping GSS-KRB5 AP-REQ, 16-byte SMB2 Signing Key, error).
func BuildSpnegoKerberosApReqTokenGo(
	spec KerberosAuthSpecGo,
	fallbackHost string,
	inScope []string,
	outScope []string,
) ([]byte, [16]byte, error) {
	var smbSignKey [16]byte
	clientParts, realm := parseKrb5PrincipalPartsGo(spec.Principal, spec.Realm)
	if len(clientParts) == 0 || realm == "" {
		return nil, smbSignKey, errors.New("krb5_principal_and_realm_required")
	}
	spnParts, _ := parseKrb5PrincipalPartsGo(spec.TargetSPN, realm)
	if len(spnParts) < 2 {
		return nil, smbSignKey, errors.New("krb5_valid_target_spn_required")
	}
	kdcHost, kdcPort, kErr := resolveKdcHostAndPortGo(spec, realm, fallbackHost)
	if kErr != nil || kdcHost == "" {
		return nil, smbSignKey, errors.New("krb5_invalid_kdc_endpoint")
	}

	tMs := spec.TimeoutMs
	if tMs < 400 || tMs > 25000 {
		tMs = 5000
	}
	dur := time.Duration(tMs) * time.Millisecond
	now := time.Now().UTC()
	kdcScope := append([]string{}, inScope...)
	if len(kdcScope) > 0 {
		kdcScope = append(kdcScope, kdcHost)
	}

	var userKey [32]byte
	defer wipeBytesGo(userKey[:])
	var asRepRaw []byte

	if strings.TrimSpace(spec.Aes256Hex) != "" {
		kb, hErr := hex.DecodeString(strings.TrimSpace(spec.Aes256Hex))
		if hErr != nil || len(kb) != 32 {
			return nil, smbSignKey, errors.New("krb5_invalid_aes256_hex")
		}
		copy(userKey[:], kb)
		wipeBytesGo(kb)
		asReq, err := buildKrb5AsReqGo(realm, clientParts, userKey[:], now)
		if err != nil {
			return nil, smbSignKey, err
		}
		asRepRaw, err = exchangeKrb5TcpFrameGo(kdcHost, kdcPort, spec.ProxyURL, kdcScope, outScope, dur, asReq)
		if err != nil {
			return nil, smbSignKey, fmt.Errorf("krb5_kdc_as_exchange_failed: %w", err)
		}
	} else {
		if spec.Password == "" {
			return nil, smbSignKey, errors.New("krb5_password_or_aes256_key_required")
		}
		// Step 1: Pre-auth-less AS-REQ to negotiate exact KDC PA-ETYPE-INFO2 salt & s2kparams (zero AD badPwdCount risk)
		probeReq := buildKrb5PreauthProbeAsReqGo(realm, clientParts, now)
		probeResp, pErr := exchangeKrb5TcpFrameGo(kdcHost, kdcPort, spec.ProxyURL, kdcScope, outScope, dur, probeReq)
		if pErr != nil {
			return nil, smbSignKey, fmt.Errorf("krb5_kdc_preauth_probe_failed: %w", pErr)
		}
		if len(probeResp) > 0 && probeResp[0] == 0x6B {
			// KDC returned AS-REP directly (DONT_REQUIRE_PREAUTH)
			dk, sErr := Krb5StringToKeyAes256Go(spec.Password, realm, clientParts)
			if sErr != nil {
				return nil, smbSignKey, sErr
			}
			userKey = dk
			asRepRaw = probeResp
		} else {
			errCode, learnedSalt, hasSalt, iterCount, isKrbErr := parseKrbErrorPreauthEtypeInfo2Go(probeResp)
			if !isKrbErr {
				return nil, smbSignKey, errors.New("krb5_unexpected_preauth_response")
			}
			if errCode != 25 { // KDC_ERR_PREAUTH_REQUIRED = 25
				return nil, smbSignKey, fmt.Errorf("krb5_kdc_error_%d", errCode)
			}
			if hasSalt {
				dk, sErr := Krb5StringToKeyAes256CustomSaltGo(spec.Password, learnedSalt, iterCount)
				if sErr != nil {
					return nil, smbSignKey, sErr
				}
				userKey = dk
			} else {
				dk, sErr := Krb5StringToKeyAes256Go(spec.Password, realm, clientParts)
				if sErr != nil {
					return nil, smbSignKey, sErr
				}
				userKey = dk
			}
			asReq, err := buildKrb5AsReqGo(realm, clientParts, userKey[:], time.Now().UTC())
			if err != nil {
				return nil, smbSignKey, err
			}
			asRepRaw, err = exchangeKrb5TcpFrameGo(kdcHost, kdcPort, spec.ProxyURL, kdcScope, outScope, dur, asReq)
			if err != nil {
				return nil, smbSignKey, fmt.Errorf("krb5_kdc_as_exchange_failed: %w", err)
			}
		}
	}
	tgtRaw, asEncCipher, err := extractKdcRepTicketAndCipherGo(asRepRaw, 0x6B)
	if err != nil {
		return nil, smbSignKey, err
	}
	asPlain, err := Krb5Aes256CtsDecryptGo(userKey[:], krb5KeyUsageAsRepEncPart, asEncCipher)
	if err != nil {
		// Windows AD KDC compatibility fallback (key usage 8 on AS-REP enc-part in certain preauth modes)
		asPlain, err = Krb5Aes256CtsDecryptGo(userKey[:], krb5KeyUsageTgsRepEncPart, asEncCipher)
		if err != nil {
			return nil, smbSignKey, errors.New("krb5_as_rep_decrypt_failed")
		}
	}
	defer wipeBytesGo(asPlain)
	tgtSessKey, err := extractEncKdcRepSessionKeyGo(asPlain)
	if err != nil {
		return nil, smbSignKey, err
	}
	defer wipeBytesGo(tgtSessKey)

	tgsReq, err := buildKrb5TgsReqGo(realm, clientParts, spnParts, tgtRaw, tgtSessKey, now)
	if err != nil {
		return nil, smbSignKey, err
	}
	tgsRepRaw, err := exchangeKrb5TcpFrameGo(kdcHost, kdcPort, spec.ProxyURL, kdcScope, outScope, dur, tgsReq)
	if err != nil {
		return nil, smbSignKey, fmt.Errorf("krb5_kdc_tgs_exchange_failed: %w", err)
	}
	svcTicket, tgsEncCipher, err := extractKdcRepTicketAndCipherGo(tgsRepRaw, 0x6D)
	if err != nil {
		return nil, smbSignKey, err
	}
	tgsPlain, err := Krb5Aes256CtsDecryptGo(tgtSessKey, krb5KeyUsageTgsRepEncPart, tgsEncCipher)
	if err != nil {
		tgsPlain, err = Krb5Aes256CtsDecryptGo(tgtSessKey, krb5KeyUsageTgsRepSubkey, tgsEncCipher)
		if err != nil {
			return nil, smbSignKey, errors.New("krb5_tgs_rep_decrypt_failed")
		}
	}
	defer wipeBytesGo(tgsPlain)
	svcSessKey, err := extractEncKdcRepSessionKeyGo(tgsPlain)
	if err != nil {
		return nil, smbSignKey, err
	}
	defer wipeBytesGo(svcSessKey)
	copy(smbSignKey[:], svcSessKey[:16])

	apReq, err := buildKrb5AuthenticatorAndApReqGo(realm, clientParts, svcTicket, svcSessKey, krb5KeyUsageApReqAuth, true, now)
	if err != nil {
		wipeBytesGo(smbSignKey[:])
		return nil, [16]byte{}, err
	}
	return wrapSpnegoKrb5ApReqGo(apReq), smbSignKey, nil
}

// VerifyIncomingSpnegoKerberosApReqGo validates a SPNEGO-wrapped GSS-KRB5 AP-REQ against serviceKey
// (used by Go Wire Self-Tests to cryptographically verify end-to-end Ticket + Authenticator integrity).
func VerifyIncomingSpnegoKerberosApReqGo(spnegoTok []byte, serviceKey []byte) ([16]byte, string, error) {
	var signKey [16]byte
	idx := bytes.Index(spnegoTok, append(berWrapGo(0x06, oidKrb5MechGo), 0x01, 0x00))
	if idx < 0 {
		return signKey, "", errors.New("spnego_missing_gss_krb5_header")
	}
	apStart := idx + len(berWrapGo(0x06, oidKrb5MechGo)) + 2
	if apStart >= len(spnegoTok) || spnegoTok[apStart] != 0x6E {
		return signKey, "", errors.New("spnego_missing_ap_req_0x6e")
	}
	_, apAppBody, _, okA := berDecodeTlvGo(spnegoTok, apStart)
	if !okA {
		return signKey, "", errors.New("ap_req_ber_invalid")
	}
	_, apSeq, _, okS := berDecodeTlvGo(apAppBody, 0)
	if !okS {
		return signKey, "", errors.New("ap_req_seq_invalid")
	}
	var ticketBytes []byte
	var encAuthSeq []byte
	off := 0
	for off < len(apSeq) {
		t, v, nOff, okF := berDecodeTlvGo(apSeq, off)
		if !okF {
			break
		}
		off = nOff
		switch t {
		case 0xA3:
			ticketBytes = v
		case 0xA4:
			encAuthSeq = v
		}
	}
	if len(ticketBytes) == 0 || len(encAuthSeq) == 0 {
		return signKey, "", errors.New("ap_req_missing_ticket_or_authenticator")
	}
	// Decrypt Ticket [APPLICATION 1] -> SEQUENCE -> [3] EncryptedData
	_, tApp, _, okT := berDecodeTlvGo(ticketBytes, 0)
	if !okT {
		return signKey, "", errors.New("ticket_app_invalid")
	}
	_, tSeq, _, okTS := berDecodeTlvGo(tApp, 0)
	if !okTS {
		return signKey, "", errors.New("ticket_seq_invalid")
	}
	var ticketCipher []byte
	tOff := 0
	for tOff < len(tSeq) {
		ct, cv, ntOff, okTF := berDecodeTlvGo(tSeq, tOff)
		if !okTF {
			break
		}
		tOff = ntOff
		if ct == 0xA3 {
			_, edBody, _, okE := berDecodeTlvGo(cv, 0)
			if okE {
				eOff := 0
				for eOff < len(edBody) {
					ft, fv, neOff, okEF := berDecodeTlvGo(edBody, eOff)
					if !okEF {
						break
					}
					eOff = neOff
					if ft == 0xA2 {
						if ot, ov, _, okO := berDecodeTlvGo(fv, 0); okO && ot == 0x04 {
							ticketCipher = ov
						}
					}
				}
			}
		}
	}
	if len(ticketCipher) == 0 {
		return signKey, "", errors.New("ticket_cipher_missing")
	}
	encTicketPart, err := Krb5Aes256CtsDecryptGo(serviceKey, krb5KeyUsageKdcRepTicket, ticketCipher)
	if err != nil {
		return signKey, "", fmt.Errorf("ticket_decrypt_failed: %w", err)
	}
	defer wipeBytesGo(encTicketPart)
	sessKey, err := extractEncKdcRepSessionKeyGo(encTicketPart)
	if err != nil {
		return signKey, "", err
	}
	defer wipeBytesGo(sessKey)

	// Decrypt Authenticator with sessKey (usage 11)
	_, authEdBody, _, okAE := berDecodeTlvGo(encAuthSeq, 0)
	if !okAE {
		return signKey, "", errors.New("authenticator_ed_invalid")
	}
	var authCipher []byte
	aeOff := 0
	for aeOff < len(authEdBody) {
		ft, fv, nOff, okEF := berDecodeTlvGo(authEdBody, aeOff)
		if !okEF {
			break
		}
		aeOff = nOff
		if ft == 0xA2 {
			if ot, ov, _, okO := berDecodeTlvGo(fv, 0); okO && ot == 0x04 {
				authCipher = ov
			}
		}
	}
	authPlain, err := Krb5Aes256CtsDecryptGo(sessKey, krb5KeyUsageApReqAuth, authCipher)
	if err != nil {
		return signKey, "", fmt.Errorf("authenticator_decrypt_failed: %w", err)
	}
	defer wipeBytesGo(authPlain)
	copy(signKey[:], sessKey[:16])
	return signKey, string(authPlain), nil
}

func buildBerSaslSpnegoBindReqGo(msgID int, spnegoToken []byte) []byte {
	// RFC 4511 BindRequest { version=3, name="", authentication=[3] SaslCredentials { mechanism="GSS-SPNEGO", credentials=spnegoToken } }
	var saslInner []byte
	saslInner = append(saslInner, berWrapGo(0x04, []byte("GSS-SPNEGO"))...)
	saslInner = append(saslInner, berWrapGo(0x04, spnegoToken)...)
	var bindBody []byte
	bindBody = append(bindBody, berEncodeIntGo(3)...)
	bindBody = append(bindBody, 0x04, 0x00)
	bindBody = append(bindBody, berWrapGo(0xA3, saslInner)...)
	msgBody := append(berEncodeIntGo(msgID), berWrapGo(0x60, bindBody)...)
	return berWrapGo(0x30, msgBody)
}
