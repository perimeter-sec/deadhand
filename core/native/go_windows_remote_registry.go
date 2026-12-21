// DEADHAND Pure-Go Agentless SMB2 IPC$ \pipe\winreg DCE/RPC [MS-RRP] & WinRM 3rd-Party Software LSC Collector
// Read-Only Registry & Enterprise Application/CU Inventory (ABI=1000, CGO_ENABLED=0, 0 PowerShell spawns)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

type InstalledSoftwareItemGo struct {
	DisplayName     string `json:"display_name"`
	DisplayVersion  string `json:"display_version"`
	Publisher       string `json:"publisher,omitempty"`
	BundleID        string `json:"bundle_id,omitempty"`
	InstallLocation string `json:"install_location,omitempty"`
	Arch            string `json:"arch,omitempty"`
	Source          string `json:"source,omitempty"`
}

const (
	winregKeyRead       = uint32(0x00020019)
	winregWow6464Key    = uint32(0x00000100)
	winregWow6432Key    = uint32(0x00000200)
	dcerpcPktBind       = byte(11)
	dcerpcPktBindAck    = byte(12)
	dcerpcPktRequest    = byte(0)
	dcerpcPktResponse   = byte(2)
	winregOpOpenHklm    = uint16(2)
	winregOpCloseKey    = uint16(5)
	winregOpEnumKey     = uint16(9)
	winregOpOpenKey     = uint16(15)
	winregOpQueryValue  = uint16(17)
	smb2IoctlPipeTransc = uint32(0x0011C017)
)

// UUID 338cd001-2244-31f1-aaaa-900038001003 v1.0 ([MS-RRP] winreg) + NDR 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.0
var (
	uuidWinregLeGo = [16]byte{0x01, 0xd0, 0x8c, 0x33, 0x44, 0x22, 0xf1, 0x31, 0xaa, 0xaa, 0x90, 0x00, 0x38, 0x00, 0x10, 0x03}
	uuidNdr32LeGo  = [16]byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
)

func ndrPad4Go(b *bytes.Buffer) {
	for (b.Len() & 3) != 0 {
		b.WriteByte(0)
	}
}

// NDR RPC_UNICODE_STRING (Length uint16, MaximumLength uint16, Ptr uint32, MaxCount uint32, Offset uint32, ActualCount uint32, UTF16LE+NUL)
func ndrEncodeUnicodeStringGo(b *bytes.Buffer, s string, includeNull bool) {
	u16 := utf16.Encode([]rune(s))
	if includeNull {
		u16 = append(u16, 0)
	}
	byteLen := uint16(len(u16) * 2)
	var hdr [12]byte
	binary.LittleEndian.PutUint16(hdr[0:2], byteLen)
	binary.LittleEndian.PutUint16(hdr[2:4], byteLen)
	binary.LittleEndian.PutUint32(hdr[4:8], 0x00020004)
	b.Write(hdr[:4])
	b.Write(hdr[4:8])
	var arrHdr [12]byte
	cnt := uint32(len(u16))
	binary.LittleEndian.PutUint32(arrHdr[0:4], cnt)
	binary.LittleEndian.PutUint32(arrHdr[4:8], 0)
	binary.LittleEndian.PutUint32(arrHdr[8:12], cnt)
	b.Write(arrHdr[:])
	for _, ch := range u16 {
		var cb [2]byte
		binary.LittleEndian.PutUint16(cb[:], ch)
		b.Write(cb[:])
	}
	ndrPad4Go(b)
}

func decodeUtf16LeCleanGo(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	n := len(raw) / 2
	u16 := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		v := binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}

func buildDcerpcBindWinregGo(callID uint32) []byte {
	pkt := make([]byte, 72)
	pkt[0] = 5
	pkt[1] = 0
	pkt[2] = dcerpcPktBind
	pkt[3] = 0x03 // First + Last frag
	binary.LittleEndian.PutUint32(pkt[4:8], 0x00000010) // Little-endian ASCII/IEEE
	binary.LittleEndian.PutUint16(pkt[8:10], 72)
	binary.LittleEndian.PutUint16(pkt[10:12], 0)
	binary.LittleEndian.PutUint32(pkt[12:16], callID)
	binary.LittleEndian.PutUint16(pkt[16:18], 4280)
	binary.LittleEndian.PutUint16(pkt[18:20], 4280)
	pkt[24] = 1 // 1 context item
	// CtxItem 0 at offset 28 (44 bytes)
	binary.LittleEndian.PutUint16(pkt[28:30], 0)
	pkt[30] = 1 // 1 transfer syntax
	copy(pkt[32:48], uuidWinregLeGo[:])
	binary.LittleEndian.PutUint16(pkt[48:50], 1)
	binary.LittleEndian.PutUint16(pkt[50:52], 0)
	copy(pkt[52:68], uuidNdr32LeGo[:])
	binary.LittleEndian.PutUint32(pkt[68:72], 2)
	return pkt
}

func buildDcerpcRequestGo(callID uint32, opnum uint16, stub []byte) []byte {
	fragLen := 24 + len(stub)
	pkt := make([]byte, fragLen)
	pkt[0] = 5
	pkt[1] = 0
	pkt[2] = dcerpcPktRequest
	pkt[3] = 0x03
	binary.LittleEndian.PutUint32(pkt[4:8], 0x00000010)
	binary.LittleEndian.PutUint16(pkt[8:10], uint16(fragLen))
	binary.LittleEndian.PutUint32(pkt[12:16], callID)
	binary.LittleEndian.PutUint32(pkt[16:20], uint32(len(stub)))
	binary.LittleEndian.PutUint16(pkt[20:22], 0)
	binary.LittleEndian.PutUint16(pkt[22:24], opnum)
	copy(pkt[24:], stub)
	return pkt
}

type smb2WinregPipeClientGo struct {
	conn    net.Conn
	br      *bufio.Reader
	dur     time.Duration
	sessID  uint64
	treeID  uint32
	fileID  [16]byte
	signKey []byte
	msgID   uint64
	callID  uint32
}

func (c *smb2WinregPipeClientGo) nextMsgID() uint64 {
	c.msgID++
	return c.msgID
}

func (c *smb2WinregPipeClientGo) transceiveDcerpc(pdu []byte) ([]byte, error) {
	// SMB2 IOCTL (0x000B) with FSCTL_PIPE_TRANSCEIVE (0x0011C017)
	body := make([]byte, 56+len(pdu))
	binary.LittleEndian.PutUint16(body[0:2], 57)
	binary.LittleEndian.PutUint32(body[4:8], smb2IoctlPipeTransc)
	copy(body[8:24], c.fileID[:])
	binary.LittleEndian.PutUint32(body[24:28], 64+56) // InputOffset
	binary.LittleEndian.PutUint32(body[28:32], uint32(len(pdu)))
	binary.LittleEndian.PutUint32(body[32:36], 65536) // MaxInputResponse
	binary.LittleEndian.PutUint32(body[44:48], 65536) // MaxOutputResponse
	binary.LittleEndian.PutUint32(body[48:52], 0x00000001) // SMB2_0_IOCTL_IS_FSCTL
	copy(body[56:], pdu)

	_ = c.conn.SetWriteDeadline(time.Now().Add(c.dur))
	if _, err := c.conn.Write(buildSmb2HeaderGo(0x000B, c.nextMsgID(), c.treeID, c.sessID, c.signKey, body)); err != nil {
		return nil, err
	}
	resp, st, rErr := readSmb2PacketGo(c.br, c.conn, c.dur)
	if rErr != nil || st != 0 || len(resp) < 64+48 {
		return nil, fmt.Errorf("smb2_pipe_transceive_0x%08x", st)
	}
	outOff := int(binary.LittleEndian.Uint32(resp[64+28 : 64+32]))
	outLen := int(binary.LittleEndian.Uint32(resp[64+32 : 64+36]))
	if outOff < 64 || outLen < 24 || outOff+outLen > len(resp) {
		return nil, errors.New("smb2_pipe_ioctl_bounds_invalid")
	}
	return resp[outOff : outOff+outLen], nil
}

func (c *smb2WinregPipeClientGo) readPipeFragmentGo(maxBytes uint32) ([]byte, error) {
	// SMB2 READ (0x0008) on named pipe \pipe\winreg for multi-fragment DCE/RPC PDU reassembly
	var body [49]byte
	binary.LittleEndian.PutUint16(body[0:2], 49)
	binary.LittleEndian.PutUint32(body[4:8], maxBytes)
	copy(body[16:32], c.fileID[:])
	_ = c.conn.SetWriteDeadline(time.Now().Add(c.dur))
	if _, err := c.conn.Write(buildSmb2HeaderGo(0x0008, c.nextMsgID(), c.treeID, c.sessID, c.signKey, body[:])); err != nil {
		return nil, err
	}
	resp, st, rErr := readSmb2PacketGo(c.br, c.conn, c.dur)
	if rErr != nil || (st != 0 && st != 0x80000005) || len(resp) < 64+16 {
		return nil, fmt.Errorf("smb2_pipe_read_0x%08x", st)
	}
	dataOff := int(resp[64+2])
	dataLen := int(binary.LittleEndian.Uint32(resp[64+4 : 64+8]))
	if dataOff < 64 || dataLen < 24 || dataOff+dataLen > len(resp) {
		return nil, errors.New("smb2_pipe_read_bounds_invalid")
	}
	return resp[dataOff : dataOff+dataLen], nil
}

func appendDcerpcBufferFragmentsGo(out *bytes.Buffer, buf []byte) (byte, error) {
	off := 0
	var lastFlags byte
	for off < len(buf) {
		rem := buf[off:]
		if len(rem) < 24 || rem[2] != dcerpcPktResponse {
			return 0, errors.New("dcerpc_unexpected_response_type")
		}
		lastFlags = rem[3]
		fragLen := int(binary.LittleEndian.Uint16(rem[8:10]))
		if fragLen < 24 || fragLen > len(rem) {
			fragLen = len(rem)
		}
		out.Write(rem[24:fragLen])
		off += fragLen
		if (lastFlags & 0x02) != 0 {
			break
		}
	}
	return lastFlags, nil
}

func (c *smb2WinregPipeClientGo) rpcCall(opnum uint16, stub []byte) ([]byte, error) {
	c.callID++
	respPdu, err := c.transceiveDcerpc(buildDcerpcRequestGo(c.callID, opnum, stub))
	if err != nil {
		return nil, err
	}
	var reassembled bytes.Buffer
	pfcFlags, fErr := appendDcerpcBufferFragmentsGo(&reassembled, respPdu)
	if fErr != nil {
		return nil, fErr
	}
	// Reassemble multi-PDU DCE/RPC fragments until PFC_LAST_FRAG (0x02) is set (bounded <= 64 fragments / 2 MB)
	for fragIdx := 0; (pfcFlags&0x02) == 0 && fragIdx < 64 && reassembled.Len() < 2*1024*1024; fragIdx++ {
		nextBuf, rErr := c.readPipeFragmentGo(65536)
		if rErr != nil {
			return nil, rErr
		}
		pfcFlags, fErr = appendDcerpcBufferFragmentsGo(&reassembled, nextBuf)
		if fErr != nil {
			return nil, fErr
		}
	}
	if (pfcFlags & 0x02) == 0 {
		return nil, errors.New("dcerpc_incomplete_fragment_stream")
	}
	return reassembled.Bytes(), nil
}

func (c *smb2WinregPipeClientGo) openLocalMachine() ([20]byte, error) {
	var h [20]byte
	var stub [8]byte // ServerName NULL ptr (0) + samDesired KEY_READ
	binary.LittleEndian.PutUint32(stub[4:8], winregKeyRead)
	out, err := c.rpcCall(winregOpOpenHklm, stub[:])
	if err != nil || len(out) < 24 {
		return h, errors.New("winreg_open_hklm_failed")
	}
	if binary.LittleEndian.Uint32(out[20:24]) != 0 {
		return h, errors.New("winreg_open_hklm_denied")
	}
	copy(h[:], out[0:20])
	return h, nil
}

func (c *smb2WinregPipeClientGo) openSubKey(parent [20]byte, subPath string, access uint32) ([20]byte, error) {
	var h [20]byte
	var b bytes.Buffer
	b.Write(parent[:])
	ndrEncodeUnicodeStringGo(&b, subPath, true)
	var tail [8]byte
	binary.LittleEndian.PutUint32(tail[0:4], 0)
	binary.LittleEndian.PutUint32(tail[4:8], access)
	b.Write(tail[:])
	out, err := c.rpcCall(winregOpOpenKey, b.Bytes())
	if err != nil || len(out) < 24 || binary.LittleEndian.Uint32(out[20:24]) != 0 {
		return h, errors.New("winreg_open_subkey_failed")
	}
	copy(h[:], out[0:20])
	return h, nil
}

func (c *smb2WinregPipeClientGo) closeKey(h [20]byte) {
	_, _ = c.rpcCall(winregOpCloseKey, h[:])
}

func (c *smb2WinregPipeClientGo) enumSubKeyName(parent [20]byte, index uint32) (string, bool) {
	var b bytes.Buffer
	b.Write(parent[:])
	var idxB [4]byte
	binary.LittleEndian.PutUint32(idxB[:], index)
	b.Write(idxB[:])
	// lpNameIn empty RPC_UNICODE_STRING with MaximumLength=512
	var inHdr [24]byte
	binary.LittleEndian.PutUint16(inHdr[0:2], 0)
	binary.LittleEndian.PutUint16(inHdr[2:4], 512)
	binary.LittleEndian.PutUint32(inHdr[4:8], 0x00020008)
	binary.LittleEndian.PutUint32(inHdr[8:12], 256)
	binary.LittleEndian.PutUint32(inHdr[12:16], 0)
	binary.LittleEndian.PutUint32(inHdr[16:20], 0)
	// lpClassIn NULL + lpftLastWriteTime NULL
	b.Write(inHdr[:])
	b.Write([]byte{0, 0, 0, 0})
	out, err := c.rpcCall(winregOpEnumKey, b.Bytes())
	if err != nil || len(out) < 28 {
		return "", false
	}
	retCode := binary.LittleEndian.Uint32(out[len(out)-4:])
	if retCode != 0 {
		return "", false
	}
	// Out: RPC_UNICODE_STRING (Length u16, MaxLen u16, Ptr u32, MaxCnt u32, Off u32, ActCnt u32, chars...)
	actCnt := int(binary.LittleEndian.Uint32(out[16:20]))
	if actCnt <= 0 || actCnt > 512 || 20+actCnt*2 > len(out)-4 {
		return "", false
	}
	return decodeUtf16LeCleanGo(out[20 : 20+actCnt*2]), true
}

func (c *smb2WinregPipeClientGo) queryValueStringOrDword(keyH [20]byte, valueName string) (string, bool) {
	var b bytes.Buffer
	b.Write(keyH[:])
	ndrEncodeUnicodeStringGo(&b, valueName, true)
	// lpType ptr + 0, lpData ptr + MaxCount(2048) + Offset(0) + ActualCount(0), lpcbData ptr + 2048, lpcbLen ptr + 0
	var tail [40]byte
	binary.LittleEndian.PutUint32(tail[0:4], 0x00020010)
	binary.LittleEndian.PutUint32(tail[4:8], 0)
	binary.LittleEndian.PutUint32(tail[8:12], 0x00020014)
	binary.LittleEndian.PutUint32(tail[12:16], 2048)
	binary.LittleEndian.PutUint32(tail[16:20], 0)
	binary.LittleEndian.PutUint32(tail[20:24], 0)
	binary.LittleEndian.PutUint32(tail[24:28], 0x00020018)
	binary.LittleEndian.PutUint32(tail[28:32], 2048)
	binary.LittleEndian.PutUint32(tail[32:36], 0x0002001C)
	binary.LittleEndian.PutUint32(tail[36:40], 0)
	b.Write(tail[:])

	out, err := c.rpcCall(winregOpQueryValue, b.Bytes())
	if err != nil || len(out) < 28 {
		return "", false
	}
	if binary.LittleEndian.Uint32(out[len(out)-4:]) != 0 {
		return "", false
	}
	// Out: lpType (ptr u32 + type u32), lpData (ptr u32 + maxCnt u32 + off u32 + actCnt u32 + bytes + pad)
	if binary.LittleEndian.Uint32(out[0:4]) == 0 || binary.LittleEndian.Uint32(out[8:12]) == 0 {
		return "", false
	}
	valType := binary.LittleEndian.Uint32(out[4:8])
	actLen := int(binary.LittleEndian.Uint32(out[20:24]))
	if actLen <= 0 || actLen > 4096 || 24+actLen > len(out)-4 {
		return "", false
	}
	rawData := out[24 : 24+actLen]
	if valType == 4 && len(rawData) >= 4 { // REG_DWORD
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(rawData[:4])), 10), true
	}
	if (valType == 1 || valType == 2) && len(rawData) >= 2 { // REG_SZ / REG_EXPAND_SZ
		return decodeUtf16LeCleanGo(rawData), true
	}
	return "", false
}

// collectSmb2WinregInventoryOverSessionGo connects to \\<host>\IPC$, binds [MS-RRP] \pipe\winreg,
// and performs read-only enumeration of OS Build.UBR, CIS Registry keys, and 3rd-Party Installed Software.
func collectSmb2WinregInventoryOverSessionGo(
	conn net.Conn,
	br *bufio.Reader,
	hostClean string,
	sessID uint64,
	signKey []byte,
	startMsgID uint64,
	dur time.Duration,
	rep *Smb2PostureCollectReportGo,
) (nextMsgID uint64) {
	nextMsgID = startMsgID
	uncIpc := utf16LeCredGo(`\\` + hostClean + `\IPC$`)
	tcBody := make([]byte, 8+len(uncIpc))
	binary.LittleEndian.PutUint16(tcBody[0:2], 9)
	binary.LittleEndian.PutUint16(tcBody[4:6], 64+8)
	binary.LittleEndian.PutUint16(tcBody[6:8], uint16(len(uncIpc)))
	copy(tcBody[8:], uncIpc)
	nextMsgID++
	if _, err := conn.Write(buildSmb2HeaderGo(0x0003, nextMsgID, 0, sessID, signKey, tcBody)); err != nil {
		return nextMsgID
	}
	tcResp, stTc, errTc := readSmb2PacketGo(br, conn, dur)
	if errTc != nil || stTc != 0 || len(tcResp) < 68 {
		return nextMsgID
	}
	ipcTreeID := binary.LittleEndian.Uint32(tcResp[36:40])
	defer func() {
		var tdBody [4]byte
		binary.LittleEndian.PutUint16(tdBody[0:2], 4)
		nextMsgID++
		_, _ = conn.Write(buildSmb2HeaderGo(0x0004, nextMsgID, ipcTreeID, sessID, signKey, tdBody[:]))
		_, _, _ = readSmb2PacketGo(br, conn, dur)
	}()

	pipeUtf16 := utf16LeCredGo("winreg")
	crBody := make([]byte, 56+len(pipeUtf16))
	binary.LittleEndian.PutUint16(crBody[0:2], 57)
	binary.LittleEndian.PutUint32(crBody[4:8], 0x00000002)
	binary.LittleEndian.PutUint32(crBody[24:28], 0x0012019F) // Standard IPC$ named-pipe RPC transceive mask
	binary.LittleEndian.PutUint32(crBody[32:36], 0x00000007)
	binary.LittleEndian.PutUint32(crBody[36:40], 0x00000001) // FILE_OPEN
	binary.LittleEndian.PutUint16(crBody[44:46], 64+56)
	binary.LittleEndian.PutUint16(crBody[46:48], uint16(len(pipeUtf16)))
	copy(crBody[56:], pipeUtf16)
	nextMsgID++
	if _, err := conn.Write(buildSmb2HeaderGo(0x0005, nextMsgID, ipcTreeID, sessID, signKey, crBody)); err != nil {
		return nextMsgID
	}
	crResp, stCr, errCr := readSmb2PacketGo(br, conn, dur)
	if errCr != nil || stCr != 0 || len(crResp) < 144 {
		return nextMsgID
	}
	var pipeID [16]byte
	copy(pipeID[:], crResp[128:144])

	cli := &smb2WinregPipeClientGo{
		conn: conn, br: br, dur: dur, sessID: sessID, treeID: ipcTreeID,
		fileID: pipeID, signKey: signKey, msgID: nextMsgID,
	}
	defer func() {
		var clBody [24]byte
		binary.LittleEndian.PutUint16(clBody[0:2], 24)
		copy(clBody[8:24], pipeID[:])
		cli.msgID++
		_, _ = conn.Write(buildSmb2HeaderGo(0x0006, cli.msgID, ipcTreeID, sessID, signKey, clBody[:]))
		_, _, _ = readSmb2PacketGo(br, conn, dur)
		nextMsgID = cli.msgID
	}()

	bindAck, bErr := cli.transceiveDcerpc(buildDcerpcBindWinregGo(1))
	if bErr != nil || len(bindAck) < 24 || bindAck[2] != dcerpcPktBindAck {
		return cli.msgID
	}
	cli.callID = 1

	hklm, oErr := cli.openLocalMachine()
	if oErr != nil {
		return cli.msgID
	}
	defer cli.closeKey(hklm)

	// 1. OS CurrentVersion, BuildLabEx & UBR
	if cvH, err := cli.openSubKey(hklm, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, winregKeyRead|winregWow6464Key); err == nil {
		if pn, ok := cli.queryValueStringOrDword(cvH, "ProductName"); ok && pn != "" {
			rep.ProductName = pn
		}
		if dv, ok := cli.queryValueStringOrDword(cvH, "DisplayVersion"); ok && dv != "" && rep.ProductName != "" {
			if !strings.Contains(strings.ToLower(rep.ProductName), strings.ToLower(dv)) {
				rep.ProductName = rep.ProductName + " " + dv
			}
		}
		if cb, ok := cli.queryValueStringOrDword(cvH, "CurrentBuildNumber"); ok {
			if n, nErr := strconv.Atoi(cb); nErr == nil && n > 0 {
				rep.BuildMajor = n
			}
		}
		if ubrS, ok := cli.queryValueStringOrDword(cvH, "UBR"); ok {
			if u, uErr := strconv.Atoi(ubrS); uErr == nil && u >= 0 {
				rep.UBR = u
			}
		}
		if bl, ok := cli.queryValueStringOrDword(cvH, "BuildLabEx"); ok && bl != "" {
			rep.BuildLabEx = bl
		} else if bl2, ok2 := cli.queryValueStringOrDword(cvH, "BuildLab"); ok2 && bl2 != "" {
			rep.BuildLabEx = bl2
		}
		cli.closeKey(cvH)
	}
	if rep.BuildMajor > 0 {
		effB := normalizeWinServicingBuildGo(rep.BuildMajor, rep.ProductName)
		role := detectWinEditionRoleGo(rep.ProductName, effB, rep.UBR)
		rep.BuildBranch = detectHostServicingBranchGo(effB, rep.UBR, role, "", rep.BuildLabEx)
	}
	// Check CBS / Windows Update pending reboot markers so staged KBs never mask live unpatched kernel UBR
	for _, rbSub := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
	} {
		if rbH, rbErr := cli.openSubKey(hklm, rbSub, winregKeyRead|winregWow6464Key); rbErr == nil {
			rep.RebootPending = true
			cli.closeKey(rbH)
			break
		}
	}

	// 2. CIS Registry keys
	cisSpecs := []struct {
		canon string
		sub   string
		val   string
	}{
		{"SMB1", `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1"},
		{"RequireSecuritySignature", `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "RequireSecuritySignature"},
		{"RunAsPPL", `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"},
		{"LmCompatibilityLevel", `SYSTEM\CurrentControlSet\Control\Lsa`, "LmCompatibilityLevel"},
		{"LimitBlankPasswordUse", `SYSTEM\CurrentControlSet\Control\Lsa`, "LimitBlankPasswordUse"},
	}
	if rep.Registry == nil {
		rep.Registry = make(map[string]string)
	}
	if rep.RebootPending {
		rep.Registry["RebootPending"] = "1"
	}
	for _, cs := range cisSpecs {
		if kh, err := cli.openSubKey(hklm, cs.sub, winregKeyRead|winregWow6464Key); err == nil {
			if v, ok := cli.queryValueStringOrDword(kh, cs.val); ok {
				rep.Registry[cs.canon] = v
			}
			cli.closeKey(kh)
		}
	}

	// 3. 3rd-Party Software Uninstall Hives (64-bit & WOW6432Node)
	seenApps := make(map[string]bool)
	for _, view := range []struct {
		flag uint32
		arch string
		path string
	}{
		{winregWow6464Key, "x64", `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
		{winregWow6432Key, "x86", `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	} {
		unH, uErr := cli.openSubKey(hklm, view.path, winregKeyRead|view.flag)
		if uErr != nil {
			continue
		}
		for idx := uint32(0); idx < 512; idx++ {
			subName, ok := cli.enumSubKeyName(unH, idx)
			if !ok || subName == "" {
				break
			}
			appH, aErr := cli.openSubKey(unH, subName, winregKeyRead|view.flag)
			if aErr != nil {
				continue
			}
			dName, _ := cli.queryValueStringOrDword(appH, "DisplayName")
			dVer, _ := cli.queryValueStringOrDword(appH, "DisplayVersion")
			pub, _ := cli.queryValueStringOrDword(appH, "Publisher")
			loc, _ := cli.queryValueStringOrDword(appH, "InstallLocation")
			cli.closeKey(appH)
			if dName != "" && dVer != "" {
				dedupK := strings.ToLower(dName + "|" + dVer + "|" + pub)
				if !seenApps[dedupK] {
					seenApps[dedupK] = true
					rep.InstalledApps = append(rep.InstalledApps, InstalledSoftwareItemGo{
						DisplayName:     dName,
						DisplayVersion:  dVer,
						Publisher:       pub,
						BundleID:        subName,
						InstallLocation: loc,
						Arch:            view.arch,
						Source:          "smb2_winreg",
					})
				}
			}
		}
		cli.closeKey(unH)
	}

	// 4. Enterprise Server CU Hives (SQL Server, Exchange Server v15, SharePoint Server 16.0)
	enterpriseCuProbes := []struct {
		disp string
		pub  string
		sub  string
		val  string
	}{
		{"Microsoft SQL Server", "Microsoft Corporation", `SOFTWARE\Microsoft\MSSQLServer\MSSQLServer\CurrentVersion`, "CurrentVersion"},
		{"Microsoft Exchange Server", "Microsoft Corporation", `SOFTWARE\Microsoft\ExchangeServer\v15\Setup`, "MsiBuildMajor"},
		{"Microsoft SharePoint Server", "Microsoft Corporation", `SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0\WSS`, "BuildVersion"},
	}
	for _, ep := range enterpriseCuProbes {
		kh, kErr := cli.openSubKey(hklm, ep.sub, winregKeyRead|winregWow6464Key)
		if kErr != nil {
			continue
		}
		verVal, okV := cli.queryValueStringOrDword(kh, ep.val)
		if ep.disp == "Microsoft Exchange Server" && okV {
			if minB, okM := cli.queryValueStringOrDword(kh, "MsiBuildMinor"); okM && minB != "" {
				verVal = "15.2." + verVal + "." + minB
			}
		}
		cli.closeKey(kh)
		if okV && verVal != "" {
			dedupK := strings.ToLower(ep.disp + "|" + verVal + "|" + ep.pub)
			if !seenApps[dedupK] {
				seenApps[dedupK] = true
				rep.InstalledApps = append(rep.InstalledApps, InstalledSoftwareItemGo{
					DisplayName:    ep.disp,
					DisplayVersion: verVal,
					Publisher:      ep.pub,
					Arch:           "x64",
					Source:         "smb2_winreg_cu",
				})
			}
		}
	}
	return cli.msgID
}
