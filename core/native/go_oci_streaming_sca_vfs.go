// DEADHAND Zero-Disk-Extraction <4KB Streaming Binary (ELF/PE/Mach-O) & Nested Fat-JAR OCI VFS Engine (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"path"
	rdebug "runtime/debug"
	"sort"
	"strconv"
	"strings"
)

const (
	maxCompactOciDepsManifestBytesGo = 4096
	ociDepsManifestMagicPlainGo      = "DEADHAND_OCI_DEPS_V1\n"
	ociDepsManifestMagicZlibGo       = "DEADHAND_OCI_DEPS_Z1\n"
	maxStreamCompiledBinaryBytesGo   = int64(512 * 1024 * 1024)
	maxStreamJavaArchiveBytesGo      = int64(512 * 1024 * 1024)
	maxLayerDecompressedTarBytesGo   = int64(1024 * 1024 * 1024)
	maxOuterDecompressedTarBytesGo   = int64(2048 * 1024 * 1024)
)

var (
	goBuildInfoMagicBytesGo  = []byte("\xff Go buildinf:")
	goModInfoStartSentinelGo = []byte{0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6}
	goModInfoEndSentinelGo   = []byte{0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2}
)

func cleanTsvFieldOciGo(s string) string {
	if !strings.ContainsAny(s, "\t\r\n") {
		return strings.TrimSpace(s)
	}
	r := strings.NewReplacer("\t", " ", "\r", "", "\n", " ")
	return strings.TrimSpace(r.Replace(s))
}

func formatOciDepsTsvLinesGo(deps []CatalogedDependencyGo, includeSymbols bool) []string {
	seen := make(map[string]bool, len(deps))
	lines := make([]string, 0, len(deps))
	for _, d := range deps {
		eco := cleanTsvFieldOciGo(d.Ecosystem)
		pkg := cleanTsvFieldOciGo(d.Package)
		ver := cleanTsvFieldOciGo(d.Version)
		if eco == "" || pkg == "" || ver == "" {
			continue
		}
		key := eco + "\x00" + pkg + "\x00" + ver
		if seen[key] {
			continue
		}
		seen[key] = true
		kind := cleanTsvFieldOciGo(d.ArtifactKind)
		if kind == "" {
			kind = "oci_artifact"
		}
		qod := d.QoD
		if qod <= 0 {
			qod = 95
		}
		symCsv := ""
		if includeSymbols && len(d.ExportedSymbols) > 0 {
			lim := len(d.ExportedSymbols)
			if lim > 12 {
				lim = 12
			}
			cleaned := make([]string, 0, lim)
			for i := 0; i < lim; i++ {
				cs := strings.ReplaceAll(cleanTsvFieldOciGo(d.ExportedSymbols[i]), ",", "")
				if cs != "" {
					cleaned = append(cleaned, cs)
				}
			}
			symCsv = strings.Join(cleaned, ",")
		}
		ln := eco + "\t" + pkg + "\t" + ver + "\t" + kind + "\t" + strconv.Itoa(qod) + "\t" + symCsv
		lines = append(lines, ln)
	}
	return lines
}

func compressOciDepsLinesZlibGo(lines []string) []byte {
	if len(lines) == 0 {
		return nil
	}
	payload := strings.Join(lines, "\n") + "\n"
	var buf bytes.Buffer
	buf.WriteString(ociDepsManifestMagicZlibGo)
	zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return nil
	}
	_, _ = zw.Write([]byte(payload))
	if cErr := zw.Close(); cErr != nil {
		return nil
	}
	return buf.Bytes()
}

// encodeCompactOciDepsManifestGo condenses extracted binary or Fat-JAR dependencies into a guaranteed <= 4096 byte VFS entry.
func encodeCompactOciDepsManifestGo(deps []CatalogedDependencyGo) []byte {
	if len(deps) == 0 {
		return nil
	}
	lines := formatOciDepsTsvLinesGo(deps, true)
	if len(lines) == 0 {
		return nil
	}
	plain := ociDepsManifestMagicPlainGo + strings.Join(lines, "\n") + "\n"
	if len(plain) <= maxCompactOciDepsManifestBytesGo {
		return []byte(plain)
	}
	if zFull := compressOciDepsLinesZlibGo(lines); len(zFull) > 0 && len(zFull) <= maxCompactOciDepsManifestBytesGo {
		return zFull
	}
	linesNoSym := formatOciDepsTsvLinesGo(deps, false)
	plainNoSym := ociDepsManifestMagicPlainGo + strings.Join(linesNoSym, "\n") + "\n"
	if len(plainNoSym) <= maxCompactOciDepsManifestBytesGo {
		return []byte(plainNoSym)
	}
	if zNoSym := compressOciDepsLinesZlibGo(linesNoSym); len(zNoSym) > 0 && len(zNoSym) <= maxCompactOciDepsManifestBytesGo {
		return zNoSym
	}
	lo, hi := 1, len(linesNoSym)
	var best []byte
	for lo <= hi {
		mid := (lo + hi) / 2
		cand := compressOciDepsLinesZlibGo(linesNoSym[:mid])
		if len(cand) > 0 && len(cand) <= maxCompactOciDepsManifestBytesGo {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if len(best) > 0 {
		return best
	}
	firstPlain := ociDepsManifestMagicPlainGo + linesNoSym[0] + "\n"
	if len(firstPlain) <= maxCompactOciDepsManifestBytesGo {
		return []byte(firstPlain)
	}
	return nil
}

func decodeCompactOciDepsManifestGo(raw []byte, artifactPath string) ([]CatalogedDependencyGo, bool) {
	var tsvBytes []byte
	if bytes.HasPrefix(raw, []byte(ociDepsManifestMagicPlainGo)) {
		tsvBytes = raw[len(ociDepsManifestMagicPlainGo):]
	} else if bytes.HasPrefix(raw, []byte(ociDepsManifestMagicZlibGo)) {
		comp := raw[len(ociDepsManifestMagicZlibGo):]
		zr, err := zlib.NewReader(bytes.NewReader(comp))
		if err != nil {
			return nil, true
		}
		defer zr.Close()
		const maxDecompManifest = 256 * 1024
		b, rErr := io.ReadAll(io.LimitReader(zr, maxDecompManifest+1))
		if rErr != nil || len(b) > maxDecompManifest {
			return nil, true
		}
		tsvBytes = b
	} else {
		return nil, false
	}

	var out []CatalogedDependencyGo
	sc := bufio.NewScanner(bytes.NewReader(tsvBytes))
	sc.Buffer(make([]byte, 16*1024), 128*1024)
	for sc.Scan() {
		ln := strings.TrimRight(sc.Text(), "\r\n")
		if strings.TrimSpace(ln) == "" {
			continue
		}
		parts := strings.Split(ln, "\t")
		if len(parts) < 5 {
			continue
		}
		eco := strings.TrimSpace(parts[0])
		pkg := strings.TrimSpace(parts[1])
		ver := strings.TrimSpace(parts[2])
		kind := strings.TrimSpace(parts[3])
		qod, qErr := strconv.Atoi(strings.TrimSpace(parts[4]))
		if qErr != nil || qod <= 0 {
			qod = 95
		}
		if eco == "" || pkg == "" || ver == "" {
			continue
		}
		var syms []string
		if len(parts) >= 6 && strings.TrimSpace(parts[5]) != "" {
			for _, sp := range strings.Split(parts[5], ",") {
				st := strings.TrimSpace(sp)
				if st != "" {
					syms = append(syms, st)
				}
			}
		}
		out = append(out, CatalogedDependencyGo{
			Ecosystem:       eco,
			Package:         pkg,
			Version:         ver,
			Purl:            buildArtifactPurlGo(eco, pkg, ver),
			ArtifactPath:    artifactPath,
			ArtifactKind:    kind,
			QoD:             qod,
			ExportedSymbols: syms,
		})
	}
	return out, true
}

func detectExecutableMagicKindGo(hdr []byte) string {
	if kind := isBinaryMagicHeaderGo(hdr); kind != "" {
		return kind
	}
	if len(hdr) >= 8 && hdr[0] == 0xca && hdr[1] == 0xfe && hdr[2] == 0xba && (hdr[3] == 0xbe || hdr[3] == 0xbf) {
		nFat := binary.BigEndian.Uint32(hdr[4:8])
		if nFat >= 1 && nFat <= 16 {
			return "macho_fat"
		}
	}
	return ""
}

type sparseByteSpanGo struct {
	off  int64
	data []byte
}

type sparseWindowReaderAtGo struct {
	size  int64
	spans []sparseByteSpanGo
}

func newSparseWindowReaderAtGo(fileSize int64, rawSpans []sparseByteSpanGo) *sparseWindowReaderAtGo {
	valid := make([]sparseByteSpanGo, 0, len(rawSpans))
	for _, s := range rawSpans {
		if len(s.data) == 0 || s.off >= fileSize {
			continue
		}
		if s.off < 0 {
			trim := -s.off
			if trim >= int64(len(s.data)) {
				continue
			}
			s.data = s.data[trim:]
			s.off = 0
		}
		if s.off+int64(len(s.data)) > fileSize {
			s.data = s.data[:fileSize-s.off]
		}
		if len(s.data) > 0 {
			valid = append(valid, s)
		}
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].off != valid[j].off {
			return valid[i].off < valid[j].off
		}
		return len(valid[i].data) > len(valid[j].data)
	})
	return &sparseWindowReaderAtGo{size: fileSize, spans: valid}
}

func (sr *sparseWindowReaderAtGo) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative_offset")
	}
	if off >= sr.size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	want := len(p)
	var retErr error
	if off+int64(want) > sr.size {
		want = int(sr.size - off)
		retErr = io.EOF
	}
	dst := p[:want]
	clear(dst)
	reqEnd := off + int64(want)
	for _, sp := range sr.spans {
		spEnd := sp.off + int64(len(sp.data))
		if spEnd <= off {
			continue
		}
		if sp.off >= reqEnd {
			break
		}
		ovStart := off
		if sp.off > ovStart {
			ovStart = sp.off
		}
		ovEnd := reqEnd
		if spEnd < ovEnd {
			ovEnd = spEnd
		}
		if ovEnd > ovStart {
			copy(dst[ovStart-off:ovEnd-off], sp.data[ovStart-sp.off:ovEnd-sp.off])
		}
	}
	return want, retErr
}

type plannedBinWindowGo struct {
	start int64
	end   int64
	buf   []byte
}

func addPlannedWindowGo(list *[]plannedBinWindowGo, totalPlanned *int64, start int64, length int64, fileSize int64, maxTotal int64) {
	if start < 0 || length <= 0 || (fileSize > 0 && start >= fileSize) || *totalPlanned >= maxTotal {
		return
	}
	if fileSize > 0 && start+length > fileSize {
		length = fileSize - start
	}
	rem := maxTotal - *totalPlanned
	if length > rem {
		length = rem
	}
	if length <= 0 {
		return
	}
	end := start + length
	for i := range *list {
		w := &(*list)[i]
		if start >= w.start && end <= w.end {
			return
		}
	}
	*list = append(*list, plannedBinWindowGo{start: start, end: end})
	*totalPlanned += length
}

func planElfWindowsFromHeadGo(head []byte, fileSize int64, wins *[]plannedBinWindowGo, total *int64, maxTotal int64) {
	if len(head) < 64 {
		return
	}
	cls := head[4]
	enc := head[5]
	var bo binary.ByteOrder = binary.LittleEndian
	if enc == 2 {
		bo = binary.BigEndian
	}
	if cls == 2 && len(head) >= 64 {
		phOff := int64(bo.Uint64(head[32:40]))
		shOff := int64(bo.Uint64(head[40:48]))
		phEnt := int64(bo.Uint16(head[54:56]))
		phNum := int64(bo.Uint16(head[56:58]))
		shEnt := int64(bo.Uint16(head[58:60]))
		shNum := int64(bo.Uint16(head[60:62]))
		if shOff > 0 && shEnt >= 64 && shEnt <= 128 && shNum > 0 && shNum <= 4096 {
			addPlannedWindowGo(wins, total, shOff, shEnt*shNum, fileSize, maxTotal)
		}
		if phOff > 0 && phEnt >= 56 && phEnt <= 128 && phNum > 0 && phNum <= 256 {
			for i := int64(0); i < phNum; i++ {
				pos := phOff + i*phEnt
				if pos < 0 || pos+56 > int64(len(head)) {
					break
				}
				pType := bo.Uint32(head[pos : pos+4])
				pFlags := bo.Uint32(head[pos+4 : pos+8])
				pOffset := int64(bo.Uint64(head[pos+8 : pos+16]))
				pFilesz := int64(bo.Uint64(head[pos+32 : pos+40]))
				if pType == 1 && (pFlags&0x2) != 0 && pFilesz > 0 {
					capLen := pFilesz
					if capLen > 512*1024 {
						capLen = 512 * 1024
					}
					addPlannedWindowGo(wins, total, pOffset, capLen, fileSize, maxTotal)
				}
			}
		}
	} else if cls == 1 && len(head) >= 52 {
		phOff := int64(bo.Uint32(head[28:32]))
		shOff := int64(bo.Uint32(head[32:36]))
		phEnt := int64(bo.Uint16(head[42:44]))
		phNum := int64(bo.Uint16(head[44:46]))
		shEnt := int64(bo.Uint16(head[46:48]))
		shNum := int64(bo.Uint16(head[48:50]))
		if shOff > 0 && shEnt >= 40 && shEnt <= 128 && shNum > 0 && shNum <= 4096 {
			addPlannedWindowGo(wins, total, shOff, shEnt*shNum, fileSize, maxTotal)
		}
		if phOff > 0 && phEnt >= 32 && phEnt <= 128 && phNum > 0 && phNum <= 256 {
			for i := int64(0); i < phNum; i++ {
				pos := phOff + i*phEnt
				if pos < 0 || pos+32 > int64(len(head)) {
					break
				}
				pType := bo.Uint32(head[pos : pos+4])
				pOffset := int64(bo.Uint32(head[pos+4 : pos+8]))
				pFilesz := int64(bo.Uint32(head[pos+16 : pos+20]))
				pFlags := bo.Uint32(head[pos+24 : pos+28])
				if pType == 1 && (pFlags&0x2) != 0 && pFilesz > 0 {
					capLen := pFilesz
					if capLen > 512*1024 {
						capLen = 512 * 1024
					}
					addPlannedWindowGo(wins, total, pOffset, capLen, fileSize, maxTotal)
				}
			}
		}
	}
}

func planPeWindowsFromHeadGo(head []byte, fileSize int64, wins *[]plannedBinWindowGo, total *int64, maxTotal int64) {
	if len(head) < 64 {
		return
	}
	lfanew := int64(binary.LittleEndian.Uint32(head[0x3c:0x40]))
	if lfanew < 0 || lfanew+24 > int64(len(head)) {
		return
	}
	if string(head[lfanew:lfanew+4]) != "PE\x00\x00" {
		return
	}
	coff := head[lfanew+4 : lfanew+24]
	numSec := int(binary.LittleEndian.Uint16(coff[2:4]))
	ptrSym := int64(binary.LittleEndian.Uint32(coff[8:12]))
	numSym := int64(binary.LittleEndian.Uint32(coff[12:16]))
	optSize := int64(binary.LittleEndian.Uint16(coff[16:18]))
	if ptrSym > 0 && numSym >= 0 && numSym <= 262144 {
		symBytes := numSym*18 + 32*1024
		if symBytes > 256*1024 {
			symBytes = 256 * 1024
			addPlannedWindowGo(wins, total, ptrSym+numSym*18, 32*1024, fileSize, maxTotal)
		}
		addPlannedWindowGo(wins, total, ptrSym, symBytes, fileSize, maxTotal)
	}
	secStart := lfanew + 24 + optSize
	if numSec > 128 {
		numSec = 128
	}
	for i := 0; i < numSec; i++ {
		pos := secStart + int64(i)*40
		if pos < 0 || pos+40 > int64(len(head)) {
			break
		}
		rawName := strings.TrimRight(string(head[pos:pos+8]), "\x00")
		rawSize := int64(binary.LittleEndian.Uint32(head[pos+16 : pos+20]))
		rawPtr := int64(binary.LittleEndian.Uint32(head[pos+20 : pos+24]))
		chars := binary.LittleEndian.Uint32(head[pos+36 : pos+40])
		isWritableData := (chars & 0xC0000040) == 0xC0000040
		isTargetName := strings.HasPrefix(rawName, ".go.buil") || rawName == ".dep-v0" ||
			rawName == ".data" || rawName == ".rdata" || strings.HasPrefix(rawName, "/")
		if rawPtr > 0 && rawSize > 0 && (isWritableData || isTargetName) {
			capLen := rawSize
			if capLen > 512*1024 {
				capLen = 512 * 1024
			}
			addPlannedWindowGo(wins, total, rawPtr, capLen, fileSize, maxTotal)
		}
	}
}

func planSingleMachoWindowsGo(buf []byte, archOff int64, fileSize int64, wins *[]plannedBinWindowGo, total *int64, maxTotal int64) {
	if len(buf) < 32 {
		return
	}
	mLE := binary.LittleEndian.Uint32(buf[0:4])
	mBE := binary.BigEndian.Uint32(buf[0:4])
	var bo binary.ByteOrder = binary.LittleEndian
	is64 := false
	hdrSz := 28
	switch {
	case mLE == 0xfeedfacf:
		is64 = true
		hdrSz = 32
	case mLE == 0xfeedface:
		is64 = false
		hdrSz = 28
	case mBE == 0xfeedfacf:
		bo = binary.BigEndian
		is64 = true
		hdrSz = 32
	case mBE == 0xfeedface:
		bo = binary.BigEndian
		is64 = false
		hdrSz = 28
	default:
		return
	}
	nCmds := int(bo.Uint32(buf[16:20]))
	if nCmds > 256 {
		nCmds = 256
	}
	pos := hdrSz
	for i := 0; i < nCmds && pos+8 <= len(buf); i++ {
		cmd := bo.Uint32(buf[pos : pos+4])
		cmdSz := int(bo.Uint32(buf[pos+4 : pos+8]))
		if cmdSz < 8 || pos+cmdSz > len(buf) {
			break
		}
		if is64 && cmd == 0x19 && cmdSz >= 72 {
			fileOff := int64(bo.Uint64(buf[pos+40 : pos+48]))
			fileSz := int64(bo.Uint64(buf[pos+48 : pos+56]))
			maxProt := bo.Uint32(buf[pos+56 : pos+60])
			initProt := bo.Uint32(buf[pos+60 : pos+64])
			nSects := int(bo.Uint32(buf[pos+64 : pos+68]))
			if (initProt&3) == 3 && (maxProt&3) == 3 && fileSz > 0 {
				capLen := fileSz
				if capLen > 512*1024 {
					capLen = 512 * 1024
				}
				addPlannedWindowGo(wins, total, archOff+fileOff, capLen, fileSize, maxTotal)
			}
			sPos := pos + 72
			for s := 0; s < nSects && sPos+80 <= pos+cmdSz; s++ {
				secName := strings.TrimRight(string(buf[sPos:sPos+16]), "\x00")
				secSz := int64(bo.Uint64(buf[sPos+40 : sPos+48]))
				secOff := int64(bo.Uint32(buf[sPos+48 : sPos+52]))
				if secOff > 0 && secSz > 0 && (secName == "__go_buildinfo" || secName == "__dep-v0" || secName == ".dep-v0" || secName == "__data") {
					capLen := secSz
					if capLen > 512*1024 {
						capLen = 512 * 1024
					}
					addPlannedWindowGo(wins, total, archOff+secOff, capLen, fileSize, maxTotal)
				}
				sPos += 80
			}
		} else if !is64 && cmd == 0x1 && cmdSz >= 56 {
			fileOff := int64(bo.Uint32(buf[pos+32 : pos+36]))
			fileSz := int64(bo.Uint32(buf[pos+36 : pos+40]))
			maxProt := bo.Uint32(buf[pos+40 : pos+44])
			initProt := bo.Uint32(buf[pos+44 : pos+48])
			nSects := int(bo.Uint32(buf[pos+48 : pos+52]))
			if (initProt&3) == 3 && (maxProt&3) == 3 && fileSz > 0 {
				capLen := fileSz
				if capLen > 512*1024 {
					capLen = 512 * 1024
				}
				addPlannedWindowGo(wins, total, archOff+fileOff, capLen, fileSize, maxTotal)
			}
			sPos := pos + 56
			for s := 0; s < nSects && sPos+68 <= pos+cmdSz; s++ {
				secName := strings.TrimRight(string(buf[sPos:sPos+16]), "\x00")
				secSz := int64(bo.Uint32(buf[sPos+36 : sPos+40]))
				secOff := int64(bo.Uint32(buf[sPos+40 : sPos+44]))
				if secOff > 0 && secSz > 0 && (secName == "__go_buildinfo" || secName == "__dep-v0" || secName == ".dep-v0" || secName == "__data") {
					capLen := secSz
					if capLen > 512*1024 {
						capLen = 512 * 1024
					}
					addPlannedWindowGo(wins, total, archOff+secOff, capLen, fileSize, maxTotal)
				}
				sPos += 68
			}
		}
		pos += cmdSz
	}
}

func planBinaryCaptureWindowsGo(head []byte, binKind string, fileSize int64) ([]plannedBinWindowGo, []int64) {
	const maxPlannedTotal = int64(2560 * 1024)
	var wins []plannedBinWindowGo
	var total int64
	var fatArchOffs []int64
	switch binKind {
	case "elf":
		planElfWindowsFromHeadGo(head, fileSize, &wins, &total, maxPlannedTotal)
	case "pe":
		planPeWindowsFromHeadGo(head, fileSize, &wins, &total, maxPlannedTotal)
	case "macho":
		planSingleMachoWindowsGo(head, 0, fileSize, &wins, &total, maxPlannedTotal)
	case "macho_fat":
		if len(head) >= 8 {
			nFat := int(binary.BigEndian.Uint32(head[4:8]))
			if nFat > 16 {
				nFat = 16
			}
			if head[3] == 0xbe {
				for i := 0; i < nFat && 8+(i+1)*20 <= len(head); i++ {
					entry := head[8+i*20 : 8+(i+1)*20]
					archOff := int64(binary.BigEndian.Uint32(entry[8:12]))
					if archOff >= 0 && archOff+64 <= int64(len(head)) {
						planSingleMachoWindowsGo(head[archOff:], archOff, fileSize, &wins, &total, maxPlannedTotal)
					} else if archOff > 0 {
						fatArchOffs = append(fatArchOffs, archOff)
						addPlannedWindowGo(&wins, &total, archOff, 128*1024, fileSize, maxPlannedTotal)
					}
				}
			} else if head[3] == 0xbf {
				for i := 0; i < nFat && 8+(i+1)*32 <= len(head); i++ {
					entry := head[8+i*32 : 8+(i+1)*32]
					archOff := int64(binary.BigEndian.Uint64(entry[8:16]))
					if archOff >= 0 && archOff+64 <= int64(len(head)) {
						planSingleMachoWindowsGo(head[archOff:], archOff, fileSize, &wins, &total, maxPlannedTotal)
					} else if archOff > 0 {
						fatArchOffs = append(fatArchOffs, archOff)
						addPlannedWindowGo(&wins, &total, archOff, 128*1024, fileSize, maxPlannedTotal)
					}
				}
			}
		}
	}
	return wins, fatArchOffs
}

func extractRustDepV0AnyMachoGo(r io.ReaderAt, binKind string) []byte {
	if binKind == "macho_fat" {
		ff, err := macho.NewFatFile(r)
		if err != nil || len(ff.Arches) == 0 {
			return nil
		}
		defer ff.Close()
		const maxSecBytes = 2 * 1024 * 1024
		for _, arch := range ff.Arches {
			if arch.File == nil {
				continue
			}
			for _, s := range arch.Sections {
				if s != nil && (s.Name == ".dep-v0" || s.Name == "__dep-v0") && s.Size > 0 && s.Size <= maxSecBytes {
					if b, rErr := io.ReadAll(io.LimitReader(s.Open(), maxSecBytes)); rErr == nil && len(b) > 0 {
						return b
					}
				}
			}
		}
		return nil
	}
	return extractRustDepV0FromReaderAtGo(r, binKind)
}

func parseInlineGoBuildInfoFallbackGo(blob []byte, artifactPath string) []CatalogedDependencyGo {
	idx := bytes.Index(blob, goBuildInfoMagicBytesGo)
	if idx < 0 || idx+32 > len(blob) {
		return nil
	}
	hdr := blob[idx:]
	flags := hdr[15]
	if (flags & 0x02) == 0 {
		return nil
	}
	pos := 32
	vLen, n1 := binary.Uvarint(hdr[pos:])
	if n1 <= 0 || vLen > 256 || uint64(pos+n1)+vLen > uint64(len(hdr)) {
		return nil
	}
	pos += n1
	vers := string(hdr[pos : pos+int(vLen)])
	pos += int(vLen)
	mLen, n2 := binary.Uvarint(hdr[pos:])
	var modStr string
	if n2 > 0 && mLen <= 2*1024*1024 && uint64(pos+n2)+mLen <= uint64(len(hdr)) {
		pos += n2
		rawMod := hdr[pos : pos+int(mLen)]
		if len(rawMod) >= 33 && rawMod[len(rawMod)-17] == '\n' {
			modStr = string(rawMod[16 : len(rawMod)-16])
		} else {
			modStr = string(rawMod)
		}
	}
	return buildGoDepsFromVerAndModTextGo(vers, modStr, artifactPath)
}

func parseSentinelGoModFallbackGo(blob []byte, goVerHint string, artifactPath string) []CatalogedDependencyGo {
	sIdx := bytes.Index(blob, goModInfoStartSentinelGo)
	if sIdx < 0 {
		return nil
	}
	after := blob[sIdx+len(goModInfoStartSentinelGo):]
	eIdx := bytes.Index(after, goModInfoEndSentinelGo)
	if eIdx <= 0 || eIdx > 2*1024*1024 {
		return nil
	}
	modStr := string(after[:eIdx])
	return buildGoDepsFromVerAndModTextGo(goVerHint, modStr, artifactPath)
}

func buildGoDepsFromVerAndModTextGo(vers string, modStr string, artifactPath string) []CatalogedDependencyGo {
	var out []CatalogedDependencyGo
	goVer := strings.TrimPrefix(strings.TrimSpace(vers), "go")
	if sp := strings.IndexAny(goVer, " \t\r\n"); sp > 0 {
		goVer = goVer[:sp]
	}
	if cleanStd := normalizeArtifactVerGo(goVer); cleanStd != "" && !strings.Contains(strings.ToLower(goVer), "devel") {
		out = append(out, CatalogedDependencyGo{
			Ecosystem:    "Go",
			Package:      "stdlib",
			Version:      cleanStd,
			Purl:         buildArtifactPurlGo("Go", "stdlib", cleanStd),
			ArtifactPath: artifactPath,
			ArtifactKind: "go_binary",
			QoD:          95,
		})
	}
	if strings.TrimSpace(modStr) != "" {
		if bi, err := rdebug.ParseBuildInfo(modStr); err == nil && bi != nil {
			for _, dep := range bi.Deps {
				if dep == nil {
					continue
				}
				modPath := strings.TrimSpace(dep.Path)
				modVer := strings.TrimSpace(dep.Version)
				if dep.Replace != nil {
					repVer := strings.TrimSpace(dep.Replace.Version)
					if repVer == "" || repVer == "(devel)" {
						continue
					}
					if repPath := strings.TrimSpace(dep.Replace.Path); repPath != "" {
						modPath = repPath
					}
					modVer = repVer
				}
				cleanV := normalizeArtifactVerGo(modVer)
				if modPath != "" && cleanV != "" {
					out = append(out, CatalogedDependencyGo{
						Ecosystem:    "Go",
						Package:      modPath,
						Version:      cleanV,
						Purl:         buildArtifactPurlGo("Go", modPath, cleanV),
						ArtifactPath: artifactPath,
						ArtifactKind: "go_binary",
						QoD:          95,
					})
				}
			}
		}
	}
	return out
}

func scanRustZlibCandidatesInWindowGo(
	buf []byte,
	baseOff int64,
	probeBudget *int,
	reusableZr *io.ReadCloser,
	onMatch func(absOff int64),
) {
	if *probeBudget <= 0 || len(buf) < 24 {
		return
	}
	var peek [64]byte
	limit := len(buf) - 18
	for i := 0; i < limit && *probeBudget > 0; i++ {
		if buf[i] != 0x78 {
			continue
		}
		b1 := buf[i+1]
		if b1 != 0x01 && b1 != 0x5e && b1 != 0x9c && b1 != 0xda {
			continue
		}
		if (buf[i+2] & 0x06) == 0x06 {
			continue
		}
		*probeBudget--
		end := i + 160
		if end > len(buf) {
			end = len(buf)
		}
		br := bytes.NewReader(buf[i:end])
		var zr io.ReadCloser
		var zErr error
		if *reusableZr == nil {
			zr, zErr = zlib.NewReader(br)
			if zErr != nil {
				continue
			}
			*reusableZr = zr
		} else if resetter, ok := (*reusableZr).(zlib.Resetter); ok {
			if rErr := resetter.Reset(br, nil); rErr != nil {
				continue
			}
			zr = *reusableZr
		} else {
			continue
		}
		n, _ := io.ReadFull(zr, peek[:])
		if n >= 12 && peek[0] == '{' && bytes.Contains(peek[:n], []byte(`"packages"`)) {
			onMatch(baseOff + int64(i))
			i += 32
		}
	}
}

// streamExtractCompiledBinaryDepsGo extracts Go debug/buildinfo and Rust .dep-v0 dependencies directly from a stream in <4MB transient RAM.
func streamExtractCompiledBinaryDepsGo(r io.Reader, hdrSize int64, artifactPath string) []CatalogedDependencyGo {
	if hdrSize < 64 || hdrSize > maxStreamCompiledBinaryBytesGo {
		return nil
	}
	if hdrSize <= 2*1024*1024 {
		raw, err := io.ReadAll(io.LimitReader(r, hdrSize))
		if err != nil || len(raw) < 64 {
			return nil
		}
		binKind := detectExecutableMagicKindGo(raw)
		if binKind == "" {
			return nil
		}
		br := bytes.NewReader(raw)
		var out []CatalogedDependencyGo
		goDeps := catalogGoBuildInfoReaderAtGo(br, artifactPath)
		if len(goDeps) == 0 {
			goDeps = parseInlineGoBuildInfoFallbackGo(raw, artifactPath)
		}
		out = append(out, goDeps...)
		if depSec := extractRustDepV0AnyMachoGo(br, binKind); len(depSec) > 0 {
			out = append(out, parseRustAuditableZlibGo(depSec, artifactPath)...)
		} else {
			budget := 512
			var zr io.ReadCloser
			scanRustZlibCandidatesInWindowGo(raw, 0, &budget, &zr, func(absOff int64) {
				if absOff >= 0 && absOff < int64(len(raw)) {
					end := absOff + 512*1024
					if end > int64(len(raw)) {
						end = int64(len(raw))
					}
					out = append(out, parseRustAuditableZlibGo(raw[absOff:end], artifactPath)...)
				}
			})
			if zr != nil {
				_ = zr.Close()
			}
		}
		return out
	}

	const headCap = 512 * 1024
	headBuf := make([]byte, headCap)
	hRead, hErr := io.ReadFull(io.LimitReader(r, hdrSize), headBuf)
	if hErr != nil && !errors.Is(hErr, io.EOF) && !errors.Is(hErr, io.ErrUnexpectedEOF) {
		return nil
	}
	headBuf = headBuf[:hRead]
	binKind := detectExecutableMagicKindGo(headBuf)
	if binKind == "" {
		return nil
	}

	wins, fatArchOffs := planBinaryCaptureWindowsGo(headBuf, binKind, hdrSize)
	const maxDynWindows = 12
	dynCount := 0
	openDynWindow := func(startOff int64, length int64) {
		if dynCount >= maxDynWindows {
			return
		}
		if startOff < 0 {
			startOff = 0
		}
		endOff := startOff + length
		if endOff > hdrSize {
			endOff = hdrSize
		}
		if endOff <= startOff {
			return
		}
		for i := range wins {
			if startOff >= wins[i].start && endOff <= wins[i].end {
				return
			}
		}
		nw := plannedBinWindowGo{start: startOff, end: endOff}
		if startOff < int64(len(headBuf)) {
			nw.buf = make([]byte, endOff-startOff)
			ovE := int64(len(headBuf))
			if endOff < ovE {
				ovE = endOff
			}
			copy(nw.buf[:ovE-startOff], headBuf[startOff:ovE])
		}
		wins = append(wins, nw)
		dynCount++
	}

	var rustDirectHits []int64
	zlibBudget := 4096
	var reusableZr io.ReadCloser
	defer func() {
		if reusableZr != nil {
			_ = reusableZr.Close()
		}
	}()

	if idx := bytes.Index(headBuf, goBuildInfoMagicBytesGo); idx >= 0 {
		openDynWindow(int64(idx)-16, 512*1024)
	}
	if sIdx := bytes.Index(headBuf, goModInfoStartSentinelGo); sIdx >= 0 {
		openDynWindow(int64(sIdx)-128, 256*1024)
	}
	scanRustZlibCandidatesInWindowGo(headBuf, 0, &zlibBudget, &reusableZr, func(absOff int64) {
		rustDirectHits = append(rustDirectHits, absOff)
		openDynWindow(absOff, 512*1024)
	})

	for i := range wins {
		ovS := int64(0)
		if wins[i].start > ovS {
			ovS = wins[i].start
		}
		ovE := int64(len(headBuf))
		if wins[i].end < ovE {
			ovE = wins[i].end
		}
		if ovE > ovS {
			if wins[i].buf == nil {
				wins[i].buf = make([]byte, wins[i].end-wins[i].start)
			}
			copy(wins[i].buf[ovS-wins[i].start:ovE-wins[i].start], headBuf[ovS:ovE])
		}
	}

	const tailCap = 1024 * 1024
	tailRing := make([]byte, tailCap)
	tailTotal := int64(0)
	appendTail := func(chunk []byte) {
		if len(chunk) == 0 {
			return
		}
		if len(chunk) >= tailCap {
			copy(tailRing, chunk[len(chunk)-tailCap:])
			tailTotal += int64(len(chunk))
			return
		}
		pos := int(tailTotal % tailCap)
		first := tailCap - pos
		if first >= len(chunk) {
			copy(tailRing[pos:pos+len(chunk)], chunk)
		} else {
			copy(tailRing[pos:], chunk[:first])
			copy(tailRing[:len(chunk)-first], chunk[first:])
		}
		tailTotal += int64(len(chunk))
	}
	appendTail(headBuf)

	const carrySize = 192
	var carry [carrySize]byte
	carryLen := 0
	if len(headBuf) >= carrySize {
		copy(carry[:], headBuf[len(headBuf)-carrySize:])
		carryLen = carrySize
	} else {
		copy(carry[:], headBuf)
		carryLen = len(headBuf)
	}

	curOff := int64(len(headBuf))
	rem := hdrSize - curOff
	chunkBuf := make([]byte, 64*1024)
	comboBuf := make([]byte, carrySize+64*1024)
	fatArchPlanned := make(map[int64]bool, len(fatArchOffs))
	fatArchWanted := make(map[int64]bool, len(fatArchOffs))
	for _, ao := range fatArchOffs {
		fatArchWanted[ao] = true
	}

	for rem > 0 {
		toRead := int64(len(chunkBuf))
		if rem < toRead {
			toRead = rem
		}
		n, rErr := r.Read(chunkBuf[:toRead])
		if n > 0 {
			chunk := chunkBuf[:n]
			cStart := curOff
			cEnd := curOff + int64(n)

			copy(comboBuf[:carryLen], carry[:carryLen])
			copy(comboBuf[carryLen:carryLen+n], chunk)
			combo := comboBuf[:carryLen+n]
			comboBase := cStart - int64(carryLen)

			if idx := bytes.Index(combo, goBuildInfoMagicBytesGo); idx >= 0 {
				openDynWindow(comboBase+int64(idx)-16, 512*1024)
			}
			if sIdx := bytes.Index(combo, goModInfoStartSentinelGo); sIdx >= 0 {
				openDynWindow(comboBase+int64(sIdx)-128, 256*1024)
			}
			scanRustZlibCandidatesInWindowGo(combo, comboBase, &zlibBudget, &reusableZr, func(absOff int64) {
				rustDirectHits = append(rustDirectHits, absOff)
				openDynWindow(absOff, 512*1024)
			})

			for idxW := 0; idxW < len(wins); idxW++ {
				if wins[idxW].end <= comboBase || wins[idxW].start >= cEnd {
					continue
				}
				if wins[idxW].buf == nil {
					wins[idxW].buf = make([]byte, wins[idxW].end-wins[idxW].start)
				}
				ovS := comboBase
				if wins[idxW].start > ovS {
					ovS = wins[idxW].start
				}
				ovE := cEnd
				if wins[idxW].end < ovE {
					ovE = wins[idxW].end
				}
				if ovE > ovS {
					copy(wins[idxW].buf[ovS-wins[idxW].start:ovE-wins[idxW].start], combo[ovS-comboBase:ovE-comboBase])
				}
				wStart := wins[idxW].start
				if fatArchWanted[wStart] && !fatArchPlanned[wStart] && cEnd >= wins[idxW].end {
					fatArchPlanned[wStart] = true
					var subTotal int64
					planSingleMachoWindowsGo(wins[idxW].buf, wStart, hdrSize, &wins, &subTotal, 1024*1024)
				}
			}

			appendTail(chunk)
			if len(combo) >= carrySize {
				copy(carry[:], combo[len(combo)-carrySize:])
				carryLen = carrySize
			} else {
				copy(carry[:], combo)
				carryLen = len(combo)
			}
			curOff = cEnd
			rem -= int64(n)
		}
		if rErr != nil {
			break
		}
	}

	rawSpans := make([]sparseByteSpanGo, 0, len(wins)+2)
	rawSpans = append(rawSpans, sparseByteSpanGo{off: 0, data: headBuf})
	for i := range wins {
		if len(wins[i].buf) > 0 {
			rawSpans = append(rawSpans, sparseByteSpanGo{off: wins[i].start, data: wins[i].buf})
		}
	}
	if tailTotal > 0 {
		var tailLinear []byte
		var tailOff int64
		if tailTotal <= tailCap {
			tailLinear = tailRing[:tailTotal]
			tailOff = curOff - tailTotal
		} else {
			tailLinear = make([]byte, tailCap)
			pos := int(tailTotal % tailCap)
			copy(tailLinear, tailRing[pos:])
			copy(tailLinear[tailCap-pos:], tailRing[:pos])
			tailOff = curOff - tailCap
		}
		rawSpans = append(rawSpans, sparseByteSpanGo{off: tailOff, data: tailLinear})
	}

	sparse := newSparseWindowReaderAtGo(curOff, rawSpans)
	var out []CatalogedDependencyGo
	goDeps := catalogGoBuildInfoReaderAtGo(sparse, artifactPath)
	if len(goDeps) == 0 {
		for _, sp := range sparse.spans {
			if deps := parseInlineGoBuildInfoFallbackGo(sp.data, artifactPath); len(deps) > 0 {
				goDeps = deps
				break
			}
		}
	}
	if len(goDeps) == 0 {
		for _, sp := range sparse.spans {
			if deps := parseSentinelGoModFallbackGo(sp.data, "", artifactPath); len(deps) > 0 {
				goDeps = deps
				break
			}
		}
	}
	out = append(out, goDeps...)

	if depSec := extractRustDepV0AnyMachoGo(sparse, binKind); len(depSec) > 0 {
		out = append(out, parseRustAuditableZlibGo(depSec, artifactPath)...)
	}
	for _, hitOff := range rustDirectHits {
		sliceBuf := make([]byte, 512*1024)
		n, _ := sparse.ReadAt(sliceBuf, hitOff)
		if n > 16 {
			out = append(out, parseRustAuditableZlibGo(sliceBuf[:n], artifactPath)...)
		}
	}
	return out
}

func unfoldJarManifestLinesGo(b []byte) []string {
	norm := strings.ReplaceAll(string(b), "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	rawLines := strings.Split(norm, "\n")
	out := make([]string, 0, len(rawLines))
	for _, ln := range rawLines {
		if strings.HasPrefix(ln, " ") && len(out) > 0 {
			out[len(out)-1] += ln[1:]
		} else {
			out = append(out, ln)
		}
	}
	return out
}

func parseJarManifestBytesGo(b []byte, artifactPath string) *CatalogedDependencyGo {
	var mfTitle, mfSymName, mfVendorID, mfAutoMod, mfVer string
	for _, ln := range unfoldJarManifestLinesGo(b) {
		lt := strings.TrimSpace(ln)
		if lt == "" {
			continue
		}
		kv := strings.SplitN(lt, ":", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		switch k {
		case "bundle-symbolicname":
			if semi := strings.IndexByte(v, ';'); semi > 0 {
				v = strings.TrimSpace(v[:semi])
			}
			mfSymName = v
		case "automatic-module-name":
			mfAutoMod = v
		case "implementation-vendor-id":
			mfVendorID = v
		case "implementation-title":
			mfTitle = v
		case "bundle-version", "implementation-version":
			if mfVer == "" {
				mfVer = v
			}
		}
	}
	cleanV := normalizeArtifactVerGo(mfVer)
	if cleanV == "" {
		return nil
	}
	pkgCand := ""
	if mfVendorID != "" && mfTitle != "" && !strings.ContainsAny(mfVendorID, " \t") && !strings.ContainsAny(mfTitle, " \t") {
		pkgCand = mfVendorID + ":" + mfTitle
	} else if mfSymName != "" && !strings.ContainsAny(mfSymName, " \t") {
		pkgCand = mfSymName
	} else if mfAutoMod != "" && strings.Contains(mfAutoMod, ".") && !strings.ContainsAny(mfAutoMod, " \t") {
		pkgCand = mfAutoMod
	} else if strings.Contains(mfTitle, ".") && !strings.ContainsAny(mfTitle, " \t") {
		pkgCand = mfTitle
	}
	if pkgCand == "" {
		return nil
	}
	if !strings.Contains(pkgCand, ":") && strings.Contains(pkgCand, ".") {
		lastDot := strings.LastIndexByte(pkgCand, '.')
		pkgCand = pkgCand[:lastDot] + ":" + pkgCand[lastDot+1:]
	}
	if !strings.Contains(pkgCand, ":") {
		return nil
	}
	return &CatalogedDependencyGo{
		Ecosystem:    "Maven",
		Package:      pkgCand,
		Version:      cleanV,
		Purl:         buildArtifactPurlGo("Maven", pkgCand, cleanV),
		ArtifactPath: artifactPath,
		ArtifactKind: "jar_manifest",
		QoD:          90,
	}
}

type countingByteReaderGo struct {
	br    *bufio.Reader
	limit int64
	n     int64
}

func (c *countingByteReaderGo) Read(p []byte) (int, error) {
	if c.n >= c.limit {
		return 0, io.EOF
	}
	rem := c.limit - c.n
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	k, err := c.br.Read(p)
	c.n += int64(k)
	return k, err
}

func (c *countingByteReaderGo) ReadByte() (byte, error) {
	if c.n >= c.limit {
		return 0, io.EOF
	}
	b, err := c.br.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

type countingWriterReaderGo struct {
	r io.Reader
	n int64
}

func (c *countingWriterReaderGo) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += int64(k)
	return k, err
}

func parseZip64LfhExtraGo(extra []byte, comp32 uint32, uncomp32 uint32) (uint64, uint64, bool) {
	comp := uint64(comp32)
	uncomp := uint64(uncomp32)
	hasZ64 := false
	pos := 0
	for pos+4 <= len(extra) {
		tag := binary.LittleEndian.Uint16(extra[pos : pos+2])
		sz := int(binary.LittleEndian.Uint16(extra[pos+2 : pos+4]))
		pos += 4
		if pos+sz > len(extra) {
			break
		}
		if tag == 0x0001 {
			hasZ64 = true
			field := extra[pos : pos+sz]
			fOff := 0
			if uncomp32 == 0xffffffff && fOff+8 <= len(field) {
				uncomp = binary.LittleEndian.Uint64(field[fOff : fOff+8])
				fOff += 8
			}
			if comp32 == 0xffffffff && fOff+8 <= len(field) {
				comp = binary.LittleEndian.Uint64(field[fOff : fOff+8])
			}
			break
		}
		pos += sz
	}
	return comp, uncomp, hasZ64
}

func consumeZipDataDescriptorGo(br *bufio.Reader, hasZip64 bool, verNeeded uint16, compRead uint64, uncompRead uint64) error {
	peekSig, err := br.Peek(4)
	if err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(peekSig) == 0x08074b50 {
		if _, dErr := br.Discard(4); dErr != nil {
			return dErr
		}
	}
	if hasZip64 {
		_, dErr := br.Discard(20)
		return dErr
	}
	if pk22, pErr := br.Peek(22); pErr == nil {
		next32IsPk := pk22[12] == 'P' && pk22[13] == 'K'
		c64 := binary.LittleEndian.Uint64(pk22[4:12])
		u64 := binary.LittleEndian.Uint64(pk22[12:20])
		next64IsPk := pk22[20] == 'P' && pk22[21] == 'K'
		if c64 == compRead && u64 == uncompRead {
			if (!next32IsPk && next64IsPk) || (verNeeded >= 45 && next64IsPk) {
				_, dErr := br.Discard(20)
				return dErr
			}
		}
	} else if verNeeded >= 45 {
		if pk20, pErr2 := br.Peek(20); pErr2 == nil {
			c64 := binary.LittleEndian.Uint64(pk20[4:12])
			u64 := binary.LittleEndian.Uint64(pk20[12:20])
			if c64 == compRead && u64 == uncompRead {
				_, dErr := br.Discard(20)
				return dErr
			}
		}
	}
	_, dErr := br.Discard(12)
	return dErr
}

func scanBit3StoreUnknownLenGo(
	br *bufio.Reader,
	hasZip64 bool,
	verNeeded uint16,
	maxScanBytes int64,
	keepCap int64,
) ([]byte, int64, error) {
	crcH := crc32.NewIEEE()
	var kept []byte
	var n int64
	for n <= maxScanBytes {
		curCrc := crcH.Sum32()
		if pk, _ := br.Peek(26); len(pk) >= 14 {
			sig := binary.LittleEndian.Uint32(pk[0:4])
			if sig == 0x08074b50 && len(pk) >= 18 && binary.LittleEndian.Uint32(pk[4:8]) == curCrc {
				if len(pk) >= 26 && (hasZip64 || verNeeded >= 45 || !(pk[16] == 'P' && pk[17] == 'K')) {
					c64 := binary.LittleEndian.Uint64(pk[8:16])
					u64 := binary.LittleEndian.Uint64(pk[16:24])
					if c64 == uint64(n) && u64 == uint64(n) && pk[24] == 'P' && pk[25] == 'K' {
						_, dErr := br.Discard(24)
						return kept, n, dErr
					}
				}
				c32 := uint64(binary.LittleEndian.Uint32(pk[8:12]))
				u32 := uint64(binary.LittleEndian.Uint32(pk[12:16]))
				if !hasZip64 && c32 == uint64(n) && u32 == uint64(n) && pk[16] == 'P' && pk[17] == 'K' {
					_, dErr := br.Discard(16)
					return kept, n, dErr
				}
			} else if sig == curCrc {
				if len(pk) >= 22 && (hasZip64 || verNeeded >= 45 || !(pk[12] == 'P' && pk[13] == 'K')) {
					c64 := binary.LittleEndian.Uint64(pk[4:12])
					u64 := binary.LittleEndian.Uint64(pk[12:20])
					if c64 == uint64(n) && u64 == uint64(n) && pk[20] == 'P' && pk[21] == 'K' {
						_, dErr := br.Discard(20)
						return kept, n, dErr
					}
				}
				c32 := uint64(binary.LittleEndian.Uint32(pk[4:8]))
				u32 := uint64(binary.LittleEndian.Uint32(pk[8:12]))
				if !hasZip64 && c32 == uint64(n) && u32 == uint64(n) && pk[12] == 'P' && pk[13] == 'K' {
					_, dErr := br.Discard(12)
					return kept, n, dErr
				}
			}
		}
		if n == maxScanBytes {
			break
		}
		b, bErr := br.ReadByte()
		if bErr != nil {
			return nil, n, bErr
		}
		_, _ = crcH.Write([]byte{b})
		if keepCap > 0 && int64(len(kept)) < keepCap {
			kept = append(kept, b)
		}
		n++
	}
	return nil, n, errors.New("bit3_store_descriptor_not_found")
}

func seekFirstPkLfhSignatureGo(br *bufio.Reader, maxLauncherBytes int) bool {
	scanned := 0
	for scanned <= maxLauncherBytes {
		pk, err := br.Peek(4)
		if err != nil || len(pk) < 4 {
			return false
		}
		if pk[0] == 'P' && pk[1] == 'K' && (pk[2] == 0x03 || pk[2] == 0x01 || pk[2] == 0x05) {
			return true
		}
		if _, dErr := br.Discard(1); dErr != nil {
			return false
		}
		scanned++
	}
	return false
}

func isNestedJavaLibEntryGo(norm string) bool {
	low := strings.ToLower(norm)
	if !strings.HasSuffix(low, ".jar") {
		return false
	}
	return strings.HasPrefix(norm, "BOOT-INF/lib/") ||
		strings.HasPrefix(norm, "WEB-INF/lib/") ||
		strings.HasPrefix(norm, "WEB-INF/lib-provided/") ||
		strings.HasPrefix(norm, "APP-INF/lib/") ||
		(strings.HasPrefix(norm, "lib/") && strings.Count(norm, "/") == 1)
}

// streamExtractJavaArchiveDepsGo streams PKZIP Local File Headers & nested BOOT-INF/WEB-INF/*.jar entries with 0 disk and <2MB RAM.
func streamExtractJavaArchiveDepsGo(
	r io.Reader,
	maxArchiveBytes int64,
	artifactPath string,
	allowNested bool,
) []CatalogedDependencyGo {
	if maxArchiveBytes <= 0 {
		maxArchiveBytes = maxStreamJavaArchiveBytesGo
	}
	decompBudget := int64(512 * 1024 * 1024)
	return streamExtractJavaArchiveWithBudgetGo(io.LimitReader(r, maxArchiveBytes), maxArchiveBytes, artifactPath, allowNested, &decompBudget)
}

func streamExtractJavaArchiveWithBudgetGo(
	r io.Reader,
	maxCompBytes int64,
	artifactPath string,
	allowNested bool,
	decompBudget *int64,
) []CatalogedDependencyGo {
	br := bufio.NewReaderSize(r, 16*1024)
	maxLauncher := 0
	if allowNested {
		maxLauncher = 64 * 1024
	}
	if !seekFirstPkLfhSignatureGo(br, maxLauncher) {
		return nil
	}

	var out []CatalogedDependencyGo
	var classSymbols []string
	var manifestDep *CatalogedDependencyGo
	pomCount := 0
	nestedCount := 0
	var hdrBuf [30]byte

	for entries := 0; entries < 65536 && *decompBudget > 0; entries++ {
		sigPeek, pErr := br.Peek(4)
		if pErr != nil || len(sigPeek) < 4 {
			break
		}
		sig := binary.LittleEndian.Uint32(sigPeek)
		if sig == 0x02014b50 || sig == 0x06054b50 || sig == 0x06064b50 || sig == 0x07064b50 {
			break
		}
		if sig != 0x04034b50 {
			break
		}
		if _, rErr := io.ReadFull(br, hdrBuf[:]); rErr != nil {
			break
		}
		verNeeded := binary.LittleEndian.Uint16(hdrBuf[4:6])
		flags := binary.LittleEndian.Uint16(hdrBuf[6:8])
		method := binary.LittleEndian.Uint16(hdrBuf[8:10])
		comp32 := binary.LittleEndian.Uint32(hdrBuf[18:22])
		uncomp32 := binary.LittleEndian.Uint32(hdrBuf[22:26])
		nameLen := int(binary.LittleEndian.Uint16(hdrBuf[26:28]))
		extraLen := int(binary.LittleEndian.Uint16(hdrBuf[28:30]))

		nameBytes := make([]byte, nameLen)
		if nameLen > 0 {
			if _, nErr := io.ReadFull(br, nameBytes); nErr != nil {
				break
			}
		}
		var extraBytes []byte
		if extraLen > 0 {
			extraBytes = make([]byte, extraLen)
			if _, eErr := io.ReadFull(br, extraBytes); eErr != nil {
				break
			}
		}
		if (flags & 0x01) != 0 {
			break
		}
		compSize, _, hasZip64 := parseZip64LfhExtraGo(extraBytes, comp32, uncomp32)
		hasDataDesc := (flags & 0x08) != 0
		norm := strings.TrimLeft(strings.ReplaceAll(string(nameBytes), "\\", "/"), "/")

		if strings.HasSuffix(norm, ".class") && !strings.Contains(norm, "$") && len(classSymbols) < 64 {
			clsPath := strings.TrimPrefix(norm, "BOOT-INF/classes/")
			clsPath = strings.TrimPrefix(clsPath, "WEB-INF/classes/")
			clsPath = strings.TrimSuffix(clsPath, ".class")
			if clsPath != "" && !strings.HasPrefix(clsPath, "META-INF/") {
				classSymbols = append(classSymbols, strings.ReplaceAll(clsPath, "/", "."))
			}
		}

		isManifest := norm == "META-INF/MANIFEST.MF"
		isPomProps := strings.HasPrefix(norm, "META-INF/maven/") &&
			strings.HasSuffix(norm, "/pom.properties") &&
			strings.Count(norm, "/") >= 4 &&
			pomCount < 1024
		isNestedJar := allowNested && nestedCount < 512 && isNestedJavaLibEntryGo(norm)
		wantInspect := isManifest || isPomProps || isNestedJar

		processPayload := func(payload io.Reader, chargeBudget bool) {
			if isManifest {
				if b, mErr := io.ReadAll(io.LimitReader(payload, 65536)); mErr == nil && len(b) > 0 {
					if chargeBudget {
						*decompBudget -= int64(len(b))
					}
					manifestDep = parseJarManifestBytesGo(b, artifactPath)
				}
			} else if isPomProps {
				pomCount++
				if b, mErr := io.ReadAll(io.LimitReader(payload, 65536)); mErr == nil && len(b) > 0 {
					if chargeBudget {
						*decompBudget -= int64(len(b))
					}
					if dep := parseMavenPomPropertiesBytesGo(b, artifactPath); dep != nil {
						out = append(out, *dep)
					}
				}
			} else if isNestedJar {
				nestedCount++
				nestedCap := int64(128 * 1024 * 1024)
				if *decompBudget < nestedCap {
					nestedCap = *decompBudget
				}
				if nestedCap > 0 {
					var innerBudget int64 = *decompBudget
					bPtr := decompBudget
					if !chargeBudget {
						bPtr = &innerBudget
					}
					cntR := &countingWriterReaderGo{r: io.LimitReader(payload, nestedCap)}
					innerDeps := streamExtractJavaArchiveWithBudgetGo(cntR, nestedCap, artifactPath, false, bPtr)
					if chargeBudget {
						*decompBudget -= cntR.n
					}
					out = append(out, innerDeps...)
				}
			}
		}

		if !hasDataDesc {
			if compSize > uint64(maxCompBytes) {
				break
			}
			rawEntry := io.LimitReader(br, int64(compSize))
			if !wantInspect {
				if _, sErr := io.Copy(io.Discard, rawEntry); sErr != nil {
					break
				}
				continue
			}
			switch method {
			case 0:
				processPayload(rawEntry, true)
			case 8:
				fr := flate.NewReader(rawEntry)
				processPayload(fr, true)
				_ = fr.Close()
			}
			if _, sErr := io.Copy(io.Discard, rawEntry); sErr != nil {
				break
			}
			continue
		}

		// Bit-3 streaming entry (Data Descriptor trails compressed data)
		if method == 8 {
			budgetSnap := *decompBudget
			if budgetSnap <= 0 {
				break
			}
			cbr := &countingByteReaderGo{br: br, limit: maxCompBytes}
			fr := flate.NewReader(cbr)
			uncompCnt := &countingWriterReaderGo{r: io.LimitReader(fr, budgetSnap+1)}
			if wantInspect {
				processPayload(uncompCnt, false)
			}
			_, drainErr := io.Copy(io.Discard, uncompCnt)
			_ = fr.Close()
			*decompBudget -= uncompCnt.n
			if drainErr != nil || uncompCnt.n > budgetSnap {
				break
			}
			if dErr := consumeZipDataDescriptorGo(br, hasZip64, verNeeded, uint64(cbr.n), uint64(uncompCnt.n)); dErr != nil {
				break
			}
		} else if method == 0 && compSize > 0 && compSize <= uint64(maxCompBytes) {
			rawEntry := io.LimitReader(br, int64(compSize))
			if wantInspect {
				processPayload(rawEntry, true)
			}
			if _, sErr := io.Copy(io.Discard, rawEntry); sErr != nil {
				break
			}
			if dErr := consumeZipDataDescriptorGo(br, hasZip64, verNeeded, compSize, compSize); dErr != nil {
				break
			}
		} else if method == 0 && compSize == 0 {
			if strings.HasSuffix(norm, "/") {
				if dErr := consumeZipDataDescriptorGo(br, hasZip64, verNeeded, 0, 0); dErr != nil {
					break
				}
				continue
			}
			scanCap := maxCompBytes
			if *decompBudget < scanCap {
				scanCap = *decompBudget
			}
			if scanCap > 64*1024*1024 {
				scanCap = 64 * 1024 * 1024
			}
			keepCap := int64(0)
			if isManifest || isPomProps {
				keepCap = 65536
			} else if isNestedJar {
				keepCap = 16 * 1024 * 1024
				if scanCap < keepCap {
					keepCap = scanCap
				}
			}
			keptBytes, nRead, sErr := scanBit3StoreUnknownLenGo(br, hasZip64, verNeeded, scanCap, keepCap)
			*decompBudget -= nRead
			if sErr != nil {
				break
			}
			if wantInspect && len(keptBytes) > 0 && int64(len(keptBytes)) == nRead {
				processPayload(bytes.NewReader(keptBytes), false)
			}
		} else {
			break
		}
	}

	if len(out) == 0 && manifestDep != nil {
		out = append(out, *manifestDep)
	}
	if len(classSymbols) > 0 {
		for i := range out {
			if len(out[i].ExportedSymbols) == 0 {
				out[i].ExportedSymbols = classSymbols
			}
		}
	}
	return out
}

type ociWhiteoutOpGo struct {
	isOpaque   bool
	isHardlink bool
	prefix     string
	target     string
	linkSrc    string
}

type ociLayerDeltaGo struct {
	ops     []ociWhiteoutOpGo
	deleted map[string]bool
	staged  map[string][]byte
	isZstd  bool
}

func verifyLayerStreamDigestOnErrGo(
	br *bufio.Reader,
	countingReader io.Reader,
	bytesRead *int64,
	maxCompressedBytes int64,
	expectedDigest string,
	hasher hash.Hash,
	origErr error,
) error {
	if strings.HasPrefix(strings.ToLower(expectedDigest), "sha256:") {
		if br != nil {
			_, _ = io.Copy(io.Discard, br)
		}
		if countingReader != nil {
			_, _ = io.Copy(io.Discard, countingReader)
		}
		if *bytesRead <= maxCompressedBytes && !verifyOciSha256HexGo(expectedDigest, hex.EncodeToString(hasher.Sum(nil))) {
			return errors.New("layer_digest_mismatch")
		}
	}
	return origErr
}

func parseOciLayerStreamToDeltaGo(
	body io.Reader,
	expectedDigest string,
	maxCompressedBytes int64,
	maxEntryBytes int64,
) (ociLayerDeltaGo, error) {
	delta := ociLayerDeltaGo{
		deleted: make(map[string]bool),
		staged:  make(map[string][]byte),
	}
	hasher := sha256.New()
	limitedCompressed := io.LimitReader(body, maxCompressedBytes+1)
	var bytesRead int64
	countingReader := &countingOciReaderGo{r: io.TeeReader(limitedCompressed, hasher), n: &bytesRead}

	br := bufio.NewReaderSize(countingReader, 32*1024)
	magic4, _ := br.Peek(4)
	var tarSrc io.Reader = br
	var gzCloser io.Closer
	delta.isZstd = len(magic4) == 4 && magic4[0] == 0x28 && magic4[1] == 0xb5 && magic4[2] == 0x2f && magic4[3] == 0xfd
	if len(magic4) >= 2 && magic4[0] == 0x1f && magic4[1] == 0x8b {
		gz, gErr := gzip.NewReader(br)
		if gErr != nil {
			return delta, verifyLayerStreamDigestOnErrGo(br, countingReader, &bytesRead, maxCompressedBytes, expectedDigest, hasher, gErr)
		}
		gzCloser = gz
		tarSrc = io.LimitReader(gz, maxLayerDecompressedTarBytesGo)
	} else if delta.isZstd {
		tarSrc = newZstdRawRleStreamReaderGo(br, 256*1024*1024)
	}
	if gzCloser != nil {
		defer gzCloser.Close()
	}

	var curVfsBytes int64
	tr := tar.NewReader(tarSrc)
	tarEntries := 0
	abortedZstdFse := false

	for {
		hdr, hErr := tr.Next()
		if errors.Is(hErr, io.EOF) {
			break
		}
		if hErr != nil {
			if delta.isZstd && errors.Is(hErr, errZstdFseUnsupportedGo) {
				abortedZstdFse = true
				break
			}
			return delta, verifyLayerStreamDigestOnErrGo(br, countingReader, &bytesRead, maxCompressedBytes, expectedDigest, hasher, hErr)
		}
		tarEntries++
		if tarEntries > 65536 {
			return delta, errors.New("layer_tar_entries_exceeded")
		}
		if bytesRead > maxCompressedBytes {
			return delta, errors.New("layer_exceeds_max_bytes")
		}
		clean := normalizeTarRelPathGo(hdr.Name)
		if clean == "" {
			continue
		}
		base := path.Base(clean)
		dir := path.Dir(clean)
		if dir == "." {
			dir = ""
		}
		if base == ".wh..wh..opq" {
			prefix := ""
			if dir != "" {
				prefix = dir + "/"
			}
			delta.ops = append(delta.ops, ociWhiteoutOpGo{isOpaque: true, prefix: prefix})
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			targetName := strings.TrimPrefix(base, ".wh.")
			if targetName != "" {
				targetPath := targetName
				if dir != "" {
					targetPath = dir + "/" + targetName
				}
				delta.ops = append(delta.ops, ociWhiteoutOpGo{isOpaque: false, target: targetPath})
			}
			continue
		}
		if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
			delta.deleted[clean] = true
			if stagedB, exS := delta.staged[clean]; exS {
				curVfsBytes -= int64(len(stagedB))
				delete(delta.staged, clean)
			}
			storeOciTarRegularEntryWithBudgetGo(tr, clean, hdr.Size, delta.staged, &curVfsBytes, maxEntryBytes)
		} else if hdr.Typeflag == tar.TypeDir {
			delta.deleted[clean] = true
			if stagedB, exS := delta.staged[clean]; exS {
				curVfsBytes -= int64(len(stagedB))
				delete(delta.staged, clean)
			}
		} else if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink ||
			hdr.Typeflag == tar.TypeChar || hdr.Typeflag == tar.TypeBlock || hdr.Typeflag == tar.TypeFifo {
			delta.ops = append(delta.ops, ociWhiteoutOpGo{isOpaque: false, target: clean})
			delta.deleted[clean] = true
			if stagedB, exS := delta.staged[clean]; exS {
				curVfsBytes -= int64(len(stagedB))
				delete(delta.staged, clean)
			}
			subPfx := clean + "/"
			for sk := range delta.staged {
				if strings.HasPrefix(sk, subPfx) {
					curVfsBytes -= int64(len(delta.staged[sk]))
					delete(delta.staged, sk)
				}
			}
			if hdr.Typeflag == tar.TypeLink {
				if lt := normalizeTarRelPathGo(hdr.Linkname); lt != "" {
					if targetManifest, okT := delta.staged[lt]; okT {
						cp := append([]byte(nil), targetManifest...)
						delta.staged[clean] = cp
						curVfsBytes += int64(len(cp))
					} else {
						delta.ops = append(delta.ops, ociWhiteoutOpGo{isHardlink: true, target: clean, linkSrc: lt})
					}
				}
			}
		}
	}

	_, _ = io.Copy(io.Discard, br)
	_, _ = io.Copy(io.Discard, countingReader)
	if bytesRead > maxCompressedBytes {
		return delta, errors.New("layer_exceeds_max_bytes")
	}
	if strings.HasPrefix(strings.ToLower(expectedDigest), "sha256:") {
		if !verifyOciSha256HexGo(expectedDigest, hex.EncodeToString(hasher.Sum(nil))) {
			return delta, errors.New("layer_digest_mismatch")
		}
	}
	if abortedZstdFse {
		delta.ops = nil
		delta.deleted = nil
		delta.staged = nil
	}
	return delta, nil
}

func applyOciLayerDeltaToVfsGo(delta ociLayerDeltaGo, vfs map[string][]byte) {
	crossLinks := make(map[string][]byte)
	for _, op := range delta.ops {
		if op.isHardlink && op.target != "" && op.linkSrc != "" {
			if srcB, ok := vfs[op.linkSrc]; ok {
				crossLinks[op.target] = append([]byte(nil), srcB...)
			}
			continue
		}
		if op.isOpaque {
			for k := range vfs {
				if op.prefix == "" || strings.HasPrefix(k, op.prefix) {
					delete(vfs, k)
				}
			}
		} else if op.target != "" {
			delete(vfs, op.target)
			subPfx := op.target + "/"
			for k := range vfs {
				if strings.HasPrefix(k, subPfx) {
					delete(vfs, k)
				}
			}
		}
	}
	for k := range delta.deleted {
		delete(vfs, k)
	}
	for k, v := range crossLinks {
		vfs[k] = v
	}
	for k, v := range delta.staged {
		vfs[k] = v
	}
}

func openSeekedOuterArchiveStreamGo(rs io.ReadSeeker) (io.ReadCloser, error) {
	if _, err := rs.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(rs, 32*1024)
	magic, _ := br.Peek(4)
	if len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		return struct {
			io.Reader
			io.Closer
		}{
			Reader: io.LimitReader(gz, maxOuterDecompressedTarBytesGo),
			Closer: gz,
		}, nil
	}
	if len(magic) == 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd {
		return io.NopCloser(newZstdRawRleStreamReaderGo(br, maxOuterDecompressedTarBytesGo)), nil
	}
	return io.NopCloser(io.LimitReader(br, maxOuterDecompressedTarBytesGo)), nil
}

// inspectStreamedCompressedOciArchiveGo streams >64MB..2GB .tar.gz / .tar.zst / rootfs .tar archives in <35MB Peak RSS.
func inspectStreamedCompressedOciArchiveGo(rs io.ReadSeeker, fileSize int64, labelPath string) (OciArchiveInspectReportGo, bool) {
	rc1, oErr := openSeekedOuterArchiveStreamGo(rs)
	if oErr != nil {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: labelPath, Error: "archive_decompress_failed"}, true
	}
	smallMeta := make(map[string][]byte, 16)
	tr1 := tar.NewReader(rc1)
	const maxSmallMeta = 2 * 1024 * 1024
	var metaTotal int64
	hdrCnt := 0
	for {
		hdr, hErr := tr1.Next()
		if errors.Is(hErr, io.EOF) {
			break
		}
		if hErr != nil {
			_ = rc1.Close()
			return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: labelPath, Error: "outer_tar_corrupt"}, true
		}
		hdrCnt++
		if hdrCnt > 65536 {
			_ = rc1.Close()
			return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: labelPath, Error: "outer_tar_entries_exceeded"}, true
		}
		clean := normalizeTarRelPathGo(hdr.Name)
		if clean == "" || (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA) {
			continue
		}
		if hdr.Size >= 0 && hdr.Size <= maxSmallMeta && metaTotal+hdr.Size <= 16*1024*1024 {
			if clean == "manifest.json" || clean == "index.json" || strings.HasSuffix(clean, ".json") || strings.HasPrefix(clean, "blobs/sha256/") {
				if data, rErr := io.ReadAll(io.LimitReader(tr1, maxSmallMeta)); rErr == nil {
					metaTotal += int64(len(data))
					smallMeta[clean] = data
				}
			}
		}
	}
	_ = rc1.Close()

	var layerPaths []string
	var configPath string
	var manifestAnnotations map[string]string
	if rawManifest, ok := smallMeta["manifest.json"]; ok {
		var entries []dockerSaveManifestEntryGo
		if json.Unmarshal(rawManifest, &entries) == nil && len(entries) > 0 {
			configPath = normalizeTarRelPathGo(entries[0].Config)
			for _, lp := range entries[0].Layers {
				if cp := normalizeTarRelPathGo(lp); cp != "" {
					layerPaths = append(layerPaths, cp)
				}
			}
		}
	}
	if len(layerPaths) == 0 {
		if rawIndex, ok := smallMeta["index.json"]; ok {
			var idx ociIndexDocGo
			if json.Unmarshal(rawIndex, &idx) == nil && len(idx.Manifests) > 0 {
				mPath := ociDigestToBlobPathGo(idx.Manifests[0].Digest)
				if rawM, mOk := smallMeta[mPath]; mOk {
					var mDoc ociManifestDocGo
					if json.Unmarshal(rawM, &mDoc) == nil {
						configPath = ociDigestToBlobPathGo(mDoc.Config.Digest)
						manifestAnnotations = mDoc.Annotations
						for _, ld := range mDoc.Layers {
							if lp := ociDigestToBlobPathGo(ld.Digest); lp != "" {
								layerPaths = append(layerPaths, lp)
							}
						}
					}
				}
			}
		}
	}

	rep := OciArchiveInspectReportGo{ABI: 1000, ArchivePath: labelPath}
	vfs := make(map[string][]byte)
	const maxLayerEntry = 8 * 1024 * 1024

	// Single-layer rootfs archive fallback (e.g., docker export)
	if len(layerPaths) == 0 && configPath == "" {
		if _, sErr := rs.Seek(0, io.SeekStart); sErr != nil {
			return OciArchiveInspectReportGo{}, false
		}
		if isZ, lErr := applyOciLayerStreamGo(rs, "", fileSize+64, vfs, maxLayerEntry); lErr == nil && len(vfs) > 0 {
			if isZ {
				rep.ZstdLayerCount = 1
			}
			rep.LayerCount = 1
			finalizeOciVfsInventoryGo(vfs, &rep)
			rep.OK = true
			return rep, true
		}
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: labelPath, Error: "no_oci_layers_found"}, true
	}

	if len(layerPaths) > 32 {
		layerPaths = layerPaths[:32]
	}
	wanted := make(map[string]bool, len(layerPaths))
	for _, lp := range layerPaths {
		wanted[lp] = true
	}
	deltas := make(map[string]ociLayerDeltaGo, len(layerPaths))

	if len(wanted) > 0 {
		rc2, oErr2 := openSeekedOuterArchiveStreamGo(rs)
		if oErr2 != nil {
			rep.Error = "archive_decompress_failed"
			return rep, true
		}
		tr2 := tar.NewReader(rc2)
		for {
			hdr, hErr := tr2.Next()
			if errors.Is(hErr, io.EOF) {
				break
			}
			if hErr != nil {
				_ = rc2.Close()
				rep.Error = "outer_tar_corrupt"
				return rep, true
			}
			clean := normalizeTarRelPathGo(hdr.Name)
			if !wanted[clean] || hdr.Size < 0 {
				continue
			}
			if _, done := deltas[clean]; done {
				continue
			}
			expDig := expectedDigestForOuterLayerPathGo(clean)
			d, lErr := parseOciLayerStreamToDeltaGo(io.LimitReader(tr2, hdr.Size), expDig, hdr.Size+64, maxLayerEntry)
			if lErr != nil {
				_ = rc2.Close()
				if strings.Contains(lErr.Error(), "digest") {
					rep.Error = "layer_digest_mismatch"
					return rep, true
				}
				rep.Error = "corrupt_oci_layer"
				return rep, true
			}
			deltas[clean] = d
			if len(deltas) == len(wanted) {
				break
			}
		}
		_ = rc2.Close()

		for _, lp := range layerPaths {
			if d, ok := deltas[lp]; ok {
				applyOciLayerDeltaToVfsGo(d, vfs)
				if d.isZstd {
					rep.ZstdLayerCount++
				}
				rep.LayerCount++
			}
		}
	}

	if configPath != "" {
		if rawCfg, ok := smallMeta[configPath]; ok {
			if !verifyOciOuterBlobSha256Go(configPath, rawCfg) {
				rep.Error = "config_digest_mismatch"
				return rep, true
			}
			var cfgDoc ociImageConfigDocGo
			if json.Unmarshal(rawCfg, &cfgDoc) == nil {
				rep.HasImageConfig = true
				rep.ImageUser = strings.TrimSpace(cfgDoc.Config.User)
				rep.RunsAsRoot = isRootContainerUserGo(rep.ImageUser)
				rep.SourceRevision, rep.SourceRepository = extractOciSourceLineageGo(cfgDoc.Config.Labels, manifestAnnotations)
				for _, envLn := range cfgDoc.Config.Env {
					if len(rep.EnvEntries) >= 128 {
						break
					}
					trimmed := strings.TrimSpace(strings.ToValidUTF8(envLn, ""))
					if trimmed != "" {
						if len(trimmed) > 512 {
							trimmed = truncateValidUTF8Go(trimmed, 512)
						}
						rep.EnvEntries = append(rep.EnvEntries, trimmed)
					}
				}
			}
		}
	}

	finalizeOciVfsInventoryGo(vfs, &rep)
	rep.OK = (len(layerPaths) > 0 && rep.LayerCount > 0) || (len(layerPaths) == 0 && configPath != "")
	if !rep.OK && rep.Error == "" {
		rep.Error = "no_oci_layers_found"
	}
	return rep, true
}

func appendUvarintSelftestGo(dst []byte, v uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func buildSyntheticGoElf64HeadGo(totalSize uint64, goVer string, modLines string) []byte {
	head := make([]byte, 4096)
	copy(head[0:4], []byte{0x7f, 'E', 'L', 'F'})
	head[4] = 2 // ELFCLASS64
	head[5] = 1 // ELFDATA2LSB
	head[6] = 1 // EV_CURRENT
	binary.LittleEndian.PutUint16(head[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint16(head[18:20], 62) // EM_X86_64
	binary.LittleEndian.PutUint32(head[20:24], 1)
	binary.LittleEndian.PutUint64(head[24:32], 0x400000)
	binary.LittleEndian.PutUint64(head[32:40], 64) // e_phoff
	binary.LittleEndian.PutUint16(head[52:54], 64) // e_ehsize
	binary.LittleEndian.PutUint16(head[54:56], 56) // e_phentsize
	binary.LittleEndian.PutUint16(head[56:58], 1)  // e_phnum

	// Single RW PT_LOAD mapping [0..totalSize) at vaddr 0x400000
	ph := head[64 : 64+56]
	binary.LittleEndian.PutUint32(ph[0:4], 1)   // PT_LOAD
	binary.LittleEndian.PutUint32(ph[4:8], 0x6) // PF_R | PF_W
	binary.LittleEndian.PutUint64(ph[8:16], 0)
	binary.LittleEndian.PutUint64(ph[16:24], 0x400000)
	binary.LittleEndian.PutUint64(ph[24:32], 0x400000)
	binary.LittleEndian.PutUint64(ph[32:40], totalSize)
	binary.LittleEndian.PutUint64(ph[40:48], totalSize)
	binary.LittleEndian.PutUint64(ph[48:56], 0x1000)

	// 16-byte aligned inline Go 1.18+ buildinfo at offset 256
	bi := make([]byte, 32)
	copy(bi[0:14], goBuildInfoMagicBytesGo)
	bi[14] = 8
	bi[15] = 0x02 // flagsVersionInl
	bi = appendUvarintSelftestGo(bi, uint64(len(goVer)))
	bi = append(bi, []byte(goVer)...)
	var framedMod []byte
	framedMod = append(framedMod, goModInfoStartSentinelGo...)
	framedMod = append(framedMod, []byte(modLines)...)
	framedMod = append(framedMod, goModInfoEndSentinelGo...)
	bi = appendUvarintSelftestGo(bi, uint64(len(framedMod)))
	bi = append(bi, framedMod...)
	if 256+len(bi) <= len(head) {
		copy(head[256:], bi)
	}
	return head
}

func buildSyntheticRustElf64HeadGo(auditableJson string) []byte {
	head := make([]byte, 4096)
	copy(head[0:4], []byte{0x7f, 'E', 'L', 'F'})
	head[4] = 2
	head[5] = 1
	head[6] = 1
	binary.LittleEndian.PutUint16(head[16:18], 2)
	binary.LittleEndian.PutUint16(head[18:20], 62)
	binary.LittleEndian.PutUint32(head[20:24], 1)
	if strings.TrimSpace(auditableJson) != "" {
		var zb bytes.Buffer
		zw, _ := zlib.NewWriterLevel(&zb, zlib.DefaultCompression)
		_, _ = zw.Write([]byte(auditableJson))
		_ = zw.Close()
		if 512+zb.Len() <= len(head) {
			copy(head[512:], zb.Bytes())
		}
	}
	return head
}

func writePaddedTarEntrySelftestGo(tw *tar.Writer, name string, head []byte, totalSize int64) error {
	if int64(len(head)) > totalSize {
		totalSize = int64(len(head))
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     name,
		Mode:     0755,
		Size:     totalSize,
		Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	if len(head) > 0 {
		if _, err := tw.Write(head); err != nil {
			return err
		}
	}
	rem := totalSize - int64(len(head))
	var zeros [16384]byte
	for rem > 0 {
		chunk := int64(len(zeros))
		if rem < chunk {
			chunk = rem
		}
		if _, err := tw.Write(zeros[:chunk]); err != nil {
			return err
		}
		rem -= chunk
	}
	return nil
}

func writePkStoreEntryToWriterGo(w io.Writer, name string, head []byte, padZeros int64) (int64, error) {
	total := uint32(int64(len(head)) + padZeros)
	h := crc32.NewIEEE()
	if len(head) > 0 {
		_, _ = h.Write(head)
	}
	var zeros [16384]byte
	remCrc := padZeros
	for remCrc > 0 {
		c := int64(len(zeros))
		if remCrc < c {
			c = remCrc
		}
		_, _ = h.Write(zeros[:c])
		remCrc -= c
	}
	var lfh [30]byte
	binary.LittleEndian.PutUint32(lfh[0:4], 0x04034b50)
	binary.LittleEndian.PutUint16(lfh[4:6], 20)
	binary.LittleEndian.PutUint16(lfh[6:8], 0)
	binary.LittleEndian.PutUint16(lfh[8:10], 0) // STORE
	binary.LittleEndian.PutUint32(lfh[14:18], h.Sum32())
	binary.LittleEndian.PutUint32(lfh[18:22], total)
	binary.LittleEndian.PutUint32(lfh[22:26], total)
	binary.LittleEndian.PutUint16(lfh[26:28], uint16(len(name)))
	var written int64
	n, err := w.Write(lfh[:])
	written += int64(n)
	if err != nil {
		return written, err
	}
	n, err = w.Write([]byte(name))
	written += int64(n)
	if err != nil {
		return written, err
	}
	if len(head) > 0 {
		n, err = w.Write(head)
		written += int64(n)
		if err != nil {
			return written, err
		}
	}
	rem := padZeros
	for rem > 0 {
		c := int64(len(zeros))
		if rem < c {
			c = rem
		}
		n, err = w.Write(zeros[:c])
		written += int64(n)
		if err != nil {
			return written, err
		}
		rem -= c
	}
	return written, nil
}

func buildBit3DeflatePkJarBytesGo(entryName string, payload []byte) []byte {
	var compBuf bytes.Buffer
	fw, _ := flate.NewWriter(&compBuf, flate.DefaultCompression)
	_, _ = fw.Write(payload)
	_ = fw.Close()
	comp := compBuf.Bytes()
	crc := crc32.ChecksumIEEE(payload)

	var out bytes.Buffer
	var lfh [30]byte
	binary.LittleEndian.PutUint32(lfh[0:4], 0x04034b50)
	binary.LittleEndian.PutUint16(lfh[4:6], 20)
	binary.LittleEndian.PutUint16(lfh[6:8], 0x0008) // bit 3 Data Descriptor
	binary.LittleEndian.PutUint16(lfh[8:10], 8)     // DEFLATE
	binary.LittleEndian.PutUint16(lfh[26:28], uint16(len(entryName)))
	_, _ = out.Write(lfh[:])
	_, _ = out.Write([]byte(entryName))
	_, _ = out.Write(comp)
	var dd [16]byte
	binary.LittleEndian.PutUint32(dd[0:4], 0x08074b50)
	binary.LittleEndian.PutUint32(dd[4:8], crc)
	binary.LittleEndian.PutUint32(dd[8:12], uint32(len(comp)))
	binary.LittleEndian.PutUint32(dd[12:16], uint32(len(payload)))
	_, _ = out.Write(dd[:])
	var eocd [22]byte
	binary.LittleEndian.PutUint32(eocd[0:4], 0x06054b50)
	_, _ = out.Write(eocd[:])
	return out.Bytes()
}

func writeSynthetic41MbNestedFatJarToTarGo(tw *tar.Writer, tarEntryName string) error {
	launcher := []byte("#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n")
	pomProps := []byte("groupId=org.springframework\nartifactId=spring-webmvc\nversion=5.3.15\n")
	pomName := "META-INF/maven/org.springframework/spring-webmvc/pom.properties"
	innerBlobName := "org/springframework/web/assets.bin"
	const innerPadBytes = int64(10 * 1024 * 1024) // 10 MB inner JAR (> old 8 MB inner JAR cap!)
	var eocd [22]byte
	binary.LittleEndian.PutUint32(eocd[0:4], 0x06054b50)
	innerJarSize := int64(30+len(pomName)+len(pomProps)) + int64(30+len(innerBlobName)) + innerPadBytes + int64(len(eocd))

	wrappedMf := []byte("Manifest-Version: 1.0\r\nBundle-SymbolicName: org.apache.tomcat.embed.\r\n tomcat-embed-core;singleton:=true\r\nBundle-Version: 9.0.70\r\n")
	bit3InnerJar := buildBit3DeflatePkJarBytesGo("META-INF/MANIFEST.MF", wrappedMf)

	n1 := "BOOT-INF/lib/spring-webmvc-5.3.15.jar"
	n2 := "WEB-INF/lib/tomcat-embed-core-9.0.70.jar"
	n3 := "BOOT-INF/classes/static-bundle.bin"
	const outerPadBytes = int64(31 * 1024 * 1024) // Total Fat-JAR > 41 MB!

	totalOuterJar := int64(len(launcher)) +
		int64(30+len(n1)) + innerJarSize +
		int64(30+len(n2)+len(bit3InnerJar)) +
		int64(30+len(n3)) + outerPadBytes +
		int64(len(eocd))

	if err := tw.WriteHeader(&tar.Header{
		Name:     tarEntryName,
		Mode:     0644,
		Size:     totalOuterJar,
		Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	if _, err := tw.Write(launcher); err != nil {
		return err
	}

	// Stream LFH for 10 MB inner JAR without buffering 10 MB in memory:
	// pre-compute CRC32 of inner JAR via streaming crc32 hash writer!
	crcH := crc32.NewIEEE()
	if _, err := writePkStoreEntryToWriterGo(crcH, pomName, pomProps, 0); err != nil {
		return err
	}
	if _, err := writePkStoreEntryToWriterGo(crcH, innerBlobName, nil, innerPadBytes); err != nil {
		return err
	}
	_, _ = crcH.Write(eocd[:])

	var lfh1 [30]byte
	binary.LittleEndian.PutUint32(lfh1[0:4], 0x04034b50)
	binary.LittleEndian.PutUint16(lfh1[4:6], 20)
	binary.LittleEndian.PutUint32(lfh1[14:18], crcH.Sum32())
	binary.LittleEndian.PutUint32(lfh1[18:22], uint32(innerJarSize))
	binary.LittleEndian.PutUint32(lfh1[22:26], uint32(innerJarSize))
	binary.LittleEndian.PutUint16(lfh1[26:28], uint16(len(n1)))
	if _, err := tw.Write(lfh1[:]); err != nil {
		return err
	}
	if _, err := tw.Write([]byte(n1)); err != nil {
		return err
	}
	if _, err := writePkStoreEntryToWriterGo(tw, pomName, pomProps, 0); err != nil {
		return err
	}
	if _, err := writePkStoreEntryToWriterGo(tw, innerBlobName, nil, innerPadBytes); err != nil {
		return err
	}
	if _, err := tw.Write(eocd[:]); err != nil {
		return err
	}

	if _, err := writePkStoreEntryToWriterGo(tw, n2, bit3InnerJar, 0); err != nil {
		return err
	}
	if _, err := writePkStoreEntryToWriterGo(tw, n3, nil, outerPadBytes); err != nil {
		return err
	}
	_, err := tw.Write(eocd[:])
	return err
}

func runOciStreaming40mbGoRustFatJarWhiteoutCheckGo() (bool, string) {
	// 1. Verify M-03 role-aware dual-edition Windows CPE 2.3 formatting
	if got := windowsCpe23ForBuildGo(9600, 20671, winRoleClientGo); got != "cpe:2.3:o:microsoft:windows_8.1:6.3.9600.20671:*:*:*:*:*:*:*" {
		return false, "unexpected 9600 Client CPE: " + got
	}
	if got := windowsCpe23ForBuildGo(9600, 20671, winRoleServerGo); got != "cpe:2.3:o:microsoft:windows_server_2012_r2:6.3.9600.20671:*:*:*:*:*:*:*" {
		return false, "unexpected 9600 Server CPE: " + got
	}
	if got := windowsCpe23ForBuildGo(17763, 6189, winRoleClientGo); got != "cpe:2.3:o:microsoft:windows_10_1809:10.0.17763.6189:*:*:*:*:*:*:*" {
		return false, "unexpected 17763 Client CPE: " + got
	}

	// 2. Verify < 4 KB (4096 bytes) compact manifest ceiling even on 500 dependencies
	many := make([]CatalogedDependencyGo, 0, 500)
	for i := 0; i < 500; i++ {
		many = append(many, CatalogedDependencyGo{
			Ecosystem:    "Maven",
			Package:      fmt.Sprintf("org.enterprise.platform:microservice-module-%03d", i),
			Version:      fmt.Sprintf("2.4.%d", i),
			ArtifactKind: "jar_pom",
			QoD:          95,
		})
	}
	compManifest := encodeCompactOciDepsManifestGo(many)
	if len(compManifest) == 0 || len(compManifest) > maxCompactOciDepsManifestBytesGo {
		return false, fmt.Sprintf("manifest exceeded 4096B ceiling: %d", len(compManifest))
	}
	decMany, okDec := decodeCompactOciDepsManifestGo(compManifest, "app/huge.jar")
	if !okDec || len(decMany) < 150 {
		return false, fmt.Sprintf("manifest roundtrip failed: ok=%v len=%d", okDec, len(decMany))
	}

	// 3. Stream-build a >205 MB logical 2-layer OCI .tar.gz in <2 MB RAM (gzip.BestSpeed)
	var l1Gz bytes.Buffer
	gz1, _ := gzip.NewWriterLevel(&l1Gz, gzip.BestSpeed)
	tw1 := tar.NewWriter(gz1)

	const sz42MB = int64(42 * 1024 * 1024)
	const sz43MB = int64(43 * 1024 * 1024)
	const sz41MB = int64(41 * 1024 * 1024)
	const sz40MB = int64(40 * 1024 * 1024)

	oldGoHead := buildSyntheticGoElf64HeadGo(uint64(sz42MB), "go1.19.1", "path\texample.com/oldgw\nmod\texample.com/oldgw\tv1.0.0\t\ndep\tgolang.org/x/text\tv0.3.7\th1:abc=\n")
	if err := writePaddedTarEntrySelftestGo(tw1, "app/old-gateway", oldGoHead, sz42MB); err != nil {
		return false, err.Error()
	}
	overGoHead := buildSyntheticGoElf64HeadGo(uint64(sz40MB), "go1.18.1", "path\texample.com/replaced\nmod\texample.com/replaced\tv1.0.0\t\ndep\tgolang.org/x/crypto\tv0.1.0\th1:def=\n")
	if err := writePaddedTarEntrySelftestGo(tw1, "app/replaced-by-c", overGoHead, sz40MB); err != nil {
		return false, err.Error()
	}
	keepGoHead := buildSyntheticGoElf64HeadGo(uint64(sz43MB), "go1.20.4", "path\texample.com/api\nmod\texample.com/api\tv1.0.0\t\ndep\tgolang.org/x/net\tv0.10.0\th1:old=\n=>\tgolang.org/x/net\tv0.17.0\th1:new=\n")
	if err := writePaddedTarEntrySelftestGo(tw1, "app/api-server", keepGoHead, sz43MB); err != nil {
		return false, err.Error()
	}
	rustHead := buildSyntheticRustElf64HeadGo(`{"packages":[{"name":"hyper","version":"0.14.20","source":"crates.io"},{"name":"cc","version":"1.0.79","source":"crates.io","kind":"build"}]}`)
	if err := writePaddedTarEntrySelftestGo(tw1, "app/rust-worker", rustHead, sz41MB); err != nil {
		return false, err.Error()
	}
	oldJar := buildBit3DeflatePkJarBytesGo("META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties", []byte("groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"))
	if err := writePaddedTarEntrySelftestGo(tw1, "opt/legacy/log4j.jar", oldJar, int64(len(oldJar))); err != nil {
		return false, err.Error()
	}
	_ = tw1.Close()
	_ = gz1.Close()

	var l2Gz bytes.Buffer
	gz2, _ := gzip.NewWriterLevel(&l2Gz, gzip.BestSpeed)
	tw2 := tar.NewWriter(gz2)
	_ = writePaddedTarEntrySelftestGo(tw2, "app/.wh.old-gateway", nil, 0)
	_ = writePaddedTarEntrySelftestGo(tw2, "opt/legacy/.wh..wh..opq", nil, 0)
	cleanCElf := buildSyntheticRustElf64HeadGo("") // Pure C ELF with 0 Go/Rust deps overwriting Layer-1 Go 1.18.1 binary!
	if err := writePaddedTarEntrySelftestGo(tw2, "app/replaced-by-c", cleanCElf, 65536); err != nil {
		return false, err.Error()
	}
	if err := writeSynthetic41MbNestedFatJarToTarGo(tw2, "app/enterprise-service.jar"); err != nil {
		return false, err.Error()
	}
	_ = tw2.Close()
	_ = gz2.Close()

	var outerGz bytes.Buffer
	gzo, _ := gzip.NewWriterLevel(&outerGz, gzip.BestSpeed)
	two := tar.NewWriter(gzo)
	manifestJson := []byte(`[{"Config":"config.json","Layers":["layer1.tar.gz","layer2.tar.gz"]}]`)
	configJson := []byte(`{"config":{"User":"65532:65532","Env":["PATH=/app"]}}`)
	_ = writePaddedTarEntrySelftestGo(two, "manifest.json", manifestJson, int64(len(manifestJson)))
	_ = writePaddedTarEntrySelftestGo(two, "config.json", configJson, int64(len(configJson)))
	_ = writePaddedTarEntrySelftestGo(two, "layer1.tar.gz", l1Gz.Bytes(), int64(l1Gz.Len()))
	_ = writePaddedTarEntrySelftestGo(two, "layer2.tar.gz", l2Gz.Bytes(), int64(l2Gz.Len()))
	_ = two.Close()
	_ = gzo.Close()

	rep := InspectOciArchiveFromBytesGo(outerGz.Bytes(), "distroless-207mb-whiteout.tar.gz")
	if !rep.OK || rep.LayerCount != 2 || rep.RunsAsRoot {
		return false, fmt.Sprintf("unexpected 207MB OCI report: ok=%v layers=%d root=%v err=%s", rep.OK, rep.LayerCount, rep.RunsAsRoot, rep.Error)
	}
	purls := make(map[string]bool, len(rep.Dependencies))
	for _, d := range rep.Dependencies {
		purls[d.Purl] = true
	}
	mustHave := []string{
		"pkg:golang/stdlib@1.20.4",
		"pkg:golang/golang.org/x/net@0.17.0",
		"pkg:cargo/hyper@0.14.20",
		"pkg:maven/org.springframework/spring-webmvc@5.3.15",
		"pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@9.0.70",
	}
	for _, p := range mustHave {
		if !purls[p] {
			return false, fmt.Sprintf("missing expected >40MB streamed dependency %s (got=%v)", p, rep.Dependencies)
		}
	}
	mustNotHave := []string{
		"pkg:golang/stdlib@1.19.1",
		"pkg:golang/golang.org/x/text@0.3.7",
		"pkg:golang/stdlib@1.18.1",
		"pkg:golang/golang.org/x/crypto@0.1.0",
		"pkg:cargo/cc@1.0.79",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
	}
	for _, p := range mustNotHave {
		if purls[p] {
			return false, fmt.Sprintf("whiteout/overwrite FP leaked %s into final OCI inventory", p)
		}
	}
	return true, "ZeroDisk_<4KB_Streaming_207MB_GoELF+RustDepV0+41MB_FatJAR(10MB_Inner+Bit3)+Whiteouts OK"
}
