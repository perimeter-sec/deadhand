// DEADHAND Zero-Python Standalone Static Go CLI & Direct SQLite3 B-Tree Reader (v0.1.0, ABI=1000, CGO=0)
// SPDX-License-Identifier: MIT
// Provides human-friendly subcommands (`doctor`, `oci`, `scan`, `bola`, `version`, `help`) and reads
// canonical `intel/deadhand_intel.db` ("SQLite format 3\x00" B-Tree index & table pages) directly via
// pure-Go `io.ReaderAt` page seeks with O(log N) lookup, < 35 MB RSS, zero CGO, and zero Python dependency.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

type sqliteValGo struct {
	isNull bool
	iVal   int64
	fVal   float64
	isText bool
	sVal   string
}

func (v sqliteValGo) asString() string {
	if v.isNull {
		return ""
	}
	if v.isText {
		return v.sVal
	}
	if v.fVal != 0 && v.iVal == 0 {
		return strconv.FormatFloat(v.fVal, 'f', -1, 64)
	}
	return strconv.FormatInt(v.iVal, 10)
}

func (v sqliteValGo) asFloat() float64 {
	if v.isNull {
		return 0
	}
	if v.fVal != 0 {
		return v.fVal
	}
	if v.isText {
		f, _ := strconv.ParseFloat(v.sVal, 64)
		return f
	}
	return float64(v.iVal)
}

func (v sqliteValGo) asInt64() int64 {
	if v.isNull {
		return 0
	}
	if v.isText {
		n, _ := strconv.ParseInt(v.sVal, 10, 64)
		return n
	}
	if v.iVal != 0 {
		return v.iVal
	}
	return int64(v.fVal)
}

type sqliteBTreeReaderGo struct {
	f          *os.File
	fileSize   int64
	pageSize   int
	usableSize int
	totalPages uint32
	roots      map[string]uint32
}

type sqliteCveRowGo struct {
	CveID         string  `json:"cve_id"`
	Vendor        string  `json:"vendor"`
	Product       string  `json:"product"`
	CPE23         string  `json:"cpe23"`
	MinVer        string  `json:"min_ver"`
	MaxVer        string  `json:"max_ver"`
	CVSS          float64 `json:"cvss"`
	Severity      string  `json:"severity"`
	CWE           string  `json:"cwe"`
	IsKEV         bool    `json:"is_kev"`
	RansomwareUse string  `json:"ransomware_use,omitempty"`
	EPSS          float64 `json:"epss,omitempty"`
	Summary       string  `json:"summary"`
	Remediation   string  `json:"remediation"`
	SPDX          string  `json:"spdx_license"`
}

type OciCveIntelMetaGo struct {
	EPSS           float64
	EpssPercentile float64
	IsKEV          bool
}

type StandaloneOciVulnFindingGo struct {
	Distro           string   `json:"distro"`
	Package          string   `json:"package"`
	SourcePackage    string   `json:"source_package"`
	InstalledVersion string   `json:"installed_version"`
	BinaryVersion    string   `json:"binary_version,omitempty"`
	FixedVersion     string   `json:"fixed_version"`
	CVEs             []string `json:"cves"`
	Severity         string   `json:"severity"`
	CVSS             float64  `json:"cvss"`
	EPSS             float64  `json:"epss"`
	EpssPercentile   float64  `json:"epss_percentile"`
	IsKEV            bool     `json:"is_kev"`
	CWE              string   `json:"cwe"`
	QoD              int      `json:"qod"`
	Remediation      string   `json:"remediation"`
}

type StandaloneOciAuditReportGo struct {
	ABI               int                          `json:"abi"`
	Engine            string                       `json:"engine"`
	IntelFormat       string                       `json:"intel_format"`
	IntelDBPath       string                       `json:"intel_db_path"`
	Target            string                       `json:"target"`
	DistroID          string                       `json:"distro_id"`
	LayerCount        int                          `json:"layer_count"`
	PackagesScanned   int                          `json:"packages_scanned"`
	DepsScanned       int                          `json:"dependencies_scanned"`
	RunsAsRoot        bool                         `json:"runs_as_root"`
	FindingsCount     int                          `json:"findings_count"`
	CriticalCount     int                          `json:"critical_count"`
	HighCount         int                          `json:"high_count"`
	MediumCount       int                          `json:"medium_count"`
	ElapsedMs         float64                      `json:"elapsed_ms"`
	PeakHeapMB        float64                      `json:"peak_heap_mb"`
	Vulnerabilities   []StandaloneOciVulnFindingGo `json:"vulnerabilities"`
	RawPackagesText   string                       `json:"-"`
	RawDependencies   []CatalogedDependencyGo      `json:"-"`
	CveIntel          map[string]OciCveIntelMetaGo `json:"-"`
}

func openSqliteBTreeReaderGo(dbPath string) (*sqliteBTreeReaderGo, error) {
	fi, err := os.Lstat(dbPath)
	if err != nil {
		return nil, err
	}
	if (fi.Mode()&os.ModeSymlink) != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("refusing symlink or non-regular SQLite database")
	}
	if fi.Size() < 100 {
		return nil, errors.New("file too small for SQLite3 header")
	}
	f, err := os.Open(dbPath)
	if err != nil {
		return nil, err
	}
	var hdr [100]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		_ = f.Close()
		return nil, err
	}
	if !bytes.Equal(hdr[:16], []byte("SQLite format 3\x00")) {
		_ = f.Close()
		return nil, errors.New("invalid SQLite3 magic header")
	}
	pgSz := int(binary.BigEndian.Uint16(hdr[16:18]))
	if pgSz == 1 {
		pgSz = 65536
	}
	if pgSz < 512 || pgSz > 65536 || (pgSz&(pgSz-1)) != 0 {
		_ = f.Close()
		return nil, errors.New("unsupported SQLite3 page size")
	}
	usable := pgSz - int(hdr[20])
	if usable < 480 {
		_ = f.Close()
		return nil, errors.New("invalid SQLite3 usable page size")
	}
	totPages := uint32(fi.Size() / int64(pgSz))
	if totPages == 0 {
		_ = f.Close()
		return nil, errors.New("empty SQLite3 page count")
	}
	rd := &sqliteBTreeReaderGo{
		f:          f,
		fileSize:   fi.Size(),
		pageSize:   pgSz,
		usableSize: usable,
		totalPages: totPages,
		roots:      make(map[string]uint32, 24),
	}
	rd.loadSchemaRootsGo(1, 0)
	return rd, nil
}

func (r *sqliteBTreeReaderGo) Close() error {
	if r == nil || r.f == nil {
		return nil
	}
	return r.f.Close()
}

func (r *sqliteBTreeReaderGo) readPageGo(pgNo uint32) ([]byte, bool) {
	if pgNo < 1 || pgNo > r.totalPages {
		return nil, false
	}
	buf := make([]byte, r.pageSize)
	off := int64(pgNo-1) * int64(r.pageSize)
	if _, err := r.f.ReadAt(buf, off); err != nil {
		return nil, false
	}
	return buf, true
}

func (r *sqliteBTreeReaderGo) readCellPayloadGo(page []byte, payloadStart int, totalLen int, isIndex bool) ([]byte, bool) {
	if totalLen < 0 || totalLen > 4*1024*1024 || payloadStart < 0 || payloadStart > r.usableSize {
		return nil, false
	}
	if totalLen == 0 {
		return []byte{}, true
	}
	var maxLocal int
	if isIndex {
		maxLocal = ((r.usableSize - 12) * 64 / 255) - 23
	} else {
		maxLocal = r.usableSize - 35
	}
	minLocal := ((r.usableSize - 12) * 32 / 255) - 23
	localLen := totalLen
	if totalLen > maxLocal {
		k := minLocal + ((totalLen - minLocal) % (r.usableSize - 4))
		if k <= maxLocal {
			localLen = k
		} else {
			localLen = minLocal
		}
	}
	if payloadStart+localLen > r.usableSize {
		return nil, false
	}
	if localLen == totalLen {
		out := make([]byte, totalLen)
		copy(out, page[payloadStart:payloadStart+localLen])
		return out, true
	}
	if payloadStart+localLen+4 > r.usableSize {
		return nil, false
	}
	ovPg := binary.BigEndian.Uint32(page[payloadStart+localLen : payloadStart+localLen+4])
	out := make([]byte, totalLen)
	copy(out, page[payloadStart:payloadStart+localLen])
	copied := localLen
	steps := 0
	for copied < totalLen && ovPg >= 1 && ovPg <= r.totalPages && steps < 1024 {
		steps++
		ovBuf, ok := r.readPageGo(ovPg)
		if !ok {
			return nil, false
		}
		nextOv := binary.BigEndian.Uint32(ovBuf[0:4])
		chunk := r.usableSize - 4
		rem := totalLen - copied
		if chunk > rem {
			chunk = rem
		}
		copy(out[copied:copied+chunk], ovBuf[4:4+chunk])
		copied += chunk
		ovPg = nextOv
	}
	return out, copied == totalLen
}

func decodeSqliteRecordColsGo(rec []byte, maxCols int) ([]sqliteValGo, bool) {
	if len(rec) == 0 {
		return nil, false
	}
	hdrLen, n0 := readSqliteVarintGo(rec, 0)
	if n0 <= 0 || hdrLen > uint64(len(rec)) || int(hdrLen) < n0 {
		return nil, false
	}
	pos := n0
	var sts []uint64
	for pos < int(hdrLen) {
		st, nb := readSqliteVarintGo(rec, pos)
		if nb <= 0 {
			return nil, false
		}
		sts = append(sts, st)
		pos += nb
	}
	limit := len(sts)
	if maxCols > 0 && maxCols < limit {
		limit = maxCols
	}
	out := make([]sqliteValGo, limit)
	dPos := int(hdrLen)
	for i := 0; i < len(sts); i++ {
		st := sts[i]
		cLen := sqliteSerialTypeLenGo(st)
		if cLen < 0 || dPos+cLen > len(rec) {
			return nil, false
		}
		if i < limit {
			b := rec[dPos : dPos+cLen]
			switch st {
			case 0:
				out[i] = sqliteValGo{isNull: true}
			case 1:
				out[i] = sqliteValGo{iVal: int64(int8(b[0]))}
			case 2:
				out[i] = sqliteValGo{iVal: int64(int16(binary.BigEndian.Uint16(b)))}
			case 3:
				u := (uint32(b[0]) << 24) | (uint32(b[1]) << 16) | (uint32(b[2]) << 8)
				out[i] = sqliteValGo{iVal: int64(int32(u) >> 8)}
			case 4:
				out[i] = sqliteValGo{iVal: int64(int32(binary.BigEndian.Uint32(b)))}
			case 5:
				hi := int64(int16(binary.BigEndian.Uint16(b[0:2])))
				lo := uint64(binary.BigEndian.Uint32(b[2:6]))
				out[i] = sqliteValGo{iVal: (hi << 32) | int64(lo)}
			case 6:
				out[i] = sqliteValGo{iVal: int64(binary.BigEndian.Uint64(b))}
			case 7:
				out[i] = sqliteValGo{fVal: math.Float64frombits(binary.BigEndian.Uint64(b))}
			case 8:
				out[i] = sqliteValGo{iVal: 0}
			case 9:
				out[i] = sqliteValGo{iVal: 1}
			default:
				out[i] = sqliteValGo{isText: true, sVal: string(b)}
			}
		}
		dPos += cLen
	}
	return out, true
}

func (r *sqliteBTreeReaderGo) walkTablePagesGo(pgNo uint32, depth int, fn func(rowid int64, cols []sqliteValGo) bool) bool {
	if depth > 24 || pgNo < 1 || pgNo > r.totalPages {
		return true
	}
	page, ok := r.readPageGo(pgNo)
	if !ok {
		return true
	}
	base := 0
	if pgNo == 1 {
		base = 100
	}
	pType := page[base]
	cellCnt := int(binary.BigEndian.Uint16(page[base+3 : base+5]))
	if pType == 0x05 {
		ptrBase := base + 12
		if ptrBase+cellCnt*2 > r.usableSize {
			return true
		}
		rightChild := binary.BigEndian.Uint32(page[base+8 : base+12])
		for i := 0; i < cellCnt; i++ {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+i*2 : ptrBase+i*2+2]))
			if cOff+4 > r.usableSize {
				continue
			}
			leftChild := binary.BigEndian.Uint32(page[cOff : cOff+4])
			if !r.walkTablePagesGo(leftChild, depth+1, fn) {
				return false
			}
		}
		return r.walkTablePagesGo(rightChild, depth+1, fn)
	}
	if pType == 0x0d {
		ptrBase := base + 8
		if ptrBase+cellCnt*2 > r.usableSize {
			return true
		}
		for i := 0; i < cellCnt; i++ {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+i*2 : ptrBase+i*2+2]))
			if cOff >= r.usableSize {
				continue
			}
			pLen, n1 := readSqliteVarintGo(page, cOff)
			if n1 <= 0 || pLen > maxSqliteCellPayloadCpeGo {
				continue
			}
			rowidU, n2 := readSqliteVarintGo(page, cOff+n1)
			if n2 <= 0 {
				continue
			}
			rec, okP := r.readCellPayloadGo(page, cOff+n1+n2, int(pLen), false)
			if !okP {
				continue
			}
			cols, okD := decodeSqliteRecordColsGo(rec, 0)
			if !okD {
				continue
			}
			if !fn(int64(rowidU), cols) {
				return false
			}
		}
	}
	return true
}

func (r *sqliteBTreeReaderGo) loadSchemaRootsGo(pgNo uint32, depth int) {
	r.walkTablePagesGo(pgNo, depth, func(_ int64, cols []sqliteValGo) bool {
		if len(cols) >= 4 {
			kind := strings.ToLower(strings.TrimSpace(cols[0].asString()))
			name := strings.TrimSpace(cols[1].asString())
			rp := cols[3].asInt64()
			if (kind == "table" || kind == "index") && name != "" && rp >= 1 && rp <= int64(r.totalPages) {
				r.roots[name] = uint32(rp)
			}
		}
		return true
	})
}

func (r *sqliteBTreeReaderGo) seekTableRowByRowidGo(pgNo uint32, targetRowid int64, depth int) ([]sqliteValGo, bool) {
	if depth > 24 || pgNo < 1 || pgNo > r.totalPages {
		return nil, false
	}
	page, ok := r.readPageGo(pgNo)
	if !ok {
		return nil, false
	}
	base := 0
	if pgNo == 1 {
		base = 100
	}
	pType := page[base]
	cellCnt := int(binary.BigEndian.Uint16(page[base+3 : base+5]))
	if pType == 0x05 {
		ptrBase := base + 12
		if ptrBase+cellCnt*2 > r.usableSize {
			return nil, false
		}
		rightChild := binary.BigEndian.Uint32(page[base+8 : base+12])
		lo, hi := 0, cellCnt
		for lo < hi {
			mid := (lo + hi) / 2
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+mid*2 : ptrBase+mid*2+2]))
			if cOff+5 > r.usableSize {
				return nil, false
			}
			keyU, nb := readSqliteVarintGo(page, cOff+4)
			if nb <= 0 {
				return nil, false
			}
			if int64(keyU) < targetRowid {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if lo < cellCnt {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+lo*2 : ptrBase+lo*2+2]))
			leftChild := binary.BigEndian.Uint32(page[cOff : cOff+4])
			return r.seekTableRowByRowidGo(leftChild, targetRowid, depth+1)
		}
		return r.seekTableRowByRowidGo(rightChild, targetRowid, depth+1)
	}
	if pType == 0x0d {
		ptrBase := base + 8
		if ptrBase+cellCnt*2 > r.usableSize {
			return nil, false
		}
		lo, hi := 0, cellCnt-1
		for lo <= hi {
			mid := (lo + hi) / 2
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+mid*2 : ptrBase+mid*2+2]))
			pLen, n1 := readSqliteVarintGo(page, cOff)
			if n1 <= 0 || pLen > maxSqliteCellPayloadCpeGo {
				return nil, false
			}
			rowidU, n2 := readSqliteVarintGo(page, cOff+n1)
			if n2 <= 0 {
				return nil, false
			}
			rid := int64(rowidU)
			if rid == targetRowid {
				rec, okP := r.readCellPayloadGo(page, cOff+n1+n2, int(pLen), false)
				if !okP {
					return nil, false
				}
				return decodeSqliteRecordColsGo(rec, 0)
			}
			if rid < targetRowid {
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
	}
	return nil, false
}

func cmpSqliteAsciiNocaseGo(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		ca := a[i]
		cb := b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca < cb {
			return -1
		}
		if ca > cb {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

func cmpVendorProdPairNocaseGo(v1, p1, v2, p2 string) int {
	c := cmpSqliteAsciiNocaseGo(v1, v2)
	if c != 0 {
		return c
	}
	return cmpSqliteAsciiNocaseGo(p1, p2)
}

func (r *sqliteBTreeReaderGo) decodeIndexCellGo(page []byte, cOff int, isInterior bool) (uint32, string, string, int64, bool) {
	pos := cOff
	var leftChild uint32
	if isInterior {
		if pos+4 > r.usableSize {
			return 0, "", "", 0, false
		}
		leftChild = binary.BigEndian.Uint32(page[pos : pos+4])
		pos += 4
	}
	pLen, n1 := readSqliteVarintGo(page, pos)
	if n1 <= 0 || pLen > maxSqliteCellPayloadCpeGo {
		return 0, "", "", 0, false
	}
	rec, okP := r.readCellPayloadGo(page, pos+n1, int(pLen), true)
	if !okP {
		return 0, "", "", 0, false
	}
	cols, okD := decodeSqliteRecordColsGo(rec, 3)
	if !okD || len(cols) < 3 {
		return 0, "", "", 0, false
	}
	return leftChild, cols[0].asString(), cols[1].asString(), cols[2].asInt64(), true
}

func (r *sqliteBTreeReaderGo) seekIndexVendorProdRowidsGo(
	pgNo uint32,
	vendor string,
	product string,
	limit int,
	depth int,
	out *[]int64,
) {
	if depth > 24 || pgNo < 1 || pgNo > r.totalPages || len(*out) >= limit {
		return
	}
	page, ok := r.readPageGo(pgNo)
	if !ok {
		return
	}
	base := 0
	if pgNo == 1 {
		base = 100
	}
	pType := page[base]
	cellCnt := int(binary.BigEndian.Uint16(page[base+3 : base+5]))
	if pType == 0x02 {
		ptrBase := base + 12
		if ptrBase+cellCnt*2 > r.usableSize {
			return
		}
		rightChild := binary.BigEndian.Uint32(page[base+8 : base+12])
		lo, hi := 0, cellCnt
		for lo < hi {
			mid := (lo + hi) / 2
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+mid*2 : ptrBase+mid*2+2]))
			_, kv, kp, _, okC := r.decodeIndexCellGo(page, cOff, true)
			if !okC {
				return
			}
			if cmpVendorProdPairNocaseGo(kv, kp, vendor, product) < 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		idx := lo
		for idx < cellCnt && len(*out) < limit {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+idx*2 : ptrBase+idx*2+2]))
			lc, kv, kp, rid, okC := r.decodeIndexCellGo(page, cOff, true)
			if !okC {
				return
			}
			cmp := cmpVendorProdPairNocaseGo(kv, kp, vendor, product)
			r.seekIndexVendorProdRowidsGo(lc, vendor, product, limit, depth+1, out)
			if cmp > 0 || len(*out) >= limit {
				return
			}
			if cmp == 0 {
				*out = append(*out, rid)
			}
			idx++
		}
		if len(*out) < limit {
			r.seekIndexVendorProdRowidsGo(rightChild, vendor, product, limit, depth+1, out)
		}
		return
	}
	if pType == 0x0a {
		ptrBase := base + 8
		if ptrBase+cellCnt*2 > r.usableSize {
			return
		}
		lo, hi := 0, cellCnt
		for lo < hi {
			mid := (lo + hi) / 2
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+mid*2 : ptrBase+mid*2+2]))
			_, kv, kp, _, okC := r.decodeIndexCellGo(page, cOff, false)
			if !okC {
				return
			}
			if cmpVendorProdPairNocaseGo(kv, kp, vendor, product) < 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		for idx := lo; idx < cellCnt && len(*out) < limit; idx++ {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+idx*2 : ptrBase+idx*2+2]))
			_, kv, kp, rid, okC := r.decodeIndexCellGo(page, cOff, false)
			if !okC {
				return
			}
			cmp := cmpVendorProdPairNocaseGo(kv, kp, vendor, product)
			if cmp > 0 {
				break
			}
			if cmp == 0 {
				*out = append(*out, rid)
			}
		}
	}
}

func (r *sqliteBTreeReaderGo) queryCvesByVendorProdGo(vendor, product string, limit int) []sqliteCveRowGo {
	idxRoot, okI := r.roots["idx_cve_eco_pkg_ci"]
	tblRoot, okT := r.roots["cve_advisories"]
	if !okI || !okT {
		return nil
	}
	var rowids []int64
	r.seekIndexVendorProdRowidsGo(idxRoot, vendor, product, limit, 0, &rowids)
	if len(rowids) == 0 {
		return nil
	}
	out := make([]sqliteCveRowGo, 0, len(rowids))
	for _, rid := range rowids {
		cols, okR := r.seekTableRowByRowidGo(tblRoot, rid, 0)
		if !okR || len(cols) < 15 {
			continue
		}
		maxV := strings.TrimSpace(cols[5].asString())
		if maxV == "" || maxV == "*" {
			continue
		}
		out = append(out, sqliteCveRowGo{
			CveID:         cols[0].asString(),
			Vendor:        cols[1].asString(),
			Product:       cols[2].asString(),
			CPE23:         cols[3].asString(),
			MinVer:        cols[4].asString(),
			MaxVer:        maxV,
			CVSS:          cols[6].asFloat(),
			Severity:      cols[7].asString(),
			CWE:           cols[8].asString(),
			IsKEV:         cols[9].asInt64() == 1,
			RansomwareUse: cols[10].asString(),
			EPSS:          cols[11].asFloat(),
			Summary:       cols[12].asString(),
			Remediation:   cols[13].asString(),
			SPDX:          cols[14].asString(),
		})
	}
	return out
}

func (r *sqliteBTreeReaderGo) lookupEpssScoreByCveGo(cveID string) (float64, float64, bool) {
	if r == nil {
		return 0, 0, false
	}
	cid := strings.ToUpper(strings.TrimSpace(cveID))
	if !strings.HasPrefix(cid, "CVE-") {
		return 0, 0, false
	}
	tblRoot, okT := r.roots["epss_scores"]
	if !okT {
		return 0, 0, false
	}
	idxRoot, okI := r.roots["sqlite_autoindex_epss_scores_1"]
	useNocase := false
	if !okI {
		idxRoot, okI = r.roots["idx_epss_cve_ci"]
		useNocase = true
	}
	if !okI {
		return 0, 0, false
	}
	var rids []int64
	r.seekIndexSingleTextRowidsGo(idxRoot, cid, false, useNocase, 1, 0, &rids)
	if len(rids) == 0 {
		return 0, 0, false
	}
	cols, okR := r.seekTableRowByRowidGo(tblRoot, rids[0], 0)
	if !okR || len(cols) < 3 {
		return 0, 0, false
	}
	ep := math.Round(cols[1].asFloat()*100000.0) / 100000.0
	pct := math.Round(cols[2].asFloat()*100000.0) / 100000.0
	return ep, pct, true
}

func (r *sqliteBTreeReaderGo) hasFullEpssBtreeGo() bool {
	if r == nil {
		return false
	}
	tblRoot, okT := r.roots["epss_scores"]
	if !okT || tblRoot < 1 {
		return false
	}
	page, okP := r.readPageGo(tblRoot)
	if !okP {
		return false
	}
	base := 0
	if tblRoot == 1 {
		base = 100
	}
	return page[base] == 0x05
}

func (r *sqliteBTreeReaderGo) readDatasetManifestGo() map[string]int64 {
	res := make(map[string]int64, 16)
	mRoot, ok := r.roots["dataset_manifest"]
	if !ok {
		return res
	}
	r.walkTablePagesGo(mRoot, 0, func(_ int64, cols []sqliteValGo) bool {
		if len(cols) >= 4 {
			res[cols[0].asString()] = cols[3].asInt64()
		}
		return true
	})
	return res
}

func (r *sqliteBTreeReaderGo) loadDefensiveMitRulesGo(techSet map[string]bool, genericLimit int, techLimit int) []*YamlPluginRule {
	mitRoot, ok := r.roots["defensive_mit_nvts"]
	if !ok {
		return nil
	}
	var out []*YamlPluginRule
	genCnt := 0
	techCnt := 0
	r.walkTablePagesGo(mitRoot, 0, func(_ int64, cols []sqliteValGo) bool {
		if len(cols) < 8 {
			return true
		}
		tGate := strings.ToLower(strings.TrimSpace(cols[1].asString()))
		cvss := cols[3].asFloat()
		rJson := cols[7].asString()
		take := false
		if tGate != "*" && tGate != "" && techSet[tGate] && techCnt < techLimit {
			take = true
			techCnt++
		} else if tGate == "*" && cvss >= 8.5 && genCnt < genericLimit {
			take = true
			genCnt++
		}
		if take && rJson != "" {
			var rl YamlPluginRule
			if json.Unmarshal([]byte(rJson), &rl) == nil && rl.ID != "" {
				out = append(out, &rl)
			}
		}
		return techCnt < techLimit || genCnt < genericLimit
	})
	return out
}

func resolveDefaultIntelDbPathGo(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	if envP := strings.TrimSpace(os.Getenv("DEADHAND_INTEL_DB")); envP != "" {
		return envP
	}
	var cands []string
	if exeP, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exeP)
		cands = append(cands,
			filepath.Join(exeDir, "..", "..", "intel", "deadhand_intel.db"),
			filepath.Join(exeDir, "intel", "deadhand_intel.db"),
			filepath.Join(exeDir, "..", "share", "deadhand", "intel", "deadhand_intel.db"),
		)
	}
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, filepath.Join(wd, "intel", "deadhand_intel.db"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cands = append(cands,
			filepath.Join(home, ".local", "share", "deadhand", "intel", "deadhand_intel.db"),
			filepath.Join(home, ".local", "share", "deadhand", "intel", "deadhand_intel.db"),
		)
	}
	cands = append(cands, "/opt/deadhand/intel/deadhand_intel.db")
	for _, c := range cands {
		if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() {
			return filepath.Clean(c)
		}
	}
	return "intel/deadhand_intel.db"
}

func debCharOrderGo(ch int) int {
	if ch == '~' {
		return -2
	}
	if ch < 0 {
		return -1
	}
	if ch == '^' {
		return 0
	}
	if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
		return ch
	}
	return ch + 256
}

func cmpDebPartGo(a, b string) int {
	i, j := 0, 0
	la, lb := len(a), len(b)
	isDig := func(c byte) bool { return c >= '0' && c <= '9' }
	for i < la || j < lb {
		for (i < la && !isDig(a[i])) || (j < lb && !isDig(b[j])) {
			ca, cb := -1, -1
			if i < la && !isDig(a[i]) {
				ca = int(a[i])
			}
			if j < lb && !isDig(b[j]) {
				cb = int(b[j])
			}
			oa, ob := debCharOrderGo(ca), debCharOrderGo(cb)
			if oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
			if ca >= 0 {
				i++
			}
			if cb >= 0 {
				j++
			}
		}
		sa := i
		for i < la && isDig(a[i]) {
			i++
		}
		sb := j
		for j < lb && isDig(b[j]) {
			j++
		}
		for sa < i && a[sa] == '0' {
			sa++
		}
		for sb < j && b[sb] == '0' {
			sb++
		}
		da, db := a[sa:i], b[sb:j]
		if len(da) != len(db) {
			if len(da) < len(db) {
				return -1
			}
			return 1
		}
		if da != db {
			if da < db {
				return -1
			}
			return 1
		}
	}
	return 0
}

func splitDebEvrGo(v string) (int, string, string) {
	s := strings.TrimSpace(v)
	if at := strings.IndexByte(s, '@'); at > 0 {
		s = s[:at]
	}
	epoch := 0
	if col := strings.IndexByte(s, ':'); col > 0 {
		if ep, err := strconv.Atoi(s[:col]); err == nil && ep >= 0 {
			epoch = ep
			s = s[col+1:]
		}
	}
	sLow := strings.ToLower(s)
	for _, archSfx := range []string{".x86_64", ".aarch64", ".noarch", ".i686", ".ppc64le", ".s390x"} {
		if strings.HasSuffix(sLow, archSfx) && len(s) > len(archSfx) {
			s = s[:len(s)-len(archSfx)]
			break
		}
	}
	if hy := strings.LastIndexByte(s, '-'); hy >= 0 {
		return epoch, s[:hy], s[hy+1:]
	}
	return epoch, s, "0"
}

func compareDistroVerGo(v1, v2 string) int {
	e1, u1, r1 := splitDebEvrGo(v1)
	e2, u2, r2 := splitDebEvrGo(v2)
	if e1 != e2 {
		if e1 < e2 {
			return -1
		}
		return 1
	}
	if cu := cmpDebPartGo(u1, u2); cu != 0 {
		return cu
	}
	return cmpDebPartGo(r1, r2)
}

func isDistroComparableGo(inst, fixed string) bool {
	iLow := strings.ToLower(strings.TrimSpace(inst))
	fLow := strings.ToLower(strings.TrimSpace(fixed))
	if iLow == "" || fLow == "" || fLow == "*" || fLow == "0" || strings.HasPrefix(fLow, "0~") || strings.ContainsRune(fLow, ' ') {
		return false
	}
	if (strings.Contains(iLow, ".ksplice") && !strings.Contains(fLow, ".ksplice")) ||
		(strings.Contains(iLow, ".fips") && !strings.Contains(fLow, ".fips")) {
		return false
	}
	if ai := strings.IndexByte(iLow, '@'); ai > 0 {
		af := strings.IndexByte(fLow, '@')
		if af <= 0 || iLow[ai:] != fLow[af:] {
			return false
		}
	}
	return true
}

func detectOciDistroAndVendorsGo(osRel string) (string, []string) {
	var idVal, verVal, codeVal string
	for _, rawLn := range strings.Split(osRel, "\n") {
		ln := strings.TrimSpace(rawLn)
		if strings.HasPrefix(ln, "ID=") {
			idVal = strings.ToLower(strings.Trim(ln[3:], `"'`))
		} else if strings.HasPrefix(ln, "VERSION_ID=") {
			verVal = strings.ToLower(strings.Trim(ln[11:], `"'`))
		} else if strings.HasPrefix(ln, "VERSION_CODENAME=") {
			codeVal = strings.ToLower(strings.Trim(ln[17:], `"'`))
		}
	}
	switch idVal {
	case "debian":
		maj := strings.SplitN(verVal, ".", 2)[0]
		if maj == "" {
			switch codeVal {
			case "stretch":
				maj = "9"
			case "buster":
				maj = "10"
			case "bullseye":
				maj = "11"
			case "bookworm":
				maj = "12"
			case "trixie":
				maj = "13"
			case "forky":
				maj = "14"
			}
		}
		if maj != "" {
			return "debian:" + maj, []string{"Debian:" + maj}
		}
	case "ubuntu":
		if verVal != "" {
			return "ubuntu:" + verVal, []string{"Ubuntu:" + verVal + ":LTS", "Ubuntu:" + verVal}
		}
	case "alpine":
		parts := strings.Split(verVal, ".")
		if len(parts) >= 2 {
			xy := parts[0] + "." + parts[1]
			return "alpine:" + xy, []string{"Alpine:v" + xy, "Alpine:" + xy}
		}
	case "almalinux":
		maj := strings.SplitN(verVal, ".", 2)[0]
		if maj != "" {
			return "almalinux:" + maj, []string{"AlmaLinux:" + maj, "Rocky Linux:" + maj}
		}
	case "rocky":
		maj := strings.SplitN(verVal, ".", 2)[0]
		if maj != "" {
			return "rocky:" + maj, []string{"Rocky Linux:" + maj, "AlmaLinux:" + maj}
		}
	case "rhel":
		maj := strings.SplitN(verVal, ".", 2)[0]
		if maj != "" {
			return "rhel:" + maj, []string{
				"Red Hat:" + maj,
				"Red Hat:enterprise_linux:" + maj + "::baseos",
				"Red Hat:enterprise_linux:" + maj + "::appstream",
				"Rocky Linux:" + maj,
				"AlmaLinux:" + maj,
			}
		}
	case "ol", "oracle":
		maj := strings.SplitN(verVal, ".", 2)[0]
		if maj != "" {
			return "oracle:" + maj, []string{"Oracle Linux:" + maj, "Red Hat:" + maj, "Rocky Linux:" + maj, "AlmaLinux:" + maj}
		}
	case "sles", "suse", "opensuse-leap", "opensuse":
		maj := strings.SplitN(verVal, ".", 2)[0]
		if maj != "" {
			return "sles:" + maj, []string{"SUSE:SLES:" + maj, "openSUSE:Leap:" + maj}
		}
	case "amzn", "amazon":
		if strings.HasPrefix(verVal, "2023") {
			return "amazon:2023", []string{"Amazon Linux:2023"}
		}
		return "amazon:2", []string{"Amazon Linux:2"}
	case "freebsd":
		maj := strings.SplitN(verVal, ".", 2)[0]
		if maj != "" {
			return "freebsd:" + maj, []string{"FreeBSD:" + maj, "FreeBSD"}
		}
	case "wolfi":
		return "wolfi", []string{"Wolfi"}
	case "chainguard":
		return "chainguard", []string{"Chainguard"}
	}
	return "", nil
}

var standaloneBinToSrcGo = map[string]string{
	// OpenSSH / OpenSSL / TLS / Crypto
	"openssh-server": "openssh", "openssh-client": "openssh", "openssh-sftp-server": "openssh",
	"openssh-clients": "openssh", "openssh-keygen": "openssh",
	"libssl3": "openssl", "libssl1.1": "openssl", "libssl3t64": "openssl", "libcrypto3": "openssl",
	"openssl-libs": "openssl", "openssl-devel": "openssl", "libssl-dev": "openssl",
	"libgnutls30": "gnutls28", "libgnutls30t64": "gnutls28", "gnutls-utils": "gnutls",
	"libgcrypt20": "libgcrypt20", "libtasn1-6": "libtasn1-6", "libnettle8": "nettle",
	"libhogweed6": "nettle", "libp11-kit0": "p11-kit", "libgpg-error0": "libgpg-error",
	"gpgv": "gnupg2", "gpg": "gnupg2", "gnupg": "gnupg2", "dirmngr": "gnupg2", "gnupg-utils": "gnupg2",
	"libkrb5-3": "krb5", "libgssapi-krb5-2": "krb5", "libk5crypto3": "krb5",
	"libkrb5support0": "krb5", "krb5-libs": "krb5", "krb5-user": "krb5",
	"libssh-4": "libssh", "libssh2-1": "libssh2", "libssh2-1t64": "libssh2",

	// C Library / Core System / Compression / Base Libraries
	"libc6": "glibc", "libc-bin": "glibc", "libc6-dev": "glibc", "locales": "glibc",
	"libc-dev-bin": "glibc", "libc-l10n": "glibc", "glibc-common": "glibc",
	"glibc-minimal-langpack": "glibc", "musl-utils": "musl",
	"libsystemd0": "systemd", "libudev1": "systemd", "udev": "systemd", "systemd-sysv": "systemd",
	"systemd-libs": "systemd", "systemd-pam": "systemd", "systemd-udev": "systemd",
	"libpam0g": "pam", "libpam-modules": "pam", "libpam-modules-bin": "pam", "libpam-runtime": "pam",
	"login": "shadow", "passwd": "shadow", "login.defs": "shadow", "uidmap": "shadow",
	"bsdutils": "util-linux", "bsdextrautils": "util-linux", "mount": "util-linux",
	"util-linux": "util-linux", "util-linux-extra": "util-linux", "fdisk": "util-linux",
	"libblkid1": "util-linux", "libmount1": "util-linux", "libsmartcols1": "util-linux",
	"libuuid1": "util-linux", "libfdisk1": "util-linux", "eject": "util-linux", "rfkill": "util-linux",
	"libcom-err2": "e2fsprogs", "libext2fs2": "e2fsprogs", "libext2fs2t64": "e2fsprogs",
	"libss2": "e2fsprogs", "logsave": "e2fsprogs", "e2fsprogs-l10n": "e2fsprogs",
	"libsepol1": "libsepol", "libsepol2": "libsepol",
	"libselinux1": "libselinux", "libsemanage1": "libsemanage", "libsemanage2": "libsemanage",
	"libsemanage-common": "libsemanage",
	"libaudit1": "audit", "libaudit-common": "audit",
	"libcap2": "libcap2", "libcap2-bin": "libcap2", "libcap-ng0": "libcap-ng",
	"libseccomp2": "libseccomp", "libapparmor1": "apparmor",
	"libacl1": "acl", "libattr1": "attr",
	"libdebconfclient0": "cdebconf", "debconf-i18n": "debconf",
	"libapt-pkg6.0": "apt", "libapt-pkg6.0t64": "apt", "libapt-pkg7.0": "apt", "apt-utils": "apt",
	"zlib1g": "zlib", "zlib1g-dev": "zlib", "zlib-devel": "zlib",
	"liblzma5": "xz-utils", "xz-libs": "xz", "libzstd1": "libzstd",
	"libbz2-1.0": "bzip2", "bzip2-libs": "bzip2", "liblz4-1": "lz4",
	"libxxhash0": "xxhash", "libarchive13": "libarchive", "libarchive13t64": "libarchive",
	"libtinfo6": "ncurses", "libncurses6": "ncurses", "libncursesw6": "ncurses",
	"ncurses-bin": "ncurses", "ncurses-base": "ncurses",
	"libreadline8": "readline", "libreadline8t64": "readline", "readline-common": "readline",
	"libpcre2-8-0": "pcre2", "libpcre3": "pcre3",
	"libffi7": "libffi", "libffi8": "libffi", "libgmp10": "gmp",
	"libdb5.3": "db5.3", "libdb5.3t64": "db5.3",
	"libtirpc3": "libtirpc", "libtirpc3t64": "libtirpc", "libtirpc-common": "libtirpc",
	"libnsl2": "libnsl",
	"gcc-10-base": "gcc-10", "gcc-11-base": "gcc-11", "gcc-12-base": "gcc-12",
	"gcc-13-base": "gcc-13", "gcc-14-base": "gcc-14",
	"libgcc-s1": "gcc-12", "libstdc++6": "gcc-12",

	// Network / XML / DB / Runtime / Language Packages
	"libexpat1": "expat", "libexpat1-dev": "expat", "expat-libs": "expat",
	"libcurl4": "curl", "libcurl3-gnutls": "curl", "libcurl3-nss": "curl",
	"libcurl4t64": "curl", "libcurl": "curl",
	"libnghttp2-14": "nghttp2", "libbrotli1": "brotli", "libc-ares2": "c-ares",
	"libidn2-0": "libidn2", "libunistring2": "libunistring", "libunistring5": "libunistring",
	"libpsl5": "libpsl", "libpsl5t64": "libpsl", "librtmp1": "rtmpdump",
	"libldap-2.4-2": "openldap", "libldap-2.5-0": "openldap", "libldap2": "openldap",
	"libsasl2-2": "cyrus-sasl2", "libsasl2-modules-db": "cyrus-sasl2",
	"libsqlite3-0": "sqlite3", "libsqlite3-dev": "sqlite3", "sqlite-libs": "sqlite",
	"libxml2": "libxml2", "libxml2-utils": "libxml2", "libxml2-2": "libxml2",
	"libxml2-dev": "libxml2", "python3-libxml2": "libxml2", "libxslt1.1": "libxslt",
	"perl-base": "perl", "libperl5.32": "perl", "libperl5.34": "perl",
	"libperl5.36": "perl", "libperl5.38": "perl", "libperl5.40": "perl",
	"perl-modules-5.32": "perl", "perl-modules-5.34": "perl",
	"perl-modules-5.36": "perl", "perl-modules-5.40": "perl",
	"python3.9-minimal": "python3.9", "libpython3.9-minimal": "python3.9", "libpython3.9-stdlib": "python3.9",
	"python3.10-minimal": "python3.10", "libpython3.10-minimal": "python3.10", "libpython3.10-stdlib": "python3.10",
	"python3.11-minimal": "python3.11", "libpython3.11-minimal": "python3.11", "libpython3.11-stdlib": "python3.11",
	"python3.12-minimal": "python3.12", "libpython3.12-minimal": "python3.12", "libpython3.12-stdlib": "python3.12",
	"python3.13-minimal": "python3.13", "libpython3.13-minimal": "python3.13", "libpython3.13-stdlib": "python3.13",
	"python3-urllib3": "urllib3", "python3-cryptography": "python-cryptography",
	"python3-requests": "requests", "python3-jinja2": "jinja2", "python3-pil": "pillow",
	"python3-yaml": "pyyaml", "python3-werkzeug": "werkzeug", "python3-flask": "flask",
	"python3-django": "python-django", "python3-aiohttp": "python-aiohttp",
	"python3-tornado": "python-tornado", "python3-certifi": "python-certifi",
	"python3-setuptools": "setuptools", "python3-pip": "python-pip", "python3-lxml": "lxml",
	"python3-paramiko": "paramiko", "python3-jwt": "pyjwt", "python3-sqlparse": "sqlparse",

	// Daemons / Media / Server Packages
	"apache2": "apache2", "apache2-bin": "apache2", "apache2-data": "apache2", "apache2-utils": "apache2",
	"httpd": "httpd", "httpd-tools": "httpd", "httpd-core": "httpd", "httpd-filesystem": "httpd", "mod_ssl": "httpd",
	"nginx-core": "nginx", "nginx-full": "nginx", "nginx-common": "nginx", "nginx-extras": "nginx",
	"nginx-light": "nginx", "nginx-all-modules": "nginx",
	"redis-server": "redis", "redis-tools": "redis",
	"mariadb-server": "mariadb", "mariadb-client": "mariadb", "mariadb-common": "mariadb", "libmariadb3": "mariadb",
	"postgresql-common": "postgresql", "postgresql-client": "postgresql", "postgresql-server": "postgresql",
	"postgresql-libs": "postgresql", "libpq5": "postgresql",
	"exim4-base": "exim4", "exim4-daemon-light": "exim4", "exim4-daemon-heavy": "exim4", "exim4-config": "exim4",
	"bind9-libs": "bind9", "bind9-utils": "bind9", "bind9-host": "bind9", "bind9-dnsutils": "bind9",
	"bind-libs": "bind", "bind-tools": "bind", "bind-utils": "bind",
	"libpng16-16": "libpng1.6", "libpng16-16t64": "libpng1.6", "libpng-tools": "libpng1.6",
	"libjpeg62-turbo": "libjpeg-turbo", "libturbojpeg0": "libjpeg-turbo",
	"libtiff6": "tiff", "libtiff5": "tiff", "libtiff-tools": "tiff",
	"libwebp7": "libwebp", "libwebp6": "libwebp", "libwebpdemux2": "libwebp", "libwebpmux3": "libwebp",
	"libevent-2.1-7": "libevent", "libevent-2.1-7t64": "libevent", "libuv1": "libuv1",
	"libglib2.0-0": "glib2.0", "libglib2.0-0t64": "glib2.0",
	"libdbus-1-3": "dbus", "dbus-daemon": "dbus", "polkitd": "policykit-1",
	"libfreetype6": "freetype", "libfontconfig1": "fontconfig", "libcairo2": "cairo",
	"libpango-1.0-0": "pango1.0", "libgdk-pixbuf-2.0-0": "gdk-pixbuf", "libharfbuzz0b": "harfbuzz",
	"libpoppler-glib8": "poppler", "poppler-utils": "poppler", "libgs10": "ghostscript", "libgs9": "ghostscript",
	"imagemagick-6-common": "imagemagick", "libmagickcore-6.q16-6": "imagemagick",
	"libavcodec59": "ffmpeg", "libavformat59": "ffmpeg", "libavutil57": "ffmpeg",
	"libvpx7": "libvpx", "libaom3": "aom", "libdav1d6": "dav1d",
	"samba-common": "samba", "samba-libs": "samba", "smbclient": "samba", "libwbclient0": "samba",
	"clamav-daemon": "clamav", "clamav-freshclam": "clamav", "libclamav11": "clamav",
	"squid-common": "squid", "dovecot-core": "dovecot", "dovecot-imapd": "dovecot",
	"git-man": "git", "vim-common": "vim", "vim-tiny": "vim", "sudo-ldap": "sudo",
	"busybox-static": "busybox", "busybox-binsh": "busybox",
	"docker-ce-cli": "docker", "containerd.io": "containerd",
	"qemu-system-x86": "qemu", "qemu-utils": "qemu",
	"linux-image-amd64": "linux", "linux-libc-dev": "linux", "kernel-core": "kernel", "kernel-modules": "kernel",
}

var distroFallbackSuffixesGo = []string{
	"-bin", "-common", "-core", "-server", "-libs", "-utils", "-client", "-clients",
	"-daemon", "-data", "-dev", "-devel", "-minimal", "-stdlib", "-runtime", "-modules", "-tools",
}

func deriveFallbackDistroSourceStemsGo(binPkg string, seen map[string]bool) []string {
	var out []string
	for _, sfx := range distroFallbackSuffixesGo {
		if strings.HasSuffix(binPkg, sfx) && len(binPkg) > len(sfx)+1 {
			stem := binPkg[:len(binPkg)-len(sfx)]
			if !seen[stem] {
				seen[stem] = true
				out = append(out, stem)
			}
			if mapped, ok := standaloneBinToSrcGo[stem]; ok && !seen[mapped] {
				seen[mapped] = true
				out = append(out, mapped)
			}
		}
	}
	return out
}

func stripDebBinNmuForSrcGo(ver string, isDebOrUbuntu bool, hasExplicitSrcVer bool, isSrcLookup bool) string {
	if !isDebOrUbuntu || !isSrcLookup || hasExplicitSrcVer {
		return ver
	}
	idx := strings.LastIndex(ver, "+b")
	if idx <= 0 || idx+2 >= len(ver) {
		return ver
	}
	for i := idx + 2; i < len(ver); i++ {
		if ver[i] < '0' || ver[i] > '9' {
			return ver
		}
	}
	return ver[:idx]
}

func expandPypiCandidateNamesGo(pkg string) []string {
	low := strings.ToLower(strings.TrimSpace(pkg))
	if low == "" {
		return nil
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(low); i++ {
		c := low[i]
		if c == '-' || c == '_' || c == '.' {
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		} else {
			b.WriteByte(c)
			prevDash = false
		}
	}
	pepNorm := strings.Trim(b.String(), "-")
	cands := []string{low}
	addUniq := func(s string) {
		if s == "" {
			return
		}
		for _, ex := range cands {
			if ex == s {
				return
			}
		}
		cands = append(cands, s)
	}
	addUniq(pepNorm)
	addUniq(strings.ReplaceAll(pepNorm, "-", "_"))
	addUniq(strings.ReplaceAll(pepNorm, "-", "."))
	return cands
}

func sameDistroMajorMinorTrainGo(vA, vB string) bool {
	_, uA, _ := splitDebEvrGo(vA)
	_, uB, _ := splitDebEvrGo(vB)
	segA := strings.Split(strings.ToLower(strings.TrimSpace(uA)), ".")
	segB := strings.Split(strings.ToLower(strings.TrimSpace(uB)), ".")
	return len(segA) >= 2 && len(segB) >= 2 && segA[0] != "" && segA[0] == segB[0] && segA[1] == segB[1]
}

func alignEpochForDistroAdvExtGo(candVer, binVer, advVer string, isSrcLookup, isDebOrUbuntu bool) string {
	advCol := strings.IndexByte(advVer, ':')
	advHasEp := false
	advEp := ""
	if advCol > 0 {
		if _, err := strconv.Atoi(advVer[:advCol]); err == nil {
			advHasEp = true
			advEp = advVer[:advCol]
		}
	}
	candCol := strings.IndexByte(candVer, ':')
	candHasEp := false
	if candCol > 0 {
		if _, err := strconv.Atoi(candVer[:candCol]); err == nil {
			candHasEp = true
		}
	}
	if advHasEp && !candHasEp {
		if bCol := strings.IndexByte(binVer, ':'); bCol > 0 {
			if _, err := strconv.Atoi(binVer[:bCol]); err == nil {
				binEp := binVer[:bCol]
				if isDebOrUbuntu || binEp == advEp {
					return binEp + ":" + candVer
				}
			}
		}
		if !isDebOrUbuntu && isSrcLookup && sameDistroMajorMinorTrainGo(candVer, advVer[advCol+1:]) {
			return advEp + ":" + candVer
		}
	} else if !advHasEp && candHasEp && isSrcLookup {
		return candVer[candCol+1:]
	}
	return candVer
}

func alignEpochForDistroAdvGo(candVer string, binVer string, advVer string, isSrcLookup bool) string {
	return alignEpochForDistroAdvExtGo(candVer, binVer, advVer, isSrcLookup, true)
}

func normalizeScaEcosystemNameGo(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "go", "golang":
		return "Go"
	case "pypi", "python":
		return "PyPI"
	case "npm":
		return "npm"
	case "crates.io", "cargo", "crates", "rust":
		return "crates.io"
	case "maven":
		return "Maven"
	case "nuget":
		return "NuGet"
	case "packagist", "composer":
		return "Packagist"
	case "rubygems", "gem":
		return "RubyGems"
	case "pub":
		return "Pub"
	case "hex":
		return "Hex"
	}
	return strings.TrimSpace(eco)
}

func splitGoModuleMajorSuffixGo(modPath string) (string, int, bool) {
	sl := strings.LastIndexByte(modPath, '/')
	if sl <= 0 || sl+2 >= len(modPath) || modPath[sl+1] != 'v' {
		return "", 0, false
	}
	numStr := modPath[sl+2:]
	for i := 0; i < len(numStr); i++ {
		if numStr[i] < '0' || numStr[i] > '9' {
			return "", 0, false
		}
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 2 {
		return "", 0, false
	}
	return modPath[:sl], n, true
}

func expandScaPackageCandidatesGo(rawEco, rawPkg, rawVer string) (string, string, []string) {
	eco := normalizeScaEcosystemNameGo(rawEco)
	pkg := strings.TrimSpace(rawPkg)
	if eco == "" || pkg == "" {
		return "", "", nil
	}
	var cands []string
	addUniq := func(s string) {
		t := strings.TrimSpace(s)
		if t == "" {
			return
		}
		for _, ex := range cands {
			if ex == t {
				return
			}
		}
		cands = append(cands, t)
	}
	switch eco {
	case "Go":
		if strings.EqualFold(pkg, "go") || strings.EqualFold(pkg, "stdlib") {
			pkg = "stdlib"
			addUniq("stdlib")
		} else {
			addUniq(pkg)
			if baseP, _, hasVN := splitGoModuleMajorSuffixGo(pkg); hasVN {
				addUniq(baseP)
			} else if tup, okT := parseSimpleSemverTupleExtGo(normalizeScaAdvisoryVerGo(rawVer, false), true); okT && tup[0] >= 2 {
				addUniq(fmt.Sprintf("%s/v%d", pkg, tup[0]))
			}
		}
	case "PyPI":
		pkg = strings.ToLower(pkg)
		for _, c := range expandPypiCandidateNamesGo(pkg) {
			addUniq(c)
		}
	case "npm":
		pkg = strings.ToLower(decodeScaNpmPkgNameGo(pkg))
		addUniq(pkg)
	case "crates.io":
		pkg = strings.ToLower(pkg)
		addUniq(pkg)
		addUniq(strings.ReplaceAll(pkg, "_", "-"))
		addUniq(strings.ReplaceAll(pkg, "-", "_"))
	case "Maven":
		pkg = strings.ReplaceAll(pkg, "/", ":")
		addUniq(pkg)
		addUniq(strings.ToLower(pkg))
	case "NuGet":
		addUniq(pkg)
	case "Packagist":
		dec := strings.ReplaceAll(strings.ReplaceAll(pkg, "%2f", "/"), "%2F", "/")
		pkg = strings.ToLower(dec)
		addUniq(pkg)
	case "RubyGems":
		pkg = strings.ToLower(pkg)
		addUniq(pkg)
	default:
		addUniq(pkg)
	}
	return eco, pkg, cands
}

func mapPurlEcoToVendorGo(purl string) (string, string) {
	p := strings.TrimPrefix(strings.TrimSpace(purl), "pkg:")
	sl := strings.IndexByte(p, '/')
	if sl <= 0 {
		return "", ""
	}
	kind := strings.ToLower(p[:sl])
	rest := p[sl+1:]
	if at := strings.LastIndexByte(rest, '@'); at > 0 {
		rest = rest[:at]
	}
	switch kind {
	case "pypi":
		return "PyPI", strings.ToLower(rest)
	case "npm":
		return "npm", strings.ToLower(decodeScaNpmPkgNameGo(rest))
	case "golang":
		return "Go", rest
	case "cargo":
		return "crates.io", strings.ToLower(rest)
	case "gem":
		return "RubyGems", strings.ToLower(rest)
	case "composer":
		dec := strings.ReplaceAll(strings.ReplaceAll(rest, "%2f", "/"), "%2F", "/")
		return "Packagist", strings.ToLower(dec)
	case "nuget":
		return "NuGet", rest
	case "maven":
		return "Maven", strings.ReplaceAll(rest, "/", ":")
	}
	return "", ""
}

func normalizeScaAdvisoryVerGo(raw string, isMin bool) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimLeft(s, "<>=")
	s = strings.TrimSpace(s)
	s = stripRubyGemPlatformSuffixGo(s)
	if plusIdx := strings.IndexByte(s, '+'); plusIdx > 0 {
		s = s[:plusIdx]
	}
	if len(s) >= 2 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	if isMin {
		if s == "" || s == "*" || s == "0" || s == "0.0.0-0" {
			return "0.0.0"
		}
		if strings.HasSuffix(s, "-0") && len(s) > 2 {
			s = strings.TrimSuffix(s, "-0")
		}
	}
	low := strings.ToLower(s)
	for _, suf := range []string{
		".final", "-final", ".release", "-release", ".ga", "-ga",
		"-jre8", "-jre11", "-jre", "-android",
	} {
		if strings.HasSuffix(low, suf) && len(s) > len(suf) {
			s = s[:len(s)-len(suf)]
			low = strings.ToLower(s)
			break
		}
	}
	if vIdx := strings.LastIndex(low, ".v20"); vIdx > 0 {
		allDigits := true
		for i := vIdx + 2; i < len(low); i++ {
			if low[i] < '0' || low[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits && len(low)-(vIdx+2) >= 6 {
			s = s[:vIdx]
		}
	}
	return s
}

func extractGitPseudoTimestampGo(s string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(s))
	if plus := strings.IndexByte(low, '+'); plus > 0 {
		low = low[:plus]
	}
	parts := strings.Split(low, "-")
	if len(parts) < 3 {
		return "", false
	}
	sha := parts[len(parts)-1]
	if len(sha) < 7 {
		return "", false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", false
		}
	}
	tsSeg := parts[len(parts)-2]
	if dot := strings.LastIndexByte(tsSeg, '.'); dot >= 0 {
		tsSeg = tsSeg[dot+1:]
	}
	if len(tsSeg) != 14 {
		return "", false
	}
	for i := 0; i < 14; i++ {
		if tsSeg[i] < '0' || tsSeg[i] > '9' {
			return "", false
		}
	}
	return tsSeg, true
}

func isGitPseudoSemverGo(s string) bool {
	_, ok := extractGitPseudoTimestampGo(s)
	return ok
}

func auditOciStandaloneGo(target string, intelDbPath string, proxyURL string, insecureHTTP bool) (*StandaloneOciAuditReportGo, error) {
	t0 := time.Now()
	dbPath := resolveDefaultIntelDbPathGo(intelDbPath)
	rd, err := openSqliteBTreeReaderGo(dbPath)
	if err != nil {
		return nil, fmt.Errorf("intel_db_open_failed (%s): %w", dbPath, err)
	}
	defer rd.Close()

	var cat OciArchiveInspectReportGo
	trimmed := strings.TrimSpace(target)
	lowTrim := strings.ToLower(trimmed)
	isLocalOciTar := false
	if strings.HasPrefix(lowTrim, "oci://") {
		candLocal := strings.TrimSpace(trimmed[6:])
		if fi, stErr := os.Lstat(candLocal); stErr == nil && fi.Mode().IsRegular() {
			trimmed = candLocal
			isLocalOciTar = true
		}
	}
	if !isLocalOciTar && (strings.HasPrefix(lowTrim, "oci://") || strings.HasPrefix(lowTrim, "docker://") || strings.HasPrefix(lowTrim, "oci-registry://")) {
		ref := trimmed
		if strings.HasPrefix(lowTrim, "docker://") {
			ref = "oci://" + ref[9:]
		} else if strings.HasPrefix(lowTrim, "oci-registry://") {
			ref = "oci://" + ref[15:]
		}
		cat = InspectOciRegistryGo(OciRegistryInspectReqGo{
			ImageRef:      ref,
			ProxyURL:      proxyURL,
			VerifyTLS:     !insecureHTTP,
			InsecureHTTP:  insecureHTTP,
			TimeoutMs:     15000,
			MaxLayerBytes: 256 * 1024 * 1024,
		})
	} else {
		cat = InspectOciArchiveGo(OciArchiveInspectReqGo{ArchivePath: trimmed})
	}
	if !cat.OK {
		return nil, fmt.Errorf("oci_catalog_failed: %s", cat.Error)
	}

	distroID, vendors := detectOciDistroAndVendorsGo(cat.OsRelease)
	isDebOrUbuntu := strings.HasPrefix(distroID, "debian:") || strings.HasPrefix(distroID, "ubuntu:")
	var vulns []StandaloneOciVulnFindingGo
	seenSrcFixIdx := make(map[string]int)
	cveIntelCache := make(map[string]OciCveIntelMetaGo, 256)
	hasFullEpss := rd.hasFullEpssBtreeGo()
	resolveCveIntel := func(cid string, rowEpss float64, rowKev bool) OciCveIntelMetaGo {
		cu := strings.ToUpper(strings.TrimSpace(cid))
		if prev, ok := cveIntelCache[cu]; ok {
			if rowKev && !prev.IsKEV {
				prev.IsKEV = true
				cveIntelCache[cu] = prev
			}
			return prev
		}
		ep, pct, okE := rd.lookupEpssScoreByCveGo(cu)
		if !okE && !hasFullEpss && rowEpss > 0 {
			ep = math.Round(rowEpss*100000.0) / 100000.0
		}
		meta := OciCveIntelMetaGo{
			EPSS:           ep,
			EpssPercentile: pct,
			IsKEV:          rowKev,
		}
		cveIntelCache[cu] = meta
		return meta
	}

	if len(vendors) > 0 && cat.PackagesText != "" {
		for _, rawLn := range strings.Split(cat.PackagesText, "\n") {
			fields := strings.Fields(rawLn)
			if len(fields) < 2 {
				continue
			}
			binPkg := strings.ToLower(strings.SplitN(fields[0], ":", 2)[0])
			binVer := fields[1]
			srcPkg := ""
			srcVer := binVer
			hasExplicitSrc := false
			hasExplicitSrcVer := false
			if len(fields) >= 4 {
				srcPkg = strings.ToLower(strings.SplitN(fields[2], ":", 2)[0])
				srcVer = fields[3]
				hasExplicitSrc = srcPkg != ""
				hasExplicitSrcVer = hasExplicitSrc && srcVer != ""
			} else if len(fields) == 3 {
				srcPkg = strings.ToLower(strings.SplitN(fields[2], ":", 2)[0])
				hasExplicitSrc = srcPkg != ""
			}
			type pkgCandGo struct {
				prod   string
				cmpVer string
			}
			var primaryCands []pkgCandGo
			seenCandProd := make(map[string]bool, 4)
			if hasExplicitSrc {
				seenCandProd[srcPkg] = true
				primaryCands = append(primaryCands, pkgCandGo{srcPkg, srcVer})
			}
			if !seenCandProd[binPkg] {
				seenCandProd[binPkg] = true
				primaryCands = append(primaryCands, pkgCandGo{binPkg, binVer})
			}
			if alias, ok := standaloneBinToSrcGo[binPkg]; ok && alias != "" && !seenCandProd[alias] {
				seenCandProd[alias] = true
				primaryCands = append(primaryCands, pkgCandGo{alias, binVer})
			}
			var fallbackCands []pkgCandGo
			for _, stem := range deriveFallbackDistroSourceStemsGo(binPkg, seenCandProd) {
				fallbackCands = append(fallbackCands, pkgCandGo{stem, binVer})
			}

			var hitCves []string
			seenCve := make(map[string]bool)
			bestFix := ""
			bestCvss := 0.0
			bestCwe := "CWE-1104"
			matchedSrc := srcPkg
			if matchedSrc == "" {
				matchedSrc = standaloneBinToSrcGo[binPkg]
			}
			usedVer := binVer

			evalCandGroup := func(group []pkgCandGo) {
				for _, cand := range group {
					isSrcLookup := cand.prod != binPkg || (hasExplicitSrcVer && cand.cmpVer != binVer)
					baseCandVer := stripDebBinNmuForSrcGo(
						cand.cmpVer, isDebOrUbuntu, hasExplicitSrcVer && cand.prod == srcPkg, isSrcLookup,
					)
					for _, vend := range vendors {
						rows := rd.queryCvesByVendorProdGo(vend, cand.prod, 2500)
						for _, rw := range rows {
							effVer := alignEpochForDistroAdvExtGo(baseCandVer, binVer, rw.MaxVer, isSrcLookup, isDebOrUbuntu)
							if !isDistroComparableGo(effVer, rw.MaxVer) {
								continue
							}
							if rw.MinVer != "" && rw.MinVer != "*" && rw.MinVer != "0" {
								effMin := alignEpochForDistroAdvExtGo(baseCandVer, binVer, rw.MinVer, isSrcLookup, isDebOrUbuntu)
								if !isDistroComparableGo(effMin, rw.MinVer) || compareDistroVerGo(effMin, rw.MinVer) < 0 {
									continue
								}
							}
							if compareDistroVerGo(effVer, rw.MaxVer) < 0 {
								_ = resolveCveIntel(rw.CveID, rw.EPSS, rw.IsKEV)
								if !seenCve[rw.CveID] {
									seenCve[rw.CveID] = true
									hitCves = append(hitCves, rw.CveID)
								}
								if bestFix == "" || compareDistroVerGo(bestFix, rw.MaxVer) < 0 {
									bestFix = rw.MaxVer
								}
								if rw.CVSS > bestCvss {
									bestCvss = rw.CVSS
									if strings.HasPrefix(rw.CWE, "CWE-") {
										bestCwe = rw.CWE
									}
								}
								if matchedSrc == "" || cand.prod != binPkg {
									matchedSrc = cand.prod
								}
								usedVer = effVer
							}
						}
					}
				}
			}

			evalCandGroup(primaryCands)
			if len(hitCves) == 0 && len(fallbackCands) > 0 {
				evalCandGroup(fallbackCands)
			}

			if len(hitCves) > 0 && bestFix != "" {
				canonSrc := matchedSrc
				if canonSrc == "" {
					canonSrc = binPkg
				}
				if bestCvss <= 0 {
					bestCvss = 7.5
				}
				sev := "Medium"
				if bestCvss >= 9.0 {
					sev = "Critical"
				} else if bestCvss >= 7.0 {
					sev = "High"
				}
				if len(hitCves) > 512 {
					hitCves = hitCves[:512]
				}
				maxEpss, maxPct := 0.0, 0.0
				anyKev := false
				for _, hc := range hitCves {
					cm := cveIntelCache[strings.ToUpper(hc)]
					if cm.EPSS > maxEpss {
						maxEpss = cm.EPSS
					}
					if cm.EpssPercentile > maxPct {
						maxPct = cm.EpssPercentile
					}
					if cm.IsKEV {
						anyKev = true
					}
				}
				dedupKey := canonSrc + "|" + bestFix
				if exIdx, exists := seenSrcFixIdx[dedupKey]; exists {
					exCveSet := make(map[string]bool, len(vulns[exIdx].CVEs))
					for _, ec := range vulns[exIdx].CVEs {
						exCveSet[ec] = true
					}
					for _, nc := range hitCves {
						if !exCveSet[nc] && len(vulns[exIdx].CVEs) < 512 {
							exCveSet[nc] = true
							vulns[exIdx].CVEs = append(vulns[exIdx].CVEs, nc)
						}
					}
					if bestCvss > vulns[exIdx].CVSS {
						vulns[exIdx].CVSS = bestCvss
						vulns[exIdx].Severity = sev
						vulns[exIdx].CWE = bestCwe
					}
					if maxEpss > vulns[exIdx].EPSS {
						vulns[exIdx].EPSS = maxEpss
					}
					if maxPct > vulns[exIdx].EpssPercentile {
						vulns[exIdx].EpssPercentile = maxPct
					}
					if anyKev {
						vulns[exIdx].IsKEV = true
					}
					continue
				}
				seenSrcFixIdx[dedupKey] = len(vulns)
				vulns = append(vulns, StandaloneOciVulnFindingGo{
					Distro:           distroID,
					Package:          binPkg,
					SourcePackage:    canonSrc,
					InstalledVersion: usedVer,
					BinaryVersion:    binVer,
					FixedVersion:     bestFix,
					CVEs:             hitCves,
					Severity:         sev,
					CVSS:             bestCvss,
					EPSS:             maxEpss,
					EpssPercentile:   maxPct,
					IsKEV:            anyKev,
					CWE:              bestCwe,
					QoD:              97,
					Remediation:      fmt.Sprintf("Upgrade %s (%s) to >= %s", binPkg, canonSrc, bestFix),
				})
			}
		}
	}

	for _, dep := range cat.Dependencies {
		rawEco := strings.TrimSpace(dep.Ecosystem)
		rawPkg := strings.TrimSpace(dep.Package)
		if rawEco == "" || rawPkg == "" {
			rawEco, rawPkg = mapPurlEcoToVendorGo(dep.Purl)
		}
		ver := strings.TrimSpace(dep.Version)
		eco, pkg, candPkgs := expandScaPackageCandidatesGo(rawEco, rawPkg, ver)
		if eco == "" || pkg == "" || ver == "" || len(candPkgs) == 0 {
			continue
		}
		var dCves []string
		seenD := make(map[string]bool)
		bestFix := ""
		bestCvss := 0.0
		bestCwe := "CWE-1104"
		for _, cPkg := range candPkgs {
			rows := rd.queryCvesByVendorProdGo(eco, cPkg, 2048)
			for _, rw := range rows {
				if compareSemverSimpleGo(ver, rw.MinVer, rw.MaxVer) {
					_ = resolveCveIntel(rw.CveID, rw.EPSS, rw.IsKEV)
					if !seenD[rw.CveID] {
						seenD[rw.CveID] = true
						dCves = append(dCves, rw.CveID)
					}
					candFix := normalizeScaAdvisoryVerGo(rw.MaxVer, false)
					if strings.HasPrefix(strings.TrimSpace(rw.MaxVer), "<=") && candFix != "" {
						if bumped := bumpLastAffectedSemverGo(candFix); bumped != "" {
							candFix = bumped
						}
					}
					if candFix != "" {
						if bestFix == "" {
							bestFix = candFix
						} else if tCand, ok1 := parseSimpleSemverTupleExtGo(candFix, true); ok1 {
							if tBest, ok2 := parseSimpleSemverTupleExtGo(bestFix, true); ok2 && cmpTuple5Go(tCand, tBest) > 0 {
								bestFix = candFix
							}
						}
					}
					if rw.CVSS > bestCvss {
						bestCvss = rw.CVSS
						if strings.HasPrefix(rw.CWE, "CWE-") {
							bestCwe = rw.CWE
						}
					}
				}
			}
		}
		if len(dCves) > 0 {
			if bestCvss <= 0 {
				bestCvss = 7.5
			}
			sev := "Medium"
			if bestCvss >= 9.0 {
				sev = "Critical"
			} else if bestCvss >= 7.0 {
				sev = "High"
			}
			if len(dCves) > 512 {
				dCves = dCves[:512]
			}
			maxEpss, maxPct := 0.0, 0.0
			anyKev := false
			for _, dc := range dCves {
				cm := cveIntelCache[strings.ToUpper(dc)]
				if cm.EPSS > maxEpss {
					maxEpss = cm.EPSS
				}
				if cm.EpssPercentile > maxPct {
					maxPct = cm.EpssPercentile
				}
				if cm.IsKEV {
					anyKev = true
				}
			}
			vulns = append(vulns, StandaloneOciVulnFindingGo{
				Distro:           eco,
				Package:          pkg,
				SourcePackage:    pkg,
				InstalledVersion: ver,
				FixedVersion:     bestFix,
				CVEs:             dCves,
				Severity:         sev,
				CVSS:             bestCvss,
				EPSS:             maxEpss,
				EpssPercentile:   maxPct,
				IsKEV:            anyKev,
				CWE:              bestCwe,
				QoD:              95,
				Remediation:      fmt.Sprintf("Upgrade %s package %s to >= %s", eco, pkg, bestFix),
			})
		}
	}

	sort.Slice(vulns, func(i, j int) bool {
		if vulns[i].CVSS != vulns[j].CVSS {
			return vulns[i].CVSS > vulns[j].CVSS
		}
		return vulns[i].Package < vulns[j].Package
	})

	crit, high, med := 0, 0, 0
	for _, v := range vulns {
		switch v.Severity {
		case "Critical":
			crit++
		case "High":
			high++
		default:
			med++
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return &StandaloneOciAuditReportGo{
		ABI:             1000,
		Engine:          "deadhand-go-standalone-cgo0",
		IntelFormat:     "SQLite format 3 B-Tree (pure-Go io.ReaderAt O(log N) index seek)",
		IntelDBPath:     dbPath,
		Target:          trimmed,
		DistroID:        distroID,
		LayerCount:      cat.LayerCount,
		PackagesScanned: cat.PackageCount,
		DepsScanned:     len(cat.Dependencies),
		RunsAsRoot:      cat.RunsAsRoot,
		FindingsCount:   len(vulns),
		CriticalCount:   crit,
		HighCount:       high,
		MediumCount:     med,
		ElapsedMs:       float64(time.Since(t0).Microseconds()) / 1000.0,
		PeakHeapMB:      math.Round((float64(ms.Sys)/(1024.0*1024.0))*100.0) / 100.0,
		Vulnerabilities: vulns,
		RawPackagesText: cat.PackagesText,
		RawDependencies: cat.Dependencies,
		CveIntel:        cveIntelCache,
	}, nil
}

func extractPreOrdinalGo(rest string) int {
	s := strings.TrimLeft(rest, ".-_")
	dEnd := 0
	for dEnd < len(s) && s[dEnd] >= '0' && s[dEnd] <= '9' {
		dEnd++
	}
	if dEnd == 0 {
		return 0
	}
	n, err := strconv.Atoi(s[:dEnd])
	if err != nil || n < 0 {
		return 0
	}
	if n > 89 {
		return 89
	}
	return n
}

func classifyPreReleaseTagRankGo(preTag string, isInline bool) int {
	p := strings.ToLower(strings.TrimSpace(preTag))
	if p == "" {
		return 0
	}
	switch {
	case strings.HasPrefix(p, "nightly") || strings.HasPrefix(p, "canary"):
		if strings.HasPrefix(p, "nightly") {
			return -450 + extractPreOrdinalGo(p[7:])
		}
		return -450 + extractPreOrdinalGo(p[6:])
	case strings.HasPrefix(p, "dev"):
		return -400 + extractPreOrdinalGo(p[3:])
	case strings.HasPrefix(p, "alpha"):
		return -300 + extractPreOrdinalGo(p[5:])
	case strings.HasPrefix(p, "beta"):
		return -200 + extractPreOrdinalGo(p[4:])
	case strings.HasPrefix(p, "milestone"):
		return -150 + extractPreOrdinalGo(p[9:])
	case strings.HasPrefix(p, "preview"):
		return -150 + extractPreOrdinalGo(p[7:])
	case strings.HasPrefix(p, "pre"):
		return -150 + extractPreOrdinalGo(p[3:])
	case strings.HasPrefix(p, "rc"):
		return -100 + extractPreOrdinalGo(p[2:])
	case strings.HasPrefix(p, "cr") && (len(p) == 2 || p[2] == '.' || p[2] == '-' || p[2] == '_' || (p[2] >= '0' && p[2] <= '9')):
		return -100 + extractPreOrdinalGo(p[2:])
	}
	if isInline {
		if len(p) == 1 && p[0] >= 'a' && p[0] <= 'z' {
			return int(p[0] - 'a' + 1)
		}
		if len(p) >= 2 && p[1] >= '0' && p[1] <= '9' {
			switch p[0] {
			case 'a':
				return -300 + extractPreOrdinalGo(p[1:])
			case 'b':
				return -200 + extractPreOrdinalGo(p[1:])
			case 'm':
				return -150 + extractPreOrdinalGo(p[1:])
			}
		}
		return 0
	}
	if len(p) == 1 || p[1] == '.' || p[1] == '-' || p[1] == '_' || (p[1] >= '0' && p[1] <= '9') {
		switch p[0] {
		case 'a':
			return -300 + extractPreOrdinalGo(p[1:])
		case 'b':
			return -200 + extractPreOrdinalGo(p[1:])
		case 'm':
			return -150 + extractPreOrdinalGo(p[1:])
		}
	}
	return 0
}

func parseSimpleSemverTupleExtGo(v string, allowSinglePart bool) ([5]int, bool) {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	preRank := 0
	hasHyphenPre := false
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		hasHyphenPre = true
		preRank = classifyPreReleaseTagRankGo(s[idx+1:], false)
		if preRank == 0 {
			return [5]int{}, false
		}
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	postRank := 0
	if !hasHyphenPre {
		for k := 1; k < len(parts); k++ {
			segK := parts[k]
			if len(segK) > 0 && (segK[0] < '0' || segK[0] > '9') {
				dotTail := strings.Join(parts[k:], ".")
				if r := classifyPreReleaseTagRankGo(dotTail, false); r != 0 {
					preRank = r
					hasHyphenPre = true
					parts = parts[:k]
					break
				}
				if strings.HasPrefix(dotTail, "post") {
					postRank = extractPreOrdinalGo(dotTail[4:])
					if postRank == 0 {
						postRank = 1
					}
					parts = parts[:k]
					break
				}
				return [5]int{}, false
			}
		}
	}
	minParts := 2
	if allowSinglePart {
		minParts = 1
	}
	if len(parts) < minParts || len(parts) > 4 {
		return [5]int{}, false
	}
	var out [5]int
	for i := 0; i < len(parts) && i < 4; i++ {
		seg := parts[i]
		if i == len(parts)-1 && !hasHyphenPre && preRank == 0 {
			dEnd := 0
			for dEnd < len(seg) && seg[dEnd] >= '0' && seg[dEnd] <= '9' {
				dEnd++
			}
			if dEnd > 0 && dEnd < len(seg) {
				if r := classifyPreReleaseTagRankGo(seg[dEnd:], true); r != 0 {
					preRank = r
					seg = seg[:dEnd]
				}
			}
		}
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 {
			return [5]int{}, false
		}
		out[i] = n
	}
	if postRank > 0 && len(parts) <= 3 && out[3] == 0 {
		out[3] = postRank
	}
	out[4] = preRank
	return out, true
}

func parseSimpleSemverTupleGo(v string) ([5]int, bool) {
	return parseSimpleSemverTupleExtGo(v, false)
}

func cmpTuple5Go(a, b [5]int) int {
	for i := 0; i < 5; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func compareSemverSimpleGo(ver, minV, maxV string) bool {
	verIsPseudo := isGitPseudoSemverGo(ver)
	maxIsPseudo := isGitPseudoSemverGo(maxV)
	if verIsPseudo || maxIsPseudo {
		if !verIsPseudo || !maxIsPseudo {
			return false
		}
		tsV, _ := extractGitPseudoTimestampGo(ver)
		tsM, _ := extractGitPseudoTimestampGo(maxV)
		rawMinP := strings.TrimSpace(minV)
		if rawMinP != "" && rawMinP != "*" && rawMinP != "0" {
			tsMin, okMinP := extractGitPseudoTimestampGo(normalizeScaAdvisoryVerGo(rawMinP, true))
			if !okMinP || tsV < tsMin {
				return false
			}
		}
		if strings.HasPrefix(strings.TrimSpace(maxV), "<=") {
			return tsV <= tsM
		}
		return tsV < tsM
	}
	verNorm := normalizeScaAdvisoryVerGo(ver, false)
	cur, okC := parseSimpleSemverTupleExtGo(verNorm, false)
	rawMax := strings.TrimSpace(maxV)
	if rawMax == "" || rawMax == "*" {
		return false
	}
	maxInc := strings.HasPrefix(rawMax, "<=")
	mxClean := normalizeScaAdvisoryVerGo(rawMax, false)
	mx, okM := parseSimpleSemverTupleExtGo(mxClean, true)
	if !okC || !okM {
		return false
	}
	rawMin := strings.TrimSpace(minV)
	if (rawMin == "" || rawMin == "*" || rawMin == "0") && mx[4] < 0 && cur[4] >= 0 {
		return false
	}
	mnClean := normalizeScaAdvisoryVerGo(rawMin, true)
	if mnClean != "" && mnClean != "0.0.0" {
		if isGitPseudoSemverGo(mnClean) {
			return false
		}
		mn, okN := parseSimpleSemverTupleExtGo(mnClean, true)
		if !okN || cmpTuple5Go(cur, mn) < 0 {
			return false
		}
	}
	if maxInc {
		return cmpTuple5Go(cur, mx) <= 0
	}
	return cmpTuple5Go(cur, mx) < 0
}

func printStandaloneHelpGo() {
	fmt.Println("DEADHAND v0.1.0 Standalone Zero-Python Static Security Engine (ABI=1000, CGO_ENABLED=0)")
	fmt.Println("Usage:")
	fmt.Println("  deadhand-core audit <target | --manifest FILE> [--bola-mode readonly] [--proxy url] [--json]")
	fmt.Println("  deadhand-core doctor [--intel-db path] [--json]")
	fmt.Println("  deadhand-core oci <image.tar | oci://registry/repo:tag> [--intel-db path] [--sarif out.sarif] [--sbom out.cdx.json] [--json]")
	fmt.Println("  deadhand-core scan <host_or_url> [--ports 22,80,443,6379] [--canary-listen auto] [--proxy url] [--sarif out.sarif] [--json]")
	fmt.Println("  deadhand-core bola --url <endpoint> --role-a <hdr> --role-b <hdr> [--proxy url] [--sarif out.sarif] [--json]")
	fmt.Println("  deadhand-core sync-db [--url <bundle.sqlite.gz>] [--intel-db dest] [--sha256 hex] [--proxy url] [--json]")
	fmt.Println("  deadhand-core bundle-db [--intel-db src] --out <deadhand-intel-db.sqlite.gz> [--json]")
}

type standaloneSieveManifestGo struct {
	Name             string                   `json:"name"`
	BolaMode         string                   `json:"bola_mode"`
	ProxyURL         string                   `json:"proxy_url"`
	InScope          []string                 `json:"in_scope"`
	OutOfScope       []string                 `json:"out_of_scope"`
	PerimeterTargets []json.RawMessage        `json:"perimeter_targets"`
	OciTargets       []string                 `json:"oci_targets"`
	SourceTargets    []string                 `json:"source_targets"`
	K8sTargets       []map[string]any         `json:"k8s_targets"`
	CloudTargets     []map[string]any         `json:"cloud_targets"`
	ApiTargets       []ApiCrudBolaRequestGo   `json:"api_targets"`
	Scope            struct {
		Domains    []string `json:"domains"`
		URLs       []string `json:"urls"`
		Hosts      []string `json:"hosts"`
		CIDRs      []string `json:"cidrs"`
		InScope    []string `json:"in_scope"`
		OutOfScope []string `json:"out_of_scope"`
	} `json:"scope"`
	Sources struct {
		Repositories  []string         `json:"repositories"`
		Containers    []string         `json:"containers"`
		Kubernetes    []json.RawMessage `json:"kubernetes"`
		CloudAccounts []map[string]any `json:"cloud_accounts"`
	} `json:"sources"`
}

func parseSimpleYamlSieveManifestGo(rawText string) (*standaloneSieveManifestGo, error) {
	out := &standaloneSieveManifestGo{}
	section := ""
	subKey := ""
	for _, rawLn := range strings.Split(rawText, "\n") {
		if idx := strings.IndexByte(rawLn, '#'); idx >= 0 {
			rawLn = rawLn[:idx]
		}
		if strings.TrimSpace(rawLn) == "" {
			continue
		}
		indent := len(rawLn) - len(strings.TrimLeft(rawLn, " "))
		trim := strings.TrimSpace(rawLn)
		if strings.HasPrefix(trim, "- ") {
			val := strings.Trim(strings.TrimSpace(trim[2:]), `"'`)
			if val == "" {
				continue
			}
			switch section + "." + subKey {
			case ".oci_targets", "sources.containers":
				out.OciTargets = append(out.OciTargets, val)
			case ".source_targets", "sources.repositories":
				out.SourceTargets = append(out.SourceTargets, val)
			case "scope.domains", "scope.urls", "scope.hosts", ".perimeter_targets":
				b, _ := json.Marshal(val)
				out.PerimeterTargets = append(out.PerimeterTargets, b)
			case "scope.cidrs":
				out.Scope.CIDRs = append(out.Scope.CIDRs, val)
			case ".in_scope", "scope.in_scope":
				out.Scope.InScope = append(out.Scope.InScope, val)
			case ".out_of_scope", "scope.out_of_scope":
				out.Scope.OutOfScope = append(out.Scope.OutOfScope, val)
			case "sources.kubernetes":
				out.K8sTargets = append(out.K8sTargets, map[string]any{"api_url": val})
			}
			continue
		}
		kv := strings.SplitN(trim, ":", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
		if indent == 0 {
			section = k
			subKey = ""
			switch k {
			case "name":
				out.Name = v
			case "bola_mode":
				out.BolaMode = v
			case "proxy_url":
				out.ProxyURL = v
			case "oci_targets", "source_targets", "perimeter_targets", "in_scope", "out_of_scope":
				section = ""
				subKey = k
			}
		} else if indent <= 4 {
			subKey = k
		}
	}
	return out, nil
}

func loadStandaloneSieveManifestGo(manifestPath string) (*standaloneSieveManifestGo, string, error) {
	fi, err := os.Lstat(manifestPath)
	if err != nil {
		return nil, "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() {
		return nil, "", errors.New("manifest_must_be_regular_file")
	}
	rawBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, "", err
	}
	absPath, err := filepath.Abs(manifestPath)
	baseDir := filepath.Dir(manifestPath)
	if err == nil {
		baseDir = filepath.Dir(absPath)
	}
	lowExt := strings.ToLower(filepath.Ext(manifestPath))
	if lowExt == ".yaml" || lowExt == ".yml" {
		m, yErr := parseSimpleYamlSieveManifestGo(string(rawBytes))
		return m, baseDir, yErr
	}
	var m standaloneSieveManifestGo
	if jErr := json.Unmarshal(rawBytes, &m); jErr != nil {
		return nil, "", jErr
	}
	return &m, baseDir, nil
}

func resolveRelManifestPathGo(p, baseDir string) string {
	t := strings.TrimSpace(p)
	if t == "" || filepath.IsAbs(t) || baseDir == "" {
		return t
	}
	cand := filepath.Join(baseDir, t)
	if _, err := os.Stat(cand); err == nil {
		return cand
	}
	return t
}

func loadDefaultNvtV3EnterprisePackGo() []NvtV3RuleGo {
	var cands []string
	cands = append(cands, filepath.Join("config", "nvt_v3_enterprise_pack.json"))
	if exeP, err := os.Executable(); err == nil && exeP != "" {
		if realP, rErr := filepath.EvalSymlinks(exeP); rErr == nil && realP != "" {
			exeP = realP
		}
		rootDir := filepath.Dir(filepath.Dir(filepath.Dir(exeP)))
		cands = append(cands, filepath.Join(rootDir, "config", "nvt_v3_enterprise_pack.json"))
	}
	for _, p := range cands {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > 4*1024*1024 {
			continue
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			continue
		}
		var doc struct {
			Rules []NvtV3RuleGo `json:"rules"`
		}
		if json.Unmarshal(raw, &doc) == nil && len(doc.Rules) > 0 {
			return doc.Rules
		}
	}
	return nil
}

func runStandaloneNvtV3ApplianceDagGo(
	httpURLs []string,
	hostOnly string,
	hostKB map[string]string,
	dbFlag string,
	pxFlag string,
	tMs int,
) ([]YamlPluginFinding, []DetectedCpeProductGo, []CpeServiceVulnerabilityGo) {
	if len(httpURLs) == 0 {
		return nil, nil, nil
	}
	packRules := loadDefaultNvtV3EnterprisePackGo()
	if len(packRules) == 0 {
		return nil, nil, nil
	}
	initKB := make(map[string][]string, len(hostKB))
	for k, v := range hostKB {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			initKB[strings.ToLower(strings.TrimSpace(k))] = []string{strings.TrimSpace(v)}
		}
	}
	var outFinds []YamlPluginFinding
	var outDetCpes []DetectedCpeProductGo
	var outCpes []CpeServiceVulnerabilityGo
	seenRuleAsset := make(map[string]bool)
	seenDetCpe := make(map[string]bool)
	for _, u := range httpURLs {
		rep := RunNvtV3DagGo(NvtV3DagRequestGo{
			Target:              u,
			Host:                hostOnly,
			InitialHostKB:       initKB,
			Rules:               packRules,
			ProxyURL:            pxFlag,
			TimeoutMs:           tMs,
			ResolveDetectedCpes: true,
			IntelDbPath:         dbFlag,
		})
		uProto := "https"
		uPort := 443
		if pu, pErr := url.Parse(u); pErr == nil && pu != nil {
			if strings.EqualFold(pu.Scheme, "http") {
				uProto = "http"
				uPort = 80
			}
			if pv, cErr := strconv.Atoi(pu.Port()); cErr == nil && pv > 0 && pv <= 65535 {
				uPort = pv
			}
		}
		if len(rep.DetectedFacts["cpe/detected"]) > 0 {
			joined := strings.Join(rep.DetectedFacts["cpe/detected"], "\n")
			for _, dc := range parseHostKbDetectedCpesGo(joined, hostOnly, uPort, uProto) {
				if !seenDetCpe[dc.CPE23] {
					seenDetCpe[dc.CPE23] = true
					outDetCpes = append(outDetCpes, dc)
				}
			}
		}
		for _, f := range rep.Findings {
			dk := f.RuleID + "|" + f.Asset
			if seenRuleAsset[dk] {
				continue
			}
			seenRuleAsset[dk] = true
			outFinds = append(outFinds, YamlPluginFinding{
				PluginID:    f.RuleID,
				Title:       f.Title,
				Category:    f.Category,
				Severity:    f.Severity,
				CVSS:        f.CVSS,
				CWE:         f.CWE,
				OWASP:       f.OWASP,
				QoD:         fmt.Sprintf("Confirmed-PoC (QoD: %d%%)", f.QoD),
				Asset:       f.Asset,
				Evidence:    f.Evidence,
				Remediation: f.Remediation,
				Confidence:  f.QoD,
			})
		}
		outCpes = append(outCpes, rep.CpeVulnerabilities...)
	}
	return outFinds, outDetCpes, outCpes
}

func classifyAiMcpSarifRuleIdGo(f WebPostureFindingGo) string {
	t := f.Title
	t = strings.TrimSpace(strings.TrimPrefix(t, "[CONFIRMED]"))
	if idx := strings.LastIndexByte(t, '('); idx > 0 {
		t = strings.TrimSpace(t[:idx])
	}
	var sb strings.Builder
	prevUnder := false
	for i := 0; i < len(t) && sb.Len() < 40; i++ {
		c := t[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			sb.WriteByte(c)
			prevUnder = false
		} else if !prevUnder && sb.Len() > 0 {
			sb.WriteByte('_')
			prevUnder = true
		}
	}
	slug := strings.Trim(sb.String(), "_")
	if slug == "" {
		slug = "POSTURE"
	}
	cwe := strings.TrimSpace(f.CWE)
	if cwe == "" {
		cwe = "CWE-306"
	}
	pfx := "AI_MCP_"
	catLow := strings.ToLower(f.Category)
	if strings.Contains(catLow, "rsc") || strings.Contains(catLow, "server-action") || strings.Contains(catLow, "hydration") {
		pfx = "SPA_RSC_"
	}
	return pfx + cwe + "_" + slug
}

func runStandaloneAiMcpPostureGo(
	httpURLs []string,
	inScope []string,
	outScope []string,
	pxFlag string,
	tMs int,
) []YamlPluginFinding {
	if len(httpURLs) == 0 {
		return nil
	}
	var targets []WebPostureTargetGo
	seenOrig := make(map[string]bool, len(httpURLs))
	for _, rawU := range httpURLs {
		pu, err := url.Parse(strings.TrimSpace(rawU))
		if err != nil || pu == nil || pu.Scheme == "" || pu.Host == "" {
			continue
		}
		orig := canonicalOriginKeyGo(pu)
		if orig == "" {
			orig = pu.Scheme + "://" + pu.Host
		}
		if (len(inScope) > 0 || len(outScope) > 0) && !isURLInScopeReconGo(orig, inScope, outScope) {
			continue
		}
		if !seenOrig[orig] {
			seenOrig[orig] = true
			targets = append(targets, WebPostureTargetGo{URL: orig})
		}
	}
	if len(targets) == 0 {
		return nil
	}
	rep, err := RunWebPostureBatchGo(&WebPostureBatchReqGo{
		Targets:      targets,
		Checks:       []string{"ai_llm", "spa_rsc"},
		InScopeHosts: inScope,
		OutOfScope:   outScope,
		ProxyURL:     pxFlag,
		Concurrency:  2,
		TimeoutMs:    tMs,
	})
	if err != nil || rep == nil {
		return nil
	}
	out := make([]YamlPluginFinding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		qod := f.QoD
		if qod <= 0 {
			qod = 96
		}
		out = append(out, YamlPluginFinding{
			PluginID:    classifyAiMcpSarifRuleIdGo(f),
			Title:       f.Title,
			Category:    f.Category,
			Severity:    f.Severity,
			CVSS:        f.CVSS,
			CWE:         f.CWE,
			OWASP:       f.OWASP,
			QoD:         fmt.Sprintf("Confirmed (QoD: %d%%)", qod),
			Asset:       f.Asset,
			Evidence:    f.Evidence,
			Remediation: f.Remediation,
			Confidence:  qod,
		})
	}
	return out
}

func mergeStandaloneNvtV3DagResultsGo(
	cpeRep *StandaloneCpeResolutionReportGo,
	nvtFindings *[]YamlPluginFinding,
	v3Finds []YamlPluginFinding,
	v3DetCpes []DetectedCpeProductGo,
	v3CpeVulns []CpeServiceVulnerabilityGo,
) {
	if len(v3Finds) > 0 && nvtFindings != nil {
		*nvtFindings = append(*nvtFindings, v3Finds...)
	}
	if cpeRep == nil {
		return
	}
	if len(v3DetCpes) > 0 {
		seenDet := make(map[string]bool, len(cpeRep.DetectedCPEs))
		for _, dc := range cpeRep.DetectedCPEs {
			seenDet[dc.CPE23] = true
		}
		for _, ndc := range v3DetCpes {
			if !seenDet[ndc.CPE23] {
				seenDet[ndc.CPE23] = true
				cpeRep.DetectedCPEs = append(cpeRep.DetectedCPEs, ndc)
			}
		}
	}
	if len(v3CpeVulns) > 0 {
		seenCveProd := make(map[string]bool, len(cpeRep.Vulnerabilities))
		for _, ev := range cpeRep.Vulnerabilities {
			seenCveProd[ev.CPE23+"|"+ev.PrimaryCVE] = true
		}
		for _, nv := range v3CpeVulns {
			ck := nv.CPE23 + "|" + nv.PrimaryCVE
			if !seenCveProd[ck] {
				seenCveProd[ck] = true
				cpeRep.Vulnerabilities = append(cpeRep.Vulnerabilities, nv)
			}
		}
	}
}

func runStandaloneWebNvtProbeWithTechGo(
	webURLs []string,
	detectedTech []string,
	hostKB map[string]string,
	dbFlag string,
	plugDir string,
	pxFlag string,
	tMs int,
) []YamlPluginFinding {
	var cleanURLs []string
	seenU := make(map[string]bool)
	for _, wu := range webURLs {
		u := strings.TrimRight(strings.TrimSpace(wu), "/")
		if u != "" && !seenU[u] {
			seenU[u] = true
			cleanURLs = append(cleanURLs, u)
		}
	}
	if len(cleanURLs) == 0 {
		return nil
	}
	techSet := make(map[string]bool, len(detectedTech))
	for _, t := range detectedTech {
		tl := strings.ToLower(strings.TrimSpace(t))
		if tl != "" {
			techSet[tl] = true
		}
	}
	effKB := make(map[string]string, len(hostKB)+len(techSet))
	for k, v := range hostKB {
		effKB[k] = v
	}
	var rules []*YamlPluginRule
	if rd, err := openSqliteBTreeReaderGo(resolveDefaultIntelDbPathGo(dbFlag)); err == nil {
		techLim := 0
		if len(techSet) > 0 {
			techLim = 160
		}
		rules = rd.loadDefensiveMitRulesGo(techSet, 80, techLim)
		_ = rd.Close()
	}
	pDir := strings.TrimSpace(plugDir)
	if pDir == "" {
		if fi, err := os.Stat("plugins"); err == nil && fi.IsDir() {
			pDir = "plugins"
		}
	}
	targets := make([]NvtBatchTargetGo, 0, len(cleanURLs))
	for _, u := range cleanURLs {
		kbCopy := make(map[string]string, len(effKB))
		for k, v := range effKB {
			kbCopy[k] = v
		}
		targets = append(targets, NvtBatchTargetGo{URL: u, KB: kbCopy})
	}
	batchRep, bErr := RunClusteredNvtBatchGo(&NvtBatchRequestGo{
		Targets:    targets,
		Rules:      rules,
		PluginsDir: pDir,
		ProxyURL:   pxFlag,
		TimeoutMs:  tMs,
	})
	if bErr == nil && batchRep != nil {
		return batchRep.Findings
	}
	return nil
}

func collectDiscoveredHttpUrlsFromSocketsGo(hostFallback string, sockHits []SocketProbeResult, explicitURL string) []string {
	var urls []string
	seen := make(map[string]bool)
	addU := func(u string) {
		cl := strings.TrimRight(strings.TrimSpace(u), "/")
		if pu, err := url.Parse(cl); err == nil && pu != nil && pu.Scheme != "" && pu.Host != "" {
			if orig := canonicalOriginKeyGo(pu); orig != "" {
				pClean := strings.TrimRight(pu.Path, "/")
				if pClean != "" && pClean != "/" {
					cl = orig + pClean
				} else {
					cl = orig
				}
			}
		}
		if cl != "" && !seen[cl] {
			seen[cl] = true
			urls = append(urls, cl)
		}
	}
	if explicitURL != "" {
		addU(explicitURL)
	}
	for _, sr := range sockHits {
		proto := strings.ToLower(strings.TrimSpace(sr.ClassifiedService))
		if proto == "" {
			proto = strings.ToLower(strings.TrimSpace(sr.Service))
		}
		if sr.Port > 0 && (proto == "http" || proto == "https" || sr.HttpStatus > 0 || sr.HttpServer != "") {
			h := strings.TrimSpace(sr.Host)
			if h == "" {
				h = hostFallback
			}
			sch := "http"
			if sr.UseTLS || proto == "https" || sr.Port == 443 || sr.Port == 8443 || sr.Port == 9443 {
				sch = "https"
			}
			addU(fmt.Sprintf("%s://%s", sch, joinDispHostPortGo(h, sr.Port)))
		}
	}
	return urls
}

func permuteFlagSetArgsGo(fs *flag.FlagSet, rawArgs []string) []string {
	type boolFlagger interface {
		IsBoolFlag() bool
	}
	var flagsPart, posPart []string
	for i := 0; i < len(rawArgs); i++ {
		tok := rawArgs[i]
		if tok == "--" {
			posPart = append(posPart, rawArgs[i+1:]...)
			break
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			flagsPart = append(flagsPart, tok)
			trimmed := strings.TrimLeft(tok, "-")
			if strings.IndexByte(trimmed, '=') < 0 {
				fl := fs.Lookup(trimmed)
				isBool := false
				if fl != nil {
					if bf, ok := fl.Value.(boolFlagger); ok && bf.IsBoolFlag() {
						isBool = true
					}
				}
				if fl != nil && !isBool && i+1 < len(rawArgs) {
					i++
					flagsPart = append(flagsPart, rawArgs[i])
				}
			}
		} else {
			posPart = append(posPart, tok)
		}
	}
	return append(flagsPart, posPart...)
}

func maybeRunStandaloneCliSubcommandGo(args []string) bool {
	if len(args) < 2 {
		return false
	}
	sub := strings.TrimSpace(args[1])
	switch sub {
	case "help":
		printStandaloneHelpGo()
		return true
	case "version":
		fmt.Println("DEADHAND Standalone Go Core v0.1.0 (ABI=1000, CGO_ENABLED=0, Zero-Python)")
		return true
	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ExitOnError)
		dbFlag := fs.String("intel-db", "", "Path to deadhand_intel.db SQLite3 B-Tree")
		asJson := fs.Bool("json", false, "Output JSON diagnostics")
		_ = fs.Parse(permuteFlagSetArgsGo(fs, args[2:]))
		dbPath := resolveDefaultIntelDbPathGo(*dbFlag)
		rd, err := openSqliteBTreeReaderGo(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[DOCTOR-ERR] %v\n", err)
			os.Exit(1)
		}
		defer rd.Close()
		manifests := rd.readDatasetManifestGo()
		var totalRecs int64
		for k, v := range manifests {
			if k != "distro_lsc_advisories" && k != "cleanroom_kev_nvts" && !strings.HasPrefix(k, "wordlist_") {
				totalRecs += v
			}
		}
		probeRows := rd.queryCvesByVendorProdGo("Debian:11", "util-linux", 5)
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		heapMB := math.Round((float64(ms.Sys)/(1024.0*1024.0))*100.0) / 100.0
		sockProtoSummary := fmt.Sprintf("%dTCP+%dUDP", len(SupportedSocketPorts), len(SupportedUdpPorts))
		if *asJson {
			rep := map[string]any{
				"ok":               totalRecs > 0 && len(rd.roots) >= 6,
				"version":          "0.1.0",
				"abi":              1000,
				"cgo_enabled":      0,
				"python_required":  false,
				"intel_format":     "SQLite format 3 B-Tree (direct io.ReaderAt)",
				"intel_db_path":    dbPath,
				"page_size":        rd.pageSize,
				"total_pages":      rd.totalPages,
				"btree_roots":      len(rd.roots),
				"total_records":    totalRecs,
				"distro_lsc_rows":  manifests["distro_lsc_advisories"],
				"epss_rows":        manifests["first_epss_v3_scores"],
				"win_msrc_rows":    manifests["windows_msrc_lsc"],
				"mit_nvt_rows":     manifests["defensive_mit_nvts"],
				"index_probe_hits": len(probeRows),
				"socket_protocols": sockProtoSummary,
				"sys_mem_mb":       heapMB,
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf(
				"DEADHAND_GO_STANDALONE_DOCTOR_OK | Version=0.1.0 | ABI=1000 | CGO=0 | PythonRequired=false "+
					"| Format=SQLite3-BTree-Direct | Pages=%d | IntelDB=%d | NotusLSC=%d | WinMsrcLSC=%d "+
					"| DefensiveMitNVTs=%d | IndexProbe=%d | Sockets=%s | MemMB=%.2f\n",
				rd.totalPages, totalRecs, manifests["distro_lsc_advisories"],
				manifests["windows_msrc_lsc"], manifests["defensive_mit_nvts"], len(probeRows), sockProtoSummary, heapMB,
			)
		}
		return true

	case "oci":
		fs := flag.NewFlagSet("oci", flag.ExitOnError)
		dbFlag := fs.String("intel-db", "", "Path to deadhand_intel.db SQLite3 B-Tree")
		pxFlag := fs.String("proxy", "", "Optional SOCKS5/HTTP proxy URL")
		insec := fs.Bool("insecure", false, "Skip TLS verification for local registry")
		sarifOut := fs.String("sarif", "", "Optional OASIS SARIF 2.1.0 output path (or '-')")
		sbomOut := fs.String("sbom", "", "Optional CycloneDX 1.5 SBOM+VEX output path (or '-')")
		asJson := fs.Bool("json", false, "Emit JSON report")
		_ = fs.Parse(permuteFlagSetArgsGo(fs, args[2:]))
		target := ""
		if fs.NArg() >= 1 {
			target = fs.Arg(0)
		}
		if target == "" {
			fmt.Fprintln(os.Stderr, "Usage: deadhand-core oci <archive.tar | oci://image:tag> [--sarif out.sarif] [--sbom out.cdx.json] [--json]")
			os.Exit(2)
		}
		rep, err := auditOciStandaloneGo(target, *dbFlag, *pxFlag, *insec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[OCI-ERR] %v\n", err)
			os.Exit(1)
		}
		if err := WriteStandaloneOciSarifGo(rep, *sarifOut); err != nil {
			fmt.Fprintf(os.Stderr, "[SARIF-ERR] %v\n", err)
			os.Exit(1)
		}
		if err := WriteStandaloneOciCycloneDxGo(rep, rep.RawPackagesText, rep.RawDependencies, *sbomOut); err != nil {
			fmt.Fprintf(os.Stderr, "[SBOM-ERR] %v\n", err)
			os.Exit(1)
		}
		if *sarifOut == "-" || *sbomOut == "-" {
			return true
		}
		if *asJson {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf("DEADHAND Zero-Python OCI Container Audit (v0.1.0, CGO=0)\n")
			fmt.Printf("  Target      : %s\n", rep.Target)
			fmt.Printf("  Intel DB    : %s (%s)\n", rep.IntelDBPath, rep.IntelFormat)
			fmt.Printf("  Distro / OS : %s (Layers=%d, Packages=%d, Deps=%d, RunsAsRoot=%v)\n",
				rep.DistroID, rep.LayerCount, rep.PackagesScanned, rep.DepsScanned, rep.RunsAsRoot)
			fmt.Printf("  Findings    : %d total (Critical=%d, High=%d, Medium=%d) in %.1f ms (Mem=%.2f MB)\n",
				rep.FindingsCount, rep.CriticalCount, rep.HighCount, rep.MediumCount, rep.ElapsedMs, rep.PeakHeapMB)
			maxShow := len(rep.Vulnerabilities)
			if maxShow > 15 {
				maxShow = 15
			}
			for i := 0; i < maxShow; i++ {
				v := rep.Vulnerabilities[i]
				showCves := v.CVEs
				if len(showCves) > 6 {
					showCves = showCves[:6]
				}
				kevTag := ""
				if v.IsKEV {
					kevTag = " [KEV]"
				}
				fmt.Printf("  [%s %.1f | EPSS=%.4f (P%.1f%%)%s] %s (src:%s) %s < %s -> %s\n",
					v.Severity, v.CVSS, v.EPSS, v.EpssPercentile*100.0, kevTag,
					v.Package, v.SourcePackage,
					v.InstalledVersion, v.FixedVersion, strings.Join(showCves, ", "))
			}
		}
		return true

	case "scan":
		fs := flag.NewFlagSet("scan", flag.ExitOnError)
		portsStr := fs.String("ports", "22,80,443,6379,5432,3306,9200", "Comma-separated TCP ports")
		dbFlag := fs.String("intel-db", "", "Path to deadhand_intel.db")
		plugDir := fs.String("plugins-dir", "", "Optional YAML plugins directory")
		kbFlag := fs.String("kb", "", "Optional HostKB facts (e.g. lsc/verified=true)")
		pxFlag := fs.String("proxy", "", "Optional SOCKS5/HTTP proxy URL")
		canaryListen := fs.String("canary-listen", "", "Optional local/self-hosted egress canary listener (e.g. auto or 127.0.0.1:0,0,0)")
		tMs := fs.Int("timeout-ms", 2500, "Probe timeout in milliseconds")
		sarifOut := fs.String("sarif", "", "Optional OASIS SARIF 2.1.0 output path (or '-')")
		asJson := fs.Bool("json", false, "Emit JSON report")
		_ = fs.Parse(permuteFlagSetArgsGo(fs, args[2:]))
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "Usage: deadhand-core scan <host_or_url> [--ports 22,80,443] [--canary-listen auto] [--kb lsc/verified=true] [--json]")
			os.Exit(2)
		}
		rawTarget := strings.TrimSpace(fs.Arg(0))
		setSocketProxyUrlGo(*pxFlag)
		hostKB := parseKbMapStringGo(*kbFlag)
		hostOnly := rawTarget
		webURL := ""
		rawLow := strings.ToLower(rawTarget)
		if strings.HasPrefix(rawLow, "http://") || strings.HasPrefix(rawLow, "https://") {
			webURL = strings.TrimRight(rawTarget, "/")
			if u, err := url.Parse(webURL); err == nil && u.Hostname() != "" {
				hostOnly = normalizeHostTokenGo(u.Hostname())
				if orig := canonicalOriginKeyGo(u); orig != "" {
					pClean := strings.TrimRight(u.Path, "/")
					if pClean != "" && pClean != "/" {
						webURL = orig + pClean
					} else {
						webURL = orig
					}
				}
				if u.Port() != "" && *portsStr == "22,80,443,6379,5432,3306,9200" {
					*portsStr = u.Port()
				}
			}
		} else if h, p, err := net.SplitHostPort(rawTarget); err == nil && h != "" {
			hostOnly = h
			*portsStr = p
		}
		specs := parseSocketSpecsFlagGo(*portsStr, 0)
		prevGc := debug.SetGCPercent(35)
		prevLim := debug.SetMemoryLimit(24 << 20)
		defer func() {
			debug.SetGCPercent(prevGc)
			debug.SetMemoryLimit(prevLim)
		}()
		sockHits := ProbePortsConcurrentGo(hostOnly, hostOnly, specs, *tMs)
		httpURLs := collectDiscoveredHttpUrlsFromSocketsGo(hostOnly, sockHits, webURL)
		cpeRep := ResolveCpeAdvisoriesBTreeGo(*dbFlag, hostOnly, sockHits, httpURLs, hostKB, *pxFlag, *tMs)
		runtime.GC()
		nvtFindings := runStandaloneWebNvtProbeWithTechGo(
			httpURLs, cpeRep.DetectedTech, hostKB, *dbFlag, *plugDir, *pxFlag, *tMs,
		)
		if len(httpURLs) > 0 {
			runtime.GC()
			v3Finds, v3DetCpes, v3CpeVulns := runStandaloneNvtV3ApplianceDagGo(httpURLs, hostOnly, hostKB, *dbFlag, *pxFlag, *tMs)
			mergeStandaloneNvtV3DagResultsGo(&cpeRep, &nvtFindings, v3Finds, v3DetCpes, v3CpeVulns)
			runtime.GC()
			if aiFinds := runStandaloneAiMcpPostureGo(httpURLs, []string{hostOnly}, nil, *pxFlag, *tMs); len(aiFinds) > 0 {
				nvtFindings = append(nvtFindings, aiFinds...)
			}
		}
		var proxyOidcFindings []ActiveDastFinding
		if len(httpURLs) > 0 {
			runtime.GC()
			kbBearer := strings.TrimSpace(hostKB["auth/bearer_token"])
			if kbBearer == "" {
				kbBearer = strings.TrimSpace(hostKB["auth/jwt"])
			}
			pRep := AuditProxyRoutingAndOidcPostureGo(ProxyOidcParityReqGo{
				HttpServices: httpURLs,
				BearerToken:  kbBearer,
				ProxyURL:     *pxFlag,
				TimeoutMs:    *tMs,
			})
			proxyOidcFindings = pRep.Findings
			for _, pf := range proxyOidcFindings {
				nvtFindings = append(nvtFindings, YamlPluginFinding{
					PluginID:    ClassifyProxyOidcSarifRuleIdGo(pf),
					Title:       pf.Title,
					Category:    pf.Category,
					Severity:    pf.Severity,
					CVSS:        pf.CVSS,
					CWE:         pf.CWE,
					OWASP:       pf.OWASP,
					QoD:         fmt.Sprintf("Confirmed (QoD: %d%%)", pf.QoD),
					Asset:       pf.Asset,
					Evidence:    pf.Evidence,
					Remediation: pf.Remediation,
					Confidence:  pf.QoD,
				})
			}
		}
		if proxyOidcFindings == nil {
			proxyOidcFindings = []ActiveDastFinding{}
		}
		var canaryFindings []ActiveDastFinding
		if strings.TrimSpace(*canaryListen) != "" && len(httpURLs) > 0 {
			runtime.GC()
			cRep := VerifyEgressCanaryPostureGo(EgressCanaryVerifyReqGo{
				ListenSpec:   strings.TrimSpace(*canaryListen),
				HttpServices: httpURLs,
				ProxyURL:     *pxFlag,
				TimeoutMs:    *tMs,
			})
			canaryFindings = cRep.Findings
			for _, cf := range canaryFindings {
				nvtFindings = append(nvtFindings, YamlPluginFinding{
					PluginID:    "CANARY-" + cf.CWE,
					Title:       cf.Title,
					Category:    cf.Category,
					Severity:    cf.Severity,
					CVSS:        cf.CVSS,
					CWE:         cf.CWE,
					OWASP:       cf.OWASP,
					QoD:         "Confirmed-Canary (QoD: 98%)",
					Asset:       cf.Asset,
					Evidence:    cf.Evidence,
					Remediation: cf.Remediation,
					Confidence:  cf.QoD,
				})
			}
		}
		if canaryFindings == nil {
			canaryFindings = []ActiveDastFinding{}
		}
		outObj := map[string]any{
			"abi":                     1000,
			"engine":                  "deadhand-go-standalone-cgo0",
			"target":                  rawTarget,
			"detected_cpes":           cpeRep.DetectedCPEs,
			"detected_tech":           cpeRep.DetectedTech,
			"cpe_cve_findings":        cpeRep.Vulnerabilities,
			"suppressed_by_lsc_count": cpeRep.SuppressedByLSC,
			"socket_findings":         sockHits,
			"web_findings":            nvtFindings,
			"proxy_oidc_findings":     proxyOidcFindings,
			"canary_findings":         canaryFindings,
		}
		if err := WriteStandaloneScanSarifGo(rawTarget, sockHits, nvtFindings, cpeRep.Vulnerabilities, *sarifOut); err != nil {
			fmt.Fprintf(os.Stderr, "[SARIF-ERR] %v\n", err)
			os.Exit(1)
		}
		if *sarifOut == "-" {
			return true
		}
		if *asJson {
			b, _ := json.MarshalIndent(outObj, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf(
				"DEADHAND Standalone Scan: target=%s | cpes=%d | cpe_cves=%d | suppressed_lsc=%d | socket_findings=%d | web_nvt_findings=%d\n",
				rawTarget, len(cpeRep.DetectedCPEs), len(cpeRep.Vulnerabilities), cpeRep.SuppressedByLSC, len(sockHits), len(nvtFindings),
			)
			for _, cf := range cpeRep.Vulnerabilities {
				fmt.Printf("  [CPE-CVE %s QoD:%d%%] %s (%s %.1f)\n", cf.Asset, cf.QoD, cf.Title, cf.Severity, cf.CVSS)
			}
			for _, sf := range sockHits {
				if sf.HasFinding {
					fmt.Printf("  [SOCKET %s] %s (%s)\n", joinDispHostPortGo(hostOnly, sf.Port), sf.Title, sf.Severity)
				}
			}
			for _, wf := range nvtFindings {
				fmt.Printf("  [WEB %s] %s (%s)\n", wf.PluginID, wf.Title, wf.Severity)
			}
		}
		return true

	case "bola":
		fs := flag.NewFlagSet("bola", flag.ExitOnError)
		uFlag := fs.String("url", "", "Target API object URL")
		meth := fs.String("method", "GET", "Read-only HTTP method (GET/HEAD/OPTIONS)")
		roleA := fs.String("role-a", "", "Owner (Role-A) Authorization/Cookie header")
		roleB := fs.String("role-b", "", "Cross-tenant (Role-B) Authorization/Cookie header")
		pxFlag := fs.String("proxy", "", "Optional SOCKS5/HTTP proxy URL")
		tMs := fs.Int("timeout-ms", 5000, "Request timeout in ms")
		sarifOut := fs.String("sarif", "", "Optional OASIS SARIF 2.1.0 output path (or '-')")
		asJson := fs.Bool("json", false, "Emit JSON report")
		_ = fs.Parse(permuteFlagSetArgsGo(fs, args[2:]))
		if strings.TrimSpace(*uFlag) == "" {
			fmt.Fprintln(os.Stderr, "Usage: deadhand-core bola --url <endpoint> --role-a <hdr> --role-b <hdr> [--sarif out.sarif] [--json]")
			os.Exit(2)
		}
		rep, err := RunLiveBolaReplayGo(&LiveBolaReplayRequestGo{
			Method:    *meth,
			URL:       *uFlag,
			AuthA:     *roleA,
			AuthB:     *roleB,
			ProxyURL:  *pxFlag,
			TimeoutMs: *tMs,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[BOLA-ERR] %v\n", err)
			os.Exit(1)
		}
		if err := WriteStandaloneBolaSarifGo(rep, *sarifOut); err != nil {
			fmt.Fprintf(os.Stderr, "[SARIF-ERR] %v\n", err)
			os.Exit(1)
		}
		if *sarifOut == "-" {
			return true
		}
		if *asJson {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf("DEADHAND Standalone BOLA Differential Check: %s %s\n", rep.Method, rep.URL)
			fmt.Printf("  Role-A HTTP %d | Role-B HTTP %d | Findings=%d\n",
				rep.RoleAStatus, rep.RoleBStatus, len(rep.Findings))
			for _, f := range rep.Findings {
				fmt.Printf("  [%s %s] %s — %s\n", f.Severity, f.CWE, f.Class, f.Evidence)
			}
		}
		return true

	case "bundle-db":
		fs := flag.NewFlagSet("bundle-db", flag.ExitOnError)
		dbFlag := fs.String("intel-db", "", "Source deadhand_intel.db SQLite3 B-Tree")
		dbAlias := fs.String("db", "", "Alias for --intel-db")
		outFlag := fs.String("out", "", "Destination .sqlite.gz path")
		asJson := fs.Bool("json", false, "Emit JSON report")
		_ = fs.Parse(permuteFlagSetArgsGo(fs, args[2:]))
		if strings.TrimSpace(*outFlag) == "" {
			fmt.Fprintln(os.Stderr, "Usage: deadhand-core bundle-db [--intel-db src] --out <deadhand-intel-db.sqlite.gz>")
			os.Exit(2)
		}
		effSrcDb := *dbFlag
		if strings.TrimSpace(effSrcDb) == "" {
			effSrcDb = *dbAlias
		}
		rep, err := BundleIntelDbGzipGo(effSrcDb, *outFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[BUNDLE-DB-ERR] %v\n", err)
			os.Exit(1)
		}
		if *asJson {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf("DEADHAND_DB_BUNDLE_OK | Bundle=%s | CompressedMB=%.2f | RawMB=%.2f | SHA256=%s | Records=%d\n",
				rep.BundlePath, float64(rep.CompressedBytes)/(1024*1024),
				float64(rep.RawBytes)/(1024*1024), rep.CompressedSHA256, rep.TotalRecords)
		}
		return true

	case "sync-db":
		fs := flag.NewFlagSet("sync-db", flag.ExitOnError)
		urlFlag := fs.String("url", "", "Threat-Intel DB .sqlite.gz URL")
		dbFlag := fs.String("intel-db", "", "Destination deadhand_intel.db path")
		dbAlias := fs.String("db", "", "Alias for --intel-db")
		shaFlag := fs.String("sha256", "", "Expected 64-hex SHA-256 of .sqlite.gz bundle")
		pxFlag := fs.String("proxy", "", "Optional SOCKS5/HTTP proxy URL")
		allowLo := fs.Bool("allow-loopback", false, "Allow loopback http://127.0.0.1 or file:// mirror")
		tSec := fs.Int("timeout-sec", 180, "Download timeout in seconds")
		asJson := fs.Bool("json", false, "Emit JSON report")
		_ = fs.Parse(permuteFlagSetArgsGo(fs, args[2:]))
		effDestDb := *dbFlag
		if strings.TrimSpace(effDestDb) == "" {
			effDestDb = *dbAlias
		}
		rep, err := SyncIntelDbFromUrlGo(StandaloneSyncDbReqGo{
			URL:            *urlFlag,
			DestDBPath:     effDestDb,
			ExpectedSHA256: *shaFlag,
			ProxyURL:       *pxFlag,
			AllowLoopback:  *allowLo,
			TimeoutSec:     *tSec,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[SYNC-DB-ERR] %v\n", err)
			os.Exit(1)
		}
		if *asJson {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf("DEADHAND_SYNC_DB_OK | Dest=%s | Pages=%d | Records=%d | NotusLSC=%d | DefensiveMitNVTs=%d | SHA256=%s\n",
				rep.DestDBPath, rep.TotalPages, rep.TotalRecords,
				rep.NotusLSCRows, rep.DefensiveMitNVTs, rep.CompressedSHA256)
		}
		return true

	case "audit":
		fs := flag.NewFlagSet("audit", flag.ExitOnError)
		manifestFlag := fs.String("manifest", "", "Optional JSON/YAML manifest path for Full-Spectrum Sieve")
		bolaMode := fs.String("bola-mode", "readonly", "API BOLA mode ('readonly' default or 'stateful-sandbox')")
		roleA := fs.String("role-a", "", "Optional Role-A Authorization header")
		roleB := fs.String("role-b", "", "Optional Role-B Authorization header")
		adminHdr := fs.String("auth-admin", "", "Optional Admin Authorization header")
		portsStr := fs.String("ports", "22,80,443,6379,5432,3306,9200", "Comma-separated TCP ports")
		dbFlag := fs.String("intel-db", "", "Path to deadhand_intel.db")
		kbFlag := fs.String("kb", "", "Optional HostKB facts (e.g. lsc/verified=true)")
		pxFlag := fs.String("proxy", "", "Optional SOCKS5/HTTP proxy URL")
		insecAudit := fs.Bool("insecure", false, "Allow HTTP/unverified TLS for local test OCI registries")
		tMs := fs.Int("timeout-ms", 2500, "Probe timeout in milliseconds")
		asJson := fs.Bool("json", false, "Emit JSON report")
		_ = fs.Parse(permuteFlagSetArgsGo(fs, args[2:]))
		auditKB := parseKbMapStringGo(*kbFlag)

		rawTarget := strings.TrimSpace(*manifestFlag)
		isExplicitManifest := rawTarget != ""
		if rawTarget == "" && fs.NArg() >= 1 {
			rawTarget = strings.TrimSpace(fs.Arg(0))
		}
		if rawTarget == "" {
			fmt.Fprintln(os.Stderr, "Usage: deadhand-core audit <target | --manifest deadhand.yaml> [--bola-mode readonly] [--json]")
			os.Exit(2)
		}
		setSocketProxyUrlGo(*pxFlag)
		layersExecuted := make([]string, 0, 6)
		addLayerOnce := func(lbl string) {
			for _, ex := range layersExecuted {
				if ex == lbl {
					return
				}
			}
			layersExecuted = append(layersExecuted, lbl)
		}
		reportMap := map[string]any{
			"abi":       1000,
			"engine":    "deadhand-go-unified-sieve-cgo0",
			"target":    rawTarget,
			"bola_mode": normalizeBolaModeGo(*bolaMode),
			"ok":        true,
		}
		lowT := strings.ToLower(rawTarget)
		isManifestFile := isExplicitManifest
		if !isManifestFile && (strings.HasSuffix(lowT, ".json") || strings.HasSuffix(lowT, ".yaml") || strings.HasSuffix(lowT, ".yml")) {
			if fi, stErr := os.Stat(rawTarget); stErr == nil && !fi.IsDir() {
				isManifestFile = true
			}
		}

		if isManifestFile {
			man, baseDir, mErr := loadStandaloneSieveManifestGo(rawTarget)
			if mErr != nil {
				fmt.Fprintf(os.Stderr, "[AUDIT-MANIFEST-ERR] %v\n", mErr)
				os.Exit(1)
			}
			effMode := *bolaMode
			if strings.TrimSpace(man.BolaMode) != "" && *bolaMode == "readonly" {
				effMode = man.BolaMode
			}
			effPx := *pxFlag
			if effPx == "" && strings.TrimSpace(man.ProxyURL) != "" {
				effPx = strings.TrimSpace(man.ProxyURL)
				setSocketProxyUrlGo(effPx)
			}
			reportMap["bola_mode"] = normalizeBolaModeGo(effMode)
			if man.Name != "" {
				reportMap["manifest_name"] = man.Name
			}

			var cidrs []string
			var perimHosts []string
			manInScope := append(append([]string{}, man.InScope...), man.Scope.InScope...)
			manOutScope := append(append([]string{}, man.OutOfScope...), man.Scope.OutOfScope...)
			cidrs = append(cidrs, man.Scope.CIDRs...)
			perimHosts = append(perimHosts, man.Scope.Domains...)
			perimHosts = append(perimHosts, man.Scope.URLs...)
			perimHosts = append(perimHosts, man.Scope.Hosts...)
			for _, rawP := range man.PerimeterTargets {
				var sVal string
				if json.Unmarshal(rawP, &sVal) == nil && strings.TrimSpace(sVal) != "" {
					perimHosts = append(perimHosts, strings.TrimSpace(sVal))
					continue
				}
				var objP map[string]any
				if json.Unmarshal(rawP, &objP) == nil {
					if c, ok := objP["cidr"].(string); ok && strings.TrimSpace(c) != "" {
						cidrs = append(cidrs, strings.TrimSpace(c))
					} else if t, ok := objP["target"].(string); ok && strings.TrimSpace(t) != "" {
						perimHosts = append(perimHosts, strings.TrimSpace(t))
					}
				}
			}
			if len(cidrs) > 0 {
				addLayerOnce("L1:PerimeterAliveDiscovery")
				reportMap["boreas_discovery"] = RunBoreasAliveDiscoveryGo(BoreasAliveRequestGo{
					Targets:  cidrs,
					ProxyURL: effPx,
				})
			}
			if len(perimHosts) > 0 {
				addLayerOnce("L1:PerimeterAndSockets")
				var allSock []SocketProbeResult
				var allWeb []YamlPluginFinding
				var allCpes []DetectedCpeProductGo
				var allCpeVulns []CpeServiceVulnerabilityGo
				for _, ph := range perimHosts {
					hOnly := ph
					wURL := ""
					pCsv := *portsStr
					lowPh := strings.ToLower(ph)
					if strings.HasPrefix(lowPh, "http://") || strings.HasPrefix(lowPh, "https://") {
						wURL = strings.TrimRight(ph, "/")
						if u, err := url.Parse(wURL); err == nil && u.Hostname() != "" {
							hOnly = u.Hostname()
							if u.Port() != "" && pCsv == "22,80,443,6379,5432,3306,9200" {
								pCsv = u.Port()
							}
						}
					} else if h, p, err := net.SplitHostPort(ph); err == nil && h != "" {
						hOnly = h
						pCsv = p
					}
					hostSocks := ProbePortsConcurrentGo(hOnly, hOnly, parseSocketSpecsFlagGo(pCsv, 0), *tMs)
					allSock = append(allSock, hostSocks...)
					httpURLs := collectDiscoveredHttpUrlsFromSocketsGo(hOnly, hostSocks, wURL)
					cpeRep := ResolveCpeAdvisoriesBTreeGo(*dbFlag, hOnly, hostSocks, httpURLs, auditKB, effPx, *tMs)
					var hostWeb []YamlPluginFinding
					if len(httpURLs) > 0 {
						hostWeb = runStandaloneWebNvtProbeWithTechGo(
							httpURLs, cpeRep.DetectedTech, auditKB, *dbFlag, "", effPx, *tMs,
						)
						v3F, v3Det, v3Vulns := runStandaloneNvtV3ApplianceDagGo(httpURLs, hOnly, auditKB, *dbFlag, effPx, *tMs)
						mergeStandaloneNvtV3DagResultsGo(&cpeRep, &hostWeb, v3F, v3Det, v3Vulns)
						runtime.GC()
						effInSc := manInScope
						if len(effInSc) == 0 {
							effInSc = []string{hOnly}
						}
						if aiF := runStandaloneAiMcpPostureGo(httpURLs, effInSc, manOutScope, effPx, *tMs); len(aiF) > 0 {
							hostWeb = append(hostWeb, aiF...)
						}
					}
					allCpes = append(allCpes, cpeRep.DetectedCPEs...)
					allCpeVulns = append(allCpeVulns, cpeRep.Vulnerabilities...)
					allWeb = append(allWeb, hostWeb...)
				}
				reportMap["detected_cpes"] = allCpes
				reportMap["cpe_cve_findings"] = allCpeVulns
				reportMap["socket_findings"] = allSock
				reportMap["web_findings"] = allWeb
			}

			ociItems := append([]string{}, man.OciTargets...)
			ociItems = append(ociItems, man.Sources.Containers...)
			if len(ociItems) > 0 {
				addLayerOnce("L3:ContainerImage")
				var ociReps []*StandaloneOciAuditReportGo
				for _, oc := range ociItems {
					ocPath := oc
					if strings.HasPrefix(strings.ToLower(ocPath), "oci://") {
						inner := resolveRelManifestPathGo(ocPath[6:], baseDir)
						if _, err := os.Stat(inner); err == nil {
							ocPath = "oci://" + inner
						}
					} else if !strings.HasPrefix(strings.ToLower(ocPath), "oci-registry://") {
						ocPath = resolveRelManifestPathGo(ocPath, baseDir)
					}
					if rep, err := auditOciStandaloneGo(ocPath, *dbFlag, effPx, *insecAudit); err == nil && rep != nil {
						ociReps = append(ociReps, rep)
					}
				}
				reportMap["oci_audits"] = ociReps
			}

			k8sItems := append([]map[string]any{}, man.K8sTargets...)
			for _, rawK := range man.Sources.Kubernetes {
				var ks string
				if json.Unmarshal(rawK, &ks) == nil && ks != "" {
					k8sItems = append(k8sItems, map[string]any{"api_url": ks})
				} else {
					var km map[string]any
					if json.Unmarshal(rawK, &km) == nil {
						k8sItems = append(k8sItems, km)
					}
				}
			}
			if len(k8sItems) > 0 {
				addLayerOnce("L3:KubernetesLive")
				var kTargets []K8sLiveTargetGo
				for _, ki := range k8sItems {
					u, _ := ki["api_url"].(string)
					tok, _ := ki["bearer_token"].(string)
					if strings.TrimSpace(u) != "" {
						kTargets = append(kTargets, K8sLiveTargetGo{URL: strings.TrimSpace(u), BearerToken: tok})
					}
				}
				if kRep, kErr := AuditK8sLivePostureGo(&K8sLiveAuditReqGo{Targets: kTargets, ProxyURL: effPx}); kErr == nil {
					reportMap["k8s_audit"] = kRep
				}
			}

			cloudItems := append([]map[string]any{}, man.CloudTargets...)
			cloudItems = append(cloudItems, man.Sources.CloudAccounts...)
			if len(cloudItems) > 0 {
				addLayerOnce("L3:CloudCSPM")
				var cReps []*CloudCspmCollectReportGo
				for _, ci := range cloudItems {
					ci["proxy_url"] = effPx
					if b, err := json.Marshal(ci); err == nil {
						if cRep, cErr := CollectCloudCspmFromBytesGo(b); cErr == nil && cRep != nil {
							cReps = append(cReps, cRep)
						}
					}
				}
				reportMap["cloud_audits"] = cReps
			}

			if len(man.ApiTargets) > 0 {
				addLayerOnce("L4:StatefulApiBola")
				var apiReps []ApiCrudBolaReportGo
				for _, apiReq := range man.ApiTargets {
					apiReq.BolaMode = normalizeBolaModeGo(effMode)
					if apiReq.ProxyURL == "" {
						apiReq.ProxyURL = effPx
					}
					if apiReq.TimeoutMs <= 0 {
						apiReq.TimeoutMs = *tMs
					}
					apiReps = append(apiReps, RunApiCrudBolaAuditGo(apiReq))
				}
				reportMap["api_bola_audits"] = apiReps
			}

			srcRoots := make([]string, 0, len(man.SourceTargets)+len(man.Sources.Repositories))
			for _, sp := range append(append([]string{}, man.SourceTargets...), man.Sources.Repositories...) {
				resolved := resolveRelManifestPathGo(sp, baseDir)
				if resolved != "" {
					srcRoots = append(srcRoots, resolved)
				}
			}
			if len(srcRoots) > 0 {
				addLayerOnce("L5:SourceAndArtifactSCA")
				reportMap["artifact_sca"] = CatalogArtifactsScaGo(ArtifactScaCatalogReqGo{
					RootPaths:           srcRoots,
					IncludeNodeModules:  true,
					IncludeSitePackages: true,
				})
			}
		} else if strings.HasPrefix(lowT, "oci://") || strings.HasPrefix(lowT, "oci-registry://") || strings.HasSuffix(lowT, ".tar") || strings.HasSuffix(lowT, ".tar.gz") || strings.HasSuffix(lowT, ".tar.zst") {
			addLayerOnce("L3:ContainerImage")
			ociRep, err := auditOciStandaloneGo(rawTarget, *dbFlag, *pxFlag, *insecAudit)
			if err != nil {
				reportMap["ok"] = false
				reportMap["error"] = err.Error()
			} else {
				reportMap["oci_audit"] = ociRep
			}
		} else if fi, stErr := os.Stat(rawTarget); stErr == nil && fi.IsDir() {
			addLayerOnce("L5:SourceAndArtifactSCA")
			artRep := CatalogArtifactsScaGo(ArtifactScaCatalogReqGo{
				RootPaths:           []string{rawTarget},
				IncludeNodeModules:  true,
				IncludeSitePackages: true,
			})
			reportMap["artifact_sca"] = artRep
		} else if _, ipNet, cidrErr := net.ParseCIDR(rawTarget); cidrErr == nil && ipNet != nil {
			addLayerOnce("L1:PerimeterAliveDiscovery")
			borRep := RunBoreasAliveDiscoveryGo(BoreasAliveRequestGo{
				Targets:  []string{rawTarget},
				ProxyURL: *pxFlag,
			})
			reportMap["boreas_discovery"] = borRep
		} else {
			addLayerOnce("L1:PerimeterAndSockets")
			hostOnly := rawTarget
			webURL := ""
			if strings.HasPrefix(lowT, "http://") || strings.HasPrefix(lowT, "https://") {
				webURL = strings.TrimRight(rawTarget, "/")
				if u, err := url.Parse(webURL); err == nil && u.Hostname() != "" {
					hostOnly = u.Hostname()
					if u.Port() != "" && *portsStr == "22,80,443,6379,5432,3306,9200" {
						*portsStr = u.Port()
					}
				}
			} else if h, p, err := net.SplitHostPort(rawTarget); err == nil && h != "" {
				hostOnly = h
				*portsStr = p
			}
			specs := parseSocketSpecsFlagGo(*portsStr, 0)
			sockHits := ProbePortsConcurrentGo(hostOnly, hostOnly, specs, *tMs)
			httpURLs := collectDiscoveredHttpUrlsFromSocketsGo(hostOnly, sockHits, webURL)
			cpeRep := ResolveCpeAdvisoriesBTreeGo(*dbFlag, hostOnly, sockHits, httpURLs, auditKB, *pxFlag, *tMs)
			var webFinds []YamlPluginFinding
			if len(httpURLs) > 0 {
				webFinds = runStandaloneWebNvtProbeWithTechGo(
					httpURLs, cpeRep.DetectedTech, auditKB, *dbFlag, "", *pxFlag, *tMs,
				)
				v3F, v3Det, v3Vulns := runStandaloneNvtV3ApplianceDagGo(httpURLs, hostOnly, auditKB, *dbFlag, *pxFlag, *tMs)
				mergeStandaloneNvtV3DagResultsGo(&cpeRep, &webFinds, v3F, v3Det, v3Vulns)
				runtime.GC()
				if aiF := runStandaloneAiMcpPostureGo(httpURLs, []string{hostOnly}, nil, *pxFlag, *tMs); len(aiF) > 0 {
					webFinds = append(webFinds, aiF...)
				}
				reportMap["web_findings"] = webFinds
			}
			reportMap["detected_cpes"] = cpeRep.DetectedCPEs
			reportMap["cpe_cve_findings"] = cpeRep.Vulnerabilities
			reportMap["socket_findings"] = sockHits
			if webURL != "" && (*roleA != "" || *roleB != "" || *adminHdr != "") {
				addLayerOnce("L4:StatefulApiBola")
				mkHdr := func(raw string) map[string]string {
					t := strings.TrimSpace(raw)
					if t == "" {
						return nil
					}
					if kv := strings.SplitN(t, ":", 2); len(kv) == 2 {
						return map[string]string{strings.TrimSpace(kv[0]): strings.TrimSpace(kv[1])}
					}
					return map[string]string{"Authorization": t}
				}
				bolaRep := RunApiCrudBolaAuditGo(ApiCrudBolaRequestGo{
					BaseURL:   webURL,
					BolaMode:  *bolaMode,
					ProxyURL:  *pxFlag,
					AdminAuth: mkHdr(*adminHdr),
					RoleAAuth: mkHdr(*roleA),
					RoleBAuth: mkHdr(*roleB),
					TimeoutMs: *tMs,
				})
				reportMap["api_bola_audit"] = bolaRep
			}
		}
		reportMap["layers_executed"] = layersExecuted
		if *asJson {
			b, _ := json.MarshalIndent(reportMap, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf("DEADHAND Unified Sieve Audit: target=%s | layers=%s | bola_mode=%s\n",
				rawTarget, strings.Join(layersExecuted, ","), normalizeBolaModeGo(*bolaMode))
		}
		return true
	}
	return false
}
