// DEADHAND Pure-Go Native Git Object-Store & Worktree Differential Resolver (ABI=1000)
// SPDX-License-Identifier: MIT
// Resolves Git refs (HEAD, HEAD~N, branches, tags, packed-refs, commit SHAs, base..target)
// and computes changed files directly from .git loose/packed objects without spawning `git`.
package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type GitDiffWorkspaceReqGo struct {
	RepoPath string `json:"repo_path"`
	SinceRef string `json:"since_ref"`
}

type GitDiffWorkspaceReportGo struct {
	ABI          int      `json:"abi"`
	OK           bool     `json:"ok"`
	Error        string   `json:"error,omitempty"`
	RepoRoot     string   `json:"repo_root"`
	SinceRef     string   `json:"since_ref"`
	BaseCommit   string   `json:"base_commit"`
	TargetCommit string   `json:"target_commit,omitempty"`
	ChangedFiles []string `json:"changed_files"`
	DeletedFiles []string `json:"deleted_files,omitempty"`
}

type gitPackIndexGo struct {
	idxPath  string
	packPath string
	idxBytes []byte
	fanout   [256]uint32
}

type gitRepoStoreGo struct {
	workRoot  string
	gitDir    string
	commonDir string
	packs     []gitPackIndexGo
}

func resolveSafeGitSubpathGo(baseDir string, relSlash string) (string, bool) {
	cleanBase := filepath.Clean(baseDir)
	rel := strings.TrimSpace(relSlash)
	if cleanBase == "" || rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00") {
		return "", false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	joined := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(rel)))
	relCheck, err := filepath.Rel(cleanBase, joined)
	if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", false
	}
	cur := cleanBase
	for _, seg := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, seg)
		fi, lErr := os.Lstat(cur)
		if lErr != nil {
			if os.IsNotExist(lErr) {
				continue
			}
			return "", false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", false
		}
	}
	return joined, true
}

func resolveGitCommonDirGo(gitDir string) string {
	cleanGit := filepath.Clean(gitDir)
	cdPath := filepath.Join(cleanGit, "commondir")
	raw, _, rErr := readBoundedRegularFileGo(cdPath, 4096)
	if rErr != nil || len(raw) == 0 {
		return cleanGit
	}
	rel := strings.TrimSpace(string(raw))
	if rel == "" || strings.ContainsRune(rel, '\x00') {
		return cleanGit
	}
	cand := rel
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(cleanGit, cand)
	}
	cand = filepath.Clean(cand)
	cfi, cErr := os.Lstat(cand)
	if cErr != nil || cfi.Mode()&os.ModeSymlink != 0 || !cfi.Mode().IsDir() {
		return cleanGit
	}
	if ofi, oErr := os.Lstat(filepath.Join(cand, "objects")); oErr == nil && ofi.Mode()&os.ModeSymlink == 0 && ofi.IsDir() {
		return cand
	}
	return cleanGit
}

func openGitRepoStoreGo(startPath string) (*gitRepoStoreGo, error) {
	abs, err := filepath.Abs(strings.TrimSpace(startPath))
	if err != nil {
		return nil, err
	}
	fi, sErr := os.Stat(abs)
	if sErr != nil {
		return nil, sErr
	}
	cur := abs
	if !fi.IsDir() {
		cur = filepath.Dir(abs)
	}
	for depth := 0; depth < 16; depth++ {
		dotGit := filepath.Join(cur, ".git")
		gfi, gErr := os.Lstat(dotGit)
		if gErr == nil {
			if gfi.Mode()&os.ModeSymlink != 0 {
				return nil, errors.New("git_symlink_rejected")
			}
			gitDir := dotGit
			if gfi.Mode().IsRegular() {
				raw, _, rErr := readBoundedRegularFileGo(dotGit, 4096)
				if rErr != nil {
					return nil, rErr
				}
				ln := strings.TrimSpace(string(raw))
				if strings.HasPrefix(ln, "gitdir:") {
					rel := strings.TrimSpace(ln[7:])
					if !filepath.IsAbs(rel) {
						rel = filepath.Join(cur, rel)
					}
					gitDir = filepath.Clean(rel)
				}
			} else if !gfi.IsDir() {
				return nil, errors.New("git_invalid_entry_type")
			}
			if gdFi, gdErr := os.Lstat(gitDir); gdErr != nil || gdFi.Mode()&os.ModeSymlink != 0 || !gdFi.IsDir() {
				return nil, errors.New("gitdir_must_be_non_symlink_directory")
			}
			commonDir := resolveGitCommonDirGo(gitDir)
			store := &gitRepoStoreGo{workRoot: cur, gitDir: gitDir, commonDir: commonDir}
			store.loadPackIndexesGo()
			return store, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil, errors.New("git_repository_not_found")
}

func (s *gitRepoStoreGo) objectBaseDirsGo() []string {
	if s.commonDir != "" && s.commonDir != s.gitDir {
		return []string{s.gitDir, s.commonDir}
	}
	return []string{s.gitDir}
}

func (s *gitRepoStoreGo) loadPackIndexesGo() {
	seenIdx := make(map[string]bool)
	for _, baseD := range s.objectBaseDirsGo() {
		packDir := filepath.Join(baseD, "objects", "pack")
		entries, err := os.ReadDir(packDir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			nm := ent.Name()
			if !strings.HasSuffix(nm, ".idx") {
				continue
			}
			idxP := filepath.Join(packDir, nm)
			if seenIdx[idxP] {
				continue
			}
			seenIdx[idxP] = true
			packP := strings.TrimSuffix(idxP, ".idx") + ".pack"
			raw, _, rErr := readBoundedRegularFileGo(idxP, 64*1024*1024)
			if rErr != nil || len(raw) < 8+256*4+20 {
				continue
			}
			if !bytes.Equal(raw[:8], []byte{0xff, 't', 'O', 'c', 0, 0, 0, 2}) {
				continue
			}
			var pi gitPackIndexGo
			pi.idxPath = idxP
			pi.packPath = packP
			pi.idxBytes = raw
			for i := 0; i < 256; i++ {
				off := 8 + i*4
				pi.fanout[i] = binary.BigEndian.Uint32(raw[off : off+4])
			}
			s.packs = append(s.packs, pi)
		}
	}
}

func isHexShaGo(v string) bool {
	if len(v) < 7 || len(v) > 40 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (s *gitRepoStoreGo) readPackedRefsMapGo() map[string]string {
	out := make(map[string]string)
	dirs := []string{s.commonDir}
	if s.gitDir != "" && s.gitDir != s.commonDir {
		dirs = append(dirs, s.gitDir)
	}
	for _, baseD := range dirs {
		if baseD == "" {
			continue
		}
		prFile, ok := resolveSafeGitSubpathGo(baseD, "packed-refs")
		if !ok {
			continue
		}
		raw, _, err := readBoundedRegularFileGo(prFile, 16*1024*1024)
		if err != nil {
			continue
		}
		var lastRef string
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			if strings.HasPrefix(ln, "^") && lastRef != "" && len(ln) >= 41 {
				peeled := strings.ToLower(strings.TrimSpace(ln[1:]))
				if len(peeled) == 40 && isHexShaGo(peeled) {
					out[lastRef+"^peeled"] = peeled
				}
				continue
			}
			fields := strings.Fields(ln)
			if len(fields) >= 2 && len(fields[0]) == 40 && isHexShaGo(strings.ToLower(fields[0])) {
				lastRef = fields[1]
				out[fields[1]] = strings.ToLower(fields[0])
			}
		}
	}
	return out
}

func (s *gitRepoStoreGo) resolveSymOrDirectRefGo(refName string, packed map[string]string, depth int) (string, error) {
	if depth > 8 {
		return "", errors.New("symbolic_ref_loop")
	}
	clean := strings.TrimSpace(refName)
	if clean == "" {
		return "", errors.New("empty_git_ref")
	}
	if strings.Contains(clean, "..") || strings.HasPrefix(clean, "/") || strings.ContainsAny(clean, "\\\x00") {
		return "", errors.New("unsafe_git_ref_path")
	}
	candidates := []string{clean}
	if !strings.HasPrefix(clean, "refs/") && clean != "HEAD" {
		candidates = append(candidates,
			"refs/heads/"+clean,
			"refs/tags/"+clean,
			"refs/remotes/origin/"+clean,
			"refs/remotes/"+clean,
		)
	}
	for _, cand := range candidates {
		baseDirs := s.objectBaseDirsGo()
		if cand == "HEAD" {
			baseDirs = []string{s.gitDir}
		}
		for _, baseD := range baseDirs {
			refFile, safeOk := resolveSafeGitSubpathGo(baseD, cand)
			if !safeOk {
				continue
			}
			if raw, _, err := readBoundedRegularFileGo(refFile, 4096); err == nil {
				txt := strings.TrimSpace(string(raw))
				if strings.HasPrefix(txt, "ref:") {
					return s.resolveSymOrDirectRefGo(strings.TrimSpace(txt[4:]), packed, depth+1)
				}
				low := strings.ToLower(txt)
				if len(low) == 40 && isHexShaGo(low) {
					return s.peelToCommitShaGo(low)
				}
			}
		}
		if peeled, ok := packed[cand+"^peeled"]; ok {
			return s.peelToCommitShaGo(peeled)
		}
		if sha, ok := packed[cand]; ok {
			return s.peelToCommitShaGo(sha)
		}
	}
	low := strings.ToLower(clean)
	if isHexShaGo(low) {
		full, err := s.expandShortObjectShaGo(low)
		if err != nil {
			return "", err
		}
		return s.peelToCommitShaGo(full)
	}
	return "", fmt.Errorf("unresolved_git_ref:%s", clean)
}

func (s *gitRepoStoreGo) expandShortObjectShaGo(prefix string) (string, error) {
	if len(prefix) == 40 {
		return prefix, nil
	}
	for _, baseD := range s.objectBaseDirsGo() {
		dirP := filepath.Join(baseD, "objects", prefix[:2])
		if entries, err := os.ReadDir(dirP); err == nil {
			wantRest := prefix[2:]
			for _, ent := range entries {
				if strings.HasPrefix(strings.ToLower(ent.Name()), wantRest) && len(ent.Name()) == 38 {
					return prefix[:2] + strings.ToLower(ent.Name()), nil
				}
			}
		}
	}
	b0, err := hex.DecodeString(prefix[:2])
	if err != nil || len(b0) != 1 {
		return "", errors.New("invalid_sha_prefix")
	}
	for _, pi := range s.packs {
		total := pi.fanout[255]
		shaTableOff := uint64(8 + 256*4)
		startIdx := uint32(0)
		if b0[0] > 0 {
			startIdx = pi.fanout[b0[0]-1]
		}
		endIdx := pi.fanout[b0[0]]
		if endIdx > total {
			continue
		}
		for idx := startIdx; idx < endIdx; idx++ {
			pos := shaTableOff + uint64(idx)*20
			if pos+20 > uint64(len(pi.idxBytes)) {
				break
			}
			candHex := hex.EncodeToString(pi.idxBytes[pos : pos+20])
			if strings.HasPrefix(candHex, prefix) {
				return candHex, nil
			}
		}
	}
	return "", fmt.Errorf("object_prefix_not_found:%s", prefix)
}

func (s *gitRepoStoreGo) peelToCommitShaGo(sha string) (string, error) {
	cur := sha
	for i := 0; i < 6; i++ {
		objType, body, err := s.readGitObjectGo(cur, 0)
		if err != nil {
			return "", err
		}
		if objType == "commit" {
			return cur, nil
		}
		if objType == "tag" {
			nextSha := ""
			for _, ln := range strings.Split(string(body), "\n") {
				if strings.HasPrefix(ln, "object ") {
					cand := strings.ToLower(strings.TrimSpace(ln[7:]))
					if len(cand) == 40 && isHexShaGo(cand) {
						nextSha = cand
					}
					break
				}
			}
			if nextSha != "" {
				cur = nextSha
				continue
			}
		}
		return "", fmt.Errorf("expected_commit_got_%s", objType)
	}
	return "", errors.New("tag_peel_depth_exceeded")
}

func (s *gitRepoStoreGo) resolveCommitExprGo(expr string) (string, error) {
	clean := strings.TrimSpace(expr)
	if clean == "" {
		clean = "HEAD"
	}
	basePart := clean
	var ops []int
	totalHops := 0
	for {
		if tildeIdx := strings.LastIndexByte(basePart, '~'); tildeIdx > 0 {
			numStr := basePart[tildeIdx+1:]
			n := 1
			if numStr != "" {
				parsed, err := strconv.Atoi(numStr)
				if err != nil || parsed < 0 || parsed > 512 {
					return "", errors.New("invalid_tilde_ancestor")
				}
				n = parsed
			}
			totalHops += n
			if totalHops > 512 {
				return "", errors.New("commit_ancestor_hops_exceeded")
			}
			ops = append([]int{n}, ops...)
			basePart = basePart[:tildeIdx]
			continue
		}
		if caretIdx := strings.LastIndexByte(basePart, '^'); caretIdx > 0 {
			numStr := basePart[caretIdx+1:]
			if numStr == "" || numStr == "1" {
				totalHops++
				if totalHops > 512 {
					return "", errors.New("commit_ancestor_hops_exceeded")
				}
				ops = append([]int{1}, ops...)
				basePart = basePart[:caretIdx]
				continue
			}
		}
		break
	}
	packed := s.readPackedRefsMapGo()
	sha, err := s.resolveSymOrDirectRefGo(basePart, packed, 0)
	if err != nil {
		return "", err
	}
	for _, hops := range ops {
		for h := 0; h < hops; h++ {
			_, parentSha, cErr := s.parseCommitTreeAndParentGo(sha)
			if cErr != nil {
				return "", cErr
			}
			if parentSha == "" {
				return "", errors.New("commit_has_no_parent")
			}
			sha = parentSha
		}
	}
	return sha, nil
}

func (s *gitRepoStoreGo) parseCommitTreeAndParentsGo(commitSha string) (string, []string, error) {
	objType, body, err := s.readGitObjectGo(commitSha, 0)
	if err != nil {
		return "", nil, err
	}
	if objType != "commit" {
		return "", nil, fmt.Errorf("not_a_commit:%s", objType)
	}
	var treeSha string
	var parents []string
	for _, ln := range strings.Split(string(body), "\n") {
		if ln == "" {
			break
		}
		if strings.HasPrefix(ln, "tree ") && treeSha == "" {
			treeSha = strings.ToLower(strings.TrimSpace(ln[5:]))
		} else if strings.HasPrefix(ln, "parent ") {
			p := strings.ToLower(strings.TrimSpace(ln[7:]))
			if len(p) == 40 && isHexShaGo(p) {
				parents = append(parents, p)
			}
		}
	}
	if len(treeSha) != 40 || !isHexShaGo(treeSha) {
		return "", nil, errors.New("commit_missing_tree")
	}
	return treeSha, parents, nil
}

func (s *gitRepoStoreGo) parseCommitTreeAndParentGo(commitSha string) (string, string, error) {
	treeSha, parents, err := s.parseCommitTreeAndParentsGo(commitSha)
	if err != nil {
		return "", "", err
	}
	firstParent := ""
	if len(parents) > 0 {
		firstParent = parents[0]
	}
	return treeSha, firstParent, nil
}

func (s *gitRepoStoreGo) findMergeBaseCommitGo(shaA string, shaB string) string {
	if shaA == "" || shaB == "" || shaA == shaB {
		return shaA
	}
	ancA := make(map[string]bool, 64)
	qA := []string{shaA}
	for len(qA) > 0 && len(ancA) < 512 {
		cur := qA[0]
		qA = qA[1:]
		if ancA[cur] {
			continue
		}
		ancA[cur] = true
		_, parents, err := s.parseCommitTreeAndParentsGo(cur)
		if err == nil {
			qA = append(qA, parents...)
		}
	}
	seenB := make(map[string]bool, 64)
	qB := []string{shaB}
	for len(qB) > 0 && len(seenB) < 512 {
		cur := qB[0]
		qB = qB[1:]
		if ancA[cur] {
			return cur
		}
		if seenB[cur] {
			continue
		}
		seenB[cur] = true
		_, parents, err := s.parseCommitTreeAndParentsGo(cur)
		if err == nil {
			qB = append(qB, parents...)
		}
	}
	return shaA
}

const maxGitInflatedObjectBytes = 8 * 1024 * 1024

func (s *gitRepoStoreGo) readGitObjectGo(shaHex string, depth int) (string, []byte, error) {
	if depth > 24 {
		return "", nil, errors.New("git_delta_depth_exceeded")
	}
	low := strings.ToLower(strings.TrimSpace(shaHex))
	if len(low) != 40 || !isHexShaGo(low) {
		return "", nil, errors.New("invalid_object_sha")
	}
	for _, baseD := range s.objectBaseDirsGo() {
		loosePath := filepath.Join(baseD, "objects", low[:2], low[2:])
		if rawLoose, _, err := readBoundedRegularFileGo(loosePath, maxGitInflatedObjectBytes); err == nil {
			zr, zErr := zlib.NewReader(bytes.NewReader(rawLoose))
			if zErr != nil {
				return "", nil, zErr
			}
			plain, rErr := io.ReadAll(io.LimitReader(zr, maxGitInflatedObjectBytes+1))
			_ = zr.Close()
			if rErr != nil {
				return "", nil, rErr
			}
			if len(plain) > maxGitInflatedObjectBytes {
				return "", nil, errors.New("git_loose_object_too_large")
			}
			nul := bytes.IndexByte(plain, 0)
			if nul <= 0 {
				return "", nil, errors.New("corrupt_loose_object")
			}
			hdr := string(plain[:nul])
			sp := strings.IndexByte(hdr, ' ')
			if sp <= 0 {
				return "", nil, errors.New("corrupt_loose_header")
			}
			return hdr[:sp], plain[nul+1:], nil
		}
	}
	rawSha, _ := hex.DecodeString(low)
	for i := range s.packs {
		if off, ok := lookupPackOffsetGo(&s.packs[i], rawSha); ok {
			return s.readPackObjectAtOffsetGo(&s.packs[i], off, depth)
		}
	}
	return "", nil, fmt.Errorf("git_object_not_found:%s", low)
}

func lookupPackOffsetGo(pi *gitPackIndexGo, rawSha []byte) (int64, bool) {
	if len(rawSha) != 20 {
		return 0, false
	}
	total := pi.fanout[255]
	if total == 0 {
		return 0, false
	}
	lo := uint32(0)
	if rawSha[0] > 0 {
		lo = pi.fanout[rawSha[0]-1]
	}
	hi := pi.fanout[rawSha[0]]
	shaTableOff := uint64(8 + 256*4)
	for lo < hi {
		mid := lo + (hi-lo)/2
		pos := shaTableOff + uint64(mid)*20
		if pos+20 > uint64(len(pi.idxBytes)) {
			return 0, false
		}
		cmp := bytes.Compare(pi.idxBytes[pos:pos+20], rawSha)
		if cmp == 0 {
			crcTableOff := shaTableOff + uint64(total)*20
			off4Table := crcTableOff + uint64(total)*4
			offPos := off4Table + uint64(mid)*4
			if offPos+4 > uint64(len(pi.idxBytes)) {
				return 0, false
			}
			v32 := binary.BigEndian.Uint32(pi.idxBytes[offPos : offPos+4])
			if (v32 & 0x80000000) == 0 {
				return int64(v32), true
			}
			idx8 := uint64(v32 & 0x7fffffff)
			off8Table := off4Table + uint64(total)*4
			pos8 := off8Table + idx8*8
			if pos8+8 > uint64(len(pi.idxBytes)) {
				return 0, false
			}
			return int64(binary.BigEndian.Uint64(pi.idxBytes[pos8 : pos8+8])), true
		}
		if cmp < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return 0, false
}

func (s *gitRepoStoreGo) readPackObjectAtOffsetGo(pi *gitPackIndexGo, offset int64, depth int) (string, []byte, error) {
	if depth > 24 {
		return "", nil, errors.New("pack_delta_depth_exceeded")
	}
	if offset < 12 {
		return "", nil, errors.New("invalid_pack_object_offset")
	}
	pFi, pStErr := os.Lstat(pi.packPath)
	if pStErr != nil || pFi.Mode()&os.ModeSymlink != 0 || !pFi.Mode().IsRegular() {
		return "", nil, errors.New("pack_file_not_regular")
	}
	f, err := os.Open(pi.packPath)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	if fSt, fErr := f.Stat(); fErr != nil || !os.SameFile(pFi, fSt) || offset >= fSt.Size() {
		return "", nil, errors.New("invalid_pack_file_or_offset")
	}
	if _, sErr := f.Seek(offset, io.SeekStart); sErr != nil {
		return "", nil, sErr
	}
	br := bufio.NewReaderSize(f, 32*1024)
	b0, rErr := br.ReadByte()
	if rErr != nil {
		return "", nil, rErr
	}
	objTypeNum := int((b0 >> 4) & 0x07)
	hdrBytes := 1
	for (b0 & 0x80) != 0 {
		if hdrBytes >= 10 {
			return "", nil, errors.New("pack_header_varint_overflow")
		}
		b0, rErr = br.ReadByte()
		if rErr != nil {
			return "", nil, rErr
		}
		hdrBytes++
	}
	switch objTypeNum {
	case 1, 2, 3, 4:
		zr, zErr := zlib.NewReader(br)
		if zErr != nil {
			return "", nil, zErr
		}
		data, ioErr := io.ReadAll(io.LimitReader(zr, maxGitInflatedObjectBytes+1))
		_ = zr.Close()
		if ioErr != nil {
			return "", nil, ioErr
		}
		if len(data) > maxGitInflatedObjectBytes {
			return "", nil, errors.New("pack_object_too_large")
		}
		tName := map[int]string{1: "commit", 2: "tree", 3: "blob", 4: "tag"}[objTypeNum]
		return tName, data, nil
	case 6:
		c, e1 := br.ReadByte()
		if e1 != nil {
			return "", nil, e1
		}
		negOff := int64(c & 0x7f)
		offBytes := 1
		for (c & 0x80) != 0 {
			if offBytes >= 9 || negOff > (1<<55) {
				return "", nil, errors.New("pack_ofs_delta_varint_overflow")
			}
			c, e1 = br.ReadByte()
			if e1 != nil {
				return "", nil, e1
			}
			negOff = ((negOff + 1) << 7) | int64(c&0x7f)
			offBytes++
		}
		if negOff <= 0 || offset-negOff < 12 {
			return "", nil, errors.New("invalid_ofs_delta_base_offset")
		}
		baseType, baseData, bErr := s.readPackObjectAtOffsetGo(pi, offset-negOff, depth+1)
		if bErr != nil {
			return "", nil, bErr
		}
		zr, zErr := zlib.NewReader(br)
		if zErr != nil {
			return "", nil, zErr
		}
		deltaBytes, dErr := io.ReadAll(io.LimitReader(zr, maxGitInflatedObjectBytes+1))
		_ = zr.Close()
		if dErr != nil {
			return "", nil, dErr
		}
		if len(deltaBytes) > maxGitInflatedObjectBytes {
			return "", nil, errors.New("pack_delta_too_large")
		}
		patched, pErr := applyGitDeltaGo(baseData, deltaBytes)
		return baseType, patched, pErr
	case 7:
		var refSha [20]byte
		if _, ioErr := io.ReadFull(br, refSha[:]); ioErr != nil {
			return "", nil, ioErr
		}
		baseType, baseData, bErr := s.readGitObjectGo(hex.EncodeToString(refSha[:]), depth+1)
		if bErr != nil {
			return "", nil, bErr
		}
		zr, zErr := zlib.NewReader(br)
		if zErr != nil {
			return "", nil, zErr
		}
		deltaBytes, dErr := io.ReadAll(io.LimitReader(zr, maxGitInflatedObjectBytes+1))
		_ = zr.Close()
		if dErr != nil {
			return "", nil, dErr
		}
		if len(deltaBytes) > maxGitInflatedObjectBytes {
			return "", nil, errors.New("pack_delta_too_large")
		}
		patched, pErr := applyGitDeltaGo(baseData, deltaBytes)
		return baseType, patched, pErr
	default:
		return "", nil, fmt.Errorf("unsupported_pack_obj_type:%d", objTypeNum)
	}
}

func readGitVarintGo(buf []byte, pos int) (uint64, int, bool) {
	var val uint64
	var shift uint
	for pos < len(buf) {
		b := buf[pos]
		pos++
		if shift >= 64 || (shift == 63 && (b&0x7f) > 1) {
			return 0, pos, false
		}
		val |= uint64(b&0x7f) << shift
		if (b & 0x80) == 0 {
			return val, pos, true
		}
		shift += 7
	}
	return 0, pos, false
}

func applyGitDeltaGo(base []byte, delta []byte) ([]byte, error) {
	srcLen, pos, ok1 := readGitVarintGo(delta, 0)
	if !ok1 || srcLen != uint64(len(base)) {
		return nil, errors.New("delta_base_length_mismatch")
	}
	targetLen, pos2, ok2 := readGitVarintGo(delta, pos)
	if !ok2 {
		return nil, errors.New("delta_target_varint_invalid")
	}
	pos = pos2
	if targetLen > maxGitInflatedObjectBytes {
		return nil, errors.New("delta_target_too_large")
	}
	out := make([]byte, 0, int(targetLen))
	for pos < len(delta) {
		cmd := delta[pos]
		pos++
		if (cmd & 0x80) != 0 {
			var cpOff, cpSize uint32
			if (cmd & 0x01) != 0 && pos < len(delta) {
				cpOff |= uint32(delta[pos])
				pos++
			}
			if (cmd & 0x02) != 0 && pos < len(delta) {
				cpOff |= uint32(delta[pos]) << 8
				pos++
			}
			if (cmd & 0x04) != 0 && pos < len(delta) {
				cpOff |= uint32(delta[pos]) << 16
				pos++
			}
			if (cmd & 0x08) != 0 && pos < len(delta) {
				cpOff |= uint32(delta[pos]) << 24
				pos++
			}
			if (cmd & 0x10) != 0 && pos < len(delta) {
				cpSize |= uint32(delta[pos])
				pos++
			}
			if (cmd & 0x20) != 0 && pos < len(delta) {
				cpSize |= uint32(delta[pos]) << 8
				pos++
			}
			if (cmd & 0x40) != 0 && pos < len(delta) {
				cpSize |= uint32(delta[pos]) << 16
				pos++
			}
			if cpSize == 0 {
				cpSize = 0x10000
			}
			end := uint64(cpOff) + uint64(cpSize)
			if end > uint64(len(base)) || uint64(len(out))+uint64(cpSize) > targetLen {
				return nil, errors.New("delta_copy_out_of_bounds")
			}
			out = append(out, base[cpOff:end]...)
		} else if cmd > 0 {
			litLen := int(cmd)
			if pos+litLen > len(delta) || uint64(len(out))+uint64(litLen) > targetLen {
				return nil, errors.New("delta_literal_out_of_bounds")
			}
			out = append(out, delta[pos:pos+litLen]...)
			pos += litLen
		} else {
			return nil, errors.New("invalid_delta_opcode_zero")
		}
	}
	if uint64(len(out)) != targetLen {
		return nil, errors.New("delta_target_length_mismatch")
	}
	return out, nil
}

const maxGitTreeVisitsGo = 4096

func (s *gitRepoStoreGo) flattenGitTreeGo(treeSha string, prefix string, out map[string]string, depth int, visits *int) error {
	if depth > 24 || len(out) > 25000 {
		return nil
	}
	if visits != nil {
		*visits++
		if *visits > maxGitTreeVisitsGo {
			return errors.New("git_tree_visit_budget_exceeded")
		}
	}
	objType, raw, err := s.readGitObjectGo(treeSha, 0)
	if err != nil {
		return err
	}
	if objType != "tree" {
		return fmt.Errorf("expected_tree_got_%s", objType)
	}
	pos := 0
	for pos < len(raw) {
		spIdx := bytes.IndexByte(raw[pos:], ' ')
		if spIdx <= 0 {
			break
		}
		mode := string(raw[pos : pos+spIdx])
		pos += spIdx + 1
		nulIdx := bytes.IndexByte(raw[pos:], 0)
		if nulIdx <= 0 || pos+nulIdx+1+20 > len(raw) {
			break
		}
		name := string(raw[pos : pos+nulIdx])
		pos += nulIdx + 1
		entrySha := hex.EncodeToString(raw[pos : pos+20])
		pos += 20
		if name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
			continue
		}
		rel := name
		if prefix != "" {
			rel = prefix + "/" + name
		}
		if mode == "40000" || mode == "040000" {
			if err := s.flattenGitTreeGo(entrySha, rel, out, depth+1, visits); err != nil {
				return err
			}
		} else if mode != "160000" && mode != "120000" {
			out[rel] = entrySha
		}
	}
	return nil
}

func computeGitBlobSha1HexGo(content []byte) string {
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(content))
	_, _ = h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

func isSkippedWorktreeDirGo(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "node_modules", "__pycache__", ".venv", "venv", ".terraform", "dist", "target":
		return true
	}
	return false
}

func DiffGitWorkspaceGo(req GitDiffWorkspaceReqGo) GitDiffWorkspaceReportGo {
	rep := GitDiffWorkspaceReportGo{
		ABI:          1000,
		OK:           false,
		SinceRef:     strings.TrimSpace(req.SinceRef),
		ChangedFiles: []string{},
	}
	store, err := openGitRepoStoreGo(req.RepoPath)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.RepoRoot = store.workRoot

	sinceExpr := rep.SinceRef
	if sinceExpr == "" {
		sinceExpr = "HEAD"
	}
	baseExpr := sinceExpr
	targetExpr := ""
	useTripleDotMergeBase := false
	if strings.Contains(sinceExpr, "...") {
		parts := strings.SplitN(sinceExpr, "...", 2)
		baseExpr = strings.TrimSpace(parts[0])
		targetExpr = strings.TrimSpace(parts[1])
		useTripleDotMergeBase = true
	} else if strings.Contains(sinceExpr, "..") {
		parts := strings.SplitN(sinceExpr, "..", 2)
		baseExpr = strings.TrimSpace(parts[0])
		targetExpr = strings.TrimSpace(parts[1])
	}

	baseSha, bErr := store.resolveCommitExprGo(baseExpr)
	if bErr != nil {
		rep.Error = bErr.Error()
		return rep
	}
	if useTripleDotMergeBase {
		mbRight := targetExpr
		if mbRight == "" {
			mbRight = "HEAD"
		}
		if rightSha, rErr := store.resolveCommitExprGo(mbRight); rErr == nil {
			baseSha = store.findMergeBaseCommitGo(baseSha, rightSha)
		}
	}
	rep.BaseCommit = baseSha
	baseTreeSha, _, tErr := store.parseCommitTreeAndParentGo(baseSha)
	if tErr != nil {
		rep.Error = tErr.Error()
		return rep
	}
	baseMap := make(map[string]string)
	baseVisits := 0
	if fErr := store.flattenGitTreeGo(baseTreeSha, "", baseMap, 0, &baseVisits); fErr != nil {
		rep.Error = fErr.Error()
		return rep
	}

	changedSet := make(map[string]bool)
	deletedSet := make(map[string]bool)

	if targetExpr != "" {
		tgtSha, tgErr := store.resolveCommitExprGo(targetExpr)
		if tgErr != nil {
			rep.Error = tgErr.Error()
			return rep
		}
		rep.TargetCommit = tgtSha
		tgtTreeSha, _, ttErr := store.parseCommitTreeAndParentGo(tgtSha)
		if ttErr != nil {
			rep.Error = ttErr.Error()
			return rep
		}
		tgtMap := make(map[string]string)
		tgtVisits := 0
		if fErr := store.flattenGitTreeGo(tgtTreeSha, "", tgtMap, 0, &tgtVisits); fErr != nil {
			rep.Error = fErr.Error()
			return rep
		}
		for p, sha := range tgtMap {
			if oldSha, ok := baseMap[p]; !ok || oldSha != sha {
				changedSet[p] = true
			}
		}
		for p := range baseMap {
			if _, ok := tgtMap[p]; !ok {
				deletedSet[p] = true
			}
		}
	} else {
		seenDisk := make(map[string]bool)
		_ = filepath.WalkDir(store.workRoot, func(fullP string, d os.DirEntry, wErr error) error {
			if wErr != nil {
				return nil
			}
			if d.IsDir() {
				if fullP != store.workRoot && isSkippedWorktreeDirGo(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.EqualFold(d.Name(), ".git") {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
				return nil
			}
			relOs, rErr := filepath.Rel(store.workRoot, fullP)
			if rErr != nil {
				return nil
			}
			rel := filepath.ToSlash(relOs)
			seenDisk[rel] = true
			fi, iErr := d.Info()
			if iErr != nil || !fi.Mode().IsRegular() || fi.Size() < 0 || fi.Size() > 512*1024*1024 {
				return nil
			}
			var blobSha string
			if fi.Size() <= 8*1024*1024 {
				raw, _, rdErr := readBoundedRegularFileGo(fullP, 8*1024*1024)
				if rdErr != nil {
					return nil
				}
				blobSha = computeGitBlobSha1HexGo(raw)
			} else {
				lfi, lErr := os.Lstat(fullP)
				if lErr != nil || !lfi.Mode().IsRegular() {
					return nil
				}
				fBig, oErr := os.Open(fullP)
				if oErr != nil {
					return nil
				}
				stBig, sErr := fBig.Stat()
				if sErr != nil || !os.SameFile(lfi, stBig) || !stBig.Mode().IsRegular() {
					_ = fBig.Close()
					return nil
				}
				h := sha1.New()
				_, _ = fmt.Fprintf(h, "blob %d\x00", stBig.Size())
				nCopied, cErr := io.Copy(h, io.LimitReader(fBig, stBig.Size()+1))
				_ = fBig.Close()
				if cErr != nil || nCopied != stBig.Size() {
					return nil
				}
				blobSha = hex.EncodeToString(h.Sum(nil))
			}
			if oldSha, exists := baseMap[rel]; !exists || oldSha != blobSha {
				changedSet[rel] = true
			}
			return nil
		})
		for p := range baseMap {
			if !seenDisk[p] {
				fullCheck := filepath.Join(store.workRoot, filepath.FromSlash(p))
				if _, stErr := os.Lstat(fullCheck); os.IsNotExist(stErr) {
					deletedSet[p] = true
				}
			}
		}
	}

	for p := range changedSet {
		rep.ChangedFiles = append(rep.ChangedFiles, p)
	}
	sort.Strings(rep.ChangedFiles)
	for p := range deletedSet {
		rep.DeletedFiles = append(rep.DeletedFiles, p)
	}
	sort.Strings(rep.DeletedFiles)
	rep.OK = true
	return rep
}

func DiffGitWorkspaceFromJsonBytesGo(raw []byte) (GitDiffWorkspaceReportGo, error) {
	var req GitDiffWorkspaceReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return GitDiffWorkspaceReportGo{ABI: 1000, OK: false, Error: "invalid_json"}, err
	}
	return DiffGitWorkspaceGo(req), nil
}

func DiffGitWorkspaceFromFileGo(jsonPath string) (GitDiffWorkspaceReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return GitDiffWorkspaceReportGo{ABI: 1000, OK: false, Error: "read_failed"}, err
	}
	return DiffGitWorkspaceFromJsonBytesGo(raw)
}

func WriteLooseGitObjectGo(gitDir string, objType string, payload []byte) (string, error) {
	hdr := fmt.Sprintf("%s %d\x00", objType, len(payload))
	full := make([]byte, 0, len(hdr)+len(payload))
	full = append(full, []byte(hdr)...)
	full = append(full, payload...)
	sum := sha1.Sum(full)
	shaHex := hex.EncodeToString(sum[:])
	objDir := filepath.Join(gitDir, "objects", shaHex[:2])
	if err := os.MkdirAll(objDir, 0700); err != nil {
		return "", err
	}
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write(full); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(objDir, shaHex[2:]), zbuf.Bytes(), 0600); err != nil {
		return "", err
	}
	return shaHex, nil
}
