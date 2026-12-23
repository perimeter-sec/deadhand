// DEADHAND Native Go Compiler-Free NVT v3 Safe Expression DSL Engine (ABI=1000)
// Bounded recursive-descent / Pratt evaluator (maxDepth <= 16, maxTokens <= 256, Go RE2 O(N) regex)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	NvtExprMaxTokensGo = 256
	NvtExprMaxDepthGo  = 16
	NvtExprMaxBytesGo  = 4096
)

var (
	ErrNvtExprEmpty     = errors.New("nvt_expr_empty")
	ErrNvtExprTooLong   = errors.New("nvt_expr_exceeds_4096_bytes")
	ErrNvtExprMaxTokens = errors.New("nvt_expr_exceeds_256_tokens")
	ErrNvtExprMaxDepth  = errors.New("nvt_expr_exceeds_max_depth_16")
)

type nvtExprValKindGo uint8

const (
	nvtValStringGo nvtExprValKindGo = iota
	nvtValIntGo
	nvtValFloatGo
	nvtValBoolGo
)

type NvtExprValGo struct {
	kind nvtExprValKindGo
	sVal string
	iVal int64
	fVal float64
	bVal bool
}

func nvtStrValGo(s string) NvtExprValGo   { return NvtExprValGo{kind: nvtValStringGo, sVal: s} }
func nvtIntValGo(i int64) NvtExprValGo    { return NvtExprValGo{kind: nvtValIntGo, iVal: i} }
func nvtFloatValGo(f float64) NvtExprValGo { return NvtExprValGo{kind: nvtValFloatGo, fVal: f} }
func nvtBoolValGo(b bool) NvtExprValGo    { return NvtExprValGo{kind: nvtValBoolGo, bVal: b} }

func (v NvtExprValGo) AsString() string {
	switch v.kind {
	case nvtValStringGo:
		return v.sVal
	case nvtValIntGo:
		return strconv.FormatInt(v.iVal, 10)
	case nvtValFloatGo:
		return strconv.FormatFloat(v.fVal, 'f', -1, 64)
	case nvtValBoolGo:
		if v.bVal {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func (v NvtExprValGo) AsBool() bool {
	switch v.kind {
	case nvtValBoolGo:
		return v.bVal
	case nvtValIntGo:
		return v.iVal != 0
	case nvtValFloatGo:
		return v.fVal != 0 && !math.IsNaN(v.fVal)
	case nvtValStringGo:
		t := strings.TrimSpace(strings.ToLower(v.sVal))
		return t != "" && t != "false" && t != "0"
	default:
		return false
	}
}

func (v NvtExprValGo) AsNumber() (float64, int64, bool, bool) {
	switch v.kind {
	case nvtValIntGo:
		return float64(v.iVal), v.iVal, true, true
	case nvtValFloatGo:
		return v.fVal, int64(v.fVal), false, !math.IsNaN(v.fVal) && !math.IsInf(v.fVal, 0)
	case nvtValBoolGo:
		if v.bVal {
			return 1, 1, true, true
		}
		return 0, 0, true, true
	case nvtValStringGo:
		s := strings.TrimSpace(v.sVal)
		if s == "" {
			return 0, 0, false, false
		}
		if iv, err := strconv.ParseInt(s, 0, 64); err == nil {
			return float64(iv), iv, true, true
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return fv, int64(fv), false, true
		}
	}
	return 0, 0, false, false
}

type NvtExprContextGo struct {
	Status     int
	Headers    http.Header
	RawHeaders string
	Body       string
	TitleLow   string
	BaseLen    int
	Vars       map[string]string
}

// Mmh3Unsigned32Go implements 32-bit x86 MurmurHash3 bit-identical to C++17 deadhand_mmh3_32.
func Mmh3Unsigned32Go(data []byte, seed uint32) uint32 {
	const c1 uint32 = 0xcc9e2d51
	const c2 uint32 = 0x1b873593
	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4:])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(data) & 3 {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
	}
	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return h1
}

// Mmh3Signed32Go returns the signed 32-bit MurmurHash3 value matching C++17 int32_t FaviconSpec.mmh3.
func Mmh3Signed32Go(data []byte, seed uint32) int32 {
	return int32(Mmh3Unsigned32Go(data, seed))
}

// Mmh3ShodanFavicon32Go computes RFC-2045 76-col base64 + '\n' signed 32-bit MurmurHash3.
func Mmh3ShodanFavicon32Go(raw []byte) int32 {
	b64 := base64.StdEncoding.EncodeToString(raw)
	var buf bytes.Buffer
	for i := 0; i < len(b64); i += 76 {
		end := i + 76
		if end > len(b64) {
			end = len(b64)
		}
		buf.WriteString(b64[i:end])
		buf.WriteByte('\n')
	}
	return Mmh3Signed32Go(buf.Bytes(), 0)
}

var (
	nvtDslRegexCacheMuGo sync.RWMutex
	nvtDslRegexCacheGo   = make(map[string]*regexp.Regexp, 128)
)

func compileCachedNvtRe2Go(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > 512 {
		return nil, errors.New("nvt_expr_regex_pattern_too_long")
	}
	nvtDslRegexCacheMuGo.RLock()
	rx, ok := nvtDslRegexCacheGo[pattern]
	nvtDslRegexCacheMuGo.RUnlock()
	if ok {
		return rx, nil
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	nvtDslRegexCacheMuGo.Lock()
	if len(nvtDslRegexCacheGo) >= 512 {
		nvtDslRegexCacheGo = make(map[string]*regexp.Regexp, 128)
	}
	nvtDslRegexCacheGo[pattern] = compiled
	nvtDslRegexCacheMuGo.Unlock()
	return compiled, nil
}

type nvtTokKindGo uint8

const (
	nvtTokEOFGo nvtTokKindGo = iota
	nvtTokIdentGo
	nvtTokStringGo
	nvtTokIntGo
	nvtTokFloatGo
	nvtTokLParenGo
	nvtTokRParenGo
	nvtTokCommaGo
	nvtTokOpGo
)

type nvtTokenGo struct {
	kind nvtTokKindGo
	text string
	iVal int64
	fVal float64
}

func tokenizeNvtExprGo(src string) ([]nvtTokenGo, error) {
	if len(src) > NvtExprMaxBytesGo {
		return nil, ErrNvtExprTooLong
	}
	trimmed := strings.TrimSpace(src)
	if trimmed == "" {
		return nil, ErrNvtExprEmpty
	}
	out := make([]nvtTokenGo, 0, 24)
	i, n := 0, len(src)
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if len(out) >= NvtExprMaxTokensGo {
			return nil, ErrNvtExprMaxTokens
		}
		if c == '(' {
			out = append(out, nvtTokenGo{kind: nvtTokLParenGo, text: "("})
			i++
			continue
		}
		if c == ')' {
			out = append(out, nvtTokenGo{kind: nvtTokRParenGo, text: ")"})
			i++
			continue
		}
		if c == ',' {
			out = append(out, nvtTokenGo{kind: nvtTokCommaGo, text: ","})
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quote := c
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				ch := src[i]
				if ch == '\\' && i+1 < n {
					nxt := src[i+1]
					switch nxt {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					case '\\', '\'', '"':
						sb.WriteByte(nxt)
					default:
						sb.WriteByte('\\')
						sb.WriteByte(nxt)
					}
					i += 2
					continue
				}
				if ch == quote {
					i++
					closed = true
					break
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, errors.New("nvt_expr_unterminated_string")
			}
			out = append(out, nvtTokenGo{kind: nvtTokStringGo, text: sb.String()})
			continue
		}
		if c >= '0' && c <= '9' {
			start := i
			isFloat := false
			if c == '0' && i+1 < n && (src[i+1] == 'x' || src[i+1] == 'X') {
				i += 2
				for i < n && ((src[i] >= '0' && src[i] <= '9') || (src[i] >= 'a' && src[i] <= 'f') || (src[i] >= 'A' && src[i] <= 'F')) {
					i++
				}
				iv, err := strconv.ParseInt(src[start:i], 0, 64)
				if err != nil {
					return nil, err
				}
				out = append(out, nvtTokenGo{kind: nvtTokIntGo, text: src[start:i], iVal: iv})
				continue
			}
			for i < n && ((src[i] >= '0' && src[i] <= '9') || src[i] == '.') {
				if src[i] == '.' {
					if isFloat {
						break
					}
					isFloat = true
				}
				i++
			}
			lit := src[start:i]
			if isFloat {
				fv, err := strconv.ParseFloat(lit, 64)
				if err != nil {
					return nil, err
				}
				out = append(out, nvtTokenGo{kind: nvtTokFloatGo, text: lit, fVal: fv})
			} else {
				iv, err := strconv.ParseInt(lit, 10, 64)
				if err != nil {
					return nil, err
				}
				out = append(out, nvtTokenGo{kind: nvtTokIntGo, text: lit, iVal: iv})
			}
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			start := i
			for i < n && ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z') || (src[i] >= '0' && src[i] <= '9') || src[i] == '_') {
				i++
			}
			word := src[start:i]
			switch strings.ToLower(word) {
			case "and":
				out = append(out, nvtTokenGo{kind: nvtTokOpGo, text: "&&"})
			case "or":
				out = append(out, nvtTokenGo{kind: nvtTokOpGo, text: "||"})
			case "not":
				out = append(out, nvtTokenGo{kind: nvtTokOpGo, text: "!"})
			default:
				out = append(out, nvtTokenGo{kind: nvtTokIdentGo, text: word})
			}
			continue
		}
		if i+1 < n {
			two := src[i : i+2]
			switch two {
			case "&&", "||", "==", "!=", "<=", ">=", "=~", "!~":
				out = append(out, nvtTokenGo{kind: nvtTokOpGo, text: two})
				i += 2
				continue
			}
		}
		switch c {
		case '!', '<', '>', '+', '-', '*':
			out = append(out, nvtTokenGo{kind: nvtTokOpGo, text: string(c)})
			i++
		default:
			return nil, fmt.Errorf("nvt_expr_unexpected_char:%q", c)
		}
	}
	out = append(out, nvtTokenGo{kind: nvtTokEOFGo})
	return out, nil
}

type nvtAstNodeKindGo uint8

const (
	nvtNodeLitGo nvtAstNodeKindGo = iota
	nvtNodeIdentGo
	nvtNodeUnaryGo
	nvtNodeBinaryGo
	nvtNodeCallGo
)

type nvtAstNodeGo struct {
	kind  nvtAstNodeKindGo
	op    string
	ident string
	val   NvtExprValGo
	left  *nvtAstNodeGo
	right *nvtAstNodeGo
	args  []*nvtAstNodeGo
}

type nvtExprParserGo struct {
	toks []nvtTokenGo
	pos  int
}

func (p *nvtExprParserGo) peek() nvtTokenGo {
	if p.pos >= len(p.toks) {
		return nvtTokenGo{kind: nvtTokEOFGo}
	}
	return p.toks[p.pos]
}

func (p *nvtExprParserGo) next() nvtTokenGo {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func nvtBinaryPrecGo(op string) int {
	switch op {
	case "||":
		return 1
	case "&&":
		return 2
	case "==", "!=", "=~", "!~":
		return 3
	case "<", "<=", ">", ">=":
		return 4
	case "+", "-":
		return 5
	case "*":
		return 6
	default:
		return 0
	}
}

func (p *nvtExprParserGo) parseExpr(minPrec int, depth int) (*nvtAstNodeGo, error) {
	if depth > NvtExprMaxDepthGo {
		return nil, ErrNvtExprMaxDepth
	}
	lhs, err := p.parseUnary(depth)
	if err != nil {
		return nil, err
	}
	chainDepth := depth
	for {
		tok := p.peek()
		if tok.kind != nvtTokOpGo {
			break
		}
		prec := nvtBinaryPrecGo(tok.text)
		if prec < minPrec || prec == 0 {
			break
		}
		chainDepth++
		if chainDepth > NvtExprMaxDepthGo {
			return nil, ErrNvtExprMaxDepth
		}
		p.next()
		rhs, rErr := p.parseExpr(prec+1, chainDepth)
		if rErr != nil {
			return nil, rErr
		}
		lhs = &nvtAstNodeGo{kind: nvtNodeBinaryGo, op: tok.text, left: lhs, right: rhs}
	}
	return lhs, nil
}

func (p *nvtExprParserGo) parseUnary(depth int) (*nvtAstNodeGo, error) {
	if depth > NvtExprMaxDepthGo {
		return nil, ErrNvtExprMaxDepth
	}
	tok := p.peek()
	if tok.kind == nvtTokOpGo && (tok.text == "!" || tok.text == "-" || tok.text == "+") {
		p.next()
		sub, err := p.parseUnary(depth + 1)
		if err != nil {
			return nil, err
		}
		return &nvtAstNodeGo{kind: nvtNodeUnaryGo, op: tok.text, left: sub}, nil
	}
	return p.parsePrimary(depth)
}

func (p *nvtExprParserGo) parsePrimary(depth int) (*nvtAstNodeGo, error) {
	if depth > NvtExprMaxDepthGo {
		return nil, ErrNvtExprMaxDepth
	}
	tok := p.next()
	switch tok.kind {
	case nvtTokStringGo:
		return &nvtAstNodeGo{kind: nvtNodeLitGo, val: nvtStrValGo(tok.text)}, nil
	case nvtTokIntGo:
		return &nvtAstNodeGo{kind: nvtNodeLitGo, val: nvtIntValGo(tok.iVal)}, nil
	case nvtTokFloatGo:
		return &nvtAstNodeGo{kind: nvtNodeLitGo, val: nvtFloatValGo(tok.fVal)}, nil
	case nvtTokLParenGo:
		inner, err := p.parseExpr(1, depth+1)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != nvtTokRParenGo {
			return nil, errors.New("nvt_expr_missing_rparen")
		}
		p.next()
		return inner, nil
	case nvtTokIdentGo:
		low := strings.ToLower(tok.text)
		if p.peek().kind == nvtTokLParenGo {
			p.next()
			var args []*nvtAstNodeGo
			if p.peek().kind != nvtTokRParenGo {
				for {
					if len(args) >= 32 {
						return nil, errors.New("nvt_expr_too_many_call_args")
					}
					argNode, aErr := p.parseExpr(1, depth+1)
					if aErr != nil {
						return nil, aErr
					}
					args = append(args, argNode)
					if p.peek().kind == nvtTokCommaGo {
						p.next()
						continue
					}
					break
				}
			}
			if p.peek().kind != nvtTokRParenGo {
				return nil, errors.New("nvt_expr_missing_call_rparen")
			}
			p.next()
			return &nvtAstNodeGo{kind: nvtNodeCallGo, ident: low, args: args}, nil
		}
		if low == "true" {
			return &nvtAstNodeGo{kind: nvtNodeLitGo, val: nvtBoolValGo(true)}, nil
		}
		if low == "false" {
			return &nvtAstNodeGo{kind: nvtNodeLitGo, val: nvtBoolValGo(false)}, nil
		}
		return &nvtAstNodeGo{kind: nvtNodeIdentGo, ident: tok.text}, nil
	default:
		return nil, fmt.Errorf("nvt_expr_unexpected_token:%s", tok.text)
	}
}

func nvtAstHeightGo(node *nvtAstNodeGo) int {
	if node == nil {
		return 0
	}
	maxChild := nvtAstHeightGo(node.left)
	if rh := nvtAstHeightGo(node.right); rh > maxChild {
		maxChild = rh
	}
	for _, a := range node.args {
		if ah := nvtAstHeightGo(a); ah > maxChild {
			maxChild = ah
		}
	}
	return 1 + maxChild
}

func parseNvtExprAstGo(expr string) (*nvtAstNodeGo, error) {
	toks, err := tokenizeNvtExprGo(expr)
	if err != nil {
		return nil, err
	}
	parser := &nvtExprParserGo{toks: toks}
	root, pErr := parser.parseExpr(1, 1)
	if pErr != nil {
		return nil, pErr
	}
	if parser.peek().kind != nvtTokEOFGo {
		return nil, fmt.Errorf("nvt_expr_trailing_token:%s", parser.peek().text)
	}
	if nvtAstHeightGo(root) > NvtExprMaxDepthGo {
		return nil, ErrNvtExprMaxDepth
	}
	return root, nil
}

// NvtExprReferencesStatusIdentGo checks whether an expression AST references status or status_code identifiers.
func NvtExprReferencesStatusIdentGo(expr string) bool {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return false
	}
	probeExpr, okP := bindNvtExprPlaceholdersCoreGo(trimmed, nil, true)
	if !okP {
		return false
	}
	root, err := parseNvtExprAstGo(probeExpr)
	if err != nil {
		return false
	}
	idents := make(map[string]bool)
	collectNvtAstIdentsGo(root, idents)
	for id := range idents {
		low := strings.ToLower(id)
		if low == "status" || low == "status_code" {
			return true
		}
	}
	return false
}

// BindNvtExprTemplatePlaceholdersGo safely binds {{var}} placeholders in DSL expressions without quote-breakage or AST injection.
func BindNvtExprTemplatePlaceholdersGo(rawExpr string, vars map[string]string) (string, bool) {
	return bindNvtExprPlaceholdersCoreGo(rawExpr, vars, false)
}

func bindNvtExprPlaceholdersCoreGo(rawExpr string, vars map[string]string, dummyIfMissing bool) (string, bool) {
	if !strings.Contains(rawExpr, "{{") {
		return rawExpr, true
	}
	escapeForQuote := func(v string, q byte) string {
		var sb strings.Builder
		sb.Grow(len(v) + 8)
		for i := 0; i < len(v); i++ {
			c := v[i]
			switch c {
			case '\\':
				sb.WriteString(`\\`)
			case '\n':
				sb.WriteString(`\n`)
			case '\r':
				sb.WriteString(`\r`)
			case '\t':
				sb.WriteString(`\t`)
			case 0:
			default:
				if c == q {
					sb.WriteByte('\\')
					sb.WriteByte(q)
				} else {
					sb.WriteByte(c)
				}
			}
		}
		return sb.String()
	}
	var out strings.Builder
	out.Grow(len(rawExpr) + 32)
	var quoteCh byte
	for i := 0; i < len(rawExpr); {
		ch := rawExpr[i]
		if quoteCh != 0 {
			if ch == '\\' && i+1 < len(rawExpr) {
				out.WriteByte(ch)
				out.WriteByte(rawExpr[i+1])
				i += 2
				continue
			}
			if ch == quoteCh {
				quoteCh = 0
				out.WriteByte(ch)
				i++
				continue
			}
		} else if ch == '\'' || ch == '"' {
			quoteCh = ch
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '{' && i+1 < len(rawExpr) && rawExpr[i+1] == '{' {
			end := strings.Index(rawExpr[i+2:], "}}")
			if end < 0 {
				return "", false
			}
			key := strings.TrimSpace(rawExpr[i+2 : i+2+end])
			if key == "" {
				return "", false
			}
			val, exists := vars[key]
			if !exists {
				if !dummyIfMissing {
					return "", false
				}
				val = "_"
			}
			if quoteCh != 0 {
				out.WriteString(escapeForQuote(val, quoteCh))
			} else {
				out.WriteByte('"')
				out.WriteString(escapeForQuote(val, '"'))
				out.WriteByte('"')
			}
			i += 2 + end + 2
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String(), true
}

// ValidateNvtExprSyntaxGo statically validates token budget, recursion depth <= 16, and function names.
func ValidateNvtExprSyntaxGo(expr string) error {
	root, err := parseNvtExprAstGo(expr)
	if err != nil {
		return err
	}
	return validateNvtAstFunctionsGo(root)
}

var allowedNvtDslFuncsGo = map[string]bool{
	"sha256": true, "mmh3": true, "mmh3_shodan": true, "base64": true, "base64_decode": true,
	"jsonpath": true, "xpath": true, "len_delta": true, "semver_in_range": true,
	"header": true, "cookie": true, "regex_extract": true, "lookup": true, "coalesce": true,
	"lower": true, "upper": true, "trim": true, "len": true, "contains": true,
	"starts_with": true, "ends_with": true, "int": true, "str": true,
}

func validateNvtAstFunctionsGo(node *nvtAstNodeGo) error {
	if node == nil {
		return nil
	}
	if node.kind == nvtNodeCallGo {
		if !allowedNvtDslFuncsGo[node.ident] {
			return fmt.Errorf("nvt_expr_unknown_function:%s", node.ident)
		}
		for _, a := range node.args {
			if err := validateNvtAstFunctionsGo(a); err != nil {
				return err
			}
		}
		return nil
	}
	if err := validateNvtAstFunctionsGo(node.left); err != nil {
		return err
	}
	return validateNvtAstFunctionsGo(node.right)
}

func collectNvtAstIdentsGo(node *nvtAstNodeGo, out map[string]bool) {
	if node == nil {
		return
	}
	if node.kind == nvtNodeIdentGo {
		out[node.ident] = true
		return
	}
	collectNvtAstIdentsGo(node.left, out)
	collectNvtAstIdentsGo(node.right, out)
	for _, a := range node.args {
		collectNvtAstIdentsGo(a, out)
	}
}

// OrderNvtExtractExprKeysGo returns a deterministic topological evaluation order for extract_expr maps.
func OrderNvtExtractExprKeysGo(exprMap map[string]string, explicitOrder []string) []string {
	if len(exprMap) == 0 {
		return nil
	}
	if len(explicitOrder) > 0 {
		seen := make(map[string]bool, len(exprMap))
		out := make([]string, 0, len(exprMap))
		for _, k := range explicitOrder {
			if _, ok := exprMap[k]; ok && !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
		var rem []string
		for k := range exprMap {
			if !seen[k] {
				rem = append(rem, k)
			}
		}
		sort.Strings(rem)
		return append(out, rem...)
	}
	keys := make([]string, 0, len(exprMap))
	for k := range exprMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) <= 1 {
		return keys
	}
	deps := make(map[string][]string, len(keys))
	inDeg := make(map[string]int, len(keys))
	for _, k := range keys {
		inDeg[k] = 0
	}
	for _, k := range keys {
		root, err := parseNvtExprAstGo(exprMap[k])
		if err != nil {
			continue
		}
		refs := make(map[string]bool)
		collectNvtAstIdentsGo(root, refs)
		for ref := range refs {
			if ref != k {
				if _, exists := exprMap[ref]; exists {
					deps[ref] = append(deps[ref], k)
					inDeg[k]++
				}
			}
		}
	}
	var ready []string
	for _, k := range keys {
		if inDeg[k] == 0 {
			ready = append(ready, k)
		}
	}
	out := make([]string, 0, len(keys))
	visited := make(map[string]bool, len(keys))
	for len(ready) > 0 {
		sort.Strings(ready)
		cur := ready[0]
		ready = ready[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true
		out = append(out, cur)
		for _, nxt := range deps[cur] {
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				ready = append(ready, nxt)
			}
		}
	}
	for _, k := range keys {
		if !visited[k] {
			out = append(out, k)
		}
	}
	return out
}

func evalNvtAstGo(node *nvtAstNodeGo, ctx *NvtExprContextGo, depth int) (NvtExprValGo, error) {
	if depth > NvtExprMaxDepthGo {
		return NvtExprValGo{}, ErrNvtExprMaxDepth
	}
	if node == nil {
		return nvtStrValGo(""), nil
	}
	switch node.kind {
	case nvtNodeLitGo:
		return node.val, nil
	case nvtNodeIdentGo:
		return resolveNvtIdentGo(node.ident, ctx), nil
	case nvtNodeUnaryGo:
		v, err := evalNvtAstGo(node.left, ctx, depth+1)
		if err != nil {
			return NvtExprValGo{}, err
		}
		switch node.op {
		case "!":
			return nvtBoolValGo(!v.AsBool()), nil
		case "-":
			fv, iv, isInt, ok := v.AsNumber()
			if !ok {
				return nvtIntValGo(0), nil
			}
			if isInt {
				return nvtIntValGo(-iv), nil
			}
			return nvtFloatValGo(-fv), nil
		case "+":
			fv, iv, isInt, ok := v.AsNumber()
			if !ok {
				return nvtIntValGo(0), nil
			}
			if isInt {
				return nvtIntValGo(iv), nil
			}
			return nvtFloatValGo(fv), nil
		}
	case nvtNodeBinaryGo:
		if node.op == "||" {
			lv, err := evalNvtAstGo(node.left, ctx, depth+1)
			if err != nil {
				return NvtExprValGo{}, err
			}
			if lv.AsBool() {
				return nvtBoolValGo(true), nil
			}
			rv, err := evalNvtAstGo(node.right, ctx, depth+1)
			if err != nil {
				return NvtExprValGo{}, err
			}
			return nvtBoolValGo(rv.AsBool()), nil
		}
		if node.op == "&&" {
			lv, err := evalNvtAstGo(node.left, ctx, depth+1)
			if err != nil {
				return NvtExprValGo{}, err
			}
			if !lv.AsBool() {
				return nvtBoolValGo(false), nil
			}
			rv, err := evalNvtAstGo(node.right, ctx, depth+1)
			if err != nil {
				return NvtExprValGo{}, err
			}
			return nvtBoolValGo(rv.AsBool()), nil
		}
		lv, err := evalNvtAstGo(node.left, ctx, depth+1)
		if err != nil {
			return NvtExprValGo{}, err
		}
		rv, err := evalNvtAstGo(node.right, ctx, depth+1)
		if err != nil {
			return NvtExprValGo{}, err
		}
		return evalNvtBinaryOpGo(node.op, lv, rv)
	case nvtNodeCallGo:
		vals := make([]NvtExprValGo, 0, len(node.args))
		for _, a := range node.args {
			av, err := evalNvtAstGo(a, ctx, depth+1)
			if err != nil {
				return NvtExprValGo{}, err
			}
			vals = append(vals, av)
		}
		return evalNvtFuncCallGo(node.ident, vals, ctx)
	}
	return nvtStrValGo(""), nil
}

func resolveNvtIdentGo(ident string, ctx *NvtExprContextGo) NvtExprValGo {
	if ctx == nil {
		return nvtStrValGo("")
	}
	if ctx.Vars != nil {
		if v, ok := ctx.Vars[ident]; ok {
			return nvtStrValGo(v)
		}
	}
	switch strings.ToLower(ident) {
	case "status", "status_code":
		return nvtIntValGo(int64(ctx.Status))
	case "body":
		return nvtStrValGo(ctx.Body)
	case "headers", "raw_headers":
		if ctx.RawHeaders != "" {
			return nvtStrValGo(ctx.RawHeaders)
		}
		return nvtStrValGo(flattenHeadersPreserveCaseGo(ctx.Headers))
	case "content_length", "body_len":
		return nvtIntValGo(int64(len(ctx.Body)))
	case "base_len":
		return nvtIntValGo(int64(ctx.BaseLen))
	case "title":
		if ctx.TitleLow != "" {
			return nvtStrValGo(ctx.TitleLow)
		}
		return nvtStrValGo(extractHtmlTitleLowV3Go(ctx.Body))
	}
	if ctx.Vars != nil {
		for k, v := range ctx.Vars {
			if strings.EqualFold(k, ident) {
				return nvtStrValGo(v)
			}
		}
	}
	return nvtStrValGo("")
}

func evalNvtBinaryOpGo(op string, lv, rv NvtExprValGo) (NvtExprValGo, error) {
	switch op {
	case "=~", "!~":
		rx, err := compileCachedNvtRe2Go(rv.AsString())
		if err != nil {
			return nvtBoolValGo(false), err
		}
		matched := rx.MatchString(lv.AsString())
		if op == "!~" {
			matched = !matched
		}
		return nvtBoolValGo(matched), nil
	case "+":
		lf, li, lInt, lOk := lv.AsNumber()
		rf, ri, rInt, rOk := rv.AsNumber()
		if lv.kind != nvtValStringGo && rv.kind != nvtValStringGo && lOk && rOk {
			if lInt && rInt {
				return nvtIntValGo(li + ri), nil
			}
			return nvtFloatValGo(lf + rf), nil
		}
		return nvtStrValGo(lv.AsString() + rv.AsString()), nil
	case "-", "*":
		lf, li, lInt, lOk := lv.AsNumber()
		rf, ri, rInt, rOk := rv.AsNumber()
		if !lOk || !rOk {
			return nvtIntValGo(0), nil
		}
		if lInt && rInt {
			if op == "-" {
				return nvtIntValGo(li - ri), nil
			}
			return nvtIntValGo(li * ri), nil
		}
		if op == "-" {
			return nvtFloatValGo(lf - rf), nil
		}
		return nvtFloatValGo(lf * rf), nil
	case "==", "!=":
		var eq bool
		if lv.kind == nvtValBoolGo || rv.kind == nvtValBoolGo {
			eq = lv.AsBool() == rv.AsBool()
		} else {
			lf, li, lInt, lOk := lv.AsNumber()
			rf, ri, rInt, rOk := rv.AsNumber()
			if lOk && rOk && (lv.kind != nvtValStringGo || rv.kind != nvtValStringGo) {
				if lInt && rInt {
					eq = li == ri
				} else {
					eq = math.Abs(lf-rf) <= 1e-9
				}
			} else {
				eq = lv.AsString() == rv.AsString()
			}
		}
		if op == "!=" {
			eq = !eq
		}
		return nvtBoolValGo(eq), nil
	case "<", "<=", ">", ">=":
		lf, li, lInt, lOk := lv.AsNumber()
		rf, ri, rInt, rOk := rv.AsNumber()
		var cmp int
		if lOk && rOk {
			if lInt && rInt {
				if li < ri {
					cmp = -1
				} else if li > ri {
					cmp = 1
				}
			} else {
				if lf < rf {
					cmp = -1
				} else if lf > rf {
					cmp = 1
				}
			}
		} else {
			ls, rs := lv.AsString(), rv.AsString()
			if ls < rs {
				cmp = -1
			} else if ls > rs {
				cmp = 1
			}
		}
		switch op {
		case "<":
			return nvtBoolValGo(cmp < 0), nil
		case "<=":
			return nvtBoolValGo(cmp <= 0), nil
		case ">":
			return nvtBoolValGo(cmp > 0), nil
		default:
			return nvtBoolValGo(cmp >= 0), nil
		}
	}
	return nvtBoolValGo(false), fmt.Errorf("nvt_expr_unknown_op:%s", op)
}

func decodePermissiveBase64Go(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b)
		}
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return string(b)
	}
	if b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(cleaned, "=")); err == nil {
		return string(b)
	}
	return ""
}

func tokenizeJsonPathSegmentsGo(pathExpr string) []string {
	p := strings.TrimSpace(pathExpr)
	p = strings.TrimPrefix(p, "$")
	p = strings.TrimPrefix(p, ".")
	if p == "" {
		return nil
	}
	var segs []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '.' {
			flush()
			continue
		}
		if c == '[' {
			flush()
			end := strings.IndexByte(p[i+1:], ']')
			if end < 0 {
				break
			}
			inner := strings.TrimSpace(p[i+1 : i+1+end])
			inner = strings.Trim(inner, `'"`)
			if inner != "" {
				segs = append(segs, inner)
			}
			i += end + 1
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return segs
}

func evalJsonPathOnNodeGo(node any, segs []string) (string, bool) {
	if len(segs) == 0 {
		switch tv := node.(type) {
		case nil:
			return "", false
		case string:
			return tv, true
		case json.Number:
			return tv.String(), true
		case bool:
			if tv {
				return "true", true
			}
			return "false", true
		case float64:
			return strconv.FormatFloat(tv, 'f', -1, 64), true
		default:
			if b, err := json.Marshal(tv); err == nil {
				return string(b), true
			}
			return "", false
		}
	}
	head, rest := segs[0], segs[1:]
	switch cur := node.(type) {
	case map[string]any:
		if head == "*" {
			keys := make([]string, 0, len(cur))
			for k := range cur {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if v, ok := evalJsonPathOnNodeGo(cur[k], rest); ok && v != "" {
					return v, true
				}
			}
			return "", false
		}
		if nxt, ok := cur[head]; ok {
			return evalJsonPathOnNodeGo(nxt, rest)
		}
		for k, nxt := range cur {
			if strings.EqualFold(k, head) {
				return evalJsonPathOnNodeGo(nxt, rest)
			}
		}
	case []any:
		if head == "*" {
			for _, item := range cur {
				if v, ok := evalJsonPathOnNodeGo(item, rest); ok && v != "" {
					return v, true
				}
			}
			return "", false
		}
		idx, err := strconv.Atoi(head)
		if err == nil && idx >= 0 && idx < len(cur) {
			return evalJsonPathOnNodeGo(cur[idx], rest)
		}
	}
	return "", false
}

// EvalNvtJsonPathGo evaluates a safe JSONPath expression against a JSON string.
func EvalNvtJsonPathGo(doc string, pathExpr string) string {
	trimmed := strings.TrimSpace(doc)
	if trimmed == "" || len(trimmed) > 1048576 {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return ""
	}
	segs := tokenizeJsonPathSegmentsGo(pathExpr)
	val, ok := evalJsonPathOnNodeGo(root, segs)
	if !ok {
		return ""
	}
	return val
}

type nvtXPathStepGo struct {
	anyDepth bool
	tag      string
	predAttr string
	predVal  string
}

func parseSafeXPathQueryGo(query string) ([]nvtXPathStepGo, string, bool) {
	q := strings.TrimSpace(query)
	if q == "" || len(q) > 256 {
		return nil, "", false
	}
	wantAttr := ""
	if strings.HasSuffix(q, "/text()") {
		q = strings.TrimSuffix(q, "/text()")
	} else if idx := strings.LastIndex(q, "/@"); idx >= 0 {
		wantAttr = strings.TrimSpace(q[idx+2:])
		q = q[:idx]
	}
	var steps []nvtXPathStepGo
	i := 0
	for i < len(q) {
		anyD := false
		if strings.HasPrefix(q[i:], "//") {
			anyD = true
			i += 2
		} else if q[i] == '/' {
			i++
		}
		start := i
		inBrack := false
		for i < len(q) {
			if q[i] == '[' {
				inBrack = true
			} else if q[i] == ']' {
				inBrack = false
			} else if q[i] == '/' && !inBrack {
				break
			}
			i++
		}
		rawSeg := strings.TrimSpace(q[start:i])
		if rawSeg == "" {
			continue
		}
		st := nvtXPathStepGo{anyDepth: anyD, tag: rawSeg}
		if bIdx := strings.IndexByte(rawSeg, '['); bIdx >= 0 && strings.HasSuffix(rawSeg, "]") {
			st.tag = strings.TrimSpace(rawSeg[:bIdx])
			pred := strings.TrimSpace(rawSeg[bIdx+1 : len(rawSeg)-1])
			if strings.HasPrefix(pred, "@") {
				pred = pred[1:]
				if eq := strings.IndexByte(pred, '='); eq > 0 {
					st.predAttr = strings.TrimSpace(pred[:eq])
					st.predVal = strings.Trim(strings.TrimSpace(pred[eq+1:]), `'"`)
				} else {
					st.predAttr = strings.TrimSpace(pred)
				}
			}
		}
		steps = append(steps, st)
	}
	return steps, wantAttr, len(steps) > 0
}

type nvtXmlElemFrameGo struct {
	name  string
	attrs map[string]string
	text  strings.Builder
}

func xpathStackMatchesStepsGo(stack []nvtXmlElemFrameGo, steps []nvtXPathStepGo) bool {
	if len(steps) == 0 || len(stack) == 0 {
		return false
	}
	var matchRec func(sPos int, stPos int) bool
	matchRec = func(sPos int, stPos int) bool {
		if stPos == len(steps) {
			return sPos == len(stack)
		}
		step := steps[stPos]
		checkElem := func(fr *nvtXmlElemFrameGo) bool {
			if step.tag != "*" && step.tag != "" && !strings.EqualFold(fr.name, step.tag) {
				return false
			}
			if step.predAttr != "" {
				gotV, exists := fr.attrs[strings.ToLower(step.predAttr)]
				if !exists {
					return false
				}
				if step.predVal != "" && !strings.EqualFold(gotV, step.predVal) {
					return false
				}
			}
			return true
		}
		if step.anyDepth {
			for k := sPos; k < len(stack); k++ {
				if checkElem(&stack[k]) && matchRec(k+1, stPos+1) {
					return true
				}
			}
			return false
		}
		if sPos < len(stack) && checkElem(&stack[sPos]) {
			return matchRec(sPos+1, stPos+1)
		}
		return false
	}
	return matchRec(0, 0)
}

var htmlAutoCloseVoidTagsGo = []string{
	"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr",
}

// EvalNvtXPathGo evaluates a safe read-only XPath subset over XML/HTML with entity expansion disabled (0% XXE).
func EvalNvtXPathGo(doc string, query string) string {
	if len(doc) == 0 {
		return ""
	}
	if len(doc) > 524288 {
		doc = truncateValidUTF8Go(doc, 524288)
	}
	steps, wantAttr, ok := parseSafeXPathQueryGo(query)
	if !ok {
		return ""
	}
	dec := xml.NewDecoder(strings.NewReader(doc))
	dec.Strict = false
	dec.AutoClose = htmlAutoCloseVoidTagsGo
	dec.Entity = xml.HTMLEntity

	var stack []nvtXmlElemFrameGo
	matchedDepth := -1
	tokBudget := 0
	for {
		tokBudget++
		if tokBudget > 8192 {
			break
		}
		tok, err := dec.RawToken()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			attrs := make(map[string]string, len(t.Attr))
			for _, a := range t.Attr {
				attrs[strings.ToLower(a.Name.Local)] = a.Value
			}
			stack = append(stack, nvtXmlElemFrameGo{name: t.Name.Local, attrs: attrs})
			if xpathStackMatchesStepsGo(stack, steps) {
				if wantAttr != "" {
					if v, ex := attrs[strings.ToLower(wantAttr)]; ex {
						return strings.TrimSpace(v)
					}
				} else if matchedDepth < 0 {
					matchedDepth = len(stack)
				}
			}
		case xml.CharData:
			if matchedDepth > 0 && matchedDepth == len(stack) {
				stack[len(stack)-1].text.Write(t)
			}
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			if matchedDepth == len(stack) && wantAttr == "" {
				return strings.TrimSpace(stack[len(stack)-1].text.String())
			}
			idx := len(stack) - 1
			for idx >= 0 && !strings.EqualFold(stack[idx].name, t.Name.Local) {
				idx--
			}
			if idx >= 0 {
				if matchedDepth > idx {
					if matchedDepth <= len(stack) && wantAttr == "" {
						if txt := strings.TrimSpace(stack[matchedDepth-1].text.String()); txt != "" {
							return txt
						}
					}
					matchedDepth = -1
				}
				stack = stack[:idx]
			}
		}
	}
	return ""
}

var (
	reApplianceRVerGo   = regexp.MustCompile(`^([0-9]+\.[0-9]+)[Rr]([0-9]+(?:\.[0-9]+)*)$`)
	reNetScalerHyphGo   = regexp.MustCompile(`^([0-9]+\.[0-9]+)-([0-9]+\.[0-9]+)$`)
	reHotfixSuffixVerGo = regexp.MustCompile(`(?i)^(.+?)[-_]h([0-9]{1,3})$`)
)

func isSafeApplianceVersionRunesGo(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isAlphaNum && c != '.' && c != '-' && c != '_' && c != '~' && c != '+' {
			return false
		}
	}
	return true
}

func parseApplianceSemVer8Go(raw string) ([8]int, bool) {
	var zero [8]int
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if !isSafeApplianceVersionRunesGo(s) {
		return zero, false
	}
	hotfixNum := 0
	if m := reHotfixSuffixVerGo.FindStringSubmatch(s); len(m) == 3 {
		s = m[1]
		hotfixNum, _ = strconv.Atoi(m[2])
	}
	if m := reApplianceRVerGo.FindStringSubmatch(s); len(m) == 3 {
		s = m[1] + "." + m[2]
	} else if m := reNetScalerHyphGo.FindStringSubmatch(s); len(m) == 3 {
		s = m[1] + "." + m[2]
	}
	base7, ok := parseSemVerTupleGo(s, false)
	if !ok {
		return zero, false
	}
	var out [8]int
	for i := 0; i < 6; i++ {
		out[i] = base7[i]
	}
	out[6] = hotfixNum
	out[7] = base7[6]
	return out, true
}

func cmpApplianceSemVer8Go(a, b [8]int) int {
	for i := 0; i < 8; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

// EvalNvtSemVerInRangeGo checks minInc <= ver < maxExcl (or <= maxInc when maxInclusive is true) across appliance SemVer formats.
func EvalNvtSemVerInRangeGo(verStr, minInc, maxBound string, maxInclusive bool) bool {
	cur, ok := parseApplianceSemVer8Go(verStr)
	if !ok {
		return false
	}
	minClean := strings.TrimSpace(minInc)
	if minClean != "" && minClean != "*" {
		minClean = strings.TrimPrefix(minClean, ">=")
		minT, okMin := parseApplianceSemVer8Go(strings.TrimSpace(minClean))
		if !okMin || cmpApplianceSemVer8Go(cur, minT) < 0 {
			return false
		}
	}
	maxClean := strings.TrimSpace(maxBound)
	if maxClean != "" && maxClean != "*" {
		effInc := maxInclusive
		if strings.HasPrefix(maxClean, "<=") {
			effInc = true
			maxClean = strings.TrimSpace(strings.TrimPrefix(maxClean, "<="))
		} else if strings.HasPrefix(maxClean, "<") {
			effInc = false
			maxClean = strings.TrimSpace(strings.TrimPrefix(maxClean, "<"))
		}
		maxT, okMax := parseApplianceSemVer8Go(maxClean)
		if !okMax {
			return false
		}
		cmp := cmpApplianceSemVer8Go(cur, maxT)
		if effInc {
			if cmp > 0 {
				return false
			}
		} else if cmp >= 0 {
			return false
		}
	}
	return true
}

func nvtArgLenOrNumGo(v NvtExprValGo) int64 {
	if v.kind == nvtValIntGo {
		return v.iVal
	}
	if v.kind == nvtValFloatGo {
		return int64(v.fVal)
	}
	return int64(len(v.AsString()))
}

func evalNvtFuncCallGo(fn string, args []NvtExprValGo, ctx *NvtExprContextGo) (NvtExprValGo, error) {
	switch fn {
	case "sha256":
		if len(args) != 1 {
			return nvtStrValGo(""), errors.New("sha256_requires_1_arg")
		}
		sum := sha256.Sum256([]byte(args[0].AsString()))
		return nvtStrValGo(hex.EncodeToString(sum[:])), nil

	case "mmh3":
		if len(args) < 1 || len(args) > 2 {
			return nvtIntValGo(0), errors.New("mmh3_requires_1_or_2_args")
		}
		var seed uint32
		if len(args) == 2 {
			_, iv, _, ok := args[1].AsNumber()
			if ok {
				seed = uint32(iv)
			}
		}
		return nvtIntValGo(int64(Mmh3Signed32Go([]byte(args[0].AsString()), seed))), nil

	case "mmh3_shodan":
		if len(args) != 1 {
			return nvtIntValGo(0), errors.New("mmh3_shodan_requires_1_arg")
		}
		return nvtIntValGo(int64(Mmh3ShodanFavicon32Go([]byte(args[0].AsString())))), nil

	case "base64":
		if len(args) != 1 {
			return nvtStrValGo(""), errors.New("base64_requires_1_arg")
		}
		return nvtStrValGo(base64.StdEncoding.EncodeToString([]byte(args[0].AsString()))), nil

	case "base64_decode":
		if len(args) != 1 {
			return nvtStrValGo(""), errors.New("base64_decode_requires_1_arg")
		}
		return nvtStrValGo(decodePermissiveBase64Go(args[0].AsString())), nil

	case "jsonpath":
		if len(args) != 2 {
			return nvtStrValGo(""), errors.New("jsonpath_requires_2_args")
		}
		return nvtStrValGo(EvalNvtJsonPathGo(args[0].AsString(), args[1].AsString())), nil

	case "xpath":
		if len(args) != 2 {
			return nvtStrValGo(""), errors.New("xpath_requires_2_args")
		}
		return nvtStrValGo(EvalNvtXPathGo(args[0].AsString(), args[1].AsString())), nil

	case "len_delta":
		if len(args) < 1 || len(args) > 2 {
			return nvtIntValGo(0), errors.New("len_delta_requires_1_or_2_args")
		}
		aVal := nvtArgLenOrNumGo(args[0])
		var bVal int64
		if len(args) == 2 {
			bVal = nvtArgLenOrNumGo(args[1])
		} else if ctx != nil {
			bVal = int64(ctx.BaseLen)
		}
		diff := aVal - bVal
		if diff < 0 {
			diff = -diff
		}
		return nvtIntValGo(diff), nil

	case "semver_in_range":
		if len(args) < 3 || len(args) > 4 {
			return nvtBoolValGo(false), errors.New("semver_in_range_requires_3_or_4_args")
		}
		maxInc := len(args) == 4 && args[3].AsBool()
		return nvtBoolValGo(EvalNvtSemVerInRangeGo(args[0].AsString(), args[1].AsString(), args[2].AsString(), maxInc)), nil

	case "header":
		if len(args) != 1 || ctx == nil || ctx.Headers == nil {
			return nvtStrValGo(""), nil
		}
		return nvtStrValGo(strings.TrimSpace(ctx.Headers.Get(args[0].AsString()))), nil

	case "cookie":
		if len(args) != 1 || ctx == nil || ctx.Headers == nil {
			return nvtStrValGo(""), nil
		}
		wantCk := strings.TrimSpace(args[0].AsString())
		for _, scRaw := range ctx.Headers.Values("Set-Cookie") {
			firstPart := strings.SplitN(scRaw, ";", 2)[0]
			if eq := strings.IndexByte(firstPart, '='); eq > 0 {
				if strings.EqualFold(strings.TrimSpace(firstPart[:eq]), wantCk) {
					return nvtStrValGo(strings.TrimSpace(firstPart[eq+1:])), nil
				}
			}
		}
		return nvtStrValGo(""), nil

	case "regex_extract":
		if len(args) < 2 || len(args) > 3 {
			return nvtStrValGo(""), errors.New("regex_extract_requires_2_or_3_args")
		}
		rx, err := compileCachedNvtRe2Go(args[1].AsString())
		if err != nil {
			return nvtStrValGo(""), err
		}
		m := rx.FindStringSubmatch(args[0].AsString())
		if len(m) == 0 {
			return nvtStrValGo(""), nil
		}
		grp := 1
		if len(args) == 3 {
			if _, iv, _, ok := args[2].AsNumber(); ok {
				grp = int(iv)
			}
		} else if len(m) == 1 {
			grp = 0
		}
		if grp >= 0 && grp < len(m) {
			return nvtStrValGo(strings.TrimSpace(m[grp])), nil
		}
		return nvtStrValGo(""), nil

	case "lookup":
		if len(args) < 3 {
			return nvtStrValGo(""), errors.New("lookup_requires_at_least_3_args")
		}
		needle := args[0].AsString()
		pairsEnd := len(args) - 1
		defVal := ""
		if (len(args)-1)%2 == 1 {
			defVal = args[len(args)-1].AsString()
			pairsEnd = len(args) - 1
		} else {
			pairsEnd = len(args)
		}
		for i := 1; i+1 < pairsEnd; i += 2 {
			if needle == args[i].AsString() {
				return nvtStrValGo(args[i+1].AsString()), nil
			}
		}
		return nvtStrValGo(defVal), nil

	case "coalesce":
		for _, a := range args {
			if s := strings.TrimSpace(a.AsString()); s != "" {
				return nvtStrValGo(s), nil
			}
		}
		return nvtStrValGo(""), nil

	case "lower":
		if len(args) != 1 {
			return nvtStrValGo(""), errors.New("lower_requires_1_arg")
		}
		return nvtStrValGo(strings.ToLower(args[0].AsString())), nil

	case "upper":
		if len(args) != 1 {
			return nvtStrValGo(""), errors.New("upper_requires_1_arg")
		}
		return nvtStrValGo(strings.ToUpper(args[0].AsString())), nil

	case "trim":
		if len(args) != 1 {
			return nvtStrValGo(""), errors.New("trim_requires_1_arg")
		}
		return nvtStrValGo(strings.TrimSpace(args[0].AsString())), nil

	case "len":
		if len(args) != 1 {
			return nvtIntValGo(0), errors.New("len_requires_1_arg")
		}
		return nvtIntValGo(int64(len(args[0].AsString()))), nil

	case "contains":
		if len(args) != 2 {
			return nvtBoolValGo(false), errors.New("contains_requires_2_args")
		}
		return nvtBoolValGo(strings.Contains(args[0].AsString(), args[1].AsString())), nil

	case "starts_with":
		if len(args) != 2 {
			return nvtBoolValGo(false), errors.New("starts_with_requires_2_args")
		}
		return nvtBoolValGo(strings.HasPrefix(args[0].AsString(), args[1].AsString())), nil

	case "ends_with":
		if len(args) != 2 {
			return nvtBoolValGo(false), errors.New("ends_with_requires_2_args")
		}
		return nvtBoolValGo(strings.HasSuffix(args[0].AsString(), args[1].AsString())), nil

	case "int":
		if len(args) != 1 {
			return nvtIntValGo(0), errors.New("int_requires_1_arg")
		}
		_, iv, _, ok := args[0].AsNumber()
		if !ok {
			return nvtIntValGo(0), nil
		}
		return nvtIntValGo(iv), nil

	case "str":
		if len(args) != 1 {
			return nvtStrValGo(""), errors.New("str_requires_1_arg")
		}
		return nvtStrValGo(args[0].AsString()), nil
	}
	return nvtStrValGo(""), fmt.Errorf("nvt_expr_unknown_function:%s", fn)
}

// EvalNvtExprGo parses and evaluates an NVT v3 Safe Expression DSL string against ctx.
func EvalNvtExprGo(expr string, ctx *NvtExprContextGo) (NvtExprValGo, error) {
	root, err := parseNvtExprAstGo(expr)
	if err != nil {
		return NvtExprValGo{}, err
	}
	if err := validateNvtAstFunctionsGo(root); err != nil {
		return NvtExprValGo{}, err
	}
	return evalNvtAstGo(root, ctx, 1)
}

// EvalNvtBoolExprGo evaluates a boolean NVT v3 expression, returning false on parse/eval errors.
func EvalNvtBoolExprGo(expr string, ctx *NvtExprContextGo) (bool, error) {
	val, err := EvalNvtExprGo(expr, ctx)
	if err != nil {
		return false, err
	}
	return val.AsBool(), nil
}
