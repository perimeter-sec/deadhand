// DEADHAND Native Go 58-Service AI/MLOps/Vector/Agentic & MCP SSE/Streamable-HTTP Posture Pack (ABI=1000)
// SPDX-License-Identifier: MIT
// Strictly read-only, Dual-Baseline calibrated posture diagnostics for LLM inference runtimes,
// AI gateways, MLOps clusters, RAG vector stores, agentic builders, and MCP transports.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

type aiCachedHttpRespGo struct {
	status  int
	hdr     http.Header
	body    []byte
	parsed  any
	normStr string
}

type aiFetchedOriginSurfaceGo struct {
	origin    string
	originURL *url.URL
	netloc    string
	rootLow   string
	cal       postureCalProfileGo
	hasCal    bool
	normB1    string
	normB2    string
	getCache  map[string]aiCachedHttpRespGo
	postCache map[string]aiCachedHttpRespGo
}

func (s *aiFetchedOriginSurfaceGo) isBaselineJson(norm string) bool {
	return norm != "" && (norm == s.normB1 || norm == s.normB2)
}

func (s *aiFetchedOriginSurfaceGo) jsonMap(path string) (map[string]any, http.Header, bool) {
	r, ok := s.getCache[path]
	if !ok || r.status != 200 || r.parsed == nil || s.isBaselineJson(r.normStr) {
		return nil, nil, false
	}
	if s.hasCal && isPostureSoft200Go(r.status, string(r.body), s.cal) {
		return nil, nil, false
	}
	m, isM := r.parsed.(map[string]any)
	if !isM {
		return nil, nil, false
	}
	return m, r.hdr, true
}

func (s *aiFetchedOriginSurfaceGo) jsonSlice(path string) ([]any, http.Header, bool) {
	r, ok := s.getCache[path]
	if !ok || r.status != 200 || r.parsed == nil || s.isBaselineJson(r.normStr) {
		return nil, nil, false
	}
	if s.hasCal && isPostureSoft200Go(r.status, string(r.body), s.cal) {
		return nil, nil, false
	}
	arr, isA := r.parsed.([]any)
	if !isA {
		return nil, nil, false
	}
	return arr, r.hdr, true
}

func (s *aiFetchedOriginSurfaceGo) postJsonMap(path string) (map[string]any, http.Header, bool) {
	r, ok := s.postCache[path]
	if !ok || r.status != 200 || r.parsed == nil || s.isBaselineJson(r.normStr) {
		return nil, nil, false
	}
	if s.hasCal && isPostureSoft200Go(r.status, string(r.body), s.cal) {
		return nil, nil, false
	}
	m, isM := r.parsed.(map[string]any)
	if !isM {
		return nil, nil, false
	}
	return m, r.hdr, true
}

func aiStrFieldGo(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	v, ok := m[k]
	if !ok || v == nil {
		return ""
	}
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv)
	case float64:
		return fmt.Sprintf("%v", tv)
	case bool:
		if tv {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func aiHasKeyGo(m map[string]any, keys ...string) bool {
	if m == nil {
		return false
	}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return true
		}
	}
	return false
}

func aiSubMapGo(m map[string]any, k string) (map[string]any, bool) {
	if m == nil {
		return nil, false
	}
	sub, ok := m[k].(map[string]any)
	return sub, ok && sub != nil
}

func aiSubSliceGo(m map[string]any, k string) ([]any, bool) {
	if m == nil {
		return nil, false
	}
	arr, ok := m[k].([]any)
	return arr, ok
}

func aiCapJoinGo(items []string, maxItems int, fallback string) string {
	var clean []string
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		t := strings.TrimSpace(it)
		if t != "" && !seen[t] {
			seen[t] = true
			clean = append(clean, truncateValidUTF8Go(t, 48))
		}
	}
	if len(clean) == 0 {
		return fallback
	}
	if len(clean) > maxItems {
		clean = clean[:maxItems]
	}
	return strings.Join(clean, ", ")
}

var aiCatalogReadOnlyGetPathsGo = []string{
	"/api/tags",
	"/v1/models",
	"/version",
	"/info",
	"/v2",
	"/v2/models",
	"/models",
	"/docs.json",
	"/get_model_info",
	"/props",
	"/backends",
	"/api/v0/models",
	"/v1/health",
	"/api/extra/version",
	"/v1/metadata",
	"/health/readiness",
	"/api/public/health",
	"/v1/datasets",
	"/v1/gateway/health",
	"/api/status",
	"/api/projects",
	"/data/plugins_listing",
	"/data/runs",
	"/local-info",
	"/api/version",
	"/api/2.0/mlflow/experiments/search?max_results=5",
	"/apis/v2beta1/pipelines?page_size=5",
	"/api/v1/dags?limit=5",
	"/api/kernelspecs",
	"/hub/api",
	"/config",
	"/_stcore/host-config",
	"/debug.ping",
	"/api/ui/settings",
	"/server_info",
	"/api/v1/info",
	"/api/v1/feature-services",
	"/collections",
	"/api/v1/collections",
	"/api/v2/tenants/default_tenant/databases/default_database/collections",
	"/v1/meta",
	"/v1/schema",
	"/indexes",
	"/ApplicationStatus",
	"/v1/table/",
	"/api/v1/flows/",
	"/api/v1/auto_login",
	"/api/v1/chatflows",
	"/console/api/system-features",
	"/api/config",
	"/system_stats",
	"/api/setup-complete",
}

func (e *webPostureBatchEngine) collectAiOriginSurfaceGo(origin string, pu *url.URL) (*aiFetchedOriginSurfaceGo, http.Header, []byte, int) {
	stB1, hdrB1, bB1 := e.fetchGo(false, "GET", origin+"/deadhand_ai_baseline_9918.json", nil, nil, 32768)
	if stB1 == 0 {
		return nil, nil, nil, 0
	}
	stB2, hdrB2, bB2 := e.fetchGo(false, "GET", origin+"/deadhand_ai_baseline_7742.json", nil, nil, 32768)
	_, normB1 := parseSafeJsonRespGo(stB1, hdrB1, bB1)
	_, normB2 := parseSafeJsonRespGo(stB2, hdrB2, bB2)

	sB1, sB2 := string(bB1), string(bB2)
	cal := postureCalProfileGo{
		status: stB1,
		length: len(sB1),
		sig16:  postureBodySig16Go(sB1),
	}
	sample := sB1
	if len(sample) > 16384 {
		sample = sample[:16384]
	}
	cal.skel = structuralHashWebBfsGo([]byte(sample))
	if stB2 > 0 {
		cal.jitter = absIntGo(len(sB1) - len(sB2))
	}

	stRoot, hdrRoot, bRoot := e.fetchGo(false, "GET", origin, nil, nil, 65536)
	rootStr := string(bRoot)
	surf := &aiFetchedOriginSurfaceGo{
		origin:    origin,
		originURL: pu,
		netloc:    pu.Host,
		rootLow:   strings.ToLower(truncateValidUTF8Go(rootStr, 16384)),
		cal:       cal,
		hasCal:    true,
		normB1:    normB1,
		normB2:    normB2,
		getCache:  make(map[string]aiCachedHttpRespGo, len(aiCatalogReadOnlyGetPathsGo)+1),
		postCache: make(map[string]aiCachedHttpRespGo, 2),
	}
	parsedRoot, normRoot := parseSafeJsonRespGo(stRoot, hdrRoot, bRoot)
	surf.getCache["/"] = aiCachedHttpRespGo{
		status:  stRoot,
		hdr:     hdrRoot,
		body:    bRoot,
		parsed:  parsedRoot,
		normStr: normRoot,
	}

	var mu sync.Mutex
	ch := make(chan string, len(aiCatalogReadOnlyGetPathsGo))
	for _, p := range aiCatalogReadOnlyGetPathsGo {
		ch <- p
	}
	close(ch)

	workers := 4
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range ch {
				st, hdr, body := e.fetchGo(
					false, "GET", origin+p,
					map[string]string{"Cache-Control": "no-store", "Accept": "application/json"},
					nil, 32768,
				)
				parsed, norm := parseSafeJsonRespGo(st, hdr, body)
				mu.Lock()
				surf.getCache[p] = aiCachedHttpRespGo{
					status:  st,
					hdr:     hdr,
					body:    body,
					parsed:  parsed,
					normStr: norm,
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	// Milvus REST v2 read-only collection list probe (`POST /v2/vectordb/collections/list` with `{}`)
	stMv, hdrMv, bMv := e.fetchGo(
		false, "POST", origin+"/v2/vectordb/collections/list",
		map[string]string{"Content-Type": "application/json", "Cache-Control": "no-store"},
		[]byte(`{}`), 32768,
	)
	parsedMv, normMv := parseSafeJsonRespGo(stMv, hdrMv, bMv)
	surf.postCache["/v2/vectordb/collections/list"] = aiCachedHttpRespGo{
		status:  stMv,
		hdr:     hdrMv,
		body:    bMv,
		parsed:  parsedMv,
		normStr: normMv,
	}

	return surf, hdrRoot, bRoot, stRoot
}

type aiEmitFnGo func(title, cat, sev string, score float64, vec, cwe, owasp, asset, ev, rc, rem string)

func evaluate58AiMlopsVectorAgenticPackGo(surf *aiFetchedOriginSurfaceGo, emitAI aiEmitFnGo) {
	origin := surf.origin
	netloc := surf.netloc
	const (
		vecCrit98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		vecCrit91 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
		vecHigh86 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"
		vecHigh82 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
		vecHigh75 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
		vecMed65  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
	)

	// -------------------------------------------------------------------------
	// GROUP 1: LLM & Multimodal Inference Runtimes (16 checks)
	// -------------------------------------------------------------------------
	// 1. Ollama (/api/tags)
	if mOl, _, ok := surf.jsonMap("/api/tags"); ok {
		if rawModels, okM := aiSubSliceGo(mOl, "models"); okM {
			var models []string
			for _, it := range rawModels {
				if mm, okD := it.(map[string]any); okD && aiHasKeyGo(mm, "digest", "modified_at") {
					models = append(models, aiStrFieldGo(mm, "name"))
				}
			}
			emptyOllama := false
			if len(rawModels) == 0 && len(mOl) == 1 {
				mVerOl, _, okVo := surf.jsonMap("/api/version")
				emptyOllama = strings.Contains(surf.rootLow, "ollama is running") ||
					(okVo && len(mVerOl) == 1 && aiStrFieldGo(mVerOl, "version") != "")
			}
			if len(models) > 0 || emptyOllama {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Ollama LLM Model Registry (%s)", netloc),
					"AI / LLM Infrastructure Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM06:2025 - Excessive Agency / Unauthenticated Runtime", origin+"/api/tags",
					fmt.Sprintf("GET /api/tags HTTP 200 | Exposed Models (%d): %s", len(models), aiCapJoinGo(models, 5, "empty registry")),
					"Ollama AI model serveri autentifikatsiyasiz tashqi tarmoqqa ochiq qoldirilgan.",
					"`OLLAMA_HOST=127.0.0.1` o'rnating va reverse-proxy orqali mTLS / Bearer autentifikatsiya qo'llang.",
				)
			}
		}
	}

	// Track whether /v1/models was matched to a specific vendor runtime so we emit 0 duplicate findings.
	specificV1ModelsMatched := false
	if mVm, hdrVm, ok := surf.jsonMap("/v1/models"); ok && aiStrFieldGo(mVm, "object") == "list" {
		if rawData, okD := aiSubSliceGo(mVm, "data"); okD && len(rawData) > 0 {
			var mids []string
			isVllm, isLocalAi, isSpeaches, isLiteLlmHdr, isOpenLlm := false, false, false, false, false
			if hdrVm != nil && (hdrVm.Get("X-Litellm-Version") != "" || strings.Contains(strings.ToLower(hdrVm.Get("Server")), "litellm")) {
				isLiteLlmHdr = true
			}
			for _, it := range rawData {
				mm, okM := it.(map[string]any)
				if !okM {
					continue
				}
				idS := aiStrFieldGo(mm, "id")
				own := strings.ToLower(aiStrFieldGo(mm, "owned_by"))
				if aiHasKeyGo(mm, "owned_by") || aiStrFieldGo(mm, "object") == "model" {
					if idS != "" {
						mids = append(mids, idS)
					}
				}
				if own == "vllm" || aiHasKeyGo(mm, "max_model_len") {
					isVllm = true
				}
				if own == "localai" {
					isLocalAi = true
				}
				if own == "speaches" || (aiHasKeyGo(mm, "language") && strings.Contains(strings.ToLower(aiStrFieldGo(mm, "task")), "speech")) {
					isSpeaches = true
				}
				if own == "openllm" {
					isOpenLlm = true
				}
			}
			if len(mids) > 0 {
				modJoined := aiCapJoinGo(mids, 5, "models")
				switch {
				case isVllm:
					// 2. vLLM Engine
					specificV1ModelsMatched = true
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated vLLM High-Throughput Inference Engine (%s)", netloc),
						"AI / LLM Infrastructure Exposure", "High", 8.6, vecHigh86, "CWE-306",
						"LLM10:2025 - Unbounded Consumption / Unauthenticated Inference", origin+"/v1/models",
						fmt.Sprintf("GET /v1/models HTTP 200 (vLLM schema) | Models (%d): %s", len(mids), modJoined),
						"vLLM GPU xulosa chiqarish serveri `--api-key` himoyasisiz tarmoqqa ochiq ishlamoqda.",
						"vLLM ishga tushirishda `--api-key <STRONG_TOKEN>` o'rnating va ichki VPC bilan cheklang.",
					)
				case isLocalAi:
					// 9a. LocalAI via /v1/models
					specificV1ModelsMatched = true
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated LocalAI Inference Runtime (%s)", netloc),
						"AI / LLM Infrastructure Exposure", "High", 8.2, vecHigh82, "CWE-306",
						"LLM06:2025 - Excessive Agency / Unauthenticated Runtime", origin+"/v1/models",
						fmt.Sprintf("GET /v1/models HTTP 200 (owned_by=localai) | Models (%d): %s", len(mids), modJoined),
						"LocalAI xulosa chiqarish serveri API kalitisiz ochiq qoldirilgan.",
						"LocalAI uchun `API_KEY` muhit o'zgaruvchisini majburiy qiling.",
					)
				case isSpeaches:
					// 13. Speaches (Faster-Whisper / TTS)
					specificV1ModelsMatched = true
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated Speaches ASR/TTS Audio AI Server (%s)", netloc),
						"AI / Multimodal Inference Exposure", "High", 8.2, vecHigh82, "CWE-306",
						"LLM10:2025 - Unbounded Consumption (Unauthenticated Audio AI)", origin+"/v1/models",
						fmt.Sprintf("GET /v1/models HTTP 200 (Speaches ASR/TTS) | Models (%d): %s", len(mids), modJoined),
						"Speaches (Faster-Whisper/Kokoro) nutq AI serveri autentifikatsiyasiz ochiq ishlamoqda.",
						"Speaches serverida `API_KEY` autentifikatsiyasini yoqing va tarmoq kirishini cheklang.",
					)
				case isOpenLlm:
					specificV1ModelsMatched = true
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated BentoML OpenLLM Inference Server (%s)", netloc),
						"AI / LLM Infrastructure Exposure", "High", 8.2, vecHigh82, "CWE-306",
						"LLM10:2025 - Unbounded Consumption / Unauthenticated Inference", origin+"/v1/models",
						fmt.Sprintf("GET /v1/models HTTP 200 (owned_by=openllm) | Models (%d): %s", len(mids), modJoined),
						"OpenLLM model serveri autentifikatsiyasiz tashqi so'rovlarni qabul qilmoqda.",
						"OpenLLM oldida Bearer token tekshiruvchi AI shlyuz o'rnating.",
					)
				case isLiteLlmHdr:
					specificV1ModelsMatched = true
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated LiteLLM AI Proxy Models Surface (%s)", netloc),
						"AI / LLM Gateway Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
						"LLM02:2025 - Sensitive Information Disclosure (Upstream AI Gateway)", origin+"/v1/models",
						fmt.Sprintf("GET /v1/models HTTP 200 (LiteLLM Proxy) | Routed Models (%d): %s", len(mids), modJoined),
						"LiteLLM AI proksi shlyuzi `LITELLM_MASTER_KEY` tekshiruvisiz upstream LLM modellariga ochiq yo'l bermoqda.",
						"`LITELLM_MASTER_KEY` o'rnating va barcha virtual kalitlar uchun kvota hamda RBAC yoqing.",
					)
				}
			}
		}
	}

	// 3. HuggingFace Text Generation Inference (TGI) (/info)
	if mTgi, _, ok := surf.jsonMap("/info"); ok {
		mid := aiStrFieldGo(mTgi, "model_id")
		if mid != "" && aiHasKeyGo(mTgi, "model_dtype", "max_input_length", "max_total_tokens", "validation_workers") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated HuggingFace TGI Inference Server (%s)", netloc),
				"AI / LLM Infrastructure Exposure", "High", 8.6, vecHigh86, "CWE-306",
				"LLM10:2025 - Unbounded Consumption / Model Metadata Exposure", origin+"/info",
				fmt.Sprintf("GET /info HTTP 200 | model_id=%s | dtype=%s", mid, aiStrFieldGo(mTgi, "model_dtype")),
				"HuggingFace Text Generation Inference (TGI) serveri autentifikatsiyasiz ochiq ishlamoqda.",
				"TGI konteynerini ichki tarmoqqa bog'lang va ingress qatlamida Bearer / mTLS autentifikatsiya talab qiling.",
			)
		}
	}

	// 4. NVIDIA Triton Inference Server (/v2) & 12. KServe V2 Data Plane (/v2 + /v2/models)
	if mV2, _, ok := surf.jsonMap("/v2"); ok {
		srvNm := aiStrFieldGo(mV2, "name")
		srvVer := aiStrFieldGo(mV2, "version")
		_, hasExt := aiSubSliceGo(mV2, "extensions")
		if srvNm != "" && srvVer != "" && hasExt {
			if strings.Contains(strings.ToLower(srvNm), "triton") {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated NVIDIA Triton Inference Server (%s)", netloc),
					"AI / GPU Inference Server Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM06:2025 - Excessive Agency (Unauthenticated Triton V2 API)", origin+"/v2",
					fmt.Sprintf("GET /v2 HTTP 200 | name=%s | version=%s", srvNm, srvVer),
					"NVIDIA Triton V2 inference API model boshqaruvi va xulosa chiqarish nuqtasi himoyasiz ochiq turibdi.",
					"`--http-restricted-api` bayrog'ini yoqing va Triton V2 portini mTLS shlyuz ortiga oling.",
				)
			} else if mKsv, _, okK := surf.jsonMap("/v2/models"); okK {
				if rawM, okS := aiSubSliceGo(mKsv, "models"); okS {
					var mNames []string
					for _, it := range rawM {
						if s, okStr := it.(string); okStr && s != "" {
							mNames = append(mNames, s)
						}
					}
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated KServe / Open-Inference V2 Data Plane (%s)", netloc),
						"AI / GPU Inference Server Exposure", "High", 8.6, vecHigh86, "CWE-306",
						"LLM10:2025 - Unbounded Consumption (Open Inference V2)", origin+"/v2/models",
						fmt.Sprintf("GET /v2/models HTTP 200 | runtime=%s/%s | models=%s", srvNm, srvVer, aiCapJoinGo(mNames, 5, "listed")),
						"KServe / ModelMesh V2 Open Inference protokoli autentifikatsiyasiz ochiq qoldirilgan.",
						"Istio AuthorizationPolicy / kube-rbac-proxy orqali KServe V2 endpointlarida JWT talab qiling.",
					)
				}
			}
		}
	}

	// 5. PyTorch TorchServe (/models)
	if mTs, _, ok := surf.jsonMap("/models"); ok {
		if rawM, okS := aiSubSliceGo(mTs, "models"); okS && len(rawM) > 0 {
			var tsNames []string
			validTs := true
			for i := 0; i < len(rawM) && i < 4; i++ {
				mm, okM := rawM[i].(map[string]any)
				if !okM || aiStrFieldGo(mm, "modelName") == "" || aiStrFieldGo(mm, "modelUrl") == "" {
					validTs = false
					break
				}
				tsNames = append(tsNames, aiStrFieldGo(mm, "modelName"))
			}
			if validTs && len(tsNames) > 0 {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated PyTorch TorchServe Management/Model API (%s)", netloc),
					"AI / GPU Inference Server Exposure", "Critical", 9.8, vecCrit98, "CWE-306",
					"LLM06:2025 - Excessive Agency (TorchServe Model Management)", origin+"/models",
					"GET /models HTTP 200 | TorchServe Models: "+aiCapJoinGo(tsNames, 5, ""),
					"PyTorch TorchServe model ro'yxati va boshqaruv API kalit tekshiruvisiz tarmoqqa ochiq qoldirilgan.",
					"`config.properties` da `disable_token_authorization=false` va `management_address=http://127.0.0.1:8081` o'rnating.",
				)
			}
		}
	}

	// 6. BentoML (/docs.json)
	if mBm, _, ok := surf.jsonMap("/docs.json"); ok {
		if aiStrFieldGo(mBm, "openapi") != "" {
			infoM, _ := aiSubMapGo(mBm, "info")
			rawNorm := strings.ToLower(surf.getCache["/docs.json"].normStr)
			if aiHasKeyGo(mBm, "x-bentoml-version") || (infoM != nil && strings.Contains(rawNorm, "bentoml")) {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated BentoML Model Serving OpenAPI Plane (%s)", netloc),
					"AI / LLM Infrastructure Exposure", "High", 8.2, vecHigh82, "CWE-306",
					"LLM10:2025 - Unbounded Consumption (BentoML Runner)", origin+"/docs.json",
					fmt.Sprintf("GET /docs.json HTTP 200 | service=%s", aiStrFieldGo(infoM, "title")),
					"BentoML model xizmati va OpenAPI sxemasi autentifikatsiyasiz ochiq ishlamoqda.",
					"BentoML ASGI middleware qatlamida Bearer / API-Key autentifikatsiyasini majburiy qiling.",
				)
			}
		}
	}

	// 7. SGLang (/get_model_info)
	if mSg, _, ok := surf.jsonMap("/get_model_info"); ok {
		mp := aiStrFieldGo(mSg, "model_path")
		if mp != "" && aiHasKeyGo(mSg, "tokenizer_path", "is_generation") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated SGLang LLM Runtime Server (%s)", netloc),
				"AI / LLM Infrastructure Exposure", "High", 8.6, vecHigh86, "CWE-306",
				"LLM10:2025 - Unbounded Consumption (SGLang Runtime)", origin+"/get_model_info",
				"GET /get_model_info HTTP 200 | model_path="+truncateValidUTF8Go(mp, 80),
				"SGLang LLM xulosa chiqarish serveri `--api-key` himoyasisiz ochiq ishlamoqda.",
				"SGLang serverini `--api-key` va `--host 127.0.0.1` parametrlari bilan ishga tushiring.",
			)
		}
	}

	// 8. Llama.cpp Server (/props)
	if mLc, _, ok := surf.jsonMap("/props"); ok {
		if _, hasGen := aiSubMapGo(mLc, "default_generation_settings"); hasGen && aiHasKeyGo(mLc, "total_slots", "model_path", "chat_template") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Llama.cpp Inference Server (%s)", netloc),
				"AI / LLM Infrastructure Exposure", "High", 8.6, vecHigh86, "CWE-306",
				"LLM07:2025 - System Prompt & Slot Configuration Leakage", origin+"/props",
				fmt.Sprintf("GET /props HTTP 200 | total_slots=%s | model=%s", aiStrFieldGo(mLc, "total_slots"), truncateValidUTF8Go(aiStrFieldGo(mLc, "model_path"), 64)),
				"Llama.cpp HTTP serveri `--api-key` siz tizim prompt shabloni va model slotlarini ochiq qaytarmoqda.",
				"`llama-server --api-key <TOKEN> --host 127.0.0.1` bayroqlarini majburiy qiling.",
			)
		}
	}

	// 9b. LocalAI (/backends)
	if arrLa, _, ok := surf.jsonSlice("/backends"); ok && len(arrLa) > 0 && !specificV1ModelsMatched {
		var bNames []string
		for i := 0; i < len(arrLa) && i < 5; i++ {
			if bm, okM := arrLa[i].(map[string]any); okM && aiHasKeyGo(bm, "Name", "name") && aiHasKeyGo(bm, "IsSystem", "Metadata", "run_file", "uri") {
				nm := aiStrFieldGo(bm, "Name")
				if nm == "" {
					nm = aiStrFieldGo(bm, "name")
				}
				bNames = append(bNames, nm)
			}
		}
		if len(bNames) > 0 {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated LocalAI Backends Management API (%s)", netloc),
				"AI / LLM Infrastructure Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
				"LLM06:2025 - Excessive Agency (LocalAI Backends)", origin+"/backends",
				"GET /backends HTTP 200 | Backends: "+aiCapJoinGo(bNames, 5, ""),
				"LocalAI backend boshqaruv endpointi autentifikatsiyasiz ochiq holatda ishlamoqda.",
				"LocalAI konfiguratsiyasida `API_KEY` o'rnating va tashqi backend o'rnatishni o'chiring.",
			)
		}
	}

	// 10. LM Studio (/api/v0/models)
	if mLms, _, ok := surf.jsonMap("/api/v0/models"); ok {
		if rawD, okD := aiSubSliceGo(mLms, "data"); okD && len(rawD) > 0 {
			var lmIds []string
			for i := 0; i < len(rawD) && i < 5; i++ {
				if mm, okM := rawD[i].(map[string]any); okM && aiStrFieldGo(mm, "id") != "" &&
					aiHasKeyGo(mm, "quantization", "arch") && aiHasKeyGo(mm, "state", "publisher") {
					lmIds = append(lmIds, aiStrFieldGo(mm, "id"))
				}
			}
			if len(lmIds) > 0 {
				specificV1ModelsMatched = true
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated LM Studio Local LLM Server (%s)", netloc),
					"AI / LLM Infrastructure Exposure", "High", 8.2, vecHigh82, "CWE-306",
					"LLM10:2025 - Unbounded Consumption (LM Studio API)", origin+"/api/v0/models",
					"GET /api/v0/models HTTP 200 | GGUF Models: "+aiCapJoinGo(lmIds, 5, ""),
					"LM Studio local inference serveri `0.0.0.0` tarmoq interfeysida autentifikatsiyasiz ochiq qoldirilgan.",
					"LM Studio serverini faqat `127.0.0.1` loopback interfeysiga bog'lang.",
				)
			}
		}
	}

	// 11. TabbyML Coding Assistant (/v1/health) & 21. Portkey AI Gateway (/v1/health)
	if mVh, hdrVh, ok := surf.jsonMap("/v1/health"); ok {
		if aiStrFieldGo(mVh, "device") != "" && aiHasKeyGo(mVh, "model", "chat_model") && aiHasKeyGo(mVh, "cpu_info", "cpu_count") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated TabbyML Code-Assistant Inference Server (%s)", netloc),
				"AI / Coding Assistant Exposure", "High", 8.2, vecHigh82, "CWE-306",
				"LLM02:2025 - Sensitive Information Disclosure (Code Assistant)", origin+"/v1/health",
				fmt.Sprintf("GET /v1/health HTTP 200 | model=%s | device=%s", aiStrFieldGo(mVh, "model"), aiStrFieldGo(mVh, "device")),
				"TabbyML AI kod yordamchisi autentifikatsiyasiz model va apparat telemetriyasini ochiq uzatmoqda.",
				"TabbyML serverida JWT / Bearer autentifikatsiyasini majburiy qiling.",
			)
		} else if strings.EqualFold(aiStrFieldGo(mVh, "gateway"), "portkey") ||
			strings.EqualFold(aiStrFieldGo(mVh, "service"), "portkey-gateway") ||
			(hdrVh != nil && hdrVh.Get("X-Portkey-Gateway-Version") != "") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Portkey AI Gateway Control Endpoint (%s)", netloc),
				"AI / LLM Gateway Exposure", "High", 8.2, vecHigh82, "CWE-306",
				"LLM06:2025 - Excessive Agency (Open AI Gateway)", origin+"/v1/health",
				"GET /v1/health HTTP 200 | Portkey AI Gateway active without ingress auth",
				"Portkey AI proksi shlyuzi kirish autentifikatsiyasisiz ochiq ishlamoqda.",
				"Portkey shlyuzida `x-portkey-api-key` yoki reverse-proxy Bearer autentifikatsiyasini yoqing.",
			)
		}
	}

	// 14. KoboldCpp (/api/extra/version)
	if mKb, _, ok := surf.jsonMap("/api/extra/version"); ok {
		if strings.Contains(strings.ToLower(aiStrFieldGo(mKb, "result")), "koboldcpp") && aiStrFieldGo(mKb, "version") != "" {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated KoboldCpp LLM Server (%s)", netloc),
				"AI / LLM Infrastructure Exposure", "High", 8.2, vecHigh82, "CWE-306",
				"LLM10:2025 - Unbounded Consumption (KoboldCpp)", origin+"/api/extra/version",
				fmt.Sprintf("GET /api/extra/version HTTP 200 | KoboldCpp=%s", aiStrFieldGo(mKb, "version")),
				"KoboldCpp GGUF model serveri parolsiz tarmoqqa ochiq ishlamoqda.",
				"KoboldCpp ishga tushirishda `--password <STRONG_KEY>` va `--host 127.0.0.1` o'rnating.",
			)
		}
	}

	// 15. OpenLLM (/v1/metadata)
	if mOllm, _, ok := surf.jsonMap("/v1/metadata"); ok {
		if aiStrFieldGo(mOllm, "model_id") != "" && aiHasKeyGo(mOllm, "backend", "prompt_template", "serialisation") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated OpenLLM Metadata & Prompt Surface (%s)", netloc),
				"AI / LLM Infrastructure Exposure", "High", 8.2, vecHigh82, "CWE-306",
				"LLM07:2025 - System Prompt & Model Metadata Exposure", origin+"/v1/metadata",
				fmt.Sprintf("GET /v1/metadata HTTP 200 | model_id=%s | backend=%s", aiStrFieldGo(mOllm, "model_id"), aiStrFieldGo(mOllm, "backend")),
				"OpenLLM `/v1/metadata` nuqtasi ichki model va prompt shablonini autentifikatsiyasiz ochiq bermoqda.",
				"OpenLLM xizmatini API shlyuz ortiga joylashtiring va token tekshiruvini yoqing.",
			)
		}
	}

	// 16. Generic OpenAI-Compatible Inference Endpoint (/v1/models fallback)
	if !specificV1ModelsMatched {
		if mVm, _, ok := surf.jsonMap("/v1/models"); ok && aiStrFieldGo(mVm, "object") == "list" {
			if rawData, okD := aiSubSliceGo(mVm, "data"); okD {
				var mids []string
				for _, it := range rawData {
					if mm, okM := it.(map[string]any); okM {
						if aiHasKeyGo(mm, "owned_by") || aiStrFieldGo(mm, "object") == "model" {
							if idS := aiStrFieldGo(mm, "id"); idS != "" {
								mids = append(mids, idS)
							}
						}
					}
				}
				if len(mids) > 0 {
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated OpenAI-Compatible LLM Endpoint (%s)", netloc),
						"AI / LLM Infrastructure Exposure", "High", 8.2, vecHigh82, "CWE-306",
						"LLM10:2025 - Unbounded Consumption / Unauthenticated Inference", origin+"/v1/models",
						fmt.Sprintf("GET /v1/models HTTP 200 | Served Models (%d): %s", len(mids), aiCapJoinGo(mids, 5, "")),
						"OpenAI-moslashuvchan LLM inference API nuqtasi API kalitisiz ochiq ishlamoqda.",
						"`--api-key` bayrog'ini yoqing va AI shlyuzda rate-limit hamda autentifikatsiya talab qiling.",
					)
				}
			}
		}
	}

	// -------------------------------------------------------------------------
	// GROUP 2: AI Gateways, LLMOps & Experiment Observability (9 checks)
	// -------------------------------------------------------------------------
	// 17. LiteLLM Proxy Readiness (/health/readiness)
	if mLl, _, ok := surf.jsonMap("/health/readiness"); ok && aiStrFieldGo(mLl, "litellm_version") != "" {
		emitAI(
			fmt.Sprintf("[CONFIRMED] Exposed LiteLLM Proxy Health & Infrastructure Telemetry (%s)", netloc),
			"AI / LLM Gateway Exposure", "Medium", 6.5, vecMed65, "CWE-200",
			"LLM02:2025 - Sensitive Information Disclosure (LiteLLM Gateway)", origin+"/health/readiness",
			fmt.Sprintf("GET /health/readiness HTTP 200 | litellm_version=%s | db=%s", aiStrFieldGo(mLl, "litellm_version"), aiStrFieldGo(mLl, "db")),
			"LiteLLM shlyuzi ichki versiya, kesh va DB holatini tashqi tarmoqqa ochiq ko'rsatmoqda.",
			"LiteLLM diagnostika yo'llarini (`/health/*`) faqat ichki K8s probe IP manzillari uchun cheklang.",
		)
	}

	// 18. Langfuse LLMOps (/api/public/health)
	if mLf, hdrLf, ok := surf.jsonMap("/api/public/health"); ok {
		verLf := aiStrFieldGo(mLf, "version")
		isLf := (hdrLf != nil && hdrLf.Get("X-Langfuse-Version") != "") ||
			strings.EqualFold(aiStrFieldGo(mLf, "service"), "langfuse") ||
			strings.Contains(surf.rootLow, "langfuse")
		if strings.EqualFold(aiStrFieldGo(mLf, "status"), "ok") && verLf != "" && isLf {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Exposed Langfuse LLMOps Trace Platform Version (%s)", netloc),
				"AI / LLMOps Telemetry Exposure", "Medium", 6.5, vecMed65, "CWE-200",
				"LLM02:2025 - Sensitive Information Disclosure (LLMOps)", origin+"/api/public/health",
				"GET /api/public/health HTTP 200 | Langfuse version="+verLf,
				"Langfuse LLMOps platformasi aniq build versiyasini tashqi tarmoqqa ochiq uzatmoqda.",
				"Langfuse boshqaruv va ingestion interfeysini VPN / SSO ortiga yoping va `AUTH_DISABLE_SIGNUP=true` o'rnating.",
			)
		}
	}

	// 19. Arize Phoenix LLMOps (/v1/datasets)
	if mPh, hdrPh, ok := surf.jsonMap("/v1/datasets"); ok {
		_, hasD := aiSubSliceGo(mPh, "data")
		_, hasCur := mPh["next_cursor"]
		isPh := hasD && hasCur && (strings.Contains(surf.rootLow, "phoenix") ||
			strings.Contains(surf.rootLow, "arize") ||
			(hdrPh != nil && hdrPh.Get("X-Phoenix-Version") != ""))
		if isPh {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Arize Phoenix LLM Evaluation & Datasets API (%s)", netloc),
				"AI / LLMOps Telemetry Exposure", "High", 8.6, vecHigh86, "CWE-306",
				"LLM02:2025 - Sensitive Information Disclosure (LLM Traces & Datasets)", origin+"/v1/datasets",
				"GET /v1/datasets HTTP 200 | Unauthenticated Phoenix dataset enumeration",
				"Arize Phoenix LLM trace va datasetlar API nuqtasi autentifikatsiyasiz ochiq ishlamoqda.",
				"`PHOENIX_ENABLE_AUTH=true` va `PHOENIX_SECRET` sozlamalarini yoqing.",
			)
		}
	}

	// 20. Helicone AI Gateway (/v1/gateway/health)
	if mHc, hdrHc, ok := surf.jsonMap("/v1/gateway/health"); ok {
		if strings.EqualFold(aiStrFieldGo(mHc, "service"), "helicone") ||
			aiStrFieldGo(mHc, "helicone_version") != "" ||
			(hdrHc != nil && hdrHc.Get("Helicone-Id") != "") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Exposed Helicone AI Observability Gateway (%s)", netloc),
				"AI / LLM Gateway Exposure", "High", 7.5, vecHigh75, "CWE-306",
				"LLM02:2025 - Sensitive Information Disclosure (AI Gateway)", origin+"/v1/gateway/health",
				"GET /v1/gateway/health HTTP 200 | Helicone AI Gateway exposed",
				"Helicone AI proksi shlyuzi tashqi tarmoqqa autentifikatsiyasiz ochiq qoldirilgan.",
				"Helicone Worker / Gateway kirishida `Helicone-Auth` kalit tekshiruvini majburiy qiling.",
			)
		}
	}

	// 22. One-API / New-API LLM Hub (/api/status)
	if mOa, _, ok := surf.jsonMap("/api/status"); ok && aiStrFieldGo(mOa, "success") == "true" {
		if dMap, okD := aiSubMapGo(mOa, "data"); okD && aiStrFieldGo(dMap, "system_name") != "" &&
			aiStrFieldGo(dMap, "version") != "" && aiHasKeyGo(dMap, "github_oauth", "turnstile_check", "email_verification") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Exposed One-API / New-API LLM Aggregation Hub (%s)", netloc),
				"AI / LLM Gateway Exposure", "Medium", 6.5, vecMed65, "CWE-200",
				"LLM02:2025 - Sensitive Information Disclosure (LLM Key Broker)", origin+"/api/status",
				fmt.Sprintf("GET /api/status HTTP 200 | system=%s | version=%s", aiStrFieldGo(dMap, "system_name"), aiStrFieldGo(dMap, "version")),
				"One-API / New-API LLM kalit agregatori versiya va autentifikatsiya konfiguratsiyasini ochiq oshkor qilmoqda.",
				"Ochiq ro'yxatdan o'tishni o'chiring, Turnstile/MFA yoqing va boshqaruv panelini ichki tarmoqqa oling.",
			)
		}
	}

	// 23. AimStack Experiment Tracker (/api/projects)
	if mAim, _, ok := surf.jsonMap("/api/projects"); ok {
		if aiStrFieldGo(mAim, "name") != "" && aiStrFieldGo(mAim, "path") != "" && aiHasKeyGo(mAim, "telemetry_enabled") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated AimStack ML Experiment Tracker (%s)", netloc),
				"AI / MLOps Experiment Exposure", "High", 8.6, vecHigh86, "CWE-306",
				"LLM02:2025 - Sensitive Information Disclosure (ML Hyperparameters & Runs)", origin+"/api/projects",
				fmt.Sprintf("GET /api/projects HTTP 200 | repo_path=%s", truncateValidUTF8Go(aiStrFieldGo(mAim, "path"), 72)),
				"AimStack eksperiment kuzatuv serveri lokal fayl yo'li va ML metrikalarini autentifikatsiyasiz ochiq bermoqda.",
				"AimStack UI va `/api/*` yo'llarini OAuth2 Proxy / Basic-Auth reverse-proxy ortiga joylashtiring.",
			)
		}
	}

	// 24. TensorBoard (/data/plugins_listing + /data/runs)
	if mTb, _, ok := surf.jsonMap("/data/plugins_listing"); ok {
		if _, _, okRuns := surf.jsonSlice("/data/runs"); okRuns && aiHasKeyGo(mTb, "scalars", "graphs", "histograms", "projector", "hparams") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated TensorBoard Training Telemetry Server (%s)", netloc),
				"AI / MLOps Experiment Exposure", "High", 8.2, vecHigh82, "CWE-306",
				"LLM02:2025 - Sensitive Information Disclosure (Model Graphs & Embeddings)", origin+"/data/plugins_listing",
				"GET /data/plugins_listing & /data/runs HTTP 200 | Unauthenticated TensorBoard runs",
				"TensorBoard o'qitish metrikalari va model graflari tarmoqqa autentifikatsiyasiz ochiq qoldirilgan.",
				"TensorBoard'ni `--bind_all` siz (`--host 127.0.0.1`) ishga tushiring va autentifikatsiyali proksi qo'llang.",
			)
		}
	}

	// 25. Weights & Biases Local Server (/local-info)
	if mWb, _, ok := surf.jsonMap("/local-info"); ok {
		if aiStrFieldGo(mWb, "version") != "" && aiHasKeyGo(mWb, "gorilla_version", "out_of_date", "latest_version") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Exposed Weights & Biases (W&B) Local Server Telemetry (%s)", netloc),
				"AI / MLOps Experiment Exposure", "High", 7.5, vecHigh75, "CWE-200",
				"LLM02:2025 - Sensitive Information Disclosure (W&B Server)", origin+"/local-info",
				fmt.Sprintf("GET /local-info HTTP 200 | wandb_local=%s", aiStrFieldGo(mWb, "version")),
				"W&B Local MLOps serveri versiya ma'lumotlarini tashqi tarmoqqa autentifikatsiyasiz ochiq bermoqda.",
				"W&B Local serverini ichki korporativ tarmoqda SSO bilan himoyalang va so'nggi versiyaga yangilang.",
			)
		}
	}

	// 26. Kong AI Gateway Admin Plane (/status or /)
	if mKg, _, ok := surf.jsonMap("/"); ok {
		if strings.EqualFold(aiStrFieldGo(mKg, "tagline"), "welcome to kong") && strings.Contains(strings.ToLower(surf.getCache["/"].normStr), "ai-proxy") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Kong AI Gateway Admin Plane (%s)", netloc),
				"AI / LLM Gateway Exposure", "Critical", 9.8, vecCrit98, "CWE-306",
				"LLM06:2025 - Excessive Agency (Exposed Kong AI-Proxy Admin API)", origin+"/",
				"GET / HTTP 200 | Kong Admin API with ai-proxy plugin configuration exposed",
				"Kong Admin API (`:8001`) va `ai-proxy` upstream LLM kalitlari konfiguratsiyasi himoyasiz ochiq qoldirilgan.",
				"`KONG_ADMIN_LISTEN=127.0.0.1:8001` o'rnating va Kong RBAC / mTLS ni yoqing.",
			)
		}
	}

	// -------------------------------------------------------------------------
	// GROUP 3: MLOps, Compute Clusters, Orchestrators & Notebooks (14 checks)
	// -------------------------------------------------------------------------
	// 27. Ray Distributed AI Cluster (/api/version) & 35. Label Studio (/api/version) & 57. AutoGen Studio (/api/version)
	if mAv, _, ok := surf.jsonMap("/api/version"); ok {
		if aiStrFieldGo(mAv, "ray_version") != "" && aiHasKeyGo(mAv, "python_version", "version") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Ray Distributed AI Cluster API (%s)", netloc),
				"AI / Compute Cluster Exposure", "Critical", 9.8, vecCrit98, "CWE-306",
				"LLM06:2025 - Excessive Agency (Unauthenticated Compute Cluster)", origin+"/api/version",
				"GET /api/version HTTP 200 | ray_version="+aiStrFieldGo(mAv, "ray_version"),
				"Ray AI klaster boshqaruv paneli autentifikatsiyasiz ochiq holatda ishlamoqda.",
				"Ray Dashboard portini (`:8265`) faqat `127.0.0.1` yoki autentifikatsiyali ingress ortiga yoping.",
			)
		}
		if aiStrFieldGo(mAv, "release") != "" && aiHasKeyGo(mAv, "label-studio-os-package", "label-studio-os-backend", "dm2") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Exposed Label Studio Data-Annotation Platform Telemetry (%s)", netloc),
				"AI / Training Data Platform Exposure", "Medium", 6.5, vecMed65, "CWE-200",
				"LLM02:2025 - Sensitive Information Disclosure (Annotation Platform)", origin+"/api/version",
				"GET /api/version HTTP 200 | Label Studio release="+aiStrFieldGo(mAv, "release"),
				"Label Studio ma'lumotlarni belgilash platformasi ichki paket va build ma'lumotlarini ochiq ko'rsatmoqda.",
				"`LABEL_STUDIO_DISABLE_SIGNUP_WITHOUT_LINK=true` o'rnating va `/api/version` ni SSO ortiga oling.",
			)
		}
		if dAg, okAg := aiSubMapGo(mAv, "data"); okAg && strings.EqualFold(aiStrFieldGo(dAg, "app_name"), "autogenstudio") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Microsoft AutoGen Studio Multi-Agent UI (%s)", netloc),
				"AI Agentic / Multi-Agent Builder Exposure", "Critical", 9.4, vecCrit91, "CWE-306",
				"LLM06:2025 - Excessive Agency (Unauthenticated AutoGen Studio)", origin+"/api/version",
				fmt.Sprintf("GET /api/version HTTP 200 | app_name=autogenstudio | version=%s", aiStrFieldGo(dAg, "version")),
				"Microsoft AutoGen Studio ko'p-agentli ish stoli autentifikatsiyasiz ochiq holatda ishlamoqda.",
				"AutoGen Studio serverini `--host 127.0.0.1` ga bog'lang va tashqi tarmoqdan yoping.",
			)
		}
	}

	// 28. MLflow Tracking Server (/api/2.0/mlflow/experiments/search?max_results=5)
	if mMf, _, ok := surf.jsonMap("/api/2.0/mlflow/experiments/search?max_results=5"); ok {
		if rawExp, okE := aiSubSliceGo(mMf, "experiments"); okE {
			var expNames []string
			validMf := len(rawExp) == 0 && (aiHasKeyGo(mMf, "next_page_token") || strings.Contains(surf.rootLow, "mlflow"))
			for i := 0; i < len(rawExp) && i < 5; i++ {
				if em, okM := rawExp[i].(map[string]any); okM && aiStrFieldGo(em, "experiment_id") != "" && aiHasKeyGo(em, "lifecycle_stage", "artifact_location") {
					validMf = true
					expNames = append(expNames, aiStrFieldGo(em, "name"))
				}
			}
			if validMf {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated MLflow Model & Experiment Registry (%s)", netloc),
					"AI / MLOps Registry Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM02:2025 - Sensitive Information Disclosure (MLflow Artifacts)", origin+"/api/2.0/mlflow/experiments/search?max_results=5",
					fmt.Sprintf("GET /api/2.0/mlflow/experiments/search HTTP 200 | Experiments (%d): %s", len(rawExp), aiCapJoinGo(expNames, 5, "0")),
					"MLflow Tracking Server model artefaktlari va eksperimentlariga autentifikatsiyasiz ruxsat bermoqda.",
					"`mlflow server --app-name basic-auth` ni yoqing va S3/artefakt saqlovchisiga to'g'ridan-to'g'ri kirishni cheklang.",
				)
			}
		}
	}

	// 29. Kubeflow Pipelines API (/apis/v2beta1/pipelines?page_size=5)
	if mKf, _, ok := surf.jsonMap("/apis/v2beta1/pipelines?page_size=5"); ok {
		if rawPip, okP := aiSubSliceGo(mKf, "pipelines"); okP {
			validKf := false
			var pNames []string
			for i := 0; i < len(rawPip) && i < 5; i++ {
				if pm, okM := rawPip[i].(map[string]any); okM && aiStrFieldGo(pm, "pipeline_id") != "" {
					validKf = true
					pNames = append(pNames, aiStrFieldGo(pm, "display_name"))
				}
			}
			if validKf {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Kubeflow Pipelines Control Plane (%s)", netloc),
					"AI / MLOps Orchestrator Exposure", "Critical", 9.4, vecCrit91, "CWE-306",
					"LLM06:2025 - Excessive Agency (Kubeflow Pipelines)", origin+"/apis/v2beta1/pipelines?page_size=5",
					"GET /apis/v2beta1/pipelines HTTP 200 | Pipelines: "+aiCapJoinGo(pNames, 5, "exposed"),
					"Kubeflow Pipelines REST API autentifikatsiyasiz ML konveyerlarini o'qish va boshqarishga ochiq turibdi.",
					"Kubeflow Multi-User Isolation va Istio OIDC / Dex autentifikatsiyasini majburiy qiling.",
				)
			}
		}
	}

	// 30. Apache Airflow REST API (/api/v1/dags?limit=5)
	if mAf, _, ok := surf.jsonMap("/api/v1/dags?limit=5"); ok && aiHasKeyGo(mAf, "total_entries") {
		if rawDags, okD := aiSubSliceGo(mAf, "dags"); okD && len(rawDags) > 0 {
			var dagIds []string
			for i := 0; i < len(rawDags) && i < 5; i++ {
				if dm, okM := rawDags[i].(map[string]any); okM && aiStrFieldGo(dm, "dag_id") != "" && aiHasKeyGo(dm, "is_paused") {
					dagIds = append(dagIds, aiStrFieldGo(dm, "dag_id"))
				}
			}
			if len(dagIds) > 0 {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Apache Airflow DAG Orchestration API (%s)", netloc),
					"AI / Data Pipeline Orchestrator Exposure", "Critical", 9.6, vecCrit98, "CWE-306",
					"LLM06:2025 - Excessive Agency (Unauthenticated Airflow API)", origin+"/api/v1/dags?limit=5",
					"GET /api/v1/dags HTTP 200 | Exposed DAGs: "+aiCapJoinGo(dagIds, 5, ""),
					"Apache Airflow REST API `auth_backends = airflow.api.auth.backend.default` (ochiq) rejimida qoldirilgan.",
					"`airflow.cfg` da `[api] auth_backends = airflow.api.auth.backend.session` yoki OAuth2 Bearer o'rnating.",
				)
			}
		}
	}

	// 31. Jupyter Server / Notebook (/api/kernelspecs)
	if mJp, _, ok := surf.jsonMap("/api/kernelspecs"); ok && aiStrFieldGo(mJp, "default") != "" {
		if ksMap, okK := aiSubMapGo(mJp, "kernelspecs"); okK && len(ksMap) > 0 {
			var kNames []string
			for k, v := range ksMap {
				if vm, okV := v.(map[string]any); okV && aiHasKeyGo(vm, "spec") {
					kNames = append(kNames, k)
				}
			}
			if len(kNames) > 0 {
				sort.Strings(kNames)
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Jupyter Interactive Compute Server (%s)", netloc),
					"AI / Interactive Notebook Exposure", "Critical", 9.8, vecCrit98, "CWE-306",
					"LLM06:2025 - Excessive Agency (Unauthenticated Jupyter Kernels)", origin+"/api/kernelspecs",
					"GET /api/kernelspecs HTTP 200 | Kernels: "+aiCapJoinGo(kNames, 5, ""),
					"Jupyter Notebook / Server token va parolsiz (`token=''`) ochiq qoldirilgan.",
					"`IdentityProvider.token` ni majburiy qiling va Jupyter'ni `127.0.0.1` ga bog'lang.",
				)
			}
		}
	}

	// 32. JupyterHub (/hub/api)
	if mJh, hdrJh, ok := surf.jsonMap("/hub/api"); ok {
		if verJh := aiStrFieldGo(mJh, "version"); verJh != "" && hdrJh != nil && hdrJh.Get("X-Jupyterhub-Version") != "" {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Exposed JupyterHub Multi-User Control API Version (%s)", netloc),
				"AI / Interactive Notebook Exposure", "Medium", 5.8, vecMed65, "CWE-200",
				"LLM02:2025 - Sensitive Information Disclosure (JupyterHub)", origin+"/hub/api",
				"GET /hub/api HTTP 200 | X-JupyterHub-Version="+verJh,
				"JupyterHub markaziy API nuqtasi aniq server versiyasini tashqi tarmoqqa ochiq qaytarmoqda.",
				"JupyterHub versiyasini yangilang va `/hub/api` kirishini korporativ IdP / VPN bilan cheklang.",
			)
		}
	}

	// 33. Gradio ML App (/config)
	if mGr, _, ok := surf.jsonMap("/config"); ok {
		_, hasComp := aiSubSliceGo(mGr, "components")
		_, hasDeps := aiSubSliceGo(mGr, "dependencies")
		gv := aiStrFieldGo(mGr, "gradio_version")
		if gv == "" {
			gv = aiStrFieldGo(mGr, "version")
		}
		if hasComp && hasDeps && gv != "" && (aiHasKeyGo(mGr, "gradio_version", "mode", "dev_mode", "api_prefix")) {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Gradio AI Application Config & API (%s)", netloc),
				"AI / ML Web App Exposure", "High", 7.8, vecHigh75, "CWE-306",
				"LLM10:2025 - Unbounded Consumption (Public Gradio App)", origin+"/config",
				fmt.Sprintf("GET /config HTTP 200 | gradio_version=%s", gv),
				"Gradio ML veb-ilovasi `auth=` sozlamasisiz ichki komponent sxemasi va model API'sini ochiq qoldirgan.",
				"`demo.launch(auth=..., server_name='127.0.0.1', show_api=False)` parametrlarini qo'llang.",
			)
		}
	}

	// 34. Streamlit App (/_stcore/host-config)
	if mSt, _, ok := surf.jsonMap("/_stcore/host-config"); ok {
		if _, hasAo := aiSubSliceGo(mSt, "allowedOrigins"); hasAo && aiHasKeyGo(mSt, "useExternalAuthToken", "enableCustomParentMessages") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Streamlit AI Data Application (%s)", netloc),
				"AI / ML Web App Exposure", "Medium", 6.5, vecMed65, "CWE-306",
				"LLM02:2025 - Sensitive Information Disclosure (Streamlit Host Config)", origin+"/_stcore/host-config",
				"GET /_stcore/host-config HTTP 200 | Streamlit runtime active without edge SSO",
				"Streamlit AI ilovasi autentifikatsiya proksisisiz tashqi tarmoqqa ochiq ishlamoqda.",
				"Streamlit oldida OAuth2-Proxy / IAP SSO yoqing va `--server.enableXsrfProtection=true` ni tekshiring.",
			)
		}
	}

	// 36. ClearML Server (/debug.ping)
	if mCm, _, ok := surf.jsonMap("/debug.ping"); ok {
		if metaM, okM := aiSubMapGo(mCm, "meta"); okM && aiStrFieldGo(metaM, "id") != "" && aiStrFieldGo(metaM, "trx") != "" {
			if epM, okE := aiSubMapGo(metaM, "endpoint"); okE && aiStrFieldGo(epM, "name") == "debug.ping" {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated ClearML MLOps API Server (%s)", netloc),
					"AI / MLOps Registry Exposure", "High", 8.2, vecHigh82, "CWE-306",
					"LLM02:2025 - Sensitive Information Disclosure (ClearML API)", origin+"/debug.ping",
					"GET /debug.ping HTTP 200 | ClearML API server active",
					"ClearML MLOps API serveri tashqi tarmoqqa himoyasiz ochiq qoldirilgan.",
					"`apiserver.conf` da default kalitlarni almashtiring va ClearML serverini korporativ VPN ortiga oling.",
				)
			}
		}
	}

	// 37. Prefect Orchestrator (/api/ui/settings)
	if mPf, _, ok := surf.jsonMap("/api/ui/settings"); ok {
		if aiStrFieldGo(mPf, "api_url") != "" && aiHasKeyGo(mPf, "server_type", "flags") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Prefect Workflow Orchestrator API (%s)", netloc),
				"AI / Data Pipeline Orchestrator Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
				"LLM06:2025 - Excessive Agency (Unauthenticated Prefect Server)", origin+"/api/ui/settings",
				fmt.Sprintf("GET /api/ui/settings HTTP 200 | api_url=%s | server_type=%s", aiStrFieldGo(mPf, "api_url"), aiStrFieldGo(mPf, "server_type")),
				"Prefect orkestratsiya serveri `PREFECT_SERVER_API_AUTH_STRING` siz ochiq ishlamoqda.",
				"`PREFECT_SERVER_API_AUTH_STRING` ni yoqing va Prefect UI/API portini tashqi tarmoqdan yoping.",
			)
		}
	}

	// 38. Dagster Webserver / Dagit (/server_info)
	if mDg, _, ok := surf.jsonMap("/server_info"); ok {
		if dv := aiStrFieldGo(mDg, "dagster_version"); dv != "" && aiHasKeyGo(mDg, "dagster_graphql_version", "deployment_id") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Dagster ML/Data Pipeline Webserver (%s)", netloc),
				"AI / Data Pipeline Orchestrator Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
				"LLM06:2025 - Excessive Agency (Unauthenticated Dagster GraphQL/UI)", origin+"/server_info",
				"GET /server_info HTTP 200 | dagster_version="+dv,
				"Dagster (Dagit) veb-serveri autentifikatsiyasiz pipeline ishga tushirish va ko'rishga ochiq turibdi.",
				"Dagster'ni `--read-only` rejimida yoki OIDC autentifikatsiya shlyuzi ortida ishga tushiring.",
			)
		}
	}

	// 39. ZenML Server (/api/v1/info)
	if mZm, _, ok := surf.jsonMap("/api/v1/info"); ok {
		if zv := aiStrFieldGo(mZm, "version"); zv != "" && aiStrFieldGo(mZm, "deployment_type") != "" &&
			aiHasKeyGo(mZm, "database_type", "secrets_store_type") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Exposed ZenML MLOps Control Plane Info (%s)", netloc),
				"AI / MLOps Registry Exposure", "High", 7.5, vecHigh75, "CWE-200",
				"LLM02:2025 - Sensitive Information Disclosure (ZenML Info)", origin+"/api/v1/info",
				fmt.Sprintf("GET /api/v1/info HTTP 200 | zenml=%s | secrets_store=%s", zv, aiStrFieldGo(mZm, "secrets_store_type")),
				"ZenML MLOps boshqaruv tekisligi versiya va secrets-store arxitekturasini ochiq oshkor qilmoqda.",
				"ZenML serverida `ZENML_AUTO_OPEN_DASHBOARD=false` va qat'iy JWT / OAuth2 kirish nazoratini qo'llang.",
			)
		}
	}

	// 40. Feast Feature Store (/api/v1/feature-services)
	if mFs, _, ok := surf.jsonMap("/api/v1/feature-services"); ok {
		if rawFs, okF := aiSubSliceGo(mFs, "feature_services"); okF && len(rawFs) > 0 {
			var fsNames []string
			for i := 0; i < len(rawFs) && i < 5; i++ {
				if fm, okM := rawFs[i].(map[string]any); okM && aiHasKeyGo(fm, "spec", "meta") {
					if sp, okS := aiSubMapGo(fm, "spec"); okS && aiStrFieldGo(sp, "name") != "" {
						fsNames = append(fsNames, aiStrFieldGo(sp, "name"))
					}
				}
			}
			if len(fsNames) > 0 {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Feast ML Feature Store Registry (%s)", netloc),
					"AI / Feature Store Exposure", "High", 8.6, vecHigh86, "CWE-306",
					"LLM02:2025 - Sensitive Information Disclosure (ML Feature Store)", origin+"/api/v1/feature-services",
					"GET /api/v1/feature-services HTTP 200 | Feature Services: "+aiCapJoinGo(fsNames, 5, ""),
					"Feast Feature Store onlayn ML xususiyatlari sxemasini autentifikatsiyasiz ochiq uzatmoqda.",
					"`feature_store.yaml` da `auth: type: oidc` yoki Kubernetes RBAC tekshiruvini yoqing.",
				)
			}
		}
	}

	// -------------------------------------------------------------------------
	// GROUP 4: RAG Vector Databases & Hybrid AI Search (11 checks)
	// -------------------------------------------------------------------------
	// 41. Qdrant (/collections) & 47. Typesense (/collections)
	if mQd, _, ok := surf.jsonMap("/collections"); ok && aiStrFieldGo(mQd, "status") == "ok" {
		if resMap, okR := aiSubMapGo(mQd, "result"); okR {
			if rawCols, okC := aiSubSliceGo(resMap, "collections"); okC {
				var cols []string
				for _, it := range rawCols {
					if cm, okM := it.(map[string]any); okM {
						cols = append(cols, aiStrFieldGo(cm, "name"))
					}
				}
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Qdrant RAG Vector Database (%s)", netloc),
					"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM08:2025 - Vector and Embedding Weaknesses (Unauthenticated Qdrant)", origin+"/collections",
					fmt.Sprintf("GET /collections HTTP 200 | Collections (%d): %s", len(cols), aiCapJoinGo(cols, 6, "0")),
					"Qdrant RAG vektor bazasi API kalitisiz ichki embedding kolleksiyalariga ochiq ruxsat bermoqda.",
					"`service.api_key` va TLS shifrlashni Qdrant konfiguratsiyasida majburiy qiling.",
				)
			}
		}
	} else if arrTs, _, okTs := surf.jsonSlice("/collections"); okTs && len(arrTs) > 0 {
		var tsCols []string
		validTs := true
		for i := 0; i < len(arrTs) && i < 4; i++ {
			cm, okM := arrTs[i].(map[string]any)
			if !okM || aiStrFieldGo(cm, "name") == "" || !aiHasKeyGo(cm, "num_documents") || !aiHasKeyGo(cm, "fields") {
				validTs = false
				break
			}
			tsCols = append(tsCols, aiStrFieldGo(cm, "name"))
		}
		if validTs && len(tsCols) > 0 {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Typesense Vector/Hybrid Search Collections (%s)", netloc),
				"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
				"LLM08:2025 - Vector and Embedding Weaknesses (Open Typesense)", origin+"/collections",
				"GET /collections HTTP 200 | Typesense Collections: "+aiCapJoinGo(tsCols, 6, ""),
				"Typesense qidiruv va vektor bazasi `X-TYPESENSE-API-KEY` tekshiruvisiz kolleksiyalarni ochiq bermoqda.",
				"Typesense serverida kuchli `--api-key` o'rnating va qidiruv uchun cheklangan scoped key ishlating.",
			)
		}
	}

	// 42. ChromaDB v1 (/api/v1/collections)
	if arrCh, _, ok := surf.jsonSlice("/api/v1/collections"); ok && len(arrCh) > 0 {
		validCh := true
		var cols []string
		for i := 0; i < len(arrCh) && i < 5; i++ {
			cm, okM := arrCh[i].(map[string]any)
			if !okM || aiStrFieldGo(cm, "name") == "" || !aiHasKeyGo(cm, "dimension", "tenant", "metadata") {
				if i < 3 {
					validCh = false
					break
				}
				continue
			}
			cols = append(cols, aiStrFieldGo(cm, "name"))
		}
		if validCh && len(cols) > 0 {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated ChromaDB Vector Store (%s)", netloc),
				"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
				"LLM08:2025 - Vector and Embedding Weaknesses (Open ChromaDB v1)", origin+"/api/v1/collections",
				"GET /api/v1/collections HTTP 200 | Collections: "+aiCapJoinGo(cols, 6, ""),
				"ChromaDB vektor bazasi autentifikatsiyasiz korporativ RAG hujjat kolleksiyalarini ochiq qaytarmoqda.",
				"`CHROMA_SERVER_AUTHN_CREDENTIALS` token autentifikatsiyasini yoqing.",
			)
		}
	}

	// 43. ChromaDB v2 Multi-Tenant (/api/v2/tenants/default_tenant/databases/default_database/collections)
	const chromaV2Path = "/api/v2/tenants/default_tenant/databases/default_database/collections"
	if arrCh2, _, ok := surf.jsonSlice(chromaV2Path); ok && len(arrCh2) > 0 {
		var cols2 []string
		for i := 0; i < len(arrCh2) && i < 5; i++ {
			if cm, okM := arrCh2[i].(map[string]any); okM && aiStrFieldGo(cm, "id") != "" &&
				aiStrFieldGo(cm, "name") != "" && aiHasKeyGo(cm, "tenant", "database", "dimension") {
				cols2 = append(cols2, aiStrFieldGo(cm, "name"))
			}
		}
		if len(cols2) > 0 {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated ChromaDB v2 Multi-Tenant Vector Store (%s)", netloc),
				"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
				"LLM08:2025 - Vector and Embedding Weaknesses (Open ChromaDB v2)", origin+chromaV2Path,
				"GET "+chromaV2Path+" HTTP 200 | Collections: "+aiCapJoinGo(cols2, 6, ""),
				"ChromaDB v2 default_tenant bazasi autentifikatsiyasiz RAG embedding kolleksiyalarini ochiq bermoqda.",
				"ChromaDB v2 serverida Bearer token autentifikatsiyasini yoqing va tarmoq ACL qo'llang.",
			)
		}
	}

	// 44. Weaviate Vector DB (/v1/schema + /v1/meta)
	if mWvS, _, okS := surf.jsonMap("/v1/schema"); okS {
		if rawCls, okC := aiSubSliceGo(mWvS, "classes"); okC {
			mWvM, _, hasMeta := surf.jsonMap("/v1/meta")
			validWv := hasMeta && aiStrFieldGo(mWvM, "version") != "" && aiHasKeyGo(mWvM, "modules")
			var clsNames []string
			for i := 0; i < len(rawCls) && i < 5; i++ {
				if cm, okM := rawCls[i].(map[string]any); okM && aiStrFieldGo(cm, "class") != "" && aiHasKeyGo(cm, "vectorizer", "properties", "vectorIndexType") {
					validWv = true
					clsNames = append(clsNames, aiStrFieldGo(cm, "class"))
				}
			}
			if validWv {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Weaviate RAG Vector Schema & Store (%s)", netloc),
					"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM08:2025 - Vector and Embedding Weaknesses (Open Weaviate)", origin+"/v1/schema",
					"GET /v1/schema HTTP 200 | Classes: "+aiCapJoinGo(clsNames, 6, "0"),
					"Weaviate vektor bazasi anonim ruxsat (`AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true`) bilan ochiq turibdi.",
					"`AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: 'false'` va `AUTHENTICATION_APIKEY_ENABLED: 'true'` o'rnating.",
				)
			}
		}
	}

	// 45. Milvus Vector DB REST v2 (POST /v2/vectordb/collections/list)
	if mMv, _, okMv := surf.postJsonMap("/v2/vectordb/collections/list"); okMv && aiStrFieldGo(mMv, "code") == "0" {
		if rawCols, okD := aiSubSliceGo(mMv, "data"); okD && len(rawCols) > 0 {
			var mvCols []string
			allStrings := true
			for i := 0; i < len(rawCols) && i < 6; i++ {
				s, okStr := rawCols[i].(string)
				if !okStr || strings.TrimSpace(s) == "" {
					allStrings = false
					break
				}
				mvCols = append(mvCols, s)
			}
			if allStrings && len(mvCols) > 0 {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Milvus v2 VectorDB REST Collections (%s)", netloc),
					"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM08:2025 - Vector and Embedding Weaknesses (Open Milvus REST)", origin+"/v2/vectordb/collections/list",
					"POST /v2/vectordb/collections/list HTTP 200 | Collections: "+aiCapJoinGo(mvCols, 6, ""),
					"Milvus v2 VectorDB REST interfeysi `common.security.authorizationEnabled=false` holatida ochiq turibdi.",
					"`milvus.yaml` da `common.security.authorizationEnabled: true` va TLS shifrlashni yoqing.",
				)
			}
		}
	}

	// 46. Meilisearch (/indexes + /version) & 49. Marqo Tensor Search (/indexes + /)
	if mIdx, _, okIdx := surf.jsonMap("/indexes"); okIdx {
		if rawRes, okR := aiSubSliceGo(mIdx, "results"); okR {
			if mVer, _, okV := surf.jsonMap("/version"); okV && aiStrFieldGo(mVer, "commitSha") != "" && aiStrFieldGo(mVer, "pkgVersion") != "" {
				var uids []string
				for i := 0; i < len(rawRes) && i < 5; i++ {
					if im, okM := rawRes[i].(map[string]any); okM && aiStrFieldGo(im, "uid") != "" {
						uids = append(uids, aiStrFieldGo(im, "uid"))
					}
				}
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Meilisearch Hybrid/Vector Search Engine (%s)", netloc),
					"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM08:2025 - Vector and Embedding Weaknesses (Unprotected Meilisearch)", origin+"/indexes",
					fmt.Sprintf("GET /indexes HTTP 200 (Meilisearch %s) | Indexes: %s", aiStrFieldGo(mVer, "pkgVersion"), aiCapJoinGo(uids, 6, "0")),
					"Meilisearch qidiruv va embedding indekslari `MEILI_MASTER_KEY` siz ochiq ishlamoqda.",
					"Production rejimida `MEILI_ENV=production` va kamida 16 baytli `MEILI_MASTER_KEY` o'rnating.",
				)
			} else if mRoot, _, okRt := surf.jsonMap("/"); okRt && strings.Contains(strings.ToLower(aiStrFieldGo(mRoot, "message")), "marqo") {
				var mqIdx []string
				for i := 0; i < len(rawRes) && i < 5; i++ {
					if im, okM := rawRes[i].(map[string]any); okM && aiStrFieldGo(im, "indexName") != "" {
						mqIdx = append(mqIdx, aiStrFieldGo(im, "indexName"))
					}
				}
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Marqo Tensor & Multimodal Vector Search (%s)", netloc),
					"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM08:2025 - Vector and Embedding Weaknesses (Open Marqo)", origin+"/indexes",
					"GET /indexes HTTP 200 (Marqo "+aiStrFieldGo(mRoot, "version")+") | Indexes: "+aiCapJoinGo(mqIdx, 6, "0"),
					"Marqo tensor qidiruv dvigateli API autentifikatsiyasisiz tarmoqqa ochiq qoldirilgan.",
					"Marqo REST portini ichki VPC ichida izolatsiya qiling va API-Gateway kalit tekshiruvini yoqing.",
				)
			}
		}
	}

	// 48. Vespa AI Search Engine (/ApplicationStatus)
	if mVp, _, ok := surf.jsonMap("/ApplicationStatus"); ok {
		_, hasApp := aiSubMapGo(mVp, "application")
		_, hasHdl := aiSubSliceGo(mVp, "handlers")
		_, hasCmp := aiSubSliceGo(mVp, "abstractComponents")
		if hasApp && (hasHdl || hasCmp) {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Vespa AI Vector & Tensor Container Status (%s)", netloc),
				"AI / RAG Vector Store Exposure", "High", 7.8, vecHigh75, "CWE-306",
				"LLM08:2025 - Vector and Embedding Weaknesses (Vespa Container)", origin+"/ApplicationStatus",
				"GET /ApplicationStatus HTTP 200 | Vespa container handlers & search chains exposed",
				"Vespa AI qidiruv klasteri autentifikatsiyasiz ichki qidiruv zanjirlari va handlerlarni ochiq ko'rsatmoqda.",
				"Vespa `services.xml` konfiguratsiyasida mTLS / Token autentifikatsiya filtrini majburiy qiling.",
			)
		}
	}

	// 50. LanceDB REST Server (/v1/table/)
	if mLd, hdrLd, ok := surf.jsonMap("/v1/table/"); ok {
		if rawTbl, okT := aiSubSliceGo(mLd, "tables"); okT {
			isLd := (hdrLd != nil && hdrLd.Get("X-Lancedb-Version") != "") ||
				aiHasKeyGo(mLd, "lancedb_version") ||
				(len(rawTbl) > 0 && strings.Contains(surf.rootLow, "lancedb"))
			if isLd {
				var tNames []string
				for _, it := range rawTbl {
					if s, okS := it.(string); okS {
						tNames = append(tNames, s)
					}
				}
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated LanceDB Embedded Vector REST Tables (%s)", netloc),
					"AI / RAG Vector Store Exposure", "Critical", 9.1, vecCrit91, "CWE-306",
					"LLM08:2025 - Vector and Embedding Weaknesses (Open LanceDB)", origin+"/v1/table/",
					"GET /v1/table/ HTTP 200 | Tables: "+aiCapJoinGo(tNames, 6, "0"),
					"LanceDB vektor jadvallari REST endpointi orqali autentifikatsiyasiz ochiq ishlamoqda.",
					"LanceDB REST proksisida Bearer API-Key autentifikatsiyasini majburiy qiling.",
				)
			}
		}
	}

	// -------------------------------------------------------------------------
	// GROUP 5: Agentic Workflow Builders & Chat Orchestrators (8 checks)
	// -------------------------------------------------------------------------
	// 51. Langflow Agent Builder (/api/v1/auto_login or /api/v1/flows/)
	langflowMatched := false
	if mLfAuth, _, ok := surf.jsonMap("/api/v1/auto_login"); ok {
		if aiStrFieldGo(mLfAuth, "access_token") != "" && strings.EqualFold(aiStrFieldGo(mLfAuth, "token_type"), "bearer") {
			langflowMatched = true
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Langflow Auto-Login Superuser Token Issuance (%s)", netloc),
				"AI Agentic / Workflow Builder Exposure", "Critical", 9.8, vecCrit98, "CWE-306",
				"LLM06:2025 - Excessive Agency (Langflow Auto-Login Bypass)", origin+"/api/v1/auto_login",
				"GET /api/v1/auto_login HTTP 200 | Issued unauthenticated superuser Bearer access_token (<REDACTED>)",
				"Langflow `LANGFLOW_AUTO_LOGIN=true` holatida har qanday tashqi so'rovga superuser JWT token bermoqda.",
				"`LANGFLOW_AUTO_LOGIN=false` va kuchli `LANGFLOW_SUPERUSER_PASSWORD` o'rnating hamda Langflow >= 1.3.0 ga yangilang.",
			)
		}
	}
	if !langflowMatched {
		if arrFl, _, ok := surf.jsonSlice("/api/v1/flows/"); ok && len(arrFl) > 0 {
			var flNames []string
			for i := 0; i < len(arrFl) && i < 5; i++ {
				if fm, okM := arrFl[i].(map[string]any); okM && aiHasKeyGo(fm, "is_component") {
					if dm, okD := aiSubMapGo(fm, "data"); okD && aiHasKeyGo(dm, "nodes") && aiHasKeyGo(dm, "edges") {
						flNames = append(flNames, aiStrFieldGo(fm, "name"))
					}
				}
			}
			if len(flNames) > 0 {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Langflow Agentic Flows & Credentials API (%s)", netloc),
					"AI Agentic / Workflow Builder Exposure", "Critical", 9.6, vecCrit98, "CWE-306",
					"LLM06:2025 - Excessive Agency (Open Langflow Flows)", origin+"/api/v1/flows/",
					"GET /api/v1/flows/ HTTP 200 | Exposed Flows: "+aiCapJoinGo(flNames, 5, ""),
					"Langflow agent ish oqimlari va ulardagi bog'langan API kalitlar autentifikatsiyasiz ochiq turibdi.",
					"`LANGFLOW_AUTO_LOGIN=false` o'rnating va barcha `/api/v1/*` yo'llarida JWT autentifikatsiya talab qiling.",
				)
			}
		}
	}

	// 52. Flowise Agent Builder (/api/v1/chatflows)
	if arrFw, _, ok := surf.jsonSlice("/api/v1/chatflows"); ok && len(arrFw) > 0 {
		var cfNames []string
		for i := 0; i < len(arrFw) && i < 5; i++ {
			if fm, okM := arrFw[i].(map[string]any); okM && aiStrFieldGo(fm, "id") != "" && aiStrFieldGo(fm, "flowData") != "" {
				cfNames = append(cfNames, aiStrFieldGo(fm, "name"))
			}
		}
		if len(cfNames) > 0 {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated Flowise AI Agent Chatflows API (%s)", netloc),
				"AI Agentic / Workflow Builder Exposure", "Critical", 9.6, vecCrit98, "CWE-306",
				"LLM06:2025 - Excessive Agency (Unauthenticated Flowise Chatflows)", origin+"/api/v1/chatflows",
				"GET /api/v1/chatflows HTTP 200 | Chatflows: "+aiCapJoinGo(cfNames, 5, ""),
				"Flowise AI agent konstruktori `FLOWISE_USERNAME` / `FLOWISE_PASSWORD` himoyasisiz barcha chatflow va bog'lamalarni ochiq bermoqda.",
				"`FLOWISE_USERNAME` hamda kuchli `FLOWISE_PASSWORD` (yoki Flowise Enterprise SSO) ni majburiy qiling.",
			)
		}
	}

	// 53. Dify LLMOps Platform (/console/api/system-features)
	if mDf, _, ok := surf.jsonMap("/console/api/system-features"); ok {
		if aiHasKeyGo(mDf, "sso_enforced_for_signin") && aiHasKeyGo(mDf, "enable_marketplace", "enable_email_code_login", "enable_social_oauth_login") {
			if aiStrFieldGo(mDf, "sso_enforced_for_signin") == "false" {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Dify LLMOps Console Exposed Without Enforced SSO (%s)", netloc),
					"AI Agentic / Workflow Builder Exposure", "Medium", 6.5, vecMed65, "CWE-284",
					"LLM02:2025 - Sensitive Information Disclosure (Dify Console)", origin+"/console/api/system-features",
					"GET /console/api/system-features HTTP 200 | sso_enforced_for_signin=false",
					"Dify LLMOps konsoli tashqi tarmoqqa SSO majburlovisiz ochiq qoldirilgan.",
					"Dify konsolini (`/console/*`) ichki VPN ortiga oling va korporativ SAML/OIDC SSO majburlovini yoqing.",
				)
			}
		}
	}

	// 54. Open-WebUI (/api/config), 57. LibreChat (/api/config), & 58. LobeChat (/api/config)
	if mCfg, _, ok := surf.jsonMap("/api/config"); ok {
		nmLow := strings.ToLower(aiStrFieldGo(mCfg, "name"))
		if aiStrFieldGo(mCfg, "status") == "true" && strings.Contains(nmLow, "open webui") && aiStrFieldGo(mCfg, "version") != "" {
			featM, _ := aiSubMapGo(mCfg, "features")
			authDisabled := featM != nil && aiStrFieldGo(featM, "auth") == "false"
			sev, sc, vecOw, cweOw := "Medium", 6.5, vecMed65, "CWE-200"
			if authDisabled {
				sev, sc, vecOw, cweOw = "Critical", 9.6, vecCrit91, "CWE-306"
			}
			emitAI(
				fmt.Sprintf("[CONFIRMED] Exposed Open-WebUI LLM Workspace Configuration (%s)", netloc),
				"AI / Chat Workspace Exposure", sev, sc, vecOw, cweOw,
				"LLM06:2025 - Excessive Agency (Open-WebUI Workspace)", origin+"/api/config",
				fmt.Sprintf("GET /api/config HTTP 200 | version=%s | auth_disabled=%v", aiStrFieldGo(mCfg, "version"), authDisabled),
				"Open-WebUI konfiguratsiyasi (yoki `WEBUI_AUTH=False` ochiq rejimi) tashqi tarmoqqa ochiq ishlamoqda.",
				"`WEBUI_AUTH=True`, `ENABLE_SIGNUP=False` va kuchli `WEBUI_SECRET_KEY` o'rnating.",
			)
		} else if aiStrFieldGo(mCfg, "appTitle") != "" && aiHasKeyGo(mCfg, "registrationEnabled") && aiHasKeyGo(mCfg, "emailLoginEnabled") {
			regOpen := aiStrFieldGo(mCfg, "registrationEnabled") == "true"
			if regOpen {
				emitAI(
					fmt.Sprintf("[CONFIRMED] LibreChat AI Workspace With Open Public Registration (%s)", netloc),
					"AI / Chat Workspace Exposure", "High", 7.8, vecHigh75, "CWE-284",
					"LLM10:2025 - Unbounded Consumption (Open LibreChat Signup)", origin+"/api/config",
					fmt.Sprintf("GET /api/config HTTP 200 | appTitle=%s | registrationEnabled=true", aiStrFieldGo(mCfg, "appTitle")),
					"LibreChat serveri ochiq ro'yxatdan o'tish (`ALLOW_REGISTRATION=true`) bilan upstream LLM API kvotalarini tashqi foydalanuvchilarga ochib qo'ygan.",
					"`.env` faylida `ALLOW_REGISTRATION=false` o'rnating va korporativ OIDC / LDAP autentifikatsiya qo'llang.",
				)
			}
		} else if strings.Contains(strings.ToLower(aiStrFieldGo(mCfg, "serverPkg")), "lobechat") ||
			(aiHasKeyGo(mCfg, "enableAuth") && strings.Contains(surf.rootLow, "lobechat") && aiStrFieldGo(mCfg, "enableAuth") == "false") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated LobeChat AI Workspace (`enableAuth=false`) (%s)", netloc),
				"AI / Chat Workspace Exposure", "High", 8.2, vecHigh82, "CWE-306",
				"LLM10:2025 - Unbounded Consumption (Unprotected LobeChat)", origin+"/api/config",
				"GET /api/config HTTP 200 | LobeChat active without ACCESS_CODE / NextAuth",
				"LobeChat AI ishchi maydoni `ACCESS_CODE` yoki SSO himoyasisiz ochiq ishlamoqda.",
				"LobeChat muhitida `ACCESS_CODE` yoki NextAuth OIDC provayderini majburiy qiling.",
			)
		}
	}

	// 55. ComfyUI Generative Workflow Server (/system_stats)
	if mCu, _, ok := surf.jsonMap("/system_stats"); ok {
		sysM, hasSys := aiSubMapGo(mCu, "system")
		devs, hasDevs := aiSubSliceGo(mCu, "devices")
		if hasSys && hasDevs && len(devs) > 0 && aiHasKeyGo(sysM, "os", "comfyui_version") {
			if dm, okD := devs[0].(map[string]any); okD && aiHasKeyGo(dm, "vram_total") {
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated ComfyUI Generative AI Workflow Server (%s)", netloc),
					"AI Agentic / Workflow Builder Exposure", "Critical", 9.6, vecCrit98, "CWE-306",
					"LLM06:2025 - Excessive Agency (Unauthenticated ComfyUI Execution)", origin+"/system_stats",
					fmt.Sprintf("GET /system_stats HTTP 200 | comfyui=%s | gpu=%s", aiStrFieldGo(sysM, "comfyui_version"), aiStrFieldGo(dm, "name")),
					"ComfyUI generativ AI workflow serveri (`--listen 0.0.0.0`) autentifikatsiyasiz custom node va model graflarini bajarishga ochiq turibdi.",
					"ComfyUI'ni `--listen 127.0.0.1` bilan cheklang, Manager custom-node o'rnatishni o'chiring va mTLS proksi qo'ying.",
				)
			}
		}
	}

	// 56. AnythingLLM (/api/setup-complete)
	if mAl, _, ok := surf.jsonMap("/api/setup-complete"); ok {
		if resM, okR := aiSubMapGo(mAl, "results"); okR && aiStrFieldGo(resM, "RequiresAuth") == "false" &&
			aiHasKeyGo(resM, "LLMProvider", "VectorDB") {
			emitAI(
				fmt.Sprintf("[CONFIRMED] Unauthenticated AnythingLLM RAG & Agent Workspace (%s)", netloc),
				"AI / RAG & Agent Workspace Exposure", "Critical", 9.4, vecCrit91, "CWE-306",
				"LLM08:2025 - Vector and Embedding Weaknesses (Open AnythingLLM)", origin+"/api/setup-complete",
				fmt.Sprintf("GET /api/setup-complete HTTP 200 | RequiresAuth=false | LLM=%s | VectorDB=%s", aiStrFieldGo(resM, "LLMProvider"), aiStrFieldGo(resM, "VectorDB")),
				"AnythingLLM serveri parol yoki ko'p-foydalanuvchili RBAC yoqilmagan (`RequiresAuth=false`) holatda barcha RAG hujjatlariga ochiq ruxsat bermoqda.",
				"AnythingLLM da Multi-User Mode yoki `AUTH_TOKEN` parol himoyasini darhol yoqing.",
			)
		}
	}
}

// ============================================================================
// Protocol-Accurate Read-Only MCP (Model Context Protocol) Verifiers:
// 1. MCP Streamable-HTTP (`2025-03-26` spec, `POST /mcp` JSON & `text/event-stream`)
// 2. MCP HTTP+SSE (`2024-11-05` spec, `GET /sse` -> `event: endpoint` -> Same-Origin
//    ScopeGuard-enforced `initialize` + `tools/list` + `resources/list`, 0% Cross-Origin SSRF)
// ============================================================================

func parseMcpJsonRpcMessagesFromPayloadGo(hdr http.Header, body []byte) []map[string]any {
	if len(body) == 0 {
		return nil
	}
	var out []map[string]any
	ct := ""
	if hdr != nil {
		ct = strings.ToLower(hdr.Get("Content-Type"))
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	if strings.Contains(ct, "text/event-stream") || bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:")) {
		sc := bufio.NewScanner(bytes.NewReader(trimmed))
		sc.Buffer(make([]byte, 0, 8192), 65536)
		var dataLines []string
		flushData := func() {
			if len(dataLines) == 0 {
				return
			}
			joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
			dataLines = dataLines[:0]
			if strings.HasPrefix(joined, "{") {
				var obj map[string]any
				if json.Unmarshal([]byte(joined), &obj) == nil && aiStrFieldGo(obj, "jsonrpc") == "2.0" {
					out = append(out, obj)
				}
			}
		}
		for sc.Scan() {
			ln := strings.TrimRight(sc.Text(), "\r")
			if ln == "" {
				flushData()
				continue
			}
			if after, ok := strings.CutPrefix(ln, "data:"); ok {
				dataLines = append(dataLines, strings.TrimSpace(after))
			}
		}
		flushData()
		return out
	}
	if strings.Contains(ct, "json") || trimmed[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil && aiStrFieldGo(obj, "jsonrpc") == "2.0" {
			out = append(out, obj)
		}
	}
	return out
}

func extractMcpCapabilitiesEvidenceGo(msgs []map[string]any) (tools []string, resources []string, serverName string, hasInit bool) {
	for _, m := range msgs {
		resM, okR := aiSubMapGo(m, "result")
		if !okR {
			continue
		}
		if sInfo, okS := aiSubMapGo(resM, "serverInfo"); okS && aiStrFieldGo(sInfo, "name") != "" {
			hasInit = true
			serverName = aiStrFieldGo(sInfo, "name")
			if sv := aiStrFieldGo(sInfo, "version"); sv != "" {
				serverName += "/" + sv
			}
		}
		if rawTools, okT := aiSubSliceGo(resM, "tools"); okT && len(rawTools) > 0 {
			validT := true
			var local []string
			for i := 0; i < len(rawTools); i++ {
				tm, okM := rawTools[i].(map[string]any)
				if !okM || aiStrFieldGo(tm, "name") == "" {
					if i < 3 {
						validT = false
						break
					}
					continue
				}
				local = append(local, aiStrFieldGo(tm, "name"))
			}
			if validT {
				tools = append(tools, local...)
			}
		}
		if rawRes, okRs := aiSubSliceGo(resM, "resources"); okRs && len(rawRes) > 0 {
			for i := 0; i < len(rawRes); i++ {
				if rm, okM := rawRes[i].(map[string]any); okM {
					u := aiStrFieldGo(rm, "uri")
					if u == "" {
						u = aiStrFieldGo(rm, "name")
					}
					if u != "" {
						resources = append(resources, u)
					}
				}
			}
		}
	}
	return tools, resources, serverName, hasInit
}

func (e *webPostureBatchEngine) auditMcpStreamableHttpGo(origin, netloc string, emitAI aiEmitFnGo) {
	mcpUrl := origin + "/mcp"
	baseHdrs := map[string]string{
		"Content-Type":  "application/json",
		"Accept":        "application/json, text/event-stream",
		"Cache-Control": "no-store",
	}
	// Step 1: Fast-path direct read-only tools/list (1-request check, compatible with stateless MCP servers)
	toolsReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	st1, hdr1, b1 := e.fetchGo(false, "POST", mcpUrl, baseHdrs, toolsReq, 32768)
	msgs := parseMcpJsonRpcMessagesFromPayloadGo(hdr1, b1)
	tools, resources, srvName, _ := extractMcpCapabilitiesEvidenceGo(msgs)

	// Step 2: Stateful 2025-03-26 Streamable-HTTP handshake (initialize -> Mcp-Session-Id -> tools/list + resources/list)
	if len(tools) == 0 && (st1 == 200 || st1 == 400 || st1 == 406) {
		needsInit := len(msgs) > 0
		if !needsInit && hdr1 != nil && (hdr1.Get("Mcp-Session-Id") != "" || strings.Contains(strings.ToLower(string(b1)), "jsonrpc")) {
			needsInit = true
		}
		if needsInit {
			initReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"deadhand-posture-verifier","version":"0.1.0"}}}`)
			stI, hdrI, bI := e.fetchGo(false, "POST", mcpUrl, baseHdrs, initReq, 32768)
			if stI == 200 {
				initMsgs := parseMcpJsonRpcMessagesFromPayloadGo(hdrI, bI)
				sessHdrs := map[string]string{
					"Content-Type":  "application/json",
					"Accept":        "application/json, text/event-stream",
					"Cache-Control": "no-store",
				}
				if hdrI != nil {
					if sid := strings.TrimSpace(hdrI.Get("Mcp-Session-Id")); sid != "" && !strings.ContainsAny(sid, "\r\n") {
						sessHdrs["Mcp-Session-Id"] = sid
					}
				}
				_, _, _ = e.fetchGo(false, "POST", mcpUrl, sessHdrs, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`), 4096)
				stT, hdrT, bT := e.fetchGo(false, "POST", mcpUrl, sessHdrs, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`), 32768)
				stR, hdrR, bR := e.fetchGo(false, "POST", mcpUrl, sessHdrs, []byte(`{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}`), 32768)
				allMsgs := append([]map[string]any{}, initMsgs...)
				if stT == 200 {
					allMsgs = append(allMsgs, parseMcpJsonRpcMessagesFromPayloadGo(hdrT, bT)...)
				}
				if stR == 200 {
					allMsgs = append(allMsgs, parseMcpJsonRpcMessagesFromPayloadGo(hdrR, bR)...)
				}
				tools, resources, srvName, _ = extractMcpCapabilitiesEvidenceGo(allMsgs)
			}
		}
	}

	if len(tools) > 0 || len(resources) > 0 {
		ev := fmt.Sprintf("POST /mcp JSON-RPC tools/list returned %d agentic tools: %s", len(tools), aiCapJoinGo(tools, 6, "none"))
		if len(resources) > 0 {
			ev += fmt.Sprintf(" | resources (%d): %s", len(resources), aiCapJoinGo(resources, 4, ""))
		}
		if srvName != "" {
			ev += " | server=" + srvName
		}
		emitAI(
			fmt.Sprintf("[CONFIRMED] Unauthenticated MCP (Model Context Protocol) Tool Server (%s)", netloc),
			"AI Agentic / MCP Exposure", "Critical", 9.6,
			"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", "CWE-306",
			"LLM06:2025 - Excessive Agency (Unauthenticated MCP Streamable-HTTP)", mcpUrl,
			ev,
			"MCP Streamable-HTTP serveri autentifikatsiyasiz agent vositalari (`tools/list` / `resources/list`) ro'yxatini ochiq bermoqda.",
			"MCP Streamable-HTTP transportida OAuth 2.1 Bearer token va `Origin` sarlavhasi tekshiruvini majburiy qiling.",
		)
	}
}

func resolveSameOriginScopedMcpSseEndpointGo(
	rawEndpoint string,
	originURL *url.URL,
	inScope []string,
	outScope []string,
	inScopeOrigins map[string]bool,
	allowLoopback bool,
	allowPrivate bool,
) (string, bool) {
	epTrim := strings.TrimSpace(rawEndpoint)
	if len(epTrim) >= 2 && epTrim[0] == '"' && epTrim[len(epTrim)-1] == '"' {
		var unq string
		if json.Unmarshal([]byte(epTrim), &unq) == nil {
			epTrim = strings.TrimSpace(unq)
		}
	}
	if epTrim == "" || len(epTrim) > 1024 || strings.ContainsAny(epTrim, "\r\n\t\x00\\@") {
		return "", false
	}
	lowEp := strings.ToLower(epTrim)
	if strings.Contains(epTrim, "..") || strings.Contains(lowEp, "%2e") || strings.HasPrefix(epTrim, "//") {
		return "", false
	}
	unesc1, errU1 := url.PathUnescape(epTrim)
	if errU1 != nil || strings.Contains(unesc1, "..") || strings.ContainsAny(unesc1, "\r\n\t\x00\\@") {
		return "", false
	}
	if unesc2, errU2 := url.PathUnescape(unesc1); errU2 != nil || strings.Contains(unesc2, "..") || strings.ContainsAny(unesc2, "\r\n\t\x00\\@") {
		return "", false
	}
	rel, err := url.Parse(epTrim)
	if err != nil || rel == nil || rel.User != nil || originURL == nil {
		return "", false
	}
	for _, seg := range strings.Split(rel.Path, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	resolved := originURL.ResolveReference(rel)
	if resolved == nil || resolved.User != nil {
		return "", false
	}
	sch := strings.ToLower(resolved.Scheme)
	if sch != "http" && sch != "https" {
		return "", false
	}
	baseOrigKey := canonicalOriginKeyGo(originURL)
	epOrigKey := canonicalOriginKeyGo(resolved)
	if baseOrigKey == "" || epOrigKey == "" || !strings.EqualFold(baseOrigKey, epOrigKey) {
		return "", false
	}
	if !isURLAllowedByRunnerScopeGo(resolved, inScope, outScope, inScopeOrigins, allowLoopback, allowPrivate) {
		return "", false
	}
	return resolved.String(), true
}

func (e *webPostureBatchEngine) auditMcpHttpSseTransportGo(originURL *url.URL, origin, netloc string, emitAI aiEmitFnGo) {
	if originURL == nil || e.unauthClient == nil {
		return
	}
	sseURL := origin + "/sse"
	sseBudget := e.timeout * 2
	if sseBudget < 1400*time.Millisecond {
		sseBudget = 1400 * time.Millisecond
	}
	if sseBudget > 3600*time.Millisecond {
		sseBudget = 3600 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), sseBudget)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sseURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-store")

	// Clone client with Timeout=0 so ctx governs the SSE stream lifetime while sharing the scoped/proxied transport.
	sseCli := *e.unauthClient
	sseCli.Timeout = 0
	e.requestsSent.Add(1)
	resp, doErr := sseCli.Do(req)
	if doErr != nil || resp == nil {
		return
	}

	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		_ = resp.Body.Close()
		return
	}

	type sseFrameGo struct {
		event string
		data  string
	}
	framesCh := make(chan sseFrameGo, 24)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer close(framesCh)
		limRd := io.LimitReader(resp.Body, 65536)
		sc := bufio.NewScanner(limRd)
		sc.Buffer(make([]byte, 0, 4096), 65536)
		curEvent := ""
		var curData []string
		emitFrame := func() {
			if curEvent == "" && len(curData) == 0 {
				return
			}
			fr := sseFrameGo{
				event: strings.TrimSpace(curEvent),
				data:  strings.TrimSpace(strings.Join(curData, "\n")),
			}
			curEvent = ""
			curData = curData[:0]
			select {
			case framesCh <- fr:
			case <-ctx.Done():
			}
		}
		for sc.Scan() {
			ln := strings.TrimRight(sc.Text(), "\r")
			if ln == "" {
				emitFrame()
				continue
			}
			if strings.HasPrefix(ln, ":") {
				continue
			}
			if after, ok := strings.CutPrefix(ln, "event:"); ok {
				curEvent = strings.TrimSpace(after)
			} else if after, ok := strings.CutPrefix(ln, "data:"); ok {
				curData = append(curData, strings.TrimSpace(after))
			}
		}
		emitFrame()
	}()
	var cleanupOnce sync.Once
	cleanupSse := func() {
		cleanupOnce.Do(func() {
			cancel()
			_ = resp.Body.Close()
			<-readerDone
		})
	}
	defer cleanupSse()

	// Wait up to 900ms for the initial `event: endpoint` frame
	epTimer := time.NewTimer(900 * time.Millisecond)
	defer epTimer.Stop()
	rawEndpoint := ""
waitEndpoint:
	for {
		select {
		case fr, ok := <-framesCh:
			if !ok {
				break waitEndpoint
			}
			if strings.EqualFold(fr.event, "endpoint") && fr.data != "" {
				rawEndpoint = fr.data
				break waitEndpoint
			}
		case <-epTimer.C:
			break waitEndpoint
		case <-ctx.Done():
			break waitEndpoint
		}
	}
	if rawEndpoint == "" {
		return
	}

	resolvedEp, okScope := resolveSameOriginScopedMcpSseEndpointGo(
		rawEndpoint, originURL, e.req.InScopeHosts, e.req.OutOfScope,
		e.inScopeOrigins, e.allowLoopback, e.allowPrivate,
	)
	if !okScope {
		// Cross-origin or out-of-scope SSE endpoint redirect strictly blocked (0% SSRF).
		cleanupSse()
		return
	}

	postHdrs := map[string]string{
		"Content-Type":  "application/json",
		"Accept":        "application/json, text/event-stream",
		"Cache-Control": "no-store",
	}
	var collected []map[string]any

	// Send read-only MCP 2024-11-05 handshake + tools/list + resources/list while SSE stream stays open
	initPayload := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"deadhand-posture-verifier","version":"0.1.0"}}}`)
	stI, hdrI, bI := e.fetchGo(false, "POST", resolvedEp, postHdrs, initPayload, 32768)
	if stI != 200 && stI != 202 && stI != 204 {
		cleanupSse()
		return
	}
	collected = append(collected, parseMcpJsonRpcMessagesFromPayloadGo(hdrI, bI)...)

	_, _, _ = e.fetchGo(false, "POST", resolvedEp, postHdrs, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`), 4096)

	stT, hdrT, bT := e.fetchGo(false, "POST", resolvedEp, postHdrs, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`), 32768)
	if stT == 200 {
		collected = append(collected, parseMcpJsonRpcMessagesFromPayloadGo(hdrT, bT)...)
	}
	stR, hdrR, bR := e.fetchGo(false, "POST", resolvedEp, postHdrs, []byte(`{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}`), 32768)
	if stR == 200 {
		collected = append(collected, parseMcpJsonRpcMessagesFromPayloadGo(hdrR, bR)...)
	}

	// Drain asynchronous `event: message` JSON-RPC frames pushed over the live GET /sse stream
	msgWait := time.NewTimer(750 * time.Millisecond)
	defer msgWait.Stop()
	gotToolsReply := false
	for _, cm := range collected {
		if aiStrFieldGo(cm, "id") == "2" {
			gotToolsReply = true
		}
	}
drainSse:
	for !gotToolsReply {
		select {
		case fr, ok := <-framesCh:
			if !ok {
				break drainSse
			}
			if (fr.event == "" || strings.EqualFold(fr.event, "message")) && strings.HasPrefix(fr.data, "{") {
				var obj map[string]any
				if json.Unmarshal([]byte(fr.data), &obj) == nil && aiStrFieldGo(obj, "jsonrpc") == "2.0" {
					collected = append(collected, obj)
					if aiStrFieldGo(obj, "id") == "2" {
						gotToolsReply = true
					}
				}
			}
		case <-msgWait.C:
			break drainSse
		case <-ctx.Done():
			break drainSse
		}
	}
	cleanupSse()

	tools, resources, srvName, hasInit := extractMcpCapabilitiesEvidenceGo(collected)
	if len(tools) > 0 || len(resources) > 0 || hasInit {
		epPath := resolvedEp
		if uEp, pErr := url.Parse(resolvedEp); pErr == nil && uEp != nil {
			epPath = uEp.RequestURI()
		}
		ev := fmt.Sprintf("GET /sse -> endpoint=%s | tools (%d): %s", truncateValidUTF8Go(epPath, 64), len(tools), aiCapJoinGo(tools, 6, "none"))
		if len(resources) > 0 {
			ev += fmt.Sprintf(" | resources (%d): %s", len(resources), aiCapJoinGo(resources, 4, ""))
		}
		if srvName != "" {
			ev += " | server=" + srvName
		}
		emitAI(
			fmt.Sprintf("[CONFIRMED] Unauthenticated MCP HTTP+SSE Agentic Tool Server (%s)", netloc),
			"AI Agentic / MCP Exposure", "Critical", 9.6,
			"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", "CWE-306",
			"LLM06:2025 - Excessive Agency (Unauthenticated MCP SSE)", sseURL,
			ev,
			"MCP HTTP+SSE (`/sse`) serveri autentifikatsiyasiz jonli agent sessiyasi va `tools/list` imkoniyatlarini ochiq bermoqda.",
			"MCP SSE va message endpointlarida OAuth 2.1 Bearer autentifikatsiyasi hamda `Origin` tekshiruvini majburiy qiling.",
		)
	}
}
