package insights

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

func buildSynthetic100ItemDetail() Detail {
	d := Detail{
		Tools: []ToolDef{
			{Name: "read_file", Tokens: 120, Source: "builtin"},
			{Name: "write_file", Tokens: 140, Source: "builtin"},
			{Name: "mcp__docs__search", Tokens: 210, Source: "mcp:docs"},
			{Name: "custom_linter", Tokens: 95, Source: "custom"},
		},
		FileOps: []FileOp{
			{Tool: "edit_file", Op: "write", Path: "internal/example/file.go", AddedLines: 12, RemovedLines: 4},
		},
		Agent: AgentIdentity{
			Client:     "claude_code",
			Role:       RoleMain,
			RootID:     "sess_example_001",
			NodeID:     "sess_example_001",
			LinkSource: LinkHeader,
			Confidence: 100,
		},
	}
	cats := []string{CategorySystem, CategoryTools, CategoryUser, CategoryAssistant, CategoryReasoning, CategoryToolResult}
	roles := []string{"system", "system", "user", "assistant", "assistant", "tool"}
	kinds := []string{"system", "tool_def", "text", "tool_call", "thinking", "tool_result"}
	for i := 0; i < 100; i++ {
		c := i % len(cats)
		d.Items = append(d.Items, Item{
			Index:    i,
			Category: cats[c],
			Role:     roles[c],
			Kind:     kinds[c],
			Tokens:   int64(80 + i*7),
			Label:    fmt.Sprintf("label_%d", c),
			Summary:  fmt.Sprintf("synthetic turn item %03d discussing storage compaction and binary framing", i),
		})
		d.ItemFPRs = append(d.ItemFPRs, fmt.Sprintf("%064x", i+1))
	}
	return d
}

// encodeAID1LegacyRow constructs an authentic historical AID1 (Schema 2 JSON +
// gzip/none, 1 node per item) detail row and its node objects for backward
// compatibility testing and size comparison.
func encodeAID1LegacyRow(t testing.TB, codec CipherDetailCodec, store *memoryDetailStore, auditID string, detail Detail) ([]byte, []byte, int) {
	t.Helper()
	encodeV1Payload := func(plain []byte) []byte {
		comp := bodycodec.CompressionNone
		encoded := plain
		if len(plain) >= 4096 {
			var err error
			comp, encoded, err = bodycodec.Encode(plain, "application/json")
			if err != nil {
				t.Fatal(err)
			}
		}
		res := make([]byte, 9, 9+len(encoded))
		copy(res, detailMagic)
		if comp == bodycodec.CompressionGZIP {
			res[4] = 1
		}
		binary.BigEndian.PutUint32(res[5:9], uint32(len(plain)))
		return append(res, encoded...)
	}

	count := max(len(detail.Items), len(detail.ItemFPRs))
	var parent []byte
	totalBytes := 0
	writeNode := func(node detailNode) {
		node.Parent = hex.EncodeToString(parent)
		plain, err := json.Marshal(node)
		if err != nil {
			t.Fatal(err)
		}
		hash := codec.Fingerprinter.Fingerprint(detailNodeDomain, plain)
		aad, err := detailNodeAAD(hash)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := codec.Cipher.Encrypt(aad, encodeV1Payload(plain))
		if err != nil {
			t.Fatal(err)
		}
		obj := storage.AnalysisDetailObject{Hash: hash, ParentHash: parent, PayloadEnc: enc}
		store.objects[string(hash)] = obj
		totalBytes += len(hash) + len(parent) + len(enc)
		parent = hash
	}
	writeNode(detailNode{Kind: "tools", Tools: detail.Tools})
	for i := 0; i < count; i++ {
		n := detailNode{Kind: "item"}
		if i < len(detail.Items) {
			it := detail.Items[i]
			n.Item = &it
		}
		if i < len(detail.ItemFPRs) {
			f := detail.ItemFPRs[i]
			n.FPR = &f
		}
		writeNode(n)
	}
	env := compactDetailEnvelope{
		Schema:   2,
		Root:     hex.EncodeToString(parent),
		Nodes:    count + 1,
		Items:    len(detail.Items),
		FPRs:     len(detail.ItemFPRs),
		ItemsNil: detail.Items == nil,
		FPRsNil:  detail.ItemFPRs == nil,
		ToolsNil: detail.Tools == nil,
		Detail:   Detail{Agent: detail.Agent, FileOps: detail.FileOps, Truncated: detail.Truncated},
	}
	envPlain, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := detailAAD(auditID, AnalysisVersion)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := codec.Cipher.Encrypt(aad, encodeV1Payload(envPlain))
	if err != nil {
		t.Fatal(err)
	}
	totalBytes += len(sealed)
	return sealed, parent, totalBytes
}

func TestAID2RootChunkingAndContinuationAndAID1Compat(t *testing.T) {
	codec, store := compactTestCodec(t)
	detail := buildSynthetic100ItemDetail()

	// 1. Fresh 100-item root turn: expect 1 tools + ceil(100/32)=4 chunk nodes = 5 nodes total.
	sealed, root, nodes, chain, err := codec.SealDetailRowWithPrev(context.Background(), "aud_root", detail, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 5 {
		t.Fatalf("100-item root persisted %d nodes, want 5", len(nodes))
	}
	aid2Bytes := len(sealed)
	for _, n := range nodes {
		store.objects[string(n.Hash)] = n
		aid2Bytes += len(n.Hash) + len(n.ParentHash) + len(n.PayloadEnc)
	}
	got, err := codec.OpenDetailContext(context.Background(), "aud_root", AnalysisVersion, sealed)
	if err != nil || !reflect.DeepEqual(got, detail) {
		t.Fatalf("AID2 root roundtrip failed: err=%v", err)
	}

	// 2. Small continuation turn appending 3 items: fits inline in detail_enc,
	// persisting 0 new analysis_detail_objects rows and reusing root directly.
	cont := detail
	cont.Items = append(append([]Item(nil), detail.Items...),
		Item{Index: 100, Category: CategoryAssistant, Role: "assistant", Kind: "text", Tokens: 90, Summary: "reply"},
		Item{Index: 101, Category: CategoryUser, Role: "user", Kind: "text", Tokens: 40, Summary: "follow up"},
		Item{Index: 102, Category: CategoryToolResult, Role: "tool", Kind: "tool_result", Tokens: 110, Label: "read_file", Summary: "contents"},
	)
	cont.ItemFPRs = append(append([]string(nil), detail.ItemFPRs...),
		fmt.Sprintf("%064x", 101),
		fmt.Sprintf("%064x", 102),
		fmt.Sprintf("%064x", 103),
	)
	sealedCont, contRoot, contNodes, contChain, err := codec.SealDetailRowWithPrev(context.Background(), "aud_cont", cont, &chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(contNodes) != 0 {
		t.Fatalf("small continuation persisted %d nodes, want 0 (inlined)", len(contNodes))
	}
	if !bytes.Equal(contRoot, root) {
		t.Fatal("inlined continuation did not preserve previous root anchor")
	}
	loadsBefore := store.loads
	metaCont, err := codec.OpenDetailMetadata(context.Background(), "aud_cont", AnalysisVersion, sealedCont)
	if err != nil || metaCont.Agent != cont.Agent || store.loads != loadsBefore {
		t.Fatalf("inlined OpenDetailMetadata failed or touched store: err=%v loads=%d", err, store.loads-loadsBefore)
	}
	gotCont, err := codec.OpenDetailContext(context.Background(), "aud_cont", AnalysisVersion, sealedCont)
	if err != nil || !reflect.DeepEqual(gotCont, cont) {
		t.Fatalf("AID2 inlined continuation roundtrip failed: err=%v", err)
	}

	// 2b. Subsequent larger continuation turn exceeding the inline threshold:
	// flushes exactly 1 external delta chunk node directly onto root, advancing chain.Root.
	bigCont := cont
	bigCont.Items = append([]Item(nil), cont.Items...)
	bigCont.ItemFPRs = append([]string(nil), cont.ItemFPRs...)
	for k := 0; k < 10; k++ {
		idx := 103 + k
		bigCont.Items = append(bigCont.Items, Item{
			Index:    idx,
			Category: CategoryUser,
			Role:     "user",
			Kind:     "text",
			Tokens:   int64(200 + k*17),
			Label:    fmt.Sprintf("step_%d", k),
			Summary:  fmt.Sprintf("non-repetitive large continuation delta %03d %016x %016x %016x", k, k*2654435761, k*2246822519, k*3266489917),
		})
		bigCont.ItemFPRs = append(bigCont.ItemFPRs, fmt.Sprintf("%064x", idx+1))
	}
	sealedBig, bigRoot, bigNodes, bigChain, err := codec.SealDetailRowWithPrev(context.Background(), "aud_cont_big", bigCont, &contChain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(bigNodes) != 1 {
		t.Fatalf("large continuation persisted %d nodes, want 1", len(bigNodes))
	}
	if !bytes.Equal(bigNodes[0].ParentHash, root) {
		t.Fatal("large continuation delta node did not chain directly onto previous root")
	}
	if bytes.Equal(bigRoot, root) || !bytes.Equal(bigChain.Root, bigRoot) {
		t.Fatal("large continuation did not advance detail root")
	}
	store.objects[string(bigNodes[0].Hash)] = bigNodes[0]
	gotBig, err := codec.OpenDetailContext(context.Background(), "aud_cont_big", AnalysisVersion, sealedBig)
	if err != nil || !reflect.DeepEqual(gotBig, bigCont) {
		t.Fatalf("AID2 flushed continuation roundtrip failed: err=%v", err)
	}

	// 3. Historical AID1 (Schema 2) backward compatibility & byte size comparison.
	legacyStore := &memoryDetailStore{objects: map[string]storage.AnalysisDetailObject{}}
	legacyCodec := codec
	legacyCodec.Store = legacyStore
	aid1Sealed, _, aid1Bytes := encodeAID1LegacyRow(t, legacyCodec, legacyStore, "aud_aid1", detail)
	t.Logf("100-item root: AID1=%d B (%d nodes) -> AID2=%d B (%d nodes), ratio=%.2fx smaller",
		aid1Bytes, len(legacyStore.objects), aid2Bytes, len(nodes), float64(aid1Bytes)/float64(aid2Bytes))
	if aid2Bytes*2 >= aid1Bytes {
		t.Fatalf("expected >2x byte reduction on 100-item root: AID1=%d AID2=%d", aid1Bytes, aid2Bytes)
	}
	gotLegacy, err := legacyCodec.OpenDetailContext(context.Background(), "aud_aid1", AnalysisVersion, aid1Sealed)
	if err != nil || !reflect.DeepEqual(gotLegacy, detail) {
		t.Fatalf("historical AID1 OpenDetailContext failed: err=%v", err)
	}
	metaLegacy, err := legacyCodec.OpenDetailMetadata(context.Background(), "aud_aid1", AnalysisVersion, aid1Sealed)
	if err != nil || metaLegacy.Agent != detail.Agent || !reflect.DeepEqual(metaLegacy.FileOps, detail.FileOps) {
		t.Fatalf("historical AID1 OpenDetailMetadata failed: err=%v", err)
	}
}

func TestZeroReparseAnalyzeMatchesRaw(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	fp, err := security.NewAnalysisFingerprinter(key)
	if err != nil {
		t.Fatal(err)
	}
	rawReq := []byte(`{
		"model": "claude-sonnet-4-5",
		"max_tokens": 4096,
		"metadata": {"user_id": "{\"session_id\":\"sess_zero_reparse\"}"},
		"system": [{"type": "text", "text": "You are concise."}],
		"tools": [{"name": "read_file", "description": "Read a file", "input_schema": {"type": "object"}}],
		"messages": [
			{"role": "user", "content": [{"type": "text", "text": "Inspect codec.go"}]},
			{"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "read_file", "input": {"path": "codec.go"}}]},
			{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": "package bodycodec"}]}
		]
	}`)
	rawResp := []byte(`{"id":"msg_1","type":"message","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Done."}]}`)

	var reqRoot, respRoot map[string]any
	if err := json.Unmarshal(rawReq, &reqRoot); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawResp, &respRoot); err != nil {
		t.Fatal(err)
	}

	rawInput := Input{
		AuditID:          "aud_raw",
		Protocol:         "anthropic",
		Endpoint:         "messages",
		Request:          rawReq,
		RequestComplete:  true,
		Response:         rawResp,
		ResponseComplete: true,
		RequestModel:     "claude-sonnet-4-5",
		Headers:          http.Header{"User-Agent": {"claude-cli/1.0"}},
	}
	wantAnalysis, err := Analyze(rawInput, nil, fp)
	if err != nil {
		t.Fatal(err)
	}

	// Zero-reparse input intentionally omits raw Request & Response bytes!
	parsedInput := rawInput
	parsedInput.Request = nil
	parsedInput.Response = nil
	gotAnalysis, err := AnalyzeParsed(parsedInput, reqRoot, respRoot, nil, fp)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotAnalysis, wantAnalysis) {
		t.Fatalf("AnalyzeParsed mismatch:\ngot:  %+v\nwant: %+v", gotAnalysis, wantAnalysis)
	}
}

type countingRunnerStore struct {
	metas    map[string]storage.AnalysisAuditMeta
	rows     map[string]storage.AnalysisRow
	objects  map[string]storage.AnalysisDetailObject
	failSave bool

	metaLoads      int
	hasEarlierHits int
	prevListHits   int
	chainLoads     int
	existingChecks int
	agentRootLoads int
}

func newCountingRunnerStore() *countingRunnerStore {
	return &countingRunnerStore{
		metas:   map[string]storage.AnalysisAuditMeta{},
		rows:    map[string]storage.AnalysisRow{},
		objects: map[string]storage.AnalysisDetailObject{},
	}
}

func (s *countingRunnerStore) LoadAnalysisAuditMeta(_ context.Context, auditID string) (storage.AnalysisAuditMeta, error) {
	s.metaLoads++
	m, ok := s.metas[auditID]
	if !ok {
		return storage.AnalysisAuditMeta{}, errors.New("missing meta")
	}
	return m, nil
}

func (s *countingRunnerStore) SaveAnalysis(_ context.Context, row storage.AnalysisRow) error {
	if s.failSave {
		return errors.New("simulated save failure")
	}
	for _, obj := range row.DetailObjects {
		s.objects[string(obj.Hash)] = obj
	}
	s.rows[row.AuditID] = row
	return nil
}

func (s *countingRunnerStore) LatestAgentRootFPR(_ context.Context, nodeFPR, apiKeyFPR []byte, excludeAuditID string) ([]byte, error) {
	s.agentRootLoads++
	var latest int64
	var out []byte
	for _, r := range s.rows {
		if r.AuditID == excludeAuditID || !bytes.Equal(r.AgentNodeFPR, nodeFPR) {
			continue
		}
		if m, ok := s.metas[r.AuditID]; !ok || !bytes.Equal(m.APIKeyFPR, apiKeyFPR) {
			continue
		}
		if r.StartedAtNS >= latest && len(r.AgentRootFPR) > 0 {
			latest = r.StartedAtNS
			out = bytes.Clone(r.AgentRootFPR)
		}
	}
	return out, nil
}

func (s *countingRunnerStore) HasEarlierAnalysisStep(_ context.Context, sessionID string, apiKeyFPR []byte, startedAtNS int64, auditID string) (bool, error) {
	s.hasEarlierHits++
	for _, r := range s.rows {
		if r.AnalysisSessionID == nil || *r.AnalysisSessionID != sessionID {
			continue
		}
		if m, ok := s.metas[r.AuditID]; !ok || !bytes.Equal(m.APIKeyFPR, apiKeyFPR) {
			continue
		}
		if r.StartedAtNS < startedAtNS || (r.StartedAtNS == startedAtNS && r.AuditID < auditID) {
			return true, nil
		}
	}
	return false, nil
}

func (s *countingRunnerStore) ListAnalysisPrevCandidates(_ context.Context, sessionID string, apiKeyFPR []byte, startedAtNS int64, auditID string, limit int) ([]storage.AnalysisLinkCandidate, error) {
	s.prevListHits++
	var cands []storage.AnalysisLinkCandidate
	for _, r := range s.rows {
		if r.AnalysisSessionID == nil || *r.AnalysisSessionID != sessionID {
			continue
		}
		if m, ok := s.metas[r.AuditID]; !ok || !bytes.Equal(m.APIKeyFPR, apiKeyFPR) {
			continue
		}
		if !(r.StartedAtNS < startedAtNS || (r.StartedAtNS == startedAtNS && r.AuditID < auditID)) {
			continue
		}
		cands = append(cands, storage.AnalysisLinkCandidate{
			AuditID:             r.AuditID,
			AnalysisVersion:     r.AnalysisVersion,
			StartedAtNS:         r.StartedAtNS,
			Model:               r.Model,
			SystemFPR:           r.SystemFPR,
			ToolsFPR:            r.ToolsFPR,
			EstimateTotal:       r.EstSystem + r.EstTools + r.EstUser + r.EstInjected + r.EstAssistant + r.EstReasoning + r.EstToolResult + r.EstMedia,
			AgentParentFPR:      r.AgentParentFPR,
			AgentRootFPR:        r.AgentRootFPR,
			AgentLinkSource:     r.AgentLinkSource,
			AgentLinkConfidence: r.AgentLinkConfidence,
			DetailEnc:           r.DetailEnc,
		})
	}
	// Sort newest first.
	for i := 0; i < len(cands); i++ {
		for j := i + 1; j < len(cands); j++ {
			if stepNewerThan(cands[j], cands[i]) {
				cands[i], cands[j] = cands[j], cands[i]
			}
		}
	}
	if len(cands) > limit {
		cands = cands[:limit]
	}
	return cands, nil
}

func (s *countingRunnerStore) MatchSpawnHints(_ context.Context, _ [][]byte, _ []byte, _, _ int64, _ string) ([]storage.SpawnHintMatch, error) {
	return nil, nil
}

func (s *countingRunnerStore) LoadAnalysisDetailChain(_ context.Context, root []byte, limit int) ([]storage.AnalysisDetailObject, error) {
	s.chainLoads++
	var result []storage.AnalysisDetailObject
	for len(root) != 0 && len(result) < limit {
		n, ok := s.objects[string(root)]
		if !ok {
			break
		}
		result = append(result, n)
		root = n.ParentHash
	}
	return result, nil
}

func (s *countingRunnerStore) ExistingAnalysisDetailObjects(_ context.Context, hashes [][]byte) (map[string]bool, error) {
	s.existingChecks++
	res := make(map[string]bool, len(hashes))
	for _, h := range hashes {
		if _, ok := s.objects[string(h)]; ok {
			res[string(h)] = true
		}
	}
	return res, nil
}

func TestMemoryLinkCacheEliminatesDBReadsAndMatchesUncached(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := security.NewAnalysisFingerprinter(key)
	if err != nil {
		t.Fatal(err)
	}

	uncachedStore := newCountingRunnerStore()
	cachedStore := newCountingRunnerStore()

	uncachedRunner, err := NewRunner(uncachedStore, cipher, nil, fp)
	if err != nil {
		t.Fatal(err)
	}
	cachedRunner, err := NewRunner(cachedStore, cipher, nil, fp)
	if err != nil {
		t.Fatal(err)
	}
	cachedRunner.SetLinkCache(NewMemoryLinkCache(128, 128, 1024))

	apiKey := bytes.Repeat([]byte{0xAB}, 32)
	msgs := []any{}
	for turn := 1; turn <= 5; turn++ {
		msgs = append(msgs, map[string]any{"role": "user", "content": fmt.Sprintf("turn %d question", turn)})
		if turn > 1 {
			msgs = append(msgs, map[string]any{"role": "assistant", "content": fmt.Sprintf("turn %d reply", turn-1)})
		}
		reqObj := map[string]any{
			"model":    "gpt-5.2",
			"metadata": map[string]any{"session_id": "sess_cache_test"},
			"messages": msgs,
		}
		rawReq, _ := json.Marshal(reqObj)
		auditID := fmt.Sprintf("aud_%03d", turn)
		meta := storage.AnalysisAuditMeta{
			AuditID:     auditID,
			StartedAtNS: int64(turn) * 1_000_000_000,
			APIKeyFPR:   apiKey,
		}
		uncachedStore.metas[auditID] = meta
		cachedStore.metas[auditID] = meta

		in := Input{
			AuditID:      auditID,
			Protocol:     "openai",
			Endpoint:     "chat_completions",
			Request:      rawReq,
			RequestModel: "gpt-5.2",
			StopReason:   "stop",
		}
		if err := uncachedRunner.AnalyzeAudit(context.Background(), in); err != nil {
			t.Fatalf("uncached turn %d: %v", turn, err)
		}
		// Use zero-reparse + AnalyzeAuditWithMeta on the cached runner.
		cachedIn := in
		cachedIn.Request = nil
		cachedIn.RequestRoot = reqObj
		cachedIn.SkipResponseReparse = true
		if err := cachedRunner.AnalyzeAuditWithMeta(context.Background(), meta, cachedIn); err != nil {
			t.Fatalf("cached turn %d: %v", turn, err)
		}

		// Verify identical link metadata between cached and uncached rows.
		ur := uncachedStore.rows[auditID]
		cr := cachedStore.rows[auditID]
		if !reflect.DeepEqual(ur.PrevAuditID, cr.PrevAuditID) ||
			ur.EventFlags != cr.EventFlags ||
			!reflect.DeepEqual(ur.AppendedItems, cr.AppendedItems) ||
			!reflect.DeepEqual(ur.RemovedItems, cr.RemovedItems) {
			t.Fatalf("turn %d mismatch:\nuncached=%+v\ncached=%+v", turn, ur, cr)
		}
	}

	// On the cached runner:
	// - turn 1 missed cache (1 HasEarlier), turns 2..5 hit cache (0 HasEarlier, 0 PrevList, 0 ChainLoads!)
	// - metaLoads == 0 because AnalyzeAuditWithMeta was used.
	if cachedStore.metaLoads != 0 {
		t.Fatalf("expected 0 metaLoads, got %d", cachedStore.metaLoads)
	}
	if cachedStore.hasEarlierHits != 1 {
		t.Fatalf("expected 1 HasEarlierAnalysisStep (turn 1 miss only), got %d", cachedStore.hasEarlierHits)
	}
	if cachedStore.prevListHits != 0 || cachedStore.chainLoads != 0 {
		t.Fatalf("expected 0 prevListHits & 0 chainLoads on cached session, got %d / %d", cachedStore.prevListHits, cachedStore.chainLoads)
	}
	t.Logf("DB reads over 5 turns: uncached(meta=%d,earlier=%d,prev=%d,chain=%d) vs cached(meta=%d,earlier=%d,prev=%d,chain=%d)",
		uncachedStore.metaLoads, uncachedStore.hasEarlierHits, uncachedStore.prevListHits, uncachedStore.chainLoads,
		cachedStore.metaLoads, cachedStore.hasEarlierHits, cachedStore.prevListHits, cachedStore.chainLoads)

	// Verify every turn opens to the exact same Detail on both stores.
	for turn := 1; turn <= 5; turn++ {
		auditID := fmt.Sprintf("aud_%03d", turn)
		uDetail, err := (CipherDetailCodec{Cipher: cipher, Store: uncachedStore, Fingerprinter: fp}).OpenDetailContext(context.Background(), auditID, AnalysisVersion, uncachedStore.rows[auditID].DetailEnc)
		if err != nil {
			t.Fatal(err)
		}
		cDetail, err := (CipherDetailCodec{Cipher: cipher, Store: cachedStore, Fingerprinter: fp}).OpenDetailContext(context.Background(), auditID, AnalysisVersion, cachedStore.rows[auditID].DetailEnc)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(uDetail, cDetail) {
			t.Fatalf("turn %d detail mismatch", turn)
		}
	}

	// Failed SaveAnalysis must NOT poison the cache.
	cachedStore.failSave = true
	failMeta := storage.AnalysisAuditMeta{AuditID: "aud_fail", StartedAtNS: 9_000_000_000, APIKeyFPR: apiKey}
	failObj := map[string]any{"model": "gpt-5.2", "metadata": map[string]any{"session_id": "sess_cache_test"}, "messages": msgs}
	if err := cachedRunner.AnalyzeAuditWithMeta(context.Background(), failMeta, Input{
		AuditID: "aud_fail", Protocol: "openai", Endpoint: "chat_completions", RequestRoot: failObj, RequestModel: "gpt-5.2", SkipResponseReparse: true,
	}); err == nil {
		t.Fatal("expected SaveAnalysis error")
	}
	cachedStore.failSave = false
	okMeta := storage.AnalysisAuditMeta{AuditID: "aud_006", StartedAtNS: 10_000_000_000, APIKeyFPR: apiKey}
	if err := cachedRunner.AnalyzeAuditWithMeta(context.Background(), okMeta, Input{
		AuditID: "aud_006", Protocol: "openai", Endpoint: "chat_completions", RequestRoot: failObj, RequestModel: "gpt-5.2", SkipResponseReparse: true,
	}); err != nil {
		t.Fatal(err)
	}
	if gotPrev := cachedStore.rows["aud_006"].PrevAuditID; gotPrev == nil || *gotPrev != "aud_005" {
		t.Fatalf("expected prev=aud_005 after failed save, got %v", gotPrev)
	}
}

func BenchmarkAID1Root100Items(b *testing.B) {
	key := bytes.Repeat([]byte{3}, 32)
	cipher, _ := security.NewAESGCM(key)
	fp, _ := security.NewAnalysisFingerprinter(key)
	detail := buildSynthetic100ItemDetail()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store := &memoryDetailStore{objects: map[string]storage.AnalysisDetailObject{}}
		codec := CipherDetailCodec{Cipher: cipher, Store: store, Fingerprinter: fp}
		_, _, _ = encodeAID1LegacyRow(b, codec, store, "aud_bench", detail)
	}
}

func BenchmarkAID2Root100Items(b *testing.B) {
	key := bytes.Repeat([]byte{3}, 32)
	cipher, _ := security.NewAESGCM(key)
	fp, _ := security.NewAnalysisFingerprinter(key)
	detail := buildSynthetic100ItemDetail()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store := &memoryDetailStore{objects: map[string]storage.AnalysisDetailObject{}}
		codec := CipherDetailCodec{Cipher: cipher, Store: store, Fingerprinter: fp}
		if _, _, _, _, err := codec.SealDetailRowWithPrev(context.Background(), "aud_bench", detail, nil, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAID2ContinuationTurn(b *testing.B) {
	key := bytes.Repeat([]byte{3}, 32)
	cipher, _ := security.NewAESGCM(key)
	fp, _ := security.NewAnalysisFingerprinter(key)
	store := &memoryDetailStore{objects: map[string]storage.AnalysisDetailObject{}}
	codec := CipherDetailCodec{Cipher: cipher, Store: store, Fingerprinter: fp}
	detail := buildSynthetic100ItemDetail()
	_, _, nodes, chain, err := codec.SealDetailRowWithPrev(context.Background(), "aud_root", detail, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range nodes {
		store.objects[string(n.Hash)] = n
	}
	cont := detail
	cont.Items = append(append([]Item(nil), detail.Items...), Item{Index: 100, Category: CategoryUser, Role: "user", Kind: "text", Tokens: 50, Summary: strings.Repeat("a", 80)})
	cont.ItemFPRs = append(append([]string(nil), detail.ItemFPRs...), fmt.Sprintf("%064x", 999))
	known := func(h []byte) bool { _, ok := store.objects[string(h)]; return ok }
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, _, err := codec.SealDetailRowWithPrev(context.Background(), "aud_cont", cont, &chain, known); err != nil {
			b.Fatal(err)
		}
	}
}
