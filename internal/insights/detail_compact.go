package insights

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

// CompactDetailStore is optional so imported SQLite evidence remains readable.
// Implementations must insert new objects and the row in one transaction, and
// retain every ancestor reachable from a live row during garbage collection.
type CompactDetailStore interface {
	LoadAnalysisDetailChain(context.Context, []byte, int) ([]storage.AnalysisDetailObject, error)
	ExistingAnalysisDetailObjects(context.Context, [][]byte) (map[string]bool, error)
}

const (
	maxDetailNodes             = maxItemFPRs + 1
	detailNodeDomain           = "insights/detail-node/v1"
	detailItemsDigestDom       = "insights/detail-items-prefix/v1"
	detailChunkMaxItems        = 32
	detailInlineDeltaMaxRaw    = 384
	detailInlineDeltaMaxComp   = 256
	nodeKindTools         byte = 1
	nodeKindChunk         byte = 2
)

var (
	envelopeBinMagic = [4]byte{'A', 'I', 'E', 3}
	nodeBinMagic     = [4]byte{'A', 'I', 'N', 2}
)

// PrevDetailChain carries zero-plaintext structural metadata about a previous
// turn's persisted detail DAG so a continuation turn can attach a single delta
// node directly onto prev.Root without re-hashing or re-querying ancestor nodes.
type PrevDetailChain struct {
	Root          []byte
	NodeCount     int
	ToolsNodeHash []byte
	ItemCount     int
	FPRCount      int
	ItemFPRs      []string
	ItemsDigest   []byte
}

// Legacy AID1 JSON node & envelope types kept for 100% backward-compatible reads.
type detailNode struct {
	Parent string    `json:"parent,omitempty"`
	Kind   string    `json:"kind"`
	Tools  []ToolDef `json:"tools,omitempty"`
	Item   *Item     `json:"item,omitempty"`
	FPR    *string   `json:"fpr,omitempty"`
}

type compactDetailEnvelope struct {
	Schema   int    `json:"detail_schema"`
	Root     string `json:"root"`
	Nodes    int    `json:"nodes"`
	Items    int    `json:"items_count"`
	FPRs     int    `json:"fprs_count"`
	ItemsNil bool   `json:"items_nil,omitempty"`
	FPRsNil  bool   `json:"fprs_nil,omitempty"`
	ToolsNil bool   `json:"tools_nil,omitempty"`
	Detail   Detail `json:"detail"`
}

type compactEnvelopeV3 struct {
	root        []byte
	nodes       int
	items       int
	fprs        int
	itemsNil    bool
	fprsNil     bool
	toolsNil    bool
	detailMeta  Detail // Agent, FileOps, Truncated only
	hasInline   bool
	inlineItems []Item
	inlineFPRs  []string
}

func detailNodeAAD(hash []byte) ([]byte, error) {
	return security.AAD("insights", "detail_node_v1", hex.EncodeToString(hash))
}

// SealDetailRow builds AID2 chunked binary+zstd compact objects when the target
// supports atomic graph persistence. Legacy stores receive the standalone codec.
func (codec CipherDetailCodec) SealDetailRow(ctx context.Context, auditID string, detail Detail) ([]byte, []byte, []storage.AnalysisDetailObject, error) {
	sealed, root, missing, _, err := codec.SealDetailRowWithPrev(ctx, auditID, detail, nil, nil)
	return sealed, root, missing, err
}

// SealDetailRowWithPrev builds AID2 chunked binary+zstd compact objects. When
// prev matches the tools and item/FPR prefix of detail, it attaches only the
// newly appended suffix onto prev.Root (typically 1 delta node per continuation
// turn) instead of rebuilding ancestor chunks. On a fresh root turn, items are
// packed up to 32 per node. knownObject is an optional zero-plaintext cache
// predicate that avoids redundant ExistingAnalysisDetailObjects DB queries.
func (codec CipherDetailCodec) SealDetailRowWithPrev(
	ctx context.Context,
	auditID string,
	detail Detail,
	prev *PrevDetailChain,
	knownObject func(hash []byte) bool,
) ([]byte, []byte, []storage.AnalysisDetailObject, PrevDetailChain, error) {
	if ctx == nil || codec.Cipher == nil {
		return nil, nil, nil, PrevDetailChain{}, errors.New("insights: detail needs context and cipher")
	}
	if codec.Store == nil || codec.Fingerprinter == nil {
		sealed, err := codec.SealDetail(auditID, detail)
		return sealed, nil, nil, PrevDetailChain{}, err
	}
	if len(detail.Items) > maxDetailItems || len(detail.ItemFPRs) > maxItemFPRs {
		return nil, nil, nil, PrevDetailChain{}, errors.New("insights: compact detail exceeds item limit")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, PrevDetailChain{}, err
	}

	count := max(len(detail.Items), len(detail.ItemFPRs))

	// Always encode and hash the tools node (1 node, fast even when empty).
	toolsPlain := encodeToolsNodeV2(detail.Tools)
	toolsHash := codec.Fingerprinter.Fingerprint(detailNodeDomain, toolsPlain)
	if len(toolsHash) != storage.AnalysisFingerprintSize {
		clear(toolsPlain)
		return nil, nil, nil, PrevDetailChain{}, errors.New("insights: invalid detail fingerprint")
	}

	var nodes []storage.AnalysisDetailObject
	var plains [][]byte
	defer func() {
		clear(toolsPlain)
		for _, p := range plains {
			clear(p)
		}
	}()

	var parent []byte
	totalNodes := 0
	startIdx := 0
	chainedFromPrev := false

	// Check whether we can append directly onto prev.Root.
	if canChainFromPrev(codec.Fingerprinter, detail, toolsHash, prev) {
		parent = bytes.Clone(prev.Root)
		totalNodes = prev.NodeCount
		startIdx = max(prev.ItemCount, prev.FPRCount)
		chainedFromPrev = true
	} else {
		nodes = append(nodes, storage.AnalysisDetailObject{Hash: toolsHash, ParentHash: nil})
		plains = append(plains, bytes.Clone(toolsPlain))
		parent = toolsHash
		totalNodes = 1
		startIdx = 0
	}

	// Space-Crush Lever 2: when a continuation turn's delta since prev.Root is
	// small (<= 32 items and <= 384 B raw or <= 256 B zstd-compressed), inline
	// it directly inside audit_analysis.detail_enc referencing prev.Root so no
	// analysis_detail_objects row or B-tree index entry is written.
	var inlineItems []Item
	var inlineFPRs []string
	hasInlineDelta := false
	persistedItems := len(detail.Items)
	persistedFPRs := len(detail.ItemFPRs)

	if chainedFromPrev && startIdx < count && count-startIdx <= detailChunkMaxItems {
		var candItems []Item
		if startIdx < len(detail.Items) {
			candItems = detail.Items[startIdx:]
		}
		var candFPRs []string
		if startIdx < len(detail.ItemFPRs) {
			candFPRs = detail.ItemFPRs[startIdx:]
		}
		if shouldInlineContinuationDelta(startIdx, candItems, candFPRs) {
			inlineItems = candItems
			inlineFPRs = candFPRs
			hasInlineDelta = true
			persistedItems = prev.ItemCount
			persistedFPRs = prev.FPRCount
		}
	}

	// Emit external chunk nodes (up to detailChunkMaxItems = 32 entries per node)
	// when not inlined.
	if !hasInlineDelta {
		for idx := startIdx; idx < count; idx += detailChunkMaxItems {
			if err := ctx.Err(); err != nil {
				return nil, nil, nil, PrevDetailChain{}, err
			}
			end := min(idx+detailChunkMaxItems, count)
			var chunkItems []Item
			if idx < len(detail.Items) {
				chunkItems = detail.Items[idx:min(end, len(detail.Items))]
			}
			var chunkFPRs []string
			if idx < len(detail.ItemFPRs) {
				chunkFPRs = detail.ItemFPRs[idx:min(end, len(detail.ItemFPRs))]
			}
			plain := encodeChunkNodeV2(parent, idx, chunkItems, chunkFPRs)
			hash := codec.Fingerprinter.Fingerprint(detailNodeDomain, plain)
			if len(hash) != storage.AnalysisFingerprintSize {
				clear(plain)
				return nil, nil, nil, PrevDetailChain{}, errors.New("insights: invalid detail fingerprint")
			}
			nodes = append(nodes, storage.AnalysisDetailObject{Hash: hash, ParentHash: parent})
			plains = append(plains, plain)
			parent = hash
			totalNodes++
		}
	}

	// Query DB only for hashes not already known by the optional cache.
	var missing []storage.AnalysisDetailObject
	if len(nodes) > 0 {
		var toCheck [][]byte
		knownSet := make(map[string]bool, len(nodes))
		for _, n := range nodes {
			if knownObject != nil && knownObject(n.Hash) {
				knownSet[string(n.Hash)] = true
			} else {
				toCheck = append(toCheck, n.Hash)
			}
		}
		var existing map[string]bool
		if len(toCheck) > 0 {
			var err error
			existing, err = codec.Store.ExistingAnalysisDetailObjects(ctx, toCheck)
			if err != nil {
				return nil, nil, nil, PrevDetailChain{}, err
			}
		}
		missing = make([]storage.AnalysisDetailObject, 0, len(nodes))
		for i, node := range nodes {
			if knownSet[string(node.Hash)] || existing[string(node.Hash)] {
				continue
			}
			aad, err := detailNodeAAD(node.Hash)
			if err != nil {
				return nil, nil, nil, PrevDetailChain{}, err
			}
			encoded, err := encodeDetailPayload(plains[i])
			if err != nil {
				return nil, nil, nil, PrevDetailChain{}, err
			}
			node.PayloadEnc, err = codec.Cipher.Encrypt(aad, encoded)
			clear(encoded)
			if err != nil {
				return nil, nil, nil, PrevDetailChain{}, err
			}
			missing = append(missing, node)
		}
	}

	env := compactEnvelopeV3{
		root:     parent,
		nodes:    totalNodes,
		items:    len(detail.Items),
		fprs:     len(detail.ItemFPRs),
		itemsNil: detail.Items == nil,
		fprsNil:  detail.ItemFPRs == nil,
		toolsNil: detail.Tools == nil,
		detailMeta: Detail{
			Agent:     detail.Agent,
			FileOps:   detail.FileOps,
			Truncated: detail.Truncated,
		},
		hasInline:   hasInlineDelta,
		inlineItems: inlineItems,
		inlineFPRs:  inlineFPRs,
	}
	envPlain := encodeCompactEnvelopeV3(env)
	defer clear(envPlain)
	encoded, err := encodeDetailPayload(envPlain)
	if err != nil {
		return nil, nil, nil, PrevDetailChain{}, err
	}
	defer clear(encoded)
	aad, err := detailAAD(auditID, AnalysisVersion)
	if err != nil {
		return nil, nil, nil, PrevDetailChain{}, err
	}
	sealed, err := codec.Cipher.Encrypt(aad, encoded)
	if err != nil {
		return nil, nil, nil, PrevDetailChain{}, err
	}

	var chain PrevDetailChain
	if hasInlineDelta {
		// Retain the persisted parent anchor so the next continuation turn can
		// accumulate onto it until the inline delta threshold is crossed.
		chain = PrevDetailChain{
			Root:          bytes.Clone(prev.Root),
			NodeCount:     prev.NodeCount,
			ToolsNodeHash: bytes.Clone(prev.ToolsNodeHash),
			ItemCount:     persistedItems,
			FPRCount:      persistedFPRs,
			ItemFPRs:      slices.Clone(prev.ItemFPRs),
			ItemsDigest:   bytes.Clone(prev.ItemsDigest),
		}
	} else {
		chain = PrevDetailChain{
			Root:          bytes.Clone(parent),
			NodeCount:     totalNodes,
			ToolsNodeHash: bytes.Clone(toolsHash),
			ItemCount:     len(detail.Items),
			FPRCount:      len(detail.ItemFPRs),
			ItemFPRs:      slices.Clone(detail.ItemFPRs),
			ItemsDigest:   computeItemsDigest(codec.Fingerprinter, detail.Items),
		}
	}
	return sealed, parent, missing, chain, nil
}

func shouldInlineContinuationDelta(startIdx int, items []Item, fprs []string) bool {
	if len(items) == 0 && len(fprs) == 0 {
		return false
	}
	if len(items) > detailChunkMaxItems || len(fprs) > detailChunkMaxItems {
		return false
	}
	buf := encodeInlineDelta(nil, startIdx, items, fprs)
	defer clear(buf)
	if len(buf) <= detailInlineDeltaMaxRaw {
		return true
	}
	// Allow slightly larger raw deltas when they compress tightly (<= 256 B).
	if len(buf) <= detailInlineDeltaMaxRaw*4 {
		comp, enc, err := bodycodec.EncodeAdaptive(buf)
		if err == nil {
			defer clear(enc)
			if comp != bodycodec.CompressionNone && len(enc) <= detailInlineDeltaMaxComp {
				return true
			}
		}
	}
	return false
}

func canChainFromPrev(fp Fingerprinter, detail Detail, toolsHash []byte, prev *PrevDetailChain) bool {
	if prev == nil || len(prev.Root) != storage.AnalysisFingerprintSize || prev.NodeCount < 1 {
		return false
	}
	if !bytes.Equal(toolsHash, prev.ToolsNodeHash) {
		return false
	}
	// Only pure extensions of the previous prefix can reuse prev.Root directly.
	prevTotal := max(prev.ItemCount, prev.FPRCount)
	if prev.ItemCount > len(detail.Items) || prev.FPRCount > len(detail.ItemFPRs) {
		return false
	}
	// If prev had fewer items than FPRs (only possible past maxDetailItems or
	// synthetic inputs), new items must not appear at indexes < prevTotal where
	// prev only stored FPRs.
	if prev.ItemCount < prevTotal && len(detail.Items) > prev.ItemCount {
		return false
	}
	if prev.FPRCount < prevTotal && len(detail.ItemFPRs) > prev.FPRCount {
		return false
	}
	if len(prev.ItemFPRs) != prev.FPRCount {
		return false
	}
	for i := 0; i < prev.FPRCount; i++ {
		if detail.ItemFPRs[i] != prev.ItemFPRs[i] {
			return false
		}
	}
	if prev.ItemCount > 0 {
		if len(prev.ItemsDigest) != storage.AnalysisFingerprintSize {
			return false
		}
		if !bytes.Equal(computeItemsDigest(fp, detail.Items[:prev.ItemCount]), prev.ItemsDigest) {
			return false
		}
	}
	return true
}

func computeItemsDigest(fp Fingerprinter, items []Item) []byte {
	if fp == nil {
		return nil
	}
	if len(items) == 0 {
		return fp.Fingerprint(detailItemsDigestDom, nil)
	}
	buf := encodeItemsList(nil, 0, items)
	defer clear(buf)
	return fp.Fingerprint(detailItemsDigestDom, buf)
}

// openCompactV3 opens an AID2 Schema 3 binary compact detail envelope and
// reconstructs Detail from its chunked (or mixed legacy+chunked) node chain.
func (codec CipherDetailCodec) openCompactV3(ctx context.Context, encoded []byte) (Detail, error) {
	env, err := decodeCompactEnvelopeV3(encoded)
	if err != nil {
		return Detail{}, err
	}
	if codec.Store == nil || env.nodes < 1 || env.nodes > maxDetailNodes || env.items < 0 || env.items > maxDetailItems || env.fprs < 0 || env.fprs > maxItemFPRs {
		return Detail{}, errors.New("insights: invalid compact detail")
	}
	if len(env.root) != storage.AnalysisFingerprintSize {
		return Detail{}, errors.New("insights: invalid detail root")
	}
	nodes, err := codec.Store.LoadAnalysisDetailChain(ctx, env.root, env.nodes)
	if err != nil {
		return Detail{}, err
	}
	if len(nodes) != env.nodes {
		return Detail{}, errors.New("insights: incomplete detail chain")
	}

	type decodedChunk struct {
		items []Item
		fprs  []string
	}
	chunks := make([]decodedChunk, 0, len(nodes)-1)
	var tools []ToolDef
	expected := env.root
	seen := make(map[string]bool, len(nodes))
	for i, node := range nodes {
		if err := ctx.Err(); err != nil {
			return Detail{}, err
		}
		if !bytes.Equal(node.Hash, expected) || seen[string(node.Hash)] {
			return Detail{}, errors.New("insights: invalid detail chain")
		}
		seen[string(node.Hash)] = true
		aad, err := detailNodeAAD(node.Hash)
		if err != nil {
			return Detail{}, err
		}
		plain, err := codec.Cipher.Decrypt(aad, node.PayloadEnc)
		if err != nil {
			return Detail{}, err
		}
		decoded, err := decodeDetailPayload(plain)
		clear(plain)
		if err != nil {
			return Detail{}, err
		}
		if codec.Fingerprinter != nil && !bytes.Equal(codec.Fingerprinter.Fingerprint(detailNodeDomain, decoded), node.Hash) {
			clear(decoded)
			return Detail{}, errors.New("insights: detail identity mismatch")
		}
		isToolsPos := (i == len(nodes)-1)
		if bytes.HasPrefix(decoded, nodeBinMagic[:]) {
			kind, parentHash, nodeTools, nodeItems, nodeFPRs, decErr := decodeNodeV2(decoded)
			clear(decoded)
			if decErr != nil {
				return Detail{}, decErr
			}
			if !bytes.Equal(parentHash, node.ParentHash) {
				return Detail{}, errors.New("insights: detail parent mismatch")
			}
			if isToolsPos {
				if kind != nodeKindTools || len(node.ParentHash) != 0 {
					return Detail{}, errors.New("insights: invalid tools node")
				}
				tools = nodeTools
			} else {
				if kind != nodeKindChunk || (len(nodeItems) == 0 && len(nodeFPRs) == 0) {
					return Detail{}, errors.New("insights: invalid chunk node")
				}
				chunks = append(chunks, decodedChunk{items: nodeItems, fprs: nodeFPRs})
			}
		} else {
			// Seamless mixed-chain support if a v3 delta chained onto a legacy AID1 node.
			var payload detailNode
			decErr := json.Unmarshal(decoded, &payload)
			clear(decoded)
			if decErr != nil {
				return Detail{}, decErr
			}
			if payload.Parent != hex.EncodeToString(node.ParentHash) {
				return Detail{}, errors.New("insights: detail parent mismatch")
			}
			if isToolsPos {
				if payload.Kind != "tools" || len(node.ParentHash) != 0 || payload.Item != nil || payload.FPR != nil {
					return Detail{}, errors.New("insights: invalid tools node")
				}
				tools = payload.Tools
			} else {
				if payload.Kind != "item" || len(payload.Tools) != 0 {
					return Detail{}, errors.New("insights: invalid item node")
				}
				var ch decodedChunk
				if payload.Item != nil {
					ch.items = []Item{*payload.Item}
				}
				if payload.FPR != nil {
					ch.fprs = []string{*payload.FPR}
				}
				chunks = append(chunks, ch)
			}
		}
		expected = node.ParentHash
	}
	if len(expected) != 0 {
		return Detail{}, errors.New("insights: unterminated detail chain")
	}

	detail := env.detailMeta
	detail.Items = make([]Item, 0, env.items)
	detail.ItemFPRs = make([]string, 0, env.fprs)
	// Chunks were collected tip-to-root; assemble oldest-to-newest, then append
	// any inline continuation delta carried in the envelope.
	for i := len(chunks) - 1; i >= 0; i-- {
		ch := chunks[i]
		if len(detail.Items)+len(ch.items) > env.items || len(detail.ItemFPRs)+len(ch.fprs) > env.fprs {
			return Detail{}, errors.New("insights: detail chunk count mismatch")
		}
		detail.Items = append(detail.Items, ch.items...)
		detail.ItemFPRs = append(detail.ItemFPRs, ch.fprs...)
	}
	if env.hasInline {
		if len(detail.Items)+len(env.inlineItems) > env.items || len(detail.ItemFPRs)+len(env.inlineFPRs) > env.fprs {
			return Detail{}, errors.New("insights: detail inline delta count mismatch")
		}
		detail.Items = append(detail.Items, env.inlineItems...)
		detail.ItemFPRs = append(detail.ItemFPRs, env.inlineFPRs...)
	}
	if len(detail.Items) != env.items || len(detail.ItemFPRs) != env.fprs {
		return Detail{}, errors.New("insights: detail item count mismatch")
	}
	detail.Tools = tools
	if env.itemsNil {
		if env.items != 0 {
			return Detail{}, errors.New("insights: invalid nil items")
		}
		detail.Items = nil
	}
	if env.fprsNil {
		if env.fprs != 0 {
			return Detail{}, errors.New("insights: invalid nil fingerprints")
		}
		detail.ItemFPRs = nil
	}
	if env.toolsNil {
		if len(detail.Tools) != 0 {
			return Detail{}, errors.New("insights: invalid nil tools")
		}
		detail.Tools = nil
	} else if detail.Tools == nil {
		detail.Tools = []ToolDef{}
	}
	return detail, nil
}

// openCompact decodes historical AID1 (Schema 2) JSON compact envelopes.
func (codec CipherDetailCodec) openCompact(ctx context.Context, encoded []byte) (Detail, error) {
	var envelope compactDetailEnvelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		return Detail{}, err
	}
	if envelope.Schema != 2 || codec.Store == nil || envelope.Nodes < 1 || envelope.Nodes > maxDetailNodes || envelope.Items < 0 || envelope.Items > maxDetailItems || envelope.FPRs < 0 || envelope.FPRs > maxItemFPRs || envelope.Nodes != max(envelope.Items, envelope.FPRs)+1 {
		return Detail{}, errors.New("insights: invalid compact detail")
	}
	root, err := hex.DecodeString(envelope.Root)
	if err != nil || len(root) != storage.AnalysisFingerprintSize {
		return Detail{}, errors.New("insights: invalid detail root")
	}
	nodes, err := codec.Store.LoadAnalysisDetailChain(ctx, root, envelope.Nodes)
	if err != nil {
		return Detail{}, err
	}
	if len(nodes) != envelope.Nodes {
		return Detail{}, errors.New("insights: incomplete detail chain")
	}
	detail := envelope.Detail
	if len(detail.Items) != 0 || len(detail.ItemFPRs) != 0 || len(detail.Tools) != 0 {
		return Detail{}, errors.New("insights: unexpected embedded detail")
	}
	detail.Items = make([]Item, envelope.Items)
	detail.ItemFPRs = make([]string, envelope.FPRs)
	expected := root
	seen := make(map[string]bool, len(nodes))
	for i, node := range nodes {
		if err := ctx.Err(); err != nil {
			return Detail{}, err
		}
		if !bytes.Equal(node.Hash, expected) || seen[string(node.Hash)] {
			return Detail{}, errors.New("insights: invalid detail chain")
		}
		seen[string(node.Hash)] = true
		aad, err := detailNodeAAD(node.Hash)
		if err != nil {
			return Detail{}, err
		}
		plain, err := codec.Cipher.Decrypt(aad, node.PayloadEnc)
		if err != nil {
			return Detail{}, err
		}
		decoded, err := decodeDetailPayload(plain)
		clear(plain)
		if err != nil {
			return Detail{}, err
		}
		if codec.Fingerprinter != nil && !bytes.Equal(codec.Fingerprinter.Fingerprint(detailNodeDomain, decoded), node.Hash) {
			clear(decoded)
			return Detail{}, errors.New("insights: detail identity mismatch")
		}
		var payload detailNode
		err = json.Unmarshal(decoded, &payload)
		clear(decoded)
		if err != nil {
			return Detail{}, err
		}
		if payload.Parent != hex.EncodeToString(node.ParentHash) {
			return Detail{}, errors.New("insights: detail parent mismatch")
		}
		index := len(nodes) - i - 2
		if index < 0 {
			if payload.Kind != "tools" || len(node.ParentHash) != 0 || payload.Item != nil || payload.FPR != nil {
				return Detail{}, errors.New("insights: invalid tools node")
			}
			detail.Tools = payload.Tools
		} else {
			if payload.Kind != "item" || len(payload.Tools) != 0 || (payload.Item != nil) != (index < envelope.Items) || (payload.FPR != nil) != (index < envelope.FPRs) {
				return Detail{}, errors.New("insights: invalid item node")
			}
			if payload.Item != nil {
				detail.Items[index] = *payload.Item
			}
			if payload.FPR != nil {
				detail.ItemFPRs[index] = *payload.FPR
			}
		}
		expected = node.ParentHash
	}
	if len(expected) != 0 {
		return Detail{}, fmt.Errorf("insights: unterminated detail chain")
	}
	if envelope.ItemsNil {
		if envelope.Items != 0 {
			return Detail{}, errors.New("insights: invalid nil items")
		}
		detail.Items = nil
	}
	if envelope.FPRsNil {
		if envelope.FPRs != 0 {
			return Detail{}, errors.New("insights: invalid nil fingerprints")
		}
		detail.ItemFPRs = nil
	}
	if envelope.ToolsNil {
		if len(detail.Tools) != 0 {
			return Detail{}, errors.New("insights: invalid nil tools")
		}
		detail.Tools = nil
	} else if detail.Tools == nil {
		detail.Tools = []ToolDef{}
	}
	return detail, nil
}

// --- AID2 Binary Encoding Helpers ---

func encodeCompactEnvelopeV3(env compactEnvelopeV3) []byte {
	buf := make([]byte, 0, 128)
	buf = append(buf, envelopeBinMagic[:]...)
	buf = append(buf, env.root...) // 32 bytes
	var flags byte
	if env.itemsNil {
		flags |= 1 << 0
	}
	if env.fprsNil {
		flags |= 1 << 1
	}
	if env.toolsNil {
		flags |= 1 << 2
	}
	if env.detailMeta.Truncated {
		flags |= 1 << 3
	}
	if env.detailMeta.FileOps == nil {
		flags |= 1 << 4
	}
	if env.hasInline {
		flags |= 1 << 5
	}
	buf = append(buf, flags)
	buf = binary.AppendUvarint(buf, uint64(env.nodes))
	buf = binary.AppendUvarint(buf, uint64(env.items))
	buf = binary.AppendUvarint(buf, uint64(env.fprs))

	// AgentIdentity.
	ag := env.detailMeta.Agent
	buf = appendBinString(buf, ag.Client)
	buf = appendBinString(buf, ag.Role)
	buf = appendBinString(buf, ag.RootID)
	buf = appendBinString(buf, ag.NodeID)
	buf = appendBinString(buf, ag.ParentID)
	buf = appendBinString(buf, ag.Name)
	buf = appendBinString(buf, ag.LinkSource)
	buf = binary.AppendVarint(buf, int64(ag.Confidence))

	// FileOps.
	buf = binary.AppendUvarint(buf, uint64(len(env.detailMeta.FileOps)))
	for _, op := range env.detailMeta.FileOps {
		buf = appendBinString(buf, op.Tool)
		buf = appendBinString(buf, op.Op)
		buf = appendBinString(buf, op.Path)
		buf = binary.AppendVarint(buf, int64(op.AddedLines))
		buf = binary.AppendVarint(buf, int64(op.RemovedLines))
	}
	if env.hasInline {
		startIdx := env.items - len(env.inlineItems)
		if startIdx < 0 {
			startIdx = 0
		}
		buf = encodeInlineDelta(buf, startIdx, env.inlineItems, env.inlineFPRs)
	}
	return buf
}

func encodeInlineDelta(buf []byte, startIdx int, items []Item, fprs []string) []byte {
	buf = encodeItemsList(buf, startIdx, items)
	buf = binary.AppendUvarint(buf, uint64(len(fprs)))
	var raw [32]byte
	for _, fpr := range fprs {
		if decodeLowerHex32(fpr, &raw) {
			buf = append(buf, 1)
			buf = append(buf, raw[:]...)
		} else {
			buf = append(buf, 0)
			buf = appendBinString(buf, fpr)
		}
	}
	return buf
}

func decodeInlineDelta(r *binReader) ([]Item, []string, error) {
	flags, err := r.byte()
	if err != nil {
		return nil, nil, err
	}
	if flags&0xFE != 0 {
		return nil, nil, errors.New("insights: reserved chunk flags")
	}
	sequential := flags&(1<<0) != 0
	itemCount, err := r.uvarint()
	if err != nil {
		return nil, nil, err
	}
	if itemCount > detailChunkMaxItems {
		return nil, nil, errors.New("insights: chunk item count exceeds limit")
	}
	var startIdx int
	if sequential {
		s, err := r.uvarint()
		if err != nil {
			return nil, nil, err
		}
		startIdx = int(s)
	}
	var items []Item
	if itemCount > 0 {
		items = make([]Item, 0, itemCount)
	}
	for i := uint64(0); i < itemCount; i++ {
		var idx int
		if sequential {
			idx = startIdx + int(i)
		} else {
			v, err := r.varint()
			if err != nil {
				return nil, nil, err
			}
			idx = int(v)
		}
		catCode, err := r.byte()
		if err != nil {
			return nil, nil, err
		}
		roleCode, err := r.byte()
		if err != nil {
			return nil, nil, err
		}
		kindCode, err := r.byte()
		if err != nil {
			return nil, nil, err
		}
		cat, err := decodeCategoryEnum(catCode, r)
		if err != nil {
			return nil, nil, err
		}
		role, err := decodeRoleEnum(roleCode, r)
		if err != nil {
			return nil, nil, err
		}
		itemKind, err := decodeKindEnum(kindCode, r)
		if err != nil {
			return nil, nil, err
		}
		tokens, err := r.varint()
		if err != nil {
			return nil, nil, err
		}
		label, err := r.str()
		if err != nil {
			return nil, nil, err
		}
		summary, err := r.str()
		if err != nil {
			return nil, nil, err
		}
		items = append(items, Item{
			Index:    idx,
			Category: cat,
			Role:     role,
			Kind:     itemKind,
			Tokens:   tokens,
			Label:    label,
			Summary:  summary,
		})
	}
	fprCount, err := r.uvarint()
	if err != nil {
		return nil, nil, err
	}
	if fprCount > detailChunkMaxItems {
		return nil, nil, errors.New("insights: chunk fpr count exceeds limit")
	}
	var fprs []string
	if fprCount > 0 {
		fprs = make([]string, 0, fprCount)
	}
	for i := uint64(0); i < fprCount; i++ {
		tag, err := r.byte()
		if err != nil {
			return nil, nil, err
		}
		switch tag {
		case 1:
			raw, err := r.take(32)
			if err != nil {
				return nil, nil, err
			}
			fprs = append(fprs, hex.EncodeToString(raw))
		case 0:
			s, err := r.str()
			if err != nil {
				return nil, nil, err
			}
			fprs = append(fprs, s)
		default:
			return nil, nil, errors.New("insights: invalid fpr tag")
		}
	}
	return items, fprs, nil
}

func decodeCompactEnvelopeV3(data []byte) (compactEnvelopeV3, error) {
	if len(data) < len(envelopeBinMagic)+storage.AnalysisFingerprintSize+1 || !bytes.Equal(data[:4], envelopeBinMagic[:]) {
		return compactEnvelopeV3{}, errors.New("insights: invalid v3 detail envelope")
	}
	r := binReader{data: data[4:]}
	root, err := r.take(storage.AnalysisFingerprintSize)
	if err != nil {
		return compactEnvelopeV3{}, err
	}
	flags, err := r.byte()
	if err != nil {
		return compactEnvelopeV3{}, err
	}
	if flags&0xC0 != 0 {
		return compactEnvelopeV3{}, errors.New("insights: reserved envelope flags")
	}
	nodes, err := r.uvarint()
	if err != nil {
		return compactEnvelopeV3{}, err
	}
	items, err := r.uvarint()
	if err != nil {
		return compactEnvelopeV3{}, err
	}
	fprs, err := r.uvarint()
	if err != nil {
		return compactEnvelopeV3{}, err
	}
	var ag AgentIdentity
	if ag.Client, err = r.str(); err != nil {
		return compactEnvelopeV3{}, err
	}
	if ag.Role, err = r.str(); err != nil {
		return compactEnvelopeV3{}, err
	}
	if ag.RootID, err = r.str(); err != nil {
		return compactEnvelopeV3{}, err
	}
	if ag.NodeID, err = r.str(); err != nil {
		return compactEnvelopeV3{}, err
	}
	if ag.ParentID, err = r.str(); err != nil {
		return compactEnvelopeV3{}, err
	}
	if ag.Name, err = r.str(); err != nil {
		return compactEnvelopeV3{}, err
	}
	if ag.LinkSource, err = r.str(); err != nil {
		return compactEnvelopeV3{}, err
	}
	conf, err := r.varint()
	if err != nil {
		return compactEnvelopeV3{}, err
	}
	ag.Confidence = int(conf)

	opCount, err := r.uvarint()
	if err != nil {
		return compactEnvelopeV3{}, err
	}
	if opCount > uint64(len(r.data)) {
		return compactEnvelopeV3{}, errors.New("insights: file ops count exceeds envelope")
	}
	var fileOps []FileOp
	if flags&(1<<4) == 0 {
		fileOps = make([]FileOp, 0, opCount)
	}
	for i := uint64(0); i < opCount; i++ {
		var op FileOp
		if op.Tool, err = r.str(); err != nil {
			return compactEnvelopeV3{}, err
		}
		if op.Op, err = r.str(); err != nil {
			return compactEnvelopeV3{}, err
		}
		if op.Path, err = r.str(); err != nil {
			return compactEnvelopeV3{}, err
		}
		added, err := r.varint()
		if err != nil {
			return compactEnvelopeV3{}, err
		}
		removed, err := r.varint()
		if err != nil {
			return compactEnvelopeV3{}, err
		}
		op.AddedLines = int(added)
		op.RemovedLines = int(removed)
		fileOps = append(fileOps, op)
	}
	hasInline := flags&(1<<5) != 0
	var inlineItems []Item
	var inlineFPRs []string
	if hasInline {
		inlineItems, inlineFPRs, err = decodeInlineDelta(&r)
		if err != nil {
			return compactEnvelopeV3{}, err
		}
		if len(inlineItems) == 0 && len(inlineFPRs) == 0 {
			return compactEnvelopeV3{}, errors.New("insights: empty inline delta")
		}
	}
	if len(r.data) != 0 {
		return compactEnvelopeV3{}, errors.New("insights: trailing bytes in v3 detail envelope")
	}
	return compactEnvelopeV3{
		root:     bytes.Clone(root),
		nodes:    int(nodes),
		items:    int(items),
		fprs:     int(fprs),
		itemsNil: flags&(1<<0) != 0,
		fprsNil:  flags&(1<<1) != 0,
		toolsNil: flags&(1<<2) != 0,
		detailMeta: Detail{
			Agent:     ag,
			FileOps:   fileOps,
			Truncated: flags&(1<<3) != 0,
		},
		hasInline:   hasInline,
		inlineItems: inlineItems,
		inlineFPRs:  inlineFPRs,
	}, nil
}

func encodeToolsNodeV2(tools []ToolDef) []byte {
	buf := make([]byte, 0, 16+len(tools)*24)
	buf = append(buf, nodeBinMagic[:]...)
	buf = append(buf, nodeKindTools, 0) // no parent
	buf = binary.AppendUvarint(buf, uint64(len(tools)))
	for _, t := range tools {
		buf = appendBinString(buf, t.Name)
		buf = binary.AppendVarint(buf, t.Tokens)
		switch {
		case t.Source == "":
			buf = append(buf, 0)
		case t.Source == "builtin":
			buf = append(buf, 1)
		case t.Source == "custom":
			buf = append(buf, 2)
		case strings.HasPrefix(t.Source, "mcp:"):
			buf = append(buf, 3)
			buf = appendBinString(buf, t.Source[4:])
		default:
			buf = append(buf, 4)
			buf = appendBinString(buf, t.Source)
		}
	}
	return buf
}

func encodeChunkNodeV2(parent []byte, startIdx int, items []Item, fprs []string) []byte {
	buf := make([]byte, 0, 64+len(items)*48+len(fprs)*33)
	buf = append(buf, nodeBinMagic[:]...)
	buf = append(buf, nodeKindChunk)
	if len(parent) == storage.AnalysisFingerprintSize {
		buf = append(buf, 1)
		buf = append(buf, parent...)
	} else {
		buf = append(buf, 0)
	}
	buf = encodeItemsList(buf, startIdx, items)
	buf = binary.AppendUvarint(buf, uint64(len(fprs)))
	var raw [32]byte
	for _, fpr := range fprs {
		if decodeLowerHex32(fpr, &raw) {
			buf = append(buf, 1)
			buf = append(buf, raw[:]...)
		} else {
			buf = append(buf, 0)
			buf = appendBinString(buf, fpr)
		}
	}
	return buf
}

func encodeItemsList(buf []byte, startIdx int, items []Item) []byte {
	sequential := true
	for i, it := range items {
		if it.Index != startIdx+i {
			sequential = false
			break
		}
	}
	var flags byte
	if sequential {
		flags |= 1 << 0
	}
	buf = append(buf, flags)
	buf = binary.AppendUvarint(buf, uint64(len(items)))
	if sequential {
		buf = binary.AppendUvarint(buf, uint64(startIdx))
	}
	for _, it := range items {
		if !sequential {
			buf = binary.AppendVarint(buf, int64(it.Index))
		}
		catCode := encodeCategoryEnum(it.Category)
		roleCode := encodeRoleEnum(it.Role)
		kindCode := encodeKindEnum(it.Kind)
		buf = append(buf, catCode, roleCode, kindCode)
		if catCode == 0xFF {
			buf = appendBinString(buf, it.Category)
		}
		if roleCode == 0xFF {
			buf = appendBinString(buf, it.Role)
		}
		if kindCode == 0xFF {
			buf = appendBinString(buf, it.Kind)
		}
		buf = binary.AppendVarint(buf, it.Tokens)
		buf = appendBinString(buf, it.Label)
		buf = appendBinString(buf, it.Summary)
	}
	return buf
}

func decodeNodeV2(data []byte) (kind byte, parent []byte, tools []ToolDef, items []Item, fprs []string, err error) {
	if len(data) < 6 || !bytes.Equal(data[:4], nodeBinMagic[:]) {
		return 0, nil, nil, nil, nil, errors.New("insights: invalid v2 detail node")
	}
	r := binReader{data: data[4:]}
	kind, err = r.byte()
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	hasParent, err := r.byte()
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	switch hasParent {
	case 0:
	case 1:
		p, err := r.take(storage.AnalysisFingerprintSize)
		if err != nil {
			return 0, nil, nil, nil, nil, err
		}
		parent = bytes.Clone(p)
	default:
		return 0, nil, nil, nil, nil, errors.New("insights: invalid node parent flag")
	}

	switch kind {
	case nodeKindTools:
		count, err := r.uvarint()
		if err != nil {
			return 0, nil, nil, nil, nil, err
		}
		if count > uint64(len(r.data)) {
			return 0, nil, nil, nil, nil, errors.New("insights: tool count exceeds node")
		}
		if count > 0 {
			tools = make([]ToolDef, 0, count)
		}
		for i := uint64(0); i < count; i++ {
			name, err := r.str()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			tokens, err := r.varint()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			srcCode, err := r.byte()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			var src string
			switch srcCode {
			case 0:
				src = ""
			case 1:
				src = "builtin"
			case 2:
				src = "custom"
			case 3:
				suffix, err := r.str()
				if err != nil {
					return 0, nil, nil, nil, nil, err
				}
				src = "mcp:" + suffix
			case 4:
				src, err = r.str()
				if err != nil {
					return 0, nil, nil, nil, nil, err
				}
			default:
				return 0, nil, nil, nil, nil, errors.New("insights: invalid tool source code")
			}
			tools = append(tools, ToolDef{Name: name, Tokens: tokens, Source: src})
		}
	case nodeKindChunk:
		flags, err := r.byte()
		if err != nil {
			return 0, nil, nil, nil, nil, err
		}
		if flags&0xFE != 0 {
			return 0, nil, nil, nil, nil, errors.New("insights: reserved chunk flags")
		}
		sequential := flags&(1<<0) != 0
		itemCount, err := r.uvarint()
		if err != nil {
			return 0, nil, nil, nil, nil, err
		}
		if itemCount > detailChunkMaxItems {
			return 0, nil, nil, nil, nil, errors.New("insights: chunk item count exceeds limit")
		}
		var startIdx int
		if sequential {
			s, err := r.uvarint()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			startIdx = int(s)
		}
		if itemCount > 0 {
			items = make([]Item, 0, itemCount)
		}
		for i := uint64(0); i < itemCount; i++ {
			var idx int
			if sequential {
				idx = startIdx + int(i)
			} else {
				v, err := r.varint()
				if err != nil {
					return 0, nil, nil, nil, nil, err
				}
				idx = int(v)
			}
			catCode, err := r.byte()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			roleCode, err := r.byte()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			kindCode, err := r.byte()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			cat, err := decodeCategoryEnum(catCode, &r)
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			role, err := decodeRoleEnum(roleCode, &r)
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			itemKind, err := decodeKindEnum(kindCode, &r)
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			tokens, err := r.varint()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			label, err := r.str()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			summary, err := r.str()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			items = append(items, Item{
				Index:    idx,
				Category: cat,
				Role:     role,
				Kind:     itemKind,
				Tokens:   tokens,
				Label:    label,
				Summary:  summary,
			})
		}

		fprCount, err := r.uvarint()
		if err != nil {
			return 0, nil, nil, nil, nil, err
		}
		if fprCount > detailChunkMaxItems {
			return 0, nil, nil, nil, nil, errors.New("insights: chunk fpr count exceeds limit")
		}
		if fprCount > 0 {
			fprs = make([]string, 0, fprCount)
		}
		for i := uint64(0); i < fprCount; i++ {
			tag, err := r.byte()
			if err != nil {
				return 0, nil, nil, nil, nil, err
			}
			switch tag {
			case 1:
				raw, err := r.take(32)
				if err != nil {
					return 0, nil, nil, nil, nil, err
				}
				fprs = append(fprs, hex.EncodeToString(raw))
			case 0:
				s, err := r.str()
				if err != nil {
					return 0, nil, nil, nil, nil, err
				}
				fprs = append(fprs, s)
			default:
				return 0, nil, nil, nil, nil, errors.New("insights: invalid fpr tag")
			}
		}
	default:
		return 0, nil, nil, nil, nil, errors.New("insights: unknown v2 node kind")
	}

	if len(r.data) != 0 {
		return 0, nil, nil, nil, nil, errors.New("insights: trailing bytes in v2 detail node")
	}
	return kind, parent, tools, items, fprs, nil
}

func decodeLowerHex32(s string, dst *[32]byte) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 32; i++ {
		hi, ok1 := lowerHexNibble(s[2*i])
		lo, ok2 := lowerHexNibble(s[2*i+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = (hi << 4) | lo
	}
	return true
}

func lowerHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	default:
		return 0, false
	}
}

func encodeCategoryEnum(c string) byte {
	switch c {
	case "":
		return 0
	case CategorySystem:
		return 1
	case CategoryTools:
		return 2
	case CategoryUser:
		return 3
	case CategoryInjected:
		return 4
	case CategoryAssistant:
		return 5
	case CategoryReasoning:
		return 6
	case CategoryToolResult:
		return 7
	case CategoryMedia:
		return 8
	default:
		return 0xFF
	}
}

func decodeCategoryEnum(code byte, r *binReader) (string, error) {
	switch code {
	case 0:
		return "", nil
	case 1:
		return CategorySystem, nil
	case 2:
		return CategoryTools, nil
	case 3:
		return CategoryUser, nil
	case 4:
		return CategoryInjected, nil
	case 5:
		return CategoryAssistant, nil
	case 6:
		return CategoryReasoning, nil
	case 7:
		return CategoryToolResult, nil
	case 8:
		return CategoryMedia, nil
	case 0xFF:
		return r.str()
	default:
		return "", errors.New("insights: invalid category enum")
	}
}

func encodeRoleEnum(role string) byte {
	switch role {
	case "":
		return 0
	case "system":
		return 1
	case "developer":
		return 2
	case "user":
		return 3
	case "assistant":
		return 4
	case "tool":
		return 5
	default:
		return 0xFF
	}
}

func decodeRoleEnum(code byte, r *binReader) (string, error) {
	switch code {
	case 0:
		return "", nil
	case 1:
		return "system", nil
	case 2:
		return "developer", nil
	case 3:
		return "user", nil
	case 4:
		return "assistant", nil
	case 5:
		return "tool", nil
	case 0xFF:
		return r.str()
	default:
		return "", errors.New("insights: invalid role enum")
	}
}

func encodeKindEnum(kind string) byte {
	switch kind {
	case "":
		return 0
	case "text":
		return 1
	case "thinking":
		return 2
	case "tool_call":
		return 3
	case "tool_result":
		return 4
	case "image":
		return 5
	case "file":
		return 6
	case "tool_def":
		return 7
	case "system":
		return 8
	default:
		return 0xFF
	}
}

func decodeKindEnum(code byte, r *binReader) (string, error) {
	switch code {
	case 0:
		return "", nil
	case 1:
		return "text", nil
	case 2:
		return "thinking", nil
	case 3:
		return "tool_call", nil
	case 4:
		return "tool_result", nil
	case 5:
		return "image", nil
	case 6:
		return "file", nil
	case 7:
		return "tool_def", nil
	case 8:
		return "system", nil
	case 0xFF:
		return r.str()
	default:
		return "", errors.New("insights: invalid kind enum")
	}
}

func appendBinString(buf []byte, s string) []byte {
	buf = binary.AppendUvarint(buf, uint64(len(s)))
	return append(buf, s...)
}

type binReader struct{ data []byte }

func (r *binReader) byte() (byte, error) {
	if len(r.data) < 1 {
		return 0, errors.New("insights: truncated binary detail")
	}
	b := r.data[0]
	r.data = r.data[1:]
	return b, nil
}

func (r *binReader) uvarint() (uint64, error) {
	v, n := binary.Uvarint(r.data)
	if n <= 0 {
		return 0, errors.New("insights: invalid binary uvarint")
	}
	r.data = r.data[n:]
	return v, nil
}

func (r *binReader) varint() (int64, error) {
	v, n := binary.Varint(r.data)
	if n <= 0 {
		return 0, errors.New("insights: invalid binary varint")
	}
	r.data = r.data[n:]
	return v, nil
}

func (r *binReader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.data)) {
		return nil, errors.New("insights: binary slice out of bounds")
	}
	out := r.data[:n]
	r.data = r.data[n:]
	return out, nil
}

func (r *binReader) str() (string, error) {
	n, err := r.uvarint()
	if err != nil {
		return "", err
	}
	raw, err := r.take(n)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
