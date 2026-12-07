package insights

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"llmapi-logger/internal/storage"
)

// Linking places one analysed audit into its session and agent tree
// (doc/features/20-context-insights.md sections 3.3, 5.4 and 5.8). It reads
// earlier analysis rows but never writes them: a parent that arrives late is
// joined by fingerprint at query time.

const (
	// Session ids carry this many hex digits of their fingerprint.
	sessionIDHexDigits = 24
	agentSessionPrefix = "agt_"
	keySessionPrefix   = "ses_"

	// inferredPrevCandidates bounds the prefix comparison for explicit and
	// inferred sessions, which may interleave parallel conversations.
	inferredPrevCandidates = 8

	// Compaction: the context shrank by at least 30% from at least 8k tokens.
	compactionMinPrevEstimate = 8000
	compactionKeepPercent     = 70

	// Content matching only looks this far back for the parent's spawn call.
	contentMatchWindowNS = int64(24 * 60 * 60 * 1e9)
	// A content link is inferred; a match on a prefix-stripped opener is less
	// certain than one on the opener as sent.
	contentLinkConfidence         = 70
	contentLinkStrippedConfidence = 60
)

// LinkStore is the narrow read surface of the linker, implemented by
// *storage.Store.
type LinkStore interface {
	LatestAgentRootFPR(ctx context.Context, nodeFPR, apiKeyFPR []byte, excludeAuditID string) ([]byte, error)
	HasEarlierAnalysisStep(ctx context.Context, sessionID string, apiKeyFPR []byte, startedAtNS int64, auditID string) (bool, error)
	ListAnalysisPrevCandidates(ctx context.Context, sessionID string, apiKeyFPR []byte, startedAtNS int64, auditID string, limit int) ([]storage.AnalysisLinkCandidate, error)
	MatchSpawnHints(ctx context.Context, hintFPRs [][]byte, apiKeyFPR []byte, fromNS, toNS int64, excludeAuditID string) ([]storage.SpawnHintMatch, error)
}

// DetailCodec seals a Detail for storage and opens earlier rows' details.
// Open receives the stored row's analysis_version because it is part of the
// AAD.
type DetailCodec interface {
	SealDetail(auditID string, detail Detail) ([]byte, error)
	OpenDetail(auditID string, version int, sealed []byte) (Detail, error)
}

// Linker turns an Analysis and AgentIdentity into the stored row.
type Linker struct {
	store LinkStore
	fp    Fingerprinter
	codec DetailCodec
	vocab *Vocabulary
	cache LinkCache
}

// NewLinker validates its collaborators. A nil vocab means the built-in one.
func NewLinker(store LinkStore, fp Fingerprinter, codec DetailCodec, vocab *Vocabulary) (*Linker, error) {
	if store == nil || fp == nil || codec == nil {
		return nil, errors.New("insights: linker needs a store, fingerprinter and detail codec")
	}
	if vocab == nil {
		vocab = defaultVocabulary()
	}
	return &Linker{store: store, fp: fp, codec: codec, vocab: vocab}, nil
}

// SetCache installs an optional zero-plaintext in-memory LinkCache.
func (linker *Linker) SetCache(cache LinkCache) {
	if linker != nil {
		linker.cache = cache
	}
}

// LinkInput is everything the linker needs about one audit.
type LinkInput struct {
	Meta         storage.AnalysisAuditMeta
	Protocol     string
	Analysis     Analysis
	Identity     AgentIdentity
	SpawnPrompts []string      // SpawnPrompts of this response
	OpeningHints []OpeningHint // OpeningUserHints of this request
	AnalyzedAtNS int64
}

// Link resolves the session, previous step, events and agent tree position of
// one audit and returns the row to save, with Detail sealed.
//
// Rules, in order:
//
//  1. Node, parent and root tags come from the identity's raw ids
//     (AgentFPR over client ‖ 0x00 ‖ id).
//  2. analysis_session_id: a client node id gives "agt_"+24 hex of the node
//     tag (link agent); else the OpenAI turn conversation (link
//     conversation); else HMAC(insights/session, api_key_fpr ‖ SessionKeyFPR)
//     gives "ses_"+24 hex (link explicit or inferred); else none.
//  3. A row without a client node but with a session gets the synthetic node
//     SyntheticAgentFPR(analysis_session_id), so every agent is addressable
//     by agent_node_fpr.
//  4. prev_audit_id is the latest earlier main/subagent step of the session
//     made with the same api key (a session id can be shared by keys; an audit
//     without a key has no predecessor and inherits nothing); explicit and inferred sessions pick, among the last eight, the one with
//     the longest common item prefix.
//  5. A synthetic node without its own parent inherits a content link from
//     its previous step; otherwise the first step of such a session may be
//     content matched to a unique parent spawn call.
//  6. agent_root_fpr: the explicit root header; else the parent's stored root;
//     else the parent tag; else the node tag.
type linkCacheOutcome struct {
	step            *CachedStep
	shouldWarm      bool
	warmSteps       []CachedStep
	warmHasOlder    bool
	usedDetailCache bool
}

func (linker *Linker) Link(ctx context.Context, in LinkInput) (storage.AnalysisRow, error) {
	row, _, err := linker.linkWithCacheOutcome(ctx, in)
	return row, err
}

// LinkWithCacheStep is Link plus a zero-plaintext CachedStep that callers may
// pass to LinkCache.RecordSessionStep only after SaveAnalysis commits.
func (linker *Linker) LinkWithCacheStep(ctx context.Context, in LinkInput) (storage.AnalysisRow, *CachedStep, error) {
	row, outcome, err := linker.linkWithCacheOutcome(ctx, in)
	return row, outcome.step, err
}

func (linker *Linker) linkWithCacheOutcome(ctx context.Context, in LinkInput) (storage.AnalysisRow, linkCacheOutcome, error) {
	if linker == nil {
		return storage.AnalysisRow{}, linkCacheOutcome{}, errors.New("insights: nil linker")
	}
	analysis, identity, meta := in.Analysis, in.Identity, in.Meta
	if meta.AuditID == "" {
		return storage.AnalysisRow{}, linkCacheOutcome{}, errors.New("insights: link input without audit id")
	}
	client := firstNonEmpty(identity.Client, ClientUnknown)
	identity.Client = client

	var nodeFPR, parentFPR, explicitRoot []byte
	if identity.NodeID != "" {
		nodeFPR = AgentFPR(linker.fp, client, identity.NodeID)
	}
	if identity.ParentID != "" {
		parentFPR = AgentFPR(linker.fp, client, identity.ParentID)
	}
	if identity.RootID != "" {
		explicitRoot = AgentFPR(linker.fp, client, identity.RootID)
	}

	var sessionID, sessionLink string
	switch {
	case nodeFPR != nil:
		sessionID, sessionLink = agentSessionPrefix+hex.EncodeToString(nodeFPR)[:sessionIDHexDigits], SessionLinkAgent
	// A turn conversation is the session only for OpenAI. The conversation of
	// another protocol groups stored turns and may be inferred from repeated
	// content across callers, so those audits keep the rules below.
	case strings.EqualFold(in.Protocol, "openai") && meta.ConversationID != nil && *meta.ConversationID != "":
		sessionID, sessionLink = *meta.ConversationID, SessionLinkConversation
	case len(analysis.SessionKeyFPR) != 0:
		key := append(append([]byte(nil), meta.APIKeyFPR...), analysis.SessionKeyFPR...)
		tag := linker.fp.Fingerprint(DomainSession, key)
		sessionID, sessionLink = keySessionPrefix+hex.EncodeToString(tag)[:sessionIDHexDigits], analysis.SessionKeySource
	}
	if nodeFPR == nil && sessionID != "" {
		nodeFPR = SyntheticAgentFPR(linker.fp, sessionID)
	}

	// An audit without an api key fingerprint (historical, or sent without a
	// credential) is not one identity with the other such audits: NULL keys are
	// never compared as equal. It gets no predecessor and inherits no root,
	// parent or link from other audits, because developer scope can still reach
	// it by token id and would otherwise show another caller's diff or tree.
	// Content matching already requires a key.
	keyed := len(meta.APIKeyFPR) != 0

	first := true
	var prev *storage.AnalysisLinkCandidate
	var prevDetail *Detail
	var prevCached *CachedStep
	var outcome linkCacheOutcome
	if sessionID != "" && keyed {
		if chosen, hit := linker.choosePrevFromCache(sessionID, sessionLink, meta, analysis.Detail.ItemFPRs); hit {
			if chosen != nil {
				first = false
				cand := chosen.Candidate
				prev = &cand
				prevCached = chosen
			}
		} else {
			earlier, err := linker.store.HasEarlierAnalysisStep(ctx, sessionID, meta.APIKeyFPR, meta.StartedAtNS, meta.AuditID)
			if err != nil {
				return storage.AnalysisRow{}, linkCacheOutcome{}, err
			}
			first = !earlier
			if earlier {
				var warmSteps []CachedStep
				var warmComplete bool
				var warmHasOlder bool
				prev, prevDetail, warmSteps, warmComplete, warmHasOlder, err = linker.choosePrevWithWarm(ctx, sessionID, sessionLink, meta, analysis.Detail.ItemFPRs)
				if err != nil {
					return storage.AnalysisRow{}, linkCacheOutcome{}, err
				}
				if warmComplete {
					outcome.shouldWarm = true
					outcome.warmSteps = warmSteps
					outcome.warmHasOlder = warmHasOlder
				}
			} else {
				outcome.shouldWarm = true
			}
		}
	}

	row := storage.AnalysisRow{
		AuditID:         meta.AuditID,
		AnalysisVersion: analysis.Version,
		AnalyzedAtNS:    in.AnalyzedAtNS,
		Protocol:        in.Protocol,
		Model:           optionalText(analysis.Model),
		StartedAtNS:     meta.StartedAtNS,
		UncachedInput:   analysis.Usage.UncachedInput,
		CacheRead:       analysis.Usage.CacheRead,
		CacheWrite:      analysis.Usage.CacheWrite,
		Output:          analysis.Usage.Output,
		Reasoning:       analysis.Usage.Reasoning,
		MaxOutputTokens: analysis.MaxOutputTokens,
		EstSystem:       analysis.Estimate.System,
		EstTools:        analysis.Estimate.Tools,
		EstUser:         analysis.Estimate.User,
		EstInjected:     analysis.Estimate.Injected,
		EstAssistant:    analysis.Estimate.Assistant,
		EstReasoning:    analysis.Estimate.Reasoning,
		EstToolResult:   analysis.Estimate.ToolResult,
		EstMedia:        analysis.Estimate.Media,
		Items:           analysis.Counts.Items,
		ToolDefs:        analysis.Counts.ToolDefs,
		ToolResults:     analysis.Counts.ToolResults,
		Media:           analysis.Counts.Media,
		StopReason:      optionalText(analysis.StopReason),
		RespKinds:       analysis.ResponseKinds,
		RespToolCalls:   analysis.ResponseToolCalls,
		TurnStart:       analysis.TurnStart,
		SystemFPR:       analysis.SystemFPR,
		ToolsFPR:        analysis.ToolsFPR,
		FirstEventNS:    analysis.FirstEventNS,
		GenerationNS:    analysis.GenerationNS,
	}
	if row.AnalysisVersion == 0 {
		row.AnalysisVersion = AnalysisVersion
	}
	if counts, err := toolKindCountsJSON(analysis.ToolKindCounts); err == nil {
		row.ToolKindCounts = counts
	}
	if sessionID != "" {
		row.AnalysisSessionID, row.SessionLink = optionalText(sessionID), optionalText(sessionLink)
	}
	if prev != nil {
		row.PrevAuditID = optionalText(prev.AuditID)
		if prevCached != nil {
			row.EventFlags, row.AppendedItems, row.RemovedItems = diffEventsCached(analysis, prev, prevCached.ItemFPRs, prevCached.ItemMeta)
		} else {
			row.EventFlags, row.AppendedItems, row.RemovedItems = diffEvents(analysis, prev, prevDetail)
		}
		if auxiliaryRole(identity.Role) {
			// Compaction, title and review requests rebuild their context on
			// purpose; their diffs are not events of the main conversation.
			row.EventFlags = 0
		}
	}

	// Content links: inherit from the previous step of the same session, or
	// match the first step against a parent's spawn call. Steps of a session
	// share one node, so a link found on the first step holds for the rest.
	var contentRoot []byte
	contentLinked := false
	if identity.ParentID == "" && prev != nil && prev.AgentLinkSource != nil &&
		*prev.AgentLinkSource == LinkContent && len(prev.AgentParentFPR) != 0 {
		parentFPR, contentRoot, contentLinked = prev.AgentParentFPR, prev.AgentRootFPR, true
		identity.LinkSource = LinkContent
		identity.Confidence = contentLinkConfidence
		if prev.AgentLinkConfidence != nil {
			identity.Confidence = *prev.AgentLinkConfidence
		}
	} else if identity.ParentID == "" && first && !auxiliaryRole(identity.Role) && linker.contentMatchApplies(identity) {
		match, confidence, err := linker.matchParent(ctx, meta, in.OpeningHints)
		if err != nil {
			return storage.AnalysisRow{}, linkCacheOutcome{}, err
		}
		if match != nil {
			parentFPR = match.AgentNodeFPR
			if len(parentFPR) == 0 && match.AnalysisSessionID != nil {
				parentFPR = SyntheticAgentFPR(linker.fp, *match.AnalysisSessionID)
			}
			if len(parentFPR) != 0 && !bytes.Equal(parentFPR, nodeFPR) {
				contentRoot, contentLinked = match.AgentRootFPR, true
				identity.LinkSource, identity.Confidence = LinkContent, confidence
			} else {
				parentFPR = nil
			}
		}
	}
	if contentLinked && identity.Role == RoleMain {
		identity.Role = RoleSubagent
	}

	rootFPR := explicitRoot
	switch {
	case rootFPR != nil:
	case contentLinked:
		rootFPR = contentRoot
		if len(rootFPR) == 0 {
			rootFPR = parentFPR
		}
	case parentFPR != nil:
		rootFPR = parentFPR
		if keyed {
			if cachedRoot, ok := linker.cachedAgentRoot(meta.APIKeyFPR, parentFPR); ok {
				rootFPR = cachedRoot
			} else {
				stored, err := linker.store.LatestAgentRootFPR(ctx, parentFPR, meta.APIKeyFPR, meta.AuditID)
				if err != nil {
					return storage.AnalysisRow{}, linkCacheOutcome{}, err
				}
				if len(stored) != 0 {
					rootFPR = stored
				}
			}
		}
	default:
		rootFPR = nodeFPR
	}

	row.AgentClient = optionalText(client)
	row.AgentRole = optionalText(firstNonEmpty(identity.Role, RoleMain))
	row.AgentNodeFPR, row.AgentParentFPR, row.AgentRootFPR = nodeFPR, parentFPR, rootFPR
	row.AgentLinkSource = optionalText(identity.LinkSource)
	if identity.LinkSource != "" {
		confidence := identity.Confidence
		row.AgentLinkConfidence = &confidence
	}
	for _, prompt := range in.SpawnPrompts {
		row.SpawnHints = append(row.SpawnHints, HintFPR(linker.fp, prompt))
	}

	detail := analysis.Detail
	detail.Agent = identity
	var chain PrevDetailChain
	if codec, ok := linker.codec.(CipherDetailCodec); ok {
		var prevChain *PrevDetailChain
		if prevCached != nil && len(prevCached.Chain.Root) == storage.AnalysisFingerprintSize {
			prevChain = &prevCached.Chain
			outcome.usedDetailCache = true
		}
		var knownFn func([]byte) bool
		if linker.cache != nil {
			knownFn = func(h []byte) bool {
				if linker.cache.HasDetailObject(h) {
					outcome.usedDetailCache = true
					return true
				}
				return false
			}
		}
		var err error
		row.DetailEnc, row.DetailRoot, row.DetailObjects, chain, err = codec.SealDetailRowWithPrev(ctx, meta.AuditID, detail, prevChain, knownFn)
		if err != nil {
			return storage.AnalysisRow{}, linkCacheOutcome{}, err
		}
	} else {
		sealed, err := linker.codec.SealDetail(meta.AuditID, detail)
		if err != nil {
			return storage.AnalysisRow{}, linkCacheOutcome{}, err
		}
		row.DetailEnc = sealed
	}

	if sessionID != "" && keyed && !auxiliaryRole(identity.Role) {
		outcome.step = &CachedStep{
			Candidate: storage.AnalysisLinkCandidate{
				AuditID:             meta.AuditID,
				AnalysisVersion:     row.AnalysisVersion,
				StartedAtNS:         meta.StartedAtNS,
				Model:               row.Model,
				SystemFPR:           row.SystemFPR,
				ToolsFPR:            row.ToolsFPR,
				EstimateTotal:       analysis.Estimate.Sum(),
				AgentParentFPR:      row.AgentParentFPR,
				AgentRootFPR:        row.AgentRootFPR,
				AgentLinkSource:     row.AgentLinkSource,
				AgentLinkConfidence: row.AgentLinkConfidence,
			},
			ItemFPRs: analysis.Detail.ItemFPRs,
			ItemMeta: buildCachedItemMeta(analysis.Detail.Items),
			Chain:    chain,
		}
	}
	return row, outcome, nil
}

func (linker *Linker) choosePrevFromCache(sessionID, sessionLink string, meta storage.AnalysisAuditMeta, itemFPRs []string) (*CachedStep, bool) {
	if linker.cache == nil {
		return nil, false
	}
	steps, hasOlderInDB, warmed := linker.cache.GetSessionSteps(meta.APIKeyFPR, sessionID)
	if !warmed {
		return nil, false
	}
	// Filter to strictly earlier steps, keeping newest-first order.
	var earlier []CachedStep
	for _, s := range steps {
		if stepEarlierThanAudit(s.Candidate, meta.StartedAtNS, meta.AuditID) {
			earlier = append(earlier, s)
		}
	}
	required := 1
	if sessionLink == SessionLinkExplicit || sessionLink == SessionLinkInferred {
		required = inferredPrevCandidates
	}
	// If older steps may exist in DB beyond the cached window and this audit
	// sees fewer than required earlier steps in cache (e.g. out-of-order
	// arrival), fall back to DB so no persisted candidate is missed.
	if hasOlderInDB && len(earlier) < required {
		return nil, false
	}
	if len(earlier) == 0 {
		return nil, true
	}
	if sessionLink != SessionLinkExplicit && sessionLink != SessionLinkInferred {
		chosen := earlier[0]
		return &chosen, true
	}
	best, bestPrefix := 0, -1
	for i := range earlier {
		if prefix := commonPrefix(itemFPRs, earlier[i].ItemFPRs); prefix > bestPrefix {
			best, bestPrefix = i, prefix
		}
	}
	chosen := earlier[best]
	return &chosen, true
}

func (linker *Linker) cachedAgentRoot(apiKeyFPR, nodeFPR []byte) ([]byte, bool) {
	if linker.cache == nil {
		return nil, false
	}
	return linker.cache.GetAgentRootFPR(apiKeyFPR, nodeFPR)
}

// choosePrevWithWarm picks the previous step from storage, opens its detail
// once, and returns zero-plaintext CachedSteps for all opened persisted
// candidates so the caller can warm LinkCache after SaveAnalysis commits.
func (linker *Linker) choosePrevWithWarm(ctx context.Context, sessionID, sessionLink string, meta storage.AnalysisAuditMeta, itemFPRs []string) (*storage.AnalysisLinkCandidate, *Detail, []CachedStep, bool, bool, error) {
	limit := 1
	if sessionLink == SessionLinkExplicit || sessionLink == SessionLinkInferred {
		limit = inferredPrevCandidates
	}
	candidates, err := linker.store.ListAnalysisPrevCandidates(ctx, sessionID, meta.APIKeyFPR, meta.StartedAtNS, meta.AuditID, limit)
	if err != nil || len(candidates) == 0 {
		return nil, nil, nil, err == nil, false, err
	}
	hasOlder := len(candidates) >= limit
	if limit == 1 {
		chosen := candidates[0]
		if detail, err := linker.openDetail(ctx, chosen.AuditID, chosen.AnalysisVersion, chosen.DetailEnc); err == nil {
			warm := []CachedStep{{
				Candidate: chosen,
				ItemFPRs:  detail.ItemFPRs,
				ItemMeta:  buildCachedItemMeta(detail.Items),
			}}
			return &chosen, &detail, warm, true, hasOlder, nil
		}
		return &chosen, nil, nil, false, hasOlder, nil
	}
	// Candidates arrive newest first, so a strict improvement is required to
	// prefer an older one.
	best, bestPrefix := -1, -1
	var bestDetail *Detail
	warm := make([]CachedStep, 0, len(candidates))
	allOpened := true
	for index := range candidates {
		detail, err := linker.openDetail(ctx, candidates[index].AuditID, candidates[index].AnalysisVersion, candidates[index].DetailEnc)
		if err != nil {
			allOpened = false
			continue
		}
		warm = append(warm, CachedStep{
			Candidate: candidates[index],
			ItemFPRs:  detail.ItemFPRs,
			ItemMeta:  buildCachedItemMeta(detail.Items),
		})
		if prefix := commonPrefix(itemFPRs, detail.ItemFPRs); prefix > bestPrefix {
			best, bestPrefix, bestDetail = index, prefix, &detail
		}
	}
	if best < 0 {
		return &candidates[0], nil, nil, false, hasOlder, nil
	}
	return &candidates[best], bestDetail, warm, allOpened, hasOlder, nil
}

// diffEvents compares this step with its previous step (doc section 5.4).
func diffEvents(analysis Analysis, prev *storage.AnalysisLinkCandidate, prevDetail *Detail) (int, *int, *int) {
	if prevDetail == nil {
		return diffEventsCached(analysis, prev, nil, nil)
	}
	return diffEventsCached(analysis, prev, prevDetail.ItemFPRs, buildCachedItemMeta(prevDetail.Items))
}

func diffEventsCached(analysis Analysis, prev *storage.AnalysisLinkCandidate, prevItemFPRs []string, prevItemMeta []CachedItemMeta) (int, *int, *int) {
	flags := 0
	if prev.Model != nil && *prev.Model != "" && analysis.Model != "" && *prev.Model != analysis.Model {
		flags |= EventModelSwitch
	}
	// A nil fingerprint means the prompt or tool set is absent, so adding or
	// removing one is a change too.
	if !bytes.Equal(prev.SystemFPR, analysis.SystemFPR) {
		flags |= EventSystemChanged
	}
	if !bytes.Equal(prev.ToolsFPR, analysis.ToolsFPR) {
		flags |= EventToolsChanged
	}
	if prevItemFPRs == nil && prevItemMeta == nil {
		return flags, nil, nil
	}
	current := analysis.Detail
	prefix := commonPrefix(current.ItemFPRs, prevItemFPRs)
	appended := len(current.ItemFPRs) - prefix
	removed := len(prevItemFPRs) - prefix

	estimate := analysis.Estimate.Sum()
	compaction := removed > 0 && prev.EstimateTotal >= compactionMinPrevEstimate &&
		estimate*100 <= prev.EstimateTotal*compactionKeepPercent
	if compaction {
		flags |= EventCompaction
	} else if removed > 0 {
		// Items, unlike ItemFPRs, may be capped; only compare indexes both
		// sides still describe.
		for index := prefix; index < len(prevItemFPRs); index++ {
			if index >= len(prevItemMeta) || index >= len(current.Items) {
				break
			}
			if prevItemMeta[index].Category == CategoryToolResult && current.Items[index].Tokens < prevItemMeta[index].Tokens {
				flags |= EventPrune
				break
			}
		}
	}
	for index := prefix; index < len(current.ItemFPRs) && index < len(current.Items); index++ {
		if current.Items[index].Category == CategoryInjected {
			flags |= EventInjected
			break
		}
	}
	return flags, &appended, &removed
}

func commonPrefix(left, right []string) int {
	count := 0
	for count < len(left) && count < len(right) && left[count] == right[count] {
		count++
	}
	return count
}

// contentMatchApplies reports whether content matching may look for the
// parent of a request that carried no parent id. It judges what this request
// showed, not what its client could have sent: an unknown client or a request
// without a node id cannot name a parent; a subagent that sent no parent id
// (older Codex sends thread-id and collab_spawn but no parent header) is a
// child whose parent is missing; a client without any parent mechanism has
// nothing else to go by. A main-role request of a known client with a node id
// is a root and is never content matched.
func (linker *Linker) contentMatchApplies(identity AgentIdentity) bool {
	if identity.Client == ClientUnknown || identity.NodeID == "" || identity.Role == RoleSubagent {
		return true
	}
	rule, ok := linker.vocab.Clients[identity.Client]
	if !ok {
		return true
	}
	return len(rule.ParentHeaders) == 0 && len(rule.ParentBodyPaths) == 0 && rule.ParentFallback != "root"
}

// matchParent looks up spawn hints of the same api key within the window
// before this request. Only exactly one distinct parent audit links.
func (linker *Linker) matchParent(ctx context.Context, meta storage.AnalysisAuditMeta, hints []OpeningHint) (*storage.SpawnHintMatch, int, error) {
	if len(meta.APIKeyFPR) == 0 || len(hints) == 0 {
		return nil, 0, nil
	}
	stripped := map[string]bool{}
	fprs := make([][]byte, 0, len(hints))
	for _, hint := range hints {
		if hint.Text == "" {
			continue
		}
		tag := HintFPR(linker.fp, hint.Text)
		key := string(tag)
		if previous, seen := stripped[key]; seen {
			// The same text as sent and as stripped counts as sent.
			stripped[key] = previous && hint.Stripped
			continue
		}
		stripped[key] = hint.Stripped
		fprs = append(fprs, tag)
	}
	if len(fprs) == 0 {
		return nil, 0, nil
	}
	matches, err := linker.store.MatchSpawnHints(ctx, fprs, meta.APIKeyFPR, meta.StartedAtNS-contentMatchWindowNS, meta.StartedAtNS, meta.AuditID)
	if err != nil || len(matches) == 0 {
		return nil, 0, err
	}
	var chosen *storage.SpawnHintMatch
	viaOriginal := false
	for index := range matches {
		match := &matches[index]
		if chosen != nil && chosen.AuditID != match.AuditID {
			return nil, 0, nil
		}
		chosen = match
		if !stripped[string(match.HintFPR)] {
			viaOriginal = true
		}
	}
	if viaOriginal {
		return chosen, contentLinkConfidence, nil
	}
	return chosen, contentLinkStrippedConfidence, nil
}

func toolKindCountsJSON(counts map[string]int) (string, error) {
	if len(counts) == 0 {
		return "{}", nil
	}
	encoded, err := json.Marshal(counts)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func optionalText(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (linker *Linker) openDetail(ctx context.Context, auditID string, version int, sealed []byte) (Detail, error) {
	if codec, ok := linker.codec.(CipherDetailCodec); ok {
		return codec.OpenDetailContext(ctx, auditID, version, sealed)
	}
	return linker.codec.OpenDetail(auditID, version, sealed)
}
