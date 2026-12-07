package insights

import (
	"bytes"
	"slices"
	"sync"

	"llmapi-logger/internal/storage"
)

// CachedItemMeta holds only non-plaintext item attributes needed by diffEvents
// (EventPrune / EventInjected detection). No message text, summary, or label is
// stored.
type CachedItemMeta struct {
	Category string
	Tokens   int64
}

// CachedStep is a zero-plaintext snapshot of one persisted audit_analysis row
// for in-memory session linking and AID2 continuation chaining.
type CachedStep struct {
	Candidate storage.AnalysisLinkCandidate
	ItemFPRs  []string
	ItemMeta  []CachedItemMeta
	Chain     PrevDetailChain
}

// LinkCache is an optional in-memory zero-plaintext cache hook for Linker and
// Runner that eliminates hot-path database lookups for:
//   - recent session predecessors (HasEarlierAnalysisStep + ListAnalysisPrevCandidates + OpenDetailContext)
//   - latest agent root fingerprints (LatestAgentRootFPR)
//   - recently persisted detail object hashes (ExistingAnalysisDetailObjects)
type LinkCache interface {
	GetSessionSteps(apiKeyFPR []byte, sessionID string) (steps []CachedStep, hasOlderInDB bool, warmed bool)
	WarmSessionSteps(apiKeyFPR []byte, sessionID string, steps []CachedStep, hasOlderInDB bool)
	RecordSessionStep(apiKeyFPR []byte, sessionID string, step CachedStep)
	GetAgentRootFPR(apiKeyFPR, nodeFPR []byte) ([]byte, bool)
	RecordAgentRootFPR(apiKeyFPR, nodeFPR, rootFPR []byte)
	HasDetailObject(hash []byte) bool
	RecordDetailObjects(hashes [][]byte)
	InvalidateAll()
}

type cachedSession struct {
	steps        []CachedStep
	warmed       bool
	hasOlderInDB bool
}

// MemoryLinkCache is a concurrency-safe, bounded, zero-plaintext LinkCache
// implementation suitable for live single-node ingestion.
type MemoryLinkCache struct {
	mu          sync.RWMutex
	maxSessions int
	maxAgents   int
	maxObjects  int

	sessions     map[string]cachedSession
	sessionOrder []string

	agentRoots map[string][]byte
	agentOrder []string

	objects     map[string]struct{}
	objectOrder []string
}

// NewMemoryLinkCache creates a bounded zero-plaintext LinkCache. Non-positive
// limits fall back to defaults (4096 sessions, 8192 agent roots, 65536 objects).
func NewMemoryLinkCache(maxSessions, maxAgents, maxObjects int) *MemoryLinkCache {
	if maxSessions <= 0 {
		maxSessions = 4096
	}
	if maxAgents <= 0 {
		maxAgents = 8192
	}
	if maxObjects <= 0 {
		maxObjects = 65536
	}
	return &MemoryLinkCache{
		maxSessions: maxSessions,
		maxAgents:   maxAgents,
		maxObjects:  maxObjects,
		sessions:    make(map[string]cachedSession, min(maxSessions, 256)),
		agentRoots:  make(map[string][]byte, min(maxAgents, 256)),
		objects:     make(map[string]struct{}, min(maxObjects, 1024)),
	}
}

func sessionCacheKey(apiKeyFPR []byte, sessionID string) string {
	key := make([]byte, len(apiKeyFPR)+1+len(sessionID))
	copy(key, apiKeyFPR)
	key[len(apiKeyFPR)] = 0
	copy(key[len(apiKeyFPR)+1:], sessionID)
	return string(key)
}

func agentCacheKey(apiKeyFPR, nodeFPR []byte) string {
	key := make([]byte, len(apiKeyFPR)+1+len(nodeFPR))
	copy(key, apiKeyFPR)
	key[len(apiKeyFPR)] = 0
	copy(key[len(apiKeyFPR)+1:], nodeFPR)
	return string(key)
}

func (c *MemoryLinkCache) GetSessionSteps(apiKeyFPR []byte, sessionID string) ([]CachedStep, bool, bool) {
	if c == nil || len(apiKeyFPR) == 0 || sessionID == "" {
		return nil, false, false
	}
	k := sessionCacheKey(apiKeyFPR, sessionID)
	c.mu.RLock()
	entry, ok := c.sessions[k]
	if !ok || !entry.warmed {
		c.mu.RUnlock()
		return nil, false, false
	}
	out := make([]CachedStep, len(entry.steps))
	copy(out, entry.steps)
	hasOlder := entry.hasOlderInDB
	c.mu.RUnlock()
	return out, hasOlder, true
}

func (c *MemoryLinkCache) WarmSessionSteps(apiKeyFPR []byte, sessionID string, steps []CachedStep, hasOlderInDB bool) {
	if c == nil || len(apiKeyFPR) == 0 || sessionID == "" {
		return
	}
	cloned := make([]CachedStep, 0, len(steps))
	for _, s := range steps {
		if s.Candidate.AuditID != "" {
			cloned = append(cloned, cloneCachedStep(s))
		}
	}
	k := sessionCacheKey(apiKeyFPR, sessionID)

	c.mu.Lock()
	defer c.mu.Unlock()

	entry, exists := c.sessions[k]
	if !exists {
		if len(c.sessions) >= c.maxSessions && len(c.sessionOrder) > 0 {
			evict := c.sessionOrder[0]
			c.sessionOrder = c.sessionOrder[1:]
			delete(c.sessions, evict)
		}
		c.sessionOrder = append(c.sessionOrder, k)
	}
	merged, truncated := mergeCachedSteps(entry.steps, cloned)
	entry.steps = merged
	entry.warmed = true
	entry.hasOlderInDB = entry.hasOlderInDB || hasOlderInDB || truncated
	c.sessions[k] = entry
}

func (c *MemoryLinkCache) RecordSessionStep(apiKeyFPR []byte, sessionID string, step CachedStep) {
	if c == nil || len(apiKeyFPR) == 0 || sessionID == "" || step.Candidate.AuditID == "" {
		return
	}
	cloned := cloneCachedStep(step)
	k := sessionCacheKey(apiKeyFPR, sessionID)

	c.mu.Lock()
	defer c.mu.Unlock()

	entry, exists := c.sessions[k]
	if !exists {
		if len(c.sessions) >= c.maxSessions && len(c.sessionOrder) > 0 {
			evict := c.sessionOrder[0]
			c.sessionOrder = c.sessionOrder[1:]
			delete(c.sessions, evict)
		}
		c.sessionOrder = append(c.sessionOrder, k)
	}
	merged, truncated := mergeCachedSteps(entry.steps, []CachedStep{cloned})
	entry.steps = merged
	entry.hasOlderInDB = entry.hasOlderInDB || truncated
	c.sessions[k] = entry
}

// mergeCachedSteps combines existing and incoming steps in newest-first order,
// deduplicating by AuditID (preferring a step with a populated PrevDetailChain
// if one side lacks it), and caps the slice at inferredPrevCandidates. It
// reports whether any older step was dropped due to the cap.
func mergeCachedSteps(existing, incoming []CachedStep) ([]CachedStep, bool) {
	byID := make(map[string]CachedStep, len(existing)+len(incoming))
	for _, s := range existing {
		if s.Candidate.AuditID != "" {
			byID[s.Candidate.AuditID] = s
		}
	}
	for _, s := range incoming {
		if s.Candidate.AuditID == "" {
			continue
		}
		if prev, ok := byID[s.Candidate.AuditID]; ok && len(s.Chain.Root) == 0 && len(prev.Chain.Root) > 0 {
			s.Chain = prev.Chain
		}
		byID[s.Candidate.AuditID] = s
	}
	all := make([]CachedStep, 0, len(byID))
	for _, s := range byID {
		all = append(all, s)
	}
	slices.SortFunc(all, func(a, b CachedStep) int {
		if stepNewerThan(a.Candidate, b.Candidate) {
			return -1
		}
		if stepNewerThan(b.Candidate, a.Candidate) {
			return 1
		}
		return 0
	})
	if len(all) > inferredPrevCandidates {
		return all[:inferredPrevCandidates], true
	}
	return all, false
}

// InvalidateAll drops all cached session steps, agent roots, and detail object
// hashes. Call this whenever retention or cold-archive deletion may have pruned
// audit_analysis or analysis_detail_objects rows.
func (c *MemoryLinkCache) InvalidateAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.sessions)
	c.sessionOrder = nil
	clear(c.agentRoots)
	c.agentOrder = nil
	clear(c.objects)
	c.objectOrder = nil
}

func (c *MemoryLinkCache) GetAgentRootFPR(apiKeyFPR, nodeFPR []byte) ([]byte, bool) {
	if c == nil || len(apiKeyFPR) == 0 || len(nodeFPR) == 0 {
		return nil, false
	}
	k := agentCacheKey(apiKeyFPR, nodeFPR)
	c.mu.RLock()
	root, ok := c.agentRoots[k]
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}
	out := bytes.Clone(root)
	c.mu.RUnlock()
	return out, true
}

func (c *MemoryLinkCache) RecordAgentRootFPR(apiKeyFPR, nodeFPR, rootFPR []byte) {
	if c == nil || len(apiKeyFPR) == 0 || len(nodeFPR) == 0 || len(rootFPR) == 0 {
		return
	}
	k := agentCacheKey(apiKeyFPR, nodeFPR)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.agentRoots[k]; !exists {
		if len(c.agentRoots) >= c.maxAgents && len(c.agentOrder) > 0 {
			evict := c.agentOrder[0]
			c.agentOrder = c.agentOrder[1:]
			delete(c.agentRoots, evict)
		}
		c.agentOrder = append(c.agentOrder, k)
	}
	c.agentRoots[k] = bytes.Clone(rootFPR)
}

func (c *MemoryLinkCache) HasDetailObject(hash []byte) bool {
	if c == nil || len(hash) == 0 {
		return false
	}
	c.mu.RLock()
	_, ok := c.objects[string(hash)]
	c.mu.RUnlock()
	return ok
}

func (c *MemoryLinkCache) RecordDetailObjects(hashes [][]byte) {
	if c == nil || len(hashes) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range hashes {
		if len(h) == 0 {
			continue
		}
		k := string(h)
		if _, exists := c.objects[k]; exists {
			continue
		}
		if len(c.objects) >= c.maxObjects && len(c.objectOrder) > 0 {
			evict := c.objectOrder[0]
			c.objectOrder = c.objectOrder[1:]
			delete(c.objects, evict)
		}
		c.objectOrder = append(c.objectOrder, k)
		c.objects[k] = struct{}{}
	}
}

func stepNewerThan(a, b storage.AnalysisLinkCandidate) bool {
	if a.StartedAtNS != b.StartedAtNS {
		return a.StartedAtNS > b.StartedAtNS
	}
	return a.AuditID > b.AuditID
}

func stepEarlierThanAudit(cand storage.AnalysisLinkCandidate, startedAtNS int64, auditID string) bool {
	if cand.StartedAtNS != startedAtNS {
		return cand.StartedAtNS < startedAtNS
	}
	return cand.AuditID < auditID
}

func cloneCachedStep(step CachedStep) CachedStep {
	cand := step.Candidate
	cand.Model = cloneOptString(cand.Model)
	cand.SystemFPR = bytes.Clone(cand.SystemFPR)
	cand.ToolsFPR = bytes.Clone(cand.ToolsFPR)
	cand.AgentParentFPR = bytes.Clone(cand.AgentParentFPR)
	cand.AgentRootFPR = bytes.Clone(cand.AgentRootFPR)
	cand.AgentLinkSource = cloneOptString(cand.AgentLinkSource)
	if cand.AgentLinkConfidence != nil {
		v := *cand.AgentLinkConfidence
		cand.AgentLinkConfidence = &v
	}
	cand.DetailEnc = nil // never retain encrypted detail blobs in memory cache
	return CachedStep{
		Candidate: cand,
		ItemFPRs:  slices.Clone(step.ItemFPRs),
		ItemMeta:  slices.Clone(step.ItemMeta),
		Chain: PrevDetailChain{
			Root:          bytes.Clone(step.Chain.Root),
			NodeCount:     step.Chain.NodeCount,
			ToolsNodeHash: bytes.Clone(step.Chain.ToolsNodeHash),
			ItemCount:     step.Chain.ItemCount,
			FPRCount:      step.Chain.FPRCount,
			ItemFPRs:      slices.Clone(step.Chain.ItemFPRs),
			ItemsDigest:   bytes.Clone(step.Chain.ItemsDigest),
		},
	}
}

func cloneOptString(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func buildCachedItemMeta(items []Item) []CachedItemMeta {
	if len(items) == 0 {
		return nil
	}
	out := make([]CachedItemMeta, len(items))
	for i, it := range items {
		out[i] = CachedItemMeta{Category: it.Category, Tokens: it.Tokens}
	}
	return out
}
