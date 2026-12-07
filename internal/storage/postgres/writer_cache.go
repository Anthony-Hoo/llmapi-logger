package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sync"

	"llmapi-logger/internal/auditmodel"
)

const (
	defaultContentMetaCacheMax     = 256_000
	defaultBinaryMetaCacheMax      = 32_000
	defaultTurnParentCacheMax      = 10_000
	defaultTurnParentCacheMaxBytes = 32 << 20 // 32 MiB hard retained-ref budget
	defaultInsightsSessionMax      = 16_384
	defaultDetailNodeCacheMax      = 256_000
)

// writerCaches holds all single-writer zero-plaintext metadata caches.
// None of these structures ever retain plaintext, secrets, or raw ciphertext
// payloads — only cryptographic hashes, lengths, IDs, and structural metadata.
type writerCaches struct {
	integrity *integrityTailCache
	objects   *objectMetaCache
	turns     *turnParentCache
	insights  *insightsLinkCache
}

func newWriterCaches() *writerCaches {
	return &writerCaches{
		integrity: &integrityTailCache{},
		objects:   newObjectMetaCache(defaultContentMetaCacheMax, defaultBinaryMetaCacheMax),
		turns:     newTurnParentCache(defaultTurnParentCacheMax),
		insights:  newInsightsLinkCache(defaultInsightsSessionMax, defaultDetailNodeCacheMax),
	}
}

func (c *writerCaches) invalidateAll() {
	if c == nil {
		return
	}
	c.integrity.Reset()
	c.objects.Invalidate()
	c.turns.Invalidate()
	c.insights.Invalidate()
}

// ============================================================================
// 1. integrityTailCache: single-writer HMAC chain tail (zero SELECT per event)
// ============================================================================

type integrityTailCache struct {
	mu      sync.Mutex
	seeded  bool
	lastMAC []byte
}

type integrityTailSnapshot struct {
	seeded  bool
	lastMAC []byte
}

func (c *integrityTailCache) Seed(lastMAC []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seeded = true
	if len(lastMAC) == 0 {
		c.lastMAC = nil
	} else {
		c.lastMAC = bytes.Clone(lastMAC)
	}
}

func (c *integrityTailCache) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seeded = false
	c.lastMAC = nil
}

func (c *integrityTailCache) Snapshot() integrityTailSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return integrityTailSnapshot{
		seeded:  c.seeded,
		lastMAC: bytes.Clone(c.lastMAC),
	}
}

func (c *integrityTailCache) Restore(snap integrityTailSnapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seeded = snap.seeded
	c.lastMAC = bytes.Clone(snap.lastMAC)
}

func (c *integrityTailCache) Get() (lastMAC []byte, seeded bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.seeded {
		return nil, false
	}
	return bytes.Clone(c.lastMAC), true
}

func (c *integrityTailCache) Advance(newMAC []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seeded = true
	c.lastMAC = bytes.Clone(newMAC)
}

// ============================================================================
// 2. objectMetaCache: 256K bounded two-generation zero-plaintext object cache
// ============================================================================

type cachedBinaryRef struct {
	JSONPointer string
	BinaryHash  [32]byte
	MediaType   string
	Encoding    string
}

type cachedExternalRef struct {
	JSONPointer    string
	Kind           string
	ValueHash      [32]byte
	ValueEncDigest [32]byte
}

type cachedContentMeta struct {
	Hash            [32]byte
	SemanticHash    [32]byte
	Kind            string
	Compression     string
	PlaintextLength int64
	EncodedLength   int64
	DataDigest      [32]byte
	BinaryRefs      []cachedBinaryRef
	ExternalRefs    []cachedExternalRef
	RefsKnown       bool
}

type cachedBinaryMeta struct {
	Hash            [32]byte
	MediaType       string
	Compression     string
	PlaintextLength int64
	EncodedLength   int64
	DataDigest      [32]byte
}

type objectMetaCache struct {
	mu            sync.RWMutex
	contentCap    int
	contentActive map[[32]byte]cachedContentMeta
	contentWarm   map[[32]byte]cachedContentMeta
	binaryCap     int
	binaryActive  map[[32]byte]cachedBinaryMeta
	binaryWarm    map[[32]byte]cachedBinaryMeta
}

func newObjectMetaCache(contentMax, binaryMax int) *objectMetaCache {
	halfC := max(contentMax/2, 1)
	halfB := max(binaryMax/2, 1)
	return &objectMetaCache{
		contentCap:    halfC,
		contentActive: make(map[[32]byte]cachedContentMeta, 1024),
		contentWarm:   make(map[[32]byte]cachedContentMeta),
		binaryCap:     halfB,
		binaryActive:  make(map[[32]byte]cachedBinaryMeta, 256),
		binaryWarm:    make(map[[32]byte]cachedBinaryMeta),
	}
}

func (c *objectMetaCache) GetContent(hash [32]byte) (cachedContentMeta, bool) {
	c.mu.RLock()
	if v, ok := c.contentActive[hash]; ok {
		c.mu.RUnlock()
		return v, true
	}
	if v, ok := c.contentWarm[hash]; ok {
		c.mu.RUnlock()
		return v, true
	}
	c.mu.RUnlock()
	return cachedContentMeta{}, false
}

func (c *objectMetaCache) GetBinary(hash [32]byte) (cachedBinaryMeta, bool) {
	c.mu.RLock()
	if v, ok := c.binaryActive[hash]; ok {
		c.mu.RUnlock()
		return v, true
	}
	if v, ok := c.binaryWarm[hash]; ok {
		c.mu.RUnlock()
		return v, true
	}
	c.mu.RUnlock()
	return cachedBinaryMeta{}, false
}

func (c *objectMetaCache) PutContents(items []cachedContentMeta) (evicted bool) {
	if len(items) == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, item := range items {
		if len(c.contentActive) >= c.contentCap {
			if len(c.contentWarm) > 0 {
				evicted = true
			}
			c.contentWarm = c.contentActive
			c.contentActive = make(map[[32]byte]cachedContentMeta, 1024)
		}
		c.contentActive[item.Hash] = item
	}
	return evicted
}

func (c *objectMetaCache) PutBinaries(items []cachedBinaryMeta) (evicted bool) {
	if len(items) == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, item := range items {
		if len(c.binaryActive) >= c.binaryCap {
			if len(c.binaryWarm) > 0 {
				evicted = true
			}
			c.binaryWarm = c.binaryActive
			c.binaryActive = make(map[[32]byte]cachedBinaryMeta, 256)
		}
		c.binaryActive[item.Hash] = item
	}
	return evicted
}

func (c *objectMetaCache) EvictContents(hashes [][]byte) {
	if len(hashes) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range hashes {
		if len(h) != 32 {
			continue
		}
		var key [32]byte
		copy(key[:], h)
		delete(c.contentActive, key)
		delete(c.contentWarm, key)
	}
}

func (c *objectMetaCache) EvictBinaries(hashes [][]byte) {
	if len(hashes) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range hashes {
		if len(h) != 32 {
			continue
		}
		var key [32]byte
		copy(key[:], h)
		delete(c.binaryActive, key)
		delete(c.binaryWarm, key)
	}
}

func (c *objectMetaCache) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.contentActive = make(map[[32]byte]cachedContentMeta, 1024)
	c.contentWarm = make(map[[32]byte]cachedContentMeta)
	c.binaryActive = make(map[[32]byte]cachedBinaryMeta, 256)
	c.binaryWarm = make(map[[32]byte]cachedBinaryMeta)
}

func (c *objectMetaCache) HasAny() bool {
	c.mu.RLock()
	has := len(c.contentActive) > 0 || len(c.contentWarm) > 0 || len(c.binaryActive) > 0 || len(c.binaryWarm) > 0
	c.mu.RUnlock()
	return has
}

// LookupMeta implements the fast zero-plaintext lookup for auditmodel.PrepareWithMetaLookup.
// Returns maps keyed by lowercase hex hash strings for every cached hit.
func (c *objectMetaCache) LookupMeta(contentHashes, binaryHashes [][]byte) (map[string]auditmodel.StoredContentMeta, map[string]auditmodel.StoredBinaryMeta) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var cOut map[string]auditmodel.StoredContentMeta
	for _, h := range contentHashes {
		if len(h) != 32 {
			continue
		}
		var key [32]byte
		copy(key[:], h)
		meta, ok := c.contentActive[key]
		if !ok {
			meta, ok = c.contentWarm[key]
		}
		if !ok {
			continue
		}
		if cOut == nil {
			cOut = make(map[string]auditmodel.StoredContentMeta, len(contentHashes))
		}
		cOut[hex.EncodeToString(h)] = auditmodel.StoredContentMeta{
			Hash:            bytes.Clone(meta.Hash[:]),
			SemanticHash:    bytes.Clone(meta.SemanticHash[:]),
			Kind:            meta.Kind,
			Compression:     meta.Compression,
			PlaintextLength: meta.PlaintextLength,
			EncodedLength:   meta.EncodedLength,
			DataDigest:      bytes.Clone(meta.DataDigest[:]),
		}
	}
	var bOut map[string]auditmodel.StoredBinaryMeta
	for _, h := range binaryHashes {
		if len(h) != 32 {
			continue
		}
		var key [32]byte
		copy(key[:], h)
		meta, ok := c.binaryActive[key]
		if !ok {
			meta, ok = c.binaryWarm[key]
		}
		if !ok {
			continue
		}
		if bOut == nil {
			bOut = make(map[string]auditmodel.StoredBinaryMeta, len(binaryHashes))
		}
		bOut[hex.EncodeToString(h)] = auditmodel.StoredBinaryMeta{
			Hash:            bytes.Clone(meta.Hash[:]),
			MediaType:       meta.MediaType,
			Compression:     meta.Compression,
			PlaintextLength: meta.PlaintextLength,
			EncodedLength:   meta.EncodedLength,
			DataDigest:      bytes.Clone(meta.DataDigest[:]),
		}
	}
	return cOut, bOut
}

func cachedContentFromPrepared(obj auditmodel.ContentObject) cachedContentMeta {
	var m cachedContentMeta
	copy(m.Hash[:], obj.Hash)
	copy(m.SemanticHash[:], obj.SemanticHash)
	m.Kind = obj.Kind
	m.Compression = obj.Compression
	m.PlaintextLength = obj.PlaintextLength
	m.EncodedLength = obj.EncodedLength
	if len(obj.DataDigest) == 32 {
		copy(m.DataDigest[:], obj.DataDigest)
	} else if len(obj.DataEnc) > 0 {
		m.DataDigest = sha256.Sum256(obj.DataEnc)
	}
	if len(obj.BinaryRefs) > 0 {
		m.BinaryRefs = make([]cachedBinaryRef, len(obj.BinaryRefs))
		for i, ref := range obj.BinaryRefs {
			var bh [32]byte
			copy(bh[:], ref.BinaryHash)
			m.BinaryRefs[i] = cachedBinaryRef{
				JSONPointer: ref.JSONPointer,
				BinaryHash:  bh,
				MediaType:   ref.MediaType,
				Encoding:    ref.Encoding,
			}
		}
		slices.SortFunc(m.BinaryRefs, func(a, b cachedBinaryRef) int {
			if c := cmpString(a.JSONPointer, b.JSONPointer); c != 0 {
				return c
			}
			return bytes.Compare(a.BinaryHash[:], b.BinaryHash[:])
		})
	}
	if len(obj.ExternalRefs) > 0 {
		m.ExternalRefs = make([]cachedExternalRef, len(obj.ExternalRefs))
		for i, ref := range obj.ExternalRefs {
			var vh [32]byte
			copy(vh[:], ref.ValueHash)
			var vd [32]byte
			if len(ref.ValueEnc) > 0 {
				vd = sha256.Sum256(ref.ValueEnc)
			}
			m.ExternalRefs[i] = cachedExternalRef{
				JSONPointer:    ref.JSONPointer,
				Kind:           ref.Kind,
				ValueHash:      vh,
				ValueEncDigest: vd,
			}
		}
		slices.SortFunc(m.ExternalRefs, func(a, b cachedExternalRef) int {
			if c := cmpString(a.JSONPointer, b.JSONPointer); c != 0 {
				return c
			}
			return cmpString(a.Kind, b.Kind)
		})
	}
	m.RefsKnown = true
	return m
}

func cachedBinaryFromPrepared(obj auditmodel.BinaryObject) cachedBinaryMeta {
	var m cachedBinaryMeta
	copy(m.Hash[:], obj.Hash)
	m.MediaType = obj.MediaType
	m.Compression = obj.Compression
	m.PlaintextLength = obj.PlaintextLength
	m.EncodedLength = obj.EncodedLength
	if len(obj.DataDigest) == 32 {
		copy(m.DataDigest[:], obj.DataDigest)
	} else if len(obj.DataEnc) > 0 {
		m.DataDigest = sha256.Sum256(obj.DataEnc)
	}
	return m
}

func cmpString(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// ============================================================================
// 3. turnParentCache: 10K recent turn summaries for O(1) RAM parent selection
// ============================================================================

type convKey struct {
	protocol string
	keyHash  [32]byte
}

type respIDKey struct {
	protocol   string
	responseID string
}

type turnParentEntry struct {
	TurnID         string
	ConversationID string
	Protocol       string
	HasKeyHash     bool
	KeyHash        [32]byte
	ResponseID     string
	CreatedAtNS    int64
	RequestRefs    []auditmodel.ObjectRef
	ResponseRefs   []auditmodel.ObjectRef
	RequestSeqHash [32]byte
	ChainDepth     int
	ChainRows      int
	ChildCount     int
	ChildSeqHashes map[[32]byte]struct{}
}

type turnParentCache struct {
	mu             sync.Mutex
	maxEntries     int
	maxBytes       int64
	totalBytes     int64
	order          []string // FIFO eviction ring of TurnIDs
	byTurnID       map[string]*turnParentEntry
	entryBytes     map[string]int64
	byResponseID   map[respIDKey]*turnParentEntry
	byConvKey      map[convKey][]*turnParentEntry // newest-first, capped at parentCandidateLimit
	byProtocol     map[string][]*turnParentEntry  // newest-first, capped at parentCandidateLimit
	protocolWarmed map[string]bool                // true when byProtocol[p] contains exact DB top-N
	convKeyWarmed  map[convKey]bool               // true when byConvKey[k] contains exact DB top-N
	knownConvIDs   map[string]struct{}            // conversation_ids inserted while knownEmptyDB
	knownEmptyDB   bool                           // set when DB had 0 turns & 0 conversations at Open
}

func newTurnParentCache(maxEntries int) *turnParentCache {
	return newTurnParentCacheWithBudget(maxEntries, defaultTurnParentCacheMaxBytes)
}

func newTurnParentCacheWithBudget(maxEntries int, maxBytes int64) *turnParentCache {
	if maxBytes <= 0 {
		maxBytes = defaultTurnParentCacheMaxBytes
	}
	return &turnParentCache{
		maxEntries:     max(maxEntries, 1),
		maxBytes:       maxBytes,
		byTurnID:       make(map[string]*turnParentEntry, 512),
		entryBytes:     make(map[string]int64, 512),
		byResponseID:   make(map[respIDKey]*turnParentEntry, 256),
		byConvKey:      make(map[convKey][]*turnParentEntry, 256),
		byProtocol:     make(map[string][]*turnParentEntry, 8),
		protocolWarmed: make(map[string]bool, 8),
		convKeyWarmed:  make(map[convKey]bool, 256),
		knownConvIDs:   make(map[string]struct{}, 256),
	}
}

func estimateTurnEntryBytes(e *turnParentEntry) int64 {
	if e == nil {
		return 0
	}
	n := int64(256 + len(e.TurnID) + len(e.ConversationID) + len(e.Protocol) + len(e.ResponseID))
	for _, ref := range e.RequestRefs {
		n += 64 + int64(len(ref.Slot)+len(ref.ObjectHash)+len(ref.SemanticHash))
	}
	for _, ref := range e.ResponseRefs {
		n += 64 + int64(len(ref.Slot)+len(ref.ObjectHash)+len(ref.SemanticHash))
	}
	n += int64(len(e.ChildSeqHashes)) * 48
	return n
}

func (c *turnParentCache) SetKnownEmptyDB(empty bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.knownEmptyDB = empty
}

func (c *turnParentCache) TotalBytes() int64 {
	c.mu.Lock()
	v := c.totalBytes
	c.mu.Unlock()
	return v
}

func (c *turnParentCache) Len() int {
	c.mu.Lock()
	v := len(c.byTurnID)
	c.mu.Unlock()
	return v
}

func (c *turnParentCache) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order = nil
	c.totalBytes = 0
	c.byTurnID = make(map[string]*turnParentEntry, 512)
	c.entryBytes = make(map[string]int64, 512)
	c.byResponseID = make(map[respIDKey]*turnParentEntry, 256)
	c.byConvKey = make(map[convKey][]*turnParentEntry, 256)
	c.byProtocol = make(map[string][]*turnParentEntry, 8)
	c.protocolWarmed = make(map[string]bool, 8)
	c.convKeyWarmed = make(map[convKey]bool, 256)
	c.knownConvIDs = make(map[string]struct{}, 256)
	c.knownEmptyDB = false
}

func (c *turnParentCache) KnownEmptyDB() bool {
	c.mu.Lock()
	v := c.knownEmptyDB
	c.mu.Unlock()
	return v
}

func (c *turnParentCache) HasKnownConvID(convID string) bool {
	c.mu.Lock()
	_, ok := c.knownConvIDs[convID]
	c.mu.Unlock()
	return ok
}

func (o *turnParentOverlay) KnownEmptyDB() bool {
	if o == nil || o.base == nil {
		return false
	}
	return o.base.KnownEmptyDB()
}

func (o *turnParentOverlay) HasKnownConvID(convID string) bool {
	if o == nil || o.base == nil {
		return false
	}
	return o.base.HasKnownConvID(convID)
}

// turnParentOverlay buffers turns written during an in-flight batch tx so later
// turns in the same batch see earlier turns as parent candidates, while
// rollback leaves the committed turnParentCache completely untouched.
type turnParentOverlay struct {
	base             *turnParentCache
	added            []*turnParentEntry
	byTurnID         map[string]*turnParentEntry
	byResponseID     map[respIDKey]*turnParentEntry
	byConvKey        map[convKey][]*turnParentEntry
	byProtocol       map[string][]*turnParentEntry
	childIncrements  map[string][][32]byte
	warmedProtocols  map[string][]*turnParentEntry
	warmedConvKeys   map[convKey][]*turnParentEntry
	warmedDirectList []*turnParentEntry
}

func (c *turnParentCache) NewOverlay() *turnParentOverlay {
	return &turnParentOverlay{
		base:            c,
		byTurnID:        make(map[string]*turnParentEntry, 16),
		byResponseID:    make(map[respIDKey]*turnParentEntry, 8),
		byConvKey:       make(map[convKey][]*turnParentEntry, 8),
		byProtocol:      make(map[string][]*turnParentEntry, 4),
		childIncrements: make(map[string][][32]byte, 16),
	}
}

func (o *turnParentOverlay) AddTurn(entry *turnParentEntry, parentTurnID string) {
	if entry == nil {
		return
	}
	o.added = append(o.added, entry)
	o.byTurnID[entry.TurnID] = entry
	if entry.ResponseID != "" {
		o.byResponseID[respIDKey{entry.Protocol, entry.ResponseID}] = entry
	}
	if entry.HasKeyHash {
		ck := convKey{entry.Protocol, entry.KeyHash}
		o.byConvKey[ck] = insertTurnDesc(o.byConvKey[ck], entry, 0)
	}
	o.byProtocol[entry.Protocol] = insertTurnDesc(o.byProtocol[entry.Protocol], entry, 0)
	if parentTurnID != "" {
		o.childIncrements[parentTurnID] = append(o.childIncrements[parentTurnID], entry.RequestSeqHash)
	}
}

func (o *turnParentOverlay) GetByTurnID(turnID string) (*turnParentEntry, bool) {
	if e, ok := o.byTurnID[turnID]; ok {
		return e, true
	}
	o.base.mu.Lock()
	e, ok := o.base.byTurnID[turnID]
	o.base.mu.Unlock()
	return e, ok
}

func (o *turnParentOverlay) GetByResponseID(protocol, responseID string) (*turnParentEntry, bool) {
	key := respIDKey{protocol, responseID}
	if e, ok := o.byResponseID[key]; ok {
		return e, true
	}
	o.base.mu.Lock()
	e, ok := o.base.byResponseID[key]
	o.base.mu.Unlock()
	return e, ok
}

// ChildStats returns the candidate's current child count and whether any existing
// child has reqSeqHash, combining committed cache and in-batch overlay.
func (o *turnParentOverlay) ChildStats(turnID string, reqSeqHash [32]byte) (count int, hasSibling bool, known bool) {
	var baseEntry *turnParentEntry
	if e, ok := o.byTurnID[turnID]; ok {
		baseEntry = e
	} else {
		o.base.mu.Lock()
		baseEntry = o.base.byTurnID[turnID]
		o.base.mu.Unlock()
	}
	if baseEntry == nil {
		return 0, false, false
	}
	count = baseEntry.ChildCount
	if _, ok := baseEntry.ChildSeqHashes[reqSeqHash]; ok {
		hasSibling = true
	}
	if incs := o.childIncrements[turnID]; len(incs) > 0 {
		count += len(incs)
		for _, h := range incs {
			if h == reqSeqHash {
				hasSibling = true
				break
			}
		}
	}
	return count, hasSibling, true
}

// ProtocolCandidates returns the exact top parentCandidateLimit turns of protocol
// created before createdAtNS if the cache is guaranteed complete for that cutoff.
func (o *turnParentOverlay) ProtocolCandidates(protocol string, createdAtNS int64) ([]*turnParentEntry, bool) {
	o.base.mu.Lock()
	warmed := o.base.knownEmptyDB || o.base.protocolWarmed[protocol]
	baseList := o.base.byProtocol[protocol]
	if !warmed {
		if _, ok := o.warmedProtocols[protocol]; ok {
			warmed = true
			baseList = o.warmedProtocols[protocol]
		}
	}
	var snapshot []*turnParentEntry
	if warmed && len(baseList) > 0 {
		snapshot = append(snapshot, baseList...)
	}
	o.base.mu.Unlock()
	if !warmed {
		return nil, false
	}
	// The committed ring holds at most parentCandidateLimit newest persisted turns.
	// It is complete for all persisted DB rows only when len(snapshot) < parentCandidateLimit.
	// Otherwise, after filtering snapshot by entry.CreatedAtNS < createdAtNS, we must
	// still have at least parentCandidateLimit persisted candidates before skipping PG;
	// if any entry in a full ring was excluded by the cutoff, older persisted rows in PG
	// may belong in the top-parentCandidateLimit window before createdAtNS.
	complete := len(snapshot) < parentCandidateLimit
	if !complete && countTurnsBefore(snapshot, createdAtNS) < parentCandidateLimit {
		return nil, false
	}
	merged := mergeTurnListsDesc(o.byProtocol[protocol], snapshot, createdAtNS, parentCandidateLimit)
	return merged, true
}

// ConvKeyCandidates returns the exact top parentCandidateLimit turns of
// (protocol, keyHash) created before createdAtNS if warmed.
func (o *turnParentOverlay) ConvKeyCandidates(protocol string, keyHash [32]byte, createdAtNS int64) ([]*turnParentEntry, bool) {
	ck := convKey{protocol, keyHash}
	o.base.mu.Lock()
	warmed := o.base.knownEmptyDB || o.base.convKeyWarmed[ck]
	baseList := o.base.byConvKey[ck]
	if !warmed {
		if list, ok := o.warmedConvKeys[ck]; ok {
			warmed = true
			baseList = list
		}
	}
	var snapshot []*turnParentEntry
	if warmed && len(baseList) > 0 {
		snapshot = append(snapshot, baseList...)
	}
	o.base.mu.Unlock()
	if !warmed {
		return nil, false
	}
	complete := len(snapshot) < parentCandidateLimit
	if !complete && countTurnsBefore(snapshot, createdAtNS) < parentCandidateLimit {
		return nil, false
	}
	merged := mergeTurnListsDesc(o.byConvKey[ck], snapshot, createdAtNS, parentCandidateLimit)
	return merged, true
}

func (o *turnParentOverlay) IsProtocolWarmed(protocol string) bool {
	if o == nil {
		return false
	}
	o.base.mu.Lock()
	warmed := o.base.knownEmptyDB || o.base.protocolWarmed[protocol]
	o.base.mu.Unlock()
	if warmed {
		return true
	}
	_, ok := o.warmedProtocols[protocol]
	return ok
}

func (o *turnParentOverlay) IsConvKeyWarmed(ck convKey) bool {
	if o == nil {
		return false
	}
	o.base.mu.Lock()
	warmed := o.base.knownEmptyDB || o.base.convKeyWarmed[ck]
	o.base.mu.Unlock()
	if warmed {
		return true
	}
	_, ok := o.warmedConvKeys[ck]
	return ok
}

func (o *turnParentOverlay) MergeProtocolCandidates(protocol string, dbList []*turnParentEntry, createdAtNS int64) []*turnParentEntry {
	if o == nil {
		return dbList
	}
	return mergeTurnListsDesc(o.byProtocol[protocol], dbList, createdAtNS, parentCandidateLimit)
}

func (o *turnParentOverlay) MergeConvKeyCandidates(ck convKey, dbList []*turnParentEntry, createdAtNS int64) []*turnParentEntry {
	if o == nil {
		return dbList
	}
	return mergeTurnListsDesc(o.byConvKey[ck], dbList, createdAtNS, parentCandidateLimit)
}

func (o *turnParentOverlay) RecordWarmProtocol(protocol string, entries []*turnParentEntry) {
	if o.warmedProtocols == nil {
		o.warmedProtocols = make(map[string][]*turnParentEntry, 4)
	}
	o.warmedProtocols[protocol] = entries
	o.warmedDirectList = append(o.warmedDirectList, entries...)
}

func (o *turnParentOverlay) RecordWarmConvKey(ck convKey, entries []*turnParentEntry) {
	if o.warmedConvKeys == nil {
		o.warmedConvKeys = make(map[convKey][]*turnParentEntry, 8)
	}
	o.warmedConvKeys[ck] = entries
	o.warmedDirectList = append(o.warmedDirectList, entries...)
}

func (o *turnParentOverlay) RecordWarmEntry(entry *turnParentEntry) {
	if entry == nil {
		return
	}
	o.warmedDirectList = append(o.warmedDirectList, entry)
	o.byTurnID[entry.TurnID] = entry
	if entry.ResponseID != "" {
		o.byResponseID[respIDKey{entry.Protocol, entry.ResponseID}] = entry
	}
}

// Commit merges all buffered turns and warmed lists into the committed cache.
// Must be called ONLY after tx.Commit() succeeds.
func (o *turnParentOverlay) Commit() {
	c := o.base
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, entry := range o.warmedDirectList {
		c.putLocked(entry)
	}
	for proto, list := range o.warmedProtocols {
		allRetained := true
		for _, entry := range list {
			if _, ok := c.byTurnID[entry.TurnID]; !ok {
				allRetained = false
				break
			}
		}
		if !allRetained {
			delete(c.byProtocol, proto)
			delete(c.protocolWarmed, proto)
			continue
		}
		c.protocolWarmed[proto] = true
		c.byProtocol[proto] = nil
		for _, entry := range list {
			c.byProtocol[proto] = insertTurnDesc(c.byProtocol[proto], entry, parentCandidateLimit)
		}
	}
	for ck, list := range o.warmedConvKeys {
		allRetained := true
		for _, entry := range list {
			if _, ok := c.byTurnID[entry.TurnID]; !ok {
				allRetained = false
				break
			}
		}
		if !allRetained {
			delete(c.byConvKey, ck)
			delete(c.convKeyWarmed, ck)
			continue
		}
		if _, exists := c.byConvKey[ck]; !exists && len(c.byConvKey) >= c.maxEntries {
			c.byConvKey = make(map[convKey][]*turnParentEntry, 256)
			c.convKeyWarmed = make(map[convKey]bool, 256)
			c.knownEmptyDB = false
			c.knownConvIDs = nil
		}
		c.convKeyWarmed[ck] = true
		c.byConvKey[ck] = nil
		for _, entry := range list {
			c.byConvKey[ck] = insertTurnDesc(c.byConvKey[ck], entry, parentCandidateLimit)
		}
	}
	for _, entry := range o.added {
		if !c.putLocked(entry) {
			delete(c.byProtocol, entry.Protocol)
			delete(c.protocolWarmed, entry.Protocol)
			if entry.HasKeyHash {
				ck := convKey{entry.Protocol, entry.KeyHash}
				delete(c.byConvKey, ck)
				delete(c.convKeyWarmed, ck)
			}
			continue
		}
		c.byProtocol[entry.Protocol] = insertTurnDesc(c.byProtocol[entry.Protocol], entry, parentCandidateLimit)
		if entry.HasKeyHash {
			ck := convKey{entry.Protocol, entry.KeyHash}
			if _, exists := c.byConvKey[ck]; !exists && len(c.byConvKey) >= c.maxEntries {
				c.byConvKey = make(map[convKey][]*turnParentEntry, 256)
				c.convKeyWarmed = make(map[convKey]bool, 256)
				c.knownEmptyDB = false
				c.knownConvIDs = nil
			}
			c.byConvKey[ck] = insertTurnDesc(c.byConvKey[ck], entry, parentCandidateLimit)
		}
	}
	for parentID, seqHashes := range o.childIncrements {
		if parent, ok := c.byTurnID[parentID]; ok {
			parent.ChildCount += len(seqHashes)
			if parent.ChildSeqHashes == nil {
				parent.ChildSeqHashes = make(map[[32]byte]struct{}, len(seqHashes))
			}
			for _, h := range seqHashes {
				parent.ChildSeqHashes[h] = struct{}{}
			}
			newCost := estimateTurnEntryBytes(parent)
			oldCost := c.entryBytes[parentID]
			c.entryBytes[parentID] = newCost
			c.totalBytes += newCost - oldCost
		}
	}
	c.evictToBudgetLocked("")
}

func (c *turnParentCache) singleEntryMaxBytes() int64 {
	limit := c.maxBytes / 4
	if limit < 1 {
		return c.maxBytes
	}
	return limit
}

func containsTurnID(list []*turnParentEntry, turnID string) bool {
	for _, e := range list {
		if e != nil && e.TurnID == turnID {
			return true
		}
	}
	return false
}

func (c *turnParentCache) evictIDLocked(evictID string) {
	c.knownEmptyDB = false
	c.knownConvIDs = nil
	if cost, ok := c.entryBytes[evictID]; ok {
		c.totalBytes -= cost
		delete(c.entryBytes, evictID)
	}
	if old, ok := c.byTurnID[evictID]; ok {
		delete(c.byTurnID, evictID)
		if old.ResponseID != "" {
			rk := respIDKey{old.Protocol, old.ResponseID}
			if cur := c.byResponseID[rk]; cur != nil && cur.TurnID == evictID {
				delete(c.byResponseID, rk)
			}
		}
		if containsTurnID(c.byProtocol[old.Protocol], evictID) {
			delete(c.byProtocol, old.Protocol)
			delete(c.protocolWarmed, old.Protocol)
		}
		if old.HasKeyHash {
			ck := convKey{old.Protocol, old.KeyHash}
			if containsTurnID(c.byConvKey[ck], evictID) {
				delete(c.byConvKey, ck)
				delete(c.convKeyWarmed, ck)
			}
		}
	}
}

func (c *turnParentCache) evictToBudgetLocked(protectID string) {
	for len(c.order) > 0 && (len(c.byTurnID) > c.maxEntries || c.totalBytes > c.maxBytes) {
		evictID := c.order[0]
		if evictID == protectID && len(c.order) == 1 {
			break
		}
		c.order = c.order[1:]
		if evictID == protectID {
			c.order = append(c.order, evictID)
			continue
		}
		c.evictIDLocked(evictID)
	}
	if len(c.byTurnID) == 0 {
		c.totalBytes = 0
		c.order = nil
	}
}

func (c *turnParentCache) putLocked(entry *turnParentEntry) bool {
	if entry == nil {
		return false
	}
	cost := estimateTurnEntryBytes(entry)
	// Skip caching single oversized turns rather than flushing the entire cache.
	if cost > c.singleEntryMaxBytes() {
		c.knownEmptyDB = false
		c.knownConvIDs = nil
		if _, exists := c.byTurnID[entry.TurnID]; exists {
			c.evictIDLocked(entry.TurnID)
			c.order = slices.DeleteFunc(c.order, func(id string) bool { return id == entry.TurnID })
		}
		delete(c.byProtocol, entry.Protocol)
		delete(c.protocolWarmed, entry.Protocol)
		if entry.HasKeyHash {
			ck := convKey{entry.Protocol, entry.KeyHash}
			delete(c.byConvKey, ck)
			delete(c.convKeyWarmed, ck)
		}
		return false
	}

	if oldCost, exists := c.entryBytes[entry.TurnID]; exists {
		c.totalBytes -= oldCost
	} else {
		c.order = append(c.order, entry.TurnID)
	}
	c.byTurnID[entry.TurnID] = entry
	c.entryBytes[entry.TurnID] = cost
	c.totalBytes += cost
	c.evictToBudgetLocked(entry.TurnID)

	if c.knownEmptyDB && entry.ConversationID != "" {
		if c.knownConvIDs == nil {
			c.knownConvIDs = make(map[string]struct{}, 256)
		}
		c.knownConvIDs[entry.ConversationID] = struct{}{}
	}
	if entry.ResponseID != "" {
		rk := respIDKey{entry.Protocol, entry.ResponseID}
		if cur := c.byResponseID[rk]; cur == nil || entry.CreatedAtNS > cur.CreatedAtNS || (entry.CreatedAtNS == cur.CreatedAtNS && entry.TurnID > cur.TurnID) {
			c.byResponseID[rk] = entry
		}
	}
	return true
}

func turnDescBefore(a, b *turnParentEntry) bool {
	if a.CreatedAtNS != b.CreatedAtNS {
		return a.CreatedAtNS > b.CreatedAtNS
	}
	return a.TurnID > b.TurnID
}

func insertTurnDesc(list []*turnParentEntry, entry *turnParentEntry, limit int) []*turnParentEntry {
	for i, existing := range list {
		if existing.TurnID == entry.TurnID {
			list[i] = entry
			return list
		}
	}
	pos := 0
	for pos < len(list) && turnDescBefore(list[pos], entry) {
		pos++
	}
	if limit > 0 && pos >= limit {
		return list
	}
	if limit <= 0 || len(list) < limit {
		list = append(list, nil)
	}
	copy(list[pos+1:], list[pos:])
	list[pos] = entry
	return list
}

func countTurnsBefore(list []*turnParentEntry, beforeNS int64) int {
	n := 0
	for _, entry := range list {
		if entry.CreatedAtNS < beforeNS {
			n++
		}
	}
	return n
}

func mergeTurnListsDesc(a, b []*turnParentEntry, beforeNS int64, limit int) []*turnParentEntry {
	out := make([]*turnParentEntry, 0, min(len(a)+len(b), limit))
	seen := make(map[string]struct{}, len(a)+len(b))
	i, j := 0, 0
	for len(out) < limit && (i < len(a) || j < len(b)) {
		var pick *turnParentEntry
		for i < len(a) && (a[i].CreatedAtNS >= beforeNS || hasSeen(seen, a[i].TurnID)) {
			i++
		}
		for j < len(b) && (b[j].CreatedAtNS >= beforeNS || hasSeen(seen, b[j].TurnID)) {
			j++
		}
		if i < len(a) && j < len(b) {
			if turnDescBefore(a[i], b[j]) {
				pick = a[i]
				i++
			} else {
				pick = b[j]
				j++
			}
		} else if i < len(a) {
			pick = a[i]
			i++
		} else if j < len(b) {
			pick = b[j]
			j++
		} else {
			break
		}
		seen[pick.TurnID] = struct{}{}
		out = append(out, pick)
	}
	return out
}

func hasSeen(m map[string]struct{}, k string) bool {
	_, ok := m[k]
	return ok
}

// ============================================================================
// 4. insightsLinkCache: zero-plaintext session & detail-node hash cache
// ============================================================================

type insightsSessionKey struct {
	apiKeyFPR [32]byte
	hasKey    bool
	sessionID string
}

// InsightsSessionMeta holds zero-plaintext metadata of the most recent analyzed
// audit for an (api_key_fpr, analysis_session_id) pair.
type InsightsSessionMeta struct {
	AuditID      string
	StartedAtNS  int64
	DetailRoot   []byte
	AgentNodeFPR []byte
	AgentRootFPR []byte
}

type insightsLinkCache struct {
	mu              sync.RWMutex
	sessionCap      int
	sessActive      map[insightsSessionKey]InsightsSessionMeta
	sessWarm        map[insightsSessionKey]InsightsSessionMeta
	nodeCap         int
	nodesActive     map[[32]byte]struct{}
	nodesWarm       map[[32]byte]struct{}
	auditMetaCap    int
	auditMetaActive map[string]AnalysisAuditMeta
	auditMetaWarm   map[string]AnalysisAuditMeta
	freshCap        int
	freshActive     map[string]struct{}
	freshWarm       map[string]struct{}
}

func newInsightsLinkCache(sessionMax, nodeMax int) *insightsLinkCache {
	return &insightsLinkCache{
		sessionCap:      max(sessionMax/2, 64),
		sessActive:      make(map[insightsSessionKey]InsightsSessionMeta, 256),
		sessWarm:        make(map[insightsSessionKey]InsightsSessionMeta),
		nodeCap:         max(nodeMax/2, 64),
		nodesActive:     make(map[[32]byte]struct{}, 1024),
		nodesWarm:       make(map[[32]byte]struct{}),
		auditMetaCap:    4096,
		auditMetaActive: make(map[string]AnalysisAuditMeta, 256),
		auditMetaWarm:   make(map[string]AnalysisAuditMeta),
		freshCap:        4096,
		freshActive:     make(map[string]struct{}, 256),
		freshWarm:       make(map[string]struct{}),
	}
}

func makeInsightsSessionKey(apiKeyFPR []byte, sessionID string) insightsSessionKey {
	var k insightsSessionKey
	k.sessionID = sessionID
	if len(apiKeyFPR) == 32 {
		copy(k.apiKeyFPR[:], apiKeyFPR)
		k.hasKey = true
	}
	return k
}

func (c *insightsLinkCache) GetSession(apiKeyFPR []byte, sessionID string) (InsightsSessionMeta, bool) {
	key := makeInsightsSessionKey(apiKeyFPR, sessionID)
	c.mu.RLock()
	if v, ok := c.sessActive[key]; ok {
		c.mu.RUnlock()
		return v, true
	}
	if v, ok := c.sessWarm[key]; ok {
		c.mu.RUnlock()
		return v, true
	}
	c.mu.RUnlock()
	return InsightsSessionMeta{}, false
}

func (c *insightsLinkCache) PutSession(apiKeyFPR []byte, sessionID string, meta InsightsSessionMeta) {
	if sessionID == "" {
		return
	}
	key := makeInsightsSessionKey(apiKeyFPR, sessionID)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sessActive) >= c.sessionCap {
		c.sessWarm = c.sessActive
		c.sessActive = make(map[insightsSessionKey]InsightsSessionMeta, 256)
	}
	c.sessActive[key] = InsightsSessionMeta{
		AuditID:      meta.AuditID,
		StartedAtNS:  meta.StartedAtNS,
		DetailRoot:   bytes.Clone(meta.DetailRoot),
		AgentNodeFPR: bytes.Clone(meta.AgentNodeFPR),
		AgentRootFPR: bytes.Clone(meta.AgentRootFPR),
	}
}

func (c *insightsLinkCache) HasDetailNode(hash []byte) bool {
	if len(hash) != 32 {
		return false
	}
	var key [32]byte
	copy(key[:], hash)
	c.mu.RLock()
	_, ok := c.nodesActive[key]
	if !ok {
		_, ok = c.nodesWarm[key]
	}
	c.mu.RUnlock()
	return ok
}

func (c *insightsLinkCache) PutDetailNodes(hashes [][]byte) {
	if len(hashes) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range hashes {
		if len(h) != 32 {
			continue
		}
		var key [32]byte
		copy(key[:], h)
		if len(c.nodesActive) >= c.nodeCap {
			c.nodesWarm = c.nodesActive
			c.nodesActive = make(map[[32]byte]struct{}, 1024)
		}
		c.nodesActive[key] = struct{}{}
	}
}

func (c *insightsLinkCache) EvictDetailNodes(hashes [][]byte) {
	if len(hashes) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range hashes {
		if len(h) != 32 {
			continue
		}
		var key [32]byte
		copy(key[:], h)
		delete(c.nodesActive, key)
		delete(c.nodesWarm, key)
	}
}

func (c *insightsLinkCache) PutAuditMeta(metas []AnalysisAuditMeta) {
	if len(metas) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, meta := range metas {
		if meta.AuditID == "" {
			continue
		}
		if len(c.auditMetaActive) >= c.auditMetaCap {
			c.auditMetaWarm = c.auditMetaActive
			c.auditMetaActive = make(map[string]AnalysisAuditMeta, 256)
		}
		c.auditMetaActive[meta.AuditID] = cloneAnalysisAuditMeta(meta)
	}
}

func (c *insightsLinkCache) GetAuditMeta(auditID string) (AnalysisAuditMeta, bool) {
	c.mu.RLock()
	if v, ok := c.auditMetaActive[auditID]; ok {
		c.mu.RUnlock()
		return cloneAnalysisAuditMeta(v), true
	}
	if v, ok := c.auditMetaWarm[auditID]; ok {
		c.mu.RUnlock()
		return cloneAnalysisAuditMeta(v), true
	}
	c.mu.RUnlock()
	return AnalysisAuditMeta{}, false
}

func (c *insightsLinkCache) EvictAuditMeta(auditID string) {
	if auditID == "" {
		return
	}
	c.mu.Lock()
	delete(c.auditMetaActive, auditID)
	delete(c.auditMetaWarm, auditID)
	c.mu.Unlock()
}

func cloneAnalysisAuditMeta(m AnalysisAuditMeta) AnalysisAuditMeta {
	return AnalysisAuditMeta{
		AuditID:        m.AuditID,
		StartedAtNS:    m.StartedAtNS,
		EndedAtNS:      cloneInt64(m.EndedAtNS),
		APIKeyFPR:      cloneBytes(m.APIKeyFPR),
		FirstEventAtNS: cloneInt64(m.FirstEventAtNS),
		LastEventAtNS:  cloneInt64(m.LastEventAtNS),
		ConversationID: cloneString(m.ConversationID),
	}
}

func (c *insightsLinkCache) MarkFreshUnanalyzed(ids []string) {
	if len(ids) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range ids {
		if id == "" {
			continue
		}
		if len(c.freshActive) >= c.freshCap {
			c.freshWarm = c.freshActive
			c.freshActive = make(map[string]struct{}, 256)
		}
		c.freshActive[id] = struct{}{}
	}
}

func (c *insightsLinkCache) AllFreshUnanalyzed(ids []string) bool {
	if len(ids) == 0 {
		return true
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, id := range ids {
		if _, ok := c.freshActive[id]; ok {
			continue
		}
		if _, ok := c.freshWarm[id]; ok {
			continue
		}
		return false
	}
	return true
}

func (c *insightsLinkCache) ConsumeFreshUnanalyzed(ids []string) {
	if len(ids) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range ids {
		delete(c.freshActive, id)
		delete(c.freshWarm, id)
	}
}

func (c *insightsLinkCache) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessActive = make(map[insightsSessionKey]InsightsSessionMeta, 256)
	c.sessWarm = make(map[insightsSessionKey]InsightsSessionMeta)
	c.nodesActive = make(map[[32]byte]struct{}, 1024)
	c.nodesWarm = make(map[[32]byte]struct{})
	c.auditMetaActive = make(map[string]AnalysisAuditMeta, 256)
	c.auditMetaWarm = make(map[string]AnalysisAuditMeta)
	c.freshActive = make(map[string]struct{}, 256)
	c.freshWarm = make(map[string]struct{})
}
