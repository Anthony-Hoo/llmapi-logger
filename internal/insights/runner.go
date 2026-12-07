package insights

import (
	"context"
	"errors"
	"strings"
	"time"

	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

// Stable error codes for analysis failures. They are logged by the parser
// worker; analysis never changes the parse status, and the backfill job picks
// up audits whose analysis row is missing.
const (
	ErrorCodeAnalysisFailed     = "analysis_failed"
	ErrorCodeAnalysisSaveFailed = "analysis_save_failed"
)

// RunError carries a stable error code next to the underlying error. Only the
// code and a storage error class may be logged.
type RunError struct {
	Code string
	Err  error
}

func (err *RunError) Error() string {
	if err.Err == nil {
		return "insights: " + err.Code
	}
	return "insights: " + err.Code + ": " + err.Err.Error()
}

func (err *RunError) Unwrap() error { return err.Err }

// ErrorCode returns the stable code of an AnalyzeAudit error.
func ErrorCode(err error) string {
	var runErr *RunError
	if errors.As(err, &runErr) && runErr.Code != "" {
		return runErr.Code
	}
	return ErrorCodeAnalysisFailed
}

// RunnerStore is the persistence surface of Runner, implemented by
// *storage.Store.
type RunnerStore interface {
	LinkStore
	LoadAnalysisAuditMeta(ctx context.Context, auditID string) (storage.AnalysisAuditMeta, error)
	SaveAnalysis(ctx context.Context, row storage.AnalysisRow) error
}

// Runner analyses, links and stores one parsed audit. It is called by the
// parser worker after the parse result is saved and owns everything from the
// decoded bodies to the audit_analysis row.
type Runner struct {
	store  RunnerStore
	vocab  *Vocabulary
	fp     Fingerprinter
	linker *Linker
	cache  LinkCache
	now    func() time.Time
}

// NewRunner validates its collaborators. A nil vocab means the built-in one.
func NewRunner(store RunnerStore, cipher security.Cipher, vocab *Vocabulary, fp Fingerprinter) (*Runner, error) {
	if store == nil || cipher == nil || fp == nil {
		return nil, errors.New("insights: runner needs a store, cipher and fingerprinter")
	}
	// A typed nil fingerprinter inside the interface returns nil tags, which
	// would silently store rows without any fingerprint.
	if len(fp.Fingerprint(DomainItem, nil)) != storage.AnalysisFingerprintSize {
		return nil, errors.New("insights: fingerprinter must produce 32-byte tags")
	}
	if vocab == nil {
		vocab = defaultVocabulary()
	}
	compactStore, _ := store.(CompactDetailStore)
	linker, err := NewLinker(store, fp, CipherDetailCodec{Cipher: cipher, Store: compactStore, Fingerprinter: fp}, vocab)
	if err != nil {
		return nil, err
	}
	return &Runner{store: store, vocab: vocab, fp: fp, linker: linker, now: time.Now}, nil
}

// SetLinkCache installs an optional zero-plaintext in-memory LinkCache on the
// runner and its linker.
func (runner *Runner) SetLinkCache(cache LinkCache) {
	if runner == nil {
		return
	}
	runner.cache = cache
	if runner.linker != nil {
		runner.linker.SetCache(cache)
	}
}

// LinkCache returns the currently attached LinkCache, or nil if disabled.
func (runner *Runner) LinkCache() LinkCache {
	if runner == nil {
		return nil
	}
	return runner.cache
}

// InvalidateLinkCache clears all entries in the attached LinkCache (if any).
func (runner *Runner) InvalidateLinkCache() {
	if runner == nil || runner.cache == nil {
		return
	}
	runner.cache.InvalidateAll()
}

// AnalyzeAudit fills the audit timing of input from storage, derives the
// analysis, links it and saves the row. Errors are *RunError values.
func (runner *Runner) AnalyzeAudit(ctx context.Context, input Input) error {
	if runner == nil {
		return &RunError{Code: ErrorCodeAnalysisFailed, Err: errors.New("nil runner")}
	}
	meta, err := runner.store.LoadAnalysisAuditMeta(ctx, input.AuditID)
	if err != nil {
		return &RunError{Code: ErrorCodeAnalysisFailed, Err: err}
	}
	return runner.AnalyzeAuditWithMeta(ctx, meta, input)
}

// AnalyzeAuditWithMeta runs the full analysis+linking+persistence pipeline
// using caller-supplied AnalysisAuditMeta (avoiding LoadAnalysisAuditMeta when
// the parser worker already holds the metadata in memory) and parses Request
// at most once (zero times when input.RequestRoot is provided).
func (runner *Runner) AnalyzeAuditWithMeta(ctx context.Context, meta storage.AnalysisAuditMeta, input Input) error {
	if runner == nil {
		return &RunError{Code: ErrorCodeAnalysisFailed, Err: errors.New("nil runner")}
	}
	input.StartedAtNS = meta.StartedAtNS
	if meta.EndedAtNS != nil {
		input.EndedAtNS = *meta.EndedAtNS
	}
	input.FirstEventNS = relativeNS(meta.FirstEventAtNS, meta.StartedAtNS)
	input.LastEventNS = relativeNS(meta.LastEventAtNS, meta.StartedAtNS)

	parsed, err := parseRequest(input, runner.vocab)
	if err != nil {
		return &RunError{Code: ErrorCodeAnalysisFailed, Err: err}
	}
	analysis := analyzeParsed(input, parsed, runner.vocab, runner.fp)
	identity := identifyAgentParsed(input, parsed, runner.vocab)
	analysis.Agent = identity
	linkIn := LinkInput{
		Meta:         meta,
		Protocol:     input.Protocol,
		Analysis:     analysis,
		Identity:     identity,
		SpawnPrompts: SpawnPrompts(input, runner.vocab),
		OpeningHints: openingUserHintsParsed(parsed, runner.vocab),
		AnalyzedAtNS: runner.now().UnixNano(),
	}
	row, outcome, err := runner.linker.linkWithCacheOutcome(ctx, linkIn)
	if err != nil {
		return &RunError{Code: ErrorCodeAnalysisFailed, Err: err}
	}
	if err := runner.store.SaveAnalysis(ctx, row); err != nil {
		// Defense-in-depth: if retention or archive deletion pruned
		// analysis_detail_objects before cache invalidation took effect,
		// invalidate the cache and retry once against the database so missing
		// detail nodes are re-inserted cleanly.
		if runner.cache != nil && outcome.usedDetailCache && ctx.Err() == nil && isStaleDetailCacheError(err) {
			runner.cache.InvalidateAll()
			row, outcome, err = runner.linker.linkWithCacheOutcome(ctx, linkIn)
			if err != nil {
				return &RunError{Code: ErrorCodeAnalysisFailed, Err: err}
			}
			if err := runner.store.SaveAnalysis(ctx, row); err != nil {
				return &RunError{Code: ErrorCodeAnalysisSaveFailed, Err: err}
			}
		} else {
			return &RunError{Code: ErrorCodeAnalysisSaveFailed, Err: err}
		}
	}
	if runner.cache != nil {
		if outcome.shouldWarm && row.AnalysisSessionID != nil && *row.AnalysisSessionID != "" {
			runner.cache.WarmSessionSteps(meta.APIKeyFPR, *row.AnalysisSessionID, outcome.warmSteps, outcome.warmHasOlder)
		}
		if outcome.step != nil && row.AnalysisSessionID != nil && *row.AnalysisSessionID != "" {
			runner.cache.RecordSessionStep(meta.APIKeyFPR, *row.AnalysisSessionID, *outcome.step)
		}
		if len(meta.APIKeyFPR) != 0 && len(row.AgentNodeFPR) != 0 && len(row.AgentRootFPR) != 0 {
			runner.cache.RecordAgentRootFPR(meta.APIKeyFPR, row.AgentNodeFPR, row.AgentRootFPR)
		}
		if len(row.DetailObjects) > 0 {
			hashes := make([][]byte, len(row.DetailObjects))
			for i := range row.DetailObjects {
				hashes[i] = row.DetailObjects[i].Hash
			}
			runner.cache.RecordDetailObjects(hashes)
		}
	}
	return nil
}

func isStaleDetailCacheError(err error) bool {
	if err == nil {
		return false
	}
	switch storage.ErrorClass(err) {
	case "postgres_constraint", "sqlite_constraint", "invalid_write":
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "foreign key") ||
		strings.Contains(msg, "detail_root") ||
		strings.Contains(msg, "parent_hash") ||
		strings.Contains(msg, "analysis_detail_objects")
}

func relativeNS(absolute *int64, startedAtNS int64) *int64 {
	if absolute == nil || *absolute < startedAtNS {
		return nil
	}
	relative := *absolute - startedAtNS
	return &relative
}
