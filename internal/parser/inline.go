package parser

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/parser/handover"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

// DefaultInlineTimeout bounds inline parse, normalize, and turn preparation
// before the capture session falls back to persisting raw chunks and using the
// asynchronous parser worker.
const DefaultInlineTimeout = 250 * time.Millisecond

var (
	// ErrInlinePanic reports a recovered panic during inline normalization.
	ErrInlinePanic = errors.New("parser: inline normalization panic")
	// ErrInlineUnavailable reports missing inputs or an unregistered normalizer.
	ErrInlineUnavailable = errors.New("parser: inline normalization unavailable")
	// ErrInlineIncomplete reports that evidence or parse output did not yield
	// a complete verified turn eligible for inline commit.
	ErrInlineIncomplete = errors.New("parser: inline turn not verified")
)

// InlineOptions configures InlineParseAndNormalize.
type InlineOptions struct {
	// Registry and Parsers supply protocol parsers. Registry is checked first
	// when non-nil; otherwise Parsers is used.
	Registry        *Registry
	Parsers         map[string]Parser
	Cipher          security.Cipher
	HeaderAllowlist []string
	MetaLookup      auditmodel.ObjectMetaLookup
	FallbackLookup  auditmodel.ObjectLookup
	Timeout         time.Duration
	Logger          *slog.Logger
	Now             func() time.Time
}

// InlineOutcome holds the verified parse result and prepared turn produced
// before database commit. When Fallback is true, the caller must persist raw
// capture chunks and hand the audit to the asynchronous worker instead.
type InlineOutcome struct {
	ParsedAudit storage.ParsedAudit
	Result      Result
	Input       Input
	Fallback    bool
	FallbackErr error
}

// InlineParseAndNormalize parses, normalizes, prepares, and locally verifies
// one completed audit directly from in-memory handover evidence so normal
// requests can commit a verified turn without writing raw body chunks to
// storage only to delete them moments later.
//
// InlineParseAndNormalize never mutates evidence slices and never writes to
// storage. On any timeout, panic, incomplete evidence, unregistered parser, or
// non-verified turn, it returns Fallback=true so the caller falls back cleanly
// to the standard raw-capture + asynchronous worker path.
func InlineParseAndNormalize(
	ctx context.Context,
	audit storage.ParserAudit,
	evidence *handover.Evidence,
	opts InlineOptions,
) (outcome InlineOutcome) {
	defer func() {
		if recover() != nil {
			outcome = InlineOutcome{Fallback: true, FallbackErr: ErrInlinePanic}
		}
	}()

	if ctx == nil {
		ctx = context.Background()
	}
	if audit.AuditID == "" || evidence == nil || opts.Cipher == nil {
		return InlineOutcome{Fallback: true, FallbackErr: ErrInlineUnavailable}
	}
	implementation := resolveInlineParser(audit.ParserName, opts)
	if implementation == nil {
		return InlineOutcome{Fallback: true, FallbackErr: ErrInlineUnavailable}
	}
	if _, ok := implementation.(AuditNormalizer); !ok {
		return InlineOutcome{Fallback: true, FallbackErr: ErrInlineUnavailable}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultInlineTimeout
	}
	inlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	now := opts.Now
	if now == nil {
		now = nextInlineMonotonicTime
	}

	// Non-destructive read: leave evidence header buffers untouched so a
	// fallback path still sees intact evidence.
	input, _, evidenceErr := buildInputFromEvidence(opts.Cipher, audit, evidence, opts.HeaderAllowlist, false)
	if err := inlineCtx.Err(); err != nil {
		return InlineOutcome{Fallback: true, FallbackErr: err}
	}
	if !input.Request.Present || !input.Request.Complete {
		return InlineOutcome{Fallback: true, FallbackErr: ErrInlineIncomplete}
	}

	result := parseSafely(inlineCtx, implementation, input)
	if err := inlineCtx.Err(); err != nil {
		return InlineOutcome{Fallback: true, FallbackErr: err}
	}
	normalizeResultFields(&result, input, evidenceErr)
	if result.Status != StatusOK && result.Status != StatusPartial {
		return InlineOutcome{Fallback: true, FallbackErr: ErrInlineIncomplete}
	}

	prepared := prepareTurnWith(inlineCtx, audit, implementation, input, &result, opts.Cipher, opts.MetaLookup, opts.FallbackLookup, false, now)
	if err := inlineCtx.Err(); err != nil {
		return InlineOutcome{Fallback: true, FallbackErr: err}
	}
	if prepared == nil || prepared.RequestLayout == auditmodel.LayoutNone {
		return InlineOutcome{Fallback: true, FallbackErr: ErrInlineIncomplete}
	}
	// A full turn requires StatusOK; a verified request-only turn (abnormal
	// 4xx/5xx error response or partial/missing response) is eligible with
	// StatusOK or StatusPartial so CommitAndFinalizeAudit can commit it
	// atomically while keeping response raw chunks per Module 18 §6.
	requestOnly := prepared.ResponseLayout == auditmodel.LayoutNone
	if !requestOnly && result.Status != StatusOK {
		return InlineOutcome{Fallback: true, FallbackErr: ErrInlineIncomplete}
	}

	storageResult, status := buildStorageParsedResult(opts.Cipher, opts.Logger, now, audit, implementation, result, prepared)
	if status != StatusOK && !(requestOnly && status == StatusPartial) {
		return InlineOutcome{Fallback: true, FallbackErr: ErrInlineIncomplete}
	}
	if err := inlineCtx.Err(); err != nil {
		return InlineOutcome{Fallback: true, FallbackErr: err}
	}

	return InlineOutcome{
		ParsedAudit: storage.ParsedAudit{Result: storageResult, Turn: prepared},
		Result:      result,
		Input:       input,
		Fallback:    false,
	}
}

var lastInlineTurnNS atomic.Int64

// nextInlineMonotonicTime returns a strictly increasing time.Time so back-to-back
// inline turns on coarse OS clocks never tie turns.created_at_ns.
func nextInlineMonotonicTime() time.Time {
	candidate := time.Now().UnixNano()
	if candidate <= 0 {
		candidate = 1
	}
	for {
		prev := lastInlineTurnNS.Load()
		next := candidate
		if next <= prev {
			next = prev + 1
		}
		if lastInlineTurnNS.CompareAndSwap(prev, next) {
			return time.Unix(0, next)
		}
	}
}

func resolveInlineParser(name string, opts InlineOptions) Parser {
	if opts.Registry != nil {
		if adapter, ok := opts.Registry.Lookup(name); ok {
			return adapter.Parser
		}
	}
	if opts.Parsers != nil {
		return opts.Parsers[name]
	}
	return nil
}
