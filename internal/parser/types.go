// Package parser asynchronously converts encrypted HTTP evidence into a small
// protocol-neutral summary. It never participates in request forwarding.
package parser

import (
	"context"
	"net/http"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/conversation"
	"llmapi-logger/internal/insights"
	"llmapi-logger/internal/parser/handover"
	"llmapi-logger/internal/storage"
)

const (
	StatusOK      = storage.ParseOK
	StatusPartial = storage.ParsePartial
	StatusError   = storage.ParseError
	StatusSkipped = storage.ParseSkipped

	MaxDecodedBodyBytes = 64 << 20
	MaxGzipRatio        = 50
	// QueueCapacity bounds the audits Notify (and so the pending scan) may
	// have waiting in the worker's queue.
	QueueCapacity = 100
	// FinalizeQueueCapacity bounds the jobs Submit may have waiting in the
	// same queue (design G.2).
	FinalizeQueueCapacity = 4096
)

// FinalizeJob is what Submit takes: a committed audit and, unless it is an
// id-only job, the plaintext evidence the capture session still held.
type FinalizeJob = handover.Job

// Parser extracts only fields useful for the local audit list and detail UI.
type Parser interface {
	Name() string
	Version() string
	Parse(context.Context, Input) Result
}

// AuditNormalizer is implemented by parsers that can losslessly split a
// decoded provider request/response into envelopes and content-addressed items.
type AuditNormalizer interface {
	NormalizeAudit(context.Context, Input, Result) (auditmodel.Turn, error)
}

// Store is the narrow persistence surface used by Worker.
type Store interface {
	ResetProcessingParses(context.Context) error
	ListPendingParseIDs(context.Context, int) ([]string, error)
	LoadParserAudit(context.Context, string) (storage.ParserAudit, error)
	ClaimPendingParse(context.Context, string) (bool, error)
	ReleaseProcessingParse(context.Context, string) error
	LoadParserStage(context.Context, string, string) (storage.ParserStage, error)
	ReadParserChunks(context.Context, string, string, int64, int) ([]storage.BodyChunk, error)
	// LoadParserHeaderSource returns the allowlisted inbound request headers:
	// the filtered rows of a version 1 audit, the whole block of a version 2
	// audit (loadRequestHeaders filters it in the process).
	LoadParserHeaderSource(context.Context, string, []string) (storage.HeaderSource, error)
	SaveParsedResult(context.Context, storage.ParsedResult) error
	SaveParsedAudit(context.Context, storage.ParsedAudit) error
}

// ObjectMetaStore is optionally implemented by stores with a trusted
// single-writer metadata cache so PrepareWithMetaLookup can verify and reuse
// already-stored content and binary objects without fetching or decrypting
// their ciphertext.
type ObjectMetaStore interface {
	LookupAuditObjectMeta(ctx context.Context, contentHashes, binaryHashes [][]byte) (map[string]auditmodel.StoredContentMeta, map[string]auditmodel.StoredBinaryMeta, error)
}

// BodySource is one decoded request or response body. Complete reports that
// all stored chunks and the HTTP content encoding were verified.
type BodySource struct {
	Present         bool
	Complete        bool
	ContentType     string
	ContentEncoding string
	Data            []byte
	ErrorCode       string
}

// Input is the immutable evidence view supplied to one protocol parser.
// Headers holds only the decrypted inbound request headers named by the
// worker's allowlist; it is nil when the allowlist is empty or loading failed.
type Input struct {
	AuditID    string
	Protocol   string
	Endpoint   string
	Request    BodySource
	Response   BodySource
	StatusCode *int
	Headers    http.Header
}

// Usage keeps provider-reported counters nullable. Parsers do not invent
// missing totals.
type Usage struct {
	Input  *int64
	Output *int64
	Total  *int64
}

// Result is the compact, queryable parser output. ParsedJSON is plaintext only
// in memory and is encrypted by Worker before it crosses the storage boundary.
// Normalized is the mutually exclusive cache-aware usage breakdown for
// insights; it is not part of parsed_results, which keeps Usage unchanged.
type Result struct {
	Status          string
	RequestModel    string
	ResponseModel   string
	RequestedStream *bool
	ObservedStream  *bool
	ResponseID      string
	Usage           Usage
	Normalized      insights.Usage
	ErrorType       string
	ErrorCode       string
	// UpstreamErrorClass is a stable policy rejection classification derived
	// from the provider error envelope; it never holds the provider message.
	UpstreamErrorClass string
	MessageCount       *int
	ToolCallCount      *int
	HasToolCall        *bool
	Conversation       *conversation.Conversation
	ParsedJSON         []byte
	// StopReason is set only by the insights backfill, from the envelope of a
	// released stream response. A live parse leaves it empty: the analyzer
	// reads the stop reason from the response body.
	StopReason string
	// Exchange carries decoded JSON and folded stream state from Parse to
	// NormalizeAudit and downstream analyzers so large bodies and SSE streams
	// are decoded once per audit. It is ephemeral in memory and never serialized.
	Exchange *ParsedExchange
}

// IsUsable reports whether at least one trusted public field was extracted.
func (result Result) IsUsable() bool {
	return result.RequestModel != "" || result.ResponseModel != "" || result.RequestedStream != nil ||
		result.ObservedStream != nil || result.ResponseID != "" || result.Usage.Input != nil ||
		result.Usage.Output != nil || result.Usage.Total != nil || result.ErrorType != "" ||
		result.ErrorCode != "" || result.UpstreamErrorClass != "" || result.MessageCount != nil || result.ToolCallCount != nil || result.HasToolCall != nil
}
