package storage

import "llmapi-logger/internal/auditmodel"

// AuditQueryFilter contains the narrow, non-secret fields supported by the
// local audit browser. Empty values mean that the filter is not applied.
type AuditQueryFilter struct {
	FromNS        *int64
	ToNS          *int64
	Protocol      string
	Path          string
	Model         string
	StatusCode    *int
	StatusClass   string
	ForwardStatus string
	BlockedBy     string
	BlockCode     string
	CaptureStatus string
	NewAPIUserID  *int64
	Username      string
	NewAPITokenID *int64
	TokenName     string
	// UpstreamErrorClass narrows the list to one derived upstream rejection
	// classification (`upstream_error_class`).
	UpstreamErrorClass string
	// ConversationID narrows the list to audits whose turn belongs to one
	// content-addressed conversation (`conv_...`).
	ConversationID string
	// CollapseConversations keeps only the newest audit of every
	// conversation; audits without a turn are always listed individually.
	CollapseConversations bool
	// Scope is set for developer sessions only. It is enforced by the store
	// rather than by the caller so no read path can forget to apply it.
	Scope *AuditScope
}

// AuditQueryCursor is the keyset cursor for the fixed newest-first ordering.
// Both fields must be provided together by callers.
type AuditQueryCursor struct {
	BeforeStartedAtNS int64
	BeforeID          string
}

// AuditListRow is one non-secret audit summary. It intentionally excludes the
// encrypted request URI, Header values, Body chunks, and parsed JSON.
type AuditListRow struct {
	AuditID       string
	StartedAtNS   int64
	EndedAtNS     *int64
	RouteID       string
	Protocol      string
	ParserName    string
	Method        string
	Path          string
	Mode          string
	StatusCode    *int
	TTFTNS        *int64
	ForwardStatus string
	CaptureStatus string
	ParseStatus   string
	BlockedBy     *string
	BlockCode     *string
	ErrorCode     *string
	RequestModel  *string
	ResponseModel *string
	// ParsedErrorType, ParsedErrorCode and UpstreamErrorClass are the narrow,
	// non-secret parsed-result error projection shown in the audit list.
	ParsedErrorType    *string
	ParsedErrorCode    *string
	UpstreamErrorClass *string
	NewAPIRequestID    *string
	CallerStatus       string
	NewAPIUserID       *int64
	Username           *string
	NewAPITokenID      *int64
	TokenName          *string
	ConversationID     *string
	// ConversationTurns is the total number of turns in the row's
	// conversation, or nil when the audit has no turn.
	ConversationTurns *int64
	// CaptureVersion selects how the User-Agent is read: version 1 from the
	// http_headers rows, version 2 from UserAgentEnc.
	CaptureVersion int
	// UserAgentEnc is the sealed inbound User-Agent of a version 2 audit, nil
	// when absent. It must be opened by the query service, never returned.
	UserAgentEnc []byte
}

// AuditListPage contains a keyset-paginated result. HasMore is computed by
// reading one extra row and does not require an additional COUNT query.
type AuditListPage struct {
	Rows    []AuditListRow
	HasMore bool
}

// HeaderEvidence is the encrypted value and its stable identity for one saved
// Header or Trailer entry. It is only consumed by the query service, which
// authenticates and decrypts the value before building the protected detail
// response.
type HeaderEvidence struct {
	Stage       string
	Kind        string
	Name        string
	ValueIndex  int
	ValueLength int
	ValueEnc    []byte
}

// HeaderBlockEvidence is the stored header block of a version 2 audit, as
// read back from http_header_blocks.
type HeaderBlockEvidence struct {
	Compression     string
	PlaintextLength int64
	DataEnc         []byte
}

// HeaderSource is everything a reader needs to expand the saved Headers of one
// audit through headerblock.Expand, whichever capture version wrote them.
// Version 1 fills Rows; version 2 fills Block. StageSet names the stages that
// have an http_stages row, which a version 2 block must match exactly unless
// CaptureFailed or Interrupted is set.
type HeaderSource struct {
	CaptureVersion int
	Rows           []HeaderEvidence
	Block          *HeaderBlockEvidence
	CaptureBlock   *CaptureBlock
	StageSet       []string
	// CaptureFailed is set when the audit's stored capture_status is failed:
	// a write was rejected, so its block and its stage rows may legitimately
	// disagree. capture_status is covered by the capture payload digest.
	CaptureFailed bool
	// Interrupted is set when the audit's stored forward_status is
	// interrupted, which only startup recovery writes: the process exited
	// with the audit open, and a failure mark still held in the writer's
	// in-memory recovery table may have been lost with it. forward_status is
	// covered by the capture payload digest.
	Interrupted bool
}

// ParsedResultSummary is the narrow, non-secret projection of parsed_results.
type ParsedResultSummary struct {
	ParserName      string
	ParserVersion   string
	Status          string
	RequestModel    *string
	ResponseModel   *string
	RequestedStream *bool
	ObservedStream  *bool
	ResponseID      *string
	UsageInput      *int64
	UsageOutput     *int64
	UsageTotal      *int64
	ErrorType       *string
	ErrorCode       *string
	// UpstreamErrorClass is derived, unsigned metadata; it is never part of
	// any integrity digest.
	UpstreamErrorClass *string
	MessageCount       *int64
	ToolCallCount      *int64
	HasToolCall        *bool
	ParsedJSONEnc      []byte
	ParsedAtNS         int64
}

// TokenLinkSummary contains only the NewAPI request, user, and token identity
// copied from the global system log.
type TokenLinkSummary struct {
	NewAPIRequestID string
	NewAPIUserID    int64
	Username        string
	NewAPITokenID   int64
	TokenName       string
	LinkedAtNS      int64

	// Billing from the same NewAPI log rows; the values are non-nil exactly
	// when BillingState is BillingBilled.
	BillingState           string
	Quota                  *int64
	QuotaPerUnit           *float64
	BilledPromptTokens     *int64
	BilledCompletionTokens *int64
}

// AuditQueryDetail is the encrypted evidence projection used only by the
// authenticated management query service. RequestURIEnc and Header ValueEnc
// and ParsedResult.ParsedJSONEnc must never be copied into list DTOs or
// returned without decryption.
type AuditQueryDetail struct {
	Audit         AuditListRow
	RequestURIEnc []byte
	Stages        []HTTPStage
	Headers       []HeaderEvidence
	// HeaderBlock is the stored block of a version 2 audit; Headers is then
	// empty.
	HeaderBlock *HeaderBlockEvidence
	// CaptureBlock is the stored block of a version 3 audit; Headers and
	// HeaderBlock are then empty.
	CaptureBlock *CaptureBlock
	Bodies       []BodyStream
	ParsedResult *ParsedResultSummary
	TurnGraph    *TurnGraph
	TokenLink    *TokenLinkSummary
}

// HeaderSource returns the Header evidence of the detail in the form
// headerblock.Expand reads. The stage set is taken from the stage rows.
func (detail AuditQueryDetail) HeaderSource() HeaderSource {
	stages := make([]string, 0, len(detail.Stages))
	for _, stage := range detail.Stages {
		stages = append(stages, stage.Stage)
	}
	return HeaderSource{
		CaptureVersion: detail.Audit.CaptureVersion,
		Rows:           detail.Headers,
		Block:          detail.HeaderBlock,
		CaptureBlock:   detail.CaptureBlock,
		StageSet:       stages,
		CaptureFailed:  detail.Audit.CaptureStatus == CaptureFailed,
		Interrupted:    detail.Audit.ForwardStatus == ForwardInterrupted,
	}
}

// TurnGraph is a transactionally consistent encrypted projection of one
// content-addressed turn. RequestRefs has already been reconstructed by
// applying the complete parent/delta chain, but object plaintext remains
// encrypted for the query service to authenticate and open.
type TurnGraph struct {
	TurnID                     string
	ConversationID             string
	ParentTurnID               *string
	ParentBase                 string
	LinkReason                 string
	LinkConfidence             int
	RequestLayout              string
	ResponseLayout             string
	RequestEnvelopeHash        []byte
	ResponseEnvelopeHash       []byte
	RequestRefs                []auditmodel.ObjectRef
	ResponseRefs               []auditmodel.ObjectRef
	RequestSequenceHash        []byte
	ResponseSequenceHash       []byte
	RequestReconstructionHash  []byte
	ResponseReconstructionHash []byte
	ReconstructionStatus       string
	PreviousResponseID         *string
	ResponseID                 *string
	CreatedAtNS                int64
	Objects                    []auditmodel.StoredContent
	Binaries                   []auditmodel.StoredBinary
}

// RawBodyMetadata describes one captured Body stream without containing Body
// bytes or ciphertext.
type RawBodyMetadata struct {
	AuditID        string
	Stage          string
	SourceStage    string
	RetentionState string
	ObservedLength int64
	StoredLength   int64
	SHA256         []byte
	HashComplete   bool
	EOFSeen        bool
	State          string
	ErrorCode      *string
}

// StoredStreamTimeline is the encrypted logical SSE timing sequence for one
// stage together with the observed body bound used during verification.
type StoredStreamTimeline struct {
	AuditID         string
	Stage           string
	ObservedLength  int64
	EventCount      int64
	FirstEventAtNS  *int64
	LastEventAtNS   *int64
	Complete        bool
	Compression     string
	PlaintextLength int64
	DataEnc         []byte
}
