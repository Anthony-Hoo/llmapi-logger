package parser

// ParsedExchange carries decoded JSON and stream artifacts produced during
// Parse so NormalizeAudit and downstream analyzers (insights, org reports)
// reuse them without re-unmarshaling large bodies or re-folding SSE streams.
//
// Callers must treat RequestRoot, ResponseRoot, and ResponseArray as read-only
// (shallow-clone via auditmodel.ShallowCloneMap before modifying any map or
// slice).
type ParsedExchange struct {
	// RequestRoot is the decoded JSON object of Input.Request.Data (using
	// UseNumber decoding, identical to auditmodel.DecodeJSON).
	RequestRoot map[string]any
	// ResponseRoot is the decoded JSON object of Input.Response.Data for
	// non-stream JSON object responses.
	ResponseRoot map[string]any
	// ResponseArray is the decoded JSON array of Input.Response.Data for
	// JSON-array streaming responses (e.g. Gemini without alt=sse).
	ResponseArray []any
	// StreamState holds protocol-specific decoded SSE events and folded stream
	// state produced during Parse so NormalizeAudit never decodes or folds an
	// SSE stream a second time.
	StreamState any
	// StopReason is the provider stop/finish reason extracted during Parse in
	// the format accepted by insights.Input.StopReason.
	StopReason string
	// ResponseParsed is true when Parse decoded the response body cleanly.
	ResponseParsed bool
}
