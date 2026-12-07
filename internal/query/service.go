package query

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/conversation"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

var stableCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

const maxHeaderFilterScan = 2000

// Store is the read-only storage surface used by Service.
type Store interface {
	Healthy() bool
	ListAudits(context.Context, storage.AuditQueryFilter, storage.AuditQueryCursor, int) (storage.AuditListPage, error)
	QueryRequestHeaderEvidence(context.Context, string) ([]storage.HeaderEvidence, error)
	QueryAuditDetail(context.Context, string, *storage.AuditScope) (storage.AuditQueryDetail, error)
	// QueryAuditMetadata reads only the Audit, Stages and Bodies of the
	// detail projection, none of the derived records.
	QueryAuditMetadata(context.Context, string, *storage.AuditScope) (storage.AuditQueryDetail, error)
	QueryAuditScope(context.Context, string) (storage.AuditScopeRow, error)
	RawBodyMeta(context.Context, string, string) (storage.RawBodyMetadata, error)
	StreamBodyChunks(context.Context, string, string, func(storage.BodyChunk) error) error
	QueryStreamTimeline(context.Context, string, string) (storage.StoredStreamTimeline, error)
}

// Service validates management queries and keeps ciphertext out of API DTOs.
type Service struct {
	store  Store
	cipher security.Cipher
}

func New(store Store, cipher security.Cipher) (*Service, error) {
	if store == nil {
		return nil, errors.New("query: nil store")
	}
	if cipher == nil {
		return nil, errors.New("query: nil cipher")
	}
	return &Service{store: store, cipher: cipher}, nil
}

func (service *Service) Healthy() bool {
	return service != nil && service.store != nil && service.cipher != nil && service.store.Healthy()
}

func (service *Service) List(ctx context.Context, filter Filter, cursor Cursor, limit int) (Page, error) {
	if ctx == nil {
		return Page{}, invalid("nil context")
	}
	if limit == 0 {
		limit = DefaultLimit
	}
	if err := validateList(filter, cursor, limit); err != nil {
		return Page{}, err
	}

	storageFilter := storage.AuditQueryFilter{
		FromNS:                filter.FromNS,
		ToNS:                  filter.ToNS,
		Protocol:              filter.Protocol,
		Path:                  filter.Path,
		Model:                 filter.Model,
		StatusCode:            filter.StatusCode,
		StatusClass:           filter.StatusClass,
		ForwardStatus:         filter.ForwardStatus,
		BlockedBy:             filter.BlockedBy,
		BlockCode:             filter.BlockCode,
		CaptureStatus:         filter.CaptureStatus,
		NewAPIUserID:          filter.NewAPIUserID,
		Username:              filter.Username,
		NewAPITokenID:         filter.NewAPITokenID,
		TokenName:             filter.TokenName,
		UpstreamErrorClass:    filter.UpstreamErrorClass,
		ConversationID:        filter.Conversation,
		CollapseConversations: filter.Collapses(),
		Scope:                 storageScope(filter.Scope),
	}
	storageCursor := storage.AuditQueryCursor{
		BeforeStartedAtNS: cursor.BeforeStartedAtNS,
		BeforeID:          cursor.BeforeID,
	}
	if filter.UserAgent != "" {
		return service.listWithHeaderFilters(ctx, storageFilter, storageCursor, filter, limit)
	}

	storagePage, err := service.store.ListAudits(ctx, storageFilter, storageCursor, limit)
	if err != nil {
		return Page{}, fmt.Errorf("query: list audits: %w", err)
	}

	page := Page{Items: make([]AuditSummary, 0, len(storagePage.Rows))}
	for _, row := range storagePage.Rows {
		userAgent, _, err := service.readUserAgent(ctx, row, "")
		if err != nil {
			return Page{}, err
		}
		summary := mapAudit(row)
		summary.UserAgent = userAgent
		page.Items = append(page.Items, summary)
	}
	if storagePage.HasMore && len(page.Items) != 0 {
		last := page.Items[len(page.Items)-1]
		page.NextCursor = &Cursor{BeforeStartedAtNS: last.StartedAtNS, BeforeID: last.AuditID}
	}
	return page, nil
}

// Collapses reports whether List folds conversations for filter: collapse was
// asked for and neither a conversation nor any row filter is set.
func (filter Filter) Collapses() bool {
	return filter.CollapseConversations && filter.Conversation == "" && !filter.hasRowFilters()
}

// Filtering must precede collapse, including the User-Agent match performed
// after SQL. Show all matching turns whenever a row filter is active.
func (filter Filter) hasRowFilters() bool {
	return filter.FromNS != nil || filter.ToNS != nil || filter.Protocol != "" ||
		filter.Path != "" || filter.Model != "" || filter.UserAgent != "" ||
		filter.StatusCode != nil || filter.StatusClass != "" || filter.ForwardStatus != "" ||
		filter.BlockedBy != "" || filter.BlockCode != "" || filter.CaptureStatus != "" ||
		filter.NewAPIUserID != nil || filter.Username != "" || filter.NewAPITokenID != nil || filter.TokenName != "" ||
		filter.UpstreamErrorClass != ""
}

func (service *Service) listWithHeaderFilters(ctx context.Context, storageFilter storage.AuditQueryFilter, cursor storage.AuditQueryCursor, filter Filter, limit int) (Page, error) {
	page := Page{Items: make([]AuditSummary, 0, limit)}
	scanned := 0
	for scanned < maxHeaderFilterScan {
		batchLimit := min(MaxLimit, maxHeaderFilterScan-scanned)
		storagePage, err := service.store.ListAudits(ctx, storageFilter, cursor, batchLimit)
		if err != nil {
			return Page{}, fmt.Errorf("query: list audits for header filter: %w", err)
		}
		if len(storagePage.Rows) == 0 {
			return page, nil
		}
		for index, row := range storagePage.Rows {
			scanned++
			userAgent, matches, err := service.readUserAgent(ctx, row, filter.UserAgent)
			if err != nil {
				return Page{}, err
			}
			if matches {
				summary := mapAudit(row)
				summary.UserAgent = userAgent
				page.Items = append(page.Items, summary)
				if len(page.Items) == limit {
					if index < len(storagePage.Rows)-1 || storagePage.HasMore {
						page.NextCursor = cursorForRow(row)
					}
					return page, nil
				}
			}
			cursor = storage.AuditQueryCursor{BeforeStartedAtNS: row.StartedAtNS, BeforeID: row.AuditID}
		}
		if !storagePage.HasMore {
			return page, nil
		}
	}
	if cursor.BeforeID != "" {
		page.NextCursor = &Cursor{BeforeStartedAtNS: cursor.BeforeStartedAtNS, BeforeID: cursor.BeforeID}
	}
	return page, nil
}

// readUserAgent returns the inbound User-Agent the list shows for one row (its
// first value) and whether any value contains needle, ignoring case; without
// a User-Agent nothing matches. It dispatches on capture_version (C.5):
// version 2 opens user_agent_enc, which the list query already returned;
// version 1 reads the row's http_headers values with one query per row.
func (service *Service) readUserAgent(ctx context.Context, row storage.AuditListRow, needle string) (*string, bool, error) {
	var values []string
	switch row.CaptureVersion {
	case storage.CaptureVersion1:
		headers, err := service.store.QueryRequestHeaderEvidence(ctx, row.AuditID)
		if err != nil {
			return nil, false, fmt.Errorf("query: read request headers: %w", err)
		}
		for _, header := range headers {
			if !strings.EqualFold(header.Name, "user-agent") {
				continue
			}
			plaintext, err := service.decryptHeader(row.AuditID, header)
			if err != nil {
				return nil, false, err
			}
			values = append(values, string(plaintext))
			clear(plaintext)
		}
	case storage.CaptureVersion2, storage.CaptureVersion3:
		opened, err := headerblock.OpenUserAgent(service.cipher, row.AuditID, row.UserAgentEnc)
		if err != nil {
			return nil, false, ErrIntegrity
		}
		values = opened
	default:
		return nil, false, ErrIntegrity
	}
	userAgent, matched := matchUserAgent(values, needle)
	return userAgent, matched, nil
}

// matchUserAgent picks the User-Agent the list shows from the opened values
// and reports whether any of them contains needle, as readUserAgent does.
func matchUserAgent(values []string, needle string) (*string, bool) {
	if len(values) == 0 {
		return nil, false
	}
	userAgent := values[0]
	matched := needle == ""
	userAgentNeedle := strings.ToLower(needle)
	for _, value := range values {
		if needle != "" && strings.Contains(strings.ToLower(value), userAgentNeedle) {
			matched = true
		}
	}
	return &userAgent, matched
}

func (service *Service) decryptHeader(auditID string, header storage.HeaderEvidence) ([]byte, error) {
	aad, err := security.AAD(auditID, "header", header.Stage, header.Kind, header.Name, strconv.Itoa(header.ValueIndex))
	if err != nil {
		return nil, ErrIntegrity
	}
	plaintext, err := service.cipher.Decrypt(aad, header.ValueEnc)
	if err != nil || len(plaintext) != header.ValueLength {
		clear(plaintext)
		return nil, ErrIntegrity
	}
	return plaintext, nil
}

func cursorForRow(row storage.AuditListRow) *Cursor {
	return &Cursor{BeforeStartedAtNS: row.StartedAtNS, BeforeID: row.AuditID}
}

func storageScope(scope *Scope) *storage.AuditScope {
	if scope == nil {
		return nil
	}
	return &storage.AuditScope{Fingerprint: scope.Fingerprint, TokenID: scope.TokenID}
}

// Authorize reports whether a developer session may read one audit, and is the
// gate every per-audit endpoint calls before doing any expensive work. An audit
// that does not exist and one that belongs to somebody else both return
// ErrNotFound, so the response never confirms that another tenant's audit
// exists.
func (service *Service) Authorize(ctx context.Context, auditID string, scope *Scope) error {
	if ctx == nil {
		return invalid("nil context")
	}
	if err := validateAuditID(auditID); err != nil {
		return err
	}
	if scope == nil {
		// Administrator sessions carry no scope and read everything.
		return nil
	}
	storage := storageScope(scope)
	if err := storage.Validate(); err != nil {
		return invalid("invalid session scope")
	}
	row, err := service.store.QueryAuditScope(ctx, auditID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("query: authorize audit: %w", err)
	}
	if !storage.Allows(row) {
		return ErrNotFound
	}
	return nil
}

// GetMetadata is the part of Get that needs no decryption: the audit summary,
// the stages and the bodies' metadata, under the same scope check. The
// request URI, headers, parsed result, conversation, turn and token link are
// left empty. A raw body or a stream timeline is served from its own chunks
// and events, so their exports read only this and stay available when a
// derived record (the parsed JSON, the turn graph) fails verification and Get
// answers ErrIntegrity (contract section 0.1 item 183). The store reads only
// those rows (QueryAuditMetadata), not the derived records it would then
// drop: reading the turn graph alone verifies its sequence hashes and fails
// for a damaged one (item 185).
func (service *Service) GetMetadata(ctx context.Context, auditID string, scope *Scope) (Detail, error) {
	if ctx == nil {
		return Detail{}, invalid("nil context")
	}
	if err := validateAuditID(auditID); err != nil {
		return Detail{}, err
	}
	storageDetail, err := service.store.QueryAuditMetadata(ctx, auditID, storageScope(scope))
	if errors.Is(err, sql.ErrNoRows) {
		return Detail{}, ErrNotFound
	}
	if err != nil {
		return Detail{}, fmt.Errorf("query: get audit metadata: %w", err)
	}
	return metadataDetail(storageDetail), nil
}

func metadataDetail(storageDetail storage.AuditQueryDetail) Detail {
	return Detail{Audit: mapAudit(storageDetail.Audit), Stages: mapStages(storageDetail.Stages), Bodies: mapBodies(storageDetail.Bodies)}
}

func mapStages(stages []storage.HTTPStage) []Stage {
	out := make([]Stage, 0, len(stages))
	for _, stage := range stages {
		out = append(out, Stage{
			Stage:         stage.Stage,
			State:         stage.State,
			Proto:         stage.Proto,
			Method:        stage.Method,
			Host:          stage.Host,
			StatusCode:    stage.StatusCode,
			ContentLength: stage.ContentLength,
			StartedAtNS:   stage.StartedAtNS,
			EndedAtNS:     stage.EndedAtNS,
			ErrorCode:     stage.ErrorCode,
		})
	}
	return out
}

func mapBodies(bodies []storage.BodyStream) []Body {
	out := make([]Body, 0, len(bodies))
	for _, body := range bodies {
		var digest *string
		if len(body.SHA256) != 0 {
			encoded := hex.EncodeToString(body.SHA256)
			digest = &encoded
		}
		out = append(out, Body{
			Stage:                  body.Stage,
			SourceStage:            body.SourceStage,
			ObservedLength:         body.ObservedLength,
			StoredLength:           body.StoredLength,
			SHA256:                 digest,
			HashComplete:           body.HashComplete,
			EOFSeen:                body.EOFSeen,
			State:                  body.State,
			RetentionState:         body.RetentionState,
			FirstObservedAtNS:      body.FirstObservedAtNS,
			LastObservedAtNS:       body.LastObservedAtNS,
			ChunkCount:             body.ChunkCount,
			StreamEventCount:       body.StreamEventCount,
			StreamTimelineComplete: body.StreamTimelineComplete,
			ErrorCode:              body.ErrorCode,
		})
	}
	return out
}

func (service *Service) Get(ctx context.Context, auditID string, scope *Scope) (Detail, error) {
	if ctx == nil {
		return Detail{}, invalid("nil context")
	}
	if err := validateAuditID(auditID); err != nil {
		return Detail{}, err
	}
	storageDetail, err := service.store.QueryAuditDetail(ctx, auditID, storageScope(scope))
	if errors.Is(err, sql.ErrNoRows) {
		return Detail{}, ErrNotFound
	}
	if err != nil {
		return Detail{}, fmt.Errorf("query: get audit: %w", err)
	}

	requestURI, headers, err := service.openRequestURIAndHeaders(auditID, storageDetail)
	if err != nil {
		return Detail{}, err
	}
	defer clear(requestURI)
	defer func() {
		for _, header := range headers {
			clear(header.Value)
		}
	}()
	var turn func() (ReconstructedTurn, error)
	if storageDetail.TurnGraph != nil {
		turn = func() (ReconstructedTurn, error) { return reconstructAuditTurn(service.cipher, storageDetail) }
	}
	return buildDetail(storageDetail, requestURI, headers,
		func() (parsedEnvelope, error) {
			return openParsedEnvelope(service.cipher, auditID, storageDetail.ParsedResult)
		}, turn)
}

func (service *Service) openRequestURIAndHeaders(auditID string, storageDetail storage.AuditQueryDetail) ([]byte, []headerblock.Value, error) {
	if storageDetail.Audit.CaptureVersion == storage.CaptureVersion3 {
		source := storageDetail.HeaderSource()
		block := storageDetail.CaptureBlock
		if block == nil {
			if len(source.StageSet) == 0 {
				return nil, nil, nil
			}
			return nil, nil, ErrIntegrity
		}
		if len(block.SealedEnc) == 0 {
			if len(source.StageSet) == 0 || source.CaptureFailed || source.Interrupted {
				return nil, nil, nil
			}
			return nil, nil, ErrIntegrity
		}
		requestURI, stages, err := captureblock.OpenHeadersAndURI(service.cipher, auditID, block.SealedComp, block.SealedLen, block.SealedEnc)
		if err != nil {
			return nil, nil, ErrIntegrity
		}
		if !source.CaptureFailed && !source.Interrupted {
			if err := headerblock.CheckStageSet(stages, source.StageSet); err != nil {
				clear(requestURI)
				for _, h := range headerblock.Flatten(stages) {
					clear(h.Value)
				}
				return nil, nil, ErrIntegrity
			}
		}
		return requestURI, headerblock.Flatten(stages), nil
	}

	requestURIAAD, err := security.AAD(auditID, "request_uri")
	if err != nil {
		return nil, nil, ErrIntegrity
	}
	requestURI, err := service.cipher.Decrypt(requestURIAAD, storageDetail.RequestURIEnc)
	if err != nil {
		return nil, nil, ErrIntegrity
	}
	// Capture versions 1 and 2 expand to the same flat list in the same order
	// (headerblock.Expand), so the web view, the Agent API, its credential
	// masking and the exports see no difference.
	headers, err := headerblock.Expand(service.cipher, auditID, storageDetail.HeaderSource())
	if err != nil {
		clear(requestURI)
		return nil, nil, ErrIntegrity
	}
	return requestURI, headers, nil
}

// buildDetail is Get without decryption. row supplies the columns that are
// not secret; its ciphertext columns are not read. requestURI and headers are
// the opened request URI and the flat header list in headerblock.Expand
// order; neither is kept or changed. openParsed opens the parsed envelope and
// turn, when not nil, reconstructs the audit's turn.
func buildDetail(storageDetail storage.AuditQueryDetail, requestURI []byte, headers []headerblock.Value, openParsed func() (parsedEnvelope, error), turn func() (ReconstructedTurn, error)) (Detail, error) {
	detail := Detail{
		Audit:      mapAudit(storageDetail.Audit),
		Stages:     mapStages(storageDetail.Stages),
		Headers:    make([]Header, 0),
		Bodies:     mapBodies(storageDetail.Bodies),
		RequestURI: string(requestURI),
	}
	for _, header := range headers {
		detail.Headers = append(detail.Headers, Header{
			Stage:       header.Stage,
			Kind:        header.Kind,
			Name:        header.Name,
			ValueIndex:  header.ValueIndex,
			ValueLength: len(header.Value),
			Value:       string(header.Value),
		})
	}
	if parsed := storageDetail.ParsedResult; parsed != nil {
		detail.ParsedResult = &ParsedResult{
			ParserName:         parsed.ParserName,
			ParserVersion:      parsed.ParserVersion,
			Status:             parsed.Status,
			RequestModel:       parsed.RequestModel,
			ResponseModel:      parsed.ResponseModel,
			RequestedStream:    parsed.RequestedStream,
			ObservedStream:     parsed.ObservedStream,
			ResponseID:         parsed.ResponseID,
			UsageInput:         parsed.UsageInput,
			UsageOutput:        parsed.UsageOutput,
			UsageTotal:         parsed.UsageTotal,
			ErrorType:          parsed.ErrorType,
			ErrorCode:          parsed.ErrorCode,
			UpstreamErrorClass: parsed.UpstreamErrorClass,
			MessageCount:       parsed.MessageCount,
			ToolCallCount:      parsed.ToolCallCount,
			HasToolCall:        parsed.HasToolCall,
			ParsedAtNS:         parsed.ParsedAtNS,
		}
		envelope, envelopeErr := openParsed()
		if envelopeErr != nil {
			return Detail{}, envelopeErr
		}
		detail.Conversation = envelope.Conversation
	}
	if turn != nil {
		reconstructed, reconstructErr := turn()
		if reconstructErr != nil {
			return Detail{}, ErrIntegrity
		}
		detail.Turn = &reconstructed.Turn
		detail.Conversation = reconstructed.Conversation
	}
	if token := storageDetail.TokenLink; token != nil {
		detail.TokenLink = &TokenLink{
			NewAPIRequestID: token.NewAPIRequestID,
			NewAPIUserID:    token.NewAPIUserID,
			Username:        token.Username,
			NewAPITokenID:   token.NewAPITokenID,
			TokenName:       token.TokenName,
			LinkedAtNS:      token.LinkedAtNS,
			BillingState:    token.BillingState,
		}
		if token.BillingState == storage.BillingBilled && token.Quota != nil && token.QuotaPerUnit != nil && *token.QuotaPerUnit > 0 {
			quota, cost := *token.Quota, float64(*token.Quota)/(*token.QuotaPerUnit)
			detail.TokenLink.NewAPIQuota = &quota
			detail.TokenLink.CostUSD = &cost
			detail.TokenLink.BilledPromptTokens = cloneInt64(token.BilledPromptTokens)
			detail.TokenLink.BilledCompletionTokens = cloneInt64(token.BilledCompletionTokens)
		}
	}
	return detail, nil
}

func validConversation(value *conversation.Conversation) bool {
	if value == nil {
		return true
	}
	if value.SchemaVersion != conversation.SchemaVersion || value.Messages == nil {
		return false
	}
	for messageIndex, message := range value.Messages {
		if message.Index != messageIndex || message.Content == nil || !validConversationRole(message.Role) ||
			!validConversationPhase(message.Phase, message.Direction) {
			return false
		}
		for partIndex, part := range message.Content {
			if part.Index != partIndex || !validConversationPart(part.Type) {
				return false
			}
		}
	}
	return true
}

func validConversationRole(role string) bool {
	switch role {
	case conversation.RoleSystem, conversation.RoleDeveloper, conversation.RoleUser,
		conversation.RoleAssistant, conversation.RoleTool, conversation.RoleUnknown:
		return true
	default:
		return false
	}
}

func validConversationPhase(phase, direction string) bool {
	return phase == conversation.PhaseRequest && direction == conversation.DirectionClientToUpstream ||
		phase == conversation.PhaseResponse && direction == conversation.DirectionUpstreamToClient
}

func validConversationPart(partType string) bool {
	switch partType {
	case conversation.PartText, conversation.PartReasoning, conversation.PartToolCall,
		conversation.PartToolResult, conversation.PartUnknown:
		return true
	default:
		return false
	}
}

func (service *Service) RawMeta(ctx context.Context, auditID string, side Side) (RawMetadata, error) {
	if ctx == nil {
		return RawMetadata{}, invalid("nil context")
	}
	if err := validateAuditID(auditID); err != nil {
		return RawMetadata{}, err
	}
	_, metadata, err := service.selectRawBody(ctx, auditID, side)
	if errors.Is(err, sql.ErrNoRows) {
		return RawMetadata{}, ErrNotFound
	}
	if err != nil {
		return RawMetadata{}, fmt.Errorf("query: read raw metadata: %w", err)
	}
	return rawMetadata(metadata)
}

// rawMetadata is RawMeta for the metadata of the stage selectRawBody chose.
func rawMetadata(metadata storage.RawBodyMetadata) (RawMetadata, error) {
	if metadata.State == storage.StageStateStreaming {
		return RawMetadata{}, ErrNotReady
	}
	if metadata.RetentionState == storage.RetentionPending {
		return RawMetadata{}, ErrNotReady
	}
	if metadata.RetentionState == storage.RetentionMetadata {
		return RawMetadata{}, ErrNotRetained
	}
	encodedDigest := ""
	if len(metadata.SHA256) != 0 {
		encodedDigest = hex.EncodeToString(metadata.SHA256)
	}
	complete := metadata.State == storage.StageStateComplete && metadata.HashComplete && metadata.EOFSeen && metadata.StoredLength == metadata.ObservedLength
	return RawMetadata{
		MissingChunks:  rawHasMissingChunks(metadata),
		ObservedLength: metadata.ObservedLength,
		StoredLength:   metadata.StoredLength,
		SHA256:         encodedDigest,
		Complete:       complete,
		State:          metadata.State,
	}, nil
}

func mapAudit(row storage.AuditListRow) AuditSummary {
	return AuditSummary{
		AuditID:            row.AuditID,
		StartedAtNS:        row.StartedAtNS,
		EndedAtNS:          row.EndedAtNS,
		RouteID:            row.RouteID,
		Protocol:           row.Protocol,
		ParserName:         row.ParserName,
		Method:             row.Method,
		Path:               row.Path,
		Mode:               row.Mode,
		StatusCode:         row.StatusCode,
		TTFTNS:             row.TTFTNS,
		ForwardStatus:      row.ForwardStatus,
		CaptureStatus:      row.CaptureStatus,
		ParseStatus:        row.ParseStatus,
		BlockedBy:          row.BlockedBy,
		BlockCode:          row.BlockCode,
		ErrorCode:          row.ErrorCode,
		RequestModel:       row.RequestModel,
		ResponseModel:      row.ResponseModel,
		ParsedErrorType:    row.ParsedErrorType,
		ParsedErrorCode:    row.ParsedErrorCode,
		UpstreamErrorClass: row.UpstreamErrorClass,
		NewAPIRequestID:    row.NewAPIRequestID,
		CallerStatus:       row.CallerStatus,
		NewAPIUserID:       row.NewAPIUserID,
		Username:           row.Username,
		NewAPITokenID:      row.NewAPITokenID,
		TokenName:          row.TokenName,
		ConversationID:     row.ConversationID,
		ConversationTurns:  row.ConversationTurns,
	}
}

func validateList(filter Filter, cursor Cursor, limit int) error {
	if limit < 1 || limit > MaxLimit {
		return invalid("limit must be between 1 and 200")
	}
	if (cursor.BeforeStartedAtNS == 0) != (cursor.BeforeID == "") {
		return invalid("both cursor fields are required")
	}
	if cursor.BeforeStartedAtNS < 0 {
		return invalid("cursor time must not be negative")
	}
	if cursor.BeforeID != "" {
		if err := validateAuditID(cursor.BeforeID); err != nil {
			return err
		}
	}
	if filter.FromNS != nil && *filter.FromNS < 0 || filter.ToNS != nil && *filter.ToNS < 0 {
		return invalid("time filters must not be negative")
	}
	if filter.FromNS != nil && filter.ToNS != nil && *filter.FromNS > *filter.ToNS {
		return invalid("from_ns must not exceed to_ns")
	}
	if filter.StatusCode != nil && (*filter.StatusCode < 100 || *filter.StatusCode > 599) {
		return invalid("status_code must be an HTTP status")
	}
	if filter.StatusClass != "" && filter.StatusClass != "4xx" && filter.StatusClass != "5xx" && filter.StatusClass != "error" {
		return invalid("invalid status_class")
	}
	if filter.NewAPITokenID != nil && *filter.NewAPITokenID < 0 {
		return invalid("newapi_token_id must not be negative")
	}
	if filter.NewAPIUserID != nil && *filter.NewAPIUserID <= 0 {
		return invalid("newapi_user_id must be positive")
	}
	if filter.ForwardStatus != "" && !validForwardStatus(filter.ForwardStatus) {
		return invalid("invalid forward_status")
	}
	if filter.CaptureStatus != "" && !validCaptureStatus(filter.CaptureStatus) {
		return invalid("invalid capture_status")
	}
	if filter.BlockCode != "" && !stableCode.MatchString(filter.BlockCode) {
		return invalid("invalid block_code")
	}
	if filter.UpstreamErrorClass != "" && !stableCode.MatchString(filter.UpstreamErrorClass) {
		return invalid("invalid upstream_error_class")
	}
	if filter.Path != "" && (!strings.HasPrefix(filter.Path, "/") || len(filter.Path) > 2048) {
		return invalid("invalid path")
	}
	for name, value := range map[string]string{
		"protocol":     filter.Protocol,
		"model":        filter.Model,
		"user_agent":   filter.UserAgent,
		"blocked_by":   filter.BlockedBy,
		"username":     filter.Username,
		"token_name":   filter.TokenName,
		"conversation": filter.Conversation,
	} {
		if len(value) > 512 || strings.ContainsRune(value, '\x00') || strings.TrimSpace(value) != value {
			return invalid("invalid " + name)
		}
	}
	if filter.Scope != nil {
		if err := storageScope(filter.Scope).Validate(); err != nil {
			return invalid("invalid session scope")
		}
	}
	return nil
}

func validateAuditID(auditID string) error {
	if auditID == "" || len(auditID) > 128 || strings.ContainsAny(auditID, "/\\\x00\r\n\t ") {
		return invalid("invalid audit_id")
	}
	return nil
}

func validForwardStatus(status string) bool {
	switch status {
	case storage.ForwardInProgress, storage.ForwardCompleted, storage.ForwardRejected,
		storage.ForwardClientCancelled, storage.ForwardNewAPIError, storage.ForwardProxyError,
		storage.ForwardInterrupted:
		return true
	default:
		return false
	}
}

func validCaptureStatus(status string) bool {
	switch status {
	case storage.CapturePending, storage.CaptureComplete, storage.CapturePartial, storage.CaptureFailed:
		return true
	default:
		return false
	}
}

func invalid(detail string) error {
	return fmt.Errorf("%w: %s", ErrInvalidQuery, detail)
}

func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}
