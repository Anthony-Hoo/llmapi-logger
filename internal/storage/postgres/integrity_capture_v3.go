package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"sort"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/storage"
)

const (
	integrityAuditFinalized       = "audit_finalized"
	capturePayloadDomainV3        = "llmapi-logger/capture-payload/v3\x00"
	auditFinalizedPayloadDomainV3 = "llmapi-logger/audit-finalized/v3\x00"
)

func sha256OrNil(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	sum := sha256.Sum256(data)
	return sum[:]
}

func nullableInt64FromIntPtr(v *int) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}

func nullableInt64FromPtr(v *int64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *v, Valid: true}
}

func nullableInt64FromInt16Ptr(v *int16) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}

func nullableInt64FromInt32Ptr(v *int32) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}

func nullableInt64FromBoolPtr(v *bool) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	if *v {
		return sql.NullInt64{Int64: 1, Valid: true}
	}
	return sql.NullInt64{Int64: 0, Valid: true}
}

func nullableStringFromPtr(v *string) sql.NullString {
	if v == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: *v, Valid: true}
}

func nullableStringFromValue(v string) sql.NullString {
	if v == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: v, Valid: true}
}

// capturePayloadDigestV3InMem computes the exact capture_finalized digest for a
// capture version 3 audit directly from in-memory values, matching
// capturePayloadDigestV3 (which reads from PostgreSQL) bit-for-bit.
func capturePayloadDigestV3InMem(record AuditRecord, finish AuditFinish, block CaptureBlock) ([]byte, error) {
	meta, err := captureblock.DecodeMeta(finish.AuditID, record.StartedAtNS, block.MetaBin)
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: decode capture v3 meta: %w", err)
	}
	return encodeCapturePayloadV3(
		finish.AuditID,
		record.StartedAtNS,
		finish.EndedAtNS,
		record.RouteID,
		record.Protocol,
		record.ParserName,
		record.Method,
		record.Path,
		record.Mode,
		finish.ForwardStatus,
		finish.CaptureStatus,
		nullableInt64FromIntPtr(finish.StatusCode),
		nullableInt64FromPtr(finish.TTFTNS),
		nullableStringFromPtr(finish.BlockedBy),
		nullableStringFromPtr(finish.BlockCode),
		nullableStringFromPtr(finish.ErrorCode),
		nullableStringFromPtr(finish.NewAPIRequestID),
		sha256OrNil(record.UserAgentEnc),
		meta,
		int64(block.SealedComp),
		int64(block.SealedLen),
		sha256OrNil(block.SealedEnc),
	), nil
}

func encodeCapturePayloadV3(
	auditID string,
	startedAt, endedAt int64,
	routeID, protocol, parserName, method, path, mode, forwardStatus, captureStatus string,
	statusCode, ttft sql.NullInt64,
	blockedBy, blockCode, errorCode, requestID sql.NullString,
	userAgentDigest []byte,
	meta captureblock.Meta,
	sealedComp, sealedLen int64,
	sealedDigest []byte,
) []byte {
	encoder := newDigestEncoder(capturePayloadDomainV3)
	encoder.text(auditID)
	encoder.integer(startedAt)
	encoder.integer(endedAt)
	for _, value := range []string{routeID, protocol, parserName, method, path, mode, forwardStatus, captureStatus} {
		encoder.text(value)
	}
	encoder.nullableInteger(statusCode)
	encoder.nullableInteger(ttft)
	encoder.nullableText(blockedBy)
	encoder.nullableText(blockCode)
	encoder.nullableText(errorCode)
	encoder.nullableText(requestID)
	encoder.ciphertextDigest(userAgentDigest)

	for _, st := range meta.Stages {
		encoder.text("stage")
		for _, value := range []string{st.Stage, st.State, st.Proto, st.Method, st.Host} {
			encoder.text(value)
		}
		encoder.nullableInteger(nullableInt64FromIntPtr(st.StatusCode))
		encoder.nullableInteger(nullableInt64FromPtr(st.ContentLength))
		encoder.integer(st.StartedAtNS)
		encoder.nullableInteger(nullableInt64FromPtr(st.EndedAtNS))
		encoder.nullableText(nullableStringFromPtr(st.ErrorCode))
		encoder.nullableText(nullableStringFromPtr(st.ContentType))
		encoder.nullableText(nullableStringFromPtr(st.ContentEncoding))
	}

	encoder.text("sealed")
	encoder.integer(sealedComp)
	encoder.integer(sealedLen)
	encoder.ciphertextDigest(sealedDigest)

	for _, body := range meta.Bodies {
		src := body.SourceStage
		if src == "" {
			src = body.Stage
		}
		var hashComplete, eofSeen int64
		if body.HashComplete {
			hashComplete = 1
		}
		if body.EOFSeen {
			eofSeen = 1
		}
		encoder.text("body")
		encoder.text(body.Stage)
		encoder.text(src)
		encoder.integer(body.ObservedLength)
		encoder.field(body.SHA256)
		encoder.integer(hashComplete)
		encoder.integer(eofSeen)
		encoder.text(body.State)
		encoder.nullableInteger(nullableInt64FromPtr(body.FirstObservedAtNS))
		encoder.nullableInteger(nullableInt64FromPtr(body.LastObservedAtNS))
		encoder.nullableText(nullableStringFromPtr(body.ErrorCode))
	}
	return encoder.sum()
}

// capturePayloadDigestV3 re-derives the capture_finalized digest of a version 3
// audit from PostgreSQL rows.
func capturePayloadDigestV3(ctx context.Context, transaction dbTransaction, auditID string) ([]byte, error) {
	var startedAt, endedAt int64
	var routeID, protocol, parserName, method, path, mode, forwardStatus, captureStatus string
	var userAgentDigest, metaBin, sealedDigest []byte
	var statusCode, ttft sql.NullInt64
	var blockedBy, blockCode, errorCode, requestID sql.NullString
	var sealedComp, sealedLen sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `
SELECT a.started_at_ns, a.ended_at_ns, a.route_id, a.protocol, a.parser_name,
       a.method, a.path, a.mode, a.status_code, a.ttft_ns,
       a.forward_status, a.capture_status, a.blocked_by, a.block_code, a.error_code,
       a.newapi_request_id,
       CASE WHEN octet_length(a.user_agent_enc) > 0 THEN sha256(a.user_agent_enc) END,
       b.meta_bin, b.sealed_comp, b.sealed_len,
       CASE WHEN octet_length(b.sealed_enc) > 0 THEN sha256(b.sealed_enc) END
FROM audit_records AS a
LEFT JOIN audit_capture_blocks AS b ON b.audit_id = a.audit_id
WHERE a.audit_id = $1`, auditID).Scan(
		&startedAt, &endedAt, &routeID, &protocol, &parserName,
		&method, &path, &mode, &statusCode, &ttft,
		&forwardStatus, &captureStatus, &blockedBy, &blockCode, &errorCode,
		&requestID, &userAgentDigest, &metaBin, &sealedComp, &sealedLen, &sealedDigest,
	); err != nil {
		return nil, fmt.Errorf("postgres integrity: read capture v3 audit: %w", err)
	}
	if len(metaBin) == 0 || !sealedComp.Valid || !sealedLen.Valid {
		return nil, errors.New("postgres integrity: capture v3 audit missing capture block")
	}
	meta, err := captureblock.DecodeMeta(auditID, startedAt, metaBin)
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: decode capture v3 meta: %w", err)
	}
	return encodeCapturePayloadV3(
		auditID, startedAt, endedAt,
		routeID, protocol, parserName, method, path, mode, forwardStatus, captureStatus,
		statusCode, ttft, blockedBy, blockCode, errorCode, requestID,
		userAgentDigest, meta, sealedComp.Int64, sealedLen.Int64, sealedDigest,
	), nil
}

// inlineEnvelopeInfo captures the stored fields of an inlined v3 response envelope.
type inlineEnvelopeInfo struct {
	Present bool
	Comp    int16
	Len     int32
	Digest  []byte
}

func appendParsedResultFields(encoder *digestEncoder, result ParsedResult) {
	encoder.text(result.ParserName)
	encoder.text(result.ParserVersion)
	encoder.text(result.Status)
	encoder.nullableText(nullableStringFromPtr(result.RequestModel))
	encoder.nullableText(nullableStringFromPtr(result.ResponseModel))
	encoder.nullableInteger(nullableInt64FromBoolPtr(result.RequestedStream))
	encoder.nullableInteger(nullableInt64FromBoolPtr(result.ObservedStream))
	encoder.nullableText(nullableStringFromPtr(result.ResponseID))
	encoder.nullableInteger(nullableInt64FromPtr(result.UsageInput))
	encoder.nullableInteger(nullableInt64FromPtr(result.UsageOutput))
	encoder.nullableInteger(nullableInt64FromPtr(result.UsageTotal))
	encoder.nullableText(nullableStringFromPtr(result.ErrorType))
	encoder.nullableText(nullableStringFromPtr(result.ErrorCode))
	encoder.nullableInteger(nullableInt64FromIntPtr(result.MessageCount))
	encoder.nullableInteger(nullableInt64FromIntPtr(result.ToolCallCount))
	encoder.nullableInteger(nullableInt64FromBoolPtr(result.HasToolCall))
	encoder.ciphertextDigest(sha256OrNil(result.ParsedJSONEnc))
	encoder.integer(result.ParsedAtNS)
}

func appendV3CaptureRetentionAndTimeline(encoder *digestEncoder, meta captureblock.Meta, timelineComp, timelineLen sql.NullInt64, timelineDigest []byte) {
	for _, body := range meta.Bodies {
		var tlComplete int64
		if body.StreamTimelineComplete {
			tlComplete = 1
		}
		encoder.text("retention")
		encoder.text(body.Stage)
		encoder.text(body.RetentionState)
		encoder.integer(body.StreamEventCount)
		encoder.integer(tlComplete)
	}
	encoder.text("timeline")
	encoder.nullableInteger(timelineComp)
	encoder.nullableInteger(timelineLen)
	encoder.ciphertextDigest(timelineDigest)
}

// auditFinalizedPayloadDigestV3InMem computes the exact audit_finalized digest
// directly from in-memory structures (ZERO DB queries!).
func auditFinalizedPayloadDigestV3InMem(
	record AuditRecord,
	finish AuditFinish,
	block CaptureBlock,
	parsed ParsedAudit,
	conversationID string,
	inlineEnv inlineEnvelopeInfo,
	contentMetas []cachedContentMeta,
	binaryMetas []cachedBinaryMeta,
) ([]byte, error) {
	captureDigest, err := capturePayloadDigestV3InMem(record, finish, block)
	if err != nil {
		return nil, err
	}
	meta, err := captureblock.DecodeMeta(finish.AuditID, record.StartedAtNS, block.MetaBin)
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: decode capture v3 meta: %w", err)
	}

	encoder := newDigestEncoder(auditFinalizedPayloadDomainV3)
	encoder.text(finish.AuditID)
	encoder.text("capture")
	encoder.field(captureDigest)
	encoder.text("parsed")
	appendParsedResultFields(encoder, parsed.Result)

	if parsed.Turn != nil {
		turn := *parsed.Turn
		encoder.text("has_turn")
		encoder.integer(1)
		for _, value := range []string{turn.AuditID, conversationID, turn.RequestLayout, turn.ResponseLayout, "verified"} {
			encoder.text(value)
		}
		for _, value := range [][]byte{
			turn.RequestEnvelopeHash, turn.ResponseEnvelopeHash,
			turn.RequestSequenceHash, turn.ResponseSequenceHash,
			turn.RequestReconstructionHash, turn.ResponseReconstructionHash,
		} {
			encoder.field(value)
		}
		encoder.integer(int64(len(turn.RequestRefs)))
		encoder.integer(int64(len(turn.ResponseRefs)))
		encoder.nullableText(nullableStringFromValue(turn.PreviousResponseID))
		encoder.nullableText(nullableStringFromValue(turn.ResponseID))
		encoder.integer(turn.CreatedAtNS)
		appendRefsDigest(encoder, "request_ref", turn.RequestRefs)
		appendRefsDigest(encoder, "response_ref", turn.ResponseRefs)
		if inlineEnv.Present {
			encoder.text("inline_response_envelope")
			encoder.integer(int64(inlineEnv.Comp))
			encoder.integer(int64(inlineEnv.Len))
			encoder.ciphertextDigest(inlineEnv.Digest)
		} else {
			encoder.text("stored_response_envelope")
		}

		// Sort content objects by object_hash.
		sortedContent := make([]cachedContentMeta, len(contentMetas))
		copy(sortedContent, contentMetas)
		sort.Slice(sortedContent, func(i, j int) bool {
			return bytes.Compare(sortedContent[i].Hash[:], sortedContent[j].Hash[:]) < 0
		})
		for _, obj := range sortedContent {
			encoder.text("content_object")
			encoder.field(obj.Hash[:])
			encoder.field(obj.SemanticHash[:])
			encoder.text(obj.Kind)
			encoder.text(obj.Compression)
			encoder.integer(obj.PlaintextLength)
			encoder.integer(obj.EncodedLength)
			encoder.field(obj.DataDigest[:])
		}
		// Match appendObjectReferenceDigest batching & ordering:
		// for each object in sorted order, all binary_refs then all external_refs
		// within each graphHashQueryBatch slice!
		for start := 0; start < len(sortedContent); start += graphHashQueryBatch {
			end := min(start+graphHashQueryBatch, len(sortedContent))
			for _, obj := range sortedContent[start:end] {
				for _, bref := range obj.BinaryRefs {
					encoder.text("binary_ref")
					encoder.field(obj.Hash[:])
					encoder.text(bref.JSONPointer)
					encoder.field(bref.BinaryHash[:])
					encoder.text(bref.MediaType)
					encoder.text(bref.Encoding)
				}
			}
			for _, obj := range sortedContent[start:end] {
				for _, eref := range obj.ExternalRefs {
					encoder.text("external_ref")
					encoder.field(obj.Hash[:])
					encoder.text(eref.JSONPointer)
					encoder.text(eref.Kind)
					encoder.field(eref.ValueHash[:])
					encoder.ciphertextDigest(eref.ValueEncDigest[:])
				}
			}
		}

		sortedBin := make([]cachedBinaryMeta, len(binaryMetas))
		copy(sortedBin, binaryMetas)
		sort.Slice(sortedBin, func(i, j int) bool {
			return bytes.Compare(sortedBin[i].Hash[:], sortedBin[j].Hash[:]) < 0
		})
		for _, bin := range sortedBin {
			encoder.text("binary_object")
			encoder.field(bin.Hash[:])
			encoder.text(bin.MediaType)
			encoder.text(bin.Compression)
			encoder.integer(bin.PlaintextLength)
			encoder.integer(bin.EncodedLength)
			encoder.ciphertextDigest(bin.DataDigest[:])
		}
	} else {
		encoder.text("has_turn")
		encoder.integer(0)
	}

	appendV3CaptureRetentionAndTimeline(
		encoder,
		meta,
		nullableInt64FromInt16Ptr(block.TimelineComp),
		nullableInt64FromInt32Ptr(block.TimelineLen),
		sha256OrNil(block.TimelineEnc),
	)
	return encoder.sum(), nil
}

// auditFinalizedPayloadDigestV3 re-derives the audit_finalized digest from
// PostgreSQL rows during VerifyIntegrityPayloads and archive re-verification.
func auditFinalizedPayloadDigestV3(ctx context.Context, transaction dbTransaction, cache *integrityGraphCache, auditID string) ([]byte, error) {
	if cache == nil {
		cache = newIntegrityGraphCache()
	}
	captureDigest, err := capturePayloadDigestV3(ctx, transaction, auditID)
	if err != nil {
		return nil, err
	}
	encoder := newDigestEncoder(auditFinalizedPayloadDomainV3)
	encoder.text(auditID)
	encoder.text("capture")
	encoder.field(captureDigest)
	encoder.text("parsed")
	if err := appendParsedResultDigest(ctx, transaction, encoder, auditID); err != nil {
		return nil, err
	}

	var turnID, conversationID, requestLayout, responseLayout, reconstructionStatus string
	var requestEnvelopeHash, responseEnvelopeHash, requestSequenceHash, responseSequenceHash []byte
	var requestReconstructionHash, responseReconstructionHash []byte
	var requestCount, responseCount, createdAt int64
	var previousResponseID, responseID sql.NullString
	var respEnvComp, respEnvLen sql.NullInt64
	var respEnvDigest []byte
	err = transaction.QueryRowContext(ctx, `
SELECT turn_id, conversation_id, request_layout, response_layout,
       request_envelope_hash, response_envelope_hash,
       request_item_count, response_item_count,
       request_sequence_hash, response_sequence_hash,
       request_reconstruction_hash, response_reconstruction_hash,
       reconstruction_status, previous_response_id, response_id, created_at_ns,
       response_envelope_comp, response_envelope_len,
       CASE WHEN octet_length(response_envelope_enc) > 0 THEN sha256(response_envelope_enc) END
FROM turns
WHERE audit_id = $1`, auditID).Scan(
		&turnID, &conversationID, &requestLayout, &responseLayout,
		&requestEnvelopeHash, &responseEnvelopeHash,
		&requestCount, &responseCount,
		&requestSequenceHash, &responseSequenceHash,
		&requestReconstructionHash, &responseReconstructionHash,
		&reconstructionStatus, &previousResponseID, &responseID, &createdAt,
		&respEnvComp, &respEnvLen, &respEnvDigest,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("postgres integrity: read audit_finalized turn: %w", err)
	}
	if errors.Is(err, sql.ErrNoRows) {
		encoder.text("has_turn")
		encoder.integer(0)
	} else {
		encoder.text("has_turn")
		encoder.integer(1)
		for _, value := range []string{turnID, conversationID, requestLayout, responseLayout, reconstructionStatus} {
			encoder.text(value)
		}
		for _, value := range [][]byte{
			requestEnvelopeHash, responseEnvelopeHash,
			requestSequenceHash, responseSequenceHash,
			requestReconstructionHash, responseReconstructionHash,
		} {
			encoder.field(value)
		}
		encoder.integer(requestCount)
		encoder.integer(responseCount)
		encoder.nullableText(previousResponseID)
		encoder.nullableText(responseID)
		encoder.integer(createdAt)

		requestRefs, err := loadRequestRefs(transaction, turnID, cache.refs, make(map[string]bool))
		if err != nil {
			return nil, err
		}
		responseRefs, err := loadResponseRefs(transaction, turnID)
		if err != nil {
			return nil, err
		}
		appendRefsDigest(encoder, "request_ref", requestRefs)
		appendRefsDigest(encoder, "response_ref", responseRefs)

		inlineResp := respEnvComp.Valid && respEnvLen.Valid && len(respEnvDigest) == 32
		if inlineResp {
			encoder.text("inline_response_envelope")
			encoder.integer(respEnvComp.Int64)
			encoder.integer(respEnvLen.Int64)
			encoder.ciphertextDigest(respEnvDigest)
		} else {
			encoder.text("stored_response_envelope")
		}

		hashes := [][]byte{requestEnvelopeHash}
		if !inlineResp {
			hashes = append(hashes, responseEnvelopeHash)
		}
		for _, ref := range requestRefs {
			hashes = append(hashes, ref.ObjectHash)
		}
		for _, ref := range responseRefs {
			hashes = append(hashes, ref.ObjectHash)
		}
		objects, err := readIntegrityObjects(ctx, transaction, cache, hashes)
		if err != nil {
			return nil, err
		}
		objectHashes := make([][]byte, 0, len(objects))
		for _, object := range objects {
			encoder.text("content_object")
			encoder.field(object.Hash)
			encoder.field(object.SemanticHash)
			encoder.text(object.Kind)
			encoder.text(object.Compression)
			encoder.integer(object.PlaintextLength)
			encoder.integer(object.EncodedLength)
			encoder.field(object.DataDigest)
			objectHashes = append(objectHashes, object.Hash)
		}
		if err := appendObjectReferenceDigest(ctx, transaction, encoder, objectHashes); err != nil {
			return nil, err
		}
		binaries, err := readGraphBinaryDigests(ctx, transaction, objectHashes)
		if err != nil {
			return nil, err
		}
		sort.Slice(binaries, func(left, right int) bool { return bytes.Compare(binaries[left].Hash, binaries[right].Hash) < 0 })
		for _, bin := range binaries {
			encoder.text("binary_object")
			encoder.field(bin.Hash)
			encoder.text(bin.MediaType)
			encoder.text(bin.Compression)
			encoder.integer(bin.PlaintextLength)
			encoder.integer(bin.EncodedLength)
			encoder.ciphertextDigest(bin.DataDigest)
		}
	}

	var startedAt int64
	var metaBin, timelineDigest []byte
	var timelineComp, timelineLen sql.NullInt64
	if err := transaction.QueryRowContext(ctx, `
SELECT a.started_at_ns, b.meta_bin, b.timeline_comp, b.timeline_len,
       CASE WHEN octet_length(b.timeline_enc) > 0 THEN sha256(b.timeline_enc) END
FROM audit_records AS a
JOIN audit_capture_blocks AS b ON b.audit_id = a.audit_id
WHERE a.audit_id = $1`, auditID).Scan(&startedAt, &metaBin, &timelineComp, &timelineLen, &timelineDigest); err != nil {
		return nil, fmt.Errorf("postgres integrity: read capture v3 retention: %w", err)
	}
	meta, err := captureblock.DecodeMeta(auditID, startedAt, metaBin)
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: decode capture v3 retention meta: %w", err)
	}
	appendV3CaptureRetentionAndTimeline(encoder, meta, timelineComp, timelineLen, timelineDigest)
	return encoder.sum(), nil
}

// buildInlineIntegrityObject builds a synthetic integrityObject for a turn
// whose response envelope is stored inline (used by legacy semantic_compacted
// events on v3 turns).
func buildInlineIntegrityObject(hash []byte, compCode int16, plainLen int32, dataDigest []byte) (integrityObject, error) {
	compName, err := bodycodec.CompressionName(compCode)
	if err != nil {
		return integrityObject{}, fmt.Errorf("postgres integrity: inline response envelope compression: %w", err)
	}
	return integrityObject{
		Hash:            bytes.Clone(hash),
		SemanticHash:    bytes.Clone(hash),
		Kind:            "response_envelope",
		Compression:     compName,
		PlaintextLength: int64(plainLen),
		EncodedLength:   0,
		DataDigest:      bytes.Clone(dataDigest),
	}, nil
}

// encodeInflightPayload encodes the minimal immutable AuditRecord metadata
// stored in audit_inflight while a capture v3 audit is in flight, so startup
// crash recovery can promote an interrupted audit into audit_records.
func encodeInflightPayload(record AuditRecord) []byte {
	var buf bytes.Buffer
	writeStr := func(s string) {
		var hdr [4]byte
		hdr[0] = byte(len(s) >> 24)
		hdr[1] = byte(len(s) >> 16)
		hdr[2] = byte(len(s) >> 8)
		hdr[3] = byte(len(s))
		buf.Write(hdr[:])
		buf.WriteString(s)
	}
	writeBytes := func(b []byte) {
		var hdr [4]byte
		hdr[0] = byte(len(b) >> 24)
		hdr[1] = byte(len(b) >> 16)
		hdr[2] = byte(len(b) >> 8)
		hdr[3] = byte(len(b))
		buf.Write(hdr[:])
		buf.Write(b)
	}
	buf.WriteByte(1) // version 1
	writeStr(record.RouteID)
	writeStr(record.Protocol)
	writeStr(record.ParserName)
	writeStr(record.Method)
	writeStr(record.Path)
	writeStr(record.Mode)
	writeBytes(record.APIKeyFPR)
	writeBytes(record.UserAgentEnc)
	return buf.Bytes()
}

func decodeInflightPayload(auditID string, startedAtNS int64, data []byte) (AuditRecord, error) {
	if len(data) < 1 || data[0] != 1 {
		return AuditRecord{}, errors.New("postgres: invalid audit_inflight payload version")
	}
	pos := 1
	readBytes := func() ([]byte, error) {
		if pos+4 > len(data) {
			return nil, errors.New("postgres: truncated audit_inflight payload")
		}
		n := int(data[pos])<<24 | int(data[pos+1])<<16 | int(data[pos+2])<<8 | int(data[pos+3])
		pos += 4
		if n < 0 || pos+n > len(data) {
			return nil, errors.New("postgres: invalid audit_inflight field length")
		}
		out := bytes.Clone(data[pos : pos+n])
		pos += n
		return out, nil
	}
	readStr := func() (string, error) {
		b, err := readBytes()
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	routeID, err := readStr()
	if err != nil {
		return AuditRecord{}, err
	}
	protocol, err := readStr()
	if err != nil {
		return AuditRecord{}, err
	}
	parserName, err := readStr()
	if err != nil {
		return AuditRecord{}, err
	}
	method, err := readStr()
	if err != nil {
		return AuditRecord{}, err
	}
	path, err := readStr()
	if err != nil {
		return AuditRecord{}, err
	}
	mode, err := readStr()
	if err != nil {
		return AuditRecord{}, err
	}
	apiKeyFPR, err := readBytes()
	if err != nil {
		return AuditRecord{}, err
	}
	userAgentEnc, err := readBytes()
	if err != nil {
		return AuditRecord{}, err
	}
	return AuditRecord{
		AuditID:        auditID,
		StartedAtNS:    startedAtNS,
		RouteID:        routeID,
		Protocol:       protocol,
		ParserName:     parserName,
		Method:         method,
		Path:           path,
		Mode:           mode,
		ForwardStatus:  storage.ForwardInProgress,
		CaptureStatus:  storage.CapturePending,
		ParseStatus:    storage.ParsePending,
		CallerStatus:   storage.CallerNone,
		APIKeyFPR:      apiKeyFPR,
		CaptureVersion: storage.CaptureVersion3,
		UserAgentEnc:   userAgentEnc,
	}, nil
}
