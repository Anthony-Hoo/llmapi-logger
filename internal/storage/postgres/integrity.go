package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"sort"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

const (
	integrityCaptureFinalized     = "capture_finalized"
	integritySemanticCompacted    = "semantic_compacted"
	integrityReconstructionFailed = "reconstruction_failed"
	capturePayloadDomain          = "llmapi-logger/capture-payload/v1\x00"
	capturePayloadDomainV2        = "llmapi-logger/capture-payload/v2\x00"
	semanticPayloadDomain         = "llmapi-logger/semantic-payload/v1\x00"
	reconstructionFailureDomain   = "llmapi-logger/reconstruction-failure/v1\x00"
)

// EnableIntegrity derives the event-chain signer from the audit master key
// and verifies the recorded event chain before accepting new audit writes. It
// is intended to run during startup immediately after Open.
//
// It checks only what the event count bounds: MAC linkage across the chain and
// the presence of an event for every terminal audit and every turn. Re-deriving
// each event's payload digest has to walk the whole turn graph behind that
// event, which grows with conversation depth rather than event count, so it is
// split into VerifyIntegrityPayloads for the caller to run once serving.
func (store *Store) EnableIntegrity(ctx context.Context, masterKey []byte) error {
	if ctx == nil {
		return errors.New("postgres: nil integrity context")
	}
	if store == nil || store.isClosed() {
		return ErrClosed
	}
	signer, err := security.NewIntegritySigner(masterKey)
	if err != nil {
		return err
	}
	lastMAC, err := verifyIntegrityChain(ctx, store.readerDB, signer)
	if err != nil {
		store.healthy.Store(false)
		return err
	}
	if store.caches != nil {
		store.caches.integrity.Seed(lastMAC)
	}
	store.integrity.Store(signer)
	return nil
}

func (store *Store) IntegrityEnabled() bool {
	return store != nil && store.integrity.Load() != nil
}

// VerifyIntegrityPayloads re-derives the signed payload of every recorded event
// from the audit rows it still covers and compares it against the digest stored
// when the event was appended. EnableIntegrity proves the chain itself was not
// rewritten; this proves the rows underneath it did not change.
//
// It reads through the reader pool because the writer pool holds a single
// connection: a pass measured in minutes on the writer would stall every audit
// write for its duration. The outcome is sticky, since the writer resets the
// general health flag on each committed batch.
func (store *Store) VerifyIntegrityPayloads(ctx context.Context) error {
	if ctx == nil {
		return errors.New("postgres: nil integrity context")
	}
	if store == nil || store.isClosed() {
		return ErrClosed
	}
	if err := verifyIntegrityPayloads(ctx, store.readerDB, schemaLive); err != nil {
		// Shutdown cancels the context and tears down the reader pool
		// mid-pass. That is an interrupted verification, not a detected
		// mismatch, and must not leave the store permanently unhealthy.
		if ctx.Err() == nil && !store.isClosed() {
			store.payloadState.Store(integrityPayloadsFailed)
		}
		return err
	}
	// A concurrent writer may have detected corruption after this read-only
	// snapshot began. Success must never clear a failure already observed by
	// another verifier or an object identity check.
	store.payloadState.CompareAndSwap(integrityPayloadsPending, integrityPayloadsVerified)
	return nil
}

type integrityEvent struct {
	Sequence      int64
	AuditID       string
	EventType     string
	PreviousMAC   []byte
	PayloadDigest []byte
	EventMAC      []byte
	CreatedAtNS   int64
}

func appendIntegrityEvent(transaction dbTransaction, signer *security.IntegritySigner, auditID, eventType string, payloadDigest []byte, createdAtNS int64) error {
	return appendIntegrityEventCached(transaction, nil, signer, auditID, eventType, payloadDigest, createdAtNS)
}

func verifyIntegrityChain(ctx context.Context, database *sql.DB, signer *security.IntegritySigner) ([]byte, error) {
	transaction, err := database.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: begin verification: %w", err)
	}
	defer transaction.Rollback()
	lastMAC, err := verifyIntegrityChainTransactionTail(ctx, transaction, signer)
	if err != nil {
		return nil, err
	}
	if err := transaction.Commit(); err != nil {
		return nil, err
	}
	return lastMAC, nil
}

func verifyIntegrityChainTransaction(ctx context.Context, transaction dbTransaction, signer *security.IntegritySigner) error {
	_, err := verifyIntegrityChainTransactionTail(ctx, transaction, signer)
	return err
}

// verifyIntegrityChainTransactionTail streams integrity_events in O(1) RAM,
// verifies every HMAC link, checks missing-event invariants (accepting v3's
// single audit_finalized event), and returns the chain's last event_mac so
// EnableIntegrity can seed integrityTailCache.
func verifyIntegrityChainTransactionTail(ctx context.Context, transaction dbTransaction, signer *security.IntegritySigner) ([]byte, error) {
	rows, err := transaction.QueryContext(ctx, `
SELECT sequence, audit_id, event_type, previous_mac,
       payload_digest, event_mac, created_at_ns
FROM integrity_events
ORDER BY sequence`)
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: read events: %w", err)
	}
	var previous []byte
	for rows.Next() {
		var event integrityEvent
		if err := rows.Scan(
			&event.Sequence,
			&event.AuditID,
			&event.EventType,
			&event.PreviousMAC,
			&event.PayloadDigest,
			&event.EventMAC,
			&event.CreatedAtNS,
		); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("postgres integrity: scan event: %w", err)
		}
		if !bytes.Equal(event.PreviousMAC, previous) ||
			!signer.Verify(event.PreviousMAC, event.AuditID, event.EventType, event.PayloadDigest, event.EventMAC, event.CreatedAtNS) {
			_ = rows.Close()
			return nil, errors.New("postgres integrity: event chain verification failed")
		}
		previous = append(previous[:0], event.EventMAC...)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("postgres integrity: close events: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres integrity: iterate events: %w", err)
	}
	var missingCapture int
	if err := transaction.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM audit_records AS a
WHERE a.ended_at_ns IS NOT NULL
  AND NOT EXISTS (
      SELECT 1 FROM integrity_events AS e
      WHERE e.audit_id = a.audit_id AND e.event_type IN ('capture_finalized', 'audit_finalized')
  )`).Scan(&missingCapture); err != nil {
		return nil, fmt.Errorf("postgres integrity: count missing capture events: %w", err)
	}
	if missingCapture != 0 {
		return nil, errors.New("postgres integrity: terminal audits are missing capture events")
	}
	var missingSemantic int
	if err := transaction.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM turns AS t
WHERE NOT EXISTS (
    SELECT 1 FROM integrity_events AS e
    WHERE e.audit_id = t.audit_id AND e.event_type IN ('semantic_compacted', 'audit_finalized')
)`).Scan(&missingSemantic); err != nil {
		return nil, fmt.Errorf("postgres integrity: count missing semantic events: %w", err)
	}
	if missingSemantic != 0 {
		return nil, errors.New("postgres integrity: turns are missing semantic events")
	}
	return bytes.Clone(previous), nil
}

// payloadTarget is one event the payload pass has to re-derive, carrying the
// conversation its audit belongs to so the pass can group by turn graph.
type payloadTarget struct {
	AuditID        string
	EventType      string
	PayloadDigest  []byte
	ConversationID string
}

func verifyIntegrityPayloads(ctx context.Context, database *sql.DB, schema digestSchema) error {
	transaction, err := database.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return fmt.Errorf("postgres integrity: begin payload verification: %w", err)
	}
	defer transaction.Rollback()
	if err := verifyIntegrityPayloadsTransaction(ctx, transaction, schema); err != nil {
		return err
	}
	return transaction.Commit()
}

// verifyIntegrityPayloadsTransaction re-derives every event's payload digest.
// schema names the tables it reads: schemaLive is a store opened by the proxy,
// schemaBaseline the offline import target, which holds the 001 tables alone
// and so has no capture_version column (D.3, E.3).
func verifyIntegrityPayloadsTransaction(ctx context.Context, transaction dbTransaction, schema digestSchema) error {
	// Only events whose audit still exists carry rows to re-derive from;
	// retention removes the audit behind older events but keeps the chain.
	// Ordering by conversation lets one cache serve a whole turn chain,
	// because a turn's ancestors never live in another conversation.
	rows, err := transaction.QueryContext(ctx, `
SELECT e.audit_id, e.event_type, e.payload_digest, COALESCE(t.conversation_id, '')
FROM integrity_events AS e
JOIN audit_records AS a ON a.audit_id = e.audit_id
LEFT JOIN turns AS t ON t.audit_id = e.audit_id
ORDER BY COALESCE(t.conversation_id, ''), e.sequence`)
	if err != nil {
		return fmt.Errorf("postgres integrity: read payload targets: %w", err)
	}
	// Drained before the per-event queries below, which reuse this
	// transaction's single connection.
	var targets []payloadTarget
	for rows.Next() {
		var target payloadTarget
		if err := rows.Scan(&target.AuditID, &target.EventType, &target.PayloadDigest, &target.ConversationID); err != nil {
			_ = rows.Close()
			return fmt.Errorf("postgres integrity: scan payload target: %w", err)
		}
		targets = append(targets, target)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("postgres integrity: close payload targets: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("postgres integrity: iterate payload targets: %w", err)
	}

	cache := newIntegrityGraphCache()
	conversation := ""
	for index, target := range targets {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("postgres integrity: payload verification canceled: %w", err)
		}
		if index == 0 || target.ConversationID != conversation {
			conversation = target.ConversationID
			cache.reset()
		}
		current, err := integrityPayloadDigestFor(ctx, transaction, cache, target.AuditID, target.EventType, schema)
		if err != nil || !bytes.Equal(current, target.PayloadDigest) {
			return errors.New("postgres integrity: current audit payload verification failed")
		}
	}
	return nil
}

// integrityGraphCache memoizes the turn-graph reads that dominate payload
// verification. loadRequestRefs walks a turn's entire ancestor chain, so a
// cache living for one event alone re-derives every ancestor once per
// descendant and turns a K-turn conversation into O(K^2) chain walks. Parent
// turns never cross conversations, so resetting on a conversation boundary
// collapses that to O(K) while keeping peak memory bounded by the largest
// single conversation rather than by the whole database.
type integrityGraphCache struct {
	refs    map[string][]auditmodel.ObjectRef
	objects map[string]integrityObject
}

func newIntegrityGraphCache() *integrityGraphCache {
	return &integrityGraphCache{
		refs:    make(map[string][]auditmodel.ObjectRef),
		objects: make(map[string]integrityObject),
	}
}

func (cache *integrityGraphCache) reset() {
	if cache == nil {
		return
	}
	clear(cache.refs)
	clear(cache.objects)
}

// Every payload digest binds stored ciphertext only through its SHA-256, so the
// digest queries ask PostgreSQL for that hash instead of the ciphertext itself
// and the turn's whole context never travels to the process just to be hashed.
// The expression keeps the encoding the in-process hash had: a NULL or empty
// ciphertext yields NULL, which the encoder writes as an absent field rather
// than as the hash of the empty string. A LEFT JOIN with no matching row yields
// NULL as well, as a nil column did before.
//
//	CASE WHEN octet_length(column) > 0 THEN sha256(column) END

// integrityObject holds only what a payload digest consumes from a content
// object. DataDigest is the database-computed SHA-256 of the ciphertext, so
// caching a whole conversation's object set costs a digest per object.
type integrityObject struct {
	Hash            []byte
	SemanticHash    []byte
	Kind            string
	Compression     string
	PlaintextLength int64
	EncodedLength   int64
	DataDigest      []byte
}

// integrityBinary is the digest-only counterpart of auditmodel.StoredBinary.
type integrityBinary struct {
	Hash            []byte
	MediaType       string
	Compression     string
	PlaintextLength int64
	EncodedLength   int64
	DataDigest      []byte
}

// readIntegrityObjects mirrors readGraphObjects, including its sorted unique
// ordering, but serves repeats from the cache and reads only digests.
func readIntegrityObjects(ctx context.Context, transaction dbTransaction, cache *integrityGraphCache, hashes [][]byte) ([]integrityObject, error) {
	unique := uniqueHashes(hashes)
	missing := make([][]byte, 0, len(unique))
	for _, hash := range unique {
		if _, cached := cache.objects[hex.EncodeToString(hash)]; !cached {
			missing = append(missing, hash)
		}
	}
	for start := 0; start < len(missing); start += graphHashQueryBatch {
		end := min(start+graphHashQueryBatch, len(missing))
		arguments := make([]any, 0, end-start)
		for _, hash := range missing[start:end] {
			arguments = append(arguments, hash)
		}
		rows, err := transaction.QueryContext(ctx, `
SELECT object_hash, semantic_hash, kind, compression,
       plaintext_length, encoded_length,
       CASE WHEN octet_length(data_enc) > 0 THEN sha256(data_enc) END
FROM content_objects
WHERE object_hash IN (`+placeholders(len(arguments))+`)`, arguments...)
		if err != nil {
			return nil, fmt.Errorf("postgres integrity: read graph content objects: %w", err)
		}
		for rows.Next() {
			var object integrityObject
			if err := rows.Scan(
				&object.Hash,
				&object.SemanticHash,
				&object.Kind,
				&object.Compression,
				&object.PlaintextLength,
				&object.EncodedLength,
				&object.DataDigest,
			); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("postgres integrity: scan graph content object: %w", err)
			}
			object.Hash = cloneBytes(object.Hash)
			object.SemanticHash = cloneBytes(object.SemanticHash)
			object.DataDigest = cloneBytes(object.DataDigest)
			cache.objects[hex.EncodeToString(object.Hash)] = object
		}
		if err := closeRows(rows); err != nil {
			return nil, err
		}
	}
	result := make([]integrityObject, 0, len(unique))
	for _, hash := range unique {
		object, cached := cache.objects[hex.EncodeToString(hash)]
		if !cached {
			return nil, errors.New("postgres integrity: turn graph references a missing content object")
		}
		result = append(result, object)
	}
	return result, nil
}

// integrityPayloadDigest derives the payload digest of one event on a live
// store.
func integrityPayloadDigest(ctx context.Context, transaction dbTransaction, cache *integrityGraphCache, auditID, eventType string) ([]byte, error) {
	return integrityPayloadDigestFor(ctx, transaction, cache, auditID, eventType, schemaLive)
}

func integrityPayloadDigestFor(ctx context.Context, transaction dbTransaction, cache *integrityGraphCache, auditID, eventType string, schema digestSchema) ([]byte, error) {
	switch eventType {
	case integrityCaptureFinalized:
		return capturePayloadDigestFor(ctx, transaction, auditID, schema)
	case integritySemanticCompacted:
		return semanticPayloadDigestForSchema(ctx, transaction, cache, auditID, schema)
	case integrityReconstructionFailed:
		return reconstructionFailurePayloadDigestForSchema(ctx, transaction, auditID, schema)
	case integrityAuditFinalized:
		return auditFinalizedPayloadDigestV3(ctx, transaction, cache, auditID)
	default:
		return nil, errors.New("postgres integrity: unsupported event type")
	}
}

type digestEncoder struct {
	digest hash.Hash
}

func newDigestEncoder(domain string) *digestEncoder {
	digest := sha256.New()
	_, _ = digest.Write([]byte(domain))
	return &digestEncoder{digest: digest}
}

func (encoder *digestEncoder) field(value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = encoder.digest.Write(length[:])
	_, _ = encoder.digest.Write(value)
}

func (encoder *digestEncoder) text(value string) { encoder.field([]byte(value)) }

func (encoder *digestEncoder) integer(value int64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], uint64(value))
	encoder.field(encoded[:])
}

func (encoder *digestEncoder) nullableInteger(value sql.NullInt64) {
	if !value.Valid {
		encoder.field(nil)
		return
	}
	encoder.integer(value.Int64)
}

func (encoder *digestEncoder) nullableText(value sql.NullString) {
	if !value.Valid {
		encoder.field(nil)
		return
	}
	encoder.text(value.String)
}

// ciphertextDigest writes a ciphertext hash the query already computed with
// the CASE/sha256 expression above. NULL, for an absent or empty ciphertext,
// is written as an absent field.
func (encoder *digestEncoder) ciphertextDigest(digest []byte) { encoder.field(digest) }

func (encoder *digestEncoder) sum() []byte { return encoder.digest.Sum(nil) }

func capturePayloadDigest(ctx context.Context, transaction dbTransaction, auditID string) ([]byte, error) {
	encoder := newDigestEncoder(capturePayloadDomain)
	encoder.text(auditID)
	var startedAt, endedAt int64
	var routeID, protocol, parserName, method, path, mode, forwardStatus, captureStatus string
	var requestURIDigest []byte
	var statusCode, ttft sql.NullInt64
	var blockedBy, blockCode, errorCode, requestID sql.NullString
	if err := transaction.QueryRowContext(ctx, `
SELECT started_at_ns, ended_at_ns, route_id, protocol, parser_name,
       method, path,
       CASE WHEN octet_length(request_uri_enc) > 0 THEN sha256(request_uri_enc) END,
       mode, status_code, ttft_ns,
       forward_status, capture_status, blocked_by, block_code, error_code,
       newapi_request_id
FROM audit_records
WHERE audit_id = $1`, auditID).Scan(
		&startedAt, &endedAt, &routeID, &protocol, &parserName,
		&method, &path, &requestURIDigest, &mode, &statusCode, &ttft,
		&forwardStatus, &captureStatus, &blockedBy, &blockCode, &errorCode,
		&requestID,
	); err != nil {
		return nil, fmt.Errorf("postgres integrity: read capture audit: %w", err)
	}
	encoder.integer(startedAt)
	encoder.integer(endedAt)
	for _, value := range []string{routeID, protocol, parserName, method, path, mode, forwardStatus, captureStatus} {
		encoder.text(value)
	}
	encoder.ciphertextDigest(requestURIDigest)
	encoder.nullableInteger(statusCode)
	encoder.nullableInteger(ttft)
	encoder.nullableText(blockedBy)
	encoder.nullableText(blockCode)
	encoder.nullableText(errorCode)
	encoder.nullableText(requestID)

	stageRows, err := transaction.QueryContext(ctx, `
SELECT stage, state, proto, method, host, status_code, content_length,
       started_at_ns, ended_at_ns, error_code
FROM http_stages
WHERE audit_id = $1
ORDER BY `+stageOrderSQL, auditID)
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: read capture stages: %w", err)
	}
	for stageRows.Next() {
		var stage, state, proto, stageMethod, host string
		var stageStatus, contentLength, stageEnded sql.NullInt64
		var stageStarted int64
		var stageError sql.NullString
		if err := stageRows.Scan(&stage, &state, &proto, &stageMethod, &host, &stageStatus, &contentLength, &stageStarted, &stageEnded, &stageError); err != nil {
			_ = stageRows.Close()
			return nil, err
		}
		encoder.text("stage")
		for _, value := range []string{stage, state, proto, stageMethod, host} {
			encoder.text(value)
		}
		encoder.nullableInteger(stageStatus)
		encoder.nullableInteger(contentLength)
		encoder.integer(stageStarted)
		encoder.nullableInteger(stageEnded)
		encoder.nullableText(stageError)
	}
	if err := closeRows(stageRows); err != nil {
		return nil, err
	}

	headerRows, err := transaction.QueryContext(ctx, `
SELECT stage, kind, name, value_index, value_length,
       CASE WHEN octet_length(value_enc) > 0 THEN sha256(value_enc) END
FROM http_headers
WHERE audit_id = $1
ORDER BY `+stageOrderSQL+`, kind, name, value_index`, auditID)
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: read capture headers: %w", err)
	}
	for headerRows.Next() {
		var stage, kind, name string
		var index, length int64
		var valueDigest []byte
		if err := headerRows.Scan(&stage, &kind, &name, &index, &length, &valueDigest); err != nil {
			_ = headerRows.Close()
			return nil, err
		}
		encoder.text("header")
		encoder.text(stage)
		encoder.text(kind)
		encoder.text(name)
		encoder.integer(index)
		encoder.integer(length)
		encoder.ciphertextDigest(valueDigest)
	}
	if err := closeRows(headerRows); err != nil {
		return nil, err
	}

	bodyRows, err := transaction.QueryContext(ctx, `
SELECT stage, source_stage, observed_length, sha256, hash_complete,
       eof_seen, state, first_observed_at_ns, last_observed_at_ns, error_code
FROM body_streams
WHERE audit_id = $1
ORDER BY `+stageOrderSQL, auditID)
	if err != nil {
		return nil, fmt.Errorf("postgres integrity: read capture bodies: %w", err)
	}
	for bodyRows.Next() {
		var stage, sourceStage, state string
		var observed int64
		var digest []byte
		var hashComplete, eofSeen int64
		var first, last sql.NullInt64
		var bodyError sql.NullString
		if err := bodyRows.Scan(&stage, &sourceStage, &observed, &digest, &hashComplete, &eofSeen, &state, &first, &last, &bodyError); err != nil {
			_ = bodyRows.Close()
			return nil, err
		}
		encoder.text("body")
		encoder.text(stage)
		encoder.text(sourceStage)
		encoder.integer(observed)
		encoder.field(digest)
		encoder.integer(hashComplete)
		encoder.integer(eofSeen)
		encoder.text(state)
		encoder.nullableInteger(first)
		encoder.nullableInteger(last)
		encoder.nullableText(bodyError)
	}
	if err := closeRows(bodyRows); err != nil {
		return nil, err
	}
	return encoder.sum(), nil
}

// semanticPayloadDigest derives the digest signed by a semantic_compacted
// event. The cache is shared across every event of one conversation on the
// verification path and single-use on the write path; either way the emitted
// byte sequence is identical, which is what makes the two comparable.
func semanticPayloadDigest(ctx context.Context, transaction dbTransaction, cache *integrityGraphCache, auditID string) ([]byte, error) {
	return semanticPayloadDigestForSchema(ctx, transaction, cache, auditID, schemaLive)
}

func semanticPayloadDigestForSchema(ctx context.Context, transaction dbTransaction, cache *integrityGraphCache, auditID string, schema digestSchema) ([]byte, error) {
	if cache == nil {
		cache = newIntegrityGraphCache()
	}
	encoder := newDigestEncoder(semanticPayloadDomain)
	encoder.text(auditID)
	if err := appendParsedResultDigest(ctx, transaction, encoder, auditID); err != nil {
		return nil, err
	}
	var turnID, conversationID, requestLayout, responseLayout, reconstructionStatus string
	var requestEnvelopeHash, responseEnvelopeHash, requestSequenceHash, responseSequenceHash []byte
	var requestReconstructionHash, responseReconstructionHash []byte
	var requestCount, responseCount, createdAt int64
	var previousResponseID, responseID sql.NullString
	var respEnvComp, respEnvLen sql.NullInt64
	var respEnvDigest, refsBin []byte
	var captureVersion, auditStartedAt int64
	if schema == schemaLive {
		if err := transaction.QueryRowContext(ctx, `
SELECT t.turn_id, t.conversation_id, t.request_layout, t.response_layout,
       t.request_envelope_hash, t.response_envelope_hash,
       t.request_item_count, t.response_item_count,
       t.request_sequence_hash, t.response_sequence_hash,
       t.request_reconstruction_hash, t.response_reconstruction_hash,
       t.reconstruction_status, t.previous_response_id, t.response_id, t.created_at_ns,
       t.refs_bin, t.response_envelope_comp, t.response_envelope_len,
       CASE WHEN octet_length(t.response_envelope_enc) > 0 THEN sha256(t.response_envelope_enc) END,
       a.capture_version, a.started_at_ns
FROM turns AS t
JOIN audit_records AS a ON a.audit_id = t.audit_id
WHERE t.audit_id = $1`, auditID).Scan(
			&turnID, &conversationID, &requestLayout, &responseLayout,
			&requestEnvelopeHash, &responseEnvelopeHash,
			&requestCount, &responseCount,
			&requestSequenceHash, &responseSequenceHash,
			&requestReconstructionHash, &responseReconstructionHash,
			&reconstructionStatus, &previousResponseID, &responseID, &createdAt,
			&refsBin, &respEnvComp, &respEnvLen, &respEnvDigest,
			&captureVersion, &auditStartedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres integrity: read semantic turn: %w", err)
		}
	} else {
		if err := transaction.QueryRowContext(ctx, `
SELECT turn_id, conversation_id, request_layout, response_layout,
       request_envelope_hash, response_envelope_hash,
       request_item_count, response_item_count,
       request_sequence_hash, response_sequence_hash,
       request_reconstruction_hash, response_reconstruction_hash,
       reconstruction_status, previous_response_id, response_id, created_at_ns
FROM turns
WHERE audit_id = $1`, auditID).Scan(
			&turnID, &conversationID, &requestLayout, &responseLayout,
			&requestEnvelopeHash, &responseEnvelopeHash,
			&requestCount, &responseCount,
			&requestSequenceHash, &responseSequenceHash,
			&requestReconstructionHash, &responseReconstructionHash,
			&reconstructionStatus, &previousResponseID, &responseID, &createdAt,
		); err != nil {
			return nil, fmt.Errorf("postgres integrity: read semantic turn: %w", err)
		}
	}
	for _, value := range []string{turnID, conversationID, requestLayout, responseLayout, reconstructionStatus} {
		encoder.text(value)
	}
	for _, value := range [][]byte{requestEnvelopeHash, responseEnvelopeHash, requestSequenceHash, responseSequenceHash, requestReconstructionHash, responseReconstructionHash} {
		encoder.field(value)
	}
	encoder.integer(requestCount)
	encoder.integer(responseCount)
	encoder.nullableText(previousResponseID)
	encoder.nullableText(responseID)
	encoder.integer(createdAt)

	requestRefs, err := loadRequestRefsForSchema(transaction, turnID, cache.refs, make(map[string]bool), schema)
	if err != nil {
		return nil, err
	}
	var responseRefs []auditmodel.ObjectRef
	if len(refsBin) > 0 {
		_, responseRefs, err = auditmodel.DecodeTurnRefsWithLimit(refsBin, maxAncestorReferenceRows, maxAncestorReferenceRows)
		if err != nil {
			return nil, err
		}
	} else {
		responseRefs, err = loadResponseRefsForSchema(transaction, turnID, schemaBaseline)
		if err != nil {
			return nil, err
		}
	}
	appendRefsDigest(encoder, "request_ref", requestRefs)
	appendRefsDigest(encoder, "response_ref", responseRefs)
	inlineResp := respEnvComp.Valid && respEnvLen.Valid && len(respEnvDigest) == 32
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
	if inlineResp {
		inlineObj, err := buildInlineIntegrityObject(responseEnvelopeHash, int16(respEnvComp.Int64), int32(respEnvLen.Int64), respEnvDigest)
		if err != nil {
			return nil, err
		}
		objects = append(objects, inlineObj)
		sort.Slice(objects, func(i, j int) bool { return bytes.Compare(objects[i].Hash, objects[j].Hash) < 0 })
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
		if !inlineResp || !bytes.Equal(object.Hash, responseEnvelopeHash) {
			objectHashes = append(objectHashes, object.Hash)
		}
	}
	if err := appendObjectReferenceDigest(ctx, transaction, encoder, objectHashes); err != nil {
		return nil, err
	}
	binaries, err := readGraphBinaryDigests(ctx, transaction, objectHashes)
	if err != nil {
		return nil, err
	}
	sort.Slice(binaries, func(left, right int) bool { return bytes.Compare(binaries[left].Hash, binaries[right].Hash) < 0 })
	for _, binary := range binaries {
		encoder.text("binary_object")
		encoder.field(binary.Hash)
		encoder.text(binary.MediaType)
		encoder.text(binary.Compression)
		encoder.integer(binary.PlaintextLength)
		encoder.integer(binary.EncodedLength)
		encoder.ciphertextDigest(binary.DataDigest)
	}
	if schema == schemaLive && captureVersion == storage.CaptureVersion3 {
		var metaBin, timelineDigest []byte
		var timelineComp, timelineLen sql.NullInt64
		if err := transaction.QueryRowContext(ctx, `
SELECT meta_bin, timeline_comp, timeline_len,
       CASE WHEN octet_length(timeline_enc) > 0 THEN sha256(timeline_enc) END
FROM audit_capture_blocks WHERE audit_id = $1`, auditID).Scan(&metaBin, &timelineComp, &timelineLen, &timelineDigest); err != nil {
			return nil, err
		}
		meta, err := captureblock.DecodeMeta(auditID, auditStartedAt, metaBin)
		if err != nil {
			return nil, err
		}
		appendV3CaptureRetentionAndTimeline(encoder, meta, timelineComp, timelineLen, timelineDigest)
		return encoder.sum(), nil
	}
	retentionRows, err := transaction.QueryContext(ctx, `
SELECT b.stage, b.retention_state, b.stream_event_count,
       b.stream_timeline_complete, t.compression,
       t.plaintext_length,
       CASE WHEN octet_length(t.timeline_enc) > 0 THEN sha256(t.timeline_enc) END
FROM body_streams AS b
LEFT JOIN stream_timelines AS t
  ON t.audit_id = b.audit_id AND t.stage = b.stage
WHERE b.audit_id = $1
ORDER BY CASE b.stage
    WHEN 'request_for_newapi_received_from_nginx' THEN 1
    WHEN 'request_sent_to_newapi' THEN 2
    WHEN 'response_received_from_newapi' THEN 3
    WHEN 'response_from_newapi_sent_to_nginx' THEN 4
    ELSE 5
END`, auditID)
	if err != nil {
		return nil, err
	}
	for retentionRows.Next() {
		var stage, retention string
		var eventCount, complete int64
		var compression sql.NullString
		var plaintextLength sql.NullInt64
		var timelineDigest []byte
		if err := retentionRows.Scan(&stage, &retention, &eventCount, &complete, &compression, &plaintextLength, &timelineDigest); err != nil {
			_ = retentionRows.Close()
			return nil, err
		}
		encoder.text("retention")
		encoder.text(stage)
		encoder.text(retention)
		encoder.integer(eventCount)
		encoder.integer(complete)
		encoder.nullableText(compression)
		encoder.nullableInteger(plaintextLength)
		encoder.ciphertextDigest(timelineDigest)
	}
	if err := closeRows(retentionRows); err != nil {
		return nil, err
	}
	return encoder.sum(), nil
}

func reconstructionFailurePayloadDigest(ctx context.Context, transaction dbTransaction, auditID string) ([]byte, error) {
	return reconstructionFailurePayloadDigestForSchema(ctx, transaction, auditID, schemaLive)
}

func reconstructionFailurePayloadDigestForSchema(ctx context.Context, transaction dbTransaction, auditID string, schema digestSchema) ([]byte, error) {
	encoder := newDigestEncoder(reconstructionFailureDomain)
	encoder.text(auditID)
	if schema == schemaLive {
		var captureVersion, startedAt int64
		var metaBin []byte
		if err := appendParsedResultDigestWithV3(ctx, transaction, encoder, auditID, &captureVersion, &startedAt, &metaBin); err != nil {
			return nil, err
		}
		if captureVersion == storage.CaptureVersion3 {
			meta, err := captureblock.DecodeMeta(auditID, startedAt, metaBin)
			if err != nil {
				return nil, err
			}
			for _, body := range meta.Bodies {
				encoder.text(body.Stage)
				encoder.integer(body.ObservedLength)
				encoder.field(body.SHA256)
				encoder.text(body.State)
				encoder.text(body.RetentionState)
				encoder.nullableText(nullableStringFromPtr(body.ErrorCode))
			}
			return encoder.sum(), nil
		}
	} else {
		if err := appendParsedResultDigest(ctx, transaction, encoder, auditID); err != nil {
			return nil, err
		}
	}
	rows, err := transaction.QueryContext(ctx, `
SELECT stage, observed_length, sha256, state, retention_state, error_code
FROM body_streams
WHERE audit_id = $1
ORDER BY `+stageOrderSQL, auditID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var stage, state, retention string
		var observed int64
		var digest []byte
		var errorCode sql.NullString
		if err := rows.Scan(&stage, &observed, &digest, &state, &retention, &errorCode); err != nil {
			_ = rows.Close()
			return nil, err
		}
		encoder.text(stage)
		encoder.integer(observed)
		encoder.field(digest)
		encoder.text(state)
		encoder.text(retention)
		encoder.nullableText(errorCode)
	}
	if err := closeRows(rows); err != nil {
		return nil, err
	}
	return encoder.sum(), nil
}

func appendParsedResultDigestWithV3(ctx context.Context, transaction dbTransaction, encoder *digestEncoder, auditID string, captureVersion, startedAt *int64, metaBin *[]byte) error {
	var parserName, parserVersion, status string
	var requestModel, responseModel, responseID, errorType, errorCode sql.NullString
	var requestedStream, observedStream, usageInput, usageOutput, usageTotal sql.NullInt64
	var messageCount, toolCallCount, hasToolCall sql.NullInt64
	var parsedJSONDigest []byte
	var parsedAt int64
	if err := transaction.QueryRowContext(ctx, `
SELECT p.parser_name, p.parser_version, p.status, p.request_model, p.response_model,
       p.requested_stream, p.observed_stream, p.response_id, p.usage_input,
       p.usage_output, p.usage_total, p.error_type, p.error_code, p.message_count,
       p.tool_call_count, p.has_tool_call,
       CASE WHEN octet_length(p.parsed_json_enc) > 0 THEN sha256(p.parsed_json_enc) END,
       p.parsed_at_ns, a.capture_version, a.started_at_ns, b.meta_bin
FROM parsed_results AS p
JOIN audit_records AS a ON a.audit_id = p.audit_id
LEFT JOIN audit_capture_blocks AS b ON b.audit_id = p.audit_id
WHERE p.audit_id = $1`, auditID).Scan(
		&parserName, &parserVersion, &status, &requestModel, &responseModel,
		&requestedStream, &observedStream, &responseID, &usageInput,
		&usageOutput, &usageTotal, &errorType, &errorCode, &messageCount,
		&toolCallCount, &hasToolCall, &parsedJSONDigest, &parsedAt,
		captureVersion, startedAt, metaBin,
	); err != nil {
		return fmt.Errorf("postgres integrity: read parsed result: %w", err)
	}
	encoder.text(parserName)
	encoder.text(parserVersion)
	encoder.text(status)
	encoder.nullableText(requestModel)
	encoder.nullableText(responseModel)
	encoder.nullableInteger(requestedStream)
	encoder.nullableInteger(observedStream)
	encoder.nullableText(responseID)
	encoder.nullableInteger(usageInput)
	encoder.nullableInteger(usageOutput)
	encoder.nullableInteger(usageTotal)
	encoder.nullableText(errorType)
	encoder.nullableText(errorCode)
	encoder.nullableInteger(messageCount)
	encoder.nullableInteger(toolCallCount)
	encoder.nullableInteger(hasToolCall)
	encoder.ciphertextDigest(parsedJSONDigest)
	encoder.integer(parsedAt)
	return nil
}

func appendParsedResultDigest(ctx context.Context, transaction dbTransaction, encoder *digestEncoder, auditID string) error {
	var parserName, parserVersion, status string
	var requestModel, responseModel, responseID, errorType, errorCode sql.NullString
	var requestedStream, observedStream, usageInput, usageOutput, usageTotal sql.NullInt64
	var messageCount, toolCallCount, hasToolCall sql.NullInt64
	var parsedJSONDigest []byte
	var parsedAt int64
	if err := transaction.QueryRowContext(ctx, `
SELECT parser_name, parser_version, status, request_model, response_model,
       requested_stream, observed_stream, response_id, usage_input,
       usage_output, usage_total, error_type, error_code, message_count,
       tool_call_count, has_tool_call,
       CASE WHEN octet_length(parsed_json_enc) > 0 THEN sha256(parsed_json_enc) END,
       parsed_at_ns
FROM parsed_results
WHERE audit_id = $1`, auditID).Scan(
		&parserName, &parserVersion, &status, &requestModel, &responseModel,
		&requestedStream, &observedStream, &responseID, &usageInput,
		&usageOutput, &usageTotal, &errorType, &errorCode, &messageCount,
		&toolCallCount, &hasToolCall, &parsedJSONDigest, &parsedAt,
	); err != nil {
		return fmt.Errorf("postgres integrity: read parsed result: %w", err)
	}
	encoder.text(parserName)
	encoder.text(parserVersion)
	encoder.text(status)
	encoder.nullableText(requestModel)
	encoder.nullableText(responseModel)
	encoder.nullableInteger(requestedStream)
	encoder.nullableInteger(observedStream)
	encoder.nullableText(responseID)
	encoder.nullableInteger(usageInput)
	encoder.nullableInteger(usageOutput)
	encoder.nullableInteger(usageTotal)
	encoder.nullableText(errorType)
	encoder.nullableText(errorCode)
	encoder.nullableInteger(messageCount)
	encoder.nullableInteger(toolCallCount)
	encoder.nullableInteger(hasToolCall)
	encoder.ciphertextDigest(parsedJSONDigest)
	encoder.integer(parsedAt)
	return nil
}

func appendRefsDigest(encoder *digestEncoder, marker string, refs []auditmodel.ObjectRef) {
	for _, ref := range refs {
		encoder.text(marker)
		encoder.text(ref.Slot)
		encoder.field(ref.ObjectHash)
		encoder.field(ref.SemanticHash)
	}
}

func appendObjectReferenceDigest(ctx context.Context, transaction dbTransaction, encoder *digestEncoder, hashes [][]byte) error {
	if len(hashes) == 0 {
		return nil
	}
	for start := 0; start < len(hashes); start += graphHashQueryBatch {
		end := min(start+graphHashQueryBatch, len(hashes))
		arguments := make([]any, 0, end-start)
		for _, value := range hashes[start:end] {
			arguments = append(arguments, value)
		}
		binaryRows, err := transaction.QueryContext(ctx, `
SELECT object_hash, json_pointer, binary_hash, media_type, encoding
FROM content_binary_refs
WHERE object_hash IN (`+placeholders(len(arguments))+`)
ORDER BY object_hash, json_pointer, binary_hash`, arguments...)
		if err != nil {
			return err
		}
		for binaryRows.Next() {
			var objectHash, binaryHash []byte
			var pointer, mediaType, encoding string
			if err := binaryRows.Scan(&objectHash, &pointer, &binaryHash, &mediaType, &encoding); err != nil {
				_ = binaryRows.Close()
				return err
			}
			encoder.text("binary_ref")
			encoder.field(objectHash)
			encoder.text(pointer)
			encoder.field(binaryHash)
			encoder.text(mediaType)
			encoder.text(encoding)
		}
		if err := closeRows(binaryRows); err != nil {
			return err
		}
		externalRows, err := transaction.QueryContext(ctx, `
SELECT object_hash, json_pointer, ref_kind, value_hash,
       CASE WHEN octet_length(value_enc) > 0 THEN sha256(value_enc) END
FROM content_external_refs
WHERE object_hash IN (`+placeholders(len(arguments))+`)
ORDER BY object_hash, json_pointer, ref_kind`, arguments...)
		if err != nil {
			return err
		}
		for externalRows.Next() {
			var objectHash, valueHash, valueDigest []byte
			var pointer, kind string
			if err := externalRows.Scan(&objectHash, &pointer, &kind, &valueHash, &valueDigest); err != nil {
				_ = externalRows.Close()
				return err
			}
			encoder.text("external_ref")
			encoder.field(objectHash)
			encoder.text(pointer)
			encoder.text(kind)
			encoder.field(valueHash)
			encoder.ciphertextDigest(valueDigest)
		}
		if err := closeRows(externalRows); err != nil {
			return err
		}
	}
	return nil
}

func closeRows(rows *sql.Rows) error {
	iterationErr := rows.Err()
	closeErr := rows.Close()
	if iterationErr != nil {
		return iterationErr
	}
	return closeErr
}

// VerifyImportIntegrity authenticates the complete event chain and re-derives
// current evidence payloads in the import transaction before it can commit.
func VerifyImportIntegrity(ctx context.Context, tx *sql.Tx, signer *security.IntegritySigner) error {
	if signer == nil {
		return errors.New("postgres: integrity signer required")
	}
	if err := verifyIntegrityChainTransaction(ctx, tx, signer); err != nil {
		return err
	}
	return verifyIntegrityPayloadsTransaction(ctx, tx, schemaBaseline)
}
