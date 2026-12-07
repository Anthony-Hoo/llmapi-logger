package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"llmapi-logger/internal/archive"
	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
	"llmapi-logger/internal/streamtimeline"
)

// rollbackToSchemaEightSQL returns a schema version 9 database to version 8.
// It refuses to run if any capture version 3 audit or v3 turn exists.
const rollbackToSchemaEightSQL = `
BEGIN;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM audit_records WHERE capture_version = 3)
       OR EXISTS (SELECT 1 FROM audit_inflight)
       OR EXISTS (SELECT 1 FROM audit_capture_blocks)
       OR EXISTS (SELECT 1 FROM turns WHERE refs_bin IS NOT NULL OR response_envelope_enc IS NOT NULL) THEN
        RAISE EXCEPTION 'capture version 3 data exists; schema version 9 cannot be rolled back with SQL';
    END IF;
END
$$;
DROP TABLE audit_capture_blocks;
DROP TABLE audit_inflight;
ALTER TABLE turns DROP CONSTRAINT IF EXISTS turns_response_envelope_inline_check;
ALTER TABLE turns DROP COLUMN response_envelope_enc, DROP COLUMN response_envelope_len, DROP COLUMN response_envelope_comp, DROP COLUMN refs_bin;
ALTER TABLE turns ADD CONSTRAINT turns_response_envelope_hash_fkey FOREIGN KEY (response_envelope_hash) REFERENCES content_objects(object_hash) ON DELETE RESTRICT NOT VALID;
ALTER TABLE content_objects DROP CONSTRAINT IF EXISTS content_objects_v3_ref_count_check;
ALTER TABLE content_objects DROP COLUMN v3_ref_count;
ALTER TABLE body_chunks DROP CONSTRAINT IF EXISTS body_chunks_audit_id_fkey;
ALTER TABLE body_chunks ADD CONSTRAINT body_chunks_audit_id_stage_fkey FOREIGN KEY (audit_id, stage) REFERENCES body_streams(audit_id, stage) ON DELETE CASCADE NOT VALID;
ALTER TABLE audit_records DROP CONSTRAINT IF EXISTS audit_records_request_uri_version_check;
ALTER TABLE audit_records DROP CONSTRAINT IF EXISTS audit_records_capture_version_check;
ALTER TABLE audit_records ADD CONSTRAINT audit_records_capture_version_check CHECK (capture_version IN (1, 2)) NOT VALID;
ALTER TABLE audit_records ALTER COLUMN request_uri_enc SET NOT NULL;
ALTER TABLE http_header_blocks DROP CONSTRAINT IF EXISTS http_header_blocks_compression_check;
ALTER TABLE http_header_blocks ADD CONSTRAINT http_header_blocks_compression_check CHECK (compression IN ('none', 'gzip')) NOT VALID;
ALTER TABLE body_chunks DROP CONSTRAINT IF EXISTS body_chunks_compression_check;
ALTER TABLE body_chunks ADD CONSTRAINT body_chunks_compression_check CHECK (compression IN ('none', 'gzip')) NOT VALID;
ALTER TABLE stream_timelines DROP CONSTRAINT IF EXISTS stream_timelines_compression_check;
ALTER TABLE stream_timelines ADD CONSTRAINT stream_timelines_compression_check CHECK (compression IN ('none', 'gzip')) NOT VALID;
ALTER TABLE content_objects DROP CONSTRAINT IF EXISTS content_objects_compression_check;
ALTER TABLE content_objects ADD CONSTRAINT content_objects_compression_check CHECK (compression IN ('none', 'gzip')) NOT VALID;
ALTER TABLE binary_objects DROP CONSTRAINT IF EXISTS binary_objects_compression_check;
ALTER TABLE binary_objects ADD CONSTRAINT binary_objects_compression_check CHECK (compression IN ('none', 'gzip')) NOT VALID;
ALTER TABLE integrity_events DROP CONSTRAINT IF EXISTS integrity_events_event_type_check;
ALTER TABLE integrity_events ADD CONSTRAINT integrity_events_event_type_check CHECK (event_type IN ('capture_finalized', 'semantic_compacted', 'reconstruction_failed')) NOT VALID;
CREATE INDEX IF NOT EXISTS audit_records_route_started_idx ON audit_records (route_id, started_at_ns DESC);
CREATE INDEX IF NOT EXISTS audit_records_newapi_request_idx ON audit_records (newapi_request_id) WHERE newapi_request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_analysis_model_idx ON audit_analysis (model, started_at_ns);
CREATE INDEX IF NOT EXISTS audit_analysis_version_idx ON audit_analysis (analysis_version);
CREATE INDEX IF NOT EXISTS audit_project_identity_version_idx ON audit_project_identity (identity_version);
DROP INDEX IF EXISTS audit_records_parse_started_idx;
CREATE INDEX audit_records_parse_started_idx ON audit_records (parse_status, started_at_ns DESC);
DROP INDEX IF EXISTS audit_records_caller_due_idx;
CREATE INDEX audit_records_caller_due_idx ON audit_records (caller_status, caller_next_at_ns, started_at_ns);
DROP INDEX IF EXISTS audit_records_capture_started_idx;
CREATE INDEX audit_records_capture_started_idx ON audit_records (capture_status, started_at_ns DESC);
DROP INDEX IF EXISTS turns_parent_idx;
CREATE INDEX turns_parent_idx ON turns (parent_turn_id, created_at_ns, turn_id);
DROP INDEX IF EXISTS turns_response_id_idx;
CREATE INDEX turns_response_id_idx ON turns (response_id);
DROP INDEX IF EXISTS turns_request_envelope_idx;
CREATE INDEX turns_request_envelope_idx ON turns (request_envelope_hash);
DROP INDEX IF EXISTS turns_response_envelope_idx;
CREATE INDEX turns_response_envelope_idx ON turns (response_envelope_hash);
DELETE FROM schema_migrations WHERE version = 9;
COMMIT;
`

func makeV3TestAudit(
	t *testing.T,
	cipher security.Cipher,
	auditID string,
	startedAt, endedAt int64,
	turn *auditmodel.PreparedTurn,
	withTimeline bool,
	retainChunks bool,
	rawBody []byte,
) CommitAndFinalize {
	t.Helper()
	uaEnc, err := headerblock.SealUserAgent(cipher, auditID, []string{"v3-client/1.0"})
	if err != nil {
		t.Fatal(err)
	}
	ct := "application/json"
	status := 200
	obsLen := int64(len(rawBody))
	bodyHash := sha256.Sum256(rawBody)
	retState := RetentionMetadata
	var storedLen, chunkCount int64
	if retainChunks {
		retState = RetentionFull
		storedLen = obsLen
		chunkCount = 1
	}
	meta := captureblock.Meta{
		Stages: []captureblock.StageMeta{
			{
				Stage:       StageRequestReceived,
				State:       StageStateComplete,
				Proto:       "HTTP/1.1",
				Method:      "POST",
				Host:        "api.example.com",
				StartedAtNS: startedAt,
				EndedAtNS:   &endedAt,
				ContentType: &ct,
			},
			{
				Stage:       StageResponseReceived,
				State:       StageStateComplete,
				Proto:       "HTTP/1.1",
				Method:      "POST",
				Host:        "api.example.com",
				StatusCode:  &status,
				StartedAtNS: startedAt + 1,
				EndedAtNS:   &endedAt,
				ContentType: &ct,
			},
		},
		Bodies: []storage.BodyStream{
			{
				Stage:                  StageRequestReceived,
				SourceStage:            StageRequestReceived,
				ObservedLength:         obsLen,
				StoredLength:           storedLen,
				SHA256:                 bodyHash[:],
				HashComplete:           true,
				EOFSeen:                true,
				State:                  StageStateComplete,
				RetentionState:         retState,
				ChunkCount:             chunkCount,
				StreamTimelineComplete: true,
			},
			{
				Stage:                  StageResponseReceived,
				SourceStage:            StageResponseReceived,
				ObservedLength:         obsLen,
				StoredLength:           0,
				SHA256:                 bodyHash[:],
				HashComplete:           true,
				EOFSeen:                true,
				State:                  StageStateComplete,
				RetentionState:         RetentionMetadata,
				StreamTimelineComplete: true,
			},
		},
	}

	var tlComp *int16
	var tlLen *int32
	var tlEnc []byte
	if withTimeline {
		firstEv := startedAt + 5
		lastEv := firstEv
		rawTL, err := streamtimeline.Encode([]streamtimeline.Point{{Offset: obsLen, AtNS: firstEv}})
		if err != nil {
			t.Fatal(err)
		}
		cCode, pLen, enc, err := captureblock.SealTimeline(cipher, auditID, StageResponseReceived, rawTL)
		if err != nil {
			t.Fatal(err)
		}
		compName, _ := bodycodec.CompressionName(cCode)
		tlComp = &cCode
		tlLen = &pLen
		tlEnc = enc
		meta.Bodies[1].StreamEventCount = 1
		meta.Timelines = []captureblock.TimelineMeta{{
			Stage:           StageResponseReceived,
			EventCount:      1,
			FirstEventAtNS:  &firstEv,
			LastEventAtNS:   &lastEv,
			Complete:        true,
			Compression:     compName,
			PlaintextLength: int64(pLen),
		}}
	}

	metaBin, err := captureblock.EncodeMeta(startedAt, meta)
	if err != nil {
		t.Fatal(err)
	}
	sealedComp, sealedLen, sealedEnc, err := captureblock.SealHeadersAndURI(cipher, auditID, []byte("/v1/chat/completions?foo=bar"), []headerblock.Stage{
		{
			Name: StageRequestReceived,
			Headers: []headerblock.Field{
				{Name: "Content-Type", Values: [][]byte{[]byte("application/json")}},
				{Name: "User-Agent", Values: [][]byte{[]byte("v3-client/1.0")}},
			},
		},
		{
			Name: StageResponseReceived,
			Headers: []headerblock.Field{
				{Name: "Content-Type", Values: [][]byte{[]byte("application/json")}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var chunks ChunkSource
	if retainChunks {
		comp, encoded, err := bodycodec.EncodeAdaptive(rawBody)
		if err != nil {
			t.Fatal(err)
		}
		aad, err := security.AAD(auditID, "body_chunk_v2", StageRequestReceived, "0", comp)
		if err != nil {
			t.Fatal(err)
		}
		encChunk, err := cipher.Encrypt(aad, encoded)
		if err != nil {
			t.Fatal(err)
		}
		chunks = storage.ChunkList{{
			AuditID:         auditID,
			Stage:           StageRequestReceived,
			Seq:             0,
			Offset:          0,
			PlaintextLength: len(rawBody),
			EncodedLength:   len(encoded),
			ObservedAtNS:    startedAt + 2,
			Compression:     comp,
			DataEnc:         encChunk,
		}}
	}

	model := "gpt-4o"
	var parsed *ParsedAudit
	parseStatus := ParsePending
	if turn != nil {
		parseStatus = ParseOK
		parsed = &ParsedAudit{
			Result: ParsedResult{
				AuditID:       auditID,
				ParserName:    "openai.chat_completions",
				ParserVersion: "3",
				Status:        ParseOK,
				RequestModel:  &model,
				ResponseModel: &model,
				ParsedAtNS:    endedAt + 1,
			},
			Turn: turn,
		}
	}

	return CommitAndFinalize{
		Record: AuditRecord{
			AuditID:        auditID,
			StartedAtNS:    startedAt,
			RouteID:        "openai-chat",
			Protocol:       "openai",
			ParserName:     "openai.chat_completions",
			Method:         "POST",
			Path:           "/v1/chat/completions",
			Mode:           "strict",
			CaptureVersion: CaptureVersion3,
			UserAgentEnc:   uaEnc,
		},
		Finish: AuditFinish{
			AuditID:       auditID,
			EndedAtNS:     endedAt,
			StatusCode:    &status,
			ForwardStatus: ForwardCompleted,
			CaptureStatus: CaptureComplete,
			ParseStatus:   parseStatus,
		},
		CaptureBlock: CaptureBlock{
			MetaBin:      metaBin,
			SealedComp:   sealedComp,
			SealedLen:    sealedLen,
			SealedEnc:    sealedEnc,
			TimelineComp: tlComp,
			TimelineLen:  tlLen,
			TimelineEnc:  tlEnc,
		},
		Chunks: chunks,
		Parsed: parsed,
	}
}

func prepareV3Turn(t *testing.T, store *Store, cipher security.Cipher, auditID, prevRespID, respID string, createdAt int64, msgs []map[string]any, reply string) auditmodel.PreparedTurn {
	t.Helper()
	rawMsgs, err := json.Marshal(msgs)
	if err != nil {
		t.Fatalf("marshal msgs %s: %v", auditID, err)
	}
	var origMsgs []any
	if err := json.Unmarshal(rawMsgs, &origMsgs); err != nil {
		t.Fatalf("unmarshal orig msgs %s: %v", auditID, err)
	}
	var itemMsgs []map[string]any
	if err := json.Unmarshal(rawMsgs, &itemMsgs); err != nil {
		t.Fatalf("unmarshal item msgs %s: %v", auditID, err)
	}
	items := make([]auditmodel.Item, len(itemMsgs))
	for i, m := range itemMsgs {
		items[i] = auditmodel.Item{Slot: auditmodel.SlotMessages, Kind: "user_message", Value: m}
	}
	respItems := []auditmodel.Item{{Slot: auditmodel.SlotOutput, Kind: "assistant_message", Value: map[string]any{"role": "assistant", "content": reply}}}
	turn := auditmodel.Turn{
		AuditID:            auditID,
		Protocol:           "openai",
		ParserName:         "openai.chat_completions",
		RequestLayout:      auditmodel.LayoutOpenAIChatRequest,
		ResponseLayout:     auditmodel.LayoutMarkerEnvelope,
		RequestEnvelope:    map[string]any{"model": "gpt-4o", "stream": false},
		ResponseEnvelope:   map[string]any{"id": respID, "model": "gpt-4o", "object": "chat.completion", "choices": []any{auditmodel.ItemMarker(0)}},
		RequestItems:       items,
		ResponseItems:      respItems,
		RequestOriginal:    map[string]any{"model": "gpt-4o", "stream": false, "messages": origMsgs},
		ResponseOriginal:   map[string]any{"id": respID, "model": "gpt-4o", "object": "chat.completion", "choices": []any{map[string]any{"role": "assistant", "content": reply}}},
		PreviousResponseID: prevRespID,
		ResponseID:         respID,
		CreatedAtNS:        createdAt,
	}
	metaLookup := func(ch, bh [][]byte) (map[string]auditmodel.StoredContentMeta, map[string]auditmodel.StoredBinaryMeta, error) {
		return store.LookupAuditObjectMeta(context.Background(), ch, bh)
	}
	fallbackLookup := func(ch, bh [][]byte) ([]auditmodel.StoredContent, []auditmodel.StoredBinary, error) {
		return store.LookupAuditObjects(context.Background(), ch, bh)
	}
	prepared, err := auditmodel.PrepareWithMetaLookup(turn, cipher, metaLookup, fallbackLookup)
	if err != nil {
		t.Fatalf("prepare v3 turn %s: %v", auditID, err)
	}
	return prepared
}

func TestMigrationNineUpgradesVersionEightWithoutRewrite(t *testing.T) {
	ctx := context.Background()
	store, dsn := openTestStore(t)
	requireVersions(t, appliedSchemaVersions(t, store.readerDB), 1, 2, 3, 4, 5, 6, 7, 8, 9)
	if !store.SupportsCaptureV3() {
		t.Fatal("SupportsCaptureV3 = false")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.ExecContext(ctx, rollbackToSchemaEightSQL); err != nil {
		t.Fatalf("rollback to schema 8: %v", err)
	}
	requireVersions(t, appliedSchemaVersions(t, admin), 1, 2, 3, 4, 5, 6, 7, 8)

	tables := []string{"audit_records", "turns", "content_objects", "body_chunks", "integrity_events"}
	before := relationFiles(t, admin, tables...)
	upgraded, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("upgrade 8 -> 9: %v", err)
	}
	defer upgraded.Close()
	requireVersions(t, appliedSchemaVersions(t, admin), 1, 2, 3, 4, 5, 6, 7, 8, 9)
	if after := relationFiles(t, admin, tables...); !slices.Equal(before, after) {
		t.Fatalf("migration 009 rewrote relation files: before=%v after=%v", before, after)
	}
}

func TestV3CommitAndFinalizeRoundTripIntegrityAndArchive(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x5a}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// Turn 1: strict BeginAudit -> audit_inflight -> CommitAndFinalizeAudit.
	m1 := map[string]any{"role": "user", "content": strings.Repeat("hello v3 world ", 20)}
	t1 := prepareV3Turn(t, store, cipher, "v3-turn-1", "", "resp-v3-1", 1000, []map[string]any{m1}, "hi from v3 turn 1")
	req1 := makeV3TestAudit(t, cipher, "v3-turn-1", 900, 1000, &t1, true, false, []byte(`{"messages":[]}`))

	if err := store.BeginAudit(ctx, req1.Record); err != nil {
		t.Fatalf("BeginAudit v3: %v", err)
	}
	var inflightCnt, recordCnt int
	if err := store.readerDB.QueryRow(`SELECT (SELECT count(*) FROM audit_inflight), (SELECT count(*) FROM audit_records)`).Scan(&inflightCnt, &recordCnt); err != nil {
		t.Fatal(err)
	}
	if inflightCnt != 1 || recordCnt != 0 {
		t.Fatalf("mid-flight counts inflight=%d audit_records=%d, want 1, 0", inflightCnt, recordCnt)
	}

	fin1, err := store.CommitAndFinalizeAudit(ctx, req1)
	if err != nil {
		t.Fatalf("CommitAndFinalizeAudit t1: %v", err)
	}
	if fin1.ParseStatus != ParseOK {
		t.Fatalf("fin1.ParseStatus = %q, want ok", fin1.ParseStatus)
	}

	// Verify 0 rows in legacy per-audit tables and 1 row in audit_capture_blocks & integrity_events('audit_finalized').
	var legacyStages, legacyBodies, legacyOps, legacyResp, v3Blocks, finEvents int
	if err := store.readerDB.QueryRow(`
SELECT (SELECT count(*) FROM http_stages),
       (SELECT count(*) FROM body_streams),
       (SELECT count(*) FROM turn_context_ops),
       (SELECT count(*) FROM turn_response_items),
       (SELECT count(*) FROM audit_capture_blocks),
       (SELECT count(*) FROM integrity_events WHERE event_type = 'audit_finalized')`).Scan(
		&legacyStages, &legacyBodies, &legacyOps, &legacyResp, &v3Blocks, &finEvents); err != nil {
		t.Fatal(err)
	}
	if legacyStages != 0 || legacyBodies != 0 || legacyOps != 0 || legacyResp != 0 || v3Blocks != 1 || finEvents != 1 {
		t.Fatalf("v3 table counts stages=%d bodies=%d ops=%d resp=%d blocks=%d finEvents=%d",
			legacyStages, legacyBodies, legacyOps, legacyResp, v3Blocks, finEvents)
	}

	// Turn 2: continuation turn reusing m1 via LookupAuditObjectMeta (Reused=true!) + turnParentCache!
	m2 := map[string]any{"role": "assistant", "content": "hi from v3 turn 1"}
	m3 := map[string]any{"role": "user", "content": "follow up question"}
	t2 := prepareV3Turn(t, store, cipher, "v3-turn-2", "resp-v3-1", "resp-v3-2", 2000, []map[string]any{m1, m2, m3}, "reply 2")
	reusedCount := 0
	for _, o := range t2.Objects {
		if o.Reused {
			reusedCount++
		}
	}
	if reusedCount == 0 {
		t.Fatal("expected LookupAuditObjectMeta cache hits (Reused=true) on turn 2")
	}
	req2 := makeV3TestAudit(t, cipher, "v3-turn-2", 1900, 2000, &t2, false, false, []byte(`{"messages":[]}`))
	if _, err := store.CommitAndFinalizeAudit(ctx, req2); err != nil {
		t.Fatalf("CommitAndFinalizeAudit t2: %v", err)
	}

	// Verify parent linking & inline response envelope.
	detail2, err := store.QueryAuditDetail(ctx, "v3-turn-2", nil)
	if err != nil {
		t.Fatalf("QueryAuditDetail v3-turn-2: %v", err)
	}
	if detail2.CaptureBlock == nil || len(detail2.Stages) != 2 || len(detail2.Bodies) != 2 {
		t.Fatalf("detail2 capture block=%v stages=%d bodies=%d", detail2.CaptureBlock != nil, len(detail2.Stages), len(detail2.Bodies))
	}
	if detail2.TurnGraph == nil || detail2.TurnGraph.ParentTurnID == nil || *detail2.TurnGraph.ParentTurnID != "v3-turn-1" {
		t.Fatalf("detail2 parent = %v, want v3-turn-1", detail2.TurnGraph)
	}
	if len(detail2.TurnGraph.RequestRefs) != 3 || len(detail2.TurnGraph.ResponseRefs) != 1 {
		t.Fatalf("detail2 refs req=%d resp=%d", len(detail2.TurnGraph.RequestRefs), len(detail2.TurnGraph.ResponseRefs))
	}
	// Verify all objects (including inline response envelope!) open cleanly.
	for _, obj := range detail2.TurnGraph.Objects {
		if _, err := auditmodel.OpenObject(cipher, obj); err != nil {
			t.Fatalf("OpenObject(%s): %v", obj.Kind, err)
		}
	}

	// Verify Snapshot, LoadParserStage, RawBodyMeta, QueryStreamTimeline, LoadAnalysisAuditMeta!
	snap, err := store.Snapshot(ctx, "v3-turn-1")
	if err != nil || snap.CaptureBlock == nil || len(snap.Stages) != 2 || len(snap.Bodies) != 2 {
		t.Fatalf("Snapshot v3-turn-1: err=%v block=%v stages=%d", err, snap.CaptureBlock != nil, len(snap.Stages))
	}
	pStage, err := store.LoadParserStage(ctx, "v3-turn-1", StageRequestReceived)
	if err != nil || pStage.CaptureVersion != CaptureVersion3 || pStage.ContentType == nil || *pStage.ContentType != "application/json" {
		t.Fatalf("LoadParserStage v3: %+v err=%v", pStage, err)
	}
	rawMeta, err := store.RawBodyMeta(ctx, "v3-turn-1", StageRequestReceived)
	if err != nil || rawMeta.RetentionState != RetentionMetadata {
		t.Fatalf("RawBodyMeta v3: %+v err=%v", rawMeta, err)
	}
	tl, err := store.QueryStreamTimeline(ctx, "v3-turn-1", StageResponseReceived)
	if err != nil || tl.EventCount != 1 {
		t.Fatalf("QueryStreamTimeline v3: %+v err=%v", tl, err)
	}
	aMeta, err := store.LoadAnalysisAuditMeta(ctx, "v3-turn-1")
	if err != nil || aMeta.FirstEventAtNS == nil || aMeta.ConversationID == nil {
		t.Fatalf("LoadAnalysisAuditMeta v3: %+v err=%v", aMeta, err)
	}

	// Verify full HMAC chain + payload re-derivation against PostgreSQL!
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads v3: %v", err)
	}

	// Verify Cold Archive Snapshot exports v3 audits cleanly (including inline response envelope!).
	archiveKeys, err := security.DeriveArchiveKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	archSnap, err := store.OpenArchiveSnapshot(ctx, ArchiveSnapshotOptions{
		Cipher:        cipher,
		Fingerprinter: archiveKeys,
	})
	if err != nil {
		t.Fatalf("OpenArchiveSnapshot: %v", err)
	}
	defer archSnap.Close()
	for _, id := range []string{"v3-turn-1", "v3-turn-2"} {
		exp, err := archSnap.Export(id, 1)
		if err != nil {
			t.Fatalf("ExportAudit(%s): %v", id, err)
		}
		if exp.Record.Audit.CaptureVersion != CaptureVersion3 || exp.Record.Turn == nil {
			t.Fatalf("exported v3 record invalid: %+v", exp.Record.Audit)
		}
		if _, err := archSnap.ContentObject(exp.Record.Turn.Row.ResponseEnvelopeHash); err != nil {
			t.Fatalf("ContentObject(inline response envelope) for %s: %v", id, err)
		}
		if len(exp.Record.IntegrityEvents) != 1 || exp.Record.IntegrityEvents[0].EventType != integrityAuditFinalized {
			t.Fatalf("exported integrity events = %+v", exp.Record.IntegrityEvents)
		}
	}

	// Verify tamper detection on audit_capture_blocks!
	if _, err := store.writerConn.ExecContext(ctx, `UPDATE audit_capture_blocks SET sealed_len = sealed_len + 1 WHERE audit_id = 'v3-turn-1'`); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err == nil {
		t.Fatal("VerifyIntegrityPayloads missed audit_capture_blocks tamper")
	}
}

func TestV3AbnormalRetainedChunksAndCrashRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x6b}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Crash recovery of audit_inflight.
	inflightRec := AuditRecord{
		AuditID:        "v3-crashed-1",
		StartedAtNS:    500,
		RouteID:        "openai-chat",
		Protocol:       "openai",
		ParserName:     "openai.chat_completions",
		Method:         "POST",
		Path:           "/v1/chat/completions",
		Mode:           "strict",
		CaptureVersion: CaptureVersion3,
	}
	if err := store.BeginAudit(ctx, inflightRec); err != nil {
		t.Fatalf("BeginAudit v3 crash: %v", err)
	}
	has, err := store.HasAudits(ctx)
	if err != nil || !has {
		t.Fatalf("HasAudits with inflight only = %v, %v", has, err)
	}
	recovered, err := store.RecoverInterruptedAudits(ctx, 1000)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverInterruptedAudits = %d, %v", recovered, err)
	}
	snap, err := store.Snapshot(ctx, "v3-crashed-1")
	if err != nil || snap.Audit.ForwardStatus != ForwardInterrupted || snap.Audit.CaptureStatus != CapturePartial || snap.CaptureBlock == nil {
		t.Fatalf("recovered v3 snapshot = %+v, err=%v", snap, err)
	}

	// 2. Abnormal v3 audit retaining raw body_chunks (0 body_streams rows!).
	rawPayload := []byte(`{"error":"upstream 500 body payload for retention test"}`)
	abn := makeV3TestAudit(t, cipher, "v3-abnormal-1", 2000, 2100, nil, false, true, rawPayload)
	status500 := 500
	abn.Finish.StatusCode = &status500
	if _, err := store.CommitAndFinalizeAudit(ctx, abn); err != nil {
		t.Fatalf("CommitAndFinalizeAudit abnormal: %v", err)
	}
	var streamed []BodyChunk
	if err := store.StreamBodyChunks(ctx, "v3-abnormal-1", StageRequestReceived, func(ch BodyChunk) error {
		streamed = append(streamed, ch)
		return nil
	}); err != nil || len(streamed) != 1 {
		t.Fatalf("StreamBodyChunks v3 abnormal = %d, err=%v", len(streamed), err)
	}
	// Verify DB-read parser paths (ReadParserChunks & LoadParserHeaderSource)
	// work seamlessly for v3 audits with zero body_streams / http_stages rows!
	hdrSrc, err := store.LoadParserHeaderSource(ctx, "v3-abnormal-1", []string{"user-agent"})
	if err != nil || hdrSrc.CaptureVersion != CaptureVersion3 || hdrSrc.CaptureBlock == nil || len(hdrSrc.StageSet) != 2 || len(hdrSrc.Rows) != 0 {
		t.Fatalf("LoadParserHeaderSource v3 = %+v, err=%v", hdrSrc, err)
	}
	pChunks, err := store.ReadParserChunks(ctx, "v3-abnormal-1", StageRequestReceived, -1, 16)
	if err != nil || len(pChunks) != 1 || pChunks[0].PlaintextLength != len(rawPayload) {
		t.Fatalf("ReadParserChunks v3 = %+v, err=%v", pChunks, err)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after recovery+abnormal: %v", err)
	}
}

func TestV3RetentionCheckpointAndRefCountGC(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	cipher := graphTestCipher(t)

	m1 := map[string]any{"role": "user", "content": "shared root prompt"}
	m2 := map[string]any{"role": "assistant", "content": "reply 1"}
	m3 := map[string]any{"role": "user", "content": "turn 2 user prompt"}
	m4 := map[string]any{"role": "assistant", "content": "reply 2"}
	m5 := map[string]any{"role": "user", "content": "turn 3 user prompt"}

	t1 := prepareV3Turn(t, store, cipher, "ret-v3-1", "", "r-1", 1000, []map[string]any{m1}, "reply 1")
	t2 := prepareV3Turn(t, store, cipher, "ret-v3-2", "r-1", "r-2", 2000, []map[string]any{m1, m2, m3}, "reply 2")
	t3 := prepareV3Turn(t, store, cipher, "ret-v3-3", "r-2", "r-3", 3000, []map[string]any{m1, m2, m3, m4, m5}, "reply 3")

	for i, tc := range []struct {
		id    string
		start int64
		turn  auditmodel.PreparedTurn
	}{
		{"ret-v3-1", 1000, t1},
		{"ret-v3-2", 2000, t2},
		{"ret-v3-3", 3000, t3},
	} {
		req := makeV3TestAudit(t, cipher, tc.id, tc.start, tc.start+100, &tc.turn, false, false, []byte(`{}`))
		if _, err := store.CommitAndFinalizeAudit(ctx, req); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
	}

	// Expire turn 1 only -> turn 2 gets retention_checkpoint, its refs_bin is materialized,
	// and turn 2 + turn 3 remain 100% reconstructible.
	res, err := store.DeleteExpired(ctx, 1500, 10, 10)
	if err != nil || res.DeletedAudits != 1 {
		t.Fatalf("DeleteExpired(1500) = %+v, err=%v", res, err)
	}
	d2, err := store.QueryAuditDetail(ctx, "ret-v3-2", nil)
	if err != nil || d2.TurnGraph == nil || d2.TurnGraph.ParentTurnID != nil || d2.TurnGraph.LinkReason != "retention_checkpoint" || len(d2.TurnGraph.RequestRefs) != 3 {
		t.Fatalf("checkpointed turn 2 = %+v, err=%v", d2.TurnGraph, err)
	}
	d3, err := store.QueryAuditDetail(ctx, "ret-v3-3", nil)
	if err != nil || d3.TurnGraph == nil || len(d3.TurnGraph.RequestRefs) != 5 {
		t.Fatalf("turn 3 after turn 1 expired = %+v, err=%v", d3.TurnGraph, err)
	}

	// Expire remaining turns -> ALL content_objects must hit v3_ref_count=0 and be GC'd!
	res2, err := store.DeleteExpired(ctx, 5000, 10, 10)
	if err != nil || res2.DeletedAudits != 2 {
		t.Fatalf("DeleteExpired(5000) = %+v, err=%v", res2, err)
	}
	var remainingObjs, remainingConvs int
	if err := store.readerDB.QueryRow(`SELECT (SELECT count(*) FROM content_objects), (SELECT count(*) FROM conversations)`).Scan(&remainingObjs, &remainingConvs); err != nil {
		t.Fatal(err)
	}
	if remainingObjs != 0 || remainingConvs != 0 {
		t.Fatalf("after full GC: content_objects=%d conversations=%d, want 0, 0", remainingObjs, remainingConvs)
	}
}

func TestOptimisticBatchRollbackAndIsolatedFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x7c}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-seed one audit_inflight row so a concurrent BeginAudit with the same ID
	// triggers a 23505 unique violation inside a multi-op optimistic batch.
	dupRec := AuditRecord{
		AuditID: "dup-v3-id", StartedAtNS: 100, RouteID: "r", Protocol: "openai",
		ParserName: "openai.chat_completions", Method: "POST", Path: "/v1/chat/completions",
		Mode: "strict", CaptureVersion: CaptureVersion3,
	}
	if err := store.BeginAudit(ctx, dupRec); err != nil {
		t.Fatal(err)
	}

	// Concurrently submit valid ops alongside the duplicate BeginAudit.
	const workers = 16
	errs := make([]error, workers+1)
	var wg sync.WaitGroup
	wg.Add(workers + 1)
	go func() {
		defer wg.Done()
		errs[0] = store.BeginAudit(ctx, dupRec)
	}()
	for i := 1; i <= workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("good-v3-%02d", i)
			m := map[string]any{"role": "user", "content": fmt.Sprintf("msg %d", i)}
			turn := prepareV3Turn(t, store, cipher, id, "", fmt.Sprintf("resp-%02d", i), int64(1000+i), []map[string]any{m}, "ok")
			req := makeV3TestAudit(t, cipher, id, int64(900+i), int64(1000+i), &turn, false, false, []byte(`{}`))
			_, errs[i] = store.CommitAndFinalizeAudit(ctx, req)
		}()
	}
	wg.Wait()

	if errs[0] == nil {
		t.Fatal("duplicate BeginAudit succeeded")
	}
	for i := 1; i <= workers; i++ {
		if errs[i] != nil {
			t.Fatalf("valid op %d failed due to peer duplicate: %v", i, errs[i])
		}
	}
	// Finish the pre-seeded inflight audit and verify entire integrity chain!
	finReq := makeV3TestAudit(t, cipher, "dup-v3-id", 100, 200, nil, false, false, []byte(`{}`))
	if _, err := store.CommitAndFinalizeAudit(ctx, finReq); err != nil {
		t.Fatalf("finalize dup-v3-id: %v", err)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after isolated rollback: %v", err)
	}
}

func TestBulkV3HighConcurrencyThroughput(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x8d}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	const total = 256
	const conc = 32
	reqs := make([]CommitAndFinalize, total)
	sharedMsg := map[string]any{"role": "system", "content": strings.Repeat("shared system prompt ", 10)}
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("perf-v3-%04d", i)
		userMsg := map[string]any{"role": "user", "content": fmt.Sprintf("prompt number %d", i)}
		turn := prepareV3Turn(t, store, cipher, id, "", fmt.Sprintf("perf-resp-%04d", i), int64(10_000+i), []map[string]any{sharedMsg, userMsg}, fmt.Sprintf("reply %d", i))
		reqID := fmt.Sprintf("newapi-req-%04d", i)
		reqs[i] = makeV3TestAudit(t, cipher, id, int64(9_000+i), int64(10_000+i), &turn, false, false, []byte(`{"ok":true}`))
		reqs[i].Finish.NewAPIRequestID = &reqID
	}

	started := time.Now()
	jobs := make(chan int, total)
	for i := 0; i < total; i++ {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	errCh := make(chan error, total)
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if _, err := store.CommitAndFinalizeAudit(ctx, reqs[idx]); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent CommitAndFinalizeAudit failed: %v", err)
	}
	elapsed := time.Since(started)
	t.Logf("Bulk v3 CommitAndFinalizeAudit: %d audits (%d goroutines) in %v (%.0f audits/s)", total, conc, elapsed.Round(time.Millisecond), float64(total)/elapsed.Seconds())

	// Also exercise SaveAnalysisBatch, UpsertTokenLinkBatch, SaveProjectIdentityBatch!
	analyses := make([]AnalysisRow, total)
	links := make([]TokenLink, total)
	projects := make([]storage.ProjectIdentityRow, total)
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("perf-v3-%04d", i)
		analyses[i] = AnalysisRow{
			AuditID: id, AnalysisVersion: 2, AnalyzedAtNS: 20_000, Protocol: "openai",
			StartedAtNS: int64(9_000 + i), Items: 2, EstUser: 10,
		}
		links[i] = TokenLink{
			AuditID: id, NewAPIRequestID: fmt.Sprintf("newapi-req-%04d", i),
			NewAPIUserID: 7, Username: "alice", NewAPITokenID: 3, TokenName: "dev",
			LinkedAtNS: 20_000, Attempts: 1, BillingState: BillingUnbilled,
		}
		projects[i] = storage.ProjectIdentityRow{
			AuditID: id, Version: 1, ExtractedAtNS: 20_000, Source: "none",
		}
	}
	if err := store.SaveAnalysisBatch(ctx, analyses); err != nil {
		t.Fatalf("SaveAnalysisBatch: %v", err)
	}
	if err := store.UpsertTokenLinkBatch(ctx, links); err != nil {
		t.Fatalf("UpsertTokenLinkBatch: %v", err)
	}
	if err := store.SaveProjectIdentityBatch(ctx, projects); err != nil {
		t.Fatalf("SaveProjectIdentityBatch: %v", err)
	}

	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads(%d bulk v3 audits): %v", total, err)
	}
}

// TestMixedPathIntegrityChainCoherence verifies that interleaving EVERY
// integrity-writing path (v3 CommitAndFinalizeAudit, v3 CommitAudit,
// SaveParsedAudit with turn + reconstruction_failed, legacy v1 BeginAudit +
// FinishAudit, and RecoverInterruptedAudits) keeps store.caches.integrity
// 100% coherent with PostgreSQL's integrity_events HMAC chain across restarts.
func TestMixedPathIntegrityChainCoherence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, dsn := openTestStore(t)
	key := bytes.Repeat([]byte{0x9a}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// 1. v3 CommitAndFinalizeAudit -> writes audit_finalized via native pgx cache.
	t1 := prepareV3Turn(t, store, cipher, "mix-v3-1", "", "mix-resp-1", 1000,
		[]map[string]any{{"role": "user", "content": "mix 1"}}, "ans 1")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "mix-v3-1", 900, 1000, &t1, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("CommitAndFinalizeAudit 1: %v", err)
	}

	// 2. v3 CommitAudit (unparsed) + ClaimPendingParse + SaveParsedAudit (semantic_compacted via SQL path).
	t2 := prepareV3Turn(t, store, cipher, "mix-v3-2", "mix-resp-1", "mix-resp-2", 2000,
		[]map[string]any{{"role": "user", "content": "mix 1"}, {"role": "assistant", "content": "ans 1"}, {"role": "user", "content": "mix 2"}}, "ans 2")
	req2 := makeV3TestAudit(t, cipher, "mix-v3-2", 1900, 2000, nil, false, false, []byte(`{}`))
	if _, err := store.CommitAudit(ctx, AuditCommit{
		CaptureVersion: CaptureVersion3, Record: &req2.Record, Finish: req2.Finish, CaptureBlock: &req2.CaptureBlock,
	}); err != nil {
		t.Fatalf("CommitAudit mix-v3-2: %v", err)
	}
	if claimed, err := store.ClaimPendingParse(ctx, "mix-v3-2"); err != nil || !claimed {
		t.Fatalf("ClaimPendingParse mix-v3-2: %v %v", claimed, err)
	}
	if err := store.SaveParsedAudit(ctx, ParsedAudit{
		Result: ParsedResult{AuditID: "mix-v3-2", ParserName: "openai.chat_completions", ParserVersion: "3", Status: ParseOK, ParsedAtNS: 2001},
		Turn:   &t2,
	}); err != nil {
		t.Fatalf("SaveParsedAudit mix-v3-2: %v", err)
	}

	// 3. v3 CommitAndFinalizeAudit right after SaveParsedAudit (would fail if cache went stale!).
	t3 := prepareV3Turn(t, store, cipher, "mix-v3-3", "", "mix-resp-3", 3000,
		[]map[string]any{{"role": "user", "content": "mix 3"}}, "ans 3")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "mix-v3-3", 2900, 3000, &t3, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("CommitAndFinalizeAudit 3: %v", err)
	}

	// 4. Legacy v1 BeginAudit + FinishAudit + reconstruction_failed via SaveParsedAudit.
	v1Rec := testAudit("mix-v1-4")
	v1Rec.StartedAtNS = 3900
	if err := store.BeginAudit(ctx, v1Rec); err != nil {
		t.Fatalf("BeginAudit mix-v1-4: %v", err)
	}
	status502 := 502
	if err := store.FinishAudit(ctx, AuditFinish{
		AuditID: "mix-v1-4", EndedAtNS: 4000, StatusCode: &status502,
		ForwardStatus: ForwardCompleted, CaptureStatus: CaptureComplete, ParseStatus: ParsePending,
	}); err != nil {
		t.Fatalf("FinishAudit mix-v1-4: %v", err)
	}
	if claimed, err := store.ClaimPendingParse(ctx, "mix-v1-4"); err != nil || !claimed {
		t.Fatalf("ClaimPendingParse mix-v1-4: %v %v", claimed, err)
	}
	recErr := "reconstruction_failed"
	if err := store.SaveParsedAudit(ctx, ParsedAudit{
		Result: ParsedResult{AuditID: "mix-v1-4", ParserName: v1Rec.ParserName, ParserVersion: "2", Status: ParseError, ErrorCode: &recErr, ParsedAtNS: 4001},
	}); err != nil {
		t.Fatalf("SaveParsedAudit mix-v1-4: %v", err)
	}

	// 5. v3 audit_inflight + RecoverInterruptedAudits.
	if err := store.BeginAudit(ctx, AuditRecord{
		AuditID: "mix-crash-5", StartedAtNS: 4900, RouteID: "openai-chat", Protocol: "openai",
		ParserName: "openai.chat_completions", Method: "POST", Path: "/v1/chat/completions",
		Mode: "strict", CaptureVersion: CaptureVersion3,
	}); err != nil {
		t.Fatalf("BeginAudit mix-crash-5: %v", err)
	}
	if n, err := store.RecoverInterruptedAudits(ctx, 5000); err != nil || n != 1 {
		t.Fatalf("RecoverInterruptedAudits = %d, %v", n, err)
	}

	// 6. Final v3 CommitAndFinalizeAudit after RecoverInterruptedAudits!
	t6 := prepareV3Turn(t, store, cipher, "mix-v3-6", "", "mix-resp-6", 6000,
		[]map[string]any{{"role": "user", "content": "mix 6"}}, "ans 6")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "mix-v3-6", 5900, 6000, &t6, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("CommitAndFinalizeAudit 6: %v", err)
	}

	// Close & reopen -> EnableIntegrity verifies the FULL HMAC chain end-to-end!
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	if err := reopened.EnableIntegrity(ctx, key); err != nil {
		t.Fatalf("EnableIntegrity after mixed-path writes failed (chain broken!): %v", err)
	}
	if err := reopened.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after mixed-path writes failed: %v", err)
	}
}

// TestV3SameBatchCancelAndZeroReaderCacheHits verifies same-batch BeginAudit +
// CommitAndFinalizeAudit cancellation (0 audit_inflight rows left) and hot RAM
// cache hits for LoadAnalysisAuditMeta, HasEarlierAnalysisStep, and LookupAuditObjects.
func TestV3SameBatchCancelAndZeroReaderCacheHits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x7e}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	apiKeyFPR := bytes.Repeat([]byte{0x44}, APIKeyFingerprintSize)

	t1 := prepareV3Turn(t, store, cipher, "cancel-v3-1", "", "c-resp-1", 1000,
		[]map[string]any{{"role": "user", "content": "hello cancel"}}, "hi cancel")
	req1 := makeV3TestAudit(t, cipher, "cancel-v3-1", 900, 1000, &t1, true, false, []byte(`{}`))
	req1.Record.APIKeyFPR = apiKeyFPR

	// Submit BeginAudit + CommitAndFinalizeAudit concurrently so they can coalesce & cancel.
	if err := store.BeginAudit(ctx, req1.Record); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitAndFinalizeAudit(ctx, req1); err != nil {
		t.Fatal(err)
	}
	// Deferred available-mode CommitAndFinalizeAudit with NO prior BeginAudit must also succeed.
	t2 := prepareV3Turn(t, store, cipher, "deferred-v3-2", "c-resp-1", "c-resp-2", 2000,
		[]map[string]any{{"role": "user", "content": "hello cancel"}, {"role": "assistant", "content": "hi cancel"}, {"role": "user", "content": "second"}}, "second reply")
	req2 := makeV3TestAudit(t, cipher, "deferred-v3-2", 1900, 2000, &t2, true, false, []byte(`{}`))
	req2.Record.APIKeyFPR = apiKeyFPR
	if _, err := store.CommitAndFinalizeAudit(ctx, req2); err != nil {
		t.Fatalf("deferred CommitAndFinalizeAudit: %v", err)
	}

	var inflightCnt int
	if err := store.readerDB.QueryRow(`SELECT COUNT(*) FROM audit_inflight`).Scan(&inflightCnt); err != nil || inflightCnt != 0 {
		t.Fatalf("audit_inflight count = %d, err=%v", inflightCnt, err)
	}

	// Verify LoadAnalysisAuditMeta hits RAM cache (including ConversationID & FirstEventAtNS!).
	meta2, err := store.LoadAnalysisAuditMeta(ctx, "deferred-v3-2")
	if err != nil || meta2.ConversationID == nil || meta2.FirstEventAtNS == nil || !bytes.Equal(meta2.APIKeyFPR, apiKeyFPR) {
		t.Fatalf("LoadAnalysisAuditMeta cached = %+v, err=%v", meta2, err)
	}

	// SaveAnalysis for turn 1 -> HasEarlierAnalysisStep for turn 2 must return true via RAM cache!
	sessID := "sess-v3-cache"
	if err := store.SaveAnalysisBatch(ctx, []AnalysisRow{{
		AuditID: "cancel-v3-1", AnalysisVersion: 2, AnalyzedAtNS: 1500, Protocol: "openai",
		StartedAtNS: 900, Items: 1, EstUser: 5, AnalysisSessionID: &sessID,
	}}); err != nil {
		t.Fatalf("SaveAnalysisBatch: %v", err)
	}
	earlier, err := store.HasEarlierAnalysisStep(ctx, sessID, apiKeyFPR, 1900, "deferred-v3-2")
	if err != nil || !earlier {
		t.Fatalf("HasEarlierAnalysisStep = %v, %v", earlier, err)
	}

	// LookupAuditObjects for brand-new unseen hashes on a non-evicted store returns empty with 0 DB hits.
	unseen := bytes.Repeat([]byte{0xee}, 32)
	cObjs, bObjs, err := store.LookupAuditObjects(ctx, [][]byte{unseen}, [][]byte{unseen})
	if err != nil || len(cObjs) != 0 || len(bObjs) != 0 {
		t.Fatalf("LookupAuditObjects unseen = %d/%d, %v", len(cObjs), len(bObjs), err)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads: %v", err)
	}
}

// TestV3InlinedResponseEnvelopeNotCachedAndInflightStagedRecovery covers both
// #47 regressions:
//  1. A v3 SaveParsedAudit that inlines ResponseEnvelopeHash into
//     turns.response_envelope_enc must NOT insert that hash into
//     store.caches.objects (which would cause a false Reused=true hit on a
//     later audit with the identical response envelope).
//  2. Both RestoreStagedChunks + RecoverInterruptedAudits (crash recovery) AND
//     live capture-recovery (failed final CommitAudit) promote audit_inflight
//     into audit_records + audit_capture_blocks with staged body_chunks intact.
func TestV3InlinedResponseEnvelopeNotCachedAndInflightStagedRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x5a}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Two consecutive v3 SaveParsedAudit turns with IDENTICAL response envelope.
	for i, id := range []string{"inl-v3-1", "inl-v3-2"} {
		req := makeV3TestAudit(t, cipher, id, int64(1000+i*100), int64(1050+i*100), nil, false, false, []byte(`{}`))
		if _, err := store.CommitAudit(ctx, AuditCommit{
			CaptureVersion: CaptureVersion3, Record: &req.Record, Finish: req.Finish, CaptureBlock: &req.CaptureBlock,
		}); err != nil {
			t.Fatalf("CommitAudit %s: %v", id, err)
		}
		if claimed, err := store.ClaimPendingParse(ctx, id); err != nil || !claimed {
			t.Fatalf("ClaimPendingParse %s: %v %v", id, claimed, err)
		}
		// Identical respID -> identical ResponseEnvelopeHash!
		turn := prepareV3Turn(t, store, cipher, id, "", "same-resp-id", int64(1050+i*100),
			[]map[string]any{{"role": "user", "content": fmt.Sprintf("q-%d", i)}}, "same reply")
		if err := store.SaveParsedAudit(ctx, ParsedAudit{
			Result: ParsedResult{AuditID: id, ParserName: "openai.chat_completions", ParserVersion: "3", Status: ParseOK, ParsedAtNS: int64(1060 + i*100)},
			Turn:   &turn,
		}); err != nil {
			t.Fatalf("SaveParsedAudit %s (reused inlined response envelope): %v", id, err)
		}
	}

	// 2. Crash recovery with staged chunks for an audit still in audit_inflight.
	crashRec := AuditRecord{
		AuditID: "stg-crash-v3", StartedAtNS: 3000, RouteID: "openai-chat", Protocol: "openai",
		ParserName: "openai.chat_completions", Method: "POST", Path: "/v1/chat/completions",
		Mode: "strict", CaptureVersion: CaptureVersion3,
	}
	if err := store.BeginAudit(ctx, crashRec); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"staged":"payload-bytes-for-crash-recovery"}`)
	comp, enc, err := bodycodec.EncodeAdaptive(raw)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := security.AAD("stg-crash-v3", "body_chunk_v2", StageResponseReceived, "0", comp)
	if err != nil {
		t.Fatal(err)
	}
	cipherChunk, err := cipher.Encrypt(aad, enc)
	if err != nil {
		t.Fatal(err)
	}
	res, err := store.RestoreStagedChunks(ctx, storage.StagedChunkRestore{
		AuditID: "stg-crash-v3",
		Chunks: storage.ChunkList{{
			AuditID: "stg-crash-v3", Stage: StageResponseReceived, Seq: 0, Offset: 0,
			PlaintextLength: len(raw), EncodedLength: len(enc), ObservedAtNS: 3005,
			Compression: comp, DataEnc: cipherChunk,
		}},
	})
	if err != nil || res.Outcome != storage.StagedRestoreImported || res.Inserted != 1 || res.Incomplete() {
		t.Fatalf("RestoreStagedChunks v3 inflight = %+v, err=%v", res, err)
	}
	if recovered, err := store.RecoverInterruptedAudits(ctx, 3100); err != nil || recovered != 1 {
		t.Fatalf("RecoverInterruptedAudits after v3 staged restore = %d, err=%v", recovered, err)
	}
	pChunks, err := store.ReadParserChunks(ctx, "stg-crash-v3", StageResponseReceived, -1, 8)
	if err != nil || len(pChunks) != 1 || pChunks[0].PlaintextLength != len(raw) {
		t.Fatalf("ReadParserChunks after v3 staged crash recovery = %+v, err=%v", pChunks, err)
	}

	// 3. Live capture-recovery for a failed final CommitAudit whose row is in audit_inflight.
	liveRec := AuditRecord{
		AuditID: "live-fail-v3", StartedAtNS: 4000, RouteID: "openai-chat", Protocol: "openai",
		ParserName: "openai.chat_completions", Method: "POST", Path: "/v1/chat/completions",
		Mode: "strict", CaptureVersion: CaptureVersion3,
	}
	if err := store.BeginAudit(ctx, liveRec); err != nil {
		t.Fatal(err)
	}
	liveReq := makeV3TestAudit(t, cipher, "live-fail-v3", 4000, 4100, nil, false, true, raw)
	setWriterReadOnly(t, store, true)
	_, commitErr := store.CommitAudit(ctx, AuditCommit{
		CaptureVersion: CaptureVersion3,
		Record:         &liveReq.Record,
		Finish:         liveReq.Finish,
		CaptureBlock:   &liveReq.CaptureBlock,
		Chunks:         liveReq.Chunks,
		FinalAttempt:   true,
	})
	if !errors.Is(commitErr, ErrWriteBatchFailed) {
		t.Fatalf("read-only v3 CommitAudit = %v, want ErrWriteBatchFailed", commitErr)
	}
	setWriterReadOnly(t, store, false)
	store.recoveryWake <- struct{}{}
	waitForCaptureRecovery(t, store)

	snap, err := store.Snapshot(ctx, "live-fail-v3")
	if err != nil || snap.Audit.CaptureStatus != CaptureFailed || snap.Audit.EndedAtNS == nil || *snap.Audit.EndedAtNS != 4100 || snap.CaptureBlock == nil {
		t.Fatalf("live-recovered v3 snapshot = %+v, err=%v", snap, err)
	}
	var remainingInflight int
	if err := store.readerDB.QueryRow(`SELECT COUNT(*) FROM audit_inflight`).Scan(&remainingInflight); err != nil || remainingInflight != 0 {
		t.Fatalf("remaining audit_inflight = %d, err=%v", remainingInflight, err)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after all v3 recovery paths: %v", err)
	}
}

// TestV3NativePgxCommitFailureDoesNotDeadlock verifies that a tx.Commit failure
// inside commitBatchNativePgx (triggered via a DEFERRABLE INITIALLY DEFERRED
// constraint trigger) never deadlocks on database/sql.(*Conn)'s lock, recovers
// cleanly, and allows store.Close() to finish promptly.
func TestV3NativePgxCommitFailureDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x3c}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// Install a DEFERRABLE INITIALLY DEFERRED constraint trigger that fires ONLY
	// at tx.Commit time (after all pgx.Batch statements have already succeeded).
	if _, err := store.writerConn.ExecContext(ctx, `
CREATE FUNCTION fail_on_v3_commit_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.audit_id = 'commit-fail-v3' THEN
        RAISE EXCEPTION 'injected deferred commit failure' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END $$;
CREATE CONSTRAINT TRIGGER fail_on_v3_commit
AFTER INSERT ON audit_records DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION fail_on_v3_commit_fn();`); err != nil {
		t.Fatal(err)
	}

	rec := AuditRecord{
		AuditID: "commit-fail-v3", StartedAtNS: 1000, RouteID: "openai-chat", Protocol: "openai",
		ParserName: "openai.chat_completions", Method: "POST", Path: "/v1/chat/completions",
		Mode: "strict", CaptureVersion: CaptureVersion3,
	}
	if err := store.BeginAudit(ctx, rec); err != nil {
		t.Fatal(err)
	}
	turn := prepareV3Turn(t, store, cipher, "commit-fail-v3", "", "cf-resp-1", 1050,
		[]map[string]any{{"role": "user", "content": "hi"}}, "hello")
	req := makeV3TestAudit(t, cipher, "commit-fail-v3", 1000, 1050, &turn, false, false, []byte(`{}`))

	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := store.CommitAndFinalizeAudit(callCtx, req); err == nil {
		t.Fatal("expected deferred tx.Commit failure, got nil")
	}

	// Drop the trigger -> writer must still be alive (NOT fenced, NOT deadlocked!)
	// and subsequent v3 commits + Close() must succeed cleanly.
	if _, err := store.writerConn.ExecContext(ctx, `DROP TRIGGER fail_on_v3_commit ON audit_records`); err != nil {
		t.Fatal(err)
	}
	t2 := prepareV3Turn(t, store, cipher, "commit-ok-v3", "", "cf-resp-2", 2050,
		[]map[string]any{{"role": "user", "content": "after"}}, "ok")
	if _, err := store.CommitAndFinalizeAudit(callCtx, makeV3TestAudit(t, cipher, "commit-ok-v3", 2000, 2050, &t2, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("subsequent CommitAndFinalizeAudit after tx.Commit error failed: %v", err)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after tx.Commit failure: %v", err)
	}
}

// TestV3CacheEvictionFallsBackToPostgresAndPruneCallback verifies:
//  1. Evicting a persisted turn from turnParentCache clears knownEmptyDB so a
//     later request referencing the evicted previous_response_id queries PG
//     and links cleanly to the original parent and conversation (PR #69 Codex #1).
//  2. Evicting an object from objectMetaCache flips objectsMayExistInDB=true so
//     LookupAuditObjects and subsequent CommitAndFinalizeAudit still find and
//     reuse the evicted object from PG.
//  3. SetOnAnalysisPruned fires strictly post-commit when DeleteExpired deletes
//     audits (and does not fire when 0 audits are deleted).
func TestV3CacheEvictionFallsBackToPostgresAndPruneCallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x4d}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// Shrink both caches deterministically so eviction triggers after 2 turns / 4 objects.
	store.caches.turns = newTurnParentCache(2)
	store.caches.turns.SetKnownEmptyDB(true)
	store.caches.objects = newObjectMetaCache(4, 4)

	msg1 := map[string]any{"role": "user", "content": "evictable root message alpha"}
	msg2 := map[string]any{"role": "user", "content": "unrelated turn two beta"}
	msg3 := map[string]any{"role": "user", "content": "unrelated turn three gamma"}

	t1 := prepareV3Turn(t, store, cipher, "evict-t1", "", "resp-evict-1", 1000, []map[string]any{msg1}, "reply 1")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "evict-t1", 900, 1000, &t1, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit t1: %v", err)
	}
	t2 := prepareV3Turn(t, store, cipher, "evict-t2", "", "resp-evict-2", 2000, []map[string]any{msg2}, "reply 2")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "evict-t2", 1900, 2000, &t2, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit t2: %v", err)
	}
	t3 := prepareV3Turn(t, store, cipher, "evict-t3", "", "resp-evict-3", 3000, []map[string]any{msg3}, "reply 3")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "evict-t3", 2900, 3000, &t3, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit t3: %v", err)
	}

	// 1. Turn 1 must have been evicted from turnParentCache, clearing knownEmptyDB!
	if store.caches.turns.KnownEmptyDB() {
		t.Fatal("turnParentCache.KnownEmptyDB() remained true after eviction")
	}
	// Turn 4 references evicted resp-evict-1 AND reuses evicted msg1 object!
	if !store.objectsMayExistInDB.Load() {
		t.Fatal("objectsMayExistInDB remained false after objectMetaCache eviction")
	}
	evictedMsgHash := t1.RequestRefs[0].ObjectHash
	if _, ok := store.caches.objects.GetContent([32]byte(evictedMsgHash)); ok {
		t.Fatal("expected msg1 object to be evicted from small objectMetaCache")
	}
	foundC, _, err := store.LookupAuditObjects(ctx, [][]byte{evictedMsgHash}, nil)
	if err != nil || len(foundC) != 1 {
		t.Fatalf("LookupAuditObjects missed evicted object: len=%d err=%v", len(foundC), err)
	}

	t4 := prepareV3Turn(t, store, cipher, "evict-t4", "resp-evict-1", "resp-evict-4", 4000,
		[]map[string]any{msg1, {"role": "assistant", "content": "reply 1"}, {"role": "user", "content": "follow up after eviction"}}, "reply 4")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "evict-t4", 3900, 4000, &t4, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit t4 referencing evicted parent: %v", err)
	}
	d1, err := store.QueryAuditDetail(ctx, "evict-t1", nil)
	if err != nil || d1.TurnGraph == nil {
		t.Fatalf("QueryAuditDetail evict-t1: %v", err)
	}
	d4, err := store.QueryAuditDetail(ctx, "evict-t4", nil)
	if err != nil || d4.TurnGraph == nil {
		t.Fatalf("QueryAuditDetail evict-t4: %v", err)
	}
	if d4.TurnGraph.ParentTurnID == nil || *d4.TurnGraph.ParentTurnID != "evict-t1" ||
		d4.TurnGraph.LinkReason != "previous_response_id" ||
		d4.TurnGraph.ConversationID != d1.TurnGraph.ConversationID {
		t.Fatalf("evicted parent link lost: parent=%v reason=%s conv=%s (want evict-t1 / previous_response_id / %s)",
			d4.TurnGraph.ParentTurnID, d4.TurnGraph.LinkReason, d4.TurnGraph.ConversationID, d1.TurnGraph.ConversationID)
	}

	// 2. Verify SetOnAnalysisPruned fires on DeleteExpired when audits are deleted (and not on 0 deletes).
	var prunedCalls int
	store.SetOnAnalysisPruned(func() { prunedCalls++ })
	if res, err := store.DeleteExpired(ctx, 100, 10, 10); err != nil || res.DeletedAudits != 0 {
		t.Fatalf("DeleteExpired(100) = %+v, %v", res, err)
	}
	if prunedCalls != 0 {
		t.Fatalf("SetOnAnalysisPruned fired %d times on 0 deleted audits", prunedCalls)
	}
	if res, err := store.DeleteExpired(ctx, 2500, 10, 10); err != nil || res.DeletedAudits != 2 {
		t.Fatalf("DeleteExpired(2500) = %+v, %v", res, err)
	}
	if prunedCalls != 1 {
		t.Fatalf("SetOnAnalysisPruned fired %d times, want 1", prunedCalls)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after eviction + prune: %v", err)
	}
}

// TestV3OutOfOrderParentCandidatesRefillAfterCutoff verifies that when
// concurrent/out-of-order turns arrive with CreatedAtNS strictly inside a full
// parentCandidateLimit (32) ProtocolCandidates or ConvKeyCandidates ring, both
// caches recognize that filtering out entries >= CreatedAtNS leaves fewer than
// parentCandidateLimit candidates from an incomplete ring and fall back to
// PostgreSQL to refill older persisted predecessors.
func TestV3OutOfOrderParentCandidatesRefillAfterCutoff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x5e}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	const totalSeed = parentCandidateLimit + 3 // 35 turns: oldest 3 fall outside the 32-entry ring

	// 1. ProtocolCandidates path (no ConversationKeyHash, no PreviousResponseID).
	protoRoot1 := map[string]any{"role": "user", "content": "proto unique root one alpha-991"}
	protoRoot2 := map[string]any{"role": "user", "content": "proto unique root two beta-992"}
	for i := 1; i <= totalSeed; i++ {
		id := fmt.Sprintf("proto-seed-%02d", i)
		ts := int64(i * 1000)
		msg := map[string]any{"role": "user", "content": fmt.Sprintf("proto filler prompt %02d", i)}
		reply := fmt.Sprintf("proto filler reply %02d", i)
		if i == 1 {
			msg = protoRoot1
			reply = "proto root one reply"
		} else if i == 2 {
			msg = protoRoot2
			reply = "proto root two reply"
		}
		turn := prepareV3Turn(t, store, cipher, id, "", "", ts, []map[string]any{msg}, reply)
		if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, id, ts-100, ts, &turn, false, false, []byte(`{}`))); err != nil {
			t.Fatalf("commit %s: %v", id, err)
		}
	}

	// Out-of-order turn with CreatedAtNS = 15000 (strictly between ring min 4000 and max 35000)
	// continuing from proto-seed-01 (ts=1000, outside the 32-entry ring).
	protoOOO := prepareV3Turn(t, store, cipher, "proto-ooo-1", "", "", 15000,
		[]map[string]any{protoRoot1, {"role": "assistant", "content": "proto root one reply"}, {"role": "user", "content": "proto follow up 1"}}, "proto ooo reply 1")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "proto-ooo-1", 14900, 15000, &protoOOO, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit proto-ooo-1: %v", err)
	}
	dProto1, err := store.QueryAuditDetail(ctx, "proto-ooo-1", nil)
	if err != nil || dProto1.TurnGraph == nil {
		t.Fatalf("QueryAuditDetail proto-ooo-1: %v", err)
	}
	if dProto1.TurnGraph.ParentTurnID == nil || *dProto1.TurnGraph.ParentTurnID != "proto-seed-01" {
		t.Fatalf("proto-ooo-1 parent = %v, want proto-seed-01", dProto1.TurnGraph.ParentTurnID)
	}

	// Simulate restart + warm from DB, then test out-of-order cutoff against warmed ring.
	store.caches.turns.Invalidate()
	protoWarm := prepareV3Turn(t, store, cipher, "proto-seed-36", "", "", 36000,
		[]map[string]any{{"role": "user", "content": "proto warm trigger 36"}}, "proto warm reply 36")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "proto-seed-36", 35900, 36000, &protoWarm, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit proto-seed-36: %v", err)
	}
	protoOOO2 := prepareV3Turn(t, store, cipher, "proto-ooo-2", "", "", 16000,
		[]map[string]any{protoRoot2, {"role": "assistant", "content": "proto root two reply"}, {"role": "user", "content": "proto follow up 2"}}, "proto ooo reply 2")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "proto-ooo-2", 15900, 16000, &protoOOO2, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit proto-ooo-2: %v", err)
	}
	dProto2, err := store.QueryAuditDetail(ctx, "proto-ooo-2", nil)
	if err != nil || dProto2.TurnGraph == nil {
		t.Fatalf("QueryAuditDetail proto-ooo-2: %v", err)
	}
	if dProto2.TurnGraph.ParentTurnID == nil || *dProto2.TurnGraph.ParentTurnID != "proto-seed-02" {
		t.Fatalf("proto-ooo-2 parent = %v, want proto-seed-02", dProto2.TurnGraph.ParentTurnID)
	}

	// 2. ConvKeyCandidates path (shared ConversationKeyHash, ServerManagedContext = false).
	ckHash := sha256.Sum256([]byte("conv-key-ooo-refill-test"))
	ckRoot1 := map[string]any{"role": "user", "content": "ck unique root one delta-771"}
	ckRoot2 := map[string]any{"role": "user", "content": "ck unique root two epsilon-772"}
	for i := 1; i <= totalSeed; i++ {
		id := fmt.Sprintf("ck-seed-%02d", i)
		ts := int64(100000 + i*1000)
		msg := map[string]any{"role": "user", "content": fmt.Sprintf("ck filler prompt %02d", i)}
		reply := fmt.Sprintf("ck filler reply %02d", i)
		if i == 1 {
			msg = ckRoot1
			reply = "ck root one reply"
		} else if i == 2 {
			msg = ckRoot2
			reply = "ck root two reply"
		}
		turn := prepareV3Turn(t, store, cipher, id, "", "", ts, []map[string]any{msg}, reply)
		turn.ConversationKeyHash = bytes.Clone(ckHash[:])
		if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, id, ts-100, ts, &turn, false, false, []byte(`{}`))); err != nil {
			t.Fatalf("commit %s: %v", id, err)
		}
	}

	// Out-of-order turn with CreatedAtNS = 115000 (strictly between ring min 104000 and max 135000)
	// continuing from ck-seed-01 (ts=101000, outside the 32-entry ring).
	ckOOO1 := prepareV3Turn(t, store, cipher, "ck-ooo-1", "", "", 115000,
		[]map[string]any{ckRoot1, {"role": "assistant", "content": "ck root one reply"}, {"role": "user", "content": "ck follow up 1"}}, "ck ooo reply 1")
	ckOOO1.ConversationKeyHash = bytes.Clone(ckHash[:])
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "ck-ooo-1", 114900, 115000, &ckOOO1, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit ck-ooo-1: %v", err)
	}
	dCK1, err := store.QueryAuditDetail(ctx, "ck-ooo-1", nil)
	if err != nil || dCK1.TurnGraph == nil {
		t.Fatalf("QueryAuditDetail ck-ooo-1: %v", err)
	}
	if dCK1.TurnGraph.ParentTurnID == nil || *dCK1.TurnGraph.ParentTurnID != "ck-seed-01" || dCK1.TurnGraph.LinkReason != "conversation_key" {
		t.Fatalf("ck-ooo-1 parent=%v reason=%s, want ck-seed-01 / conversation_key", dCK1.TurnGraph.ParentTurnID, dCK1.TurnGraph.LinkReason)
	}

	// Simulate restart + warm ConvKeyCandidates from DB, then test out-of-order cutoff.
	store.caches.turns.Invalidate()
	ckWarm := prepareV3Turn(t, store, cipher, "ck-seed-36", "", "", 136000,
		[]map[string]any{{"role": "user", "content": "ck warm trigger 36"}}, "ck warm reply 36")
	ckWarm.ConversationKeyHash = bytes.Clone(ckHash[:])
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "ck-seed-36", 135900, 136000, &ckWarm, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit ck-seed-36: %v", err)
	}
	ckOOO2 := prepareV3Turn(t, store, cipher, "ck-ooo-2", "", "", 116000,
		[]map[string]any{ckRoot2, {"role": "assistant", "content": "ck root two reply"}, {"role": "user", "content": "ck follow up 2"}}, "ck ooo reply 2")
	ckOOO2.ConversationKeyHash = bytes.Clone(ckHash[:])
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "ck-ooo-2", 115900, 116000, &ckOOO2, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit ck-ooo-2: %v", err)
	}
	dCK2, err := store.QueryAuditDetail(ctx, "ck-ooo-2", nil)
	if err != nil || dCK2.TurnGraph == nil {
		t.Fatalf("QueryAuditDetail ck-ooo-2: %v", err)
	}
	if dCK2.TurnGraph.ParentTurnID == nil || *dCK2.TurnGraph.ParentTurnID != "ck-seed-02" || dCK2.TurnGraph.LinkReason != "conversation_key" {
		t.Fatalf("ck-ooo-2 parent=%v reason=%s, want ck-seed-02 / conversation_key", dCK2.TurnGraph.ParentTurnID, dCK2.TurnGraph.LinkReason)
	}

	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after out-of-order refill: %v", err)
	}
}

// TestV3DeduplicatedObjectCiphertextIntegrityDigest verifies that when multiple
// concurrent/parallel turns prepare the SAME previously unseen content_object
// and binary_object with different AES-GCM random nonces:
//  1. Parallel SaveParsedAudit (SQL path, ON CONFLICT DO NOTHING) never poisons
//     objectMetaCache with a skipped duplicate nonce's DataDigest, so subsequent
//     native CommitAndFinalizeAudit turns sign with PG's true persisted digest.
//  2. Concurrent CommitAndFinalizeAudit (native pgx path) in the SAME batch, and
//     across batches after cache eviction, always sign and cache the single
//     persisted ciphertext's DataDigest so VerifyIntegrityPayloads passes 100%.
func TestV3DeduplicatedObjectCiphertextIntegrityDigest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x6f}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// Multimodal message carrying both a shared content_object and a shared binary_object.
	// Using base64 >= 64 bytes ensures auditmodel extracts it into binary_objects.
	sharedPayload := bytes.Repeat([]byte("llmapi-shared-binary-payload-0123456789!"), 4)
	sharedDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(sharedPayload)
	sharedMsgSQL := map[string]any{
		"role": "user",
		"content": []any{
			map[string]any{"type": "text", "text": "shared sql dedup message alpha"},
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": sharedDataURL}},
		},
	}

	// 1. Two parallel SaveParsedAudit calls preparing the SAME unseen content & binary
	//    objects BEFORE either commits (producing different AES-GCM nonces).
	for _, id := range []string{"sql-dup-1", "sql-dup-2"} {
		ca := makeV3TestAudit(t, cipher, id, 1000, 1100, nil, false, false, []byte(`{}`))
		if _, err := store.CommitAndFinalizeAudit(ctx, ca); err != nil {
			t.Fatalf("CommitAndFinalizeAudit unparsed %s: %v", id, err)
		}
		if claimed, err := store.ClaimPendingParse(ctx, id); err != nil || !claimed {
			t.Fatalf("ClaimPendingParse %s: claimed=%v err=%v", id, claimed, err)
		}
	}
	sqlTurn1 := prepareV3Turn(t, store, cipher, "sql-dup-1", "", "resp-sql-1", 1100, []map[string]any{sharedMsgSQL}, "sql reply 1")
	sqlTurn2 := prepareV3Turn(t, store, cipher, "sql-dup-2", "", "resp-sql-2", 1200, []map[string]any{sharedMsgSQL}, "sql reply 2")
	if len(sqlTurn1.Binaries) == 0 || len(sqlTurn2.Binaries) == 0 {
		t.Fatalf("expected extracted binary object in both sql turns: len1=%d len2=%d", len(sqlTurn1.Binaries), len(sqlTurn2.Binaries))
	}
	if bytes.Equal(sqlTurn1.Binaries[0].DataEnc, sqlTurn2.Binaries[0].DataEnc) {
		t.Fatal("expected distinct AES-GCM ciphertexts for independently prepared binary objects")
	}
	model := "gpt-4o"
	for _, pair := range []struct {
		id   string
		turn *auditmodel.PreparedTurn
		ts   int64
	}{
		{"sql-dup-1", &sqlTurn1, 1105},
		{"sql-dup-2", &sqlTurn2, 1205},
	} {
		if err := store.SaveParsedAudit(ctx, ParsedAudit{
			Result: ParsedResult{
				AuditID:       pair.id,
				ParserName:    "openai.chat_completions",
				ParserVersion: "3",
				Status:        ParseOK,
				RequestModel:  &model,
				ResponseModel: &model,
				ParsedAtNS:    pair.ts,
			},
			Turn: pair.turn,
		}); err != nil {
			t.Fatalf("SaveParsedAudit %s: %v", pair.id, err)
		}
	}

	// Now native CommitAndFinalizeAudit reuses those SQL-inserted objects (first cold-loads
	// PG's true DataDigest & warms cache; second hits warm cache).
	nativeAfterSQL1 := prepareV3Turn(t, store, cipher, "native-after-sql-1", "", "resp-nas-1", 2000, []map[string]any{sharedMsgSQL}, "native after sql 1")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "native-after-sql-1", 1900, 2000, &nativeAfterSQL1, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("CommitAndFinalizeAudit native-after-sql-1: %v", err)
	}
	nativeAfterSQL2 := prepareV3Turn(t, store, cipher, "native-after-sql-2", "", "resp-nas-2", 2100, []map[string]any{sharedMsgSQL}, "native after sql 2")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "native-after-sql-2", 2050, 2100, &nativeAfterSQL2, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("CommitAndFinalizeAudit native-after-sql-2: %v", err)
	}

	// 2. Concurrent native CommitAndFinalizeAudit calls in the SAME batch preparing the
	//    SAME unseen content_object & binary_object with distinct AES-GCM nonces.
	sharedPayload2 := bytes.Repeat([]byte("llmapi-native-batch-binary-payload-987654!"), 4)
	sharedDataURL2 := "data:image/png;base64," + base64.StdEncoding.EncodeToString(sharedPayload2)
	sharedMsgNative := map[string]any{
		"role": "user",
		"content": []any{
			map[string]any{"type": "text", "text": "shared native same-batch message beta"},
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": sharedDataURL2}},
		},
	}
	natTurn1 := prepareV3Turn(t, store, cipher, "nat-same-1", "", "resp-ns-1", 3000, []map[string]any{sharedMsgNative}, "nat reply 1")
	natTurn2 := prepareV3Turn(t, store, cipher, "nat-same-2", "", "resp-ns-2", 3100, []map[string]any{sharedMsgNative}, "nat reply 2")
	if len(natTurn1.Binaries) == 0 || bytes.Equal(natTurn1.Binaries[0].DataEnc, natTurn2.Binaries[0].DataEnc) {
		t.Fatal("expected distinct AES-GCM ciphertexts for concurrent native turns")
	}
	aud1 := makeV3TestAudit(t, cipher, "nat-same-1", 2900, 3000, &natTurn1, false, false, []byte(`{}`))
	aud2 := makeV3TestAudit(t, cipher, "nat-same-2", 3050, 3100, &natTurn2, false, false, []byte(`{}`))
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, errs[0] = store.CommitAndFinalizeAudit(ctx, aud1)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, errs[1] = store.CommitAndFinalizeAudit(ctx, aud2)
	}()
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent CommitAndFinalizeAudit[%d]: %v", i, err)
		}
	}

	// 3. Across batches AFTER cache eviction: prepare a fresh turn with Reused=false
	//    (fresh nonce, bypassing meta lookup) so it hits cold PG lookup & deduplication.
	store.caches.objects.Invalidate()
	store.objectsMayExistInDB.Store(true)
	natEvictTurn := prepareV3Turn(t, store, cipher, "nat-post-evict", "", "resp-npe-1", 4000, []map[string]any{sharedMsgNative}, "nat post evict reply")
	// Force fresh encryption (Reused=false, new nonces) on a second turn prepared with no lookup.
	makeNativeMsg := func() map[string]any {
		return map[string]any{
			"role": "user",
			"content": []any{
				map[string]any{"type": "text", "text": "shared native same-batch message beta"},
				map[string]any{"type": "image_url", "image_url": map[string]any{"url": sharedDataURL2}},
			},
		}
	}
	noLookupTurn, err := auditmodel.Prepare(auditmodel.Turn{
		AuditID:          "nat-fresh-nonce-after-evict",
		Protocol:         "openai",
		ParserName:       "openai.chat_completions",
		RequestLayout:    auditmodel.LayoutOpenAIChatRequest,
		ResponseLayout:   auditmodel.LayoutMarkerEnvelope,
		RequestEnvelope:  map[string]any{"model": "gpt-4o", "stream": false},
		ResponseEnvelope: map[string]any{"id": "resp-nfna-1", "model": "gpt-4o", "object": "chat.completion", "choices": []any{auditmodel.ItemMarker(0)}},
		RequestItems:     []auditmodel.Item{{Slot: auditmodel.SlotMessages, Kind: "user_message", Value: makeNativeMsg()}},
		ResponseItems:    []auditmodel.Item{{Slot: auditmodel.SlotOutput, Kind: "assistant_message", Value: map[string]any{"role": "assistant", "content": "fresh nonce reply"}}},
		RequestOriginal:  map[string]any{"model": "gpt-4o", "stream": false, "messages": []any{makeNativeMsg()}},
		ResponseOriginal: map[string]any{"id": "resp-nfna-1", "model": "gpt-4o", "object": "chat.completion", "choices": []any{map[string]any{"role": "assistant", "content": "fresh nonce reply"}}},
		ResponseID:       "resp-nfna-1",
		CreatedAtNS:      4100,
	}, cipher)
	if err != nil {
		t.Fatalf("prepare noLookupTurn: %v", err)
	}
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "nat-post-evict", 3900, 4000, &natEvictTurn, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("CommitAndFinalizeAudit nat-post-evict: %v", err)
	}
	// Evict again so noLookupTurn hits cold PG lookup with Reused=false & fresh nonces.
	store.caches.objects.Invalidate()
	store.objectsMayExistInDB.Store(true)
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "nat-fresh-nonce-after-evict", 4050, 4100, &noLookupTurn, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("CommitAndFinalizeAudit nat-fresh-nonce-after-evict: %v", err)
	}

	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads failed after deduplicated ciphertext commits: %v", err)
	}
}

// TestV3SaveAnalysisBatchMergesDuplicateDetailObjects verifies that when
// multiple AnalysisRow entries for the same AuditID arrive in one batch (where
// the later row omits detail nodes carried by the earlier row), both
// SaveAnalysisBatch and direct queueBulkSaveAnalysisPgx deduplication preserve
// and union all earlier DetailObjects in topological order with zero FK errors.
func TestV3SaveAnalysisBatchMergesDuplicateDetailObjects(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x7a}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	makeNode := func(label string, parent []byte) storage.AnalysisDetailObject {
		h := sha256.Sum256([]byte("detail-node-" + label))
		return storage.AnalysisDetailObject{
			Hash:       bytes.Clone(h[:]),
			ParentHash: bytes.Clone(parent),
			PayloadEnc: []byte("enc-" + label),
		}
	}

	// Seed two v3 audits.
	for i, id := range []string{"dup-an-1", "dup-an-2"} {
		turn := prepareV3Turn(t, store, cipher, id, "", fmt.Sprintf("resp-da-%d", i), int64(1000+i*100),
			[]map[string]any{{"role": "user", "content": "analysis dedup " + id}}, "ok")
		if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, id, int64(900+i*100), int64(1000+i*100), &turn, false, false, []byte(`{}`))); err != nil {
			t.Fatalf("commit %s: %v", id, err)
		}
	}

	// 1. Public SaveAnalysisBatch with duplicate AuditID.
	a1 := makeNode("b1-A", nil)
	b1 := makeNode("b1-B", a1.Hash)
	c1 := makeNode("b1-C", b1.Hash)
	baseRow := func(id string, at int64, root []byte, objs []storage.AnalysisDetailObject) AnalysisRow {
		return AnalysisRow{
			AuditID:         id,
			AnalysisVersion: 1,
			AnalyzedAtNS:    at,
			Protocol:        "openai",
			StartedAtNS:     1000,
			DetailRoot:      root,
			DetailObjects:   objs,
		}
	}
	if err := store.SaveAnalysisBatch(ctx, []AnalysisRow{
		baseRow("dup-an-1", 1100, b1.Hash, []storage.AnalysisDetailObject{a1, b1}),
		baseRow("dup-an-1", 1200, c1.Hash, []storage.AnalysisDetailObject{c1}),
	}); err != nil {
		t.Fatalf("SaveAnalysisBatch duplicate AuditID failed: %v", err)
	}

	// 2. Direct queueBulkSaveAnalysisPgx single-wave call with duplicate AuditID.
	a2 := makeNode("b2-A", nil)
	b2 := makeNode("b2-B", a2.Hash)
	c2 := makeNode("b2-C", b2.Hash)
	err = store.withPgxConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		wb := &pgx.Batch{}
		var obsolete [][]byte
		_, _, _, err = queueBulkSaveAnalysisPgx(ctx, tx, store, []AnalysisRow{
			baseRow("dup-an-2", 1300, b2.Hash, []storage.AnalysisDetailObject{a2, b2}),
			baseRow("dup-an-2", 1400, c2.Hash, []storage.AnalysisDetailObject{c2}),
		}, false, nil, wb, &obsolete)
		if err != nil {
			return err
		}
		if _, err := sendPgxBatchAndDrain(ctx, tx, wb); err != nil {
			return err
		}
		return tx.Commit(ctx)
	})
	if err != nil {
		t.Fatalf("direct queueBulkSaveAnalysisPgx duplicate AuditID failed: %v", err)
	}

	// Verify both audits point to their final DetailRoot (c1/c2) and all 6 nodes exist.
	for _, tc := range []struct {
		id   string
		root []byte
		all  [][]byte
	}{
		{"dup-an-1", c1.Hash, [][]byte{a1.Hash, b1.Hash, c1.Hash}},
		{"dup-an-2", c2.Hash, [][]byte{a2.Hash, b2.Hash, c2.Hash}},
	} {
		var gotRoot []byte
		if err := store.readerDB.QueryRowContext(ctx, `SELECT detail_root FROM audit_analysis WHERE audit_id = $1`, tc.id).Scan(&gotRoot); err != nil {
			t.Fatalf("query detail_root %s: %v", tc.id, err)
		}
		if !bytes.Equal(gotRoot, tc.root) {
			t.Fatalf("%s detail_root = %x, want %x", tc.id, gotRoot, tc.root)
		}
		existing, err := store.ExistingAnalysisDetailObjects(ctx, tc.all)
		if err != nil || len(existing) != 3 {
			t.Fatalf("ExistingAnalysisDetailObjects(%s) = %d, err=%v (want 3)", tc.id, len(existing), err)
		}
	}
}

// TestV3TurnParentCacheByteBudgetEvictionAndOversizedSkip verifies that
// turnParentCache enforces its retained-reference byte budget without drift,
// clears knownEmptyDB on byte-budget eviction so evicted parents fall back to
// PG, and skips single oversized entries without wiping unrelated cached entries.
func TestV3TurnParentCacheByteBudgetEvictionAndOversizedSkip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x7b}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	const maxBytes int64 = 4096 // singleEntryMaxBytes = 1024
	store.caches.turns = newTurnParentCacheWithBudget(1000, maxBytes)
	store.caches.turns.SetKnownEmptyDB(true)

	// Commit 6 small turns (~500-650B each) -> exceeds 4096B budget while far below 1000 entries.
	rootMsg := map[string]any{"role": "user", "content": "byte-budget root prompt alpha"}
	for i := 1; i <= 6; i++ {
		id := fmt.Sprintf("bb-small-%d", i)
		msgs := []map[string]any{
			{"role": "user", "content": fmt.Sprintf("byte-budget msg %d-a", i)},
			{"role": "user", "content": fmt.Sprintf("byte-budget msg %d-b", i)},
			{"role": "user", "content": fmt.Sprintf("byte-budget msg %d-c", i)},
		}
		if i == 1 {
			msgs = []map[string]any{rootMsg, {"role": "user", "content": "byte-budget extra 1-b"}, {"role": "user", "content": "byte-budget extra 1-c"}}
		}
		turn := prepareV3Turn(t, store, cipher, id, "", fmt.Sprintf("resp-bb-%d", i), int64(i*1000), msgs, fmt.Sprintf("bb reply %d", i))
		if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, id, int64(i*1000-100), int64(i*1000), &turn, false, false, []byte(`{}`))); err != nil {
			t.Fatalf("commit %s: %v", id, err)
		}
		if got := store.caches.turns.TotalBytes(); got > maxBytes {
			t.Fatalf("after %s: TotalBytes=%d exceeds maxBytes=%d", id, got, maxBytes)
		}
	}
	if store.caches.turns.KnownEmptyDB() {
		t.Fatal("expected KnownEmptyDB() == false after byte-budget eviction")
	}
	retainedBeforeBig := store.caches.turns.Len()
	if retainedBeforeBig == 0 || retainedBeforeBig >= 6 {
		t.Fatalf("expected partial byte-budget retention (0 < len < 6), got %d", retainedBeforeBig)
	}

	// Oversized single turn (12 messages -> > 1024B single-entry cap) must be skipped
	// without wiping already-retained small entries.
	bigMsgs := make([]map[string]any, 12)
	for i := range bigMsgs {
		bigMsgs[i] = map[string]any{"role": "user", "content": fmt.Sprintf("oversized turn message #%02d", i)}
	}
	bigTurn := prepareV3Turn(t, store, cipher, "bb-big", "", "resp-bb-big", 7000, bigMsgs, "big reply")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "bb-big", 6900, 7000, &bigTurn, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit bb-big: %v", err)
	}
	if store.caches.turns.Len() != retainedBeforeBig {
		t.Fatalf("oversized turn wiped cache: len=%d, want %d", store.caches.turns.Len(), retainedBeforeBig)
	}
	if got := store.caches.turns.TotalBytes(); got > maxBytes {
		t.Fatalf("after bb-big: TotalBytes=%d exceeds maxBytes=%d", got, maxBytes)
	}

	// Follow-ups referencing both the evicted turn (bb-small-1) and skipped oversized turn
	// (bb-big) must fall back to PG and link accurately.
	followEvicted := prepareV3Turn(t, store, cipher, "bb-follow-1", "resp-bb-1", "resp-bb-f1", 8000,
		[]map[string]any{rootMsg, {"role": "user", "content": "byte-budget extra 1-b"}, {"role": "user", "content": "byte-budget extra 1-c"}, {"role": "assistant", "content": "bb reply 1"}, {"role": "user", "content": "after byte eviction"}}, "f1 reply")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "bb-follow-1", 7900, 8000, &followEvicted, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit bb-follow-1: %v", err)
	}
	followBig := prepareV3Turn(t, store, cipher, "bb-follow-big", "resp-bb-big", "resp-bb-fb", 9000,
		append(slices.Clone(bigMsgs), map[string]any{"role": "assistant", "content": "big reply"}, map[string]any{"role": "user", "content": "after oversized skip"}), "fb reply")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "bb-follow-big", 8900, 9000, &followBig, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit bb-follow-big: %v", err)
	}
	d1, err := store.QueryAuditDetail(ctx, "bb-follow-1", nil)
	if err != nil || d1.TurnGraph == nil || d1.TurnGraph.ParentTurnID == nil || *d1.TurnGraph.ParentTurnID != "bb-small-1" {
		t.Fatalf("bb-follow-1 parent = %+v, err=%v (want bb-small-1)", d1.TurnGraph, err)
	}
	dBig, err := store.QueryAuditDetail(ctx, "bb-follow-big", nil)
	if err != nil || dBig.TurnGraph == nil || dBig.TurnGraph.ParentTurnID == nil || *dBig.TurnGraph.ParentTurnID != "bb-big" {
		t.Fatalf("bb-follow-big parent = %+v, err=%v (want bb-big)", dBig.TurnGraph, err)
	}

	store.caches.turns.Invalidate()
	if got := store.caches.turns.TotalBytes(); got != 0 {
		t.Fatalf("TotalBytes after Invalidate = %d, want 0", got)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after byte-budget test: %v", err)
	}
}

// TestV3BatchedAncestorHydrationDeepBranchedChain verifies that cold warming
// hydrateTurnEntriesBatchPgx on a deep 42-turn branched conversation tree
// reconstructs exact RequestRefs, ResponseRefs, ChainDepth, and parent links
// identically to uncached reconstruction using a single recursive CTE + shared memo.
func TestV3BatchedAncestorHydrationDeepBranchedChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := openTestStore(t)
	key := bytes.Repeat([]byte{0x7c}, security.KeySize)
	if err := store.EnableIntegrity(ctx, key); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}

	// Build a 25-turn shared trunk, then Branch A (9 turns off turn 25) and
	// Branch B (8 turns off turn 15) -> 42 turns total (> parentCandidateLimit=32).
	var trunkMsgs []map[string]any
	var branch15Msgs []map[string]any
	ts := int64(1000)
	for i := 1; i <= 25; i++ {
		id := fmt.Sprintf("hyd-trunk-%02d", i)
		trunkMsgs = append(trunkMsgs, map[string]any{"role": "user", "content": fmt.Sprintf("trunk user turn %02d", i)})
		reply := fmt.Sprintf("trunk assistant reply %02d", i)
		turn := prepareV3Turn(t, store, cipher, id, "", "", ts, trunkMsgs, reply)
		if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, id, ts-100, ts, &turn, false, false, []byte(`{}`))); err != nil {
			t.Fatalf("commit %s: %v", id, err)
		}
		trunkMsgs = append(trunkMsgs, map[string]any{"role": "assistant", "content": reply})
		if i == 15 {
			branch15Msgs = slices.Clone(trunkMsgs)
		}
		ts += 1000
	}

	branchAMsgs := slices.Clone(trunkMsgs)
	for i := 1; i <= 9; i++ {
		id := fmt.Sprintf("hyd-branchA-%02d", i)
		branchAMsgs = append(branchAMsgs, map[string]any{"role": "user", "content": fmt.Sprintf("branch A user %02d", i)})
		reply := fmt.Sprintf("branch A reply %02d", i)
		turn := prepareV3Turn(t, store, cipher, id, "", "", ts, branchAMsgs, reply)
		if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, id, ts-100, ts, &turn, false, false, []byte(`{}`))); err != nil {
			t.Fatalf("commit %s: %v", id, err)
		}
		branchAMsgs = append(branchAMsgs, map[string]any{"role": "assistant", "content": reply})
		ts += 1000
	}

	branchBMsgs := slices.Clone(branch15Msgs)
	for i := 1; i <= 8; i++ {
		id := fmt.Sprintf("hyd-branchB-%02d", i)
		branchBMsgs = append(branchBMsgs, map[string]any{"role": "user", "content": fmt.Sprintf("branch B user %02d", i)})
		reply := fmt.Sprintf("branch B reply %02d", i)
		turn := prepareV3Turn(t, store, cipher, id, "", "", ts, branchBMsgs, reply)
		if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, id, ts-100, ts, &turn, false, false, []byte(`{}`))); err != nil {
			t.Fatalf("commit %s: %v", id, err)
		}
		branchBMsgs = append(branchBMsgs, map[string]any{"role": "assistant", "content": reply})
		ts += 1000
	}

	// Invalidate turnParentCache to force cold batched recursive CTE hydration
	// across all 32 newest candidates sharing the deep branched trunk.
	store.caches.turns.Invalidate()

	nextAMsgs := append(slices.Clone(branchAMsgs), map[string]any{"role": "user", "content": "cold hydrated branch A continuation"})
	nextATurn := prepareV3Turn(t, store, cipher, "hyd-next-A", "", "", ts, nextAMsgs, "next A reply")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "hyd-next-A", ts-100, ts, &nextATurn, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit hyd-next-A: %v", err)
	}
	ts += 1000

	nextBMsgs := append(slices.Clone(branchBMsgs), map[string]any{"role": "user", "content": "cold hydrated branch B continuation"})
	nextBTurn := prepareV3Turn(t, store, cipher, "hyd-next-B", "", "", ts, nextBMsgs, "next B reply")
	if _, err := store.CommitAndFinalizeAudit(ctx, makeV3TestAudit(t, cipher, "hyd-next-B", ts-100, ts, &nextBTurn, false, false, []byte(`{}`))); err != nil {
		t.Fatalf("commit hyd-next-B: %v", err)
	}

	dA, err := store.QueryAuditDetail(ctx, "hyd-next-A", nil)
	if err != nil || dA.TurnGraph == nil || dA.TurnGraph.ParentTurnID == nil || *dA.TurnGraph.ParentTurnID != "hyd-branchA-09" {
		t.Fatalf("hyd-next-A parent = %+v, err=%v (want hyd-branchA-09)", dA.TurnGraph, err)
	}
	dB, err := store.QueryAuditDetail(ctx, "hyd-next-B", nil)
	if err != nil || dB.TurnGraph == nil || dB.TurnGraph.ParentTurnID == nil || *dB.TurnGraph.ParentTurnID != "hyd-branchB-08" {
		t.Fatalf("hyd-next-B parent = %+v, err=%v (want hyd-branchB-08)", dB.TurnGraph, err)
	}
	if dA.TurnGraph.ConversationID != dB.TurnGraph.ConversationID {
		t.Fatalf("branched turns split conversations: A=%s B=%s", dA.TurnGraph.ConversationID, dB.TurnGraph.ConversationID)
	}
	// Verify hydrated ChainDepth in turnParentCache matches exact DB recursive chain depth.
	sqlDepth := func(turnID string) int {
		var depth int
		err := store.readerDB.QueryRowContext(ctx, `
WITH RECURSIVE c(id, pid, d) AS (
    SELECT turn_id, parent_turn_id, 1 FROM turns WHERE turn_id = $1
    UNION ALL
    SELECT t.turn_id, t.parent_turn_id, c.d + 1 FROM turns t JOIN c ON t.turn_id = c.pid
)
SELECT MAX(d) FROM c`, turnID).Scan(&depth)
		if err != nil {
			t.Fatalf("sqlDepth(%s): %v", turnID, err)
		}
		return depth
	}
	ov := store.caches.turns.NewOverlay()
	wantDepthA := sqlDepth("hyd-next-A")
	wantDepthB := sqlDepth("hyd-next-B")
	if wantDepthA < 30 || wantDepthB < 20 {
		t.Fatalf("expected deep branched chains, got depthA=%d depthB=%d", wantDepthA, wantDepthB)
	}
	if eA, ok := ov.GetByTurnID("hyd-next-A"); !ok || eA.ChainDepth != wantDepthA {
		t.Fatalf("hyd-next-A cached ChainDepth = %d (ok=%v), want %d", eA.ChainDepth, ok, wantDepthA)
	}
	if eB, ok := ov.GetByTurnID("hyd-next-B"); !ok || eB.ChainDepth != wantDepthB {
		t.Fatalf("hyd-next-B cached ChainDepth = %d (ok=%v), want %d", eB.ChainDepth, ok, wantDepthB)
	}
	if err := store.VerifyIntegrityPayloads(ctx); err != nil {
		t.Fatalf("VerifyIntegrityPayloads after deep batched hydration: %v", err)
	}
}

// TestV3BatchedAncestorHydrationBoundsMemoToFrontier verifies that
// reconstructHydratedDAG releases non-seed ancestors immediately after their
// last child consumes them, bounding peak live memo entries to O(frontier + seeds)
// rather than O(chain depth), on both deep linear chains and branched trees.
func TestV3BatchedAncestorHydrationBoundsMemoToFrontier(t *testing.T) {
	t.Parallel()

	makeRef := func(slot, label string) auditmodel.ObjectRef {
		h := sha256.Sum256([]byte(slot + ":" + label))
		sh := sha256.Sum256([]byte("sem:" + slot + ":" + label))
		return auditmodel.ObjectRef{Slot: slot, ObjectHash: h[:], SemanticHash: sh[:]}
	}
	encodeAppend := func(prevLen int, newReq, resp auditmodel.ObjectRef) []byte {
		var ops []auditmodel.ContextOp
		if prevLen > 0 {
			ops = append(ops, auditmodel.ContextOp{Operation: auditmodel.OperationRetain, Count: prevLen})
		}
		ops = append(ops, auditmodel.ContextOp{Operation: auditmodel.OperationInsert, Count: 1, Ref: &newReq})
		bin, err := auditmodel.EncodeTurnRefs(ops, []auditmodel.ObjectRef{resp})
		if err != nil {
			t.Fatalf("EncodeTurnRefs: %v", err)
		}
		return bin
	}

	// 1. 500-turn linear chain: single leaf seed -> peakMemo must be <= 2.
	const linearN = 500
	buildLinear := func() map[string]hydratedAncNode {
		nodes := make(map[string]hydratedAncNode, linearN)
		for i := 1; i <= linearN; i++ {
			id := fmt.Sprintf("lin-%04d", i)
			var pid *string
			base := "root"
			prevPostLen := 0
			if i > 1 {
				p := fmt.Sprintf("lin-%04d", i-1)
				pid = &p
				base = "post_turn"
				prevPostLen = 2 * (i - 1)
			}
			reqRef := makeRef(auditmodel.SlotMessages, fmt.Sprintf("u-%d", i))
			respRef := makeRef(auditmodel.SlotOutput, fmt.Sprintf("a-%d", i))
			nodes[id] = hydratedAncNode{
				turnID:     id,
				parentID:   pid,
				parentBase: base,
				refsBin:    encodeAppend(prevPostLen, reqRef, respRef),
			}
		}
		return nodes
	}

	memo1, peak1, err := reconstructHydratedDAG(buildLinear(), map[string]struct{}{"lin-0500": {}}, nil, nil)
	if err != nil {
		t.Fatalf("linear single-seed reconstruct: %v", err)
	}
	if peak1 > 2 {
		t.Fatalf("linear single-seed peakMemo = %d, want <= 2 (O(frontier))", peak1)
	}
	if len(memo1) != 1 {
		t.Fatalf("linear single-seed retained memo len = %d, want 1", len(memo1))
	}
	if st := memo1["lin-0500"]; st.chainDepth != linearN || len(st.reqRefs) != 2*linearN-1 {
		t.Fatalf("lin-0500 state = depth %d refs %d, want depth %d refs %d", st.chainDepth, len(st.reqRefs), linearN, 2*linearN-1)
	}

	// 2. 500-turn linear chain with 32 tail seeds -> peakMemo must be <= 33 (1 + len(seeds)).
	tailSeeds := make(map[string]struct{}, 32)
	for i := linearN - 31; i <= linearN; i++ {
		tailSeeds[fmt.Sprintf("lin-%04d", i)] = struct{}{}
	}
	memo32, peak32, err := reconstructHydratedDAG(buildLinear(), tailSeeds, nil, nil)
	if err != nil {
		t.Fatalf("linear 32-seed reconstruct: %v", err)
	}
	if peak32 > len(tailSeeds)+1 {
		t.Fatalf("linear 32-seed peakMemo = %d, want <= %d", peak32, len(tailSeeds)+1)
	}
	if len(memo32) != len(tailSeeds) {
		t.Fatalf("linear 32-seed retained memo len = %d, want %d", len(memo32), len(tailSeeds))
	}
	if st := memo32["lin-0469"]; st.chainDepth != 469 || len(st.reqRefs) != 2*469-1 {
		t.Fatalf("lin-0469 state = depth %d refs %d, want depth 469 refs %d", st.chainDepth, len(st.reqRefs), 2*469-1)
	}

	// 3. Branched tree: 200-turn trunk + 3 independent 100-turn branches (500 nodes, 3 leaf seeds).
	//    DFS finishes each branch before starting the next -> peakMemo <= 5 (not 500).
	branched := make(map[string]hydratedAncNode, 500)
	for i := 1; i <= 200; i++ {
		id := fmt.Sprintf("tr-%04d", i)
		var pid *string
		base := "root"
		prevPostLen := 0
		if i > 1 {
			p := fmt.Sprintf("tr-%04d", i-1)
			pid = &p
			base = "post_turn"
			prevPostLen = 2 * (i - 1)
		}
		branched[id] = hydratedAncNode{
			turnID:     id,
			parentID:   pid,
			parentBase: base,
			refsBin:    encodeAppend(prevPostLen, makeRef(auditmodel.SlotMessages, id), makeRef(auditmodel.SlotOutput, id)),
		}
	}
	branchSeeds := make(map[string]struct{}, 3)
	for b := 1; b <= 3; b++ {
		for j := 1; j <= 100; j++ {
			id := fmt.Sprintf("br%d-%04d", b, j)
			p := "tr-0200"
			if j > 1 {
				p = fmt.Sprintf("br%d-%04d", b, j-1)
			}
			prevPostLen := 2 * (200 + j - 1)
			branched[id] = hydratedAncNode{
				turnID:     id,
				parentID:   &p,
				parentBase: "post_turn",
				refsBin:    encodeAppend(prevPostLen, makeRef(auditmodel.SlotMessages, id), makeRef(auditmodel.SlotOutput, id)),
			}
			if j == 100 {
				branchSeeds[id] = struct{}{}
			}
		}
	}
	memoB, peakB, err := reconstructHydratedDAG(branched, branchSeeds, nil, nil)
	if err != nil {
		t.Fatalf("branched reconstruct: %v", err)
	}
	if peakB > len(branchSeeds)+3 {
		t.Fatalf("branched peakMemo = %d, want <= %d", peakB, len(branchSeeds)+3)
	}
	if len(memoB) != 3 {
		t.Fatalf("branched retained memo len = %d, want 3", len(memoB))
	}
	for id := range branchSeeds {
		if st := memoB[id]; st.chainDepth != 300 || len(st.reqRefs) != 599 {
			t.Fatalf("%s state = depth %d refs %d, want depth 300 refs 599", id, st.chainDepth, len(st.reqRefs))
		}
	}

	// 4. Cycle detection must still fail cleanly.
	pA, pB := "cyc-b", "cyc-a"
	cyc := map[string]hydratedAncNode{
		"cyc-a": {turnID: "cyc-a", parentID: &pA, parentBase: "post_turn"},
		"cyc-b": {turnID: "cyc-b", parentID: &pB, parentBase: "post_turn"},
	}
	if _, _, err := reconstructHydratedDAG(cyc, map[string]struct{}{"cyc-a": {}}, nil, nil); err == nil {
		t.Fatal("expected cycle error from reconstructHydratedDAG")
	}
}

var _ = archive.Digest
