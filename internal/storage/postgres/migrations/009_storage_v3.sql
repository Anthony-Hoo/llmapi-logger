-- Schema version 9: Storage v3 (single-row audit_capture_blocks, write-once
-- audit_records via audit_inflight, packed turns.refs_bin & inline
-- response_envelope_enc, content_objects.v3_ref_count, Zstd codecs, single-event
-- audit_finalized integrity, and index pruning / partial indexes).
--
-- Every ALTER TABLE on existing tables is metadata-only (no table rewrite) and
-- every widened CHECK / FK constraint uses NOT VALID (no full table scan).

-- 1. audit_records: allow capture_version = 3 and NULL request_uri_enc for v3
--    (request URI is sealed inside audit_capture_blocks.sealed_enc).
ALTER TABLE audit_records
    ALTER COLUMN request_uri_enc DROP NOT NULL;

ALTER TABLE audit_records
    DROP CONSTRAINT IF EXISTS audit_records_capture_version_check;

ALTER TABLE audit_records
    ADD CONSTRAINT audit_records_capture_version_check
        CHECK (capture_version IN (1, 2, 3)) NOT VALID;

ALTER TABLE audit_records
    ADD CONSTRAINT audit_records_request_uri_version_check
        CHECK (capture_version = 3 OR request_uri_enc IS NOT NULL) NOT VALID;

-- 2. audit_inflight: tiny standalone strict-admission table for capture v3 so
--    audit_records is write-once immutable (0 UPDATEs, 0 MVCC dead tuples).
CREATE TABLE audit_inflight (
    audit_id TEXT COLLATE "C" PRIMARY KEY,
    started_at_ns BIGINT NOT NULL,
    payload_bin BYTEA NOT NULL
);

-- 3. audit_capture_blocks: one row per capture v3 audit replacing 4 http_stages
--    + 4 body_streams + http_header_blocks + stream_timelines.
CREATE TABLE audit_capture_blocks (
    audit_id TEXT COLLATE "C" PRIMARY KEY REFERENCES audit_records(audit_id) ON DELETE CASCADE,
    meta_bin BYTEA NOT NULL,
    sealed_comp SMALLINT NOT NULL CHECK (sealed_comp BETWEEN 0 AND 4),
    sealed_len INT NOT NULL CHECK (sealed_len >= 0),
    sealed_enc BYTEA NOT NULL,
    timeline_comp SMALLINT CHECK (timeline_comp IS NULL OR timeline_comp BETWEEN 0 AND 4),
    timeline_len INT CHECK (timeline_len IS NULL OR timeline_len >= 0),
    timeline_enc BYTEA,
    CHECK (
        (timeline_comp IS NULL AND timeline_len IS NULL AND timeline_enc IS NULL)
        OR
        (timeline_comp IS NOT NULL AND timeline_len IS NOT NULL AND timeline_enc IS NOT NULL)
    )
);

-- 4. turns: packed context/response refs (refs_bin) and inline response envelope
--    for small envelopes (<= 8 KiB). Drop response_envelope_hash FK so inline
--    envelopes do not need a separate content_objects row.
ALTER TABLE turns
    ADD COLUMN refs_bin BYTEA,
    ADD COLUMN response_envelope_comp SMALLINT,
    ADD COLUMN response_envelope_len INT,
    ADD COLUMN response_envelope_enc BYTEA;

ALTER TABLE turns
    ADD CONSTRAINT turns_response_envelope_inline_check
        CHECK (
            (response_envelope_comp IS NULL AND response_envelope_len IS NULL AND response_envelope_enc IS NULL)
            OR
            (response_envelope_comp BETWEEN 0 AND 4 AND response_envelope_len >= 0 AND response_envelope_enc IS NOT NULL)
        ) NOT VALID;

ALTER TABLE turns
    DROP CONSTRAINT IF EXISTS turns_response_envelope_hash_fkey;

-- 5. content_objects: transactional v3 reference counter for O(1) retention GC
--    without scanning turn_context_ops / turn_response_items.
ALTER TABLE content_objects
    ADD COLUMN v3_ref_count INT NOT NULL DEFAULT 0;

ALTER TABLE content_objects
    ADD CONSTRAINT content_objects_v3_ref_count_check
        CHECK (v3_ref_count >= 0) NOT VALID;

-- 6. body_chunks: allow v3 abnormal audits (which do not write body_streams) to
--    store retained-side raw chunks directly referencing audit_records.
ALTER TABLE body_chunks
    DROP CONSTRAINT IF EXISTS body_chunks_audit_id_stage_fkey;

ALTER TABLE body_chunks
    ADD CONSTRAINT body_chunks_audit_id_fkey
        FOREIGN KEY (audit_id) REFERENCES audit_records(audit_id) ON DELETE CASCADE NOT VALID;

-- 7. Widen compression CHECK constraints to accept Zstd and frozen dictionaries.
ALTER TABLE http_header_blocks
    DROP CONSTRAINT IF EXISTS http_header_blocks_compression_check;
ALTER TABLE http_header_blocks
    ADD CONSTRAINT http_header_blocks_compression_check
        CHECK (compression IN ('none', 'gzip', 'zstd', 'zstd_h1', 'zstd_j1')) NOT VALID;

ALTER TABLE body_chunks
    DROP CONSTRAINT IF EXISTS body_chunks_compression_check;
ALTER TABLE body_chunks
    ADD CONSTRAINT body_chunks_compression_check
        CHECK (compression IN ('none', 'gzip', 'zstd', 'zstd_h1', 'zstd_j1')) NOT VALID;

ALTER TABLE stream_timelines
    DROP CONSTRAINT IF EXISTS stream_timelines_compression_check;
ALTER TABLE stream_timelines
    ADD CONSTRAINT stream_timelines_compression_check
        CHECK (compression IN ('none', 'gzip', 'zstd', 'zstd_h1', 'zstd_j1')) NOT VALID;

ALTER TABLE content_objects
    DROP CONSTRAINT IF EXISTS content_objects_compression_check;
ALTER TABLE content_objects
    ADD CONSTRAINT content_objects_compression_check
        CHECK (compression IN ('none', 'gzip', 'zstd', 'zstd_h1', 'zstd_j1')) NOT VALID;

ALTER TABLE binary_objects
    DROP CONSTRAINT IF EXISTS binary_objects_compression_check;
ALTER TABLE binary_objects
    ADD CONSTRAINT binary_objects_compression_check
        CHECK (compression IN ('none', 'gzip', 'zstd', 'zstd_h1', 'zstd_j1')) NOT VALID;

-- 8. integrity_events: add single-event 'audit_finalized' for atomic v3 commits.
ALTER TABLE integrity_events
    DROP CONSTRAINT IF EXISTS integrity_events_event_type_check;
ALTER TABLE integrity_events
    ADD CONSTRAINT integrity_events_event_type_check
        CHECK (event_type IN (
            'capture_finalized', 'semantic_compacted', 'reconstruction_failed', 'audit_finalized'
        )) NOT VALID;

-- 9. Index pruning: drop 5 unused indexes and replace 7 full-table indexes with
--    partial indexes so steady-state completed v3 writes touch minimal B-trees.
DROP INDEX IF EXISTS audit_records_route_started_idx;
DROP INDEX IF EXISTS audit_records_newapi_request_idx;
DROP INDEX IF EXISTS audit_analysis_model_idx;
DROP INDEX IF EXISTS audit_analysis_version_idx;
DROP INDEX IF EXISTS audit_project_identity_version_idx;

DROP INDEX IF EXISTS audit_records_parse_started_idx;
CREATE INDEX audit_records_parse_started_idx
    ON audit_records (parse_status, started_at_ns DESC)
    WHERE parse_status IN ('pending', 'processing');

DROP INDEX IF EXISTS audit_records_caller_due_idx;
CREATE INDEX audit_records_caller_due_idx
    ON audit_records (caller_status, caller_next_at_ns, started_at_ns)
    WHERE caller_status = 'pending';

DROP INDEX IF EXISTS audit_records_capture_started_idx;
CREATE INDEX audit_records_capture_started_idx
    ON audit_records (capture_status, started_at_ns DESC)
    WHERE capture_status <> 'complete';

DROP INDEX IF EXISTS turns_parent_idx;
CREATE INDEX turns_parent_idx
    ON turns (parent_turn_id, created_at_ns, turn_id)
    WHERE parent_turn_id IS NOT NULL;

DROP INDEX IF EXISTS turns_response_id_idx;
CREATE INDEX turns_response_id_idx
    ON turns (response_id)
    WHERE response_id IS NOT NULL;

DROP INDEX IF EXISTS turns_request_envelope_idx;
CREATE INDEX turns_request_envelope_idx
    ON turns (request_envelope_hash)
    WHERE refs_bin IS NULL;

DROP INDEX IF EXISTS turns_response_envelope_idx;
CREATE INDEX turns_response_envelope_idx
    ON turns (response_envelope_hash)
    WHERE refs_bin IS NULL;
