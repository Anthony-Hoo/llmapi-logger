package postgres

import "llmapi-logger/internal/storage"

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"llmapi-logger/internal/captureblock"
)

const (
	maxAnalysisLinkCandidates = 64
	maxSpawnHintQueryFPRs     = 32
	maxSpawnHintMatches       = 64
)

// AnalysisAuditMeta is the audit-level context the analyzer needs beyond the
// parser input. Event times are absolute; ConversationID is the turn graph
// conversation of this audit, when one was written.
type AnalysisAuditMeta = storage.AnalysisAuditMeta

// AnalysisLinkCandidate is one earlier analysis row of a session, with the
// fields the linker compares against. DetailEnc is still encrypted under the
// row's own analysis_version.
type AnalysisLinkCandidate = storage.AnalysisLinkCandidate

// SpawnHintMatch is one stored spawn hint that matched a child's opening text,
// with the analysis row of the audit that produced it.
type SpawnHintMatch = storage.SpawnHintMatch

// LoadAnalysisAuditMeta reads the timestamps, api_key_fpr, response stream
// timeline bounds and OpenAI conversation of one audit from one snapshot.
func (store *Store) LoadAnalysisAuditMeta(ctx context.Context, auditID string) (AnalysisAuditMeta, error) {
	if ctx == nil {
		return AnalysisAuditMeta{}, errors.New("postgres: nil context")
	}
	if auditID == "" {
		return AnalysisAuditMeta{}, errors.New("postgres: empty audit id")
	}
	if store == nil || store.isClosed() {
		return AnalysisAuditMeta{}, ErrClosed
	}
	if store.caches != nil {
		if cached, ok := store.caches.insights.GetAuditMeta(auditID); ok {
			return cached, nil
		}
	}
	var meta AnalysisAuditMeta
	var ended, first, last sql.NullInt64
	var conversation sql.NullString
	var captureVersion int64
	var metaBin []byte
	err := store.readerDB.QueryRowContext(ctx, `
SELECT r.audit_id, r.started_at_ns, r.ended_at_ns, r.api_key_fpr,
       t.first_event_at_ns, t.last_event_at_ns, g.conversation_id,
       r.capture_version, cb.meta_bin
FROM audit_records AS r
LEFT JOIN body_streams AS b
  ON b.audit_id = r.audit_id AND b.stage = $1
LEFT JOIN stream_timelines AS t
  ON t.audit_id = b.audit_id AND t.stage = b.source_stage
LEFT JOIN turns AS g
  ON g.audit_id = r.audit_id
LEFT JOIN audit_capture_blocks AS cb
  ON cb.audit_id = r.audit_id
WHERE r.audit_id = $2`, StageResponseReceived, auditID).Scan(
		&meta.AuditID, &meta.StartedAtNS, &ended, &meta.APIKeyFPR, &first, &last, &conversation,
		&captureVersion, &metaBin,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AnalysisAuditMeta{}, fmt.Errorf("postgres: load analysis audit: %w", sql.ErrNoRows)
		}
		return AnalysisAuditMeta{}, fmt.Errorf("postgres: load analysis audit: %w", err)
	}
	meta.APIKeyFPR = cloneBytes(meta.APIKeyFPR)
	meta.EndedAtNS = nullInt64Pointer(ended)
	meta.FirstEventAtNS = nullInt64Pointer(first)
	meta.LastEventAtNS = nullInt64Pointer(last)
	meta.ConversationID = nullStringPointer(conversation)
	if captureVersion == CaptureVersion3 && len(metaBin) > 0 {
		if decoded, err := captureblock.DecodeMeta(auditID, meta.StartedAtNS, metaBin); err == nil {
			sourceStage := StageResponseReceived
			for _, b := range decoded.Bodies {
				if b.Stage == StageResponseReceived && b.SourceStage != "" {
					sourceStage = b.SourceStage
					break
				}
			}
			for _, tl := range decoded.Timelines {
				if tl.Stage == sourceStage {
					meta.FirstEventAtNS = cloneInt64(tl.FirstEventAtNS)
					meta.LastEventAtNS = cloneInt64(tl.LastEventAtNS)
					break
				}
			}
		}
	}
	return meta, nil
}

// LatestAgentRootFPR returns the agent_root_fpr of the most recent analysis
// row, other than excludeAuditID, whose node is nodeFPR and whose audit has the
// same non-NULL api_key_fpr: raw agent ids can be reused by another key, so a
// root is never inherited across keys. A NULL (or malformed) apiKeyFPR and rows
// without a key never match: audits without a key do not share an identity.
// It returns nil when the node has no analysed request yet or its latest row
// has no root.
func (store *Store) LatestAgentRootFPR(ctx context.Context, nodeFPR, apiKeyFPR []byte, excludeAuditID string) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("postgres: nil context")
	}
	if len(nodeFPR) != AnalysisFingerprintSize {
		return nil, errors.New("postgres: invalid agent node fingerprint")
	}
	if store == nil || store.isClosed() {
		return nil, ErrClosed
	}
	if len(apiKeyFPR) != AnalysisFingerprintSize {
		return nil, nil
	}
	var root []byte
	err := store.readerDB.QueryRowContext(ctx, `
SELECT a.agent_root_fpr
FROM audit_analysis AS a
JOIN audit_records AS r ON r.audit_id = a.audit_id
WHERE a.agent_node_fpr = $1 AND a.audit_id <> $2 AND r.api_key_fpr IS NOT NULL AND r.api_key_fpr = $3
ORDER BY a.started_at_ns DESC, a.audit_id DESC
LIMIT 1`, nodeFPR, excludeAuditID, apiKeyFPR).Scan(&root)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: load agent root: %w", err)
	}
	return cloneBytes(root), nil
}

// HasEarlierAnalysisStep reports whether the session already has an analysis
// row of any role, from an audit with the same non-NULL api_key_fpr, ordered
// before (startedAtNS, auditID). A NULL apiKeyFPR never has an earlier step.
func (store *Store) HasEarlierAnalysisStep(ctx context.Context, sessionID string, apiKeyFPR []byte, startedAtNS int64, auditID string) (bool, error) {
	if ctx == nil {
		return false, errors.New("postgres: nil context")
	}
	if sessionID == "" {
		return false, errors.New("postgres: empty analysis session id")
	}
	if store == nil || store.isClosed() {
		return false, ErrClosed
	}
	if len(apiKeyFPR) != AnalysisFingerprintSize {
		return false, nil
	}
	if store.caches != nil {
		if cached, ok := store.caches.insights.GetSession(apiKeyFPR, sessionID); ok {
			if cached.StartedAtNS < startedAtNS || (cached.StartedAtNS == startedAtNS && cached.AuditID < auditID) {
				return true, nil
			}
		}
	}
	var exists bool
	err := store.readerDB.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM audit_analysis AS a
    JOIN audit_records AS r ON r.audit_id = a.audit_id
    WHERE a.analysis_session_id = $1
      AND r.api_key_fpr IS NOT NULL AND r.api_key_fpr = $2
      AND (a.started_at_ns < $3 OR (a.started_at_ns = $4 AND a.audit_id < $5))
)`, sessionID, apiKeyFPR, startedAtNS, startedAtNS, auditID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("postgres: check earlier analysis step: %w", err)
	}
	return exists, nil
}

// ListAnalysisPrevCandidates returns up to limit earlier rows of the session,
// newest first, ordered before (startedAtNS, auditID). Only audits with the
// same non-NULL api_key_fpr are candidates: a session id can be shared by
// several keys, and a diff must never be derived from another key's detail.
// Audits without a key (historical or credential-less) are not one identity,
// so a NULL apiKeyFPR has no candidates and a NULL-key row is never one.
// Auxiliary steps (compaction, title, review, auxiliary) are never candidates:
// they link to a previous step themselves but must not become the previous step
// of the main line.
func (store *Store) ListAnalysisPrevCandidates(ctx context.Context, sessionID string, apiKeyFPR []byte, startedAtNS int64, auditID string, limit int) ([]AnalysisLinkCandidate, error) {
	if ctx == nil {
		return nil, errors.New("postgres: nil context")
	}
	if sessionID == "" || limit <= 0 || limit > maxAnalysisLinkCandidates {
		return nil, errors.New("postgres: invalid analysis candidate query")
	}
	if store == nil || store.isClosed() {
		return nil, ErrClosed
	}
	if len(apiKeyFPR) != AnalysisFingerprintSize {
		return []AnalysisLinkCandidate{}, nil
	}
	rows, err := store.readerDB.QueryContext(ctx, `
SELECT a.audit_id, a.analysis_version, a.started_at_ns, a.model, a.system_fpr, a.tools_fpr,
       a.est_system + a.est_tools + a.est_user + a.est_injected + a.est_assistant +
       a.est_reasoning + a.est_tool_result + a.est_media,
       a.agent_role, a.agent_node_fpr, a.agent_parent_fpr, a.agent_root_fpr,
       a.agent_link_source, a.agent_link_confidence, a.detail_enc
FROM audit_analysis AS a
JOIN audit_records AS r ON r.audit_id = a.audit_id
WHERE a.analysis_session_id = $1
  AND r.api_key_fpr IS NOT NULL AND r.api_key_fpr = $2
  AND (a.started_at_ns < $3 OR (a.started_at_ns = $4 AND a.audit_id < $5))
  AND (a.agent_role IS NULL OR a.agent_role IN ('main', 'subagent'))
ORDER BY a.started_at_ns DESC, a.audit_id DESC
LIMIT $6`, sessionID, apiKeyFPR, startedAtNS, startedAtNS, auditID, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres: list analysis candidates: %w", err)
	}
	defer rows.Close()
	candidates := make([]AnalysisLinkCandidate, 0, limit)
	for rows.Next() {
		var candidate AnalysisLinkCandidate
		var model, role, linkSource sql.NullString
		var confidence sql.NullInt64
		if err := rows.Scan(
			&candidate.AuditID, &candidate.AnalysisVersion, &candidate.StartedAtNS, &model,
			&candidate.SystemFPR, &candidate.ToolsFPR, &candidate.EstimateTotal,
			&role, &candidate.AgentNodeFPR, &candidate.AgentParentFPR, &candidate.AgentRootFPR,
			&linkSource, &confidence, &candidate.DetailEnc,
		); err != nil {
			return nil, fmt.Errorf("postgres: scan analysis candidate: %w", err)
		}
		candidate.Model = nullStringPointer(model)
		candidate.AgentRole = nullStringPointer(role)
		candidate.AgentLinkSource = nullStringPointer(linkSource)
		candidate.AgentLinkConfidence = nullIntPointer(confidence)
		candidate.SystemFPR = cloneBytes(candidate.SystemFPR)
		candidate.ToolsFPR = cloneBytes(candidate.ToolsFPR)
		candidate.AgentNodeFPR = cloneBytes(candidate.AgentNodeFPR)
		candidate.AgentParentFPR = cloneBytes(candidate.AgentParentFPR)
		candidate.AgentRootFPR = cloneBytes(candidate.AgentRootFPR)
		candidate.DetailEnc = cloneBytes(candidate.DetailEnc)
		candidates = append(candidates, candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate analysis candidates: %w", err)
	}
	return candidates, nil
}

// MatchSpawnHints returns the spawn hints among hintFPRs recorded in
// [fromNS, toNS] by other audits of the same api_key_fpr. A nil or malformed
// api key fingerprint matches nothing: content matching never links across
// keys or to audits without a key.
func (store *Store) MatchSpawnHints(ctx context.Context, hintFPRs [][]byte, apiKeyFPR []byte, fromNS, toNS int64, excludeAuditID string) ([]SpawnHintMatch, error) {
	if ctx == nil {
		return nil, errors.New("postgres: nil context")
	}
	if store == nil || store.isClosed() {
		return nil, ErrClosed
	}
	if len(apiKeyFPR) != AnalysisFingerprintSize || len(hintFPRs) == 0 || fromNS > toNS {
		return []SpawnHintMatch{}, nil
	}
	if len(hintFPRs) > maxSpawnHintQueryFPRs {
		return nil, fmt.Errorf("postgres: spawn hint query exceeds %d fingerprints", maxSpawnHintQueryFPRs)
	}
	arguments := make([]any, 0, len(hintFPRs)+5)
	for _, hint := range hintFPRs {
		if len(hint) != AnalysisFingerprintSize {
			return nil, errors.New("postgres: invalid spawn hint fingerprint")
		}
		arguments = append(arguments, hint)
	}
	arguments = append(arguments, fromNS, toNS, apiKeyFPR, excludeAuditID, maxSpawnHintMatches)
	rows, err := store.readerDB.QueryContext(ctx, `
SELECT h.audit_id, h.hint_fpr, a.agent_node_fpr, a.agent_root_fpr, a.analysis_session_id
FROM agent_spawn_hints AS h
JOIN audit_records AS r ON r.audit_id = h.audit_id
JOIN audit_analysis AS a ON a.audit_id = h.audit_id
WHERE h.hint_fpr IN (`+placeholders(len(hintFPRs))+`)
  AND h.created_at_ns BETWEEN `+parameter(len(hintFPRs)+1)+` AND `+parameter(len(hintFPRs)+2)+`
  AND r.api_key_fpr IS NOT NULL AND r.api_key_fpr = `+parameter(len(hintFPRs)+3)+`
  AND h.audit_id <> `+parameter(len(hintFPRs)+4)+`
ORDER BY h.created_at_ns DESC, h.audit_id
LIMIT `+parameter(len(hintFPRs)+5)+``, arguments...)
	if err != nil {
		return nil, fmt.Errorf("postgres: match spawn hints: %w", err)
	}
	defer rows.Close()
	matches := make([]SpawnHintMatch, 0)
	for rows.Next() {
		var match SpawnHintMatch
		var sessionID sql.NullString
		if err := rows.Scan(&match.AuditID, &match.HintFPR, &match.AgentNodeFPR, &match.AgentRootFPR, &sessionID); err != nil {
			return nil, fmt.Errorf("postgres: scan spawn hint match: %w", err)
		}
		match.HintFPR = cloneBytes(match.HintFPR)
		match.AgentNodeFPR = cloneBytes(match.AgentNodeFPR)
		match.AgentRootFPR = cloneBytes(match.AgentRootFPR)
		match.AnalysisSessionID = nullStringPointer(sessionID)
		matches = append(matches, match)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate spawn hint matches: %w", err)
	}
	return matches, nil
}
