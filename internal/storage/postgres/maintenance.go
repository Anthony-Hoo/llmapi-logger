package postgres

import (
	"context"
	"errors"
	"fmt"

	"llmapi-logger/internal/auditmodel"
)

type retentionRequest struct {
	CutoffNS   int64
	AuditLimit int
	GapLimit   int
	Result     RetentionResult
}

// DeleteExpired removes one bounded batch of terminal audits and gaps. When a
// retained turn depends on an expiring parent, its already-verified request
// sequence is first materialized as a root checkpoint so reconstruction does
// not depend on deleted history.
func (store *Store) DeleteExpired(ctx context.Context, cutoffNS int64, auditLimit, gapLimit int) (RetentionResult, error) {
	if cutoffNS <= 0 {
		return RetentionResult{}, errors.New("postgres: invalid retention cutoff")
	}
	if auditLimit < 0 || auditLimit > RetentionBatchLimit || gapLimit < 0 || gapLimit > RetentionBatchLimit || (auditLimit == 0 && gapLimit == 0) {
		return RetentionResult{}, fmt.Errorf("postgres: retention limits must each be between 0 and %d, with at least one positive", RetentionBatchLimit)
	}
	request := &retentionRequest{CutoffNS: cutoffNS, AuditLimit: auditLimit, GapLimit: gapLimit}
	if err := store.submitSync(ctx, writeRequest{kind: writeDeleteExpired, data: request}); err != nil {
		return RetentionResult{}, err
	}
	return request.Result, nil
}

func deleteExpired(transaction dbTransaction, request *retentionRequest) error {
	if request == nil || request.CutoffNS <= 0 ||
		request.AuditLimit < 0 || request.AuditLimit > RetentionBatchLimit ||
		request.GapLimit < 0 || request.GapLimit > RetentionBatchLimit ||
		(request.AuditLimit == 0 && request.GapLimit == 0) {
		return errors.New("postgres writer: invalid retention request")
	}

	auditIDs, err := selectExpiredAuditIDs(transaction, request.CutoffNS, request.AuditLimit)
	if err != nil {
		return err
	}
	// Detail roots replaced by re-analysis are released by SaveAnalysis, so a
	// pass without expired audits has no analysis detail work to do.
	if err := deleteAuditBatch(transaction, auditIDs); err != nil {
		return err
	}

	gaps, err := transaction.Exec(`
DELETE FROM audit_gaps
WHERE id IN (
    SELECT id
    FROM audit_gaps
    WHERE ended_at_ns < $1
    ORDER BY ended_at_ns, id
    LIMIT $2
)`, request.CutoffNS, request.GapLimit)
	if err != nil {
		return fmt.Errorf("postgres writer: delete expired gaps: %w", err)
	}
	deletedGaps, err := gaps.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres writer: count deleted gaps: %w", err)
	}

	request.Result = RetentionResult{
		DeletedAudits: len(auditIDs),
		DeletedGaps:   int(deletedGaps),
	}
	return nil
}

func selectExpiredAuditIDs(transaction dbTransaction, cutoffNS int64, limit int) ([]string, error) {
	if limit == 0 {
		return nil, nil
	}
	rows, err := transaction.Query(`
SELECT audit_id
FROM audit_records
WHERE ended_at_ns IS NOT NULL
  AND started_at_ns < $1
  AND parse_status <> 'processing'
ORDER BY started_at_ns, audit_id
LIMIT $2`, cutoffNS, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres writer: select expired audits: %w", err)
	}
	defer rows.Close()
	var auditIDs []string
	for rows.Next() {
		var auditID string
		if err := rows.Scan(&auditID); err != nil {
			return nil, fmt.Errorf("postgres writer: scan expired audit: %w", err)
		}
		auditIDs = append(auditIDs, auditID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres writer: iterate expired audits: %w", err)
	}
	return auditIDs, nil
}

func deleteAuditBatch(transaction dbTransaction, auditIDs []string) error {
	if len(auditIDs) == 0 {
		return nil
	}
	turnIDs, err := selectTurnIDsForAudits(transaction, auditIDs)
	if err != nil {
		return err
	}
	// Collect what the expired turns reference before checkpoints rewrite
	// child deltas and the turns go away, so only those objects are checked.
	candidates, err := selectRetentionObjectCandidates(transaction, turnIDs)
	if err != nil {
		return err
	}
	if err := checkpointRetainedChildren(transaction, turnIDs); err != nil {
		return err
	}
	if err := deleteTurnsLeafFirst(transaction, turnIDs); err != nil {
		return err
	}
	if err := applyV3RefCountDeltas(transaction, candidates.V3RefDecrements); err != nil {
		return err
	}
	// audit_analysis rows cascade with their audits; read the detail roots
	// first so only those chains are pruned afterwards.
	detailRoots, err := selectAnalysisDetailRoots(transaction, auditIDs)
	if err != nil {
		return err
	}

	arguments := stringsToAny(auditIDs)
	result, err := transaction.Exec(`DELETE FROM audit_records WHERE audit_id IN (`+placeholders(len(arguments))+`)`, arguments...)
	if err != nil {
		return fmt.Errorf("postgres writer: delete expired audits: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres writer: count deleted audits: %w", err)
	}
	if deleted != int64(len(auditIDs)) {
		return errors.New("postgres writer: expired audit batch changed during deletion")
	}
	if err := pruneAnalysisDetailChains(transaction, detailRoots); err != nil {
		return err
	}
	if err := garbageCollectConversationObjects(transaction, candidates); err != nil {
		return err
	}
	return nil
}

// retentionObjectCandidates lists the graph rows a retention batch may
// release: the conversations, content objects and (filled in during GC)
// binary objects that the expired turns, or the deltas that checkpoints
// replace, referenced.
type retentionObjectCandidates struct {
	ConversationIDs []string
	ContentHashes   [][]byte
	V3RefDecrements map[[32]byte]int32
}

// gcBatchSize bounds the bind parameters of one candidate or prune statement.
const gcBatchSize = 500

func selectRetentionObjectCandidates(transaction dbTransaction, expiredTurnIDs []string) (retentionObjectCandidates, error) {
	var candidates retentionObjectCandidates
	if len(expiredTurnIDs) == 0 {
		return candidates, nil
	}
	// Checkpoints replace the context ops of retained children. Their new
	// root ops reference the same objects, but include the old ops anyway so
	// correctness does not depend on that.
	childTurnIDs, err := queryColumn[string](transaction, stringsToAny(expiredTurnIDs), `SELECT turn_id FROM turns WHERE parent_turn_id IN (%s)`, "select retention child turns")
	if err != nil {
		return candidates, err
	}
	err = forEachBatch(stringsToAny(expiredTurnIDs), func(arguments []any) error {
		rows, err := transaction.Query(`
SELECT conversation_id, request_envelope_hash, response_envelope_hash,
       refs_bin, (response_envelope_enc IS NOT NULL)
FROM turns
WHERE turn_id IN (`+placeholders(len(arguments))+`)`, arguments...)
		if err != nil {
			return fmt.Errorf("postgres writer: select retention turn references: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var conversationID string
			var requestEnvelope, responseEnvelope, refsBin []byte
			var inlineResp bool
			if err := rows.Scan(&conversationID, &requestEnvelope, &responseEnvelope, &refsBin, &inlineResp); err != nil {
				return fmt.Errorf("postgres writer: scan retention turn references: %w", err)
			}
			candidates.ConversationIDs = append(candidates.ConversationIDs, conversationID)
			candidates.ContentHashes = append(candidates.ContentHashes, requestEnvelope, responseEnvelope)
			if len(refsBin) > 0 {
				counts, err := v3TurnObjectRefCounts(requestEnvelope, responseEnvelope, inlineResp, refsBin)
				if err != nil {
					return fmt.Errorf("postgres writer: decode expired v3 turn refs_bin: %w", err)
				}
				if candidates.V3RefDecrements == nil {
					candidates.V3RefDecrements = make(map[[32]byte]int32, len(counts))
				}
				for h, d := range counts {
					candidates.V3RefDecrements[h] -= d
					candidates.ContentHashes = append(candidates.ContentHashes, cloneBytes(h[:]))
				}
			}
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("postgres writer: iterate retention turn references: %w", err)
		}
		return nil
	})
	if err != nil {
		return candidates, err
	}
	if len(childTurnIDs) > 0 {
		err = forEachBatch(stringsToAny(childTurnIDs), func(arguments []any) error {
			rows, err := transaction.Query(`SELECT refs_bin FROM turns WHERE refs_bin IS NOT NULL AND turn_id IN (`+placeholders(len(arguments))+`)`, arguments...)
			if err != nil {
				return fmt.Errorf("postgres writer: select retention child refs_bin: %w", err)
			}
			defer rows.Close()
			for rows.Next() {
				var refsBin []byte
				if err := rows.Scan(&refsBin); err != nil {
					return err
				}
				hashes, err := auditmodel.RefsBinObjectHashes(refsBin)
				if err != nil {
					return err
				}
				candidates.ContentHashes = append(candidates.ContentHashes, hashes...)
			}
			return rows.Err()
		})
		if err != nil {
			return candidates, err
		}
	}
	opTurnIDs := append(append([]string(nil), expiredTurnIDs...), childTurnIDs...)
	opHashes, err := queryColumn[[]byte](transaction, stringsToAny(opTurnIDs), `SELECT object_hash FROM turn_context_ops WHERE object_hash IS NOT NULL AND turn_id IN (%s)`, "select retention context op objects")
	if err != nil {
		return candidates, err
	}
	itemHashes, err := queryColumn[[]byte](transaction, stringsToAny(expiredTurnIDs), `SELECT object_hash FROM turn_response_items WHERE turn_id IN (%s)`, "select retention response item objects")
	if err != nil {
		return candidates, err
	}
	candidates.ConversationIDs = distinctStrings(candidates.ConversationIDs)
	candidates.ContentHashes = distinctHashes(append(append(candidates.ContentHashes, opHashes...), itemHashes...))
	return candidates, nil
}

func applyV3RefCountDeltas(transaction dbTransaction, deltas map[[32]byte]int32) error {
	for h, delta := range deltas {
		if delta == 0 {
			continue
		}
		if _, err := transaction.Exec(`
UPDATE content_objects
SET v3_ref_count = GREATEST(0, v3_ref_count + $1)
WHERE object_hash = $2`, delta, h[:]); err != nil {
			return fmt.Errorf("postgres writer: update v3_ref_count: %w", err)
		}
	}
	return nil
}

// forEachBatch calls run with consecutive slices of at most gcBatchSize
// arguments.
func forEachBatch(arguments []any, run func([]any) error) error {
	for start := 0; start < len(arguments); start += gcBatchSize {
		if err := run(arguments[start:min(start+gcBatchSize, len(arguments))]); err != nil {
			return err
		}
	}
	return nil
}

// queryColumn runs query, whose single %s is replaced by the placeholders of
// one batch, over arguments in batches and collects its single column.
func queryColumn[T any](transaction dbTransaction, arguments []any, query, action string) ([]T, error) {
	var result []T
	err := forEachBatch(arguments, func(batch []any) error {
		rows, err := transaction.Query(fmt.Sprintf(query, placeholders(len(batch))), batch...)
		if err != nil {
			return fmt.Errorf("postgres writer: %s: %w", action, err)
		}
		defer rows.Close()
		for rows.Next() {
			var value T
			if err := rows.Scan(&value); err != nil {
				return fmt.Errorf("postgres writer: scan %s: %w", action, err)
			}
			result = append(result, value)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("postgres writer: iterate %s: %w", action, err)
		}
		return nil
	})
	return result, err
}

func hashesToAny(values [][]byte) []any {
	result := make([]any, len(values))
	for index, value := range values {
		result[index] = value
	}
	return result
}

// distinctHashes drops duplicates and anything that is not a 32-byte hash,
// such as the NULL parent of a chain head.
func distinctHashes(hashes [][]byte) [][]byte {
	seen := make(map[string]struct{}, len(hashes))
	result := make([][]byte, 0, len(hashes))
	for _, hash := range hashes {
		if len(hash) != 32 {
			continue
		}
		if _, ok := seen[string(hash)]; ok {
			continue
		}
		seen[string(hash)] = struct{}{}
		result = append(result, hash)
	}
	return result
}

func distinctStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func selectTurnIDsForAudits(transaction dbTransaction, auditIDs []string) ([]string, error) {
	if len(auditIDs) == 0 {
		return nil, nil
	}
	arguments := stringsToAny(auditIDs)
	rows, err := transaction.Query(`
SELECT turn_id
FROM turns
WHERE audit_id IN (`+placeholders(len(arguments))+`)
ORDER BY created_at_ns, turn_id`, arguments...)
	if err != nil {
		return nil, fmt.Errorf("postgres writer: select expired turns: %w", err)
	}
	defer rows.Close()
	var turnIDs []string
	for rows.Next() {
		var turnID string
		if err := rows.Scan(&turnID); err != nil {
			return nil, fmt.Errorf("postgres writer: scan expired turn: %w", err)
		}
		turnIDs = append(turnIDs, turnID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres writer: iterate expired turns: %w", err)
	}
	return turnIDs, nil
}

type retentionCheckpoint struct {
	TurnID     string
	Refs       []auditmodel.ObjectRef
	ReqEnvHash []byte
	RespEnvHash []byte
	InlineResp bool
	OldRefsBin []byte
}

func checkpointRetainedChildren(transaction dbTransaction, expiredTurnIDs []string) error {
	if len(expiredTurnIDs) == 0 {
		return nil
	}
	arguments := stringsToAny(expiredTurnIDs)
	rows, err := transaction.Query(`
SELECT turn_id, request_envelope_hash, response_envelope_hash,
       (response_envelope_enc IS NOT NULL), refs_bin
FROM turns
WHERE parent_turn_id IN (`+placeholders(len(arguments))+`)
  AND turn_id NOT IN (`+placeholders(len(arguments), len(arguments))+`)
ORDER BY created_at_ns, turn_id`, append(arguments, arguments...)...)
	if err != nil {
		return fmt.Errorf("postgres writer: select retention checkpoint turns: %w", err)
	}
	var children []retentionCheckpoint
	for rows.Next() {
		var child retentionCheckpoint
		if err := rows.Scan(&child.TurnID, &child.ReqEnvHash, &child.RespEnvHash, &child.InlineResp, &child.OldRefsBin); err != nil {
			_ = rows.Close()
			return fmt.Errorf("postgres writer: scan retention checkpoint turn: %w", err)
		}
		child.ReqEnvHash = cloneBytes(child.ReqEnvHash)
		child.RespEnvHash = cloneBytes(child.RespEnvHash)
		child.OldRefsBin = cloneBytes(child.OldRefsBin)
		children = append(children, child)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("postgres writer: close retention checkpoint turns: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("postgres writer: iterate retention checkpoint turns: %w", err)
	}

	memo := make(map[string][]auditmodel.ObjectRef)
	for i := range children {
		refs, err := loadRequestRefs(transaction, children[i].TurnID, memo, make(map[string]bool))
		if err != nil {
			return fmt.Errorf("postgres writer: materialize retention checkpoint: %w", err)
		}
		children[i].Refs = refs
	}
	for _, checkpoint := range children {
		if len(checkpoint.OldRefsBin) > 0 {
			_, oldResp, err := auditmodel.DecodeTurnRefsWithLimit(checkpoint.OldRefsBin, maxAncestorReferenceRows, maxAncestorReferenceRows)
			if err != nil {
				return fmt.Errorf("postgres writer: decode v3 retention checkpoint refs_bin: %w", err)
			}
			newRefsBin, err := auditmodel.EncodeTurnRefs(auditmodel.BuildDelta(nil, checkpoint.Refs), oldResp)
			if err != nil {
				return fmt.Errorf("postgres writer: encode v3 retention checkpoint refs_bin: %w", err)
			}
			oldCounts, err := v3TurnObjectRefCounts(checkpoint.ReqEnvHash, checkpoint.RespEnvHash, checkpoint.InlineResp, checkpoint.OldRefsBin)
			if err != nil {
				return err
			}
			newCounts, err := v3TurnObjectRefCounts(checkpoint.ReqEnvHash, checkpoint.RespEnvHash, checkpoint.InlineResp, newRefsBin)
			if err != nil {
				return err
			}
			netDeltas := make(map[[32]byte]int32, len(newCounts)+len(oldCounts))
			for h, c := range newCounts {
				netDeltas[h] += c
			}
			for h, c := range oldCounts {
				netDeltas[h] -= c
			}
			if err := applyV3RefCountDeltas(transaction, netDeltas); err != nil {
				return err
			}
			result, err := transaction.Exec(`
UPDATE turns
SET parent_turn_id = NULL,
    parent_base = 'root',
    link_reason = 'retention_checkpoint',
    link_confidence = 100,
    refs_bin = $1
WHERE turn_id = $2`, newRefsBin, checkpoint.TurnID)
			if err != nil {
				return fmt.Errorf("postgres writer: update v3 retention checkpoint turn: %w", err)
			}
			if err := requireOneRow(result, "update retention checkpoint turn"); err != nil {
				return err
			}
		} else {
			if _, err := transaction.Exec(`DELETE FROM turn_context_ops WHERE turn_id = $1`, checkpoint.TurnID); err != nil {
				return fmt.Errorf("postgres writer: clear retention checkpoint delta: %w", err)
			}
			result, err := transaction.Exec(`
UPDATE turns
SET parent_turn_id = NULL,
    parent_base = 'root',
    link_reason = 'retention_checkpoint',
    link_confidence = 100
WHERE turn_id = $1`, checkpoint.TurnID)
			if err != nil {
				return fmt.Errorf("postgres writer: update retention checkpoint turn: %w", err)
			}
			if err := requireOneRow(result, "update retention checkpoint turn"); err != nil {
				return err
			}
			if err := insertContextOperations(transaction, checkpoint.TurnID, auditmodel.BuildDelta(nil, checkpoint.Refs)); err != nil {
				return fmt.Errorf("postgres writer: save retention checkpoint delta: %w", err)
			}
		}
		rebuilt, err := loadRequestRefs(transaction, checkpoint.TurnID, make(map[string][]auditmodel.ObjectRef), make(map[string]bool))
		if err != nil || len(rebuilt) != len(checkpoint.Refs) ||
			!auditmodel.EqualHash(auditmodel.SequenceHash(rebuilt), auditmodel.SequenceHash(checkpoint.Refs)) {
			return errors.New("postgres writer: retention checkpoint verification failed")
		}
	}
	return nil
}

func deleteTurnsLeafFirst(transaction dbTransaction, turnIDs []string) error {
	if len(turnIDs) == 0 {
		return nil
	}
	arguments := stringsToAny(turnIDs)
	remaining := len(turnIDs)
	for remaining > 0 {
		result, err := transaction.Exec(`
DELETE FROM turns
WHERE turn_id IN (`+placeholders(len(arguments))+`)
  AND NOT EXISTS (
      SELECT 1 FROM turns AS child
      WHERE child.parent_turn_id = turns.turn_id
  )`, arguments...)
		if err != nil {
			return fmt.Errorf("postgres writer: delete expired turns: %w", err)
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("postgres writer: count deleted turns: %w", err)
		}
		if deleted <= 0 || deleted > int64(remaining) {
			return errors.New("postgres writer: expired turn graph is cyclic or still referenced")
		}
		remaining -= int(deleted)
	}
	return nil
}

// garbageCollectConversationObjects deletes the candidate conversations,
// content objects and binary objects that nothing references any more. Every
// statement is limited to the candidates of the current batch and each
// reference check uses its dedicated index, so the cost follows the batch
// instead of the table sizes. A table-wide NOT EXISTS sweep inside the single
// writer transaction would block every audit write on a large database.
func garbageCollectConversationObjects(transaction dbTransaction, candidates retentionObjectCandidates) error {
	err := forEachBatch(stringsToAny(candidates.ConversationIDs), func(arguments []any) error {
		_, err := transaction.Exec(`
DELETE FROM conversations
WHERE conversation_id IN (`+placeholders(len(arguments))+`)
  AND NOT EXISTS (
      SELECT 1 FROM turns WHERE turns.conversation_id = conversations.conversation_id
  )`, arguments...)
		if err != nil {
			return fmt.Errorf("postgres writer: garbage collect conversations: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}

	// content_binary_refs cascade with their content objects, so read the
	// binary candidates before deleting content.
	binaryHashes, err := queryColumn[[]byte](transaction, hashesToAny(candidates.ContentHashes), `SELECT binary_hash FROM content_binary_refs WHERE object_hash IN (%s)`, "select binary candidates")
	if err != nil {
		return err
	}

	err = forEachBatch(hashesToAny(candidates.ContentHashes), func(arguments []any) error {
		_, err := transaction.Exec(`
DELETE FROM content_objects
WHERE object_hash IN (`+placeholders(len(arguments))+`)
  AND v3_ref_count = 0
  AND NOT EXISTS (
          SELECT 1 FROM turns WHERE turns.request_envelope_hash = content_objects.object_hash AND turns.refs_bin IS NULL
      )
  AND NOT EXISTS (
          SELECT 1 FROM turns WHERE turns.response_envelope_hash = content_objects.object_hash AND turns.refs_bin IS NULL
      )
  AND NOT EXISTS (
          SELECT 1 FROM turn_context_ops WHERE turn_context_ops.object_hash = content_objects.object_hash
      )
  AND NOT EXISTS (
          SELECT 1 FROM turn_response_items WHERE turn_response_items.object_hash = content_objects.object_hash
      )`, arguments...)
		if err != nil {
			return fmt.Errorf("postgres writer: garbage collect content objects: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}

	return forEachBatch(hashesToAny(distinctHashes(binaryHashes)), func(arguments []any) error {
		_, err := transaction.Exec(`
DELETE FROM binary_objects
WHERE binary_hash IN (`+placeholders(len(arguments))+`)
  AND NOT EXISTS (
      SELECT 1 FROM content_binary_refs WHERE content_binary_refs.binary_hash = binary_objects.binary_hash
  )`, arguments...)
		if err != nil {
			return fmt.Errorf("postgres writer: garbage collect binary objects: %w", err)
		}
		return nil
	})
}

func stringsToAny(values []string) []any {
	result := make([]any, len(values))
	for index, value := range values {
		result[index] = value
	}
	return result
}
