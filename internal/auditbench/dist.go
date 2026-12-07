package auditbench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/storage"
)

// Distribution is the output of the dist subcommand: aggregates only.
type Distribution struct {
	Conversations       int64 `json:"conversations"`
	Turns               int64 `json:"turns"`
	AuditsWithoutTurn   int64 `json:"audits_without_turn"`
	NoTurnRequestBytes  int64 `json:"audits_without_turn_request_bytes"`
	NoTurnResponseBytes int64 `json:"audits_without_turn_response_bytes"`
	// CrossConversationParents counts turns whose parent belongs to another
	// conversation; a non-zero value makes the sharing ratio a lower bound.
	CrossConversationParents int64            `json:"turns_with_parent_in_other_conversation"`
	TurnsPerConversation     []Bucket         `json:"turns_per_conversation"`
	TurnsPerConvDay          []Bucket         `json:"turns_per_conversation_day"`
	BytesPerConversation     []Bucket         `json:"stored_bytes_per_conversation"`
	Sharing                  SharingRatio     `json:"object_sharing"`
	ByProtocol               map[string]int64 `json:"conversations_by_protocol"`
	Notes                    []string         `json:"notes"`
}

// Bucket counts values in [Low, High].
type Bucket struct {
	Low   int64 `json:"low"`
	High  int64 `json:"high"`
	Count int64 `json:"count"`
	Sum   int64 `json:"sum"`
}

// SharingRatio compares packing every conversation's objects separately with
// one store for all of them (design section 5.4).
type SharingRatio struct {
	PerConversationStored    int64   `json:"per_conversation_stored_bytes"`
	GlobalStored             int64   `json:"global_stored_bytes"`
	PerConversationPlaintext int64   `json:"per_conversation_plaintext_bytes"`
	GlobalPlaintext          int64   `json:"global_plaintext_bytes"`
	StoredRatio              float64 `json:"stored_ratio"`
	PlaintextRatio           float64 `json:"plaintext_ratio"`
	BinaryPerConversation    int64   `json:"binary_per_conversation_stored_bytes"`
	BinaryGlobal             int64   `json:"binary_global_stored_bytes"`
}

// conversationObjects lists, per conversation, every content object its
// turns reference: inserted context items, response items and both
// envelopes. Retained items come from ancestor turns of the same
// conversation and are therefore already in the set.
const conversationObjects = `
WITH refs AS (
    SELECT t.conversation_id, o.object_hash
    FROM turns AS t JOIN turn_context_ops AS o ON o.turn_id = t.turn_id
    WHERE o.operation = 'insert'
    UNION
    SELECT t.conversation_id, r.object_hash
    FROM turns AS t JOIN turn_response_items AS r ON r.turn_id = t.turn_id
    UNION
    SELECT conversation_id, request_envelope_hash FROM turns
    UNION
    SELECT conversation_id, response_envelope_hash FROM turns
)`

// objectSets extends conversationObjects with the sized content objects and
// the binary objects they reference, both per conversation.
const objectSets = `,
objects AS (
    SELECT r.conversation_id, c.object_hash, c.encoded_length, c.plaintext_length
    FROM refs AS r JOIN content_objects AS c ON c.object_hash = r.object_hash
),
binaries AS (
    SELECT DISTINCT o.conversation_id, b.binary_hash, b.encoded_length
    FROM objects AS o
    JOIN content_binary_refs AS cb ON cb.object_hash = o.object_hash
    JOIN binary_objects AS b ON b.binary_hash = cb.binary_hash
)`

func runDist(ctx context.Context, getenv func(string) string, schema string, timeout time.Duration) (Distribution, error) {
	var result Distribution
	dsn := getenv(DatabaseEnv)
	if dsn == "" {
		return result, fmt.Errorf("set %s to the PostgreSQL connection string", DatabaseEnv)
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		return result, errors.New("invalid PostgreSQL connection configuration")
	}
	config.RuntimeParams["application_name"] = "audit-bench-dist"
	config.RuntimeParams["default_transaction_read_only"] = "on"
	if schema != "" {
		config.RuntimeParams["search_path"] = pgx.Identifier{schema}.Sanitize()
	}
	connection, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return result, safeError("connect to PostgreSQL", err)
	}
	defer connection.Close(context.Background())
	tx, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result, safeError("begin read-only transaction", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", timeout.Milliseconds())); err != nil {
		return result, safeError("set statement timeout", err)
	}
	var present bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('turns') IS NOT NULL AND to_regclass('audit_records') IS NOT NULL`).Scan(&present); err != nil {
		return result, safeError("inspect schema", err)
	}
	if !present {
		return result, errors.New("no audit tables in the current schema; pass --schema")
	}
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM conversations), (SELECT count(*) FROM turns)`).Scan(&result.Conversations, &result.Turns); err != nil {
		return result, safeError("count conversations", err)
	}
	result.ByProtocol = make(map[string]int64)
	rows, err := tx.Query(ctx, `SELECT protocol, count(*) FROM conversations GROUP BY 1`)
	if err != nil {
		return result, safeError("count conversations by protocol", err)
	}
	for rows.Next() {
		var protocol string
		var count int64
		if err := rows.Scan(&protocol, &count); err != nil {
			rows.Close()
			return result, safeError("count conversations by protocol", err)
		}
		result.ByProtocol[protocol] = count
	}
	rows.Close()
	if err := tx.QueryRow(ctx, `
SELECT count(*),
       COALESCE(sum((SELECT b.observed_length FROM body_streams AS b WHERE b.audit_id = a.audit_id AND b.stage = $1)), 0),
       COALESCE(sum((SELECT b.observed_length FROM body_streams AS b WHERE b.audit_id = a.audit_id AND b.stage = $2)), 0)
FROM audit_records AS a
WHERE NOT EXISTS (SELECT 1 FROM turns AS t WHERE t.audit_id = a.audit_id)`, storage.StageRequestReceived, storage.StageResponseReceived).
		Scan(&result.AuditsWithoutTurn, &result.NoTurnRequestBytes, &result.NoTurnResponseBytes); err != nil {
		return result, safeError("count audits without turn", err)
	}
	var hasCaptureBlocks bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('audit_capture_blocks') IS NOT NULL`).Scan(&hasCaptureBlocks); err != nil {
		return result, safeError("inspect capture blocks", err)
	}
	if hasCaptureBlocks {
		cbRows, err := tx.Query(ctx, `
SELECT a.audit_id, a.started_at_ns, b.meta_bin
FROM audit_records AS a
JOIN audit_capture_blocks AS b ON b.audit_id = a.audit_id
WHERE NOT EXISTS (SELECT 1 FROM turns AS t WHERE t.audit_id = a.audit_id)`)
		if err != nil {
			return result, safeError("read v3 audits without turn", err)
		}
		for cbRows.Next() {
			var auditID string
			var startedAt int64
			var metaBin []byte
			if err := cbRows.Scan(&auditID, &startedAt, &metaBin); err != nil {
				cbRows.Close()
				return result, safeError("scan v3 audits without turn", err)
			}
			meta, err := captureblock.DecodeMeta(auditID, startedAt, metaBin)
			if err != nil {
				continue
			}
			for _, body := range meta.Bodies {
				switch body.Stage {
				case storage.StageRequestReceived:
					result.NoTurnRequestBytes += body.ObservedLength
				case storage.StageResponseReceived:
					result.NoTurnResponseBytes += body.ObservedLength
				}
			}
		}
		cbRows.Close()
		if err := cbRows.Err(); err != nil {
			return result, safeError("read v3 audits without turn", err)
		}
	}
	// Buckets are powers of two: [1,1], [2,3], [4,7], ... computed in SQL so
	// only bucket counts leave the database.
	bucketQuery := func(inner string) ([]Bucket, error) {
		rows, err := tx.Query(ctx, `
SELECT floor(log(2::numeric, greatest(value, 1)::numeric))::int AS bucket, count(*), sum(value)::bigint
FROM (`+inner+`) AS v GROUP BY 1 ORDER BY 1`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		buckets := make([]Bucket, 0)
		for rows.Next() {
			var exponent int
			var bucket Bucket
			if err := rows.Scan(&exponent, &bucket.Count, &bucket.Sum); err != nil {
				return nil, err
			}
			bucket.Low = int64(1) << exponent
			bucket.High = int64(1)<<(exponent+1) - 1
			buckets = append(buckets, bucket)
		}
		return buckets, rows.Err()
	}
	if result.TurnsPerConversation, err = bucketQuery(`SELECT count(*) AS value FROM turns GROUP BY conversation_id`); err != nil {
		return result, safeError("turns per conversation", err)
	}
	if result.TurnsPerConvDay, err = bucketQuery(`SELECT count(*) AS value FROM turns GROUP BY conversation_id, created_at_ns / 86400000000000`); err != nil {
		return result, safeError("turns per conversation day", err)
	}
	// A parent in another conversation would carry retained items the
	// per-conversation sets miss; the ratio is then a lower bound.
	if err := tx.QueryRow(ctx, `
SELECT count(*) FROM turns AS child JOIN turns AS parent ON parent.turn_id = child.parent_turn_id
WHERE parent.conversation_id <> child.conversation_id`).Scan(&result.CrossConversationParents); err != nil {
		return result, safeError("cross-conversation parents", err)
	}

	var hasRefsBinCol bool
	if err := tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = current_schema() AND table_name = 'turns' AND column_name = 'refs_bin'
)`).Scan(&hasRefsBinCol); err != nil {
		return result, safeError("inspect turns columns", err)
	}
	var v3TurnCount int64
	if hasRefsBinCol {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM turns WHERE refs_bin IS NOT NULL OR response_envelope_enc IS NOT NULL`).Scan(&v3TurnCount); err != nil {
			return result, safeError("count v3 turns", err)
		}
	}

	sharing := &result.Sharing
	if v3TurnCount == 0 {
		if result.BytesPerConversation, err = bucketQuery(conversationObjects + objectSets + `,
sized AS (
    SELECT conversation_id, encoded_length FROM objects
    UNION ALL
    SELECT conversation_id, encoded_length FROM binaries
)
SELECT sum(encoded_length) AS value FROM sized GROUP BY conversation_id`); err != nil {
			return result, safeError("bytes per conversation", err)
		}
		if err := tx.QueryRow(ctx, conversationObjects+objectSets+`
SELECT COALESCE((SELECT sum(encoded_length) FROM objects), 0)::bigint,
       COALESCE((SELECT sum(encoded_length) FROM content_objects WHERE object_hash IN (SELECT object_hash FROM objects)), 0)::bigint,
       COALESCE((SELECT sum(plaintext_length) FROM objects), 0)::bigint,
       COALESCE((SELECT sum(plaintext_length) FROM content_objects WHERE object_hash IN (SELECT object_hash FROM objects)), 0)::bigint,
       COALESCE((SELECT sum(encoded_length) FROM binaries), 0)::bigint,
       COALESCE((SELECT sum(encoded_length) FROM binary_objects WHERE binary_hash IN (SELECT binary_hash FROM binaries)), 0)::bigint`).
			Scan(&sharing.PerConversationStored, &sharing.GlobalStored, &sharing.PerConversationPlaintext, &sharing.GlobalPlaintext,
				&sharing.BinaryPerConversation, &sharing.BinaryGlobal); err != nil {
			return result, safeError("object sharing", err)
		}
	} else {
		buckets, computedSharing, err := computeDistV3Sharing(ctx, tx)
		if err != nil {
			return result, safeError("v3 object sharing", err)
		}
		result.BytesPerConversation = buckets
		*sharing = computedSharing
	}
	if sharing.GlobalStored+sharing.BinaryGlobal > 0 {
		sharing.StoredRatio = round3(float64(sharing.PerConversationStored+sharing.BinaryPerConversation) / float64(sharing.GlobalStored+sharing.BinaryGlobal))
	}
	if sharing.GlobalPlaintext > 0 {
		sharing.PlaintextRatio = round3(float64(sharing.PerConversationPlaintext) / float64(sharing.GlobalPlaintext))
	}
	result.Notes = []string{
		"Only counts, lengths and hashes were read, in one read-only repeatable-read transaction; no content column was selected.",
		"Stored bytes are encoded_length (after compression, before encryption); plaintext bytes are plaintext_length.",
		"Per-conversation sets include the envelopes, inserted context items and response items of every turn of the conversation (including v3 turns.refs_bin and inline response envelopes).",
		"Conversation days use UTC days of turns.created_at_ns, which is the parse time.",
	}
	return result, nil
}

type distObjectSize struct {
	encoded   int64
	plaintext int64
}

// computeDistV3Sharing computes BytesPerConversation and Sharing across mixed
// v1/v2 and v3 turns (reading refs_bin hashes and inline response_envelope
// lengths without selecting any ciphertext content columns).
func computeDistV3Sharing(ctx context.Context, tx pgx.Tx) ([]Bucket, SharingRatio, error) {
	objSizes := make(map[string]distObjectSize)
	rows, err := tx.Query(ctx, `SELECT object_hash, encoded_length, plaintext_length FROM content_objects`)
	if err != nil {
		return nil, SharingRatio{}, err
	}
	for rows.Next() {
		var hash []byte
		var sz distObjectSize
		if err := rows.Scan(&hash, &sz.encoded, &sz.plaintext); err != nil {
			rows.Close()
			return nil, SharingRatio{}, err
		}
		objSizes[string(hash)] = sz
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, SharingRatio{}, err
	}

	binSizes := make(map[string]int64)
	rows, err = tx.Query(ctx, `SELECT binary_hash, encoded_length FROM binary_objects`)
	if err != nil {
		return nil, SharingRatio{}, err
	}
	for rows.Next() {
		var hash []byte
		var encoded int64
		if err := rows.Scan(&hash, &encoded); err != nil {
			rows.Close()
			return nil, SharingRatio{}, err
		}
		binSizes[string(hash)] = encoded
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, SharingRatio{}, err
	}

	objBinaries := make(map[string][]string)
	rows, err = tx.Query(ctx, `SELECT object_hash, binary_hash FROM content_binary_refs`)
	if err != nil {
		return nil, SharingRatio{}, err
	}
	for rows.Next() {
		var objHash, binHash []byte
		if err := rows.Scan(&objHash, &binHash); err != nil {
			rows.Close()
			return nil, SharingRatio{}, err
		}
		k := string(objHash)
		objBinaries[k] = append(objBinaries[k], string(binHash))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, SharingRatio{}, err
	}

	convObjects := make(map[string]map[string]struct{})
	addObj := func(convID string, hash []byte) {
		if len(hash) == 0 {
			return
		}
		set := convObjects[convID]
		if set == nil {
			set = make(map[string]struct{})
			convObjects[convID] = set
		}
		set[string(hash)] = struct{}{}
	}
	// Track inline v3 response_envelope sizes per conversation & globally.
	inlineObjSizes := make(map[string]distObjectSize)

	rows, err = tx.Query(ctx, `
SELECT conversation_id, request_envelope_hash, response_envelope_hash, refs_bin,
       COALESCE(octet_length(response_envelope_enc), 0), COALESCE(response_envelope_len, 0)
FROM turns`)
	if err != nil {
		return nil, SharingRatio{}, err
	}
	for rows.Next() {
		var convID string
		var reqEnv, respEnv, refsBin []byte
		var respEnvEncBytes, respEnvPlainLen int64
		if err := rows.Scan(&convID, &reqEnv, &respEnv, &refsBin, &respEnvEncBytes, &respEnvPlainLen); err != nil {
			rows.Close()
			return nil, SharingRatio{}, err
		}
		addObj(convID, reqEnv)
		addObj(convID, respEnv)
		if respEnvEncBytes > 0 && len(respEnv) > 0 {
			if _, exists := objSizes[string(respEnv)]; !exists {
				// Approximate encoded_length (ciphertext minus 28B AES-GCM nonce+tag).
				encLen := max(int64(0), respEnvEncBytes-28)
				inlineObjSizes[string(respEnv)] = distObjectSize{encoded: encLen, plaintext: respEnvPlainLen}
			}
		}
		if len(refsBin) > 0 {
			hashes, decErr := auditmodel.RefsBinObjectHashes(refsBin)
			if decErr != nil {
				rows.Close()
				return nil, SharingRatio{}, decErr
			}
			for _, h := range hashes {
				addObj(convID, h)
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, SharingRatio{}, err
	}

	// Merge legacy v1/v2 turn_context_ops and turn_response_items if any exist.
	rows, err = tx.Query(ctx, `
SELECT t.conversation_id, o.object_hash
FROM turns AS t JOIN turn_context_ops AS o ON o.turn_id = t.turn_id
WHERE o.operation = 'insert'
UNION
SELECT t.conversation_id, r.object_hash
FROM turns AS t JOIN turn_response_items AS r ON r.turn_id = t.turn_id`)
	if err != nil {
		return nil, SharingRatio{}, err
	}
	for rows.Next() {
		var convID string
		var hash []byte
		if err := rows.Scan(&convID, &hash); err != nil {
			rows.Close()
			return nil, SharingRatio{}, err
		}
		addObj(convID, hash)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, SharingRatio{}, err
	}

	var sharing SharingRatio
	globalObjs := make(map[string]struct{})
	globalBins := make(map[string]struct{})
	convTotals := make([]int64, 0, len(convObjects))

	lookupObjSize := func(key string) (distObjectSize, bool) {
		if sz, ok := objSizes[key]; ok {
			return sz, true
		}
		sz, ok := inlineObjSizes[key]
		return sz, ok
	}

	for _, objSet := range convObjects {
		var convBytes int64
		convBins := make(map[string]struct{})
		for objKey := range objSet {
			if sz, ok := lookupObjSize(objKey); ok {
				convBytes += sz.encoded
				sharing.PerConversationStored += sz.encoded
				sharing.PerConversationPlaintext += sz.plaintext
				globalObjs[objKey] = struct{}{}
			}
			for _, binKey := range objBinaries[objKey] {
				convBins[binKey] = struct{}{}
			}
		}
		for binKey := range convBins {
			if sz, ok := binSizes[binKey]; ok {
				convBytes += sz
				sharing.BinaryPerConversation += sz
				globalBins[binKey] = struct{}{}
			}
		}
		if convBytes > 0 {
			convTotals = append(convTotals, convBytes)
		}
	}
	for objKey := range globalObjs {
		if sz, ok := lookupObjSize(objKey); ok {
			sharing.GlobalStored += sz.encoded
			sharing.GlobalPlaintext += sz.plaintext
		}
	}
	for binKey := range globalBins {
		if sz, ok := binSizes[binKey]; ok {
			sharing.BinaryGlobal += sz
		}
	}
	return buildPow2Buckets(convTotals), sharing, nil
}

func buildPow2Buckets(values []int64) []Bucket {
	if len(values) == 0 {
		return make([]Bucket, 0)
	}
	byExp := make(map[int]*Bucket)
	for _, v := range values {
		clamped := v
		if clamped < 1 {
			clamped = 1
		}
		exp := bits.Len64(uint64(clamped)) - 1
		b := byExp[exp]
		if b == nil {
			b = &Bucket{Low: int64(1) << exp, High: int64(1)<<(exp+1) - 1}
			byExp[exp] = b
		}
		b.Count++
		b.Sum += v
	}
	exps := make([]int, 0, len(byExp))
	for exp := range byExp {
		exps = append(exps, exp)
	}
	sort.Ints(exps)
	out := make([]Bucket, 0, len(exps))
	for _, exp := range exps {
		out = append(out, *byExp[exp])
	}
	return out
}

func renderDistribution(result Distribution, output io.Writer) {
	var builder strings.Builder
	builder.WriteString("# audit-bench distribution\n\n")
	table(&builder, []string{"Measure", "Value"}, [][]string{
		{"conversations (count)", fmt.Sprint(result.Conversations)},
		{"turns (count)", fmt.Sprint(result.Turns)},
		{"audits without a turn (count)", fmt.Sprint(result.AuditsWithoutTurn)},
		{"turns whose parent is in another conversation (count; non-zero makes the ratio a lower bound)", fmt.Sprint(result.CrossConversationParents)},
		{"audits without a turn, inbound request bodies (MB)", megabytes(result.NoTurnRequestBytes)},
		{"audits without a turn, upstream response bodies (MB)", megabytes(result.NoTurnResponseBytes)},
	})
	protocolRows := make([][]string, 0, len(result.ByProtocol))
	for _, key := range sortedKeys(result.ByProtocol) {
		protocolRows = append(protocolRows, []string{key, fmt.Sprint(result.ByProtocol[key])})
	}
	table(&builder, []string{"Protocol", "Conversations (count)"}, protocolRows)
	for _, histogram := range []struct {
		title, unit string
		buckets     []Bucket
		bytes       bool
	}{
		{"Turns per conversation", "turns", result.TurnsPerConversation, false},
		{"Turns per conversation and UTC day", "turns", result.TurnsPerConvDay, false},
		{"Stored object bytes per conversation (content and binary)", "bytes", result.BytesPerConversation, true},
	} {
		fmt.Fprintf(&builder, "## %s\n\n", histogram.title)
		rows := make([][]string, 0, len(histogram.buckets))
		for _, bucket := range histogram.buckets {
			sum := fmt.Sprint(bucket.Sum)
			if histogram.bytes {
				sum = megabytes(bucket.Sum)
			}
			rows = append(rows, []string{fmt.Sprintf("%d - %d", bucket.Low, bucket.High), fmt.Sprint(bucket.Count), sum})
		}
		sumHeader := "Sum (" + histogram.unit + ")"
		if histogram.bytes {
			sumHeader = "Sum (MB)"
		}
		table(&builder, []string{"Range (" + histogram.unit + ")", "Conversations (count)", sumHeader}, rows)
	}
	sharing := result.Sharing
	builder.WriteString("## Object sharing (design 5.4)\n\n")
	table(&builder, []string{"Measure", "Value"}, [][]string{
		{"sum over conversations of deduplicated content objects, stored (MB)", megabytes(sharing.PerConversationStored)},
		{"globally deduplicated content objects, stored (MB)", megabytes(sharing.GlobalStored)},
		{"sum over conversations of deduplicated binary objects, stored (MB)", megabytes(sharing.BinaryPerConversation)},
		{"globally deduplicated binary objects, stored (MB)", megabytes(sharing.BinaryGlobal)},
		{"ratio, stored content and binary (x)", fmt.Sprintf("%.3f", sharing.StoredRatio)},
		{"sum over conversations, content plaintext (MB)", megabytes(sharing.PerConversationPlaintext)},
		{"global, content plaintext (MB)", megabytes(sharing.GlobalPlaintext)},
		{"ratio, content plaintext (x)", fmt.Sprintf("%.3f", sharing.PlaintextRatio)},
	})
	for _, note := range result.Notes {
		builder.WriteString("- " + note + "\n")
	}
	_, _ = io.WriteString(output, builder.String())
}
