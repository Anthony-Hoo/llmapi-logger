package parser

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

const (
	parserChunkPage    = 128
	maxEncodedBodySize = MaxDecodedBodyBytes * 2
)

func (worker *Worker) loadInput(ctx context.Context, audit storage.ParserAudit) (Input, error) {
	request, _, requestErr := worker.loadBody(ctx, audit.AuditID, storage.StageRequestReceived)
	response, statusCode, responseErr := worker.loadBody(ctx, audit.AuditID, storage.StageResponseReceived)
	// Headers only feed derived analysis. A failure here is logged and must
	// not downgrade the body evidence status.
	headers, err := worker.loadRequestHeaders(ctx, audit.AuditID, worker.headerNames())
	if err != nil {
		worker.logger.Warn("parser request headers load failed", "audit_id", audit.AuditID, "error_code", "request_headers_load_failed")
		headers = nil
	}
	return Input{
		AuditID:    audit.AuditID,
		Protocol:   audit.Protocol,
		Endpoint:   audit.Path,
		Request:    request,
		Response:   response,
		StatusCode: statusCode,
		Headers:    headers,
	}, errors.Join(requestErr, responseErr)
}

// loadRequestHeaders decrypts the allowlisted inbound request headers with the
// same AAD the query service verifies. Any failure discards the partial set.
//
// A version 1 audit has its rows filtered by name in SQL and only those are
// decrypted. A version 2 audit keeps all its Headers in one ciphertext, so the
// whole block is opened in the process and the other values are cleared right
// after filtering; the maintainer accepted that for this internal tool
// (design decision 2, module 09).
func (worker *Worker) loadRequestHeaders(ctx context.Context, auditID string, names []string) (http.Header, error) {
	if len(names) == 0 {
		return nil, nil
	}
	source, err := worker.store.LoadParserHeaderSource(ctx, auditID, names)
	if err != nil {
		return nil, err
	}
	switch source.CaptureVersion {
	case storage.CaptureVersion2:
		return worker.filterBlockHeaders(auditID, source, names)
	case storage.CaptureVersion3:
		return worker.filterCaptureBlockHeaders(auditID, source, names)
	default:
		return worker.decryptRequestHeaderRows(auditID, source.Rows)
	}
}

// decryptRequestHeaderRows decrypts the version 1 rows the allowlist
// selected, in the order given. Any failure discards the partial set.
func (worker *Worker) decryptRequestHeaderRows(auditID string, evidence []storage.HeaderEvidence) (http.Header, error) {
	return decryptRequestHeaderRowsWith(worker.cipher, auditID, evidence)
}

func decryptRequestHeaderRowsWith(cipher security.Cipher, auditID string, evidence []storage.HeaderEvidence) (http.Header, error) {
	if len(evidence) == 0 {
		return nil, nil
	}
	headers := make(http.Header, len(evidence))
	for _, header := range evidence {
		aad, err := security.AAD(auditID, "header", header.Stage, header.Kind, header.Name, strconv.Itoa(header.ValueIndex))
		if err != nil {
			return nil, fmt.Errorf("parser: request header AAD: %w", err)
		}
		plaintext, err := cipher.Decrypt(aad, header.ValueEnc)
		if err != nil || len(plaintext) != header.ValueLength {
			clear(plaintext)
			return nil, errors.New("parser: request header integrity failure")
		}
		headers.Add(header.Name, string(plaintext))
		clear(plaintext)
	}
	return headers, nil
}

// filterBlockHeaders keeps, from an opened version 2 block, what the version
// 1 query selects: request_received Headers (not Trailers) whose lower-case
// name is on the allowlist, in the query's order (lower-case name, then
// value_index; the stored name breaks a tie).
func (worker *Worker) filterBlockHeaders(auditID string, source storage.HeaderSource, names []string) (http.Header, error) {
	values, err := headerblock.Expand(worker.cipher, auditID, source)
	if err != nil {
		return nil, errors.New("parser: request header integrity failure")
	}
	return selectAllowlisted(values, names), nil
}

// filterCaptureBlockHeaders opens a capture version 3 audit_capture_blocks
// sealed headers+URI blob, verifies its stage set, clears the URI and every
// non-allowlisted header value, and returns the allowlisted request_received
// headers in the same order as v1/v2.
func (worker *Worker) filterCaptureBlockHeaders(auditID string, source storage.HeaderSource, names []string) (http.Header, error) {
	block := source.CaptureBlock
	if block == nil {
		if len(source.StageSet) == 0 {
			return nil, nil
		}
		return nil, errors.New("parser: request header integrity failure")
	}
	if len(block.SealedEnc) == 0 {
		if len(source.StageSet) == 0 || source.CaptureFailed || source.Interrupted {
			return nil, nil
		}
		return nil, errors.New("parser: request header integrity failure")
	}
	requestURI, stages, err := captureblock.OpenHeadersAndURI(worker.cipher, auditID, block.SealedComp, block.SealedLen, block.SealedEnc)
	if err != nil {
		return nil, errors.New("parser: request header integrity failure")
	}
	clear(requestURI)
	values := headerblock.Flatten(stages)
	if !source.CaptureFailed && !source.Interrupted {
		if err := headerblock.CheckStageSet(stages, source.StageSet); err != nil {
			for _, value := range values {
				clear(value.Value)
			}
			return nil, errors.New("parser: request header integrity failure")
		}
	}
	return selectAllowlisted(values, names), nil
}

// selectAllowlisted keeps, from a flat list of Header values, the
// request_received Headers whose lower-case name is on the allowlist, in the
// version 1 query's order. When clearValues is true, it clears every value it
// was given.
func selectAllowlisted(values []headerblock.Value, names []string) http.Header {
	return selectAllowlistedWithClear(values, names, true)
}

func selectAllowlistedWithClear(values []headerblock.Value, names []string, clearValues bool) http.Header {
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		if lowered := strings.ToLower(strings.TrimSpace(name)); lowered != "" {
			allowed[lowered] = true
		}
	}
	selected := make([]headerblock.Value, 0, len(allowed))
	for _, value := range values {
		if value.Stage == storage.StageRequestReceived && value.Kind == storage.HeaderKindHeader && allowed[strings.ToLower(value.Name)] {
			selected = append(selected, value)
			continue
		}
		if clearValues {
			clear(value.Value)
		}
	}
	if len(selected) == 0 {
		return nil
	}
	sort.SliceStable(selected, func(left, right int) bool {
		leftName, rightName := strings.ToLower(selected[left].Name), strings.ToLower(selected[right].Name)
		if leftName != rightName {
			return leftName < rightName
		}
		if selected[left].ValueIndex != selected[right].ValueIndex {
			return selected[left].ValueIndex < selected[right].ValueIndex
		}
		return selected[left].Name < selected[right].Name
	})
	headers := make(http.Header, len(selected))
	for _, value := range selected {
		headers.Add(value.Name, string(value.Value))
		if clearValues {
			clear(value.Value)
		}
	}
	return headers
}

func (worker *Worker) loadBody(ctx context.Context, auditID, stageName string) (BodySource, *int, error) {
	stage, err := worker.store.LoadParserStage(ctx, auditID, stageName)
	if errors.Is(err, sql.ErrNoRows) {
		return BodySource{}, nil, nil
	}
	if err != nil {
		return BodySource{ErrorCode: "evidence_read_error"}, nil, err
	}
	statusCode := cloneInt(stage.Stage.StatusCode)
	if stage.Body == nil {
		return BodySource{}, statusCode, nil
	}

	source := BodySource{Present: true, Complete: true}
	if stage.CaptureVersion >= storage.CaptureVersion2 {
		// Versions 2 and 3 store the chosen values outside the sealed header
		// block (stage row in v2, meta_bin in v3), so headers are not opened.
		if stage.ContentType != nil {
			source.ContentType = *stage.ContentType
		}
		if stage.ContentEncoding != nil {
			source.ContentEncoding = *stage.ContentEncoding
		}
	} else if err := worker.decryptContentHeaders(auditID, stageName, stage.Headers, &source); err != nil {
		source.Complete = false
		source.ErrorCode = "capture_integrity_error"
		return source, statusCode, err
	}

	raw, complete, errorCode, err := worker.readRawBody(ctx, auditID, stageName, *stage.Body)
	source, err = decodeBody(source, raw, complete, errorCode, err)
	return source, statusCode, err
}

// decodeBody completes a body source from the freshly assembled raw bytes: it
// records their completeness and code, then removes the HTTP content encoding.
func decodeBody(source BodySource, raw []byte, complete bool, errorCode string, err error) (BodySource, error) {
	source.Complete = complete
	source.ErrorCode = errorCode
	if err != nil && len(raw) == 0 {
		return source, err
	}

	decoded, decodeCode, decodeErr := decodeContentOwned(raw, source.ContentEncoding)
	source.Data = decoded
	if decodeCode != "" {
		source.Complete = false
		source.ErrorCode = selectEvidenceCode(source.ErrorCode, decodeCode)
	}
	return source, errors.Join(err, decodeErr)
}

func (worker *Worker) decryptContentHeaders(auditID, stageName string, headers []storage.HTTPHeader, source *BodySource) error {
	return decryptContentHeadersWith(worker.cipher, auditID, stageName, headers, source)
}

func decryptContentHeadersWith(cipher security.Cipher, auditID, stageName string, headers []storage.HTTPHeader, source *BodySource) error {
	for _, header := range headers {
		lowerName := strings.ToLower(header.Name)
		if header.Kind != storage.HeaderKindHeader || (lowerName != "content-type" && lowerName != "content-encoding") {
			continue
		}
		aad, err := security.AAD(auditID, "header", stageName, header.Kind, header.Name, strconv.Itoa(header.ValueIndex))
		if err != nil {
			return fmt.Errorf("parser: header AAD: %w", err)
		}
		plaintext, err := cipher.Decrypt(aad, header.ValueEnc)
		if err != nil {
			return fmt.Errorf("parser: decrypt content header: %w", err)
		}
		if len(plaintext) != header.ValueLength {
			return errors.New("parser: content header length mismatch")
		}
		switch lowerName {
		case "content-type":
			if source.ContentType == "" {
				source.ContentType = string(plaintext)
			}
		case "content-encoding":
			if source.ContentEncoding == "" {
				source.ContentEncoding = string(plaintext)
			}
		}
	}
	return nil
}

func (worker *Worker) readRawBody(ctx context.Context, auditID, stageName string, body storage.BodyStream) ([]byte, bool, string, error) {
	return assembleBody(body, storedChunks{ctx: ctx, worker: worker, auditID: auditID, stage: stageName})
}

// assembledChunk is one chunk of a body, in seq order, as a chunkSource
// yields it: its position, and what plaintext needs to open it.
type assembledChunk struct {
	seq    int64
	offset int64
	// stored is the encrypted row (the database source); plaintext is the
	// chunk's bytes (the in-memory source).
	stored    *storage.BodyChunk
	plaintext []byte
}

// chunkSource feeds assembleBody: page returns at most parserChunkPage chunks
// after afterSeq in seq order (an error is a read failure), and plaintext
// opens one of them (an error is an integrity failure).
type chunkSource interface {
	page(afterSeq int64) ([]assembledChunk, error)
	plaintext(chunk assembledChunk) ([]byte, error)
}

// assembleBody rebuilds a stored body from its chunks, with every check the
// parser makes on stored evidence: contiguous seq and offset, each chunk
// opened under its own AAD, the encoded-size limit, the stored length and the
// digest of the body row, and the row's completeness. It returns the raw
// bytes (what could be read, on failure), whether they are complete, the
// stable evidence code and the failure.
func assembleBody(body storage.BodyStream, source chunkSource) ([]byte, bool, string, error) {
	initialCapacity := int(min(int64(maxEncodedBodySize), body.StoredLength))
	buffer := bytes.NewBuffer(make([]byte, 0, initialCapacity))
	expectedSeq := int64(0)
	expectedOffset := int64(0)
	afterSeq := int64(-1)
	complete := body.State == storage.StageStateComplete && body.HashComplete && body.EOFSeen && body.StoredLength == body.ObservedLength

	for {
		chunks, err := source.page(afterSeq)
		if err != nil {
			return buffer.Bytes(), false, "evidence_read_error", err
		}
		if len(chunks) == 0 {
			break
		}
		for _, chunk := range chunks {
			if chunk.seq != expectedSeq || chunk.offset != expectedOffset {
				return buffer.Bytes(), false, "capture_integrity_error", errors.New("parser: body chunk sequence or offset mismatch")
			}
			plaintext, err := source.plaintext(chunk)
			if err != nil {
				return buffer.Bytes(), false, "capture_integrity_error", err
			}
			if buffer.Len()+len(plaintext) > maxEncodedBodySize {
				remaining := maxEncodedBodySize - buffer.Len()
				if remaining > 0 {
					_, _ = buffer.Write(plaintext[:remaining])
				}
				return buffer.Bytes(), false, "body_too_large", errors.New("parser: encoded body exceeds limit")
			}
			_, _ = buffer.Write(plaintext)
			expectedSeq++
			expectedOffset += int64(len(plaintext))
			afterSeq = chunk.seq
		}
		if len(chunks) < parserChunkPage {
			break
		}
	}

	raw := buffer.Bytes()
	if int64(len(raw)) != body.StoredLength || expectedOffset != body.StoredLength {
		return raw, false, "capture_integrity_error", errors.New("parser: stored body length mismatch")
	}
	if body.HashComplete && len(body.SHA256) == sha256.Size {
		digest := sha256.Sum256(raw)
		if !bytes.Equal(digest[:], body.SHA256) {
			return raw, false, "capture_integrity_error", errors.New("parser: body digest mismatch")
		}
	}
	if !complete {
		errorCode := "capture_partial"
		if body.ErrorCode != nil && *body.ErrorCode != "" {
			errorCode = *body.ErrorCode
		}
		return raw, false, errorCode, nil
	}
	return raw, true, "", nil
}

// storedChunks is the chunk source of a stored body: the body_chunks rows of
// the stage's source, paged from the store and opened with the cipher.
type storedChunks struct {
	ctx     context.Context
	worker  *Worker
	auditID string
	stage   string
}

func (source storedChunks) page(afterSeq int64) ([]assembledChunk, error) {
	chunks, err := source.worker.store.ReadParserChunks(source.ctx, source.auditID, source.stage, afterSeq, parserChunkPage)
	if err != nil {
		return nil, err
	}
	page := make([]assembledChunk, len(chunks))
	for index := range chunks {
		page[index] = assembledChunk{seq: chunks[index].Seq, offset: chunks[index].Offset, stored: &chunks[index]}
	}
	return page, nil
}

func (source storedChunks) plaintext(entry assembledChunk) ([]byte, error) {
	chunk := entry.stored
	compression := chunk.Compression
	if compression == "" {
		compression = bodycodec.CompressionNone
	}
	aad, err := security.AAD(source.auditID, "body_chunk_v2", chunk.Stage, strconv.FormatInt(chunk.Seq, 10), compression)
	if err != nil {
		return nil, fmt.Errorf("parser: body chunk AAD: %w", err)
	}
	encoded, err := source.worker.cipher.Decrypt(aad, chunk.DataEnc)
	if err != nil && compression == bodycodec.CompressionNone {
		legacyAAD, legacyErr := security.AAD(source.auditID, "body_chunk", chunk.Stage, strconv.FormatInt(chunk.Seq, 10))
		if legacyErr == nil {
			encoded, err = source.worker.cipher.Decrypt(legacyAAD, chunk.DataEnc)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("parser: decrypt body chunk: %w", err)
	}
	if chunk.EncodedLength > 0 && len(encoded) != chunk.EncodedLength {
		clear(encoded)
		return nil, errors.New("parser: body chunk encoded length mismatch")
	}
	plaintext, decodeErr := bodycodec.Decode(encoded, compression, chunk.PlaintextLength)
	clear(encoded)
	if decodeErr != nil {
		return nil, errors.New("parser: body chunk decompression failed")
	}
	return plaintext, nil
}

func decodeContent(raw []byte, contentEncoding string) ([]byte, string, error) {
	return decodeContentWithCopy(raw, contentEncoding, true)
}

func decodeContentOwned(raw []byte, contentEncoding string) ([]byte, string, error) {
	return decodeContentWithCopy(raw, contentEncoding, false)
}

func decodeContentWithCopy(raw []byte, contentEncoding string, copyIdentity bool) ([]byte, string, error) {
	encoding := strings.ToLower(strings.TrimSpace(contentEncoding))
	switch encoding {
	case "", "identity":
		if len(raw) > MaxDecodedBodyBytes {
			if copyIdentity {
				return append([]byte(nil), raw[:MaxDecodedBodyBytes]...), "body_too_large", errors.New("parser: decoded body exceeds limit")
			}
			return raw[:MaxDecodedBodyBytes:MaxDecodedBodyBytes], "body_too_large", errors.New("parser: decoded body exceeds limit")
		}
		if copyIdentity {
			return append([]byte(nil), raw...), "", nil
		}
		return raw, "", nil
	case "gzip":
		reader, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, "gzip_invalid", fmt.Errorf("parser: open gzip body: %w", err)
		}
		ratioLimit := int64(len(raw)) * MaxGzipRatio
		if ratioLimit < 1 {
			ratioLimit = 1
		}
		readLimit := min(int64(MaxDecodedBodyBytes), ratioLimit)
		decoded, readErr := io.ReadAll(io.LimitReader(reader, readLimit+1))
		closeErr := reader.Close()
		if int64(len(decoded)) > readLimit {
			decoded = decoded[:readLimit]
			if readLimit == ratioLimit && ratioLimit < MaxDecodedBodyBytes {
				return decoded, "gzip_ratio_exceeded", errors.New("parser: gzip expansion ratio exceeded")
			}
			return decoded, "body_too_large", errors.New("parser: decoded body exceeds limit")
		}
		if readErr != nil || closeErr != nil {
			return decoded, "gzip_invalid", errors.Join(readErr, closeErr)
		}
		return decoded, "", nil
	default:
		return nil, "unsupported_content_encoding", fmt.Errorf("parser: unsupported content encoding %q", encoding)
	}
}

func cloneInt(value *int) *int {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}
