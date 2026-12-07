package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/parser/streamterminal"
	"llmapi-logger/internal/routing"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

// The write path (design B.1, the "unified" path of stage 3; the legacy
// per-operation path it was proved against is gone) writes an audit in at most four
// operations: BeginAudit with the inbound stage, checkpoint 1 when the
// request_sent body ends, checkpoint 2 when response_sent starts, and
// CommitAudit at Finish. A checkpoint writes what is new since the previous
// write and is not waited for; when it cannot be enqueued its content stays
// in memory and goes with the next write. A stage's first spill to staging
// adds one more operation, the spill checkpoint below.

// headerGroup is one sealed (stage, kind) group of version 1 header rows.
type headerGroup struct {
	kind    string
	rows    []storage.HTTPHeader
	written bool
}

// availableBeginGrace is how long a capture version 3 session in available mode
// defers its audit_inflight BeginAudit write before flushing it for crash
// recovery of long-running streams. Requests finishing within this window skip
// audit_inflight entirely (zero pre-forward DB RTT, one writer op per audit).
const availableBeginGrace = time.Second

// beginSession admits a request: the inbound stage is started in memory
// (snapshot and sealed headers) and written by the same BeginAudit as the
// audit row.
func (manager *Manager) beginSession(ctx context.Context, request *http.Request, match routing.Match, record storage.AuditRecord, rawRequestURI []byte, started time.Time) (*Session, error) {
	session := newSession(manager, ctx, record.AuditID, match.RouteID, started)
	session.terminalMatcher = streamterminal.MatcherFor(match.Parser)
	session.identity = storage.ParserAudit{AuditID: record.AuditID, Protocol: record.Protocol, ParserName: record.ParserName, Path: record.Path}
	stage := session.startStage(storage.StageRequestReceived, request.Proto, request.Method, request.Host, nil, contentLengthPointer(request.ContentLength), request.Header, hasBody(request.Body))
	session.mu.Lock()
	record.CaptureVersion = manager.captureVersion
	isV3 := session.isV3Locked()
	deferBegin := isV3 && manager.mode == ModeAvailable
	inboundWritten := false
	var shape blockShape
	if isV3 {
		// Capture version 3: slim BeginAudit writes only to audit_inflight
		// (no http_stages, no partial http_header_blocks, RequestURIEnc=nil).
		// Keep APIKeyFPR and UserAgentEnc pre-interceptor.
		session.requestURI = rawRequestURI
		session.sealInboundUserAgentLocked(stage, &record)
		record.Inbound = nil
		session.beginRecord = record
		if deferBegin {
			session.beginDeferred = true
		}
	} else {
		inbound := storage.InboundStage{Stage: stageStartValues(session.auditID, stage)}
		for _, group := range stage.groups {
			inbound.Headers = append(inbound.Headers, group.rows...)
		}
		record.Inbound = &inbound
		inboundWritten = true
		if session.headerBlockLocked() {
			// Version 2: the sealed User-Agent and a block with the inbound
			// stage alone (K items 1 and 8). Without a block the stage is left
			// to the next write.
			shape, inboundWritten = session.sealInboundLocked(stage, &record)
			if !inboundWritten {
				record.Inbound = nil
			}
		}
	}
	session.mu.Unlock()
	if deferBegin {
		if !manager.store.Healthy() {
			manager.recordGap(storage.GapReasonDBUnavailable)
			return nil, fmt.Errorf("audit: begin record: %w", ErrUnavailable)
		}
		session.mu.Lock()
		if session.beginDeferred && !session.committing {
			session.beginTimer = time.AfterFunc(availableBeginGrace, session.flushDeferredBegin)
		}
		session.mu.Unlock()
		if manager.gaps != nil {
			manager.gaps.trigger()
		}
		session.WrapRequestReceived(request)
		return session, nil
	}
	err := manager.store.BeginAudit(ctx, record)
	switch {
	case err == nil && (isV3 || !inboundWritten):
	case err == nil:
		session.mu.Lock()
		session.markStageWrittenLocked(stage)
		if session.headerBlockLocked() {
			session.markBlockWrittenLocked(shape)
		}
		session.mu.Unlock()
	case errors.Is(err, storage.ErrInboundStageNotStored):
		session.inboundStageNotStored(stage)
	default:
		manager.recordGap(gapReasonForWrite(err))
		return nil, fmt.Errorf("audit: begin record: %w", err)
	}
	if manager.gaps != nil {
		manager.gaps.trigger()
	}
	session.WrapRequestReceived(request)
	return session, nil
}

// flushDeferredBegin writes the deferred v3 audit_inflight row for a long-running
// available-mode session. finishV3 cancels the timer and waits on beginWG before
// committing so BeginAudit can never race after CommitAudit/CommitAndFinalizeAudit.
func (session *Session) flushDeferredBegin() {
	session.mu.Lock()
	if !session.beginDeferred || session.committing {
		session.mu.Unlock()
		return
	}
	session.beginDeferred = false
	if session.beginTimer != nil {
		session.beginTimer.Stop()
		session.beginTimer = nil
	}
	rec := session.beginRecord
	session.beginWG.Add(1)
	session.mu.Unlock()

	defer session.beginWG.Done()
	beginCtx, cancel := context.WithTimeout(session.writeCtx, 5*time.Second)
	defer cancel()
	_ = session.store.BeginAudit(beginCtx, rec)
}

// triggerDeferredBeginLocked starts an async BeginAudit flush under session.mu
// (used when a chunk spills to local staging so crash recovery sees audit_inflight).
func (session *Session) triggerDeferredBeginLocked() {
	if !session.beginDeferred || session.committing {
		return
	}
	session.beginDeferred = false
	if session.beginTimer != nil {
		session.beginTimer.Stop()
		session.beginTimer = nil
	}
	rec := session.beginRecord
	session.beginWG.Add(1)
	go func() {
		defer session.beginWG.Done()
		beginCtx, cancel := context.WithTimeout(session.writeCtx, 5*time.Second)
		defer cancel()
		_ = session.store.BeginAudit(beginCtx, rec)
	}()
}

// inboundStageNotStored handles a start row committed without its inbound
// stage. The audit is admitted; the stage is treated as legacy treats a
// request_received whose StartStage failed after BeginAudit: faulted with
// start_stage_failed and the same degraded-capture log line. Its rows are
// not offered again, and the request pair is never merged in memory.
func (session *Session) inboundStageNotStored(stage *stageCapture) {
	session.mu.Lock()
	defer session.mu.Unlock()
	session.inboundNotStored = true
	session.markStageWrittenLocked(stage)
	stage.faulted = true
	stage.errorCode = "start_stage_failed"
	session.captureFault = true
	// No gap: the store rejected the row inside its writer and already
	// marked the audit failed, which is what legacy records when the writer
	// rejects its StartStage; a gap stands for evidence lost before the
	// writer, as for a refused enqueue.
	session.logCaptureFailure(stage.name, stage.errorCode)
}

func (session *Session) markStageWrittenLocked(stage *stageCapture) {
	stage.rowWritten = true
	for index := range stage.groups {
		stage.groups[index].written = true
	}
}

// addHeaderGroupLocked seals one header group from a snapshot taken now, with
// the loop and AAD legacy uses for per-value rows (capture_version 1).
func (session *Session) addHeaderGroupLocked(stage *stageCapture, kind string, headers http.Header) {
	fields := headerblock.Snapshot(headers)
	rows := make([]storage.HTTPHeader, 0, len(fields))
	for _, field := range fields {
		for index, value := range field.Values {
			aad, err := security.AAD(session.auditID, "header", stage.name, kind, field.Name, strconv.Itoa(index))
			if err != nil {
				session.markStageFaultLocked(stage, "header_encryption_failed")
				continue
			}
			encrypted, err := session.cipher.Encrypt(aad, value)
			if err != nil {
				session.markStageFaultLocked(stage, "header_encryption_failed")
				continue
			}
			rows = append(rows, storage.HTTPHeader{
				AuditID:     session.auditID,
				Stage:       stage.name,
				Kind:        kind,
				Name:        field.Name,
				ValueIndex:  index,
				ValueLength: len(value),
				ValueEnc:    encrypted,
			})
		}
		clear(field.Values)
	}
	if len(rows) != 0 {
		stage.groups = append(stage.groups, headerGroup{kind: kind, rows: rows})
	}
}

// attachUnifiedBodyLocked gives a new body its unified retention state. A
// duplicate stage borrows from its source while their bytes agree.
func (session *Session) attachUnifiedBodyLocked(stage *stageCapture, body *bodyCapture) {
	body.persisted = true
	body.unified = &unifiedBody{}
	if sourceName := pairedBodySourceStage(stage.name); sourceName != "" &&
		(stage.name != storage.StageRequestSent || !session.inboundNotStored) {
		if source := session.stages[sourceName]; source != nil && source.body != nil && source.body.unified != nil {
			body.unified.source = source.body
			body.unified.borrowing = true
			body.digestLazy = true
			source.body.unified.duplicate = body
		}
	}
	if stage.name == storage.StageRequestReceived && session.inboundNotStored {
		body.faulted = true
		body.errorCode = "start_stage_failed"
	}
}

// readBodyEnded is checkpoint 1's trigger: the request_sent body ended (EOF,
// Close or a read error, after its trailers). Capture version 3 skips mid-flight
// checkpoints and commits everything atomically at Finish.
func (session *Session) readBodyEnded(stageName string) {
	if session == nil || session.manager == nil || stageName != storage.StageRequestSent {
		return
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.isV3Locked() {
		return
	}
	stage := session.stages[stageName]
	if session.requestSentEnded || stage == nil || stage.body == nil {
		return
	}
	session.requestSentEnded = true
	if session.forwardInProgressLocked() {
		session.checkpointLocked(nil)
	}
}

// responseSentStarted is checkpoint 2's trigger: the response headers are
// being forwarded and the upstream response stage exists. Capture version 3
// skips mid-flight checkpoints.
func (session *Session) responseSentStarted() {
	if session == nil || session.manager == nil {
		return
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.isV3Locked() {
		return
	}
	if session.stages[storage.StageResponseReceived] != nil && session.forwardInProgressLocked() {
		session.checkpointLocked(nil)
	}
}

func (session *Session) forwardInProgressLocked() bool {
	return !session.committing && session.forwardStatus == storage.ForwardInProgress &&
		(session.request == nil || session.request.Err() == nil)
}

// spillCheckpointLocked is the checkpoint of a stage's first spill to staging
// (design F.3): it writes the stage rows and headers written so far and the
// body row of the spilling stage, so that the staged chunks have the rows
// they belong to when the process stops before checkpoint 1 or the commit.
// It writes no chunks and no other body row, so the request pair can still
// be merged at checkpoint 1. When it cannot be enqueued, the next spill of
// the stage tries again. On capture version 3, staged chunks remain in the
// local staging file until Finish commits audit_records + audit_capture_blocks
// + body_chunks atomically.
func (session *Session) spillCheckpointLocked(stage *stageCapture) {
	if session.committing || session.isV3Locked() {
		return
	}
	if session.checkpointLocked(stage) {
		stage.spillWritten = true
	}
}

// checkpointLocked enqueues everything new since the previous write: stage
// rows, header groups, request body rows and sealed request chunks. Response
// bodies are left to the commit. With spill set it is the spill checkpoint
// of that stage instead: rows only, and of the bodies only the spilling
// stage's. It reports whether the content was accepted or there was none.
func (session *Session) checkpointLocked(spill *stageCapture) bool {
	checkpoint := storage.AuditCheckpoint{AuditID: session.auditID, CaptureVersion: session.manager.captureVersion}
	versionTwo := session.headerBlockLocked()
	var chunks chunkSet
	var newStages, chunkStages, blockStages []*stageCapture
	var newBodies []*stageCapture
	merges := map[*stageCapture]bool{}
	for _, name := range stageNamesInOrder {
		stage := session.stages[name]
		if stage == nil {
			continue
		}
		if !stage.rowWritten {
			checkpoint.Stages = append(checkpoint.Stages, stageStartValues(session.auditID, stage))
			newStages = append(newStages, stage)
			if versionTwo {
				checkpoint.Contents = append(checkpoint.Contents, stageContent(stage))
			}
		}
		if !stage.rowWritten || session.hasStageRowLocked(stage) {
			blockStages = append(blockStages, stage)
		}
		for _, group := range stage.groups {
			if !group.written {
				checkpoint.Headers = append(checkpoint.Headers, group.rows...)
			}
		}
		if spill != nil {
			if stage == spill && stage.body != nil && !stage.bodyRowWritten {
				checkpoint.Bodies = append(checkpoint.Bodies, storage.BodyStream{AuditID: session.auditID, Stage: name, SourceStage: name,
					State: storage.StageStateStreaming, RetentionState: storage.RetentionPending})
				newBodies = append(newBodies, stage)
				merges[stage] = false
			}
			continue
		}
		if name != storage.StageRequestReceived && name != storage.StageRequestSent || stage.body == nil {
			continue
		}
		merge := false
		if !stage.bodyRowWritten {
			row := storage.BodyStream{AuditID: session.auditID, Stage: name, SourceStage: name, State: storage.StageStateStreaming, RetentionState: storage.RetentionPending}
			if name == storage.StageRequestSent && !session.inboundNotStored {
				if source := session.stages[storage.StageRequestReceived]; source != nil && mergeableNow(source.body, stage.body) {
					row.SourceStage = storage.StageRequestReceived
					merge = true
				}
			}
			checkpoint.Bodies = append(checkpoint.Bodies, row)
			newBodies = append(newBodies, stage)
			merges[stage] = merge
		}
		if stage.merged || merge {
			continue
		}
		if sealed := session.sealUnwrittenLocked(stage); len(sealed) != 0 {
			chunks = append(chunks, sealed...)
		}
		chunkStages = append(chunkStages, stage)
	}
	var shape blockShape
	if versionTwo {
		// The whole block of the stages written so far, this checkpoint's
		// included (C.8); left out when the last one written is the same.
		block, blockShape, err := session.blockForLocked(blockStages)
		if err != nil {
			session.logCheckpointDeferred(err)
			return false
		}
		checkpoint.HeaderBlock, shape = block, blockShape
	}
	if len(checkpoint.Stages) == 0 && len(checkpoint.Headers) == 0 && len(checkpoint.Bodies) == 0 && len(chunks) == 0 && checkpoint.HeaderBlock == nil {
		return true
	}
	checkpoint.Chunks = chunks.source()
	if err := session.store.Checkpoint(session.writeCtx, checkpoint); err != nil {
		// Nothing is lost: the content is still in memory and goes with the
		// next write. Sealed chunks are sealed again then.
		session.logCheckpointDeferred(err)
		return false
	}
	for _, stage := range newStages {
		stage.rowWritten = true
	}
	if checkpoint.HeaderBlock != nil {
		session.markBlockWrittenLocked(shape)
	}
	for _, stage := range session.stages {
		for index := range stage.groups {
			stage.groups[index].written = true
		}
	}
	for _, stage := range newBodies {
		stage.bodyRowWritten = true
		stage.merged = merges[stage]
	}
	for _, stage := range chunkStages {
		markSealedWritten(stage)
	}
	return true
}

func (session *Session) logCheckpointDeferred(err error) {
	if session.logger == nil {
		return
	}
	session.logger.Warn("audit capture degraded", "audit_id", session.auditID, "route_id", session.routeID,
		"error_code", "capture_checkpoint_deferred", "storage_error", storage.ErrorClass(err))
}

// mergeableNow reports whether a duplicate body can be written merged into
// its source now: both ended without fault, fully retained, with the same
// length and digest.
func mergeableNow(source, duplicate *bodyCapture) bool {
	ready := func(body *bodyCapture) bool {
		return body != nil && body.unified != nil && body.eofSeen && body.hashComplete && !body.faulted &&
			body.storedLength == body.observedLength && body.unified.open == nil
	}
	return ready(source) && ready(duplicate) && source.observedLength == duplicate.observedLength &&
		bytes.Equal(bodyDigestLocked(source), bodyDigestLocked(duplicate))
}

var stageNamesInOrder = [...]string{
	storage.StageRequestReceived,
	storage.StageRequestSent,
	storage.StageResponseReceived,
	storage.StageResponseSent,
}

func stageStartValues(auditID string, stage *stageCapture) storage.HTTPStage {
	return storage.HTTPStage{
		AuditID:       auditID,
		Stage:         stage.name,
		State:         storage.StageStateStreaming,
		Proto:         stage.proto,
		Method:        stage.method,
		Host:          stage.host,
		StatusCode:    cloneInt(stage.statusCode),
		ContentLength: cloneInt64(stage.contentLength),
		StartedAtNS:   stage.startedAtNS,
	}
}
