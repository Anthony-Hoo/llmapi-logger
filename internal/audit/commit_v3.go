package audit

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/parser/handover"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
	"llmapi-logger/internal/streamtimeline"
)

type v3TimelineSnapshot struct {
	stage          string
	events         int64
	firstEventAtNS int64
	lastEventAtNS  int64
	complete       bool
	points         []streamtimeline.Point
}

type v3StageSnapshot struct {
	stage        *stageCapture
	meta         captureblock.StageMeta
	body         *storage.BodyStream
	hasBody      bool
	bodyFaulted  bool
	bodyEOF      bool
	timelineSnap *v3TimelineSnapshot
	headerStage  headerblock.Stage
}

// finishV3 runs the capture version 3 finalization path.
//
// All CPU-heavy work (optional inline parse/normalize/verify, adaptive Zstd
// compression of retained chunks, header+URI sealing, timeline sealing, and
// binary meta encoding) executes outside session.mu so request goroutines
// run in parallel across CPU cores.
//
// When an InlineFinalizer is installed and yields a locally verified turn for
// in-memory evidence, finishV3 evaluates storage.DecideRawRetention BEFORE
// sealing body chunks:
//   - Normal 2xx/3xx requests release both sides -> ZERO body_chunks compressed,
//     encrypted, or written to PostgreSQL; committed atomically via
//     CommitAndFinalizeAudit.
//   - Abnormal verified requests (e.g. 5xx, classified 400/422, 429) release
//     the request side and seal ONLY the retained response side with Zstd.
//   - After CommitAndFinalizeAudit succeeds, PostCommit enqueues asynchronous
//     derived analysis (insights / org reports) without blocking ServeHTTP.
//
// Any ineligible request (rejected, staged/spilled, incomplete, or inline
// fallback) seals retained chunks with Zstd, writes one v3 CommitAudit with
// CaptureBlock, and hands over plaintext to the async parser worker.
func (session *Session) finishV3() error {
	session.mu.Lock()
	session.committing = true
	if session.beginTimer != nil {
		session.beginTimer.Stop()
		session.beginTimer = nil
	}
	session.beginDeferred = false
	if session.forwardStatus == storage.ForwardInProgress {
		if session.request != nil && session.request.Err() != nil && !session.responseLogicallyCompleteLocked() {
			session.forwardStatus = storage.ForwardClientCancelled
			session.errorCode = stringPointer("client_cancelled")
		} else {
			session.forwardStatus = storage.ForwardCompleted
		}
	}
	if session.forwardStatus == storage.ForwardClientCancelled || session.forwardStatus == storage.ForwardNewAPIError || session.forwardStatus == storage.ForwardProxyError {
		session.captureFault = true
	}

	stageNames := make([]string, 0, len(session.stages))
	for name := range session.stages {
		stageNames = append(stageNames, name)
	}
	sort.Slice(stageNames, func(left, right int) bool { return stageOrder(stageNames[left]) < stageOrder(stageNames[right]) })

	// Flush all open chunks and mark cleanly completed response_sent EOF before
	// computing body digests and pair-merge eligibility.
	for _, name := range stageNames {
		stage := session.stages[name]
		if stage.body == nil {
			continue
		}
		body := stage.body
		session.flushBodyLocked(stage, body, true)
		if name == storage.StageResponseSent && !body.closed && !stage.faulted && session.forwardStatus == storage.ForwardCompleted {
			body.eofSeen = true
			body.hashComplete = true
			body.closed = true
		}
	}

	// Build preliminary per-stage snapshots without running crypto/compression
	// under session.mu.
	snaps := make(map[string]*v3StageSnapshot, len(stageNames))
	finishes := make(map[string]*storage.StageFinish, len(stageNames))
	for _, name := range stageNames {
		stage := session.stages[name]
		snap, finish := session.snapshotStageV3Locked(stage)
		snaps[name] = snap
		finishes[name] = finish
	}

	// Pair deduplication (request pair, response pair). On v3 no mid-flight
	// checkpoints ran, so pair merge is decided strictly in memory.
	mergedFrom := make(map[string]string, 2)
	for _, pair := range [2][2]string{
		{storage.StageRequestReceived, storage.StageRequestSent},
		{storage.StageResponseReceived, storage.StageResponseSent},
	} {
		dup := session.stages[pair[1]]
		if dup == nil || dup.body == nil || finishes[pair[1]].Body == nil {
			continue
		}
		if finishes[pair[0]] != nil && finalMergeable(finishes[pair[0]].Body, finishes[pair[1]].Body) {
			mergedFrom[pair[1]] = pair[0]
		}
	}

	// Snapshot scalar audit state, headers, URI, and optional inline inputs.
	beginRecord := session.beginRecord
	requestURI := bytes.Clone(session.requestURI)
	forwardStatus := session.forwardStatus
	statusCode := cloneInt(session.statusCode)
	blockedBy := cloneString(session.blockedBy)
	blockCode := cloneString(session.blockCode)
	errorCode := cloneString(session.errorCode)
	newAPIRequestID := cloneString(session.newAPIRequestID)
	captureStatus := storage.CaptureComplete
	if session.captureFault {
		captureStatus = storage.CapturePartial
	}
	parseStatus := storage.ParsePending
	if forwardStatus == storage.ForwardRejected {
		parseStatus = storage.ParseSkipped
	}
	endedAtNS := session.now().UnixNano()
	var ttftNS *int64
	if responseStage := session.stages[storage.StageResponseSent]; responseStage != nil {
		ttft := responseStage.startedAtNS - session.started.UnixNano()
		if ttft < 0 {
			ttft = 0
		}
		ttftNS = &ttft
	}
	hasStagedChunks := session.stagedChunks
	identity := session.identity
	identity.AuditID = session.auditID
	identity.ForwardStatus = forwardStatus
	identity.CaptureStatus = captureStatus
	identity.ParseStatus = parseStatus

	if session.bodyEncoder != nil {
		session.bodyEncoder.Release()
		session.bodyEncoder = nil
	}

	inlineFinalizer := session.manager.inlineFinalizerFunc()
	cafStore, supportsCAF := session.store.(commitAndFinalizeStore)

	// Build non-destructive in-memory evidence snapshot for inline finalization
	// when eligible (pending parse, no spilled chunks, complete in-memory
	// chunks for request_received and response_received).
	var inlineEvidence *handover.Evidence
	if parseStatus == storage.ParsePending && !hasStagedChunks && inlineFinalizer != nil && supportsCAF {
		inlineEvidence = buildInlineEvidenceV3Locked(snaps, finishes)
	}

	// Snapshot headerblock stages in canonical order.
	headerStages := make([]headerblock.Stage, 0, len(stageNames))
	for _, name := range stageNames {
		headerStages = append(headerStages, snaps[name].headerStage)
	}
	session.mu.Unlock()

	// Wait for any in-flight deferred BeginAudit (if the grace timer or a
	// staging spill fired) before submitting the final commit so BeginAudit
	// can never land in audit_inflight after CommitAudit/CommitAndFinalizeAudit.
	session.beginWG.Wait()

	// Seal SSE stream timeline(s) outside session.mu.
	timelineComp, timelineLen, timelineEnc, timelineMetas, timelineFailed := session.sealTimelinesV3(stageNames, snaps)
	if timelineFailed {
		captureStatus = storage.CapturePartial
	}

	// Apply timeline metadata and pair-merge projections to snaps' BodyStreams.
	applyMergeProjectionsV3(stageNames, snaps, mergedFrom)

	// Seal headers + URI once outside session.mu (reused by both inline and
	// fallback commits).
	sealedComp, sealedLen, sealedEnc, headerSealErr := captureblock.SealHeadersAndURI(
		session.cipher, session.auditID, requestURI, headerStages,
	)

	var (
		writeErrors []error
		committed   bool
		persisted   storage.AuditFinish
	)

	// =========================================================================
	// Fast path: inline parse + normalize + verify + pre-commit raw retention
	// =========================================================================
	if headerSealErr == nil && inlineEvidence != nil && !timelineFailed {
		inlineRes := inlineFinalizer(session.writeCtx, identity, inlineEvidence)
		if inlineRes.OK && inlineRes.ParsedAudit.Turn != nil {
			retention := decideInlineRetentionV3(inlineRes.ParsedAudit, snaps, mergedFrom, forwardStatus, captureStatus, statusCode)
			inlineChunks, inlineMeta, inlineSealOK := session.buildInlineMetaAndChunksV3(
				stageNames, snaps, mergedFrom, timelineMetas, retention,
			)
			if inlineSealOK {
				metaBin, metaErr := captureblock.EncodeMeta(beginRecord.StartedAtNS, inlineMeta)
				if metaErr == nil {
					finalParseStatus := inlineRes.ParsedAudit.Result.Status
					if finalParseStatus == "" {
						finalParseStatus = storage.ParseOK
					}
					finish := storage.AuditFinish{
						AuditID:         session.auditID,
						EndedAtNS:       endedAtNS,
						StatusCode:      cloneInt(statusCode),
						TTFTNS:          cloneInt64(ttftNS),
						ForwardStatus:   forwardStatus,
						CaptureStatus:   captureStatus,
						ParseStatus:     finalParseStatus,
						BlockedBy:       cloneString(blockedBy),
						BlockCode:       cloneString(blockCode),
						ErrorCode:       cloneString(errorCode),
						NewAPIRequestID: cloneString(newAPIRequestID),
					}
					block := storage.CaptureBlock{
						MetaBin:      metaBin,
						SealedComp:   sealedComp,
						SealedLen:    sealedLen,
						SealedEnc:    sealedEnc,
						TimelineComp: timelineComp,
						TimelineLen:  timelineLen,
						TimelineEnc:  timelineEnc,
					}
					payloadBytes := int64(len(metaBin)+len(sealedEnc)+len(timelineEnc)) + inlineChunks.payloadBytes()
					auditID, stager := session.auditID, session.manager.stager
					req := storage.CommitAndFinalize{
						Record:                         beginRecord,
						Finish:                         finish,
						CaptureBlock:                   block,
						Chunks:                         inlineChunks.commitSource(func() { stager.Discard(auditID) }),
						Parsed:                         &inlineRes.ParsedAudit,
						PayloadBytes:                   payloadBytes,
						InlineResponseEnvelopeMaxBytes: storage.DefaultInlineResponseEnvelopeMaxBytes,
					}
					var cafErr error
					persisted, cafErr = session.commitAndFinalizeWithRetries(cafStore, req)
					if cafErr == nil {
						committed = true
						captureStatus = persisted.CaptureStatus
						errorCode = cloneString(persisted.ErrorCode)
						parseStatus = persisted.ParseStatus
						if parseStatus == "" {
							parseStatus = finalParseStatus
						}
						if inlineRes.PostCommit != nil {
							// Release this session's capture buffers from the
							// global memory budget BEFORE PostCommit reserves
							// memory for the queued async analysis payload so
							// the same exchange is never double-charged.
							session.mu.Lock()
							session.releaseRetainedLocked()
							session.mu.Unlock()
							var firstEventAt, lastEventAt *int64
							if respSnap := snaps[storage.StageResponseReceived]; respSnap != nil && respSnap.timelineSnap != nil {
								firstEventAt = optionalInt64(respSnap.timelineSnap.firstEventAtNS)
								lastEventAt = optionalInt64(respSnap.timelineSnap.lastEventAtNS)
							}
							ended := persisted.EndedAtNS
							if ended == 0 {
								ended = endedAtNS
							}
							inlineRes.PostCommit(storage.AnalysisAuditMeta{
								AuditID:        session.auditID,
								StartedAtNS:    beginRecord.StartedAtNS,
								EndedAtNS:      &ended,
								APIKeyFPR:      bytes.Clone(beginRecord.APIKeyFPR),
								FirstEventAtNS: firstEventAt,
								LastEventAtNS:  lastEventAt,
							})
						}
					} else if errors.Is(cafErr, storage.ErrClosed) || retryableCommitError(cafErr) {
						// Infrastructure/queue failure: do not double-submit;
						// surface as commit failure below.
						committed = true
						writeErrors = append(writeErrors, fmt.Errorf("commit audit: %w", cafErr))
						captureStatus = storage.CapturePartial
						if errorCode == nil {
							errorCode = stringPointer("audit_finalize_failed")
						}
						session.recordGapReason(gapReasonForWrite(cafErr))
						session.logCaptureFailure("", "finish_audit_failed")
					}
					// Otherwise (e.g. local write error such as concurrent
					// retention evicting a cached content object), fall through
					// cleanly to the standard raw-capture CommitAudit path so
					// the audit is never lost.
				}
			}
		}
	}

	// =========================================================================
	// Fallback path: seal retained raw chunks + v3 CommitAudit + handover
	// =========================================================================
	if !committed {
		fallbackChunks, fallbackMeta, fallbackCaptureStatus, stageCommitsByName := session.buildFallbackMetaAndChunksV3(
			stageNames, snaps, mergedFrom, timelineMetas, forwardStatus, captureStatus, parseStatus, statusCode,
		)
		captureStatus = fallbackCaptureStatus

		var (
			metaBin []byte
			metaErr error
		)
		if headerSealErr == nil {
			metaBin, metaErr = captureblock.EncodeMeta(beginRecord.StartedAtNS, fallbackMeta)
		}
		var commitErr error
		var commit storage.AuditCommit
		if headerSealErr != nil {
			commitErr = fmt.Errorf("seal capture block headers: %w", headerSealErr)
		} else if metaErr != nil {
			commitErr = fmt.Errorf("encode capture block meta: %w", metaErr)
		} else {
			block := storage.CaptureBlock{
				MetaBin:      metaBin,
				SealedComp:   sealedComp,
				SealedLen:    sealedLen,
				SealedEnc:    sealedEnc,
				TimelineComp: timelineComp,
				TimelineLen:  timelineLen,
				TimelineEnc:  timelineEnc,
			}
			auditID, stager := session.auditID, session.manager.stager
			recCopy := beginRecord
			commit = storage.AuditCommit{
				CaptureVersion: storage.CaptureVersion3,
				Record:         &recCopy,
				CaptureBlock:   &block,
				Chunks:         fallbackChunks.commitSource(func() { stager.Discard(auditID) }),
				PayloadBytes:   int64(len(metaBin)+len(sealedEnc)+len(timelineEnc)) + fallbackChunks.payloadBytes(),
				Finish: storage.AuditFinish{
					AuditID:         session.auditID,
					EndedAtNS:       endedAtNS,
					StatusCode:      cloneInt(statusCode),
					TTFTNS:          cloneInt64(ttftNS),
					ForwardStatus:   forwardStatus,
					CaptureStatus:   captureStatus,
					ParseStatus:     parseStatus,
					BlockedBy:       cloneString(blockedBy),
					BlockCode:       cloneString(blockCode),
					ErrorCode:       cloneString(errorCode),
					NewAPIRequestID: cloneString(newAPIRequestID),
				},
			}
			persisted, commitErr = session.commitWithRetries(commit)
		}
		session.releaseStaged(commitErr == nil && persisted.CaptureStatus != storage.CaptureFailed)
		if commitErr != nil {
			writeErrors = append(writeErrors, fmt.Errorf("commit audit: %w", commitErr))
			captureStatus = storage.CapturePartial
			if errorCode == nil {
				errorCode = stringPointer("audit_finalize_failed")
			}
			session.recordGapReason(gapReasonForWrite(commitErr))
			session.logCaptureFailure("", "finish_audit_failed")
		} else {
			captureStatus = persisted.CaptureStatus
			errorCode = cloneString(persisted.ErrorCode)
			if parseStatus == storage.ParsePending {
				session.handOverV3(&commit, persisted, stageCommitsByName)
			}
		}
	} else {
		session.releaseStaged(len(writeErrors) == 0 && persisted.CaptureStatus != storage.CaptureFailed)
	}

	if newAPIRequestID != nil && session.callerNotify != nil && len(writeErrors) == 0 {
		_ = session.callerNotify(session.auditID)
	}
	terminalErrorCode := valueOrEmpty(errorCode)
	if len(writeErrors) != 0 && terminalErrorCode == "" {
		terminalErrorCode = "audit_finalize_failed"
	}
	terminal := TerminalSummary{
		AuditID:       session.auditID,
		ForwardStatus: forwardStatus,
		CaptureStatus: captureStatus,
		ParseStatus:   parseStatus,
		BlockedBy:     valueOrEmpty(blockedBy),
		BlockCode:     valueOrEmpty(blockCode),
		ErrorCode:     terminalErrorCode,
	}
	if statusCode != nil {
		terminal.StatusCode = *statusCode
		terminal.HasStatusCode = true
	}
	session.mu.Lock()
	session.releaseRetainedLocked()
	session.clearHeaderFieldsLocked()
	session.terminal = &terminal
	session.mu.Unlock()
	return errors.Join(writeErrors...)
}

func (session *Session) commitAndFinalizeWithRetries(store commitAndFinalizeStore, req storage.CommitAndFinalize) (storage.AuditFinish, error) {
	retries := session.manager.CommitRetries()
	for attempt := 0; ; attempt++ {
		req.FinalAttempt = attempt >= retries
		persisted, err := store.CommitAndFinalizeAudit(session.writeCtx, req)
		if err == nil || attempt >= retries || !retryableCommitError(err) {
			return persisted, err
		}
		session.manager.sleep(commitRetryDelay(attempt + 1))
	}
}

func (session *Session) snapshotStageV3Locked(stage *stageCapture) (*v3StageSnapshot, *storage.StageFinish) {
	state := storage.StageStateComplete
	errorCode := stage.errorCode
	if stage.faulted || (stage.expectsBody && stage.body == nil) {
		state = storage.StageStatePartial
		session.captureFault = true
	}

	var (
		bodyFinish   *storage.BodyFinish
		bodyStream   *storage.BodyStream
		timelineSnap *v3TimelineSnapshot
		bodyFaulted  bool
		bodyEOF      bool
	)
	if stage.body != nil {
		body := stage.body
		if body.sourceStage == stage.name && body.stream && body.streamEvents > 0 {
			complete := body.streamComplete && !body.streamHasData && !body.streamLineData && int64(len(body.streamPoints)) == body.streamEvents
			points := make([]streamtimeline.Point, len(body.streamPoints))
			copy(points, body.streamPoints)
			timelineSnap = &v3TimelineSnapshot{
				stage:          stage.name,
				events:         body.streamEvents,
				firstEventAtNS: body.firstEventAtNS,
				lastEventAtNS:  body.lastEventAtNS,
				complete:       complete,
				points:         points,
			}
		}
		if sourceStage := pairedBodySourceStage(stage.name); sourceStage != "" {
			if source := session.stages[sourceStage]; source != nil && source.body != nil &&
				body.hashComplete && body.eofSeen && source.body.hashComplete && source.body.eofSeen &&
				(body.observedLength != source.body.observedLength || !bytesEqual(bodyDigestLocked(body), bodyDigestLocked(source.body))) {
				body.faulted = true
				body.errorCode = "body_stage_mismatch"
				session.markStageFaultLocked(stage, body.errorCode)
			}
		}
		errorCode = stage.errorCode
		bodyState := storage.StageStateComplete
		if body.faulted || !body.eofSeen || body.storedLength != body.observedLength {
			bodyState = storage.StageStatePartial
			state = storage.StageStatePartial
			session.captureFault = true
		}
		bodyError := body.errorCode
		if bodyError == "" {
			bodyError = errorCode
		}
		bodyFaulted = body.faulted
		bodyEOF = body.eofSeen
		if body.persisted {
			sha := bodyDigestLocked(body)
			streamComplete := true
			if timelineSnap != nil {
				streamComplete = timelineSnap.complete
			}
			bodyFinish = &storage.BodyFinish{
				ObservedLength:         body.observedLength,
				StoredLength:           body.storedLength,
				SHA256:                 sha,
				HashComplete:           body.hashComplete,
				EOFSeen:                body.eofSeen,
				State:                  bodyState,
				RetentionState:         storage.RetentionPending,
				FirstObservedAtNS:      optionalInt64(body.firstAtNS),
				LastObservedAtNS:       optionalInt64(body.lastAtNS),
				ChunkCount:             body.chunkCount,
				StreamEventCount:       body.streamEvents,
				StreamTimelineComplete: streamComplete,
				ErrorCode:              optionalString(bodyError),
			}
			bs := bodyStreamOf(session.auditID, stage.name, bodyFinish)
			bodyStream = &bs
		}
	}

	endedAtNS := session.now().UnixNano()
	httpStage := stageStartValues(session.auditID, stage)
	httpStage.State = state
	httpStage.StatusCode = cloneInt(stage.statusCode)
	httpStage.ContentLength = cloneInt64(stage.contentLength)
	httpStage.EndedAtNS = &endedAtNS
	httpStage.ErrorCode = optionalString(errorCode)
	content := stageContent(stage)
	stageMeta := captureblock.FromHTTPStage(httpStage, content.ContentType, content.ContentEncoding)

	headersCopy := make([]headerblock.Field, len(stage.headerFields))
	copy(headersCopy, stage.headerFields)
	var trailersCopy []headerblock.Field
	if len(stage.trailerFields) > 0 {
		trailersCopy = make([]headerblock.Field, len(stage.trailerFields))
		copy(trailersCopy, stage.trailerFields)
	}

	snap := &v3StageSnapshot{
		stage:        stage,
		meta:         stageMeta,
		body:         bodyStream,
		hasBody:      stage.body != nil,
		bodyFaulted:  bodyFaulted,
		bodyEOF:      bodyEOF,
		timelineSnap: timelineSnap,
		headerStage:  headerblock.Stage{Name: stage.name, Headers: headersCopy, Trailers: trailersCopy},
	}
	finish := &storage.StageFinish{
		AuditID:       session.auditID,
		Stage:         stage.name,
		State:         state,
		StatusCode:    cloneInt(stage.statusCode),
		ContentLength: cloneInt64(stage.contentLength),
		EndedAtNS:     endedAtNS,
		ErrorCode:     optionalString(errorCode),
		Body:          bodyFinish,
	}
	return snap, finish
}

func buildInlineEvidenceV3Locked(snaps map[string]*v3StageSnapshot, finishes map[string]*storage.StageFinish) *handover.Evidence {
	reqSnap := snaps[storage.StageRequestReceived]
	reqFinish := finishes[storage.StageRequestReceived]
	if reqSnap == nil || reqSnap.body == nil || reqFinish == nil || reqFinish.Body == nil {
		return nil
	}
	reqChunks, ok := heldPlaintext(reqSnap.stage.body, *reqSnap.body, storage.StageRequestReceived)
	if !ok {
		return nil
	}
	reqBody := *reqSnap.body
	ev := &handover.Evidence{
		CaptureVersion: storage.CaptureVersion3,
		Request: handover.Stage{
			Present:    true,
			StatusCode: cloneInt(reqSnap.meta.StatusCode),
			Headers:    reqSnap.headerStage.Headers,
			Body:       &reqBody,
			Chunks:     reqChunks,
		},
	}
	if respSnap := snaps[storage.StageResponseReceived]; respSnap != nil {
		respStage := handover.Stage{
			Present:    true,
			StatusCode: cloneInt(respSnap.meta.StatusCode),
			Headers:    respSnap.headerStage.Headers,
		}
		if respSnap.body != nil {
			respChunks, ok := heldPlaintext(respSnap.stage.body, *respSnap.body, storage.StageResponseReceived)
			if !ok {
				return nil
			}
			respBody := *respSnap.body
			respStage.Body = &respBody
			respStage.Chunks = respChunks
		}
		ev.Response = respStage
	}
	return ev
}

func (session *Session) sealTimelinesV3(
	stageNames []string,
	snaps map[string]*v3StageSnapshot,
) (compCode *int16, plaintextLen *int32, enc []byte, metas []captureblock.TimelineMeta, failed bool) {
	type encodedTL struct {
		snap *v3StageSnapshot
		raw  []byte
	}
	var encoded []encodedTL
	for _, name := range stageNames {
		snap := snaps[name]
		if snap.timelineSnap == nil {
			continue
		}
		raw, err := streamtimeline.Encode(snap.timelineSnap.points)
		if err != nil {
			markTimelineFailureV3(snap)
			failed = true
			continue
		}
		encoded = append(encoded, encodedTL{snap: snap, raw: raw})
	}
	if len(encoded) == 0 {
		return nil, nil, nil, nil, failed
	}
	defer func() {
		for _, item := range encoded {
			clear(item.raw)
		}
	}()

	if len(encoded) == 1 {
		item := encoded[0]
		code, pLen, sealed, err := captureblock.SealTimeline(session.cipher, session.auditID, item.snap.timelineSnap.stage, item.raw)
		if err != nil {
			markTimelineFailureV3(item.snap)
			return nil, nil, nil, nil, true
		}
		compName, err := bodycodec.CompressionName(code)
		if err != nil {
			markTimelineFailureV3(item.snap)
			return nil, nil, nil, nil, true
		}
		tl := item.snap.timelineSnap
		metas = []captureblock.TimelineMeta{{
			Stage:           tl.stage,
			EventCount:      tl.events,
			FirstEventAtNS:  optionalInt64(tl.firstEventAtNS),
			LastEventAtNS:   optionalInt64(tl.lastEventAtNS),
			Complete:        tl.complete,
			Compression:     compName,
			PlaintextLength: int64(len(item.raw)),
		}}
		return &code, &pLen, sealed, metas, failed
	}

	bundle := make([]captureblock.StageTimeline, len(encoded))
	for i, item := range encoded {
		bundle[i] = captureblock.StageTimeline{Stage: item.snap.timelineSnap.stage, Raw: item.raw}
	}
	code, pLen, sealed, err := captureblock.SealTimelines(session.cipher, session.auditID, bundle)
	if err != nil {
		for _, item := range encoded {
			markTimelineFailureV3(item.snap)
		}
		return nil, nil, nil, nil, true
	}
	compName, err := bodycodec.CompressionName(code)
	if err != nil {
		for _, item := range encoded {
			markTimelineFailureV3(item.snap)
		}
		return nil, nil, nil, nil, true
	}
	metas = make([]captureblock.TimelineMeta, len(encoded))
	for i, item := range encoded {
		tl := item.snap.timelineSnap
		metas[i] = captureblock.TimelineMeta{
			Stage:           tl.stage,
			EventCount:      tl.events,
			FirstEventAtNS:  optionalInt64(tl.firstEventAtNS),
			LastEventAtNS:   optionalInt64(tl.lastEventAtNS),
			Complete:        tl.complete,
			Compression:     compName,
			PlaintextLength: int64(len(item.raw)),
		}
	}
	return &code, &pLen, sealed, metas, failed
}

func markTimelineFailureV3(snap *v3StageSnapshot) {
	if snap.body != nil {
		snap.body.StreamTimelineComplete = false
		snap.body.State = storage.StageStatePartial
		snap.body.ErrorCode = stringPointer("stream_timeline_failed")
	}
	snap.meta.State = storage.StageStatePartial
	if snap.meta.ErrorCode == nil {
		snap.meta.ErrorCode = stringPointer("stream_timeline_failed")
	}
}

func applyMergeProjectionsV3(stageNames []string, snaps map[string]*v3StageSnapshot, mergedFrom map[string]string) {
	for _, name := range stageNames {
		sourceName, merged := mergedFrom[name]
		if !merged {
			continue
		}
		dup := snaps[name]
		src := snaps[sourceName]
		if dup == nil || dup.body == nil || src == nil || src.body == nil {
			continue
		}
		dup.body.SourceStage = sourceName
		dup.body.StoredLength = src.body.StoredLength
		dup.body.ChunkCount = src.body.ChunkCount
		dup.body.StreamEventCount = src.body.StreamEventCount
		dup.body.StreamTimelineComplete = src.body.StreamTimelineComplete
	}
}

func decideInlineRetentionV3(
	parsed storage.ParsedAudit,
	snaps map[string]*v3StageSnapshot,
	mergedFrom map[string]string,
	forwardStatus, captureStatus string,
	statusCode *int,
) storage.RawRetention {
	if parsed.Turn == nil {
		return storage.RawRetention{}
	}
	var status64 *int64
	if statusCode != nil {
		v := int64(*statusCode)
		status64 = &v
	}
	reqMerged := mergedFrom[storage.StageRequestSent] == storage.StageRequestReceived
	if reqMerged {
		reqRecv := snaps[storage.StageRequestReceived]
		reqSent := snaps[storage.StageRequestSent]
		if reqRecv == nil || reqSent == nil || reqRecv.body == nil || reqSent.body == nil ||
			reqRecv.body.State != storage.StageStateComplete || reqSent.body.State != storage.StageStateComplete ||
			valueOrEmpty(reqRecv.body.ErrorCode) == "body_stage_mismatch" || valueOrEmpty(reqSent.body.ErrorCode) == "body_stage_mismatch" {
			reqMerged = false
		}
	}
	respHasBody := snaps[storage.StageResponseReceived] != nil && snaps[storage.StageResponseReceived].body != nil
	return storage.DecideRawRetention(storage.RawRetentionOutcome{
		ParseStatus:         parsed.Result.Status,
		TurnVerified:        true,
		RequestNormalized:   parsed.Turn.RequestLayout != auditmodel.LayoutNone,
		ResponseOmitted:     respHasBody && parsed.Turn.ResponseLayout == auditmodel.LayoutNone,
		ForwardStatus:       forwardStatus,
		CaptureStatus:       captureStatus,
		StatusCode:          status64,
		UpstreamErrorClass:  parsed.Result.UpstreamErrorClass,
		RequestStagesMerged: reqMerged,
	})
}

func isRequestSideStage(stage string) bool {
	return stage == storage.StageRequestReceived || stage == storage.StageRequestSent
}

func (session *Session) buildInlineMetaAndChunksV3(
	stageNames []string,
	snaps map[string]*v3StageSnapshot,
	mergedFrom map[string]string,
	timelineMetas []captureblock.TimelineMeta,
	retention storage.RawRetention,
) (chunkSet, captureblock.Meta, bool) {
	var chunks chunkSet
	meta := captureblock.Meta{
		Stages:    make([]captureblock.StageMeta, 0, len(stageNames)),
		Bodies:    make([]storage.BodyStream, 0, len(stageNames)),
		Timelines: timelineMetas,
	}
	for _, name := range stageNames {
		snap := snaps[name]
		meta.Stages = append(meta.Stages, snap.meta)
		if snap.body == nil {
			continue
		}
		body := *snap.body
		released := retention.ReleaseResponse
		if isRequestSideStage(name) {
			released = retention.ReleaseRequest
		}
		if released {
			body.RetentionState = storage.RetentionMetadata
			body.StoredLength = 0
			body.ChunkCount = 0
		} else {
			body.RetentionState = storage.RetentionFull
			if _, merged := mergedFrom[name]; !merged {
				sealed, sealErr := session.sealStageChunksV3(snap.stage)
				if sealErr != "" {
					return nil, captureblock.Meta{}, false
				}
				chunks = append(chunks, sealed...)
			}
		}
		meta.Bodies = append(meta.Bodies, body)
	}
	return chunks, meta, true
}

func (session *Session) buildFallbackMetaAndChunksV3(
	stageNames []string,
	snaps map[string]*v3StageSnapshot,
	mergedFrom map[string]string,
	timelineMetas []captureblock.TimelineMeta,
	forwardStatus, captureStatus, parseStatus string,
	statusCode *int,
) (chunkSet, captureblock.Meta, string, map[string]storage.StageCommit) {
	// Work on copies of stage meta and bodies so sealing errors update them cleanly.
	stageMetas := make(map[string]captureblock.StageMeta, len(stageNames))
	bodies := make(map[string]*storage.BodyStream, len(stageNames))
	effectiveMerged := make(map[string]string, len(mergedFrom))
	for k, v := range mergedFrom {
		effectiveMerged[k] = v
	}
	for _, name := range stageNames {
		snap := snaps[name]
		stageMetas[name] = snap.meta
		if snap.body != nil {
			cp := *snap.body
			bodies[name] = &cp
		}
	}

	var chunks chunkSet
	// First seal owning (non-duplicate) stages.
	for _, name := range stageNames {
		if pairedBodySourceStage(name) != "" {
			continue
		}
		snap := snaps[name]
		if snap.body == nil {
			continue
		}
		sealed, lostBytes, lostChunks, sealErr := session.sealStageChunksFallbackV3(snap.stage)
		chunks = append(chunks, sealed...)
		if sealErr != "" {
			captureStatus = storage.CapturePartial
			patchFallbackSealFailure(stageMetas, bodies, name, lostBytes, lostChunks, sealErr)
			// If a duplicate was merged into this owning stage, it can no longer
			// merge because source StoredLength != ObservedLength.
			for dupName, srcName := range effectiveMerged {
				if srcName == name {
					delete(effectiveMerged, dupName)
					if dupBody := bodies[dupName]; dupBody != nil {
						dupBody.SourceStage = dupName
						dupBody.StoredLength = snaps[dupName].stage.body.storedLength
						dupBody.ChunkCount = snaps[dupName].stage.body.chunkCount
						dupBody.StreamEventCount = snaps[dupName].stage.body.streamEvents
						dupBody.StreamTimelineComplete = true
					}
				}
			}
		}
	}
	// Next seal non-merged duplicate stages.
	for _, name := range stageNames {
		if pairedBodySourceStage(name) == "" {
			continue
		}
		if _, merged := effectiveMerged[name]; merged {
			continue
		}
		snap := snaps[name]
		if snap.body == nil {
			continue
		}
		sealed, lostBytes, lostChunks, sealErr := session.sealStageChunksFallbackV3(snap.stage)
		chunks = append(chunks, sealed...)
		if sealErr != "" {
			captureStatus = storage.CapturePartial
			patchFallbackSealFailure(stageMetas, bodies, name, lostBytes, lostChunks, sealErr)
		}
	}

	// Mirror v1/v2 finishAudit retention rule: audits that are rejected/skipped,
	// failed/incomplete, or non-2xx/3xx commit with retention_state='full'
	// immediately so blocked/unparsed audits are archive-ready and streamable.
	retainFull := forwardStatus != storage.ForwardCompleted || captureStatus != storage.CaptureComplete ||
		statusCode == nil || *statusCode < 200 || *statusCode >= 400 ||
		parseStatus == storage.ParseSkipped

	meta := captureblock.Meta{
		Stages:    make([]captureblock.StageMeta, 0, len(stageNames)),
		Bodies:    make([]storage.BodyStream, 0, len(stageNames)),
		Timelines: timelineMetas,
	}
	stageCommitsByName := make(map[string]storage.StageCommit, len(stageNames))
	for _, name := range stageNames {
		sm := stageMetas[name]
		meta.Stages = append(meta.Stages, sm)
		sc := storage.StageCommit{
			Stage:           sm.ToHTTPStage(session.auditID),
			ContentType:     cloneString(sm.ContentType),
			ContentEncoding: cloneString(sm.ContentEncoding),
		}
		if b := bodies[name]; b != nil {
			if retainFull {
				b.RetentionState = storage.RetentionFull
			}
			meta.Bodies = append(meta.Bodies, *b)
			bc := *b
			sc.Body = &bc
		}
		stageCommitsByName[name] = sc
	}
	return chunks, meta, captureStatus, stageCommitsByName
}

func patchFallbackSealFailure(
	stageMetas map[string]captureblock.StageMeta,
	bodies map[string]*storage.BodyStream,
	stageName string,
	lostBytes, lostChunks int64,
	failure string,
) {
	sm := stageMetas[stageName]
	sm.State = storage.StageStatePartial
	if sm.ErrorCode == nil {
		sm.ErrorCode = stringPointer(failure)
	}
	stageMetas[stageName] = sm
	if b := bodies[stageName]; b != nil {
		b.StoredLength -= lostBytes
		if b.StoredLength < 0 {
			b.StoredLength = 0
		}
		b.ChunkCount -= lostChunks
		if b.ChunkCount < 0 {
			b.ChunkCount = 0
		}
		b.State = storage.StageStatePartial
		if b.ErrorCode == nil {
			b.ErrorCode = stringPointer(failure)
		}
	}
}

// sealStageChunksV3 seals every closed chunk of stage strictly (used on the
// inline path for retained abnormal sides); returns a non-empty error code on
// the first failure.
func (session *Session) sealStageChunksV3(stage *stageCapture) (chunkSet, string) {
	body := stage.body
	if body == nil || body.unified == nil {
		return nil, ""
	}
	held := body.unified
	sealed := make(chunkSet, 0, len(held.chunks))
	for index, chunk := range held.chunks {
		if !chunk.closed || chunk.written {
			continue
		}
		if chunk.staged != nil {
			sealed = append(sealed, chunkItem{ref: chunk.staged})
			continue
		}
		plaintext, ok := chunkPlaintext(body, chunk)
		if !ok {
			return nil, "body_encryption_failed"
		}
		value, failure := session.sealChunkV3(stage.name, stage.contentType, int64(index), chunk.offset, plaintext, chunk.at)
		if int64(len(chunk.data)) != chunk.length {
			clear(plaintext)
		}
		if failure != "" {
			return nil, failure
		}
		sealed = append(sealed, chunkItem{chunk: value})
	}
	return sealed, ""
}

// sealStageChunksFallbackV3 seals every closed chunk of stage for the fallback
// CommitAudit path, recording lost bytes/chunks on individual chunk failures
// just like sealUnwrittenLocked.
func (session *Session) sealStageChunksFallbackV3(stage *stageCapture) (sealed chunkSet, lostBytes, lostChunks int64, firstFailure string) {
	body := stage.body
	if body == nil || body.unified == nil {
		return nil, 0, 0, ""
	}
	held := body.unified
	sealed = make(chunkSet, 0, len(held.chunks))
	for index, chunk := range held.chunks {
		if !chunk.closed || chunk.written {
			continue
		}
		if chunk.staged != nil {
			sealed = append(sealed, chunkItem{ref: chunk.staged})
			continue
		}
		failure := "body_encryption_failed"
		plaintext, ok := chunkPlaintext(body, chunk)
		if ok {
			var value storage.BodyChunk
			value, failure = session.sealChunkV3(stage.name, stage.contentType, int64(index), chunk.offset, plaintext, chunk.at)
			if int64(len(chunk.data)) != chunk.length {
				clear(plaintext)
			}
			if failure == "" {
				sealed = append(sealed, chunkItem{chunk: value})
				continue
			}
		}
		lostBytes += chunk.length
		lostChunks++
		if firstFailure == "" {
			firstFailure = failure
		}
	}
	return sealed, lostBytes, lostChunks, firstFailure
}

// sealChunkV3 compresses and encrypts one body chunk without holding
// session.mu. On v3 stores (supportsZSTD == true), it uses the pooled
// lock-free bodycodec.EncodeAdaptiveTyped (Zstd).
func (session *Session) sealChunkV3(stageName, contentType string, sequence, offset int64, plaintext []byte, observedAtNS int64) (storage.BodyChunk, string) {
	var (
		compression string
		encoded     []byte
		err         error
	)
	if session.manager != nil && session.manager.supportsZSTD {
		compression, encoded, err = bodycodec.EncodeAdaptiveTyped(plaintext, contentType)
	} else {
		var enc bodycodec.Encoder
		compression, encoded, err = enc.Encode(plaintext, contentType)
		enc.Release()
	}
	if err != nil {
		return storage.BodyChunk{}, "body_compression_failed"
	}
	encodedLength := len(encoded)
	aad, err := security.AAD(session.auditID, "body_chunk_v2", stageName, strconv.FormatInt(sequence, 10), compression)
	if err != nil {
		clear(encoded)
		return storage.BodyChunk{}, "body_encryption_failed"
	}
	encrypted, err := session.cipher.Encrypt(aad, encoded)
	clear(encoded)
	if err != nil {
		return storage.BodyChunk{}, "body_encryption_failed"
	}
	return storage.BodyChunk{
		AuditID:         session.auditID,
		Stage:           stageName,
		Seq:             sequence,
		Offset:          offset,
		PlaintextLength: len(plaintext),
		EncodedLength:   encodedLength,
		ObservedAtNS:    observedAtNS,
		Compression:     compression,
		DataEnc:         encrypted,
	}, ""
}
