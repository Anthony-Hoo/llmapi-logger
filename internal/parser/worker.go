package parser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/conversation"
	"llmapi-logger/internal/insights"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

const defaultScanInterval = 30 * time.Second

type workerQueueItem struct {
	job          FinalizeJob
	analyzed     bool
	analysisMeta *storage.AnalysisAuditMeta
	input        Input
	result       Result
	savedStatus  string
}

type parallelTask struct {
	job           FinalizeJob
	audit         storage.ParserAudit
	jobCtx        context.Context
	cancel        context.CancelFunc
	done          chan struct{}
	analyzed      bool
	analysisMeta  *storage.AnalysisAuditMeta
	input         Input
	result        Result
	prepared      *auditmodel.PreparedTurn
	storageResult storage.ParsedResult
	savedStatus   string
	panicked      bool
}

var closedDoneChan = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

func defaultWorkerConcurrency() int {
	n := runtime.GOMAXPROCS(0) / 2
	if n < 2 {
		n = 2
	}
	if n > 8 {
		n = 8
	}
	return n
}

// Worker owns one bounded queue and an ordered-commit parallel parser pool.
// Queue saturation is intentionally non-blocking; pending rows are picked up
// by later scans.
//
// The queue is one FIFO for both inputs: audits Notify enqueues (at most
// QueueCapacity waiting) and jobs Submit enqueues (at most
// FinalizeQueueCapacity waiting). CPU-intensive parsing, normalization,
// canonicalization, compression, and encryption run across multiple CPU cores,
// while claims, SaveParsedAudit commits, and insights/backfill updates run in
// exact hand-over order on the coordinator goroutine. Enqueueing happens under
// mu, as Close's drain does, so every job's plaintext is released exactly once.
type Worker struct {
	store   Store
	cipher  security.Cipher
	parsers map[string]Parser
	logger  *slog.Logger
	queue   chan workerQueueItem
	// Only the coordinator goroutine accesses this bounded recovery backlog.
	// A failed release must be retried before the same audit can be claimed.
	pendingReleases map[string]struct{}

	scanInterval time.Duration
	jobDeadline  time.Duration
	concurrency  int
	inFlight            atomic.Int64
	lastTurnCreatedAtNS atomic.Int64
	now                 func() time.Time

	// Guarded by mu; read once per audit by the parser goroutine.
	headerAllowlist []string
	analyzer        AuditAnalyzer
	reconstructor   Reconstructor
	idleTasks       []IdleTask
	projectAnalyzer ProjectAnalyzer

	// Only the parser goroutine accesses the insights backfill state
	// (backfill.go): the watermark, the open pass's cursor and number, the
	// audits skipped for good, the audits to retry and the retries the open
	// pass still has to try first.
	backfillMark       watermark
	backfillCursor     *storage.AnalysisBackfillCursor
	backfillPass       uint64
	backfillSkipped    map[string]*keyset
	backfillRetry      map[string]*backfillRetry
	backfillRetryQueue []string
	backfillNextScan   time.Time
	// backfillProgress is readable from any goroutine.
	backfillProgress backfillProgress
	// Project identity backfill state, parser goroutine only (project.go).
	projectMark       watermark
	projectCursor     *storage.ProjectBackfillCursor
	projectPass       uint64
	projectSkipped    map[string]*keyset
	projectRetry      map[string]*backfillRetry
	projectRetryQueue []string
	projectNextScan   time.Time

	mu      sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wait    sync.WaitGroup

	// Thread-safe explicit requeue sets (guarded by mu) drained by the parser
	// coordinator goroutine at the start of backfill/projectBackfill. Prevents
	// audits whose inline handoff was dropped (memory budget or queue full) or
	// whose async batch persistence failed from being stranded behind covered
	// watermarks.
	requeueAnalysis         map[string]struct{}
	requeueAnalysisOverflow bool
	requeueProject          map[string]struct{}
	requeueProjectOverflow  bool
}

// NewWorker validates and indexes the configured protocol parsers.
func NewWorker(store Store, cipher security.Cipher, parsers []Parser, logger *slog.Logger) (*Worker, error) {
	if store == nil {
		return nil, errors.New("parser: nil store")
	}
	if cipher == nil {
		return nil, errors.New("parser: nil cipher")
	}
	if logger == nil {
		logger = slog.Default()
	}
	indexed := make(map[string]Parser, len(parsers))
	for _, implementation := range parsers {
		if implementation == nil || strings.TrimSpace(implementation.Name()) == "" || strings.TrimSpace(implementation.Version()) == "" {
			return nil, errors.New("parser: invalid parser registration")
		}
		if _, exists := indexed[implementation.Name()]; exists {
			return nil, fmt.Errorf("parser: duplicate parser %q", implementation.Name())
		}
		indexed[implementation.Name()] = implementation
	}
	return &Worker{
		store:           store,
		cipher:          cipher,
		parsers:         indexed,
		logger:          logger,
		queue:           make(chan workerQueueItem, FinalizeQueueCapacity),
		pendingReleases: make(map[string]struct{}),
		scanInterval:    defaultScanInterval,
		jobDeadline:     defaultJobDeadline,
		concurrency:     defaultWorkerConcurrency(),
		now:             time.Now,
	}, nil
}

// SetConcurrency configures the number of parallel CPU worker goroutines for
// parse/normalize/prepare work. Commits remain strictly FIFO-ordered. Values
// <= 1 run synchronously on a single goroutine. Call it before Start.
func (worker *Worker) SetConcurrency(n int) {
	if worker == nil {
		return
	}
	if n < 1 {
		n = 1
	}
	worker.mu.Lock()
	worker.concurrency = n
	worker.mu.Unlock()
}

// SetScanInterval overrides the periodic maintenance tick cadence used for
// pending scans, release retries, backfills, and idle tasks. Non-positive
// values are ignored. Call it before Start.
func (worker *Worker) SetScanInterval(d time.Duration) {
	if worker == nil || d <= 0 {
		return
	}
	worker.mu.Lock()
	worker.scanInterval = d
	worker.mu.Unlock()
}

// SetHeaderAllowlist names the inbound request headers decrypted into
// Input.Headers. Matching is case-insensitive; an empty list, the default,
// loads no headers. Call it before Start.
func (worker *Worker) SetHeaderAllowlist(names []string) {
	if worker == nil {
		return
	}
	seen := make(map[string]struct{}, len(names))
	allowlist := make([]string, 0, len(names))
	for _, name := range names {
		lowered := strings.ToLower(strings.TrimSpace(name))
		if lowered == "" {
			continue
		}
		if _, duplicate := seen[lowered]; duplicate {
			continue
		}
		seen[lowered] = struct{}{}
		allowlist = append(allowlist, lowered)
	}
	worker.mu.Lock()
	worker.headerAllowlist = allowlist
	worker.mu.Unlock()
}

func (worker *Worker) headerNames() []string {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	return worker.headerAllowlist
}

// HeaderAllowlist returns a copy of the configured inbound header allowlist.
func (worker *Worker) HeaderAllowlist() []string {
	if worker == nil {
		return nil
	}
	return append([]string(nil), worker.headerNames()...)
}

// AuditAnalyzer derives insights from one successfully parsed audit. It runs
// on the parser goroutine after the parse result is saved and can never
// change that result.
type AuditAnalyzer interface {
	AnalyzeAudit(context.Context, insights.Input) error
}

// SetAnalyzer installs the optional insights analyzer; nil, the default,
// disables analysis. Call it before Start.
func (worker *Worker) SetAnalyzer(analyzer AuditAnalyzer) {
	if worker == nil {
		return
	}
	worker.mu.Lock()
	worker.analyzer = analyzer
	worker.mu.Unlock()
}

func (worker *Worker) auditAnalyzer() AuditAnalyzer {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	return worker.analyzer
}

// Start resets interrupted processing rows, performs the startup pending scan,
// and starts exactly one worker goroutine.
func (worker *Worker) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("parser: nil context")
	}
	if worker == nil {
		return errors.New("parser: nil worker")
	}

	worker.mu.Lock()
	if worker.closed {
		worker.mu.Unlock()
		return errors.New("parser: worker is closed")
	}
	if worker.started {
		worker.mu.Unlock()
		return errors.New("parser: worker already started")
	}
	if err := worker.store.ResetProcessingParses(ctx); err != nil {
		worker.mu.Unlock()
		return fmt.Errorf("parser: reset interrupted work: %w", err)
	}
	runContext, cancel := context.WithCancel(ctx)
	worker.started = true
	worker.cancel = cancel
	concurrency := worker.concurrency
	if concurrency <= 1 {
		worker.wait.Add(1)
		go worker.run(runContext)
	} else {
		workCh := make(chan *parallelTask, concurrency)
		worker.wait.Add(concurrency + 1)
		for range concurrency {
			go worker.runCPUWorker(runContext, workCh)
		}
		go worker.runParallel(runContext, workCh, concurrency)
	}
	worker.mu.Unlock()

	worker.scan(runContext)
	return nil
}

// Notify tries to enqueue a completed audit without waiting. False means the
// queue is full or the worker has been closed; the DB row remains pending.
func (worker *Worker) Notify(auditID string) bool {
	if worker == nil || strings.TrimSpace(auditID) == "" {
		return false
	}
	return worker.enqueueItem(workerQueueItem{job: FinalizeJob{Audit: storage.ParserAudit{AuditID: auditID}}}, QueueCapacity)
}

// Submit hands a committed audit to the parser pool without waiting
// (design G.1). A job with evidence is parsed from that evidence instead of
// the stored rows; an id-only job is parsed like a notified audit. Submit
// takes the job's plaintext: its Release runs exactly once, when the job is
// refused, after it is processed, or when the worker stops before reaching
// it. False means the queue is full or the worker is closed; the row then
// stays pending for the scan, as after a refused Notify.
func (worker *Worker) Submit(job FinalizeJob) bool {
	if worker == nil || strings.TrimSpace(job.Audit.AuditID) == "" {
		releaseJob(job)
		return false
	}
	if !worker.enqueueItem(workerQueueItem{job: job}, FinalizeQueueCapacity) {
		releaseJob(job)
		return false
	}
	return true
}

// HasAnalyzers reports whether an insights or project-identity analyzer is
// currently installed on the worker.
func (worker *Worker) HasAnalyzers() bool {
	if worker == nil {
		return false
	}
	worker.mu.Lock()
	has := worker.analyzer != nil || worker.projectAnalyzer != nil
	worker.mu.Unlock()
	return has
}

// RequeueAnalysis registers auditID for insights backfill even when the
// backfill watermark has already advanced past its StartedAtNS (for example,
// when an inline handoff was dropped under memory/queue pressure or an
// asynchronous batch save failed). Safe to call from any goroutine.
func (worker *Worker) RequeueAnalysis(auditID string) {
	if worker == nil || strings.TrimSpace(auditID) == "" {
		return
	}
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.analyzer == nil {
		return
	}
	if _, exists := worker.requeueAnalysis[auditID]; exists {
		return
	}
	if len(worker.requeueAnalysis) >= backfillRetryCap {
		worker.requeueAnalysisOverflow = true
		return
	}
	if worker.requeueAnalysis == nil {
		worker.requeueAnalysis = make(map[string]struct{})
	}
	worker.requeueAnalysis[auditID] = struct{}{}
}

// RequeueProjectIdentity registers auditID for project-identity backfill even
// when the project backfill watermark has already advanced past it. Safe to
// call from any goroutine.
func (worker *Worker) RequeueProjectIdentity(auditID string) {
	if worker == nil || strings.TrimSpace(auditID) == "" {
		return
	}
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.projectAnalyzer == nil {
		return
	}
	if _, exists := worker.requeueProject[auditID]; exists {
		return
	}
	if len(worker.requeueProject) >= backfillRetryCap {
		worker.requeueProjectOverflow = true
		return
	}
	if worker.requeueProject == nil {
		worker.requeueProject = make(map[string]struct{})
	}
	worker.requeueProject[auditID] = struct{}{}
}

// StripAnalyzedForQueue drops transient fields from an inline-parsed Input and
// Result that asynchronous insights/project analyzers never read, minimizing
// queued heap retention.
func StripAnalyzedForQueue(_ *Input, result *Result) {
	if result == nil {
		return
	}
	result.ParsedJSON = nil
	if result.Exchange != nil {
		result.Exchange.StreamState = nil
		result.Exchange.ResponseArray = nil
	}
}

// AnalyzedPayloadBytes estimates the heap bytes retained by a queued inline
// analysis job (raw body buffers, allowlisted headers, and decoded JSON DOM
// trees) for charging against audit.memory.global_bytes.
func AnalyzedPayloadBytes(input Input, result Result) int64 {
	total := int64(len(input.Request.Data)) + int64(len(input.Response.Data)) + int64(len(result.ParsedJSON))
	for name, values := range input.Headers {
		total += int64(len(name))
		for _, v := range values {
			total += int64(len(v))
		}
	}
	if result.Exchange != nil {
		if result.Exchange.RequestRoot != nil {
			total += int64(len(input.Request.Data))
		}
		if result.Exchange.ResponseRoot != nil {
			total += int64(len(input.Response.Data))
		}
	}
	return total
}

// SubmitAnalyzed enqueues an already-committed, inline-parsed audit for
// asynchronous insights and project identity analysis, reusing its pre-decoded
// Input and Result (including Result.Exchange). Returns false when the queue
// is full or closed; the insights backfill will pick up the row later.
func (worker *Worker) SubmitAnalyzed(audit storage.ParserAudit, input Input, result Result, savedStatus string) bool {
	return worker.SubmitAnalyzedWithRelease(audit, nil, input, result, savedStatus, nil)
}

// SubmitAnalyzedWithMeta is like SubmitAnalyzed and additionally supplies the
// audit's AnalysisAuditMeta so insights.Runner.AnalyzeAuditWithMeta can skip
// LoadAnalysisAuditMeta.
func (worker *Worker) SubmitAnalyzedWithMeta(audit storage.ParserAudit, meta *storage.AnalysisAuditMeta, input Input, result Result, savedStatus string) bool {
	return worker.SubmitAnalyzedWithRelease(audit, meta, input, result, savedStatus, nil)
}

// SubmitAnalyzedWithRelease enqueues an inline-parsed audit together with a
// release callback (e.g. releasing audit.memory.global_bytes and zeroing
// buffers). The worker guarantees release runs at most once on every exit
// path: immediate refusal, completion, panic, or worker Close.
func (worker *Worker) SubmitAnalyzedWithRelease(audit storage.ParserAudit, meta *storage.AnalysisAuditMeta, input Input, result Result, savedStatus string, release func()) bool {
	var onceRelease func()
	if release != nil {
		onceRelease = sync.OnceFunc(release)
	}
	StripAnalyzedForQueue(&input, &result)
	if worker == nil || strings.TrimSpace(audit.AuditID) == "" || !worker.HasAnalyzers() {
		if onceRelease != nil {
			onceRelease()
		}
		return false
	}
	var ownedMeta *storage.AnalysisAuditMeta
	if meta != nil {
		cp := *meta
		ownedMeta = &cp
	}
	job := FinalizeJob{Audit: audit, Release: onceRelease}
	if !worker.enqueueItem(workerQueueItem{
		job:          job,
		analyzed:     true,
		analysisMeta: ownedMeta,
		input:        input,
		result:       result,
		savedStatus:  savedStatus,
	}, FinalizeQueueCapacity) {
		releaseJob(job)
		return false
	}
	return true
}

// enqueueItem adds an item unless the worker is closed or limit items are
// already waiting.
func (worker *Worker) enqueueItem(item workerQueueItem, limit int) bool {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.closed || len(worker.queue) >= limit {
		return false
	}
	select {
	case worker.queue <- item:
		return true
	default:
		return false
	}
}

func releaseJob(job FinalizeJob) {
	if job.Release != nil {
		job.Release()
	}
}

// QueueLength returns the current in-memory backlog (queued plus in-flight)
// for readiness reporting.
func (worker *Worker) QueueLength() int {
	if worker == nil {
		return 0
	}
	return len(worker.queue) + int(worker.inFlight.Load())
}

// Close stops background scans and waits for the current parse operation. It
// is safe before Start and safe to call more than once.
func (worker *Worker) Close() {
	if worker == nil {
		return
	}
	worker.mu.Lock()
	if worker.closed {
		worker.mu.Unlock()
		return
	}
	worker.closed = true
	cancel := worker.cancel
	worker.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	worker.wait.Wait()
	// No job can be enqueued any more (closed is set); release the plaintext
	// of those the goroutine did not reach. Their rows stay pending.
	for {
		select {
		case item := <-worker.queue:
			releaseJob(item.job)
		default:
			return
		}
	}
}

func (worker *Worker) run(ctx context.Context) {
	defer worker.wait.Done()
	ticker := time.NewTicker(worker.scanInterval)
	defer ticker.Stop()
	runTick := func() {
		worker.retryProcessingReleases(ctx)
		worker.scan(ctx)
		worker.backfill(ctx)
		worker.projectBackfill(ctx)
		worker.runIdleTasks(ctx)
	}
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ticker.C:
			runTick()
		default:
		}
		select {
		case <-ctx.Done():
			return
		case item := <-worker.queue:
			if item.analyzed {
				func() {
					defer releaseJob(item.job)
					worker.analyzeWithMeta(ctx, item.job.Audit, item.analysisMeta, item.input, item.result, item.savedStatus)
				}()
			} else {
				worker.serve(ctx, item.job)
			}
		case <-ticker.C:
			runTick()
		}
	}
}

func (worker *Worker) runCPUWorker(ctx context.Context, workCh <-chan *parallelTask) {
	defer worker.wait.Done()
	for task := range workCh {
		worker.executeParallelTask(ctx, task)
	}
}

func (worker *Worker) runParallel(ctx context.Context, workCh chan<- *parallelTask, concurrency int) {
	defer worker.wait.Done()
	ticker := time.NewTicker(worker.scanInterval)
	defer ticker.Stop()
	var pending []*parallelTask
	defer func() {
		close(workCh)
		for _, task := range pending {
			<-task.done
			if task.cancel != nil {
				task.cancel()
			}
			releaseJob(task.job)
			worker.inFlight.Add(-1)
		}
	}()

	dispatch := func(item workerQueueItem) {
		if item.analyzed {
			task := &parallelTask{
				job:          item.job,
				audit:        item.job.Audit,
				done:         closedDoneChan,
				analyzed:     true,
				analysisMeta: item.analysisMeta,
				input:        item.input,
				result:       item.result,
				savedStatus:  item.savedStatus,
			}
			worker.inFlight.Add(1)
			pending = append(pending, task)
			return
		}
		jobCtx, cancel := context.WithTimeoutCause(ctx, worker.jobDeadline, errJobDeadline)
		audit := item.job.Audit
		if item.job.Evidence == nil {
			if !worker.mayClaim(audit.AuditID) {
				cancel()
				releaseJob(item.job)
				return
			}
			loaded, err := worker.store.LoadParserAudit(jobCtx, audit.AuditID)
			if err != nil {
				worker.logger.Warn("parser audit load failed", "audit_id", audit.AuditID, "error_code", "audit_load_failed")
				cancel()
				releaseJob(item.job)
				return
			}
			audit = loaded
		} else if !worker.mayClaim(audit.AuditID) {
			cancel()
			releaseJob(item.job)
			return
		}
		if !worker.claim(ctx, jobCtx, audit.AuditID) {
			cancel()
			releaseJob(item.job)
			return
		}
		task := &parallelTask{
			job:    item.job,
			audit:  audit,
			jobCtx: jobCtx,
			cancel: cancel,
			done:   make(chan struct{}),
		}
		worker.inFlight.Add(1)
		pending = append(pending, task)
		workCh <- task
	}

	commitHead := func() {
		head := pending[0]
		pending[0] = nil
		pending = pending[1:]
		worker.commitParallelTask(ctx, head)
	}

	runTick := func() {
		worker.retryProcessingReleases(ctx)
		worker.scan(ctx)
		worker.backfill(ctx)
		worker.projectBackfill(ctx)
		worker.runIdleTasks(ctx)
	}

	for {
		if ctx.Err() != nil {
			return
		}
		// Service any due maintenance tick even under continuous queue load so
		// retryProcessingReleases, scans, backfills, and idle tasks are never
		// starved while parallel tasks remain pending.
		select {
		case <-ticker.C:
			runTick()
		default:
		}
		if len(pending) == 0 {
			select {
			case <-ctx.Done():
				return
			case item := <-worker.queue:
				dispatch(item)
			case <-ticker.C:
				runTick()
			}
			continue
		}
		if len(pending) < concurrency {
			select {
			case <-ctx.Done():
				return
			case <-pending[0].done:
				commitHead()
			case item := <-worker.queue:
				dispatch(item)
			case <-ticker.C:
				runTick()
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-pending[0].done:
			commitHead()
		case <-ticker.C:
			runTick()
		}
	}
}

func (worker *Worker) executeParallelTask(ctx context.Context, task *parallelTask) {
	defer close(task.done)
	if ctx.Err() != nil {
		return
	}
	var input Input
	var evidenceErr error
	if task.job.Evidence != nil {
		input, evidenceErr = worker.inputFromEvidence(task.audit, task.job.Evidence)
	} else {
		input, evidenceErr = worker.loadInput(task.jobCtx, task.audit)
	}
	implementation := worker.parsers[task.audit.ParserName]
	result := Result{}
	if implementation == nil {
		result.Status = StatusSkipped
		result.ErrorCode = "parser_not_registered"
	} else if !input.Request.Present && !input.Response.Present && evidenceErr == nil {
		result.Status = StatusSkipped
		result.ErrorCode = "no_body"
	} else {
		result = parseSafely(task.jobCtx, implementation, input)
	}
	prepared, panicked := worker.prepareSafely(task.jobCtx, task.audit, implementation, input, evidenceErr, &result)
	task.input = input
	task.result = result
	task.prepared = prepared
	task.panicked = panicked
	if panicked || ctx.Err() != nil || jobExpired(task.jobCtx) {
		return
	}
	task.storageResult, task.savedStatus = buildStorageParsedResult(worker.cipher, worker.logger, worker.now, task.audit, implementation, result, prepared)
}

func (worker *Worker) commitParallelTask(ctx context.Context, task *parallelTask) {
	defer func() {
		if task.cancel != nil {
			task.cancel()
		}
		releaseJob(task.job)
		worker.inFlight.Add(-1)
	}()
	if task.analyzed {
		if ctx.Err() == nil {
			worker.analyzeWithMeta(ctx, task.audit, task.analysisMeta, task.input, task.result, task.savedStatus)
		}
		return
	}
	if task.panicked {
		worker.logger.Warn("parser normalization failed", "audit_id", task.audit.AuditID, "error_code", "normalize_panic")
		worker.releaseProcessing(ctx, task.audit.AuditID)
		return
	}
	if ctx.Err() != nil {
		return
	}
	if jobExpired(task.jobCtx) {
		worker.logger.Warn("parser job deadline exceeded", "audit_id", task.audit.AuditID, "error_code", "parse_deadline_exceeded")
		worker.releaseProcessing(ctx, task.audit.AuditID)
		return
	}
	if task.prepared != nil {
		task.prepared.CreatedAtNS = worker.nextTurnCreatedAtNS()
	}
	err := worker.store.SaveParsedAudit(task.jobCtx, storage.ParsedAudit{Result: task.storageResult, Turn: task.prepared})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			if ctx.Err() != nil {
				return
			}
			if jobExpired(task.jobCtx) {
				worker.logger.Warn("parser job deadline exceeded", "audit_id", task.audit.AuditID, "error_code", "parse_deadline_exceeded")
				worker.releaseProcessing(ctx, task.audit.AuditID)
			}
			worker.backfillUnsure(task.audit.AuditID)
			return
		}
		worker.logger.Warn("parser result save failed", "audit_id", task.audit.AuditID, "error_code", "parsed_result_save_failed", "storage_error", storage.ErrorClass(err))
		worker.releaseProcessing(ctx, task.audit.AuditID)
		worker.backfillUnsure(task.audit.AuditID)
		return
	}
	worker.analyze(ctx, task.audit, task.input, task.result, task.savedStatus)
}

func (worker *Worker) scan(ctx context.Context) {
	ids, err := worker.store.ListPendingParseIDs(ctx, QueueCapacity)
	if err != nil {
		worker.logger.Warn("parser pending scan failed", "error_code", "pending_scan_failed")
		return
	}
	for _, auditID := range ids {
		if !worker.Notify(auditID) {
			return
		}
	}
}

// defaultJobDeadline bounds one parse, from the claim to the save (design
// G.2). It cannot interrupt a parser that computes without looking at its
// context; it bounds every wait on the store and is checked before the save.
const defaultJobDeadline = 2 * time.Minute

// errJobDeadline is the cause of a job context whose deadline passed, which
// tells it apart from the worker stopping.
var errJobDeadline = errors.New("parser: job deadline exceeded")

// serve processes one queued job and then releases its plaintext.
func (worker *Worker) serve(ctx context.Context, job FinalizeJob) {
	defer releaseJob(job)
	jobCtx, cancel := context.WithTimeoutCause(ctx, worker.jobDeadline, errJobDeadline)
	defer cancel()
	if job.Evidence == nil {
		worker.processWithin(ctx, jobCtx, job.Audit.AuditID)
		return
	}
	worker.finalize(ctx, jobCtx, job.Audit, job.Evidence)
}

// process parses an audit from its stored evidence, without a deadline.
func (worker *Worker) process(ctx context.Context, auditID string) {
	worker.processWithin(ctx, ctx, auditID)
}

// processWithin parses an audit from its stored evidence. ctx is the
// worker's; jobCtx is ctx with the job's deadline, which bounds everything up
// to the save.
func (worker *Worker) processWithin(ctx, jobCtx context.Context, auditID string) {
	if !worker.mayClaim(auditID) {
		return
	}
	audit, err := worker.store.LoadParserAudit(jobCtx, auditID)
	if err != nil {
		worker.logger.Warn("parser audit load failed", "audit_id", auditID, "error_code", "audit_load_failed")
		return
	}
	if !worker.claim(ctx, jobCtx, auditID) {
		return
	}
	input, evidenceErr := worker.loadInput(jobCtx, audit)
	worker.parseClaimed(ctx, jobCtx, audit, input, evidenceErr)
}

// mayClaim reports whether the worker may claim the audit now.
func (worker *Worker) mayClaim(auditID string) bool {
	// Pending rows remain discoverable after storage recovers. Do not claim
	// more work than this worker can remember to release safely.
	_, waiting := worker.pendingReleases[auditID]
	return !waiting && len(worker.pendingReleases) < QueueCapacity
}

func (worker *Worker) claim(ctx, jobCtx context.Context, auditID string) bool {
	claimed, err := worker.store.ClaimPendingParse(jobCtx, auditID)
	if err != nil {
		worker.logger.Warn("parser claim failed", "audit_id", auditID, "error_code", "parse_claim_failed")
		if ctx.Err() == nil && jobExpired(jobCtx) {
			// The claim may still commit after the wait ended; the release
			// is queued behind it, and is a no-op when it did not.
			worker.releaseProcessing(ctx, auditID)
		}
		return false
	}
	return claimed
}

func jobExpired(jobCtx context.Context) bool {
	return errors.Is(context.Cause(jobCtx), errJobDeadline)
}

// parseClaimed parses, normalizes, prepares, saves and analyzes a claimed
// audit; every path into the parser ends here. ctx is the worker's: the
// analysis after the save runs under it, as before. jobCtx carries the job's
// deadline. After the claim it either saves and reaches analyze, or releases
// the claim (a panic in normalization or preparation, the deadline, a failed
// save), or leaves it processing for startup recovery when the worker stops.
func (worker *Worker) parseClaimed(ctx, jobCtx context.Context, audit storage.ParserAudit, input Input, evidenceErr error) {
	implementation := worker.parsers[audit.ParserName]
	result := Result{}
	if implementation == nil {
		result.Status = StatusSkipped
		result.ErrorCode = "parser_not_registered"
	} else if !input.Request.Present && !input.Response.Present && evidenceErr == nil {
		result.Status = StatusSkipped
		result.ErrorCode = "no_body"
	} else {
		result = parseSafely(jobCtx, implementation, input)
	}
	prepared, panicked := worker.prepareSafely(jobCtx, audit, implementation, input, evidenceErr, &result)
	if panicked {
		// Nothing was saved. The release counts as a failed attempt, so an
		// audit that panics every time ends as parsed_result_save_failed.
		worker.logger.Warn("parser normalization failed", "audit_id", audit.AuditID, "error_code", "normalize_panic")
		worker.releaseProcessing(ctx, audit.AuditID)
		return
	}
	if ctx.Err() == nil && jobExpired(jobCtx) {
		worker.logger.Warn("parser job deadline exceeded", "audit_id", audit.AuditID, "error_code", "parse_deadline_exceeded")
		worker.releaseProcessing(ctx, audit.AuditID)
		return
	}
	savedStatus, err := worker.persistResult(jobCtx, audit, implementation, result, prepared)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			if ctx.Err() != nil {
				// The worker is stopping. A canceled save may not have been
				// attempted, or may still commit after submitSync stops
				// waiting. Leave processing for startup recovery instead of
				// spending the persistence-failure budget.
				return
			}
			if jobExpired(jobCtx) {
				// The save may still commit after the wait ended; the release
				// is queued behind it and is then a no-op.
				worker.logger.Warn("parser job deadline exceeded", "audit_id", audit.AuditID, "error_code", "parse_deadline_exceeded")
				worker.releaseProcessing(ctx, audit.AuditID)
			}
			worker.backfillUnsure(audit.AuditID)
			return
		}
		worker.logger.Warn("parser result save failed", "audit_id", audit.AuditID, "error_code", "parsed_result_save_failed", "storage_error", storage.ErrorClass(err))
		worker.releaseProcessing(ctx, audit.AuditID)
		// The error may have come back after the save committed; the release
		// is then a no-op and the audit is ok or partial without an analysis.
		worker.backfillUnsure(audit.AuditID)
		return
	}
	worker.analyze(ctx, audit, input, result, savedStatus)
}

// prepareSafely normalizes the result and prepares the turn, reporting a
// panic in either instead of letting it end the process.
func (worker *Worker) prepareSafely(ctx context.Context, audit storage.ParserAudit, implementation Parser, input Input, evidenceErr error, result *Result) (prepared *auditmodel.PreparedTurn, panicked bool) {
	defer func() {
		if recover() != nil {
			prepared, panicked = nil, true
		}
	}()
	worker.normalizeResult(result, input, evidenceErr)
	return worker.prepareTurn(ctx, audit, implementation, input, result), false
}

// analyze runs the optional insights analyzer for a saved ok or partial
// parse with a request body. savedStatus is the status actually committed,
// which persistResult may have downgraded. Failures and panics are logged
// with a stable code and dropped: the parse status is already committed, and
// the insights backfill recomputes missing rows later instead of retrying
// here. Every saved ok or partial audit left without an analysis, unless the
// worker is stopping, is reported to backfillLater: the backfill's watermark
// may already cover it.
func (worker *Worker) analyze(ctx context.Context, audit storage.ParserAudit, input Input, result Result, savedStatus string) {
	worker.analyzeWithMeta(ctx, audit, nil, input, result, savedStatus)
}

func (worker *Worker) analyzeWithMeta(ctx context.Context, audit storage.ParserAudit, meta *storage.AnalysisAuditMeta, input Input, result Result, savedStatus string) {
	analyzer := worker.auditAnalyzer()
	if analyzer == nil || (savedStatus != StatusOK && savedStatus != StatusPartial) {
		return
	}
	if !input.Request.Present || len(input.Request.Data) == 0 {
		worker.backfillLater(audit.AuditID, input, nil)
		return
	}
	// The optional project identity hook is independent of the insights
	// result; it runs first so an analysis failure cannot skip it.
	worker.analyzeProject(ctx, audit, input, result)
	err := runAnalyzerWithMeta(ctx, analyzer, meta, audit, input, result)
	if err == nil || ctx.Err() != nil {
		return
	}
	worker.backfillLater(audit.AuditID, input, err)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	if errors.Is(err, errAnalyzerPanic) {
		worker.logger.Warn("insights analysis failed", "audit_id", audit.AuditID, "error_code", "analysis_panic")
		return
	}
	worker.logger.Warn("insights analysis failed", "audit_id", audit.AuditID, "error_code", insights.ErrorCode(err), "storage_error", storage.ErrorClass(err))
}

var errAnalyzerPanic = errors.New("parser: analyzer panic")

// runAnalyzer invokes the analyzer hook shared by live parsing and the
// insights backfill, converting a panic into errAnalyzerPanic.
func runAnalyzer(ctx context.Context, analyzer AuditAnalyzer, audit storage.ParserAudit, input Input, result Result) error {
	return runAnalyzerWithMeta(ctx, analyzer, nil, audit, input, result)
}

func runAnalyzerWithMeta(ctx context.Context, analyzer AuditAnalyzer, meta *storage.AnalysisAuditMeta, audit storage.ParserAudit, input Input, result Result) (err error) {
	defer func() {
		if recover() != nil {
			err = errAnalyzerPanic
		}
	}()
	endpoint := audit.ParserName
	if _, suffix, found := strings.Cut(endpoint, "."); found {
		endpoint = suffix
	}
	var reqRoot, respRoot map[string]any
	skipResponseReparse := false
	if result.Exchange != nil {
		reqRoot = result.Exchange.RequestRoot
		respRoot = result.Exchange.ResponseRoot
		if result.Exchange.ResponseParsed && respRoot != nil {
			skipResponseReparse = true
		}
	}
	in := insights.Input{
		AuditID:             audit.AuditID,
		Protocol:            audit.Protocol,
		Endpoint:            endpoint,
		Request:             input.Request.Data,
		RequestComplete:     input.Request.Complete,
		Response:            input.Response.Data,
		ResponseComplete:    input.Response.Complete,
		ResponseIsStream:    result.ObservedStream != nil && *result.ObservedStream,
		StopReason:          result.StopReason,
		Headers:             input.Headers,
		RequestModel:        result.RequestModel,
		ResponseModel:       result.ResponseModel,
		Usage:               result.Normalized,
		Conversation:        result.Conversation,
		RequestRoot:         reqRoot,
		ResponseRoot:        respRoot,
		SkipResponseReparse: skipResponseReparse,
	}
	// OpenAI session linking uses turns.conversation_id when present; if the
	// caller supplied meta without ConversationID on an OpenAI audit, fall
	// back to AnalyzeAudit so LoadAnalysisAuditMeta can supply it.
	if meta != nil && (!strings.EqualFold(audit.Protocol, "openai") || (meta.ConversationID != nil && *meta.ConversationID != "")) {
		if withMeta, ok := analyzer.(interface {
			AnalyzeAuditWithMeta(context.Context, storage.AnalysisAuditMeta, insights.Input) error
		}); ok {
			return withMeta.AnalyzeAuditWithMeta(ctx, *meta, in)
		}
	}
	return analyzer.AnalyzeAudit(ctx, in)
}

func (worker *Worker) releaseProcessing(ctx context.Context, auditID string) bool {
	releaseContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := worker.store.ReleaseProcessingParse(releaseContext, auditID); err != nil {
		worker.pendingReleases[auditID] = struct{}{}
		worker.logger.Warn("parser retry release failed", "audit_id", auditID, "error_code", "parse_release_failed", "storage_error", storage.ErrorClass(err))
		return false
	}
	delete(worker.pendingReleases, auditID)
	return true
}

func (worker *Worker) retryProcessingReleases(ctx context.Context) {
	for auditID := range worker.pendingReleases {
		if ctx.Err() != nil || !worker.releaseProcessing(ctx, auditID) {
			// A storage outage should not cause a tight retry loop or spend
			// five seconds on every outstanding audit during this scan.
			return
		}
	}
}

// prepareTurn prepares the turn of a parsed audit. A full turn, carrying the
// request and the response, needs an ok parse of complete bodies. When that
// cannot be had because of the response alone, a request-only turn is
// prepared instead (prepareRequestOnlyTurn): its response layout is none, and
// the response raw stays as the only evidence of the response.
func (worker *Worker) prepareTurn(ctx context.Context, audit storage.ParserAudit, implementation Parser, input Input, result *Result) *auditmodel.PreparedTurn {
	metaLookup, fallbackLookup := worker.objectLookups(ctx)
	useLegacyGZIP := !worker.storeSupportsZSTD()
	return prepareTurnWith(ctx, audit, implementation, input, result, worker.cipher, metaLookup, fallbackLookup, useLegacyGZIP, worker.now)
}

func (worker *Worker) storeSupportsZSTD() bool {
	if _, ok := worker.store.(ObjectMetaStore); ok {
		return true
	}
	if capStore, ok := worker.store.(interface{ SupportsZSTD() bool }); ok {
		return capStore.SupportsZSTD()
	}
	return false
}

func (worker *Worker) objectLookups(ctx context.Context) (auditmodel.ObjectMetaLookup, auditmodel.ObjectLookup) {
	var metaLookup auditmodel.ObjectMetaLookup
	if metaStore, ok := worker.store.(ObjectMetaStore); ok {
		metaLookup = func(contentHashes, binaryHashes [][]byte) (map[string]auditmodel.StoredContentMeta, map[string]auditmodel.StoredBinaryMeta, error) {
			return metaStore.LookupAuditObjectMeta(ctx, contentHashes, binaryHashes)
		}
	}
	var fallbackLookup auditmodel.ObjectLookup
	if existing, ok := worker.store.(interface {
		LookupAuditObjects(context.Context, [][]byte, [][]byte) ([]auditmodel.StoredContent, []auditmodel.StoredBinary, error)
	}); ok {
		fallbackLookup = func(contentHashes, binaryHashes [][]byte) ([]auditmodel.StoredContent, []auditmodel.StoredBinary, error) {
			return existing.LookupAuditObjects(ctx, contentHashes, binaryHashes)
		}
	}
	return metaLookup, fallbackLookup
}

func prepareTurnWith(
	ctx context.Context,
	audit storage.ParserAudit,
	implementation Parser,
	input Input,
	result *Result,
	cipher security.Cipher,
	metaLookup auditmodel.ObjectMetaLookup,
	fallbackLookup auditmodel.ObjectLookup,
	useLegacyGZIP bool,
	now func() time.Time,
) *auditmodel.PreparedTurn {
	if implementation == nil || result == nil || !input.Request.Complete {
		return nil
	}
	normalizer, ok := implementation.(AuditNormalizer)
	if !ok {
		return nil
	}
	if result.Status != StatusOK || (input.Response.Present && !input.Response.Complete) {
		return prepareRequestOnlyTurnWith(ctx, audit, implementation, normalizer, input, result, cipher, metaLookup, fallbackLookup, useLegacyGZIP, now)
	}
	turn, err := normalizer.NormalizeAudit(ctx, input, *result)
	if errors.Is(err, ErrStreamResidueTooLarge) {
		// The response is complete and was parsed; its stream only carries
		// more than the envelope may hold. The parse stays ok, the response
		// raw stays, and the request can still be released.
		prepared := prepareRequestOnlyTurnWith(ctx, audit, implementation, normalizer, input, result, cipher, metaLookup, fallbackLookup, useLegacyGZIP, now)
		if prepared != nil {
			if result.ErrorCode == "" {
				result.ErrorCode = ErrorCodeResponseNotNormalized
			}
			return prepared
		}
	}
	if err != nil {
		result.Status = StatusPartial
		result.ErrorCode = "normalization_failed"
		result.ParsedJSON = nil
		return nil
	}
	return prepareNormalizedTurnWith(audit, turn, result, cipher, metaLookup, fallbackLookup, useLegacyGZIP, now)
}

func prepareRequestOnlyTurnWith(
	ctx context.Context,
	audit storage.ParserAudit,
	implementation Parser,
	normalizer AuditNormalizer,
	input Input,
	result *Result,
	cipher security.Cipher,
	metaLookup auditmodel.ObjectMetaLookup,
	fallbackLookup auditmodel.ObjectLookup,
	useLegacyGZIP bool,
	now func() time.Time,
) *auditmodel.PreparedTurn {
	if result.Status != StatusOK && result.Status != StatusPartial {
		return nil
	}
	if !input.Request.Present || !input.Request.Complete || input.Request.ErrorCode != "" || !input.Response.Present ||
		input.Response.ErrorCode == "evidence_read_error" || input.Response.ErrorCode == "capture_integrity_error" {
		// No response, so nothing to leave out; or the response could not be
		// read as it was stored, so what the parser saw is not the evidence.
		return nil
	}
	requestOnly := input
	requestOnly.Response = BodySource{}
	requestOnly.StatusCode = nil
	if parsed := parseSafely(ctx, implementation, requestOnly); parsed.Status != StatusOK {
		return nil
	}
	turn, err := normalizer.NormalizeAudit(ctx, requestOnly, *result)
	if err != nil || turn.RequestLayout == auditmodel.LayoutNone || turn.ResponseLayout != auditmodel.LayoutNone {
		return nil
	}
	turn.ResponseItems, turn.ResponseEnvelope, turn.ResponseOriginal = nil, nil, nil
	// A failed check must not relabel the parse: the audit then stays as it
	// was before request-only turns existed.
	probe := *result
	return prepareNormalizedTurnWith(audit, turn, &probe, cipher, metaLookup, fallbackLookup, useLegacyGZIP, now)
}

// ErrorCodeResponseNotNormalized is the parse error code of an ok parse whose
// complete response the normalizer declined (ErrStreamResidueTooLarge): the
// audit has a request-only turn and keeps its response raw.
const ErrorCodeResponseNotNormalized = "response_not_normalized"

// responseMessages returns the response-phase messages of a parsed
// conversation, which a request-only turn does not rebuild.
func responseMessages(value *conversation.Conversation) []conversation.Message {
	messages := make([]conversation.Message, 0)
	for _, message := range value.Messages {
		if message.Phase == conversation.PhaseResponse {
			messages = append(messages, message)
		}
	}
	return messages
}

// prepareNormalizedTurnWith fills the audit fields of a normalized turn and
// prepares it with the reconstruction check. A failed check marks the parse
// partial with reconstruction_failed.
func prepareNormalizedTurnWith(
	audit storage.ParserAudit,
	turn auditmodel.Turn,
	result *Result,
	cipher security.Cipher,
	metaLookup auditmodel.ObjectMetaLookup,
	fallbackLookup auditmodel.ObjectLookup,
	useLegacyGZIP bool,
	now func() time.Time,
) *auditmodel.PreparedTurn {
	turn.AuditID = audit.AuditID
	turn.Protocol = audit.Protocol
	turn.ParserName = audit.ParserName
	turn.ResponseID = result.ResponseID
	turn.CreatedAtNS = now().UnixNano()
	turn.UseLegacyGZIP = useLegacyGZIP
	prepared, err := auditmodel.PrepareWithMetaLookup(turn, cipher, metaLookup, fallbackLookup)
	if err != nil {
		result.Status = StatusPartial
		result.ErrorCode = "reconstruction_failed"
		result.ParsedJSON = nil
		return nil
	}
	return &prepared
}

func parseSafely(ctx context.Context, implementation Parser, input Input) (result Result) {
	defer func() {
		if recover() != nil {
			result = Result{Status: StatusError, ErrorCode: "parser_panic"}
		}
	}()
	return implementation.Parse(ctx, input)
}

func (worker *Worker) normalizeResult(result *Result, input Input, evidenceErr error) {
	normalizeResultFields(result, input, evidenceErr)
}

func normalizeResultFields(result *Result, input Input, evidenceErr error) {
	if result.Status == "" {
		if result.IsUsable() {
			result.Status = StatusOK
		} else {
			result.Status = StatusError
			result.ErrorCode = "empty_parser_result"
		}
	} else if result.Status != StatusOK && result.Status != StatusPartial && result.Status != StatusError && result.Status != StatusSkipped {
		result.Status = StatusError
		result.ErrorCode = "invalid_parser_status"
	}

	evidenceCode := selectEvidenceCode(input.Request.ErrorCode, input.Response.ErrorCode)
	evidenceProblem := evidenceErr != nil || (!input.Request.Complete && input.Request.Present) || (!input.Response.Complete && input.Response.Present)
	if evidenceProblem && !(result.Status == StatusSkipped && result.ErrorCode == "parser_not_registered") {
		if onlyUnsupportedEncoding(input) {
			result.Status = StatusSkipped
		} else if result.Status == StatusOK {
			if result.IsUsable() {
				result.Status = StatusPartial
			} else {
				result.Status = StatusError
			}
		}
		if !preserveParserFailure(result.ErrorCode) {
			result.ErrorCode = firstNonEmpty(evidenceCode, "evidence_error")
		}
	}
	if result.Status == StatusError && result.ErrorCode == "" {
		result.ErrorCode = "parse_error"
	}
	if len(result.ParsedJSON) == 0 {
		result.ParsedJSON, _ = json.Marshal(compactResultJSON(*result))
	}
}

// persistResult saves the parse and returns the status it actually stored,
// which encryption failures downgrade to error.
func (worker *Worker) persistResult(ctx context.Context, audit storage.ParserAudit, implementation Parser, result Result, prepared *auditmodel.PreparedTurn) (string, error) {
	if prepared != nil {
		prepared.CreatedAtNS = worker.nextTurnCreatedAtNS()
	}
	storageResult, status := buildStorageParsedResult(worker.cipher, worker.logger, worker.now, audit, implementation, result, prepared)
	return status, worker.store.SaveParsedAudit(ctx, storage.ParsedAudit{Result: storageResult, Turn: prepared})
}

// nextTurnCreatedAtNS returns a strictly increasing timestamp for committed
// turns so parallel CPU workers or coarse OS clocks never invert or tie
// turns.created_at_ns, which parent-turn linking compares with strict <.
func (worker *Worker) nextTurnCreatedAtNS() int64 {
	candidate := worker.now().UnixNano()
	if candidate <= 0 {
		candidate = 1
	}
	for {
		prev := worker.lastTurnCreatedAtNS.Load()
		next := candidate
		if next <= prev {
			next = prev + 1
		}
		if worker.lastTurnCreatedAtNS.CompareAndSwap(prev, next) {
			return next
		}
	}
}

func buildStorageParsedResult(
	cipher security.Cipher,
	logger *slog.Logger,
	now func() time.Time,
	audit storage.ParserAudit,
	implementation Parser,
	result Result,
	prepared *auditmodel.PreparedTurn,
) (storage.ParsedResult, string) {
	parserVersion := "1"
	if implementation != nil {
		parserVersion = implementation.Version()
	}
	plaintext, generatedPlaintext := parsedResultPlaintext(result, prepared)
	var encrypted []byte
	if len(plaintext) > 0 {
		// Large results, chiefly the fallback conversation, are compressed
		// inside the encrypted payload; see auditmodel.SealParsedResult.
		var err error
		encrypted, err = auditmodel.SealParsedResult(cipher, audit.AuditID, audit.ParserName, plaintext)
		if errors.Is(err, auditmodel.ErrParsedResultAAD) {
			if logger != nil {
				logger.Warn("parser result AAD failed", "audit_id", audit.AuditID, "error_code", "parsed_json_aad_failed")
			}
			result.Status = StatusError
			result.ErrorCode = "parsed_json_aad_failed"
		} else if err != nil {
			if logger != nil {
				logger.Warn("parser result encryption failed", "audit_id", audit.AuditID, "error_code", "parsed_json_encryption_failed")
			}
			result.Status = StatusError
			result.ErrorCode = "parsed_json_encryption_failed"
		}
		if generatedPlaintext {
			clear(plaintext)
		}
	}
	storageResult := storage.ParsedResult{
		AuditID:            audit.AuditID,
		ParserName:         audit.ParserName,
		ParserVersion:      parserVersion,
		Status:             result.Status,
		RequestModel:       optionalString(result.RequestModel),
		ResponseModel:      optionalString(result.ResponseModel),
		RequestedStream:    cloneBool(result.RequestedStream),
		ObservedStream:     cloneBool(result.ObservedStream),
		ResponseID:         optionalString(result.ResponseID),
		UsageInput:         cloneInt64(result.Usage.Input),
		UsageOutput:        cloneInt64(result.Usage.Output),
		UsageTotal:         cloneInt64(result.Usage.Total),
		ErrorType:          optionalString(result.ErrorType),
		ErrorCode:          optionalString(result.ErrorCode),
		UpstreamErrorClass: optionalString(result.UpstreamErrorClass),
		MessageCount:       cloneInt(result.MessageCount),
		ToolCallCount:      cloneInt(result.ToolCallCount),
		HasToolCall:        cloneBool(result.HasToolCall),
		ParsedJSONEnc:      encrypted,
		ParsedAtNS:         now().UnixNano(),
	}
	return storageResult, result.Status
}

// PartialResponseMessagesKey is the parsed_json_enc key under which an audit
// with a request-only turn keeps the response-phase messages of its parsed
// conversation. The turn rebuilds only the request messages; readers append
// these after them (doc/features/18 section 6).
const PartialResponseMessagesKey = "partial_response_messages"

// parsedResultPlaintext is the plaintext of parsed_json_enc. Without a turn
// it holds the whole parsed conversation as the fallback copy. With a verified
// turn that owns the full conversation (or a request-only turn with no
// response-phase messages), all summary fields live in typed columns and the
// conversation is rebuilt from the turn graph, so parsedResultPlaintext returns
// nil and parsed_json_enc stays NULL. Only a request-only turn whose response
// produced response-phase messages keeps them under PartialResponseMessagesKey.
func parsedResultPlaintext(result Result, prepared *auditmodel.PreparedTurn) ([]byte, bool) {
	if prepared != nil {
		if prepared.ResponseLayout != auditmodel.LayoutNone {
			return nil, false
		}
		if result.Conversation == nil {
			return nil, false
		}
		messages := responseMessages(result.Conversation)
		if len(messages) == 0 {
			return nil, false
		}
		plaintext := result.ParsedJSON
		generated := false
		if len(plaintext) == 0 {
			plaintext, _ = json.Marshal(compactResultJSON(result))
			generated = true
		}
		var envelope map[string]any
		if err := json.Unmarshal(plaintext, &envelope); err != nil || envelope == nil {
			envelope = make(map[string]any)
		}
		envelope[PartialResponseMessagesKey] = messages
		encoded, err := json.Marshal(envelope)
		if err != nil {
			return plaintext, generated
		}
		if generated {
			clear(plaintext)
		}
		return encoded, true
	}
	plaintext := result.ParsedJSON
	generated := false
	if len(plaintext) == 0 {
		plaintext, _ = json.Marshal(compactResultJSON(result))
		generated = true
	}
	if result.Conversation == nil {
		return plaintext, generated
	}
	var envelope map[string]any
	if err := json.Unmarshal(plaintext, &envelope); err != nil || envelope == nil {
		envelope = make(map[string]any)
	}
	envelope["conversation"] = result.Conversation
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return plaintext, generated
	}
	if generated {
		clear(plaintext)
	}
	return encoded, true
}

func onlyUnsupportedEncoding(input Input) bool {
	found := false
	for _, source := range []BodySource{input.Request, input.Response} {
		if !source.Present {
			continue
		}
		if source.ErrorCode != "unsupported_content_encoding" || len(source.Data) != 0 {
			return false
		}
		found = true
	}
	return found
}

func preserveParserFailure(errorCode string) bool {
	switch errorCode {
	case "parser_not_registered", "parser_panic", "empty_parser_result", "invalid_parser_status":
		return true
	default:
		return false
	}
}

func selectEvidenceCode(values ...string) string {
	for _, preferred := range []string{
		"capture_integrity_error",
		"evidence_read_error",
		"body_encryption_failed",
		"add_chunk_failed",
		"body_too_large",
		"gzip_ratio_exceeded",
		"gzip_invalid",
		"unsupported_content_encoding",
		"body_read_error",
		"body_write_error",
		"capture_partial",
	} {
		for _, value := range values {
			if value == preferred {
				return value
			}
		}
	}
	return firstNonEmpty(values...)
}

func compactResultJSON(result Result) map[string]any {
	return map[string]any{
		"status":               result.Status,
		"request_model":        result.RequestModel,
		"response_model":       result.ResponseModel,
		"requested_stream":     result.RequestedStream,
		"observed_stream":      result.ObservedStream,
		"response_id":          result.ResponseID,
		"usage":                result.Usage,
		"error_type":           result.ErrorType,
		"error_code":           result.ErrorCode,
		"upstream_error_class": result.UpstreamErrorClass,
		"message_count":        result.MessageCount,
		"tool_call_count":      result.ToolCallCount,
		"has_tool_call":        result.HasToolCall,
	}
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	cloned := value
	return &cloned
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
