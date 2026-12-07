package parser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/conversation"
	"llmapi-logger/internal/insights"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
	"llmapi-logger/internal/storage/sqlite"
)

func TestWorkerStartupScanDecodesGzipAndEncryptsParsedJSON(t *testing.T) {
	t.Parallel()

	cipher := testCipher(t)
	requestPlaintext := []byte(`{"model":"test","secret":"request-canary"}`)
	requestEncoded := gzipBytes(t, requestPlaintext)
	responsePlaintext := []byte(`{"id":"response-test"}`)
	auditID := "audit-worker"
	parserName := "test.parser"
	store := newFakeStore(auditID, parserName)
	requestStage, requestChunks := encryptedStage(t, cipher, auditID, sqlite.StageRequestReceived, "application/json", "gzip", requestEncoded)
	requestKey := stageKey(auditID, sqlite.StageRequestReceived)
	store.stages[requestKey], store.chunks[requestKey] = requestStage, requestChunks
	responseStage, responseChunks := encryptedStage(t, cipher, auditID, sqlite.StageResponseReceived, "application/json", "", responsePlaintext)
	responseKey := stageKey(auditID, sqlite.StageResponseReceived)
	store.stages[responseKey], store.chunks[responseKey] = responseStage, responseChunks
	implementation := &recordingParser{name: parserName, inputs: make(chan Input, 1)}
	worker, err := NewWorker(store, cipher, []Parser{implementation}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)

	select {
	case input := <-implementation.inputs:
		if !bytes.Equal(input.Request.Data, requestPlaintext) || input.Request.ContentEncoding != "gzip" || !input.Request.Complete {
			t.Fatalf("request evidence = %+v data=%q", input.Request, input.Request.Data)
		}
		if !bytes.Equal(input.Response.Data, responsePlaintext) || !input.Response.Complete {
			t.Fatalf("response evidence = %+v data=%q", input.Response, input.Response.Data)
		}
	case <-time.After(PipelineWait):
		t.Fatal("worker did not parse startup pending audit")
	}

	var saved sqlite.ParsedResult
	select {
	case saved = <-store.saved:
	case <-time.After(PipelineWait):
		t.Fatal("worker did not save parsed result")
	}
	if store.resetCount != 1 || saved.Status != StatusOK || saved.RequestModel == nil || *saved.RequestModel != "worker-model" {
		t.Fatalf("unexpected worker result: reset=%d result=%+v", store.resetCount, saved)
	}
	if bytes.Contains(saved.ParsedJSONEnc, []byte("parsed-canary")) || bytes.Contains(saved.ParsedJSONEnc, []byte("conversation-canary")) {
		t.Fatalf("parsed JSON stored in plaintext: %q", saved.ParsedJSONEnc)
	}
	aad, err := security.AAD(auditID, "parsed_json", parserName)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := cipher.Decrypt(aad, saved.ParsedJSONEnc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(decrypted, []byte("parsed-canary")) || !bytes.Contains(decrypted, []byte("conversation-canary")) {
		t.Fatalf("unexpected decrypted parsed JSON: %s", decrypted)
	}
}

func TestParsedResultPlaintextOmitsConversationWhenTurnGraphOwnsIt(t *testing.T) {
	t.Parallel()
	view := conversation.New()
	view.Append(conversation.Message{
		Role: conversation.RoleUser, Phase: conversation.PhaseRequest,
		Direction: conversation.DirectionClientToUpstream,
		Content:   []conversation.Part{conversation.Text("conversation-canary")},
	})
	result := Result{
		Status: StatusOK, Conversation: view,
		ParsedJSON: []byte(`{"status":"ok","model":"model-example"}`),
	}

	fallback, generated := parsedResultPlaintext(result, nil)
	if !generated || !bytes.Contains(fallback, []byte("conversation-canary")) {
		t.Fatalf("fallback plaintext = %s generated=%v", fallback, generated)
	}
	clear(fallback)
	full := &auditmodel.PreparedTurn{RequestLayout: auditmodel.LayoutOpenAIChatRequest, ResponseLayout: auditmodel.LayoutMarkerEnvelope}
	compacted, generated := parsedResultPlaintext(result, full)
	if generated || compacted != nil {
		t.Fatalf("content-addressed plaintext = %s generated=%v, want nil", compacted, generated)
	}
	// A turn without a response and a conversation without response
	// messages: nothing is left for the turn not to rebuild.
	requestOnly := &auditmodel.PreparedTurn{RequestLayout: auditmodel.LayoutOpenAIChatRequest, ResponseLayout: auditmodel.LayoutNone}
	if plain, _ := parsedResultPlaintext(result, requestOnly); plain != nil {
		t.Fatalf("request-only plaintext without response messages = %s, want nil", plain)
	}
}

// A request-only turn rebuilds the request messages; only the response-phase
// messages of the parsed conversation are kept, under their own key, and the
// conversation key is not written.
func TestParsedResultPlaintextKeepsOnlyResponseMessagesOfARequestOnlyTurn(t *testing.T) {
	t.Parallel()
	view := conversation.New()
	view.Append(conversation.Message{
		Role: conversation.RoleUser, Phase: conversation.PhaseRequest, Direction: conversation.DirectionClientToUpstream,
		Content: []conversation.Part{conversation.Text("request-canary")},
	})
	view.Append(conversation.Message{
		Role: conversation.RoleAssistant, Phase: conversation.PhaseResponse, Direction: conversation.DirectionUpstreamToClient,
		Content: []conversation.Part{conversation.Text("half an answer")},
	})
	result := Result{Status: StatusPartial, Conversation: view, ParsedJSON: []byte(`{"status":"partial"}`)}
	plain, _ := parsedResultPlaintext(result, &auditmodel.PreparedTurn{RequestLayout: auditmodel.LayoutOpenAIChatRequest, ResponseLayout: auditmodel.LayoutNone})
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(plain, &envelope); err != nil {
		t.Fatal(err)
	}
	if _, exists := envelope["conversation"]; exists || bytes.Contains(plain, []byte("request-canary")) {
		t.Fatalf("request-only plaintext stores the conversation: %s", plain)
	}
	var messages []conversation.Message
	if err := json.Unmarshal(envelope[PartialResponseMessagesKey], &messages); err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 || messages[0].Phase != conversation.PhaseResponse || messages[0].Content[0].Text != "half an answer" {
		t.Fatalf("partial response messages = %+v", messages)
	}
	if string(envelope["status"]) != `"partial"` {
		t.Fatalf("the parse summary was lost: %s", plain)
	}
}

func TestPersistResultCompressesFallbackConversationOnly(t *testing.T) {
	t.Parallel()
	if auditmodel.MaxParsedResultBytes < 2*MaxDecodedBodyBytes {
		t.Fatal("the parsed result bound must cover a fallback built from two maximal bodies")
	}
	cipher := testCipher(t)
	auditID, parserName := "audit-persist-fallback", "test.parser"
	store := newFakeStore(auditID, parserName)
	worker, err := NewWorker(store, cipher, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)
	view := conversation.New()
	for index := 0; index < 100; index++ {
		view.Append(conversation.Message{
			Role: conversation.RoleUser, Phase: conversation.PhaseRequest,
			Direction: conversation.DirectionClientToUpstream,
			Content:   []conversation.Part{conversation.Text(fmt.Sprintf("fallback-canary %d %s", index, bytes.Repeat([]byte("context "), 50)))},
		})
	}
	audit := store.audits[auditID]
	aad, err := security.AAD(auditID, "parsed_json", parserName)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		prepared   *auditmodel.PreparedTurn
		compressed bool
		expectNil  bool
	}{
		// No verified turn: the conversation is embedded and worth compressing.
		{name: "fallback", compressed: true},
		// A verified turn owns the conversation; parsed_json_enc is omitted (NULL).
		{name: "summary", prepared: &auditmodel.PreparedTurn{RequestLayout: auditmodel.LayoutOpenAIChatRequest, ResponseLayout: auditmodel.LayoutMarkerEnvelope}, expectNil: true},
	} {
		result := Result{Status: StatusPartial, Conversation: view, ParsedJSON: []byte(`{"status":"partial"}`)}
		if _, err := worker.persistResult(context.Background(), audit, nil, result, test.prepared); err != nil {
			t.Fatal(err)
		}
		saved := <-store.saved
		if test.expectNil {
			if saved.ParsedJSONEnc != nil {
				t.Fatalf("%s: expected nil ParsedJSONEnc for verified turn, got %d bytes", test.name, len(saved.ParsedJSONEnc))
			}
			continue
		}
		payload, err := cipher.Decrypt(aad, saved.ParsedJSONEnc)
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.HasPrefix(payload, []byte{0x1f, 0x8b}); got != test.compressed {
			t.Fatalf("%s: stored compressed = %v, want %v", test.name, got, test.compressed)
		}
		opened, err := auditmodel.OpenParsedResult(cipher, auditID, parserName, saved.ParsedJSONEnc)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(opened, []byte("fallback-canary 99")) != test.compressed {
			t.Fatalf("%s: opened result = %.80s", test.name, opened)
		}
	}
}

func TestWorkerNotifyIsBoundedAndNonBlocking(t *testing.T) {
	t.Parallel()

	worker, err := NewWorker(newFakeStore("audit", "test.parser"), testCipher(t), []Parser{&recordingParser{name: "test.parser"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	for index := 0; index < QueueCapacity; index++ {
		if !worker.Notify(fmt.Sprintf("audit-%d", index)) {
			t.Fatalf("Notify(%d) unexpectedly failed", index)
		}
	}
	if worker.QueueLength() != QueueCapacity {
		t.Fatalf("QueueLength = %d", worker.QueueLength())
	}
	if worker.Notify("overflow") {
		t.Fatal("Notify accepted an item beyond queue capacity")
	}
}

func TestWorkerRecoversParserPanic(t *testing.T) {
	t.Parallel()

	cipher := testCipher(t)
	auditID := "audit-panic"
	store := newFakeStore(auditID, "panic.parser")
	stage, chunks := encryptedStage(t, cipher, auditID, sqlite.StageRequestReceived, "application/json", "", []byte(`{}`))
	key := stageKey(auditID, sqlite.StageRequestReceived)
	store.stages[key], store.chunks[key] = stage, chunks
	worker, err := NewWorker(store, cipher, []Parser{&recordingParser{name: "panic.parser", panic: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer worker.Close()

	select {
	case saved := <-store.saved:
		if saved.Status != StatusError || saved.ErrorCode == nil || *saved.ErrorCode != "parser_panic" {
			t.Fatalf("panic result = %+v", saved)
		}
	case <-time.After(PipelineWait):
		t.Fatal("panic result was not saved")
	}
}

func TestWorkerSaveFailureReleasesAuditForRetry(t *testing.T) {
	t.Parallel()

	cipher := testCipher(t)
	auditID := "audit-retry"
	store := newFakeStore(auditID, "test.parser")
	store.saveFailures = 1
	stage, chunks := encryptedStage(t, cipher, auditID, sqlite.StageRequestReceived, "application/json", "", []byte(`{}`))
	key := stageKey(auditID, sqlite.StageRequestReceived)
	store.stages[key], store.chunks[key] = stage, chunks
	worker, err := NewWorker(store, cipher, []Parser{&recordingParser{name: "test.parser"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer worker.Close()

	deadline := time.Now().Add(PipelineWait)
	for {
		store.mu.Lock()
		audit := store.audits[auditID]
		released := store.releaseCount
		store.mu.Unlock()
		if released == 1 && audit.ParseStatus == sqlite.ParsePending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("failed parse was not released back to pending")
		}
		time.Sleep(time.Millisecond)
	}
	if !worker.Notify(auditID) {
		t.Fatal("released audit could not be re-enqueued")
	}

	select {
	case saved := <-store.saved:
		if saved.Status != StatusOK {
			t.Fatalf("retried result status = %q", saved.Status)
		}
	case <-time.After(PipelineWait):
		t.Fatal("released audit was not retried")
	}
	store.mu.Lock()
	saveAttempts, releaseCount := store.saveAttempts, store.releaseCount
	store.mu.Unlock()
	if saveAttempts != 2 || releaseCount != 1 {
		t.Fatalf("save attempts = %d, releases = %d", saveAttempts, releaseCount)
	}
}

func TestWorkerEvidenceErrorsOverrideProtocolFallbacks(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name       string
		encoding   string
		tamper     bool
		wantStatus string
		wantCode   string
	}{
		{name: "unsupported encoding", encoding: "br", wantStatus: StatusSkipped, wantCode: "unsupported_content_encoding"},
		{name: "ciphertext integrity", tamper: true, wantStatus: StatusError, wantCode: "capture_integrity_error"},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cipher := testCipher(t)
			auditID := "audit-evidence-" + test.name
			store := newFakeStore(auditID, "fallback.parser")
			stage, chunks := encryptedStage(t, cipher, auditID, sqlite.StageRequestReceived, "application/json", test.encoding, []byte(`{"model":"secret"}`))
			if test.tamper {
				chunks[0].DataEnc[len(chunks[0].DataEnc)-1] ^= 0xff
			}
			key := stageKey(auditID, sqlite.StageRequestReceived)
			store.stages[key], store.chunks[key] = stage, chunks
			fallback := Result{Status: StatusError, ErrorCode: "invalid_json"}
			worker, err := NewWorker(store, cipher, []Parser{&recordingParser{name: "fallback.parser", result: &fallback}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := worker.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer worker.Close()

			select {
			case saved := <-store.saved:
				if saved.Status != test.wantStatus || saved.ErrorCode == nil || *saved.ErrorCode != test.wantCode {
					t.Fatalf("saved evidence result = %+v, want status=%s code=%s", saved, test.wantStatus, test.wantCode)
				}
			case <-time.After(PipelineWait):
				t.Fatal("evidence result was not saved")
			}
		})
	}
}

func encryptedRequestHeader(t *testing.T, cipher security.Cipher, auditID, name string, index int, value string) sqlite.HeaderEvidence {
	t.Helper()
	aad, err := security.AAD(auditID, "header", sqlite.StageRequestReceived, sqlite.HeaderKindHeader, name, strconv.Itoa(index))
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := cipher.Encrypt(aad, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return sqlite.HeaderEvidence{
		Stage: sqlite.StageRequestReceived, Kind: sqlite.HeaderKindHeader, Name: name,
		ValueIndex: index, ValueLength: len(value), ValueEnc: encrypted,
	}
}

func TestWorkerDecryptsAllowlistedRequestHeaders(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		allowlist []string
		tamper    bool
		storeErr  error
		wantCalls int
		want      http.Header
	}{
		{
			name: "allowlisted", allowlist: []string{"X-Agent-Id", " x-agent-id ", "X-Agent-Parent-Id", ""}, wantCalls: 1,
			want: http.Header{"X-Agent-Id": {"node-example", "node-second"}, "X-Agent-Parent-Id": {"parent-example"}},
		},
		{name: "empty allowlist loads nothing", wantCalls: 0},
		{name: "tampered value is dropped", allowlist: []string{"x-agent-id"}, tamper: true, wantCalls: 1},
		{name: "store failure is dropped", allowlist: []string{"x-agent-id"}, storeErr: fmt.Errorf("read failure"), wantCalls: 1},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cipher := testCipher(t)
			auditID := "audit-headers"
			store := newFakeStore(auditID, "test.parser")
			stage, chunks := encryptedStage(t, cipher, auditID, sqlite.StageRequestReceived, "application/json", "", []byte(`{}`))
			key := stageKey(auditID, sqlite.StageRequestReceived)
			store.stages[key], store.chunks[key] = stage, chunks
			store.headers = []sqlite.HeaderEvidence{
				encryptedRequestHeader(t, cipher, auditID, "X-Agent-Id", 0, "node-example"),
				encryptedRequestHeader(t, cipher, auditID, "X-Agent-Id", 1, "node-second"),
				encryptedRequestHeader(t, cipher, auditID, "x-agent-parent-id", 0, "parent-example"),
			}
			if test.tamper {
				store.headers[1].ValueEnc[len(store.headers[1].ValueEnc)-1] ^= 0xff
			}
			store.headerErr = test.storeErr
			implementation := &recordingParser{name: "test.parser", inputs: make(chan Input, 1)}
			worker, err := NewWorker(store, cipher, []Parser{implementation}, nil)
			if err != nil {
				t.Fatal(err)
			}
			worker.SetHeaderAllowlist(test.allowlist)
			defer worker.Close()
			worker.process(context.Background(), auditID)

			input := <-implementation.inputs
			if !reflect.DeepEqual(input.Headers, test.want) {
				t.Fatalf("headers = %#v, want %#v", input.Headers, test.want)
			}
			saved := <-store.saved
			// Header problems never downgrade the parse of intact bodies.
			if saved.Status != StatusOK {
				t.Fatalf("parse status = %q code=%v", saved.Status, saved.ErrorCode)
			}
			store.mu.Lock()
			calls := store.headerNames
			store.mu.Unlock()
			if len(calls) != test.wantCalls {
				t.Fatalf("header loads = %d, want %d", len(calls), test.wantCalls)
			}
			if test.wantCalls > 0 && test.name == "allowlisted" && !reflect.DeepEqual(calls[0], []string{"x-agent-id", "x-agent-parent-id"}) {
				t.Fatalf("requested names = %q", calls[0])
			}
		})
	}
}

type recordingParser struct {
	name   string
	inputs chan Input
	panic  bool
	result *Result
}

func (implementation *recordingParser) Name() string { return implementation.name }
func (*recordingParser) Version() string             { return "test-1" }
func (implementation *recordingParser) Parse(_ context.Context, input Input) Result {
	if implementation.panic {
		panic("test panic")
	}
	if implementation.inputs != nil {
		implementation.inputs <- input
	}
	if implementation.result != nil {
		return *implementation.result
	}
	view := conversation.New()
	view.Append(conversation.Message{
		Role: conversation.RoleUser, Phase: conversation.PhaseRequest,
		Direction: conversation.DirectionClientToUpstream,
		Content:   []conversation.Part{conversation.Text("conversation-canary")},
	})
	return Result{
		Status: StatusOK, RequestModel: "worker-model", Conversation: view,
		ParsedJSON: []byte(`{"secret":"parsed-canary"}`),
	}
}

type fakeStore struct {
	mu           sync.Mutex
	audits       map[string]sqlite.ParserAudit
	stages       map[string]sqlite.ParserStage
	chunks       map[string][]sqlite.BodyChunk
	saved        chan sqlite.ParsedResult
	resetCount   int
	saveFailures int
	saveAttempts int
	releaseCount int
	headers      []sqlite.HeaderEvidence
	headerErr    error
	headerNames  [][]string
}

func newFakeStore(auditID, parserName string) *fakeStore {
	return &fakeStore{
		audits: map[string]sqlite.ParserAudit{
			auditID: {
				AuditID: auditID, Protocol: "test", ParserName: parserName, Path: "/test",
				ForwardStatus: sqlite.ForwardCompleted, CaptureStatus: sqlite.CaptureComplete, ParseStatus: sqlite.ParsePending,
			},
		},
		stages: make(map[string]sqlite.ParserStage),
		chunks: make(map[string][]sqlite.BodyChunk),
		saved:  make(chan sqlite.ParsedResult, 4),
	}
}

func (store *fakeStore) ResetProcessingParses(context.Context) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.resetCount++
	for auditID, audit := range store.audits {
		if audit.ParseStatus == sqlite.ParseProcessing {
			audit.ParseStatus = sqlite.ParsePending
			store.audits[auditID] = audit
		}
	}
	return nil
}

func (store *fakeStore) ListPendingParseIDs(context.Context, int) ([]string, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	ids := make([]string, 0)
	for auditID, audit := range store.audits {
		if audit.ParseStatus == sqlite.ParsePending {
			ids = append(ids, auditID)
		}
	}
	return ids, nil
}

func (store *fakeStore) LoadParserAudit(_ context.Context, auditID string) (sqlite.ParserAudit, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	audit, ok := store.audits[auditID]
	if !ok {
		return sqlite.ParserAudit{}, fmt.Errorf("missing audit")
	}
	return audit, nil
}

func (store *fakeStore) ClaimPendingParse(_ context.Context, auditID string) (bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	audit, ok := store.audits[auditID]
	if !ok || audit.ParseStatus != sqlite.ParsePending {
		return false, nil
	}
	audit.ParseStatus = sqlite.ParseProcessing
	store.audits[auditID] = audit
	return true, nil
}

func (store *fakeStore) LoadParserStage(_ context.Context, auditID, stage string) (sqlite.ParserStage, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	value, ok := store.stages[stageKey(auditID, stage)]
	if !ok {
		return sqlite.ParserStage{}, sql.ErrNoRows
	}
	return value, nil
}

func (store *fakeStore) ReadParserChunks(_ context.Context, auditID, stage string, afterSeq int64, limit int) ([]sqlite.BodyChunk, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	all := store.chunks[stageKey(auditID, stage)]
	result := make([]sqlite.BodyChunk, 0, limit)
	for _, chunk := range all {
		if chunk.Seq <= afterSeq {
			continue
		}
		result = append(result, chunk)
		if len(result) == limit {
			break
		}
	}
	return result, nil
}

// LoadParserHeaderSource returns version 1 rows, as the SQLite store does.
func (store *fakeStore) LoadParserHeaderSource(ctx context.Context, auditID string, names []string) (storage.HeaderSource, error) {
	rows, err := store.LoadParserRequestHeaders(ctx, auditID, names)
	if err != nil {
		return storage.HeaderSource{}, err
	}
	return storage.HeaderSource{CaptureVersion: storage.CaptureVersion1, Rows: rows}, nil
}

func (store *fakeStore) LoadParserRequestHeaders(_ context.Context, _ string, names []string) ([]sqlite.HeaderEvidence, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.headerNames = append(store.headerNames, append([]string(nil), names...))
	if store.headerErr != nil {
		return nil, store.headerErr
	}
	result := make([]sqlite.HeaderEvidence, len(store.headers))
	for index, header := range store.headers {
		header.ValueEnc = append([]byte(nil), header.ValueEnc...)
		result[index] = header
	}
	return result, nil
}

func (store *fakeStore) SaveParsedResult(_ context.Context, result sqlite.ParsedResult) error {
	return store.saveParsed(result)
}

func (store *fakeStore) SaveParsedAudit(ctx context.Context, value sqlite.ParsedAudit) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.saveParsed(value.Result)
}

type cancelSaveStore struct {
	*fakeStore
	cancel context.CancelFunc
}

func (store *cancelSaveStore) SaveParsedAudit(ctx context.Context, _ sqlite.ParsedAudit) error {
	store.cancel()
	return ctx.Err()
}

type cancelParser struct {
	*recordingParser
	cancel context.CancelFunc
}

func (implementation *cancelParser) Parse(ctx context.Context, input Input) Result {
	implementation.cancel()
	return implementation.recordingParser.Parse(ctx, input)
}

func TestWorkerCancellationDoesNotConsumeSaveRetryBudget(t *testing.T) {
	t.Parallel()
	for _, duringSave := range []bool{false, true} {
		t.Run(fmt.Sprintf("during save=%v", duringSave), func(t *testing.T) {
			cipher := testCipher(t)
			const id = "cancelled-worker"
			store := newFakeStore(id, "test.parser")
			stage, chunks := encryptedStage(t, cipher, id, sqlite.StageRequestReceived, "application/json", "", []byte(`{}`))
			key := stageKey(id, sqlite.StageRequestReceived)
			store.stages[key], store.chunks[key] = stage, chunks
			for restart := 0; restart < 6; restart++ {
				ctx, cancel := context.WithCancel(context.Background())
				implementation := &recordingParser{name: "test.parser"}
				var persistence Store = store
				var parser Parser = &cancelParser{recordingParser: implementation, cancel: cancel}
				if duringSave {
					persistence = &cancelSaveStore{fakeStore: store, cancel: cancel}
					parser = implementation
				}
				worker, err := NewWorker(persistence, cipher, []Parser{parser}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.ResetProcessingParses(context.Background()); err != nil {
					t.Fatal(err)
				}
				worker.process(ctx, id)
				cancel()
				worker.Close()
				if store.releaseCount != 0 || store.audits[id].ParseStatus != sqlite.ParseProcessing {
					t.Fatalf("restart %d charged cancellation as failure: releases=%d status=%s", restart, store.releaseCount, store.audits[id].ParseStatus)
				}
			}
			if err := store.ResetProcessingParses(context.Background()); err != nil {
				t.Fatal(err)
			}
			worker, err := NewWorker(store, cipher, []Parser{&recordingParser{name: "test.parser"}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer worker.Close()
			worker.process(context.Background(), id)
			if store.audits[id].ParseStatus != sqlite.ParseOK || store.releaseCount != 0 {
				t.Fatal("audit could not complete after repeated shutdowns")
			}
		})
	}
}

func (store *fakeStore) saveParsed(result sqlite.ParsedResult) error {
	store.mu.Lock()
	store.saveAttempts++
	if store.saveFailures > 0 {
		store.saveFailures--
		store.mu.Unlock()
		return fmt.Errorf("temporary save failure")
	}
	audit := store.audits[result.AuditID]
	audit.ParseStatus = result.Status
	store.audits[result.AuditID] = audit
	store.mu.Unlock()
	store.saved <- result
	return nil
}

func (store *fakeStore) ReleaseProcessingParse(_ context.Context, auditID string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.releaseCount++
	audit, ok := store.audits[auditID]
	if ok && audit.ParseStatus == sqlite.ParseProcessing {
		audit.ParseStatus = sqlite.ParsePending
		store.audits[auditID] = audit
	}
	return nil
}

func encryptedStage(t *testing.T, cipher security.Cipher, auditID, stageName, contentType, contentEncoding string, plaintext []byte) (sqlite.ParserStage, []sqlite.BodyChunk) {
	t.Helper()
	stage := sqlite.ParserStage{
		Stage: sqlite.HTTPStage{AuditID: auditID, Stage: stageName, State: sqlite.StageStateComplete, StartedAtNS: 1},
	}
	digest := sha256.Sum256(plaintext)
	stage.Body = &sqlite.BodyStream{
		AuditID: auditID, Stage: stageName, ObservedLength: int64(len(plaintext)), StoredLength: int64(len(plaintext)),
		SHA256: digest[:], HashComplete: true, EOFSeen: true, State: sqlite.StageStateComplete,
	}
	for _, pair := range [][2]string{{"Content-Type", contentType}, {"Content-Encoding", contentEncoding}} {
		if pair[1] == "" {
			continue
		}
		aad, err := security.AAD(auditID, "header", stageName, sqlite.HeaderKindHeader, pair[0], strconv.Itoa(0))
		if err != nil {
			t.Fatal(err)
		}
		encrypted, err := cipher.Encrypt(aad, []byte(pair[1]))
		if err != nil {
			t.Fatal(err)
		}
		stage.Headers = append(stage.Headers, sqlite.HTTPHeader{
			AuditID: auditID, Stage: stageName, Kind: sqlite.HeaderKindHeader, Name: pair[0],
			ValueIndex: 0, ValueLength: len(pair[1]), ValueEnc: encrypted,
		})
	}
	bodyAAD, err := security.AAD(auditID, "body_chunk", stageName, "0")
	if err != nil {
		t.Fatal(err)
	}
	bodyCiphertext, err := cipher.Encrypt(bodyAAD, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	chunks := []sqlite.BodyChunk{{
		AuditID: auditID, Stage: stageName, Seq: 0, Offset: 0, PlaintextLength: len(plaintext), ObservedAtNS: 1, DataEnc: bodyCiphertext,
	}}
	return stage, chunks
}

func stageKey(auditID, stage string) string { return auditID + "\x00" + stage }

func testCipher(t *testing.T) *security.AESGCM {
	t.Helper()
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x42}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

type blockingTestParser struct {
	name    string
	entered chan string
	unblock chan struct{}
}

func (p *blockingTestParser) Name() string    { return p.name }
func (p *blockingTestParser) Version() string { return "1" }
func (p *blockingTestParser) Parse(ctx context.Context, input Input) Result {
	select {
	case p.entered <- input.AuditID:
	default:
	}
	select {
	case <-p.unblock:
	case <-ctx.Done():
	}
	return Result{Status: StatusOK, RequestModel: "blocking-model"}
}

type blockingTestAnalyzer struct {
	entered chan string
	unblock chan struct{}
	done    chan string
}

func (a *blockingTestAnalyzer) AnalyzeAudit(_ context.Context, in insights.Input) error {
	if a.entered != nil {
		select {
		case a.entered <- in.AuditID:
		default:
		}
	}
	if a.unblock != nil {
		<-a.unblock
	}
	if a.done != nil {
		select {
		case a.done <- in.AuditID:
		default:
		}
	}
	return nil
}

func TestParallelWorkerServicesMaintenanceTicksWhilePending(t *testing.T) {
	t.Parallel()

	cipher := testCipher(t)
	store := newFakeStore("p-1", "test.blocking")
	store.audits["p-2"] = sqlite.ParserAudit{
		AuditID: "p-2", Protocol: "test", ParserName: "test.blocking", Path: "/test",
		ForwardStatus: sqlite.ForwardCompleted, CaptureStatus: sqlite.CaptureComplete, ParseStatus: sqlite.ParsePending,
	}
	for _, id := range []string{"p-1", "p-2"} {
		st, ch := encryptedStage(t, cipher, id, sqlite.StageRequestReceived, "application/json", "", []byte(`{}`))
		k := stageKey(id, sqlite.StageRequestReceived)
		store.stages[k], store.chunks[k] = st, ch
	}

	bp := &blockingTestParser{
		name:    "test.blocking",
		entered: make(chan string, 4),
		unblock: make(chan struct{}),
	}
	worker, err := NewWorker(store, cipher, []Parser{bp}, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker.scanInterval = 15 * time.Millisecond
	worker.SetConcurrency(2)
	// Seed a pending release that retryProcessingReleases must service on tick
	// even while all parallel slots remain continuously occupied.
	worker.pendingReleases["stuck-release"] = struct{}{}

	idleRan := make(chan struct{}, 1)
	worker.AddIdleTask(func(context.Context) {
		select {
		case idleRan <- struct{}{}:
		default:
		}
	})

	if err := worker.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		select {
		case <-bp.unblock:
		default:
			close(bp.unblock)
		}
		worker.Close()
	}()

	// Wait until both parallel workers are actively blocked inside Parse, so
	// len(pending) == concurrency == 2.
	for i := 0; i < 2; i++ {
		select {
		case <-bp.entered:
		case <-time.After(PipelineWait):
			t.Fatalf("timed out waiting for blocking parser job %d", i)
		}
	}

	// While both jobs remain blocked in pending, maintenance ticks must still
	// fire and execute retryProcessingReleases + idle tasks.
	select {
	case <-idleRan:
	case <-time.After(PipelineWait):
		t.Fatal("maintenance tick starved: idle task did not run while parallel tasks were pending")
	}

	deadline := time.Now().Add(PipelineWait)
	for {
		store.mu.Lock()
		releases := store.releaseCount
		store.mu.Unlock()
		if releases >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("maintenance tick starved: pending release not retried while parallel tasks were pending (releases=%d)", releases)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Unblock both parallel jobs and verify they complete cleanly.
	close(bp.unblock)
	for i := 0; i < 2; i++ {
		select {
		case <-store.saved:
		case <-time.After(PipelineWait):
			t.Fatalf("timed out waiting for unblocked job %d to save", i)
		}
	}
}

func TestSubmitAnalyzedWithReleaseLifecycle(t *testing.T) {
	t.Parallel()

	cipher := testCipher(t)
	store := newFakeStore("seed", "test.parser")
	worker, err := NewWorker(store, cipher, []Parser{&recordingParser{name: "test.parser"}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	sampleInput := func() Input {
		return Input{
			AuditID: "an-1",
			Headers: http.Header{"User-Agent": []string{"agent/1.0"}},
			Request: BodySource{Present: true, Complete: true, Data: []byte(`{"model":"m","messages":[{"role":"user","content":"hello"}]}`)},
			Response: BodySource{Present: true, Complete: true, Data: []byte(`{"choices":[{"message":{"role":"assistant","content":"hi"}}]}`)},
		}
	}
	sampleResult := func() Result {
		return Result{
			Status:     StatusOK,
			ParsedJSON: []byte(`{"transient":"drop-me"}`),
			Exchange: &ParsedExchange{
				RequestRoot:   map[string]any{"model": "m"},
				ResponseRoot:  map[string]any{"id": "r1"},
				StreamState:   map[string]any{"chunk": 1},
				ResponseArray: []any{"a"},
			},
		}
	}

	// Verify StripAnalyzedForQueue drops transient fields while preserving DOM roots,
	// and AnalyzedPayloadBytes accounts for body, header, and DOM footprint.
	in := sampleInput()
	res := sampleResult()
	StripAnalyzedForQueue(&in, &res)
	if res.ParsedJSON != nil || res.Exchange.StreamState != nil || res.Exchange.ResponseArray != nil {
		t.Fatalf("transient fields not stripped: parsed=%v stream=%v arr=%v", res.ParsedJSON, res.Exchange.StreamState, res.Exchange.ResponseArray)
	}
	if res.Exchange.RequestRoot == nil || res.Exchange.ResponseRoot == nil {
		t.Fatal("DOM roots must be preserved after StripAnalyzedForQueue")
	}
	charged := AnalyzedPayloadBytes(in, res)
	minExpected := int64(2*len(in.Request.Data) + 2*len(in.Response.Data) + len("User-Agent") + len("agent/1.0"))
	if charged < minExpected {
		t.Fatalf("AnalyzedPayloadBytes = %d, want >= %d", charged, minExpected)
	}

	// Case 1: no analyzer installed -> refused immediately and release called once.
	var noAnalyzerReleases atomic.Int32
	audit := storage.ParserAudit{AuditID: "no-analyzer", Protocol: "openai", ParserName: "openai.chat_completions"}
	if worker.SubmitAnalyzedWithRelease(audit, nil, sampleInput(), sampleResult(), StatusOK, func() {
		noAnalyzerReleases.Add(1)
	}) {
		t.Fatal("expected refusal when no analyzer is installed")
	}
	if noAnalyzerReleases.Load() != 1 {
		t.Fatalf("no-analyzer release count = %d, want 1", noAnalyzerReleases.Load())
	}

	// Case 2: active analyzer -> release held until analyzer completes.
	analyzer := &blockingTestAnalyzer{
		entered: make(chan string, 1),
		unblock: make(chan struct{}),
		done:    make(chan string, 4),
	}
	worker.SetAnalyzer(analyzer)
	if err := worker.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	var activeReleases atomic.Int32
	if !worker.SubmitAnalyzedWithRelease(storage.ParserAudit{AuditID: "active-1", Protocol: "openai", ParserName: "openai.chat_completions"}, nil, sampleInput(), sampleResult(), StatusOK, func() {
		activeReleases.Add(1)
	}) {
		t.Fatal("expected SubmitAnalyzedWithRelease to succeed")
	}
	select {
	case <-analyzer.entered:
	case <-time.After(PipelineWait):
		t.Fatal("analyzer did not start active-1")
	}
	if activeReleases.Load() != 0 {
		t.Fatalf("release called prematurely while analyzer still running: %d", activeReleases.Load())
	}

	// Case 3: fill the queue while active-1 is blocked -> overflow is refused and
	// released immediately; remaining queued items are released on Close().
	var queuedReleases atomic.Int32
	queuedCount := 0
	for i := 0; i < FinalizeQueueCapacity; i++ {
		id := fmt.Sprintf("queued-%d", i)
		if !worker.SubmitAnalyzedWithRelease(storage.ParserAudit{AuditID: id, Protocol: "openai", ParserName: "openai.chat_completions"}, nil, sampleInput(), sampleResult(), StatusOK, func() {
			queuedReleases.Add(1)
		}) {
			t.Fatalf("expected queue slot %d to accept item", i)
		}
		queuedCount++
	}
	var overflowReleases atomic.Int32
	if worker.SubmitAnalyzedWithRelease(storage.ParserAudit{AuditID: "overflow", Protocol: "openai", ParserName: "openai.chat_completions"}, nil, sampleInput(), sampleResult(), StatusOK, func() {
		overflowReleases.Add(1)
	}) {
		t.Fatal("expected overflow SubmitAnalyzedWithRelease to be refused")
	}
	if overflowReleases.Load() != 1 {
		t.Fatalf("overflow release count = %d, want 1", overflowReleases.Load())
	}

	// Unblock active-1 and close worker: active-1 + every queued item must be
	// released exactly once.
	close(analyzer.unblock)
	worker.Close()
	if activeReleases.Load() != 1 {
		t.Fatalf("active release count = %d, want 1", activeReleases.Load())
	}
	if int(queuedReleases.Load()) != queuedCount {
		t.Fatalf("queued release count = %d, want %d", queuedReleases.Load(), queuedCount)
	}
}

type requeueBackfillFakeStore struct {
	*fakeStore
	horizonNS int64
}

func (s *requeueBackfillFakeStore) AnalysisBackfillHorizon(context.Context) (storage.AnalysisBackfillCursor, bool, error) {
	return storage.AnalysisBackfillCursor{StartedAtNS: s.horizonNS, AuditID: "newer-horizon"}, true, nil
}

func (s *requeueBackfillFakeStore) ListAnalysisBackfillCandidates(_ context.Context, _ int, after *storage.AnalysisBackfillCursor, _ int) ([]storage.AnalysisBackfillCandidate, error) {
	// Never list "old-stranded" (StartedAtNS=1000) once after is at or past horizonNS (2000).
	if after != nil && after.StartedAtNS >= s.horizonNS {
		return nil, nil
	}
	return nil, nil
}

func (s *requeueBackfillFakeStore) ProjectBackfillHorizon(context.Context) (storage.ProjectBackfillCursor, bool, error) {
	return storage.ProjectBackfillCursor{StartedAtNS: s.horizonNS, AuditID: "newer-horizon"}, true, nil
}

func (s *requeueBackfillFakeStore) ListProjectIdentityBackfillCandidates(_ context.Context, _ int, after, _ *storage.ProjectBackfillCursor, _ int) ([]storage.ProjectBackfillCandidate, error) {
	if after != nil && after.StartedAtNS >= s.horizonNS {
		return nil, nil
	}
	return nil, nil
}

type recordingProjectAnalyzer struct {
	mu    sync.Mutex
	saved []string
}

func (a *recordingProjectAnalyzer) AnalyzeAudit(_ context.Context, in insights.Input) error {
	a.mu.Lock()
	a.saved = append(a.saved, in.AuditID)
	a.mu.Unlock()
	return nil
}

func (a *recordingProjectAnalyzer) Save(_ context.Context, in insights.Input, _ bool) error {
	return a.AnalyzeAudit(context.Background(), in)
}

func (a *recordingProjectAnalyzer) Strong(insights.Input) bool { return false }

func TestRequeueAnalysisAndProjectIdentityRecoverAuditsBehindCoveredWatermark(t *testing.T) {
	t.Parallel()

	cipher := testCipher(t)
	base := newFakeStore("old-stranded", "test.parser")
	base.audits["old-stranded"] = sqlite.ParserAudit{
		AuditID: "old-stranded", Protocol: "test", ParserName: "test.parser", Path: "/test",
		ForwardStatus: sqlite.ForwardCompleted, CaptureStatus: sqlite.CaptureComplete, ParseStatus: StatusOK,
	}
	st, ch := encryptedStage(t, cipher, "old-stranded", sqlite.StageRequestReceived, "application/json", "", []byte(`{"model":"m"}`))
	k := stageKey("old-stranded", sqlite.StageRequestReceived)
	base.stages[k], base.chunks[k] = st, ch

	store := &requeueBackfillFakeStore{fakeStore: base, horizonNS: 2000}
	worker, err := NewWorker(store, cipher, []Parser{&recordingParser{name: "test.parser"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var analyzed []string
	var analyzedMu sync.Mutex
	worker.SetAnalyzer(analyzerFunc(func(_ context.Context, in insights.Input) error {
		analyzedMu.Lock()
		analyzed = append(analyzed, in.AuditID)
		analyzedMu.Unlock()
		return nil
	}))
	projAnalyzer := &recordingProjectAnalyzer{}
	worker.SetProjectAnalyzer(projAnalyzer)

	// Run initial backfill passes so BOTH backfillMark.covered and
	// projectMark.covered advance to StartedAtNS=2000 and set nextScan 10m out.
	worker.backfill(context.Background())
	worker.projectBackfill(context.Background())
	if worker.backfillMark.covered == nil || worker.backfillMark.covered.StartedAtNS != 2000 {
		t.Fatalf("expected backfillMark.covered at 2000, got %+v", worker.backfillMark.covered)
	}
	if worker.projectMark.covered == nil || worker.projectMark.covered.StartedAtNS != 2000 {
		t.Fatalf("expected projectMark.covered at 2000, got %+v", worker.projectMark.covered)
	}

	// Simulate an older audit (StartedAtNS=1000 < covered=2000) dropped from
	// inline handoff or failed in async batch persistence.
	worker.RequeueAnalysis("old-stranded")
	worker.RequeueProjectIdentity("old-stranded")

	// Next backfill tick must run immediately (ignoring 10m cooldown) and
	// recover old-stranded even though List*BackfillCandidates returns nothing
	// after covered=2000.
	if n := worker.backfill(context.Background()); n != 1 {
		t.Fatalf("backfill attempted = %d, want 1", n)
	}
	if n := worker.projectBackfill(context.Background()); n != 1 {
		t.Fatalf("projectBackfill attempted = %d, want 1", n)
	}

	analyzedMu.Lock()
	gotAnalyzed := append([]string(nil), analyzed...)
	analyzedMu.Unlock()
	if len(gotAnalyzed) != 1 || gotAnalyzed[0] != "old-stranded" {
		t.Fatalf("analyzed = %v, want [old-stranded]", gotAnalyzed)
	}
	projAnalyzer.mu.Lock()
	gotProj := append([]string(nil), projAnalyzer.saved...)
	projAnalyzer.mu.Unlock()
	if len(gotProj) != 1 || gotProj[0] != "old-stranded" {
		t.Fatalf("project saved = %v, want [old-stranded]", gotProj)
	}
	// Watermark remained intact at 2000 (not unnecessarily wiped under cap).
	if worker.backfillMark.covered == nil || worker.backfillMark.covered.StartedAtNS != 2000 {
		t.Fatalf("expected backfillMark.covered to stay at 2000, got %+v", worker.backfillMark.covered)
	}

	// Overflow path: when requeue cap overflows, watermark must lower to nil so
	// no audit can ever be lost.
	worker.mu.Lock()
	worker.requeueAnalysisOverflow = true
	worker.mu.Unlock()
	worker.drainRequeuedAnalysis()
	worker.backfillMark.begin(nil)
	if worker.backfillMark.passAfter != nil {
		t.Fatalf("expected overflow to lower passAfter to nil, got %+v", worker.backfillMark.passAfter)
	}
}

type analyzerFunc func(context.Context, insights.Input) error

func (f analyzerFunc) AnalyzeAudit(ctx context.Context, in insights.Input) error {
	return f(ctx, in)
}
