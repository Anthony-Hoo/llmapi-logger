package audit

import (
	"errors"
	"io"
	"strings"
	"testing"

	"llmapi-logger/internal/storage/sqlite"
)

// closedAfterEOF is a request body that ends with io.EOF and, once closed,
// answers every further Read with an error, as net/http's server body does
// ("http: invalid Read on closed Body").
type closedAfterEOF struct {
	reader io.Reader
	closed bool
}

func (body *closedAfterEOF) Read(p []byte) (int, error) {
	if body.closed {
		return 0, errors.New("http: invalid Read on closed Body")
	}
	return body.reader.Read(p)
}

func (body *closedAfterEOF) Close() error {
	body.closed = true
	return nil
}

// A body read to io.EOF is complete. The proxy's transport can still read
// once more after the body was closed (it raced the response on a loaded
// host: the acceptance tests saw it about once in 15 runs of the catalogue
// with twelve concurrent conversations); that read returns no data and an
// error, and must not turn the complete body into a partial one with
// body_read_error. Before the fix it did: the request stages ended partial,
// the parse partial without a turn, and the raw was kept as for a failed
// capture, while the client had sent and received everything.
func TestAReadErrorAfterEOFLeavesTheBodyComplete(t *testing.T) {
	store := &commitStore{}
	session := bufferSession(t, store, sqlite.StageRequestReceived)
	underlying := &closedAfterEOF{reader: strings.NewReader(`{"model":"model-example","input":"hello"}`)}
	reader := newObservedReadCloser(underlying, session, sqlite.StageRequestReceived, nil)
	if _, err := io.ReadAll(reader); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if count, err := reader.Read(make([]byte, 16)); count != 0 || err == nil {
		t.Fatalf("read after close = %d, %v", count, err)
	}
	stage := session.stages[sqlite.StageRequestReceived]
	body := stage.body
	if body.faulted || body.errorCode != "" || !body.eofSeen || !body.hashComplete {
		t.Fatalf("complete body after a late read error: faulted %v, error %q, eof %v, hash complete %v",
			body.faulted, body.errorCode, body.eofSeen, body.hashComplete)
	}
	if stage.faulted || stage.errorCode != "" {
		t.Fatalf("stage faulted %v, error %q", stage.faulted, stage.errorCode)
	}
}

// The read after EOF must not even reach the closed body: net/http's server
// closes the inbound body when the response starts, and the transport's last
// read of a request with a Content-Length comes after the announced bytes. An
// error there is a request body read error to the transport, which closes the
// upstream connection under the response it is reading and so cuts the
// response the client gets (seen in CI under the race detector as a healthy
// answer truncated to 12010 of 19021 bytes). io.EOF is final instead.
func TestReadsAfterEOFReturnEOFWithoutTouchingTheBody(t *testing.T) {
	store := &commitStore{}
	session := bufferSession(t, store, sqlite.StageRequestSent)
	underlying := &closedAfterEOF{reader: strings.NewReader(strings.Repeat("x", 5000))}
	reader := newObservedReadCloser(underlying, session, sqlite.StageRequestSent, nil)
	if data, err := io.ReadAll(io.LimitReader(reader, 5000)); err != nil || len(data) != 5000 {
		t.Fatalf("read %d bytes: %v", len(data), err)
	}
	// The limited copy stops at the announced length; one more read gives
	// io.EOF, then the server closes its body.
	if count, err := reader.Read(make([]byte, 16)); count != 0 || err != io.EOF {
		t.Fatalf("first read after the body = %d, %v", count, err)
	}
	underlying.closed = true
	for range 2 {
		if count, err := reader.Read(make([]byte, 16)); count != 0 || err != io.EOF {
			t.Fatalf("read after the server closed the body = %d, %v; want 0, io.EOF", count, err)
		}
	}
	if body := session.stages[sqlite.StageRequestSent].body; body.faulted || body.errorCode != "" {
		t.Fatalf("body faulted %v, error %q", body.faulted, body.errorCode)
	}
}
