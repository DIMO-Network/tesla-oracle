package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// newTestDISClient returns a plain-HTTP DISClient pointed at srv, with retryBackoffSeconds between attempts.
func newTestDISClient(t *testing.T, srv *httptest.Server, retry, retryBackoffSeconds int) *DISClient {
	t.Helper()
	host, err := url.ParseRequestURI(srv.URL)
	require.NoError(t, err)
	logger := zerolog.Nop()
	return &DISClient{
		host:                host,
		client:              srv.Client(),
		retry:               retry,
		retryBackoffSeconds: retryBackoffSeconds,
		logger:              &logger,
	}
}

// statusSequence serves the given status codes in order, repeating the last one, and counts requests.
func statusSequence(codes ...int) (*httptest.Server, *atomic.Int32) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := int(calls.Add(1))
		if n > len(codes) {
			n = len(codes)
		}
		w.WriteHeader(codes[n-1])
	}))
	return srv, &calls
}

func TestDISClientSendReturnsPromptlyWhenContextCanceled(t *testing.T) {
	srv, _ := statusSequence(http.StatusInternalServerError)
	defer srv.Close()
	client := newTestDISClient(t, srv, 3, 5)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	err := client.Send(ctx, []byte(`{}`))

	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), time.Second, "a canceled context must not wait out the retry backoff")
}

func TestDISClientSendStopsBackoffWhenContextCanceledMidRetry(t *testing.T) {
	srv, calls := statusSequence(http.StatusInternalServerError)
	defer srv.Close()
	client := newTestDISClient(t, srv, 3, 5)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	start := time.Now()
	err := client.Send(ctx, []byte(`{}`))

	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, int32(1), calls.Load())
}

func TestDISClientSendRetriesRequestTimeout(t *testing.T) {
	srv, calls := statusSequence(http.StatusRequestTimeout, http.StatusOK)
	defer srv.Close()
	client := newTestDISClient(t, srv, 3, 0)

	err := client.Send(context.Background(), []byte(`{}`))

	require.NoError(t, err)
	require.Equal(t, int32(2), calls.Load())
}

func TestDISClientSendRetriesTooManyRequests(t *testing.T) {
	srv, calls := statusSequence(http.StatusTooManyRequests, http.StatusOK)
	defer srv.Close()
	client := newTestDISClient(t, srv, 3, 0)

	err := client.Send(context.Background(), []byte(`{}`))

	require.NoError(t, err)
	require.Equal(t, int32(2), calls.Load())
}

func TestDISClientSendReportsPersistentRequestTimeout(t *testing.T) {
	srv, calls := statusSequence(http.StatusRequestTimeout)
	defer srv.Close()
	client := newTestDISClient(t, srv, 3, 0)

	err := client.Send(context.Background(), []byte(`{}`))

	require.Error(t, err, "a batch DIS never accepted must not be reported as sent")
	require.Equal(t, int32(3), calls.Load())
}

func TestDISClientSendDoesNotRetryBadRequest(t *testing.T) {
	srv, calls := statusSequence(http.StatusBadRequest)
	defer srv.Close()
	client := newTestDISClient(t, srv, 3, 0)

	err := client.Send(context.Background(), []byte(`{}`))

	require.NoError(t, err, "a payload DIS rejects as malformed is dropped so it cannot block the partition")
	require.Equal(t, int32(1), calls.Load())
}
