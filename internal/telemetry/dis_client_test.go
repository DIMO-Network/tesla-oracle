package telemetry

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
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

// disLikeServer is an HTTPS server that requires a client certificate and answers like DIS's
// benthos http_server: when the request accepts gzip (Go's transport asks for it by default), even
// an empty 200 is gzip-wrapped, so the client gets a small body it must read to reuse the connection.
type disLikeServer struct {
	*httptest.Server
	// newConns counts TCP connections the server accepted, i.e. TLS handshakes.
	newConns atomic.Int32
	requests atomic.Int32
	// delay holds each response, so concurrent sends overlap.
	delay time.Duration
	// closeOn, when positive, makes the server answer that request number with Connection: close.
	closeOn int32

	mu sync.Mutex
	// clientCerts holds the DER client certificate of each request, in arrival order.
	clientCerts [][]byte
}

func newDISLikeServer(t *testing.T, delay time.Duration, closeOn int32) *disLikeServer {
	t.Helper()
	s := &disLikeServer{delay: delay, closeOn: closeOn}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.newConns.Add(1)
		}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *disLikeServer) serve(w http.ResponseWriter, r *http.Request) {
	n := s.requests.Add(1)
	_, _ = io.Copy(io.Discard, r.Body)
	s.mu.Lock()
	s.clientCerts = append(s.clientCerts, r.TLS.PeerCertificates[0].Raw)
	s.mu.Unlock()
	if n == s.closeOn {
		w.Header().Set("Connection", "close")
	}
	time.Sleep(s.delay)
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	_ = gzip.NewWriter(w).Close()
}

// presentedCerts maps each request's client certificate to its name in named, or "unknown".
func (s *disLikeServer) presentedCerts(named map[string]tls.Certificate) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.clientCerts))
	for _, der := range s.clientCerts {
		name := "unknown"
		for n, c := range named {
			if string(c.Certificate[0]) == string(der) {
				name = n
			}
		}
		out = append(out, name)
	}
	return out
}

// newMTLSDISClient builds a DISClient through NewDISClient, trusting srv and presenting the
// certificate getCert returns, as wallet mode's renewer does.
func newMTLSDISClient(t *testing.T, srv *disLikeServer, getCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) *DISClient {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client, err := NewDISClient(&tls.Config{RootCAs: roots, GetClientCertificate: getCert}, srv.URL, 0, 3, nopLogger())
	require.NoError(t, err)
	t.Cleanup(client.client.CloseIdleConnections)
	return client
}

func genClientCert(t *testing.T) tls.Certificate {
	t.Helper()
	certPEM, keyPEM := genCertPEM(t, time.Now().Add(time.Hour))
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	require.NoError(t, err)
	return cert
}

func staticClientCert(cert tls.Certificate) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
}

func TestDISClientSendReusesConnectionForSequentialSends(t *testing.T) {
	srv := newDISLikeServer(t, 0, 0)
	client := newMTLSDISClient(t, srv, staticClientCert(genClientCert(t)))

	const sends = 20
	for range sends {
		require.NoError(t, client.Send(context.Background(), []byte(`{}`)))
	}

	require.Equal(t, int32(sends), srv.requests.Load())
	require.Equal(t, int32(1), srv.newConns.Load(), "each send after the first must reuse the connection, not do a new TLS handshake")
}

func TestDISClientSendKeepsAConnectionPerConcurrentSender(t *testing.T) {
	// tesla_V has 9 partitions and each claimed partition flushes from its own goroutine on the
	// same ticker, so a pod sends in bursts of up to 9 concurrent requests, idle in between.
	const senders = 9
	const bursts = 5
	srv := newDISLikeServer(t, 20*time.Millisecond, 0)
	client := newMTLSDISClient(t, srv, staticClientCert(genClientCert(t)))

	for range bursts {
		var wg sync.WaitGroup
		for range senders {
			wg.Go(func() {
				assert.NoError(t, client.Send(context.Background(), []byte(`{}`)))
			})
		}
		wg.Wait()
	}

	require.Equal(t, int32(senders*bursts), srv.requests.Load())
	require.LessOrEqual(t, srv.newConns.Load(), int32(senders), "later bursts must reuse the first burst's connections")
}

func TestDISClientPresentsRotatedCertOnNewConnectionsOnly(t *testing.T) {
	// The server closes the connection after the second request, forcing a new handshake for the third.
	srv := newDISLikeServer(t, 0, 2)
	oldCert, newCert := genClientCert(t), genClientCert(t)
	var current atomic.Pointer[tls.Certificate]
	current.Store(&oldCert)
	client := newMTLSDISClient(t, srv, func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return current.Load(), nil
	})

	require.NoError(t, client.Send(context.Background(), []byte(`{}`)))
	current.Store(&newCert) // the renewer swaps in a renewed certificate
	require.NoError(t, client.Send(context.Background(), []byte(`{}`)))
	require.NoError(t, client.Send(context.Background(), []byte(`{}`)))

	named := map[string]tls.Certificate{"old": oldCert, "new": newCert}
	require.Equal(t, []string{"old", "old", "new"}, srv.presentedCerts(named),
		"the open connection keeps working after rotation; the next handshake presents the renewed cert")
	require.Equal(t, int32(2), srv.newConns.Load())
}
