package telemetry

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
)

const (
	// disMaxIdleConns is how many idle connections a DIS client keeps. It must cover the concurrent
	// senders: one per claimed tesla_V partition (9) for telemetry, up to 20 tesla_polls workers
	// for the legacy poller. Go's default of 2 per host closes the rest after every burst.
	disMaxIdleConns = 32
	// disIdleConnTimeout outlasts the batcher window, so connections survive between flushes,
	// and stays below the load balancer idle timeout, so the client closes a connection first.
	disIdleConnTimeout = 90 * time.Second
)

type Sender interface {
	Send(ctx context.Context, data []byte) error
}

type DISClient struct {
	host                *url.URL
	client              *http.Client
	retry               int
	retryBackoffSeconds int
	logger              *zerolog.Logger
}

// NewDISClient builds a DIS client. The TLS config is cloned, so callers may share one.
func NewDISClient(tlsConfig *tls.Config, host string, retryBackoffSeconds int, retry int, logger *zerolog.Logger) (*DISClient, error) {
	if tlsConfig == nil {
		return nil, fmt.Errorf("tls config is required")
	}
	parsedURL, err := url.ParseRequestURI(host)
	if err != nil {
		return nil, fmt.Errorf("failed to parse url: %w", err)
	}

	return &DISClient{
		client: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:     tlsConfig.Clone(),
				MaxIdleConns:        disMaxIdleConns,
				MaxIdleConnsPerHost: disMaxIdleConns,
				IdleConnTimeout:     disIdleConnTimeout,
			},
			Timeout: 30 * time.Second,
		},
		retry:               retry,
		retryBackoffSeconds: retryBackoffSeconds,
		host:                parsedURL,
		logger:              logger,
	}, nil
}

func (d *DISClient) Send(ctx context.Context, data []byte) error {
	timer := prometheus.NewTimer(batchRequestDuration)
	defer timer.ObserveDuration()

	for i := 0; i < d.retry; i++ {
		if i > 0 {
			if err := d.backoff(ctx); err != nil {
				return err
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.host.String(), bytes.NewBuffer(data))
		if err != nil {
			return err
		}

		resp, err := d.client.Do(req)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("sending to DIS: %w", ctxErr)
			}
			d.logger.Err(err).Int("retryAttempt", i).Msgf("failed to send http request to DIS. retrying in %d seconds", d.retryBackoffSeconds)
			continue
		}
		// Read to EOF before closing, or the transport discards the connection. DIS gzip-wraps every
		// response (even an empty 200), so there is always a body.
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			disRequestCount.WithLabelValues("Success").Inc()
			return nil
		}

		if !retryableStatus(resp.StatusCode) {
			err := fmt.Errorf("invalid status code, not retrying: %d", resp.StatusCode)
			d.logger.Err(err).Msg("failed to send to DIS")
			return nil
		}

		d.logger.Warn().Int("status", resp.StatusCode).Int("retryAttempt", i).Msgf("DIS did not accept the batch. retrying in %d seconds", d.retryBackoffSeconds)
	}

	return fmt.Errorf("failed to send data to DIS: retry limit %d exceeded", d.retry)
}

// backoff waits retryBackoffSeconds, returning early with the context's error if it is canceled.
func (d *DISClient) backoff(ctx context.Context) error {
	t := time.NewTimer(time.Duration(d.retryBackoffSeconds) * time.Second)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("sending to DIS: %w", ctx.Err())
	case <-t.C:
		return nil
	}
}

// retryableStatus reports whether DIS may accept the same batch on a later attempt.
// 408 means DIS's pipeline did not ack the request in time, 429 is a rate limit, and 5xx are
// server failures. Any other non-200 status is a rejection of the payload itself.
func retryableStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
}
