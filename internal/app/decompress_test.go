package app

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func TestAppLimitsDecompressedBody(t *testing.T) {
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer jwks.Close()

	settings := &config.Settings{
		JwtKeySetURL:              jwks.URL,
		TokenExchangeJWTKeySetURL: jwks.URL,
	}
	logger := zerolog.Nop()
	noop := func(c *fiber.Ctx) error { return c.Next() }
	app := App(settings, &logger, nil, nil, nil, nil, noop)

	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, err := zw.Write(make([]byte, bodyLimit+1))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	req := httptest.NewRequest(fiber.MethodPost, "/v1/vehicles", &compressed)
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	req.Header.Set(fiber.HeaderContentEncoding, "gzip")
	resp, err := app.Test(req, -1)
	require.NoError(t, err)
	defer resp.Body.Close() //nolint:errcheck
	require.Equal(t, fiber.StatusRequestEntityTooLarge, resp.StatusCode)
}
