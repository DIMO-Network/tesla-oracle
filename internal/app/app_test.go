package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/shared/pkg/appmetrics"
	"github.com/DIMO-Network/shared/pkg/middleware/metrics"
	"github.com/DIMO-Network/tesla-oracle/internal/controllers/helpers"
	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func TestErrorHandlerLogsChecksummedUserFromJWT(t *testing.T) {
	var logBuf bytes.Buffer
	logger := zerolog.New(&logBuf)

	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			return ErrorHandler(c, err, &logger)
		},
	})

	app.Use(func(c *fiber.Ctx) error {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"ethereum_address": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
		})
		c.Locals("user", token)
		return c.Next()
	})

	app.Get("/v1/test", func(c *fiber.Ctx) error {
		return errors.New("boom")
	})

	req := httptest.NewRequest("GET", "/v1/test", nil)
	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusInternalServerError, resp.StatusCode)

	var entry map[string]any
	require.NoError(t, json.Unmarshal(logBuf.Bytes(), &entry))
	require.Equal(t, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", entry["user"])
	require.Equal(t, "GET", entry["httpMethod"])
	require.Equal(t, "/v1/test", entry["httpPath"])
}

func TestErrorHandlerOmitsUserWhenClaimMissing(t *testing.T) {
	var logBuf bytes.Buffer
	logger := zerolog.New(&logBuf)

	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			return ErrorHandler(c, err, &logger)
		},
	})

	app.Use(func(c *fiber.Ctx) error {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"sub": "user-123",
		})
		c.Locals("user", token)
		return c.Next()
	})

	app.Get("/v1/test", func(c *fiber.Ctx) error {
		return errors.New("boom")
	})

	req := httptest.NewRequest("GET", "/v1/test", nil)
	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusInternalServerError, resp.StatusCode)

	var entry map[string]any
	require.NoError(t, json.Unmarshal(logBuf.Bytes(), &entry))
	_, ok := entry["user"]
	require.False(t, ok)
}

func TestErrorHandlerOmitsUserWhenNoJWT(t *testing.T) {
	var logBuf bytes.Buffer
	logger := zerolog.New(&logBuf)

	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			return ErrorHandler(c, err, &logger)
		},
	})

	app.Get("/v1/test", func(c *fiber.Ctx) error {
		return errors.New("boom")
	})

	req := httptest.NewRequest("GET", "/v1/test", nil)
	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusInternalServerError, resp.StatusCode)

	var entry map[string]any
	require.NoError(t, json.Unmarshal(logBuf.Bytes(), &entry))
	_, ok := entry["user"]
	require.False(t, ok)
}

func TestErrorHandlerOmitsUserWhenClaimInvalid(t *testing.T) {
	var logBuf bytes.Buffer
	logger := zerolog.New(&logBuf)

	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			return ErrorHandler(c, err, &logger)
		},
	})

	app.Use(func(c *fiber.Ctx) error {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"ethereum_address": "not-an-address",
		})
		c.Locals("user", token)
		return c.Next()
	})

	app.Get("/v1/test", func(c *fiber.Ctx) error {
		return errors.New("boom")
	})

	req := httptest.NewRequest("GET", "/v1/test", nil)
	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusInternalServerError, resp.StatusCode)

	var entry map[string]any
	require.NoError(t, json.Unmarshal(logBuf.Bytes(), &entry))
	_, ok := entry["user"]
	require.False(t, ok)
}

func TestErrorHandlerReturnsReason(t *testing.T) {
	logger := zerolog.Nop()
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			return ErrorHandler(c, err, &logger)
		},
	})
	app.Get("/reason", func(c *fiber.Ctx) error {
		return helpers.NewReasonError(fiber.StatusUnauthorized, "log in again", helpers.ReasonMissingScopes)
	})
	app.Get("/plain", func(c *fiber.Ctx) error {
		return fiber.NewError(fiber.StatusUnauthorized, "log in again")
	})

	for path, body := range map[string]string{
		"/reason": `{"code":401,"message":"log in again","reason":"missing_scopes"}`,
		"/plain":  `{"code":401,"message":"log in again"}`,
	} {
		resp, err := app.Test(httptest.NewRequest("GET", path, nil))
		require.NoError(t, err)
		require.Equal(t, fiber.StatusUnauthorized, resp.StatusCode)
		got, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.JSONEq(t, body, string(got))
	}
}

// The metrics middleware reads the status of a plain *fiber.Error only.
func TestReasonErrorKeepsItsStatusInMetrics(t *testing.T) {
	logger := zerolog.Nop()
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			return ErrorHandler(c, err, &logger)
		},
	})
	app.Use(metrics.HTTPMetricsMiddleware, helpers.KeepReason)
	app.Get("/v1/reasoned", func(_ *fiber.Ctx) error {
		return helpers.NewReasonError(fiber.StatusConflict, "too many", helpers.ReasonTelemetryLimit)
	}).Name("reasoned")

	resp, err := app.Test(httptest.NewRequest("GET", "/v1/reasoned", nil))
	require.NoError(t, err)
	require.Equal(t, fiber.StatusConflict, resp.StatusCode)
	var body ErrorRes
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.Equal(t, ErrorRes{Code: fiber.StatusConflict, Message: "too many", Reason: "telemetry_limit"}, body)

	require.Equal(t, 1.0, testutil.ToFloat64(appmetrics.HTTPRequestCount.WithLabelValues("GET", "reasoned", "409")))
}
