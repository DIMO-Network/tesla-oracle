package controllers

import (
	"errors"
	"fmt"
	"testing"

	"github.com/DIMO-Network/tesla-oracle/internal/controllers/helpers"
	"github.com/DIMO-Network/tesla-oracle/internal/core"
	"github.com/DIMO-Network/tesla-oracle/internal/service"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// Clients act on the reason, so it is part of the API: statuses and messages stay as
// they were before it existed.
func TestTranslateServiceErrorReasons(t *testing.T) {
	logger := zerolog.Nop()
	tc := &TeslaController{logger: &logger}

	for _, tt := range []struct {
		err    error
		status int
		reason string
	}{
		{core.ErrMissingScopes, fiber.StatusUnauthorized, "missing_scopes"},
		{core.ErrInvalidAuthCode, fiber.StatusBadRequest, "invalid_auth_code"},
		{core.ErrUnauthorized, fiber.StatusUnauthorized, "tesla_login_required"},
		{core.ErrNoCredentials, fiber.StatusUnauthorized, "tesla_login_required"},
		{core.ErrInvalidAccessToken, fiber.StatusUnauthorized, "tesla_login_required"},
		{core.ErrTokenExpired, fiber.StatusUnauthorized, "tesla_login_expired"},
		{core.ErrHTTPRequest, fiber.StatusInternalServerError, "tesla_unavailable"},
		{core.ErrTeslaAPICall, fiber.StatusBadGateway, "tesla_unavailable"},
		{core.ErrFleetStatusCheck, fiber.StatusInternalServerError, "tesla_unavailable"},
		{fmt.Errorf("%w: %w", core.ErrFleetStatusCheck, core.ErrFleetAPIUnauthorized), fiber.StatusInternalServerError, "tesla_login_required"},
		{core.ErrTokenRefreshFailed, fiber.StatusInternalServerError, "tesla_unavailable"},
		{fmt.Errorf("%w: %w", core.ErrTokenRefreshFailed, core.ErrTeslaLoginEnded), fiber.StatusInternalServerError, "tesla_login_expired"},
		{core.ErrOAuthVehiclesFetch, fiber.StatusInternalServerError, "tesla_unavailable"},
		{fmt.Errorf("%w: region detection failed", core.ErrOAuthVehiclesFetch), fiber.StatusInternalServerError, "tesla_region"},
		{core.ErrVINDecoding, fiber.StatusFailedDependency, "vin_not_supported"},
		{core.ErrDeviceDefinitionNotFound, fiber.StatusFailedDependency, "vin_not_supported"},
		{core.ErrDecoderUnavailable, fiber.StatusFailedDependency, ""},
		{core.ErrTelemetryNotReady, fiber.StatusConflict, "vehicle_not_ready"},
		{core.ErrTelemetryLimitReached, fiber.StatusConflict, "telemetry_limit"},
		{core.ErrVehicleOwnershipMismatch, fiber.StatusUnauthorized, "not_owner"},
		{core.ErrVehicleNotFound, fiber.StatusNotFound, "vehicle_not_found"},
		{core.ErrSyntheticDeviceNotFound, fiber.StatusNotFound, "vehicle_not_found"},
		{core.ErrCredentialStore, fiber.StatusInternalServerError, ""},
		{errors.New("boom"), fiber.StatusInternalServerError, ""},
	} {
		t.Run(tt.err.Error(), func(t *testing.T) {
			got := tc.translateServiceError(fmt.Errorf("while testing: %w", tt.err))

			var fiberErr *fiber.Error
			require.True(t, errors.As(got, &fiberErr))
			require.Equal(t, tt.status, fiberErr.Code)
			require.Equal(t, tt.reason, helpers.ReasonOf(got))
		})
	}
}

func TestOnboardingErrorReasons(t *testing.T) {
	for _, tt := range []struct {
		err    error
		status int
		reason string
	}{
		{service.ErrTeslaLoginRequired, fiber.StatusForbidden, "tesla_login_required"},
		{service.ErrVINNotOnboardable, fiber.StatusBadRequest, "vin_not_onboardable"},
		{service.ErrNotMinted, fiber.StatusBadRequest, "not_minted"},
		{service.ErrNotOwner, fiber.StatusBadRequest, "not_owner"},
		{service.ErrOwnerNotConfirmed, fiber.StatusBadRequest, "owner_not_confirmed"},
		{errors.New("boom"), fiber.StatusBadRequest, ""},
	} {
		t.Run(tt.err.Error(), func(t *testing.T) {
			err := fmt.Errorf("while testing: %w", tt.err)
			require.Equal(t, tt.status, onboardingErrorStatus(err))
			require.Equal(t, tt.reason, onboardingErrorReason(err))
		})
	}
}
