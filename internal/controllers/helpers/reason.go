package helpers

import (
	"errors"

	"github.com/gofiber/fiber/v2"
)

// Reasons an error response names, so a client can act on one without matching message
// text. They are part of the API: Login with DIMO switches on them.
const (
	ReasonMissingScopes      = "missing_scopes"
	ReasonInvalidAuthCode    = "invalid_auth_code"
	ReasonTeslaLoginRequired = "tesla_login_required"
	ReasonTeslaLoginExpired  = "tesla_login_expired"
	ReasonTeslaUnavailable   = "tesla_unavailable"
	ReasonTeslaRegion        = "tesla_region"
	ReasonVINNotSupported    = "vin_not_supported"
	ReasonVehicleNotReady    = "vehicle_not_ready"
	ReasonTelemetryLimit     = "telemetry_limit"
	ReasonNotOwner           = "not_owner"
	ReasonVehicleNotFound    = "vehicle_not_found"
	ReasonVINNotOnboardable  = "vin_not_onboardable"
	ReasonNotMinted          = "not_minted"
	ReasonOwnerNotConfirmed  = "owner_not_confirmed"
)

// ReasonError is a Fiber error with a stable reason. It unwraps to the Fiber error, so
// code that looks for one still finds its status.
type ReasonError struct {
	Err    *fiber.Error
	Reason string
}

func NewReasonError(status int, message, reason string) error {
	return &ReasonError{Err: fiber.NewError(status, message), Reason: reason}
}

func (e *ReasonError) Error() string { return e.Err.Error() }

func (e *ReasonError) Unwrap() error { return e.Err }

// ReasonOf returns the error's reason, or "" when it has none.
func ReasonOf(err error) string {
	var e *ReasonError
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}
