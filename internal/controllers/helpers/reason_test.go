package helpers

import (
	"errors"
	"fmt"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
)

func TestReasonErrorKeepsTheFiberError(t *testing.T) {
	err := fmt.Errorf("wrapped: %w", NewReasonError(fiber.StatusConflict, "not ready", ReasonVehicleNotReady))

	var fiberErr *fiber.Error
	require.True(t, errors.As(err, &fiberErr))
	require.Equal(t, fiber.StatusConflict, fiberErr.Code)
	require.Equal(t, "not ready", fiberErr.Message)
	require.Equal(t, ReasonVehicleNotReady, ReasonOf(err))
	require.Empty(t, ReasonOf(errors.New("boom")))
}
