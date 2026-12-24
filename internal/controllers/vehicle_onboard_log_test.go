package controllers

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/shared/pkg/cipher"
	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/DIMO-Network/tesla-oracle/internal/repository"
	"github.com/DIMO-Network/tesla-oracle/internal/service"
	"github.com/ethereum/go-ethereum/common"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// The owner's signature authorizes a mint, so it stays out of the logs at every level.
func TestSubmitMintDataLogsNoSignature(t *testing.T) {
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	onboarding := service.NewVehicleOnboardService(&config.Settings{}, &logger, nil, nil, nil, nil, &repository.Repositories{
		Credential: repository.NewTempCredsStore(new(cipher.ROT13Cipher)),
	})
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		c.Locals("wallet", common.HexToAddress(ownerAdd))
		return c.Next()
	})
	app.Post("/v1/vehicle/mint", NewVehicleOnboardController(&logger, onboarding).SubmitMintDataForVins)

	signature := strings.Repeat("ab", 65)
	req := httptest.NewRequest("POST", "/v1/vehicle/mint", strings.NewReader(`{"vinMintingData":[{"vin":"ABCDEFG1234567811","signature":"0x`+signature+`"}]}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusForbidden, resp.StatusCode, "no Tesla login is stored")

	require.Contains(t, logs.String(), "Submitting mint data for 1 VINs")
	require.NotContains(t, strings.ToLower(logs.String()), signature)
}
