package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	shttp "github.com/DIMO-Network/shared/pkg/http"
	"github.com/DIMO-Network/tesla-oracle/internal/core"
	"github.com/DIMO-Network/tesla-oracle/internal/models"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// decoderFake answers per VIN; a VIN it doesn't know never gets an answer.
type decoderFake struct {
	answers map[string]error
	stuck   chan struct{}
}

func (d decoderFake) DecodeVin(vin, _ string) (*DecodeVinResponse, error) {
	err, ok := d.answers[vin]
	if !ok {
		<-d.stuck
	}
	return &DecodeVinResponse{DeviceDefinitionID: vin}, err
}

// definitionsFake knows every definition but the ones listed as missing.
type definitionsFake struct {
	IdentityAPIService
	missing string
}

func (d definitionsFake) FetchDeviceDefinitionByID(id string) (*models.DeviceDefinition, error) {
	if id == d.missing {
		return &models.DeviceDefinition{}, nil
	}
	return &models.DeviceDefinition{DeviceDefinitionID: id}, nil
}

func TestDecodeTeslaVINs(t *testing.T) {
	logger := zerolog.Nop()
	stuck := make(chan struct{})
	defer close(stuck)
	refused := func(status int) error { return shttp.BuildResponseError(status, errors.New("no")) }
	ts := &TeslaService{
		logger: &logger,
		ddSvc: decoderFake{stuck: stuck, answers: map[string]error{
			"good": nil, "unindexed": nil,
			"unknown": refused(fiber.StatusNotFound), "invalid": refused(fiber.StatusBadRequest),
			"down": refused(fiber.StatusBadGateway), "refused": refused(fiber.StatusUnauthorized),
		}},
		identitySvc: definitionsFake{missing: "unindexed"},
	}
	vins := []string{"stuck", "unindexed", "unknown", "invalid", "down", "refused", "good"}

	start := time.Now()
	got := ts.decodeTeslaVINs(context.Background(), vins, 100*time.Millisecond)

	// Neither a hung decoder nor a definition that never arrives holds up the others.
	require.Less(t, time.Since(start), time.Second)
	require.Len(t, got, len(vins))
	require.ErrorIs(t, got[0].err, core.ErrDecoderUnavailable)
	require.ErrorIs(t, got[1].err, core.ErrDeviceDefinitionNotFound)
	require.ErrorIs(t, got[2].err, core.ErrVINDecoding)
	require.ErrorIs(t, got[3].err, core.ErrVINDecoding)
	require.ErrorIs(t, got[4].err, core.ErrDecoderUnavailable)
	require.ErrorIs(t, got[5].err, core.ErrDecoderUnavailable)
	require.NoError(t, got[6].err)
	require.Equal(t, "good", got[6].definition.DeviceDefinitionID)
}

func TestRefreshError(t *testing.T) {
	refused := func(status int, body string) error {
		return fmt.Errorf("failed to perform request: %w", shttp.BuildResponseError(status,
			fmt.Errorf("received non success status code %d for url https://auth.tesla.com with body: %s", status, body)))
	}
	for _, tt := range []struct {
		name  string
		err   error
		is    error
		ended bool
	}{
		{"Tesla ended the login", refused(fiber.StatusUnauthorized, `{"error":"login_required","error_description":"The refresh_token is invalid"}`), core.ErrTokenRefreshFailed, true},
		{"Tesla is down", refused(fiber.StatusBadGateway, "bad gateway"), core.ErrTokenRefreshFailed, false},
		{"our stored token is too old", core.ErrTokenExpired, core.ErrTokenExpired, false},
		{"we can't decrypt it", core.ErrCredentialDecryption, core.ErrCredentialDecryption, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := refreshError(tt.err)
			require.ErrorIs(t, got, tt.is)
			require.Equal(t, tt.ended, errors.Is(got, core.ErrTeslaLoginEnded))
		})
	}
}
