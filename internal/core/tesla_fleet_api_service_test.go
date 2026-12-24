package core

import (
	"bytes"
	"context"
	"fmt"
	"github.com/rs/zerolog"
	"net/http"
	"net/url"
	"os"
	"testing"

	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/suite"
)

const mockTeslaFleetBaseURL = "https://fleet-mock-api.dimo.zone"

type TeslaFleetAPIServiceTestSuite struct {
	suite.Suite
	ctx      context.Context
	SUT      TeslaFleetAPIService
	settings *config.Settings
}

func (t *TeslaFleetAPIServiceTestSuite) SetupSuite() {
	t.ctx = context.Background()
	logger := zerolog.New(os.Stdout).With().
		Timestamp().
		Str("app", "tesla-oracle").
		Logger()
	fleetUrl, _ := url.ParseRequestURI(mockTeslaFleetBaseURL)
	t.settings = &config.Settings{TeslaFleetURL: *fleetUrl, TeslaTelemetryCACertificate: "Ca-Cert", TeslaTelemetryPort: 443, TeslaTelemetryHostName: "tel.dimo.com"}

	var err error
	t.SUT, err = NewTeslaFleetAPIService(t.settings, &logger)
	t.Require().NoError(err)
}

func TestTeslaFleetAPIServiceTestSuite(t *testing.T) {
	suite.Run(t, new(TeslaFleetAPIServiceTestSuite))
}

func (t *TeslaFleetAPIServiceTestSuite) TestSubscribeForTelemetryData() {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	token := "someToken"
	vin := "RandomVin"

	baseURL := mockTeslaFleetBaseURL
	u := fmt.Sprintf("%s/api/1/vehicles/fleet_telemetry_config", baseURL)

	respBody := TeslaResponseWrapper[SubscribeForTelemetryDataResponse]{
		Response: SubscribeForTelemetryDataResponse{
			UpdatedVehicles: 1,
			SkippedVehicles: SkippedVehicles{},
		},
	}

	jsonResp, err := httpmock.NewJsonResponder(http.StatusOK, respBody)
	t.Require().NoError(err)
	httpmock.RegisterResponder(http.MethodPost, u, jsonResp)

	err = t.SUT.SubscribeForTelemetryData(t.ctx, token, vin)

	t.Require().NoError(err)
}

func (t *TeslaFleetAPIServiceTestSuite) TestSubscribeForTelemetryData_Errror_Cases() {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	vin := "RandomVin"
	tests := []struct {
		response      TeslaResponseWrapper[SubscribeForTelemetryDataResponse]
		expectedError string
	}{
		{
			response: TeslaResponseWrapper[SubscribeForTelemetryDataResponse]{
				Response: SubscribeForTelemetryDataResponse{
					UpdatedVehicles: 0,
					SkippedVehicles: SkippedVehicles{
						MissingKey:          []string{vin},
						UnsupportedHardware: nil,
						UnsupportedFirmware: nil,
					},
				},
			},
			expectedError: "virtual key not added to vehicle",
		},
		{
			response: TeslaResponseWrapper[SubscribeForTelemetryDataResponse]{
				Response: SubscribeForTelemetryDataResponse{
					UpdatedVehicles: 0,
					SkippedVehicles: SkippedVehicles{
						MissingKey:          nil,
						UnsupportedHardware: []string{vin},
						UnsupportedFirmware: nil,
					},
				},
			},
			expectedError: "vehicle hardware not supported",
		},
		{
			response: TeslaResponseWrapper[SubscribeForTelemetryDataResponse]{
				Response: SubscribeForTelemetryDataResponse{
					UpdatedVehicles: 0,
					SkippedVehicles: SkippedVehicles{
						MissingKey:          nil,
						UnsupportedHardware: nil,
						UnsupportedFirmware: []string{vin},
					},
				},
			},
			expectedError: "vehicle firmware not supported",
		},
	}

	for _, tst := range tests {
		token := "someToken"

		baseURL := mockTeslaFleetBaseURL
		u := fmt.Sprintf("%s/api/1/vehicles/fleet_telemetry_config", baseURL)

		responder, err := httpmock.NewJsonResponder(http.StatusOK, tst.response)
		t.Require().NoError(err)
		httpmock.RegisterResponder(http.MethodPost, u, responder)

		err = t.SUT.SubscribeForTelemetryData(t.ctx, token, vin)

		t.EqualError(err, tst.expectedError)
	}
}

// The shared HTTP client turns every refusal into its own error; what Tesla meant by it
// must still be readable.
func (t *TeslaFleetAPIServiceTestSuite) TestRefusalsKeepTheirMeaning() {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	u := fmt.Sprintf("%s/api/1/vehicles/fleet_status", mockTeslaFleetBaseURL)

	for _, tt := range []struct {
		status int
		want   error
		not    error
	}{
		{http.StatusUnauthorized, ErrFleetAPIUnauthorized, ErrWrongRegion},
		{http.StatusForbidden, ErrFleetAPIUnauthorized, ErrWrongRegion},
		{http.StatusMisdirectedRequest, ErrWrongRegion, ErrFleetAPIUnauthorized},
		{http.StatusNotFound, ErrHTTPRequest, ErrFleetAPIUnauthorized},
	} {
		t.Run(http.StatusText(tt.status), func() {
			httpmock.RegisterResponder(http.MethodPost, u, httpmock.NewStringResponder(tt.status, `{"error":"no"}`))
			_, err := t.SUT.VirtualKeyConnectionStatus(t.ctx, "someToken", "RandomVin")
			t.Require().ErrorIs(err, tt.want)
			t.Require().ErrorIs(err, ErrHTTPRequest)
			t.Require().NotErrorIs(err, tt.not)
		})
	}
}

func (t *TeslaFleetAPIServiceTestSuite) TestRefreshTokenLogsNoTokens() {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder(http.MethodPost, "https://token.example/token", httpmock.NewStringResponder(http.StatusOK,
		`{"access_token":"new-access","refresh_token":"new-refresh","expires_in":300}`))

	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	settings := *t.settings
	tokenURL, _ := url.Parse("https://token.example/token")
	settings.TeslaTokenURL = *tokenURL
	sut, err := NewTeslaFleetAPIService(&settings, &logger)
	t.Require().NoError(err)

	tokens, err := sut.RefreshToken(t.ctx, "old-refresh")
	t.Require().NoError(err)
	t.Require().Equal("new-access", tokens.AccessToken)
	t.Require().NotRegexp("old-refresh|new-access|new-refresh", logs.String())
}
