package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	shttp "github.com/DIMO-Network/shared/pkg/http"
	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/goccy/go-json"
	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog"
	"golang.org/x/oauth2"
)

type TeslaVehicle struct {
	ID        int    `json:"id"`
	VehicleID int    `json:"vehicle_id"`
	VIN       string `json:"vin"`
	State     string `json:"state,omitempty"`
}

type TrunkReqBody struct {
	WhichTrunk string `json:"which_trunk"`
}

//go:generate mockgen -source tesla_fleet_api_service.go -destination mocks/tesla_fleet_api_service_mock.go
type TeslaFleetAPIService interface {
	CompleteTeslaAuthCodeExchange(ctx context.Context, authCode, redirectURI string) (*TeslaAuthCodeResponse, error)
	GetVehicles(ctx context.Context, token string) ([]TeslaVehicle, error)
	GetVehicle(ctx context.Context, token string, vehicleID int) (*TeslaVehicle, error)
	GetLegacyVehicleData(ctx context.Context, token, vin string) (json.RawMessage, error)
	WakeUpVehicle(ctx context.Context, token string, vin string) (*TeslaVehicle, error)
	VirtualKeyConnectionStatus(ctx context.Context, token, vin string) (*VehicleFleetStatus, error)
	SubscribeForTelemetryData(ctx context.Context, token, vin string) error
	UnSubscribeFromTelemetryData(ctx context.Context, token, vin string) error
	GetTelemetrySubscriptionStatus(ctx context.Context, token, vin string) (*VehicleTelemetryStatus, error)
	GetPartnersToken(ctx context.Context) (*PartnersAccessTokenResponse, error)
	RefreshToken(ctx context.Context, refreshToken string) (*RefreshTokenResp, error)
	ExecuteCommand(ctx context.Context, token, vin, command string) error
}

var teslaScopes = []string{"openid", "offline_access", "user_data", "vehicle_device_data", "vehicle_cmds", "vehicle_charging_cmds"}

var legacyVehicleDataEndpoints = strings.Join([]string{
	"charge_state",
	"climate_state",
	"closures_state",
	"drive_state",
	"gui_settings",
	"location_data",
	"charge_schedule_data",
	"preconditioning_schedule_data",
	"vehicle_config",
	"vehicle_state",
	"vehicle_data_combo",
}, ";")

type TeslaResponseWrapper[A any] struct {
	Response   A `json:"response"`
	Pagination struct {
		Next int `json:"next"`
	} `json:"pagination"`
}

// ErrWrongRegion is returned when the Tesla proxy chooses the wrong region for a request.
var ErrWrongRegion = errors.New("tesla: incorrect region")

type TeslaFleetAPIError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	ReferenceID      string `json:"referenceId"`
}

type TeslaAuthCodeResponse struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	Expiry       time.Time `json:"expiry"`
	TokenType    string    `json:"token_type"`
	Region       string    `json:"region"`
}

type PartnersAccessTokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

type fleetStatusResponse struct {
	KeyPairedVINs []string `json:"key_paired_vins"`
	UnpairedVINs  []string `json:"unpaired_vins"`
	VehicleInfo   map[string]struct {
		FirmwareVersion                    string `json:"firmware_version"`
		VehicleCommandProtocolRequired     bool   `json:"vehicle_command_protocol_required"`
		DiscountedDeviceData               bool   `json:"discounted_device_data"`
		FleetTelemetryVersion              string `json:"fleet_telemetry_version"`
		TotalNumberOfKeys                  int    `json:"total_number_of_keys"`
		SafetyScreenStreamingToggleEnabled *bool  `json:"safety_screen_streaming_toggle_enabled"`
	} `json:"vehicle_info"`
}

type VehicleFleetStatus struct {
	KeyPaired                          bool   `json:"key_paired"`
	VehicleCommandProtocolRequired     bool   `json:"vehicle_command_protocol_required"`
	FirmwareVersion                    string `json:"firmware_version,omitempty"`
	DiscountedDeviceData               bool   `json:"discounted_device_data"`
	FleetTelemetryVersion              string `json:"fleet_telemetry_version,omitempty"`
	NumberOfKeys                       int    `json:"number_of_keys,omitempty"` // limit 20
	SafetyScreenStreamingToggleEnabled *bool  `json:"safety_screen_streaming_toggle_enabled,omitempty"`
}

type VehicleTelemetryStatus struct {
	Synced       bool
	Configured   bool
	LimitReached bool
	KeyPaired    bool
}

type SubscribeForTelemetryDataRequest struct {
	VINs   []string               `json:"vins"`
	Config TelemetryConfigRequest `json:"config"`
}

type Interval struct {
	IntervalSeconds int `json:"interval_seconds"`
}

type TelemetryFields map[string]Interval

type TelemetryConfigRequest struct {
	HostName string          `json:"hostname"`
	CA       string          `json:"ca"`
	Fields   TelemetryFields `json:"fields"`
	Port     int             `json:"port"`
}

type TelemetryConfigStatusResponse struct {
	Synced       bool                    `json:"synced"`
	Config       *TelemetryConfigRequest `json:"config"`
	LimitReached bool                    `json:"limit_reached"`
	KeyPaired    bool                    `json:"key_paired"`
}

type SkippedVehicles struct {
	MissingKey          []string `json:"missing_key"`
	UnsupportedHardware []string `json:"unsupported_hardware"`
	UnsupportedFirmware []string `json:"unsupported_firmware"`
	MaxConfigs          []string `json:"max_configs"`
}

type SubscribeForTelemetryDataResponse struct {
	UpdatedVehicles int             `json:"updated_vehicles"`
	SkippedVehicles SkippedVehicles `json:"skipped_vehicles"`
}

type UnSubscribeFromTelemetryDataResponse struct {
	UpdatedVehicles int `json:"updated_vehicles"`
}

type teslaFleetAPIService struct {
	Settings        *config.Settings
	HTTPClient      shttp.ClientWrapper
	TokenHTTPClient shttp.ClientWrapper
	log             *zerolog.Logger
	FleetBase       *url.URL
}

func NewTeslaFleetAPIService(settings *config.Settings, logger *zerolog.Logger) (TeslaFleetAPIService, error) {
	u, err := url.ParseRequestURI(settings.TeslaFleetURL.String())
	if err != nil {
		return nil, err
	}

	var client shttp.ClientWrapper
	if settings.Environment == "local" {
		logger.Warn().Msg("LOCAL ENV - disabling cert verification")
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
		client, err = shttp.NewClientWrapper(u.String(), "", 5*time.Second, nil, true, shttp.WithRetry(3), shttp.WithTransport(tr))
		if err != nil {
			return nil, fmt.Errorf("failed to create Tesla Fleet API client: %w", err)
		}
	} else {
		client, err = shttp.NewClientWrapper(u.String(), "", 5*time.Second, nil, true, shttp.WithRetry(3))
		if err != nil {
			return nil, fmt.Errorf("failed to create Tesla Fleet API client: %w", err)
		}
	}

	// init Partners Token HTTP client
	h := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}
	partnersClient, err := shttp.NewClientWrapper(settings.TeslaTokenURL.String(), "", 5*time.Second, h, false, shttp.WithRetry(3))
	if err != nil {
		return nil, fmt.Errorf("failed to create Tesla Fleet API client: %w", err)
	}

	return &teslaFleetAPIService{
		Settings:        settings,
		HTTPClient:      client,
		TokenHTTPClient: partnersClient,
		log:             logger,
		FleetBase:       u,
	}, nil
}

// CompleteTeslaAuthCodeExchange calls Tesla Fleet API and exchange auth code for a new auth and refresh token
func (t *teslaFleetAPIService) CompleteTeslaAuthCodeExchange(ctx context.Context, authCode, redirectURI string) (*TeslaAuthCodeResponse, error) {
	conf := oauth2.Config{
		ClientID:     t.Settings.TeslaClientID,
		ClientSecret: t.Settings.TeslaClientSecret,
		Endpoint: oauth2.Endpoint{
			TokenURL: t.Settings.TeslaTokenURL.String(),
		},
		RedirectURL: redirectURI,
		Scopes:      teslaScopes,
	}

	ctxTimeout, cancel := context.WithTimeout(ctx, time.Second*30)
	defer cancel()

	// TODO(elffjs): Tesla says on their site that audience is required, but the token always has
	// both na and eu audiences and omitting the parameter results in no errors.
	tok, err := conf.Exchange(ctxTimeout, authCode)
	if err != nil {
		var e *oauth2.RetrieveError
		if errors.As(err, &e) {
			// Log the full Tesla response for debugging
			logEvent := t.log.Error().
				Str("error", e.ErrorCode).
				Str("errorDescription", e.ErrorDescription).
				Str("responseBody", string(e.Body))
			if e.Response != nil {
				logEvent = logEvent.Int("statusCode", e.Response.StatusCode)
			}
			logEvent.Msg("Code exchange failure.")

			// Non-standard error code from Tesla. See RFC 6749.
			if e.ErrorCode == "invalid_auth_code" {
				return nil, ErrInvalidAuthCode
			}
			// Other OAuth errors from Tesla (e.g., invalid_grant, server_error, etc.)
			return nil, fmt.Errorf("%w: %s - %s", ErrTeslaAPICall, e.ErrorCode, e.ErrorDescription)
		}
		// Network/timeout errors or other non-OAuth errors
		return nil, fmt.Errorf("%w: %w", ErrHTTPRequest, err)
	}

	return &TeslaAuthCodeResponse{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		Expiry:       tok.Expiry,
		TokenType:    tok.TokenType,
	}, nil
}

// GetPartnersToken retrieves a partner's access token from the Tesla Fleet API.
func (t *teslaFleetAPIService) GetPartnersToken(ctx context.Context) (*PartnersAccessTokenResponse, error) {
	data := url.Values{}
	data.Set("grant_type", "client_credentials")
	data.Set("client_id", t.Settings.TeslaClientID)
	data.Set("client_secret", t.Settings.TeslaClientSecret)
	data.Set("audience", t.Settings.PartnersTeslaFleetURL)
	data.Set("scope", strings.Join(teslaScopes, " "))

	// we have baseUrl set as whole URI
	resp, err := t.TokenHTTPClient.ExecuteRequest("", http.MethodPost, []byte(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to perform request: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("unexpected status code %d: %s", resp.StatusCode, string(body))
	}

	var tokenResponse PartnersAccessTokenResponse
	if errDecoding := json.NewDecoder(resp.Body).Decode(&tokenResponse); errDecoding != nil {
		return nil, fmt.Errorf("failed to parse response: %w", errDecoding)
	}

	return &tokenResponse, nil
}

// RefreshTokenResp contains the fields we want from the OAuth2 refresh
// token call. We can't use /x/oauth2's struct because they do some weird stuff
// with expires_in.
type RefreshTokenResp struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

func (t *teslaFleetAPIService) RefreshToken(ctx context.Context, refreshToken string) (*RefreshTokenResp, error) {
	t.log.Debug().Msg("Starting RefreshToken method")

	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("client_id", t.Settings.TeslaClientID)
	data.Set("refresh_token", refreshToken)

	// Perform the request
	resp, err := t.TokenHTTPClient.ExecuteRequest("", http.MethodPost, []byte(data.Encode()))
	if err != nil {
		t.log.Error().Err(err).Msg("Failed to perform request")
		return nil, fmt.Errorf("failed to perform request: %w", err)
	}

	// Log response status code
	t.log.Debug().Int("statusCode", resp.StatusCode).Msg("Response status code")

	// Never logged: it holds the new tokens.
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.log.Error().Err(err).Msg("Failed to read response body")
		return nil, fmt.Errorf("error reading response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code %d: %s", resp.StatusCode, string(body))
	}

	var refreshTokenResponse RefreshTokenResp
	if errDecoding := json.Unmarshal(body, &refreshTokenResponse); errDecoding != nil {
		t.log.Error().Err(errDecoding).Msg("Failed to parse response")
		return nil, fmt.Errorf("failed to parse response: %w", errDecoding)
	}

	t.log.Debug().Msg("RefreshToken method completed successfully")
	return &refreshTokenResponse, nil
}

// GetVehicles calls Tesla Fleet API to get a list of vehicles using authorization token
func (t *teslaFleetAPIService) GetVehicles(ctx context.Context, token string) ([]TeslaVehicle, error) {
	out := make([]TeslaVehicle, 0)
	page := 1

	listStart := time.Now()
	for {
		url := t.FleetBase.JoinPath("api/1/vehicles")

		v := url.Query()
		v.Set("page_size", "5")
		v.Set("page", strconv.Itoa(page))
		url.RawQuery = v.Encode()

		body, err := t.performRequest(ctx, url, token, http.MethodGet, nil)
		if err != nil {
			// performRequest already wraps errors appropriately
			return nil, err
		}

		var vehicles TeslaResponseWrapper[[]TeslaVehicle]
		err = json.Unmarshal(body, &vehicles)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid response encountered while fetching user vehicles: %w", ErrTeslaAPICall, err)
		}

		out = append(out, vehicles.Response...)

		if vehicles.Pagination.Next == 0 {
			t.log.Info().Msgf("Took %s to page through %d vehicles.", time.Since(listStart), len(out))
			return out, nil
		}

		page = vehicles.Pagination.Next
	}
}

// GetVehicle calls Tesla Fleet API to get a single vehicle by ID
func (t *teslaFleetAPIService) GetVehicle(ctx context.Context, token string, vehicleID int) (*TeslaVehicle, error) {
	url := t.FleetBase.JoinPath("api/1/vehicles", strconv.Itoa(vehicleID))

	body, err := t.performRequest(ctx, url, token, http.MethodGet, nil)
	if err != nil {
		return nil, fmt.Errorf("could not fetch vehicles for user: %w", err)
	}
	var vehicle TeslaResponseWrapper[TeslaVehicle]
	err = json.Unmarshal(body, &vehicle)
	if err != nil {
		return nil, fmt.Errorf("invalid response encountered while fetching vehicles: %w", err)
	}

	return &vehicle.Response, nil
}

// GetLegacyVehicleData fetches the raw Tesla vehicle_data.response payload for legacy polling.
func (t *teslaFleetAPIService) GetLegacyVehicleData(ctx context.Context, token, vin string) (json.RawMessage, error) {
	u := t.FleetBase.JoinPath("api/1/vehicles", vin, "vehicle_data")
	q := u.Query()
	q.Set("endpoints", legacyVehicleDataEndpoints)
	u.RawQuery = q.Encode()

	path := "/" + u.Path
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}

	resp, err := t.HTTPClient.ExecuteRequestWithAuth(path, http.MethodGet, nil, "Bearer "+token)
	if err != nil {
		var responseErr shttp.ResponseError
		if errors.As(err, &responseErr) {
			switch responseErr.StatusCode {
			case http.StatusRequestTimeout:
				return nil, ErrVehicleUnavailable
			case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
				return nil, ErrFleetAPIUnauthorized
			}
		}
		return nil, fmt.Errorf("%w: %w", ErrHTTPRequest, err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: error reading response body: %v", ErrHTTPRequest, err)
	}

	var wrapped TeslaResponseWrapper[json.RawMessage]
	if err := json.Unmarshal(body, &wrapped); err != nil {
		return nil, fmt.Errorf("%w: invalid response encountered while fetching vehicle data: %w", ErrTeslaAPICall, err)
	}

	return wrapped.Response, nil
}

// WakeUpVehicle Calls Tesla Fleet API to wake a vehicle from sleep and returns the vehicle state
func (t *teslaFleetAPIService) WakeUpVehicle(ctx context.Context, token string, vin string) (*TeslaVehicle, error) {
	url := t.FleetBase.JoinPath("api/1/vehicles", vin, "wake_up")

	body, err := t.performRequest(ctx, url, token, http.MethodPost, nil)
	if err != nil {
		return nil, fmt.Errorf("could not wake vehicle: %w", err)
	}

	var vehicle TeslaResponseWrapper[TeslaVehicle]
	err = json.Unmarshal(body, &vehicle)
	if err != nil {
		return nil, fmt.Errorf("invalid response encountered while waking vehicle: %w", err)
	}

	return &vehicle.Response, nil
}

// TODO(elffjs): This being here is a bad sign.
type partialTeslaClaims struct {
	jwt.RegisteredClaims
	Scopes []string `json:"scp"`
}

const (
	teslaCommandScope  = "vehicle_cmds"
	teslaChargingScope = "vehicle_charging_cmds"
)

type UserDeviceAPIIntegrationsMetadataCommands struct {
	Enabled  []string `json:"enabled"`
	Capable  []string `json:"capable"`
	Disabled []string `json:"disabled"`
}

func (t *teslaFleetAPIService) GetAvailableCommands(token string) (*UserDeviceAPIIntegrationsMetadataCommands, error) {
	var claims partialTeslaClaims
	_, _, err := jwt.NewParser().ParseUnverified(token, &claims)
	if err != nil {
		return nil, fmt.Errorf("couldn't parse JWT: %w", err)
	}

	enabled := []string{TelemetrySubscribe} // TODO(elffjs): Maybe not a safe assumption.
	disabled := []string{}

	if slices.Contains(claims.Scopes, teslaCommandScope) {
		enabled = append(enabled, CommandDoorsLock, CommandDoorsUnlock, CommandTrunkOpen, CommandFrunkOpen)
	} else {
		disabled = append(disabled, CommandDoorsLock, CommandDoorsUnlock, CommandTrunkOpen, CommandFrunkOpen)
	}

	if slices.Contains(claims.Scopes, teslaCommandScope) || slices.Contains(claims.Scopes, teslaChargingScope) {
		enabled = append(enabled, ChargeLimit)
	} else {
		disabled = append(disabled, ChargeLimit)
	}

	return &UserDeviceAPIIntegrationsMetadataCommands{
		Enabled:  enabled,
		Disabled: disabled,
	}, nil
}

func (t *teslaFleetAPIService) VirtualKeyConnectionStatus(ctx context.Context, token, vin string) (*VehicleFleetStatus, error) {
	url := t.FleetBase.JoinPath("api/1/vehicles/fleet_status")

	jsonBody := fmt.Sprintf(`{"vins": [%q]}`, vin)

	body, err := t.performRequest(ctx, url, token, http.MethodPost, []byte(jsonBody))
	if err != nil {
		t.log.Warn().Str("body", jsonBody).Msg("Virtual key status request failure.")
		return nil, fmt.Errorf("error requesting key status: %w", err)
	}

	var keyConn TeslaResponseWrapper[fleetStatusResponse]
	err = json.Unmarshal(body, &keyConn)
	if err != nil {
		return nil, fmt.Errorf("error decoding key status %w", err)
	}

	vi, ok := keyConn.Response.VehicleInfo[vin]
	if !ok {
		// Handle the case where the VIN is not found in the map
		return nil, fmt.Errorf("VIN %s not found in vehicle info map", vin)
	}

	return &VehicleFleetStatus{
		KeyPaired:                          len(keyConn.Response.KeyPairedVINs) == 1,
		FirmwareVersion:                    vi.FirmwareVersion,
		DiscountedDeviceData:               vi.DiscountedDeviceData,
		FleetTelemetryVersion:              vi.FleetTelemetryVersion,
		NumberOfKeys:                       vi.TotalNumberOfKeys,
		VehicleCommandProtocolRequired:     vi.VehicleCommandProtocolRequired,
		SafetyScreenStreamingToggleEnabled: vi.SafetyScreenStreamingToggleEnabled,
	}, nil
}

// This is Jeremy's "Advanced" set of fields and intervals. We will get this out of Go soon.
var fields = TelemetryFields{
	"ACChargingEnergyIn":              {IntervalSeconds: 60},
	"ACChargingPower":                 {IntervalSeconds: 60},
	"AutomaticEmergencyBrakingOff":    {IntervalSeconds: 1},
	"BlindSpotCollisionWarningChime":  {IntervalSeconds: 1},
	"BrickVoltageMax":                 {IntervalSeconds: 300},
	"BrickVoltageMin":                 {IntervalSeconds: 300},
	"CarType":                         {IntervalSeconds: 21599},
	"ChargeAmps":                      {IntervalSeconds: 60},
	"ChargeLimitSoc":                  {IntervalSeconds: 3600},
	"ChargerVoltage":                  {IntervalSeconds: 300},
	"ChargingCableType":               {IntervalSeconds: 300},
	"CruiseFollowDistance":            {IntervalSeconds: 60},
	"CruiseSetSpeed":                  {IntervalSeconds: 60},
	"CurrentLimitMph":                 {IntervalSeconds: 1},
	"DCChargingEnergyIn":              {IntervalSeconds: 60},
	"DCChargingPower":                 {IntervalSeconds: 60},
	"DetailedChargeState":             {IntervalSeconds: 60},
	"DoorState":                       {IntervalSeconds: 1},
	"EmergencyLaneDepartureAvoidance": {IntervalSeconds: 1},
	"EnergyRemaining":                 {IntervalSeconds: 60},
	"EstBatteryRange":                 {IntervalSeconds: 300},
	"FastChargerPresent":              {IntervalSeconds: 300},
	"FdWindow":                        {IntervalSeconds: 1},
	"ForwardCollisionWarning":         {IntervalSeconds: 1},
	"FpWindow":                        {IntervalSeconds: 1},
	"GuestModeEnabled":                {IntervalSeconds: 3600},
	"IdealBatteryRange":               {IntervalSeconds: 20},
	"LaneDepartureAvoidance":          {IntervalSeconds: 1},
	"Location":                        {IntervalSeconds: 1},
	"Locked":                          {IntervalSeconds: 300},
	"Odometer":                        {IntervalSeconds: 300},
	"OutsideTemp":                     {IntervalSeconds: 60},
	"RdWindow":                        {IntervalSeconds: 1},
	"RpWindow":                        {IntervalSeconds: 1},
	"Soc":                             {IntervalSeconds: 60},
	"SoftwareUpdateVersion":           {IntervalSeconds: 21599},
	"SpeedLimitWarning":               {IntervalSeconds: 1},
	"TpmsPressureFl":                  {IntervalSeconds: 300},
	"TpmsPressureFr":                  {IntervalSeconds: 300},
	"TpmsPressureRl":                  {IntervalSeconds: 300},
	"TpmsPressureRr":                  {IntervalSeconds: 300},
	"Trim":                            {IntervalSeconds: 21599},
	"VehicleName":                     {IntervalSeconds: 21599},
	"VehicleSpeed":                    {IntervalSeconds: 20},
	"Version":                         {IntervalSeconds: 21599},
}

type TeslaSubscriptionErrorType int

const (
	KeyUnpaired TeslaSubscriptionErrorType = iota
	UnsupportedVehicle
	UnsupportedFirmware
	MaxConfigs
)

// TeslaSubscriptionError is an error containing text suitable for showing to the user.
// It indicates user error.
type TeslaSubscriptionError struct {
	internal string
	Type     TeslaSubscriptionErrorType
}

func (e *TeslaSubscriptionError) Error() string {
	return e.internal
}

func (t *teslaFleetAPIService) SubscribeForTelemetryData(ctx context.Context, token string, vin string) error {
	url := t.FleetBase.JoinPath("api/1/vehicles/fleet_telemetry_config")

	r := SubscribeForTelemetryDataRequest{
		VINs: []string{vin},
		Config: TelemetryConfigRequest{
			HostName: t.Settings.TeslaTelemetryHostName,
			CA:       t.Settings.TeslaTelemetryCACertificate,
			Port:     t.Settings.TeslaTelemetryPort,
			Fields:   fields,
		},
	}

	b, err := json.Marshal(r)
	if err != nil {
		return err
	}

	body, err := t.performRequest(ctx, url, token, http.MethodPost, b)
	if err != nil {
		return err
	}

	var subResp TeslaResponseWrapper[SubscribeForTelemetryDataResponse]
	err = json.Unmarshal(body, &subResp)
	if err != nil {
		return err
	}

	if subResp.Response.UpdatedVehicles == 1 {
		return nil
	}

	if slices.Contains(subResp.Response.SkippedVehicles.MissingKey, vin) {
		return &TeslaSubscriptionError{internal: "virtual key not added to vehicle", Type: KeyUnpaired}
	}

	if slices.Contains(subResp.Response.SkippedVehicles.UnsupportedHardware, vin) {
		return &TeslaSubscriptionError{internal: "vehicle hardware not supported", Type: UnsupportedVehicle}
	}

	if slices.Contains(subResp.Response.SkippedVehicles.UnsupportedFirmware, vin) {
		return &TeslaSubscriptionError{internal: "vehicle firmware not supported", Type: UnsupportedFirmware}
	}

	if slices.Contains(subResp.Response.SkippedVehicles.MaxConfigs, vin) {
		return &TeslaSubscriptionError{internal: "vehicle has the maximum number of telemetry configurations", Type: MaxConfigs}
	}

	return nil
}

func (t *teslaFleetAPIService) UnSubscribeFromTelemetryData(ctx context.Context, token, vin string) error {
	// Construct the URL for the DELETE request
	url := t.FleetBase.JoinPath("api/1/vehicles", vin, "fleet_telemetry_config")

	// Perform the DELETE request
	body, err := t.performRequest(ctx, url, token, http.MethodDelete, nil)
	if err != nil {
		return fmt.Errorf("failed to unsubscribe from telemetry data: %w", err)
	}

	// Parse the response body
	var response TeslaResponseWrapper[UnSubscribeFromTelemetryDataResponse]

	err = json.Unmarshal(body, &response)
	if err != nil {
		return fmt.Errorf("failed to parse response body: %w", err)
	}

	// Tesla removed nothing: the vehicle had no telemetry config for this app.
	if response.Response.UpdatedVehicles == 0 {
		return ErrNoTelemetryConfig
	}

	// Check if the response indicates success
	if response.Response.UpdatedVehicles != 1 {
		return fmt.Errorf("unexpected response: updated_vehicles=%d", response.Response.UpdatedVehicles)
	}

	// Return nil if successful
	return nil
}

func (t *teslaFleetAPIService) GetTelemetrySubscriptionStatus(ctx context.Context, token, vin string) (*VehicleTelemetryStatus, error) {
	u := t.FleetBase.JoinPath("api/1/vehicles", vin, "fleet_telemetry_config")

	body, err := t.performRequest(ctx, u, token, http.MethodGet, nil)
	if err != nil {
		return nil, err
	}

	var statResp TeslaResponseWrapper[TelemetryConfigStatusResponse]
	err = json.Unmarshal(body, &statResp)
	if err != nil {
		return nil, err
	}

	return &VehicleTelemetryStatus{
		KeyPaired:    statResp.Response.KeyPaired,
		Synced:       statResp.Response.Synced,
		Configured:   statResp.Response.Config != nil,
		LimitReached: statResp.Response.LimitReached,
	}, nil
}

var ErrFleetAPIUnauthorized = errors.New("unauthorized")

// ErrNoTelemetryConfig means Tesla had no telemetry config to delete for the vehicle.
var ErrNoTelemetryConfig = errors.New("vehicle has no telemetry config")

// performRequest a helper function for making http requests, it adds a timeout context and parses error response
func (t *teslaFleetAPIService) performRequest(ctx context.Context, url *url.URL, token, method string, body []byte) ([]byte, error) {

	resp, err := t.HTTPClient.ExecuteRequestWithAuth("/"+url.Path, method, body, "Bearer "+token)
	if err != nil {
		// The client answers every refusal with an error of its own.
		var responseErr shttp.ResponseError
		if errors.As(err, &responseErr) {
			switch responseErr.StatusCode {
			case http.StatusUnauthorized, http.StatusForbidden:
				return nil, fmt.Errorf("%w: %w: %w", ErrHTTPRequest, ErrFleetAPIUnauthorized, err)
			case http.StatusMisdirectedRequest:
				return nil, fmt.Errorf("%w: %w: %w", ErrHTTPRequest, ErrWrongRegion, err)
			}
		}
		return nil, fmt.Errorf("%w: %w", ErrHTTPRequest, err)
	}

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusMisdirectedRequest {
			return nil, ErrWrongRegion
		}
		if typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil {
			return nil, fmt.Errorf("%w: status code %d and unparseable content type %q: %w", ErrTeslaAPICall, resp.StatusCode, resp.Header.Get("Content-Type"), err)
		} else if typ != "application/json" {
			return nil, fmt.Errorf("%w: status code %d and non-JSON content type %s", ErrTeslaAPICall, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: error reading response body: %v", ErrHTTPRequest, err)
		}
		var errBody TeslaFleetAPIError
		if err := json.Unmarshal(b, &errBody); err != nil {
			return nil, fmt.Errorf("%w: couldn't parse Tesla error response body: %v", ErrTeslaAPICall, err)
		}
		t.log.Info().Int("code", resp.StatusCode).Str("error", errBody.Error).Str("errorDescription", errBody.ErrorDescription).Str("url", url.String()).Msg("Tesla error.")

		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			return nil, ErrFleetAPIUnauthorized
		}

		return nil, fmt.Errorf("%w: %s", ErrTeslaAPICall, errBody.Error)
	}

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: error reading response body: %v", ErrHTTPRequest, err)
	}

	return b, nil
}

// ExecuteCommand executes a Tesla vehicle command based on the command type
func (t *teslaFleetAPIService) ExecuteCommand(ctx context.Context, token, vin, command string) error {
	var url *url.URL
	var requestBody []byte
	var err error

	baseURL := t.FleetBase.JoinPath("api/1/vehicles", vin, "command")

	// Map command to Tesla API endpoint and prepare request body if needed
	switch command {
	case CommandDoorsLock:
		url = baseURL.JoinPath("door_lock")
	case CommandDoorsUnlock:
		url = baseURL.JoinPath("door_unlock")
	case CommandChargeStart:
		url = baseURL.JoinPath("charge_start")
	case CommandChargeStop:
		url = baseURL.JoinPath("charge_stop")
	case CommandTrunkOpen:
		url = baseURL.JoinPath("actuate_trunk")
		trunkReq := TrunkReqBody{WhichTrunk: "rear"}
		requestBody, err = json.Marshal(trunkReq)
		if err != nil {
			return fmt.Errorf("failed to marshal trunk request: %w", err)
		}
	case CommandFrunkOpen:
		url = baseURL.JoinPath("actuate_trunk")
		frunkReq := TrunkReqBody{WhichTrunk: "front"}
		requestBody, err = json.Marshal(frunkReq)
		if err != nil {
			return fmt.Errorf("failed to marshal frunk request: %w", err)
		}
	default:
		return fmt.Errorf("unsupported command: %s", command)
	}

	_, err = t.performRequest(ctx, url, token, http.MethodPost, requestBody)
	if err != nil {
		return fmt.Errorf("failed to execute command %s: %w", command, err)
	}

	return nil
}
