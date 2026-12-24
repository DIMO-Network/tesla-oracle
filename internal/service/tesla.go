package service

import (
	"bytes"
	"context"
	er "errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	shttp "github.com/DIMO-Network/shared/pkg/http"
	"github.com/DIMO-Network/shared/pkg/logfields"
	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/DIMO-Network/tesla-oracle/internal/core"
	"github.com/DIMO-Network/tesla-oracle/internal/models"
	"github.com/DIMO-Network/tesla-oracle/internal/repository"
	dbmodels "github.com/DIMO-Network/tesla-oracle/models"
	"github.com/aarondl/null/v8"
	"github.com/ethereum/go-ethereum/common"
	"github.com/friendsofgo/errors"
	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog"
)

type TeslaService struct {
	settings      *config.Settings
	logger        *zerolog.Logger
	repositories  *repository.Repositories
	fleetAPISvc   core.TeslaFleetAPIService
	identitySvc   IdentityAPIService
	ddSvc         DeviceDefinitionsAPIService
	pollScheduler LegacyPollScheduler
	authManager   core.TeslaTokenManager
}

func NewTeslaService(settings *config.Settings, logger *zerolog.Logger, repositories *repository.Repositories, fleetAPISvc core.TeslaFleetAPIService, identitySvc IdentityAPIService, ddSvc DeviceDefinitionsAPIService, pollScheduler LegacyPollScheduler, authManager core.TeslaTokenManager) *TeslaService {
	return &TeslaService{
		settings:      settings,
		logger:        logger,
		repositories:  repositories,
		fleetAPISvc:   fleetAPISvc,
		identitySvc:   identitySvc,
		ddSvc:         ddSvc,
		pollScheduler: pollScheduler,
		authManager:   authManager,
	}
}

// SubscribeToTelemetry handles the complete telemetry subscription workflow
func (ts *TeslaService) SubscribeToTelemetry(ctx context.Context, tokenID int64, walletAddress common.Address) error {
	// Validate dev license
	if walletAddress != ts.settings.MobileAppDevLicense {
		return core.ErrDevLicenseNotAllowed
	}

	// Get synthetic device
	sd, err := ts.repositories.Vehicle.GetSyntheticDeviceByTokenID(ctx, tokenID)
	if err != nil {
		return fmt.Errorf("%w: %s", core.ErrSyntheticDeviceNotFound, err.Error())
	}

	// Start streaming or polling
	err = ts.startStreamingOrPolling(ctx, sd, tokenID)
	if err != nil {
		return err
	}

	// Update subscription status
	err = ts.repositories.Vehicle.UpdateSyntheticDeviceSubscriptionStatus(ctx, sd, "active")
	if err != nil {
		ts.logger.Err(err).Msg("Failed to update subscription status.")
		return fmt.Errorf("%w: %s", core.ErrSubscriptionStatusUpdate, err.Error())
	}

	return nil
}

// StartVehicleDataFlow handles the complete data flow startup workflow
func (ts *TeslaService) StartVehicleDataFlow(ctx context.Context, tokenID int64, walletAddress common.Address) error {
	// Validate vehicle ownership
	err := ts.validateVehicleOwnership(tokenID, walletAddress)
	if err != nil {
		return err
	}

	// Get synthetic device
	sd, err := ts.repositories.Vehicle.GetSyntheticDeviceByTokenID(ctx, tokenID)
	if err != nil {
		return fmt.Errorf("%w: %s", core.ErrSyntheticDeviceNotFound, err.Error())
	}

	// Start streaming or polling
	return ts.startStreamingOrPolling(ctx, sd, tokenID)
}

// EnsureVehicleDataFlow ensures a vehicle has active data flow enabled. It is an
// operator path that bypasses wallet validation and repairs local status after
// a successful enablement.
func (ts *TeslaService) EnsureVehicleDataFlow(ctx context.Context, tokenID int64) error {
	sd, err := ts.repositories.Vehicle.GetSyntheticDeviceByTokenID(ctx, tokenID)
	if err != nil {
		return fmt.Errorf("%w: %s", core.ErrSyntheticDeviceNotFound, err.Error())
	}

	accessToken, err := ts.authManager.GetOrRefreshAccessToken(ctx, sd)
	if err != nil {
		return err
	}

	resp, err := ts.decideOnAction(ctx, sd, accessToken, tokenID)
	if err != nil {
		return err
	}

	switch resp.Action {
	case ActionSetTelemetryConfig:
		subStatus, err := ts.fleetAPISvc.GetTelemetrySubscriptionStatus(ctx, accessToken, sd.Vin)
		if err != nil {
			ts.logger.Err(err).Msg("Error checking telemetry subscription status")
			return fmt.Errorf("%w: %s", core.ErrTelemetryConfigFailed, err.Error())
		}

		ts.logger.Debug().
			Interface("subStatus", subStatus).
			Str("vin", sd.Vin).
			Msg("Fetched telemetry subscription status")

		if subStatus.LimitReached {
			return core.ErrTelemetryLimitReached
		}

		if !subStatus.Configured {
			if err := ts.fleetAPISvc.SubscribeForTelemetryData(ctx, accessToken, sd.Vin); err != nil {
				ts.logger.Err(err).Msg("Error registering for telemetry")
				return fmt.Errorf("%w: %s", core.ErrTelemetryConfigFailed, err.Error())
			}
		}
	case ActionStartPolling:
		if err := ts.startLegacyPolling(ctx, sd); err != nil {
			return err
		}
	default:
		return core.ErrTelemetryNotReady
	}

	if sd.SubscriptionStatus.String == "active" {
		return nil
	}

	err = ts.repositories.Vehicle.UpdateSyntheticDeviceSubscriptionStatus(ctx, sd, "active")
	if err != nil {
		ts.logger.Err(err).Msg("Failed to update subscription status.")
		return fmt.Errorf("%w: %s", core.ErrSubscriptionStatusUpdate, err.Error())
	}

	return nil
}

// UnsubscribeFromTelemetry handles the complete telemetry unsubscription workflow
func (ts *TeslaService) UnsubscribeFromTelemetry(ctx context.Context, tokenID int64, walletAddress common.Address) error {
	// Validate dev license
	if walletAddress != ts.settings.MobileAppDevLicense {
		return core.ErrDevLicenseNotAllowed
	}

	// Get partners token
	partnersTokenResp, err := ts.fleetAPISvc.GetPartnersToken(ctx)
	if err != nil {
		ts.logger.Err(err).Msg("Failed to get partners token.")
		return fmt.Errorf("%w: %s", core.ErrPartnersToken, err.Error())
	}

	if partnersTokenResp.AccessToken == "" {
		return core.ErrPartnersToken
	}

	// Fetch vehicle
	vehicle, err := ts.fetchVehicle(tokenID)
	if err != nil {
		return err
	}

	// Get synthetic device
	device, err := ts.repositories.Vehicle.GetSyntheticDeviceByAddress(ctx, common.HexToAddress(vehicle.SyntheticDevice.Address))
	if err != nil {
		ts.logger.Err(err).Msg("Failed to find synthetic device.")
		return fmt.Errorf("%w: %s", core.ErrSyntheticDeviceNotFound, err.Error())
	}

	// Several vehicle NFTs can each hold a connection to the same car, and Tesla keeps
	// one telemetry config per VIN for this app. Deleting it while another connection
	// is still live would stop that connection's data too, so only this row goes inactive.
	otherLive, err := ts.countOtherLiveConnections(ctx, device)
	if err != nil {
		ts.logger.Err(err).Str("vin", device.Vin).Msg("Failed to look up the car's other connections.")
		return fmt.Errorf("%w: %s", core.ErrTelemetryUnsubscribe, err.Error())
	}

	if otherLive > 0 {
		ts.logger.Info().
			Str("vin", device.Vin).
			Int64("vehicleTokenId", tokenID).
			Int("otherLiveConnections", otherLive).
			Msg("Keeping the car's Tesla telemetry config: another connection is still live.")
	} else {
		err = ts.fleetAPISvc.UnSubscribeFromTelemetryData(ctx, partnersTokenResp.AccessToken, device.Vin)
		switch {
		case errors.Is(err, core.ErrNoTelemetryConfig):
			// Nothing streams to us for this car, so there is nothing to stop.
			ts.logger.Info().Str("vin", device.Vin).Int64("vehicleTokenId", tokenID).Msg("The car had no Tesla telemetry config to delete.")
		case err != nil:
			ts.logger.Err(err).Str("vin", device.Vin).Msg("Failed to unsubscribe from telemetry data")
			return fmt.Errorf("%w: %s", core.ErrTelemetryUnsubscribe, err.Error())
		}
	}

	// Update subscription status
	err = ts.repositories.Vehicle.UpdateSyntheticDeviceSubscriptionStatus(ctx, device, "inactive")
	if err != nil {
		ts.logger.Err(err).Msg("Failed to update subscription status.")
		return fmt.Errorf("%w: %s", core.ErrSubscriptionStatusUpdate, err.Error())
	}

	return nil
}

// countOtherLiveConnections counts the connections to device's car, other than
// device itself, that haven't been unsubscribed. A connection is live unless its
// status is "inactive": onboarding leaves it "pending" and only the backend's
// subscribe call makes it "active", so most connections that stream are "pending".
// GetSyntheticDevicesByVIN already skips rows whose SD was burned.
func (ts *TeslaService) countOtherLiveConnections(ctx context.Context, device *dbmodels.SyntheticDevice) (int, error) {
	connections, err := ts.repositories.Vehicle.GetSyntheticDevicesByVIN(ctx, device.Vin)
	if err != nil {
		return 0, err
	}

	count := 0
	for _, other := range connections {
		if bytes.Equal(other.Address, device.Address) {
			continue
		}
		if other.SubscriptionStatus.Valid && other.SubscriptionStatus.String == "inactive" {
			continue
		}
		count++
	}
	return count, nil
}

// ProcessAuthCodeExchange handles complete auth code exchange and validation flow
func (ts *TeslaService) ProcessAuthCodeExchange(ctx context.Context, authCode, redirectURI string, requiredScopes []string) (*core.TeslaAuthCodeResponse, error) {
	// Exchange auth code for tokens
	teslaAuth, err := ts.fleetAPISvc.CompleteTeslaAuthCodeExchange(ctx, authCode, redirectURI)
	if err != nil {
		// Return specific errors as-is so they can be properly translated by the controller
		if errors.Is(err, core.ErrInvalidAuthCode) || errors.Is(err, core.ErrTeslaAPICall) || errors.Is(err, core.ErrHTTPRequest) {
			return nil, err
		}
		// Wrap any other unexpected errors (preserve full error chain with %w: %w for Go 1.20+)
		return nil, fmt.Errorf("%w: %w", core.ErrCredentialStore, err)
	}

	// Validate refresh token is present
	if teslaAuth.RefreshToken == "" {
		return nil, fmt.Errorf("%w: code exchange did not return a refresh token", core.ErrCredentialStore)
	}

	// Validate token has required scopes (already returns core errors)
	if err := ts.validateAccessTokenWithScopes(teslaAuth.AccessToken, requiredScopes); err != nil {
		return nil, err
	}

	return teslaAuth, nil
}

// processVehicleOnboarding handles onboarding record creation for a vehicle
func (ts *TeslaService) processVehicleOnboarding(ctx context.Context, vin string, externalID int, deviceDefinitionID string) error {
	// Check/create onboarding record
	record, err := ts.repositories.Onboarding.GetOnboardingByVin(ctx, vin)
	if err != nil {
		if !errors.Is(err, repository.ErrOnboardingVehicleNotFound) {
			ts.logger.Err(err).Str("vin", vin).Msg("Failed to fetch onboarding record.")
		}
	}

	if record == nil {
		err = ts.repositories.Onboarding.InsertOnboarding(ctx, &dbmodels.Onboarding{
			Vin:                vin,
			DeviceDefinitionID: null.String{String: deviceDefinitionID, Valid: true},
			OnboardingStatus:   23, // OnboardingStatusVendorValidationSuccess
			ExternalID:         null.String{String: strconv.Itoa(externalID), Valid: true},
		})
		if err != nil {
			return fmt.Errorf("%w: %s", core.ErrOnboardingRecordCreation, err.Error())
		}
	}

	return nil
}

// CompleteOAuthFlow handles the complete OAuth flow including vehicle list processing
func (ts *TeslaService) CompleteOAuthFlow(ctx context.Context, walletAddress common.Address, teslaAuth *core.TeslaAuthCodeResponse, withOnboarding bool, updateDBCredentials bool) ([]models.TeslaVehicleRes, error) {
	// Get vehicle list from Tesla
	vehicles, err := ts.fleetAPISvc.GetVehicles(ctx, teslaAuth.AccessToken)
	if err != nil {
		if errors.Is(err, core.ErrWrongRegion) {
			return nil, fmt.Errorf("%w: region detection failed", core.ErrOAuthVehiclesFetch)
		}
		return nil, fmt.Errorf("%w: %s", core.ErrOAuthVehiclesFetch, err.Error())
	}

	// Store credentials in cache, with the VINs this Tesla login can see: onboarding
	// accepts only those.
	vins := make([]string, 0, len(vehicles))
	for _, v := range vehicles {
		vins = append(vins, v.VIN)
	}
	creds := &repository.Credential{
		AccessToken:   teslaAuth.AccessToken,
		RefreshToken:  teslaAuth.RefreshToken,
		AccessExpiry:  teslaAuth.Expiry,
		RefreshExpiry: time.Now().AddDate(0, 3, 0),
		VINs:          vins,
	}
	if err := ts.repositories.Credential.Store(ctx, walletAddress, creds); err != nil {
		return nil, fmt.Errorf("%w: %s", core.ErrCredentialStore, err.Error())
	}

	// Reauthentication writes the new tokens only to devices the caller owns.
	var ownedVehicleTokenIDs map[int64]bool
	if updateDBCredentials {
		ownedVehicles, err := ts.identitySvc.FetchVehiclesByWalletAddress(walletAddress.String())
		if err != nil {
			return nil, fmt.Errorf("failed to fetch vehicles owned by %s: %w", walletAddress.String(), err)
		}
		ownedVehicleTokenIDs = make(map[int64]bool, len(ownedVehicles))
		for _, vehicle := range ownedVehicles {
			ownedVehicleTokenIDs[vehicle.TokenID] = true
		}
	}

	// Before anything slow: a connected car needs its new tokens even while its VIN, or
	// another one, can't be decoded.
	if updateDBCredentials {
		for _, vin := range vins {
			ts.updateOwnedDeviceCredentials(ctx, vin, ownedVehicleTokenIDs, creds)
		}
	}

	// Process each vehicle
	response := make([]models.TeslaVehicleRes, 0, len(vehicles))
	skipped := 0
	var skippedErr error
	decoded := ts.decodeTeslaVINs(ctx, vins, maxDecodeTime)
	for i, v := range vehicles {
		ddRes, err := decoded[i].definition, decoded[i].err
		if err != nil {
			ts.logger.Err(err).Str("vin", v.VIN).Msg("Failed to decode Tesla VIN.")
			if updateDBCredentials {
				// Its tokens are stored, so it's in the answer. Left out, it would read as
				// a car the Tesla account doesn't have.
				response = append(response, models.TeslaVehicleRes{ExternalID: strconv.Itoa(v.ID), VIN: v.VIN})
				continue
			}
			// One car we can't read doesn't hide the others on the account. If none can be
			// read, an outage says more than a car we don't support.
			skipped++
			if skippedErr == nil || errors.Is(err, core.ErrDecoderUnavailable) {
				skippedErr = err
			}
			continue
		}

		// Handle onboarding if requested
		if withOnboarding {
			if err := ts.processVehicleOnboarding(ctx, v.VIN, v.ID, ddRes.DeviceDefinitionID); err != nil {
				return nil, err
			}
		}

		// Build response
		response = append(response, models.TeslaVehicleRes{
			ExternalID: strconv.Itoa(v.ID),
			VIN:        v.VIN,
			Definition: models.DeviceDefinitionRes{
				Make:               ddRes.Manufacturer.Name,
				Model:              ddRes.Model,
				Year:               ddRes.Year,
				DeviceDefinitionID: ddRes.DeviceDefinitionID,
			},
		})
	}

	if skipped > 0 {
		ts.logger.Warn().Int("skipped", skipped).Int("cars", len(vehicles)).Msg("Left cars out of a Tesla account's list.")
	}
	if len(response) == 0 && skippedErr != nil {
		return nil, skippedErr
	}

	return response, nil
}

// updateOwnedDeviceCredentials stores creds on the synthetic devices for vin whose
// vehicle the caller owns. Several wallets can mint the same VIN, each with its own
// row, so picking a row by VIN alone can hand one account's tokens to another.
func (ts *TeslaService) updateOwnedDeviceCredentials(ctx context.Context, vin string, ownedVehicleTokenIDs map[int64]bool, creds *repository.Credential) {
	devices, err := ts.repositories.Vehicle.GetSyntheticDevicesByVins(ctx, []string{vin})
	if err != nil {
		ts.logger.Warn().Err(err).Str("vin", vin).Msg("Failed to get synthetic devices for credential update, skipping.")
		return
	}

	updated := 0
	for _, sd := range devices {
		if !sd.VehicleTokenID.Valid || !ownedVehicleTokenIDs[int64(sd.VehicleTokenID.Int)] {
			continue
		}
		if err := ts.repositories.Vehicle.UpdateSyntheticDeviceCredentials(ctx, sd, creds); err != nil {
			ts.logger.Warn().Err(err).Str("vin", vin).Int("vehicleTokenId", sd.VehicleTokenID.Int).Msg("Failed to update synthetic device credentials.")
			continue
		}
		updated++
	}

	if updated == 0 {
		ts.logger.Warn().Str("vin", vin).Int("devices", len(devices)).Msg("No synthetic device for this VIN belongs to the caller, skipping credential update.")
	}
}

// GetVehicleStatus handles the complete vehicle status check workflow
func (ts *TeslaService) GetVehicleStatus(ctx context.Context, tokenID int64, requiredScopes []string) (*models.StatusDecision, error) {
	// Get synthetic device
	sd, err := ts.repositories.Vehicle.GetSyntheticDeviceByTokenID(ctx, tokenID)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", core.ErrSyntheticDeviceNotFound, err.Error())
	}

	// Check if we have access token
	if sd == nil || sd.AccessToken.String == "" || sd.RefreshToken.String == "" {
		return nil, core.ErrNoCredentials
	}

	// Get or refresh access token
	accessToken, err := ts.authManager.GetOrRefreshAccessToken(ctx, sd)
	if err != nil {
		// Check if this is a token refresh error (either token expired or refresh failed)
		if er.Is(err, core.ErrTokenExpired) || (!er.Is(err, core.ErrCredentialDecryption) && !er.Is(err, core.ErrNoCredentials)) {
			decision, decisionErr := TokenRefreshDecisionTree(err)
			if decisionErr == nil {
				return decision, nil
			}
		}
		return nil, err
	}

	// Validate access token has required scopes
	if len(requiredScopes) > 0 {
		if err := ts.validateAccessTokenWithScopes(accessToken, requiredScopes); err != nil {
			return &models.StatusDecision{
				Action:  ActionMissingScopes,
				Message: MessageGenericLoginRequired,
			}, nil
		}
	}

	// Get status and decide on action
	resp, err := ts.decideOnAction(ctx, sd, accessToken, tokenID)
	if err != nil {
		return nil, err
	}

	switch resp.Action {
	case ActionSetTelemetryConfig:
		telemetryStatus, err := ts.fleetAPISvc.GetTelemetrySubscriptionStatus(ctx, accessToken, sd.Vin)
		if err != nil {
			// Log error but don't fail the request - telemetry status is optional
			ts.logger.Warn().Err(err).Str("vin", sd.Vin).Msg("Failed to get telemetry subscription status")
		} else {
			// Log telemetryStatus for debugging
			ts.logger.Debug().
				Interface("telemetryStatus", telemetryStatus).
				Str("vin", sd.Vin).
				Msg("Fetched telemetry subscription status")

			if telemetryStatus != nil && telemetryStatus.Configured {
				// Telemetry is already configured, return telemetry_configured status
				return &models.StatusDecision{
					Action:  ActionTelemetryConfigured,
					Message: MessageTelemetryConfigured,
				}, nil
			}
		}
	case ActionStartPolling:
		// For polling, we consider telemetry already started be devices-api
		return &models.StatusDecision{
			Action:  ActionTelemetryConfigured,
			Message: MessageTelemetryConfigured,
		}, nil
	}

	return resp, nil
}

// GetVirtualKeyStatus handles virtual key status check workflow
func (ts *TeslaService) GetVirtualKeyStatus(ctx context.Context, vin string, walletAddress common.Address) (*models.VirtualKeyStatusResponse, error) {
	// Get credentials from repository
	teslaAuth, err := ts.repositories.Credential.Retrieve(ctx, walletAddress)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", core.ErrUnauthorized, err.Error())
	}

	// Check fleet status
	fleetStatus, err := ts.fleetAPISvc.VirtualKeyConnectionStatus(ctx, teslaAuth.AccessToken, vin)
	if err != nil {
		return nil, fleetStatusError(err)
	}

	fleetTelemetryCapable := IsFleetTelemetryCapable(fleetStatus)

	var response = models.VirtualKeyStatusResponse{}
	response.Added = fleetStatus.KeyPaired
	if !fleetTelemetryCapable {
		response.Status = models.Incapable
	} else if fleetStatus.KeyPaired {
		response.Status = models.Paired
	} else {
		response.Status = models.Unpaired
	}
	response.Action = ts.actionBeforeOnboarding(fleetStatus)

	return &response, nil
}

// actionBeforeOnboarding is what GetVehicleStatus will ask for once the car is
// onboarded, or "" when it can't be told. Polling is internal: a polled car needs
// nothing from the person either.
func (ts *TeslaService) actionBeforeOnboarding(fleetStatus *core.VehicleFleetStatus) string {
	decision, err := DecisionTreeAction(fleetStatus, 0)
	if err != nil {
		ts.logger.Warn().Err(err).Msg("Can't tell what the car needs before onboarding.")
		return ""
	}
	if decision.Action == ActionStartPolling {
		return ActionSetTelemetryConfig
	}
	return decision.Action
}

// ValidateCommandRequest validates command request and returns synthetic device
func (ts *TeslaService) ValidateCommandRequest(ctx context.Context, tokenID int64, command string) (*dbmodels.SyntheticDevice, error) {
	err := core.ValidateCommand(command)
	if err != nil {
		return nil, err
	}

	// Get synthetic device
	sd, err := ts.repositories.Vehicle.GetSyntheticDeviceByTokenID(ctx, tokenID)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", core.ErrSyntheticDeviceNotFound, err.Error())
	}

	// Check subscription status - commands only allowed for active subscriptions
	if sd.SubscriptionStatus.String == "inactive" {
		ts.logger.Warn().
			Str("subscriptionStatus", sd.SubscriptionStatus.String).
			Int("vehicleTokenId", sd.VehicleTokenID.Int).
			Msgf("Dropping command request for vehicle due to subscription status")
		return nil, core.ErrInactiveSubscription
	}

	// TODO: Should we check if commands are enabled? Who enables them?
	ts.logger.Debug().Str("vin", sd.Vin).Msg("Command request validation passed")

	return sd, nil
}

// GetDisconnectedVehiclesByVins checks which of the provided VINs are disconnected and owned by the wallet
func (ts *TeslaService) GetDisconnectedVehiclesByVins(ctx context.Context, vins []string, walletAddress common.Address) (dbmodels.SyntheticDeviceSlice, error) {
	if len(vins) == 0 {
		return dbmodels.SyntheticDeviceSlice{}, nil
	}

	ts.logger.Debug().Interface("vins", vins).Str("wallet", walletAddress.String()).Msg("Checking which VINs are disconnected and owned by wallet")

	// Step 1: Query ALL synthetic devices matching the provided VINs
	allDevices, err := ts.repositories.Vehicle.GetSyntheticDevicesByVins(ctx, vins)
	if err != nil {
		ts.logger.Error().Err(err).Msg("Failed to query synthetic devices by VINs")
		return nil, fmt.Errorf("failed to query synthetic devices: %w", err)
	}

	if len(allDevices) == 0 {
		ts.logger.Debug().Msg("No synthetic devices found for provided VINs")
		return dbmodels.SyntheticDeviceSlice{}, nil
	}

	// Step 2: Filter for disconnected devices (token_id = NULL AND vehicle_token_id NOT NULL)
	disconnectedDevices := make(dbmodels.SyntheticDeviceSlice, 0)
	for _, device := range allDevices {
		if !device.TokenID.Valid && device.VehicleTokenID.Valid {
			disconnectedDevices = append(disconnectedDevices, device)
		}
	}

	if len(disconnectedDevices) == 0 {
		ts.logger.Debug().Msg("No disconnected devices found")
		return dbmodels.SyntheticDeviceSlice{}, nil
	}

	ts.logger.Debug().Msgf("Found %d disconnected devices", len(disconnectedDevices))

	// Step 3: Make ONE Identity API call to get all vehicles owned by the wallet
	ownedVehicles, err := ts.identitySvc.FetchVehiclesByWalletAddress(walletAddress.String())
	if err != nil {
		ts.logger.Error().Err(err).Str("wallet", walletAddress.String()).Msg("Failed to fetch vehicles from Identity API")
		return nil, fmt.Errorf("failed to fetch owned vehicles: %w", err)
	}

	// Step 4: Build a map of owned vehicle_token_ids for quick lookup
	ownedTokenIDs := make(map[int64]bool)
	for _, vehicle := range ownedVehicles {
		ownedTokenIDs[vehicle.TokenID] = true
	}

	ts.logger.Debug().Msgf("User owns %d vehicles", len(ownedVehicles))

	// Step 5: Filter disconnected devices to only include those owned by the wallet
	ownedDisconnectedDevices := make(dbmodels.SyntheticDeviceSlice, 0)
	for _, device := range disconnectedDevices {
		vehicleTokenID := int64(device.VehicleTokenID.Int)
		if ownedTokenIDs[vehicleTokenID] {
			ownedDisconnectedDevices = append(ownedDisconnectedDevices, device)
			ts.logger.Debug().
				Str("vin", device.Vin).
				Int64("vehicleTokenId", vehicleTokenID).
				Msg("Found disconnected vehicle owned by wallet")
		} else {
			ts.logger.Debug().
				Str("vin", device.Vin).
				Int64("vehicleTokenId", vehicleTokenID).
				Msg("Disconnected device not owned by wallet, skipping")
		}
	}

	ts.logger.Info().Msgf("Found %d owned disconnected vehicles out of %d VINs for wallet %s", len(ownedDisconnectedDevices), len(vins), walletAddress.String())
	return ownedDisconnectedDevices, nil
}

// GetVehicleStatusesByVins returns comprehensive status (active/disconnected/new) for all provided VINs
func (ts *TeslaService) GetVehicleStatusesByVins(ctx context.Context, vins []string, walletAddress common.Address) (active, disconnected dbmodels.SyntheticDeviceSlice, new []string, err error) {
	if len(vins) == 0 {
		return dbmodels.SyntheticDeviceSlice{}, dbmodels.SyntheticDeviceSlice{}, []string{}, nil
	}

	ts.logger.Debug().Interface("vins", vins).Str("wallet", walletAddress.String()).Msg("Getting vehicle statuses")

	// Step 1: Query ALL synthetic devices matching the provided VINs
	allDevices, err := ts.repositories.Vehicle.GetSyntheticDevicesByVins(ctx, vins)
	if err != nil {
		ts.logger.Error().Err(err).Msg("Failed to query synthetic devices by VINs")
		return nil, nil, nil, fmt.Errorf("failed to query synthetic devices: %w", err)
	}

	// Step 2: Get all vehicles owned by the wallet from Identity API
	ownedVehicles, err := ts.identitySvc.FetchVehiclesByWalletAddress(walletAddress.String())
	if err != nil {
		ts.logger.Error().Err(err).Str("wallet", walletAddress.String()).Msg("Failed to fetch vehicles from Identity API")
		return nil, nil, nil, fmt.Errorf("failed to fetch owned vehicles: %w", err)
	}

	// Step 3: Build maps of owned token IDs for quick lookup
	ownedVehicleTokenIDs := make(map[int64]bool)
	ownedSDTokenIDs := make(map[int64]bool)
	for _, vehicle := range ownedVehicles {
		ownedVehicleTokenIDs[vehicle.TokenID] = true
		if vehicle.SyntheticDevice.TokenID != 0 {
			ownedSDTokenIDs[vehicle.SyntheticDevice.TokenID] = true
		}
	}

	ts.logger.Debug().Msgf("User owns %d vehicles, %d with synthetic devices", len(ownedVehicles), len(ownedSDTokenIDs))

	// Step 4: Categorize devices found in database
	foundVins := make(map[string]bool)
	activeDevices := make(dbmodels.SyntheticDeviceSlice, 0)
	disconnectedDevices := make(dbmodels.SyntheticDeviceSlice, 0)

	for _, device := range allDevices {
		foundVins[device.Vin] = true

		// Active: has SD token AND owned by wallet
		if device.TokenID.Valid {
			sdTokenID := int64(device.TokenID.Int)
			if ownedSDTokenIDs[sdTokenID] {
				activeDevices = append(activeDevices, device)
				ts.logger.Debug().
					Str("vin", device.Vin).
					Int64("sdTokenId", sdTokenID).
					Msg("Found active vehicle owned by wallet")
			}
		} else if device.VehicleTokenID.Valid {
			// Disconnected: no SD token, has vehicle token, owned by wallet
			vehicleTokenID := int64(device.VehicleTokenID.Int)
			if ownedVehicleTokenIDs[vehicleTokenID] {
				disconnectedDevices = append(disconnectedDevices, device)
				ts.logger.Debug().
					Str("vin", device.Vin).
					Int64("vehicleTokenId", vehicleTokenID).
					Msg("Found disconnected vehicle owned by wallet")
			}
		}
	}

	// Step 5: Identify new VINs (not in database at all)
	newVins := make([]string, 0)
	for _, vin := range vins {
		if !foundVins[vin] {
			newVins = append(newVins, vin)
			ts.logger.Debug().Str("vin", vin).Msg("VIN not found in database (new)")
		}
	}

	ts.logger.Info().Msgf("Vehicle statuses for wallet %s: %d active, %d disconnected, %d new",
		walletAddress.String(), len(activeDevices), len(disconnectedDevices), len(newVins))

	return activeDevices, disconnectedDevices, newVins, nil
}

// fetchVehicle retrieves a vehicle from identity-api by its token ID.
func (ts *TeslaService) fetchVehicle(vehicleTokenId int64) (*models.Vehicle, error) {
	vehicle, err := ts.identitySvc.FetchVehicleByTokenID(vehicleTokenId)
	if err != nil {
		ts.logger.Err(err).Msg("Failed to fetch vehicle by token ID.")
		return nil, fmt.Errorf("%w: %s", core.ErrVehicleNotFound, err.Error())
	}

	if vehicle == nil || vehicle.Owner == "" || vehicle.SyntheticDevice.Address == "" {
		ts.logger.Warn().Msg("Vehicle not found or owner information or synthetic device address is missing.")
		return nil, core.ErrVehicleNotFound
	}
	return vehicle, nil
}

// validateAccessTokenWithScopes validates Tesla access token and required scopes
func (ts *TeslaService) validateAccessTokenWithScopes(accessToken string, requiredScopes []string) error {
	var claims struct {
		jwt.RegisteredClaims
		Scopes []string `json:"scp"`
		OUCode string   `json:"ou_code"`
	}

	_, _, err := jwt.NewParser().ParseUnverified(accessToken, &claims)
	if err != nil {
		return fmt.Errorf("%w: %w", core.ErrInvalidAccessToken, err)
	}

	var missingScopes []string
	for _, scope := range requiredScopes {
		found := false
		for _, claimScope := range claims.Scopes {
			if claimScope == scope {
				found = true
				break
			}
		}
		if !found {
			missingScopes = append(missingScopes, scope)
		}
	}

	if len(missingScopes) > 0 {
		return fmt.Errorf("%w: %s", core.ErrMissingScopes, strings.Join(missingScopes, ", "))
	}

	return nil
}

// validateVehicleOwnership checks if the vehicle belongs to the authenticated user.
func (ts *TeslaService) validateVehicleOwnership(tokenID int64, walletAddress common.Address) error {
	vehicle, err := ts.fetchVehicle(tokenID)
	if err != nil {
		return err
	}

	if vehicle == nil || vehicle.Owner != walletAddress.Hex() {
		return core.ErrVehicleOwnershipMismatch
	}

	return nil
}

const (
	// maxDecodeTime bounds decoding all of an account's cars. The gateway gives up on a
	// request after a minute, and the one-time code it came with is lost then.
	maxDecodeTime = 35 * time.Second
	// maxParallelDecodes keeps a large account from flooding the decoder.
	maxParallelDecodes = 8
	// definitionRetry is how often a definition that isn't indexed yet is asked for.
	definitionRetry = 5 * time.Second
)

// decodedVIN is a VIN's definition, or why there is none.
type decodedVIN struct {
	definition *models.DeviceDefinition
	err        error
}

// decodeTeslaVINs decodes VINs side by side and returns the results in the same order,
// within maxTime: a car that takes longer fails alone.
func (ts *TeslaService) decodeTeslaVINs(ctx context.Context, vins []string, maxTime time.Duration) []decodedVIN {
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()

	type indexed struct {
		decodedVIN
		i int
	}
	// Buffered, so a decode that outlasts this call can still end.
	done := make(chan indexed, len(vins))
	slots := make(chan struct{}, maxParallelDecodes)
	for i, vin := range vins {
		go func() {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			definition, err := ts.decodeTeslaVIN(ctx, vin)
			done <- indexed{decodedVIN{definition, err}, i}
		}()
	}

	decoded := make([]decodedVIN, len(vins))
	for i := range decoded {
		decoded[i].err = fmt.Errorf("%w: took longer than %s", core.ErrDecoderUnavailable, maxTime)
	}
	// A definition still missing at the end is answered just after the time is up.
	timeUp := time.After(maxTime + 50*time.Millisecond)
	for range vins {
		select {
		case d := <-done:
			decoded[d.i] = d.decodedVIN
		case <-timeUp:
			return decoded
		}
	}
	return decoded
}

// decodeTeslaVIN decodes a Tesla VIN to get device definition information.
func (ts *TeslaService) decodeTeslaVIN(ctx context.Context, vin string) (*models.DeviceDefinition, error) {
	decodeVIN, err := ts.ddSvc.DecodeVin(vin, "USA")
	if err != nil {
		var responseErr shttp.ResponseError
		if errors.As(err, &responseErr) && (responseErr.StatusCode == http.StatusBadRequest || responseErr.StatusCode == http.StatusNotFound) {
			return nil, fmt.Errorf("%w: %s", core.ErrVINDecoding, err.Error())
		}
		return nil, fmt.Errorf("%w: %s", core.ErrDecoderUnavailable, err.Error())
	}

	return ts.getOrWaitForDeviceDefinition(ctx, decodeVIN.DeviceDefinitionID)
}

// getOrWaitForDeviceDefinition waits for a device definition to become available, until
// ctx ends.
func (ts *TeslaService) getOrWaitForDeviceDefinition(ctx context.Context, deviceDefinitionID string) (*models.DeviceDefinition, error) {
	ts.logger.Debug().Str(logfields.DefinitionID, deviceDefinitionID).Msg("Waiting for device definition")
	for {
		definition, err := ts.identitySvc.FetchDeviceDefinitionByID(deviceDefinitionID)
		if err == nil && definition != nil && definition.DeviceDefinitionID != "" {
			return definition, nil
		}
		select {
		case <-ctx.Done():
			if err != nil {
				return nil, fmt.Errorf("%w: %s", core.ErrDecoderUnavailable, err.Error())
			}
			return nil, core.ErrDeviceDefinitionNotFound
		case <-time.After(definitionRetry):
			ts.logger.Debug().Str(logfields.DefinitionID, deviceDefinitionID).Msg("Still waiting for device definition")
		}
	}
}

// startStreamingOrPolling determines whether to start streaming telemetry data or polling for a Tesla vehicle.
// It checks if the vehicle has valid credentials, refreshes the access token if necessary, and decides the next action.
func (ts *TeslaService) startStreamingOrPolling(ctx context.Context, sd *dbmodels.SyntheticDevice, tokenID int64) error {
	// check if we have access token
	if sd == nil || sd.AccessToken.String == "" || sd.RefreshToken.String == "" {
		return core.ErrNoCredentials
	}

	accessToken, err := ts.authManager.GetOrRefreshAccessToken(ctx, sd)
	if err != nil {
		return refreshError(err)
	}

	resp, err := ts.decideOnAction(ctx, sd, accessToken, tokenID)
	if err != nil {
		return err
	}

	// call appropriate action
	switch resp.Action {
	case ActionSetTelemetryConfig:
		subStatus, err := ts.fleetAPISvc.GetTelemetrySubscriptionStatus(ctx, accessToken, sd.Vin)
		if err != nil {
			ts.logger.Err(err).Msg("Error checking telemetry subscription status")
			return fmt.Errorf("%w: %s", core.ErrTelemetryConfigFailed, err.Error())
		}

		// Log the subscription status for debugging
		ts.logger.Debug().
			Interface("subStatus", subStatus).
			Str("vin", sd.Vin).
			Msg("Fetched telemetry subscription status")

		if subStatus.LimitReached {
			return core.ErrTelemetryLimitReached
		}

		if err := ts.fleetAPISvc.SubscribeForTelemetryData(ctx, accessToken, sd.Vin); err != nil {
			ts.logger.Err(err).Msg("Error registering for telemetry")
			return fmt.Errorf("%w: %s", core.ErrTelemetryConfigFailed, err.Error())
		}

		// The car streams to this connection again, so an unsubscribed row is live.
		// Only "inactive" (or no status) changes; "active" and "pending" already count.
		if sd.SubscriptionStatus.String == "inactive" || !sd.SubscriptionStatus.Valid {
			if err := ts.repositories.Vehicle.UpdateSyntheticDeviceSubscriptionStatus(ctx, sd, "pending"); err != nil {
				ts.logger.Err(err).Msg("Failed to update subscription status.")
				return fmt.Errorf("%w: %s", core.ErrSubscriptionStatusUpdate, err.Error())
			}
		}

	case ActionStartPolling:
		if err := ts.startLegacyPolling(ctx, sd); err != nil {
			return err
		}

	default:
		return core.ErrTelemetryNotReady
	}

	return nil
}

// startLegacyPolling marks the device active, then schedules its poll job. The
// job stops on its first run for a device that isn't active, and River can pick
// it up as soon as it's inserted, so the status has to be saved first.
func (ts *TeslaService) startLegacyPolling(ctx context.Context, sd *dbmodels.SyntheticDevice) error {
	if ts.pollScheduler == nil {
		return fmt.Errorf("%w: legacy poll scheduler unavailable", core.ErrTelemetryConfigFailed)
	}

	if sd.SubscriptionStatus.String != "active" {
		if err := ts.repositories.Vehicle.UpdateSyntheticDeviceSubscriptionStatus(ctx, sd, "active"); err != nil {
			ts.logger.Err(err).Msg("Failed to update subscription status.")
			return fmt.Errorf("%w: %s", core.ErrSubscriptionStatusUpdate, err.Error())
		}
	}

	if err := ts.pollScheduler.ScheduleLegacyPoll(ctx, sd); err != nil {
		return fmt.Errorf("%w: %s", core.ErrTelemetryConfigFailed, err.Error())
	}

	return nil
}

// fleetStatusError keeps one cause apart from the others: Tesla refusing the login, which
// the person can put right.
func fleetStatusError(err error) error {
	if errors.Is(err, core.ErrFleetAPIUnauthorized) {
		return fmt.Errorf("%w: %w: %s", core.ErrFleetStatusCheck, core.ErrFleetAPIUnauthorized, err.Error())
	}
	return fmt.Errorf("%w: %s", core.ErrFleetStatusCheck, err.Error())
}

// refreshError says whether a failed refresh ended the Tesla login or may work later.
func refreshError(err error) error {
	if errors.Is(err, core.ErrTokenExpired) || errors.Is(err, core.ErrCredentialDecryption) {
		return err
	}
	if decision, decisionErr := TokenRefreshDecisionTree(err); decisionErr == nil && decision.Action == ActionLoginRequired {
		return fmt.Errorf("%w: %w: %s", core.ErrTokenRefreshFailed, core.ErrTeslaLoginEnded, err.Error())
	}
	return fmt.Errorf("%w: %s", core.ErrTokenRefreshFailed, err.Error())
}

// decideOnAction determines the next action for a Tesla vehicle based on its fleet status.
// It retrieves the vehicle's connection status and evaluates the appropriate action using a decision tree.
func (ts *TeslaService) decideOnAction(ctx context.Context, sd *dbmodels.SyntheticDevice, accessToken string, tokenID int64) (*models.StatusDecision, error) {
	// get vehicle status
	connectionStatus, err := ts.fleetAPISvc.VirtualKeyConnectionStatus(ctx, accessToken, sd.Vin)
	if err != nil {
		return nil, fleetStatusError(err)
	}

	ts.logger.Debug().
		Interface("connectionStatus", connectionStatus).
		Str("vin", sd.Vin).
		Msg("Fetched virtual key connection status")

	// determine action based on status
	resp, err := DecisionTreeAction(connectionStatus, tokenID)
	if err != nil {
		ts.logger.Err(err)
		return nil, fmt.Errorf("error determining fleet action: %w", err)
	}
	return resp, nil
}
