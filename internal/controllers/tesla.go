package controllers

import (
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/DIMO-Network/tesla-oracle/internal/controllers/helpers"
	"github.com/DIMO-Network/tesla-oracle/internal/core"
	"github.com/DIMO-Network/tesla-oracle/internal/models"
	"github.com/DIMO-Network/tesla-oracle/internal/repository"
	"github.com/DIMO-Network/tesla-oracle/internal/service"
	"github.com/DIMO-Network/tesla-oracle/internal/workers"
	dbmodels "github.com/DIMO-Network/tesla-oracle/models"
	"github.com/friendsofgo/errors"
	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/rs/zerolog"
)

type TeslaController struct {
	settings       *config.Settings
	logger         *zerolog.Logger
	requiredScopes []string
	teslaService   *service.TeslaService
	riverClient    *river.Client[pgx.Tx]
	commandRepo    repository.CommandRepository
}

func NewTeslaController(settings *config.Settings, logger *zerolog.Logger, teslaService *service.TeslaService, riverClient *river.Client[pgx.Tx], commandRepo repository.CommandRepository) *TeslaController {
	var requiredScopes []string
	if settings.TeslaRequiredScopes != "" {
		requiredScopes = strings.Split(settings.TeslaRequiredScopes, ",")
	}

	return &TeslaController{
		settings:       settings,
		logger:         logger,
		requiredScopes: requiredScopes,
		teslaService:   teslaService,
		riverClient:    riverClient,
		commandRepo:    commandRepo,
	}
}

// GetSettings
// @Summary Get tesla-related configuration parameters
// @Description Get config params for frontend app
// @Tags Settings
// @Produce json
// @Success 200
// @Security     BearerAuth
// @Router /v1/settings [get]
func (tc *TeslaController) GetSettings(c *fiber.Ctx) error {
	payload := TeslaSettingsResponse{
		TeslaClientID:    tc.settings.TeslaClientID,
		TeslaAuthURL:     tc.settings.TeslaAuthURL.String(),
		TeslaRedirectURI: tc.settings.TeslaRedirectURL.String(),
		VirtualKeyURL:    tc.settings.TeslaVirtualKeyURL.String(),
	}
	return c.JSON(payload)
}

type TeslaSettingsResponse struct {
	TeslaAuthURL     string `json:"authUrl"`
	TeslaClientID    string `json:"clientId"`
	TeslaRedirectURI string `json:"redirectUri"`
	VirtualKeyURL    string `json:"virtualKeyUrl"`
}

// TelemetrySubscribe godoc
// @Summary     Subscribe vehicle for Tesla Telemetry Data
// @Description Subscribes a vehicle for telemetry data using the provided vehicle token ID in the request path.
//
//	Validates the developer license, retrieves the synthetic device, and initiates telemetry streaming
//	or polling based on the vehicle's status. Updates the subscription status to "active" upon success.
//
// @Tags        telemetry
// @Accept      json
// @Produce     json
// @Param       vehicleTokenId path string true "Vehicle token ID that must be set in the request path to fetch vehicle details"
// @Security    BearerAuth
// @Success     200 {object} map[string]string "Successfully subscribed to vehicle telemetry."
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     401 {object} fiber.Error "Unauthorized or invalid developer license."
// @Failure     404 {object} fiber.Error "Vehicle not found or failed to get vehicle by VIN."
// @Failure     409 {object} fiber.Error "Vehicle is not ready for telemetry subscription."
// @Failure     500 {object} fiber.Error "Internal server error, including decryption or telemetry subscription failures."
// @Router      /v1/telemetry/subscribe/{vehicleTokenId} [post]
func (tc *TeslaController) TelemetrySubscribe(c *fiber.Ctx) error {
	logger := helpers.GetLogger(c, tc.logger).With().
		Str("Name", "Telemetry/Subscribe").
		Logger()

	tokenID, err := extractVehicleTokenId(c)
	if err != nil {
		subscribeTelemetryFailureCount.Inc()
		return err
	}

	logger.Debug().Msgf("Received telemetry subscribe request for %d.", tokenID)

	walletAddress := helpers.GetWallet(c)
	err = tc.teslaService.SubscribeToTelemetry(c.Context(), tokenID, walletAddress)
	if err != nil {
		subscribeTelemetryFailureCount.Inc()
		return tc.translateServiceError(err)
	}

	logger.Info().Msgf("Successfully subscribed to telemetry vehicle: %d.", tokenID)
	subscribeTelemetrySuccessCount.Inc()
	return c.JSON(fiber.Map{"message": "Successfully subscribed to vehicle telemetry."})
}

// StartDataFlow godoc
// @Summary     Start data flow for Tesla vehicle
// @Description Initiates the data flow for a Tesla vehicle using the provided vehicle token ID.
//
//	Validates vehicle ownership, checks credentials, and determines the appropriate action
//	(streaming telemetry data or polling) based on the vehicle's status. If the vehicle is not ready
//	for telemetry subscription, it provides instructions to the user to resolve the issue.
//
// @Tags        tesla
// @Accept      json
// @Produce     json
// @Param       vehicleTokenId path string true "Vehicle token ID that must be set in the request path to fetch vehicle details"
// @Security    BearerAuth
// @Success     200 {object} map[string]string "Successfully started data flow for the vehicle."
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     401 {object} fiber.Error "Unauthorized or vehicle does not belong to the authenticated user."
// @Failure     404 {object} fiber.Error "Vehicle not found or failed to get vehicle by token ID."
// @Failure     409 {object} fiber.Error "Vehicle is not ready for telemetry subscription. Call GetStatus endpoint to determine next steps."
// @Failure     500 {object} fiber.Error "Internal server error, including decryption or fleet status retrieval failures."
// @Router      /v1/telemetry/{vehicleTokenId}/start [post]
func (tc *TeslaController) StartDataFlow(c *fiber.Ctx) error {
	logger := helpers.GetLogger(c, tc.logger).With().
		Str("Name", "Telemetry/Start").
		Logger()

	tokenID, err := extractVehicleTokenId(c)
	if err != nil {
		return err
	}

	logger.Debug().Msgf("Received telemetry start request for %d.", tokenID)

	walletAddress := helpers.GetWallet(c)
	err = tc.teslaService.StartVehicleDataFlow(c.Context(), tokenID, walletAddress)
	if err != nil {
		return tc.translateServiceError(err)
	}

	logger.Info().Msgf("Successfully started data flow for vehicle: %d.", tokenID)
	return c.JSON(fiber.Map{"message": "Successfully started data flow for vehicle."})
}

// UnsubscribeTelemetry godoc
// @Summary     Unsubscribe vehicle from Tesla Telemetry Data
// @Description Unsubscribes a vehicle from telemetry data using the provided vehicle token ID.
// @Tags        telemetry
// @Accept      json
// @Produce     json
// @Param       vehicleTokenId path string true "OnboardingService Token ID"
// @Security    BearerAuth
// @Success     200 {object} map[string]string "Successfully unsubscribed from telemetry data."
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     401 {object} fiber.Error "Unauthorized"
// @Failure     404 {object} fiber.Error "OnboardingService not found or owner information is missing."
// @Failure     500 {object} fiber.Error "Internal server error"
// @Router      /v1/telemetry/unsubscribe/{vehicleTokenId} [post]
func (tc *TeslaController) UnsubscribeTelemetry(c *fiber.Ctx) error {
	tokenID, err := extractVehicleTokenId(c)
	if err != nil {
		unsubscribeTelemetryFailureCount.Inc()
		return err
	}

	logger := helpers.GetLogger(c, tc.logger).With().
		Str("Name", "Telemetry/Unsubscribe").
		Logger()

	logger.Info().Msgf("Received telemetry unsubscribe request for %d.", tokenID)

	walletAddress := helpers.GetWallet(c)
	err = tc.teslaService.UnsubscribeFromTelemetry(c.Context(), tokenID, walletAddress)
	if err != nil {
		unsubscribeTelemetryFailureCount.Inc()
		return tc.translateServiceError(err)
	}

	logger.Info().Msgf(`Successfully unsubscribed vehicle %d from telemetry data.`, tokenID)
	unsubscribeTelemetrySuccessCount.Inc()
	return c.Status(fiber.StatusOK).JSON(fiber.Map{
		"message": "Successfully unsubscribed from telemetry data",
	})
}

// ListVehicles godoc
// @Summary     Get user vehicles
// @Description Gets Tesla vehicles owned by the user. Creates initial onboarding records for all of them.
// @Tags        tesla
// @Accept      json
// @Produce     json
// @Param       payload body controllers.CompleteOAuthExchangeRequest true "Authorization details"
// @Security    BearerAuth
// @Success     200 {object} controllers.CompleteOAuthExchangeResponseWrapper
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     401 {object} fiber.Error "Unauthorized"
// @Failure     424 {object} fiber.Error "Failed Dependency"
// @Failure     500 {object} fiber.Error "Internal server error"
// @Router      /v1/vehicles [post]
func (tc *TeslaController) ListVehicles(c *fiber.Ctx) error {
	walletAddress := helpers.GetWallet(c)
	logger := helpers.GetLogger(c, tc.logger)

	teslaAuth, err := tc.getAccessToken(c)
	if err != nil {
		return err
	}

	decodeStart := time.Now()
	response, err := tc.teslaService.CompleteOAuthFlow(c.Context(), walletAddress, teslaAuth, true, false)
	if err != nil {
		logger.Err(err).Msg("Error completing OAuth flow.")
		teslaCodeFailureCount.WithLabelValues("oauth_flow").Inc()
		return tc.translateServiceError(err)
	}
	logger.Info().Msgf("Took %s to complete OAuth flow and decode %d Tesla VINs.", time.Since(decodeStart), len(response))

	vehicleResp := &CompleteOAuthExchangeResponseWrapper{
		Vehicles: response,
	}

	return c.JSON(vehicleResp)
}

// Reauthenticate godoc
// @Summary     Reauthenticate and get user vehicles
// @Description Completes OAuth flow and returns Tesla vehicles without creating onboarding records. Use this to refresh credentials.
// @Tags        tesla
// @Accept      json
// @Produce     json
// @Param       payload body controllers.CompleteOAuthExchangeRequest true "Authorization details"
// @Security    BearerAuth
// @Success     200 {object} controllers.CompleteOAuthExchangeResponseWrapper
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     401 {object} fiber.Error "Unauthorized"
// @Failure     424 {object} fiber.Error "Failed Dependency"
// @Failure     500 {object} fiber.Error "Internal server error"
// @Router      /v1/reauthenticate [post]
func (tc *TeslaController) Reauthenticate(c *fiber.Ctx) error {
	walletAddress := helpers.GetWallet(c)
	logger := helpers.GetLogger(c, tc.logger)

	teslaAuth, err := tc.getAccessToken(c)
	if err != nil {
		return err
	}

	decodeStart := time.Now()
	response, err := tc.teslaService.CompleteOAuthFlow(c.Context(), walletAddress, teslaAuth, false, true)
	if err != nil {
		logger.Err(err).Msg("Error completing OAuth flow during re-authentication.")
		teslaCodeFailureCount.WithLabelValues("oauth_flow").Inc()
		return tc.translateServiceError(err)
	}
	logger.Info().Msgf("Took %s to complete OAuth flow and decode %d Tesla VINs (reauthenticate).", time.Since(decodeStart), len(response))

	vehicleResp := &CompleteOAuthExchangeResponseWrapper{
		Vehicles: response,
	}

	return c.JSON(vehicleResp)
}

// GetVirtualKeyStatus godoc
// @Summary     Get virtual key status
// @Description Gets information about Tesla virtual key.
// @Tags        tesla
// @Accept      json
// @Produce     json
// @Param       vin	query string true "Vehicle VIN"
// @Security    BearerAuth
// @Success     200 {object} models.VirtualKeyStatusResponse
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     401 {object} fiber.Error "Unauthorized"
// @Failure     500 {object} fiber.Error "Internal server error"
// @Router      /v1/virtual-key [get]
func (tc *TeslaController) GetVirtualKeyStatus(c *fiber.Ctx) error {
	walletAddress := helpers.GetWallet(c)

	var params VinInput
	if err := c.QueryParser(&params); err != nil {
		tc.logger.Err(err).Msg("Failed to parse request URL params")
		return fiber.NewError(fiber.StatusBadRequest, "Failed to parse request URL params")
	}

	response, err := tc.teslaService.GetVirtualKeyStatus(c.Context(), params.VIN, walletAddress)
	if err != nil {
		return tc.translateServiceError(err)
	}

	return c.JSON(response)
}

// GetDisconnectedVehicles godoc
// @Summary     Get vehicle statuses
// @Description Returns comprehensive status for all VINs: active (fully onboarded with SD), disconnected (burned SD), or new (not in database). Used by frontend to determine which buttons to show.
// @Tags        tesla
// @Accept      json
// @Produce     json
// @Param       request body controllers.DisconnectedVehiclesRequest true "List of VINs to check"
// @Security    BearerAuth
// @Success     200 {object} controllers.VehicleStatusesResponse
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     500 {object} fiber.Error "Internal server error"
// @Router      /v1/disconnected [post]
func (tc *TeslaController) GetDisconnectedVehicles(c *fiber.Ctx) error {
	logger := helpers.GetLogger(c, tc.logger).With().
		Str("Name", "Tesla/GetDisconnectedVehicles").
		Logger()

	var req DisconnectedVehiclesRequest
	if err := c.BodyParser(&req); err != nil {
		logger.Err(err).Msg("Failed to parse request body")
		return fiber.NewError(fiber.StatusBadRequest, "Invalid request body")
	}

	if len(req.Vins) == 0 {
		logger.Debug().Msg("No VINs provided, returning empty response")
		return c.JSON(VehicleStatusesResponse{
			Active:       []ActiveVehicle{},
			Disconnected: []DisconnectedVehicle{},
			New:          []string{},
		})
	}

	logger.Debug().Interface("vins", req.Vins).Msg("Checking vehicle statuses for VINs")

	walletAddress := helpers.GetWallet(c)
	activeDevices, disconnectedDevices, newVins, err := tc.teslaService.GetVehicleStatusesByVins(c.Context(), req.Vins, walletAddress)
	if err != nil {
		logger.Err(err).Msg("Failed to fetch vehicle statuses")
		return tc.translateServiceError(err)
	}

	response := VehicleStatusesResponse{
		Active:       make([]ActiveVehicle, 0, len(activeDevices)),
		Disconnected: make([]DisconnectedVehicle, 0, len(disconnectedDevices)),
		New:          newVins,
	}

	// Convert active devices
	for _, device := range activeDevices {
		response.Active = append(response.Active, ActiveVehicle{
			VIN:                device.Vin,
			VehicleTokenID:     int64(device.VehicleTokenID.Int),
			SDTokenID:          int64(device.TokenID.Int),
			SubscriptionStatus: device.SubscriptionStatus.String,
		})
	}

	// Convert disconnected devices
	for _, device := range disconnectedDevices {
		response.Disconnected = append(response.Disconnected, DisconnectedVehicle{
			VIN:                device.Vin,
			VehicleTokenID:     device.VehicleTokenID.Int,
			SubscriptionStatus: device.SubscriptionStatus.String,
		})
	}

	logger.Info().Msgf("Vehicle statuses: %d active, %d disconnected, %d new out of %d VINs",
		len(response.Active), len(response.Disconnected), len(response.New), len(req.Vins))
	return c.JSON(response)
}

// GetStatus godoc
// @Summary     Get vehicle status
// @Description Get vehicle status and determines the next action for a Tesla vehicle based on its fleet status, including telemetry compatibility, virtual key pairing, firmware version, and streaming toggle settings. Provides appropriate instructions or actions for the user to enable telemetry or resolve issues.
// @Tags        tesla
// @Accept      json
// @Produce     json
// @Param       vehicleTokenId path string true "Vehicle token ID that must be set in the request path to fetch vehicle details"
// @Security    BearerAuth
// @Success 200 {object} models.VehicleStatusResponse "Vehicle status details and next action"
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     401 {object} fiber.Error "Unauthorized or no credentials found for the vehicle."
// @Failure     404 {object} fiber.Error "Vehicle not found or failed to get vehicle by token ID."
// @Failure     500 {object} fiber.Error "Internal server error, including decryption or fleet status retrieval failures."
// @Router      /v1/{vehicleTokenId}/status [get]
func (tc *TeslaController) GetStatus(c *fiber.Ctx) error {
	tokenID, err := extractVehicleTokenId(c)
	if err != nil {
		return err
	}

	statusDecision, err := tc.teslaService.GetVehicleStatus(c.Context(), tokenID, tc.requiredScopes)
	if err != nil {
		return tc.translateServiceError(err)
	}

	// do not return internal action to client
	resp := &models.VehicleStatusResponse{
		Message: statusDecision.Message,
		Next:    statusDecision.Next,
		Action:  statusDecision.Action,
	}

	return c.JSON(resp)
}

// SubmitCommand godoc
// @Summary     Submit command to Tesla vehicle
// @Description Submits a command to a Tesla vehicle using the provided vehicle token ID and command details.
// @Tags        tesla
// @Accept      json
// @Produce     json
// @Param       tokenID path string true "Vehicle token ID that must be set in the request path to identify the vehicle"
// @Param       payload body controllers.SubmitCommandRequest true "Command details"
// @Security    BearerAuth
// @Success     200 {object} models.SubmitCommandResponse "Command submitted successfully"
// @Failure     400 {object} fiber.Error "Bad Request"
// @Failure     401 {object} fiber.Error "Unauthorized or vehicle does not belong to the authenticated user."
// @Failure     404 {object} fiber.Error "Vehicle not found or failed to get vehicle by token ID."
// @Failure     500 {object} fiber.Error "Internal server error, including command submission failures."
// @Router      /v1/commands/{tokenID} [post]
func (tc *TeslaController) SubmitCommand(c *fiber.Ctx) error {
	logger := helpers.GetLogger(c, tc.logger).With().
		Str("Name", "Tesla/SubmitCommand").
		Logger()

	tID := c.Params("tokenID")
	tokenID, convErr := helpers.StringToInt64(tID)
	if convErr != nil {
		return fiber.NewError(fiber.StatusBadRequest, "Invalid vehicle token ID format.")
	}

	var request SubmitCommandRequest
	if err := c.BodyParser(&request); err != nil {
		logger.Err(err).Msg("Failed to parse request body")
		return fiber.NewError(fiber.StatusBadRequest, "Failed to parse request body")
	}

	logger.Debug().Msgf("Received command submission request for vehicle %d, command: %s", tokenID, request.Command)

	// Validate command and get synthetic device
	syntheticDevice, err := tc.teslaService.ValidateCommandRequest(c.Context(), tokenID, request.Command)
	if err != nil {
		logger.Err(err).Msgf("Failed to validate command %s for vehicle %d", request.Command, tokenID)
		return tc.translateServiceError(err)
	}

	// Create River job args
	jobArgs := workers.TeslaCommandArgs{
		VehicleTokenID: int(tokenID),
		VIN:            syntheticDevice.Vin,
		Command:        request.Command,
	}

	// Insert job into River queue
	job, err := tc.riverClient.Insert(c.Context(), jobArgs, nil)
	if err != nil {
		logger.Err(err).Msgf("Failed to insert River job for command %s on vehicle %d", request.Command, tokenID)
		return fiber.NewError(fiber.StatusInternalServerError, "Failed to submit command job")
	}

	// Create command request record in database
	jobIDStr := strconv.FormatInt(job.Job.ID, 10)
	commandRequest := &dbmodels.DeviceCommandRequest{
		ID:             jobIDStr,
		VehicleTokenID: int(tokenID),
		Command:        request.Command,
		Status:         core.CommandStatusPending,
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}

	err = tc.commandRepo.SaveCommandRequest(c.Context(), commandRequest)
	if err != nil {
		logger.Err(err).Msgf("Failed to save command request for job %d", job.Job.ID)
		// Job is already queued, so we should still return success but log the error
	}

	response := &models.SubmitCommandResponse{
		CommandID: jobIDStr,
		Status:    core.CommandStatusPending,
		Message:   "Command submitted successfully and queued for execution",
	}

	logger.Info().Msgf("Successfully submitted command %s for vehicle %d with job ID %d", request.Command, tokenID, job.Job.ID)
	return c.JSON(response)
}

func (tc *TeslaController) getAccessToken(c *fiber.Ctx) (*core.TeslaAuthCodeResponse, error) {
	var reqBody CompleteOAuthExchangeRequest
	if err := c.BodyParser(&reqBody); err != nil {
		tc.logger.Err(err).Msg("Failed to parse request body OR it is empty.")
		return nil, fiber.NewError(fiber.StatusBadRequest, "Failed to parse request body OR it is empty.")
	}

	if reqBody.AuthorizationCode == "" && reqBody.RedirectURI == "" {
		return nil, fiber.NewError(fiber.StatusBadRequest, "Both AuthorizationCode and RedirectURI are missing.")
	}

	if reqBody.AuthorizationCode == "" {
		return nil, fiber.NewError(fiber.StatusBadRequest, "No authorization code provided.")
	}
	if reqBody.RedirectURI == "" {
		return nil, fiber.NewError(fiber.StatusBadRequest, "No redirect URI provided.")
	}

	// Process complete auth code exchange and validation in service
	teslaAuth, err := tc.teslaService.ProcessAuthCodeExchange(c.Context(), reqBody.AuthorizationCode, reqBody.RedirectURI, tc.requiredScopes)
	if err != nil {
		return nil, tc.translateServiceError(err)
	}

	return teslaAuth, nil
}

func extractVehicleTokenId(c *fiber.Ctx) (int64, error) {
	vehicleTokenId := c.Params("vehicleTokenId")
	if vehicleTokenId == "" {
		return 0, fiber.NewError(fiber.StatusBadRequest, "VehicleTokenId is required in the request path.")
	}

	tokenID, convErr := helpers.StringToInt64(vehicleTokenId)
	if convErr != nil {
		return 0, fiber.NewError(fiber.StatusBadRequest, "Invalid vehicle token ID format.")
	}
	return tokenID, nil
}

// translateServiceError converts domain errors to appropriate Fiber HTTP errors, with a
// reason for the ones a client can act on.
func (tc *TeslaController) translateServiceError(err error) error {
	switch {
	case errors.Is(err, core.ErrUnauthorized):
		return helpers.NewReasonError(fiber.StatusUnauthorized, err.Error(), helpers.ReasonTeslaLoginRequired)
	case errors.Is(err, core.ErrDevLicenseNotAllowed):
		return fiber.NewError(fiber.StatusUnauthorized, err.Error())
	case errors.Is(err, core.ErrVehicleNotFound):
		return helpers.NewReasonError(fiber.StatusNotFound, err.Error(), helpers.ReasonVehicleNotFound)
	case errors.Is(err, core.ErrSyntheticDeviceNotFound):
		return helpers.NewReasonError(fiber.StatusNotFound, err.Error(), helpers.ReasonVehicleNotFound)
	case errors.Is(err, core.ErrVehicleOwnershipMismatch):
		return helpers.NewReasonError(fiber.StatusUnauthorized, err.Error(), helpers.ReasonNotOwner)
	case errors.Is(err, core.ErrNoCredentials):
		return helpers.NewReasonError(fiber.StatusUnauthorized, "No credentials found for vehicle. Please reauthenticate.", helpers.ReasonTeslaLoginRequired)
	case errors.Is(err, core.ErrTokenExpired):
		return helpers.NewReasonError(fiber.StatusUnauthorized, "Refresh token has expired. Please reauthenticate.", helpers.ReasonTeslaLoginExpired)
	case errors.Is(err, core.ErrInvalidAuthCode):
		return helpers.NewReasonError(fiber.StatusBadRequest, "Authorization code is invalid, expired, or has been revoked. Please try authenticating again.", helpers.ReasonInvalidAuthCode)
	case errors.Is(err, core.ErrInvalidAccessToken):
		return helpers.NewReasonError(fiber.StatusUnauthorized, "Access token is invalid or malformed. Please reauthenticate.", helpers.ReasonTeslaLoginRequired)
	case errors.Is(err, core.ErrMissingScopes):
		return helpers.NewReasonError(fiber.StatusUnauthorized, "Access token is missing required scopes. Please reauthenticate with the correct permissions.", helpers.ReasonMissingScopes)
	case errors.Is(err, core.ErrTelemetryLimitReached):
		return helpers.NewReasonError(fiber.StatusConflict, "Telemetry subscription limit reached. Vehicle has reached max supported applications and new fleet telemetry requests cannot be added to the vehicle.", helpers.ReasonTelemetryLimit)
	case errors.Is(err, core.ErrTelemetryNotReady):
		return helpers.NewReasonError(fiber.StatusConflict, "Vehicle is not ready for telemetry subscription. Call GetStatus endpoint to determine next steps.", helpers.ReasonVehicleNotReady)
	case errors.Is(err, core.ErrVINDecoding):
		return helpers.NewReasonError(fiber.StatusFailedDependency, "An error occurred completing tesla authorization", helpers.ReasonVINNotSupported)
	case errors.Is(err, core.ErrOAuthVehiclesFetch):
		if strings.Contains(err.Error(), "region detection failed") {
			return helpers.NewReasonError(fiber.StatusInternalServerError, "Region detection failed. Waiting on a fix from Tesla.", helpers.ReasonTeslaRegion)
		}
		return helpers.NewReasonError(fiber.StatusInternalServerError, "Couldn't fetch vehicles from Tesla.", helpers.ReasonTeslaUnavailable)
	case errors.Is(err, core.ErrHTTPRequest):
		tc.logger.Err(err).Msg("HTTP request error.")
		return helpers.NewReasonError(fiber.StatusInternalServerError, "Failed to communicate with Tesla servers.", helpers.ReasonTeslaUnavailable)
	case errors.Is(err, core.ErrTeslaAPICall):
		tc.logger.Err(err).Msg("Tesla API error.")
		return helpers.NewReasonError(fiber.StatusBadGateway, "Tesla API returned an error. Please try again later.", helpers.ReasonTeslaUnavailable)
	case errors.Is(err, core.ErrCredentialDecryption):
		return fiber.NewError(fiber.StatusInternalServerError, "Failed to decrypt credentials.")
	case errors.Is(err, core.ErrTokenRefreshFailed):
		reason := helpers.ReasonTeslaUnavailable
		if errors.Is(err, core.ErrTeslaLoginEnded) {
			reason = helpers.ReasonTeslaLoginExpired
		}
		return helpers.NewReasonError(fiber.StatusInternalServerError, "Failed to refresh access token.", reason)
	case errors.Is(err, core.ErrFleetStatusCheck):
		reason := helpers.ReasonTeslaUnavailable
		if errors.Is(err, core.ErrFleetAPIUnauthorized) {
			reason = helpers.ReasonTeslaLoginRequired
		}
		return helpers.NewReasonError(fiber.StatusInternalServerError, "Error checking fleet status.", reason)
	case errors.Is(err, core.ErrTelemetryConfigFailed):
		return fiber.NewError(fiber.StatusInternalServerError, "Failed to update telemetry configuration.")
	case errors.Is(err, core.ErrSubscriptionStatusUpdate):
		return fiber.NewError(fiber.StatusInternalServerError, "Failed to update subscription status.")
	case errors.Is(err, core.ErrPartnersToken):
		return fiber.NewError(fiber.StatusInternalServerError, "Failed to get partners token.")
	case errors.Is(err, core.ErrTelemetryUnsubscribe):
		return fiber.NewError(fiber.StatusInternalServerError, "Failed to unsubscribe from telemetry data.")
	case errors.Is(err, core.ErrCredentialStore):
		tc.logger.Err(err).Msg("Credential store error.")
		return fiber.NewError(fiber.StatusInternalServerError, "Failed to store credentials. Please try again.")
	case errors.Is(err, core.ErrOnboardingRecordCreation):
		return fiber.NewError(fiber.StatusInternalServerError, "Failed to create onboarding record.")
	case errors.Is(err, core.ErrDeviceDefinitionNotFound):
		return helpers.NewReasonError(fiber.StatusFailedDependency, "An error occurred completing tesla authorization", helpers.ReasonVINNotSupported)
	case errors.Is(err, core.ErrDecoderUnavailable):
		return fiber.NewError(fiber.StatusFailedDependency, "An error occurred completing tesla authorization")
	case errors.Is(err, core.ErrBadRequest):
		return fiber.NewError(fiber.StatusBadRequest, err.Error())
	case errors.Is(err, core.ErrUnsupportedCommand):
		return fiber.NewError(fiber.StatusBadRequest, err.Error())
	case errors.Is(err, core.ErrInactiveSubscription):
		return fiber.NewError(fiber.StatusForbidden, err.Error())
	default:
		// For unknown errors
		tc.logger.Err(err).Msg("Unexpected error.")
		return fiber.NewError(fiber.StatusInternalServerError, "Internal server error")
	}
}
