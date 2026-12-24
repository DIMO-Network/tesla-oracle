package controllers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/shared/pkg/cipher"
	"github.com/DIMO-Network/shared/pkg/db"
	shttp "github.com/DIMO-Network/shared/pkg/http"
	"github.com/DIMO-Network/shared/pkg/middleware/privilegetoken"
	"github.com/DIMO-Network/shared/pkg/privileges"
	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/DIMO-Network/tesla-oracle/internal/controllers/helpers"
	"github.com/DIMO-Network/tesla-oracle/internal/controllers/test"
	"github.com/DIMO-Network/tesla-oracle/internal/core"
	mods "github.com/DIMO-Network/tesla-oracle/internal/models"
	"github.com/DIMO-Network/tesla-oracle/internal/repository"
	"github.com/DIMO-Network/tesla-oracle/internal/service"
	work "github.com/DIMO-Network/tesla-oracle/internal/workers"
	"github.com/DIMO-Network/tesla-oracle/models"
	"github.com/aarondl/null/v8"
	"github.com/aarondl/sqlboiler/v4/boil"
	"github.com/ethereum/go-ethereum/common"
	jwtware "github.com/gofiber/contrib/jwt"
	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/lib/pq"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverdatabasesql"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/testcontainers/testcontainers-go"
)

const vin = "1HGCM82633A123456"
const walletAddress = "0x1234567890AbcdEF1234567890aBcdef12345678"

type TeslaControllerTestSuite struct {
	suite.Suite
	pdb       db.Store
	container testcontainers.Container
	ctx       context.Context
	settings  config.Settings
}

const migrationsDirRelPath = "../../migrations"
const vehicleTokenID = 789

// SetupSuite starts container db
func (s *TeslaControllerTestSuite) SetupSuite() {
	s.ctx = context.Background()
	s.pdb, s.container, s.settings = test.StartContainerDatabase(context.Background(), s.T(), migrationsDirRelPath)
	err := migrateRiver(s.ctx, s.pdb.DBS().Writer.DB)
	if err != nil {
		s.T().Fatal(err)
	}
	fmt.Println("Suite setup completed.")
}

func migrateRiver(ctx context.Context, db *sql.DB) error {
	driver := riverdatabasesql.New(db)
	migrator, err := rivermigrate.New(driver, &rivermigrate.Config{
		Schema: "tesla_oracle",
	})
	if err != nil {
		return fmt.Errorf("failed to create migrator: %w", err)
	}

	res, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil)
	if err != nil {
		return fmt.Errorf("failed to migrate: %w", err)
	}
	for _, version := range res.Versions {
		fmt.Printf("Migrated [%s] version %d\n", strings.ToUpper(string(res.Direction)), version.Version)
	}

	return nil
}

// TearDownTest after each test truncate tables
func (s *TeslaControllerTestSuite) TearDownTest() {
	fmt.Println("Truncating database ...")
	test.TruncateTables(s.pdb.DBS().Writer.DB, s.T())
}

// TearDownSuite cleanup at end by terminating container
func (s *TeslaControllerTestSuite) TearDownSuite() {
	fmt.Printf("shutting down postgres at with session: %s \n", s.container.SessionID())
	if err := s.container.Terminate(s.ctx); err != nil {
		s.T().Fatal(err)
	}

	fmt.Println("Suite teardown completed.")
}

func TestTeslaControllerTestSuite(t *testing.T) {
	suite.Run(t, new(TeslaControllerTestSuite))
}

func (s *TeslaControllerTestSuite) TestTelemetrySubscribe() {
	testCases := []struct {
		name                       string
		fleetStatus                *core.VehicleFleetStatus
		expectedAction             string
		expectedStatusCode         int
		expectedSubscriptionStatus string
	}{
		{
			name: "Start Streaming",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      true,
			},
			expectedAction:             service.ActionSetTelemetryConfig,
			expectedStatusCode:         fiber.StatusOK,
			expectedSubscriptionStatus: "active",
		},
		{
			name: "Start Polling",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: false,
				FirmwareVersion:                "2025.21.11",
				DiscountedDeviceData:           true,
			},
			expectedAction:             service.ActionStartPolling,
			expectedStatusCode:         fiber.StatusOK,
			expectedSubscriptionStatus: "active",
		},
		{
			name: "Open Tesla Deeplink",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      false,
			},
			expectedAction:             service.ActionOpenTeslaDeeplink,
			expectedStatusCode:         fiber.StatusConflict,
			expectedSubscriptionStatus: "pending",
		},
		{
			name: "Update Firmware",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: false,
				FirmwareVersion:                "2023.10.5",
			},
			expectedAction:             service.ActionUpdateFirmware,
			expectedStatusCode:         fiber.StatusConflict,
			expectedSubscriptionStatus: "pending",
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			// given
			settings, logger, repos := s.createTestDependencies()

			// when
			mockTeslaService, mockPollScheduler := s.setupMockServices(tc.fleetStatus, tc.expectedAction, false)
			tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, mockPollScheduler, *tokenManager)
			dbVin := s.createTestSyntheticDeviceWithStatus(new(cipher.ROT13Cipher), "")
			defer func() {
				_, _ = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			}()

			controller := NewTeslaController(settings, logger, teslaSvc, nil, nil)
			app := s.setupTestApp("/v1/telemetry/subscribe/:vehicleTokenId", "POST", controller.TelemetrySubscribe)

			//  then
			req := httptest.NewRequest("POST", "/v1/telemetry/subscribe/789", nil)
			req.Header.Set("Content-Type", "application/json")
			assert.NoError(s.T(), test.GenerateJWT(req))

			// Execute test
			resp, err := app.Test(req)

			// verify
			assert.NoError(s.T(), err)
			assert.Equal(s.T(), tc.expectedStatusCode, resp.StatusCode)
			s.assertMockCalls(mockTeslaService, mockPollScheduler, tc.expectedAction)
			s.assertSubscriptionStatus(tc.expectedSubscriptionStatus, vehicleTokenID)
		})
	}
}

func (s *TeslaControllerTestSuite) TestStartDataFlow() {
	testCases := []struct {
		name                       string
		fleetStatus                *core.VehicleFleetStatus
		expectedAction             string
		expectedStatusCode         int
		expectedConfigLimitReached bool
		expectedSubscriptionStatus string
	}{
		{
			name: "Start Streaming",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      true,
			},
			expectedAction:             service.ActionSetTelemetryConfig,
			expectedStatusCode:         fiber.StatusOK,
			expectedConfigLimitReached: false,
		},
		{
			name: "Start Polling",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: false,
				FirmwareVersion:                "2025.21.11",
				DiscountedDeviceData:           true,
			},
			expectedAction:             service.ActionStartPolling,
			expectedStatusCode:         fiber.StatusOK,
			expectedConfigLimitReached: false,
			// The poll job only runs for active devices.
			expectedSubscriptionStatus: "active",
		},
		{
			name: "Vehicle Not Ready",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      false,
			},
			expectedAction:             service.ActionOpenTeslaDeeplink,
			expectedStatusCode:         fiber.StatusConflict,
			expectedConfigLimitReached: false,
		},
		{
			name: "Telemetry subscription limit reached",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      true,
			},
			expectedAction:             service.ActionDummy,
			expectedStatusCode:         fiber.StatusConflict,
			expectedConfigLimitReached: true,
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			// given
			settings, logger, repos := s.createTestDependencies()

			// when
			mockTeslaService, mockPollScheduler := s.setupMockServices(tc.fleetStatus, tc.expectedAction, tc.expectedConfigLimitReached)
			mockIdentitySvc := s.setupMockIdentityService()

			tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, mockIdentitySvc, nil, mockPollScheduler, *tokenManager)
			dbVin := s.createTestSyntheticDeviceWithStatus(new(cipher.ROT13Cipher), "pending")
			defer func() {
				_, _ = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			}()

			controller := NewTeslaController(settings, logger, teslaSvc, nil, nil)
			app := s.setupTestApp("/v1/telemetry/:vehicleTokenId/start", "POST", controller.StartDataFlow)

			// then
			req := httptest.NewRequest("POST", "/v1/telemetry/789/start", nil)
			req.Header.Set("Content-Type", "application/json")
			assert.NoError(s.T(), test.GenerateJWT(req))

			resp, err := app.Test(req)

			// verify
			assert.NoError(s.T(), err)
			assert.Equal(s.T(), tc.expectedStatusCode, resp.StatusCode)
			s.assertMockCalls(mockTeslaService, mockPollScheduler, tc.expectedAction)
			expectedStatus := tc.expectedSubscriptionStatus
			if expectedStatus == "" {
				expectedStatus = "pending" // Status should remain unchanged
			}
			s.assertSubscriptionStatus(expectedStatus, vehicleTokenID)
			mockIdentitySvc.AssertExpectations(s.T())
		})
	}
}

func (s *TeslaControllerTestSuite) TestEnsureVehicleDataFlow() {
	testCases := []struct {
		name                string
		fleetStatus         *core.VehicleFleetStatus
		telemetryConfigured bool
		expectSubscribe     bool
		expectPolling       bool
		expectErr           bool
		expectedStatus      string
	}{
		{
			name: "Start Streaming",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      true,
			},
			expectSubscribe: true,
			expectedStatus:  "active",
		},
		{
			name: "Already Configured Streaming",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      true,
			},
			telemetryConfigured: true,
			expectedStatus:      "active",
		},
		{
			name: "Start Polling",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: false,
				FirmwareVersion:                "2025.21.11",
				DiscountedDeviceData:           true,
			},
			expectPolling:  true,
			expectedStatus: "active",
		},
		{
			name: "Vehicle Not Ready",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      false,
			},
			expectErr:      true,
			expectedStatus: "pending",
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			settings, logger, repos := s.createTestDependencies()
			mockTeslaService := new(test.MockTeslaFleetAPIService)
			mockPollScheduler := new(test.MockLegacyPollScheduler)
			cip := new(cipher.ROT13Cipher)

			tokenManager := core.NewTeslaTokenManager(cip, repos.Vehicle, mockTeslaService, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, mockPollScheduler, *tokenManager)

			dbVin := s.createTestSyntheticDeviceWithStatus(cip, "pending")
			defer func() {
				_, _ = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			}()

			mockTeslaService.On("VirtualKeyConnectionStatus", mock.Anything, "mockAccessToken", vin).Return(tc.fleetStatus, nil)
			if tc.fleetStatus != nil && tc.fleetStatus.KeyPaired {
				mockTeslaService.On("GetTelemetrySubscriptionStatus", mock.Anything, "mockAccessToken", vin).Return(&core.VehicleTelemetryStatus{
					Configured: tc.telemetryConfigured,
				}, nil)
			}
			if tc.expectSubscribe {
				mockTeslaService.On("SubscribeForTelemetryData", mock.Anything, "mockAccessToken", vin).Return(nil)
			}
			if tc.expectPolling {
				s.expectLegacyPollScheduledWhileActive(mockPollScheduler)
			}

			err := teslaSvc.EnsureVehicleDataFlow(s.ctx, vehicleTokenID)
			if tc.expectErr {
				require.Error(s.T(), err)
			} else {
				require.NoError(s.T(), err)
			}

			s.assertSubscriptionStatus(tc.expectedStatus, vehicleTokenID)
			mockTeslaService.AssertExpectations(s.T())
			mockPollScheduler.AssertExpectations(s.T())
		})
	}
}

func (s *TeslaControllerTestSuite) TestTelemetryUnSubscribe() {
	// given
	settings, logger, repos := s.createTestDependencies()

	// when
	mockTeslaService, mockIdentitySvc := s.setupUnsubscribeMocks()

	mockCredStore := repos.Credential.(*test.MockCredStore)
	tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, logger)
	teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, mockIdentitySvc, nil, nil, *tokenManager)
	controller := NewTeslaController(settings, logger, teslaSvc, nil, nil)

	dbVin := s.createTestSyntheticDeviceWithStatus(new(cipher.ROT13Cipher), "active")
	defer func() {
		_, _ = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
	}()

	// then
	app := s.setupTestApp("/v1/telemetry/unsubscribe/:vehicleTokenId", "POST", controller.UnsubscribeTelemetry)
	req := httptest.NewRequest("POST", "/v1/telemetry/unsubscribe/789", nil)
	assert.NoError(s.T(), test.GenerateJWT(req))

	resp, err := app.Test(req)

	//  verify
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), fiber.StatusOK, resp.StatusCode)
	s.assertSubscriptionStatus("inactive", vehicleTokenID)

	mockCredStore.AssertExpectations(s.T())
	mockTeslaService.AssertExpectations(s.T())
}

func (s *TeslaControllerTestSuite) TestListVehicles() {
	// given
	wallet := common.HexToAddress(walletAddress)
	settings := &config.Settings{MobileAppDevLicense: wallet, DevicesGRPCEndpoint: "localhost:50051"}
	logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr})
	vehicleRepo := repository.NewVehicleRepository(&s.pdb, new(cipher.ROT13Cipher), &logger)
	onboardingRepo := repository.NewOnboardingRepository(&s.pdb, &logger)

	onboardings := models.Onboarding{
		Vin:              vin,
		SyntheticTokenID: null.NewInt64(456, true),
		VehicleTokenID:   null.NewInt64(vehicleTokenID, true),
	}
	require.NoError(s.T(), onboardings.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))
	defer func() {
		_, _ = onboardings.Delete(s.ctx, s.pdb.DBS().Writer)
	}()

	credStore := repository.NewTempCredsStore(new(cipher.ROT13Cipher))

	// when
	mockIdentitySvc, mockTeslaService, mockDDService := s.setupListVehiclesMocks()
	repos := &repository.Repositories{
		Vehicle:    vehicleRepo,
		Credential: credStore,
		Onboarding: onboardingRepo,
	}
	tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, &logger)
	teslaSvc := service.NewTeslaService(settings, &logger, repos, mockTeslaService, mockIdentitySvc, mockDDService, nil, *tokenManager)
	controller := NewTeslaController(settings, &logger, teslaSvc, nil, nil)
	app := s.setupTestAppForListVehicles(controller)

	// then
	requestBody := `{"authorizationCode": "testAuthCode", "redirectUri": "https://example.com/callback"}`
	req := httptest.NewRequest("POST", "/v1/vehicles", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/json")
	assert.NoError(s.T(), test.GenerateJWT(req))

	resp, err := app.Test(req)

	// verify
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), fiber.StatusOK, resp.StatusCode)
	s.assertListVehiclesResponse(resp)

	// The Tesla login is kept with the VINs Tesla listed: onboarding only accepts those.
	creds, err := credStore.Retrieve(s.ctx, wallet)
	require.NoError(s.T(), err)
	assert.Equal(s.T(), []string{vin}, creds.VINs)

	mockIdentitySvc.AssertExpectations(s.T())
	mockTeslaService.AssertExpectations(s.T())
	mockDDService.AssertExpectations(s.T())
}

func (s *TeslaControllerTestSuite) TestReauthenticate() {
	// given
	wallet := common.HexToAddress(walletAddress)
	settings := &config.Settings{MobileAppDevLicense: wallet, DevicesGRPCEndpoint: "localhost:50051"}
	logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr})
	vehicleRepo := repository.NewVehicleRepository(&s.pdb, new(cipher.ROT13Cipher), &logger)
	onboardingRepo := repository.NewOnboardingRepository(&s.pdb, &logger)

	// Create existing synthetic device to simulate re-authentication scenario
	synthDevice := models.SyntheticDevice{
		Address:           common.HexToAddress(walletAddress).Bytes(),
		Vin:               vin,
		WalletChildNumber: null.IntFrom(1),
		VehicleTokenID:    null.IntFrom(vehicleTokenID),
		TokenID:           null.IntFrom(456),
	}
	require.NoError(s.T(), synthDevice.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))
	defer func() {
		_, _ = synthDevice.Delete(s.ctx, s.pdb.DBS().Writer)
	}()

	credStore := repository.NewTempCredsStore(new(cipher.ROT13Cipher))

	// when
	mockIdentitySvc, mockTeslaService, mockDDService := s.setupListVehiclesMocks()
	mockIdentitySvc.On("FetchVehiclesByWalletAddress", wallet.String()).Return([]mods.Vehicle{
		{TokenID: vehicleTokenID, Owner: wallet.String()},
	}, nil).Once()
	repos := &repository.Repositories{
		Vehicle:    vehicleRepo,
		Credential: credStore,
		Onboarding: onboardingRepo,
	}
	tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, &logger)
	teslaSvc := service.NewTeslaService(settings, &logger, repos, mockTeslaService, mockIdentitySvc, mockDDService, nil, *tokenManager)
	controller := NewTeslaController(settings, &logger, teslaSvc, nil, nil)
	app := s.setupTestAppForReauthenticate(controller)

	// then
	requestBody := `{"authorizationCode": "testAuthCode", "redirectUri": "https://example.com/callback"}`
	req := httptest.NewRequest("POST", "/v1/reauthenticate", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/json")
	assert.NoError(s.T(), test.GenerateJWT(req))

	resp, err := app.Test(req)

	// verify
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), fiber.StatusOK, resp.StatusCode)
	s.assertListVehiclesResponse(resp)

	// Verify that credentials were updated in DB
	updatedDevice, err := vehicleRepo.GetSyntheticDeviceByVin(s.ctx, vin)
	require.NoError(s.T(), err)
	assert.True(s.T(), updatedDevice.AccessToken.Valid)
	assert.NotEmpty(s.T(), updatedDevice.AccessToken.String)
	assert.True(s.T(), updatedDevice.RefreshToken.Valid)
	assert.NotEmpty(s.T(), updatedDevice.RefreshToken.String)

	mockIdentitySvc.AssertExpectations(s.T())
	mockTeslaService.AssertExpectations(s.T())
	mockDDService.AssertExpectations(s.T())
}

// Several wallets can mint the same VIN, each with its own synthetic_devices row.
// Reauthentication must write the new tokens only to rows the caller owns.
func (s *TeslaControllerTestSuite) TestReauthenticateSharedVin() {
	// given
	wallet := common.HexToAddress(walletAddress)
	settings := &config.Settings{MobileAppDevLicense: wallet, DevicesGRPCEndpoint: "localhost:50051"}
	logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr})
	vehicleRepo := repository.NewVehicleRepository(&s.pdb, new(cipher.ROT13Cipher), &logger)
	onboardingRepo := repository.NewOnboardingRepository(&s.pdb, &logger)

	// Inserted first, so an unordered lookup by VIN finds it first.
	otherWalletDevice := models.SyntheticDevice{
		Address:           common.HexToAddress("0x00000000000000000000000000000000000000a1").Bytes(),
		Vin:               vin,
		WalletChildNumber: null.IntFrom(2),
		VehicleTokenID:    null.IntFrom(130),
		TokenID:           null.IntFrom(555),
	}
	require.NoError(s.T(), otherWalletDevice.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))
	callerDevice := models.SyntheticDevice{
		Address:           common.HexToAddress("0x00000000000000000000000000000000000000a2").Bytes(),
		Vin:               vin,
		WalletChildNumber: null.IntFrom(1),
		VehicleTokenID:    null.IntFrom(vehicleTokenID),
		TokenID:           null.IntFrom(456),
	}
	require.NoError(s.T(), callerDevice.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))

	credStore := repository.NewTempCredsStore(new(cipher.ROT13Cipher))

	// when
	mockIdentitySvc, mockTeslaService, mockDDService := s.setupListVehiclesMocks()
	mockIdentitySvc.On("FetchVehiclesByWalletAddress", wallet.String()).Return([]mods.Vehicle{
		{TokenID: vehicleTokenID, Owner: wallet.String()},
	}, nil).Once()
	repos := &repository.Repositories{
		Vehicle:    vehicleRepo,
		Credential: credStore,
		Onboarding: onboardingRepo,
	}
	tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, &logger)
	teslaSvc := service.NewTeslaService(settings, &logger, repos, mockTeslaService, mockIdentitySvc, mockDDService, nil, *tokenManager)
	controller := NewTeslaController(settings, &logger, teslaSvc, nil, nil)
	app := s.setupTestAppForReauthenticate(controller)

	// then
	requestBody := `{"authorizationCode": "testAuthCode", "redirectUri": "https://example.com/callback"}`
	req := httptest.NewRequest("POST", "/v1/reauthenticate", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/json")
	assert.NoError(s.T(), test.GenerateJWT(req))

	resp, err := app.Test(req)

	// verify
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), fiber.StatusOK, resp.StatusCode)

	caller, err := models.FindSyntheticDevice(s.ctx, s.pdb.DBS().Reader, callerDevice.Address)
	require.NoError(s.T(), err)
	assert.True(s.T(), caller.AccessToken.Valid, "caller's row did not get the new tokens")
	assert.True(s.T(), caller.RefreshToken.Valid, "caller's row did not get the new tokens")

	other, err := models.FindSyntheticDevice(s.ctx, s.pdb.DBS().Reader, otherWalletDevice.Address)
	require.NoError(s.T(), err)
	assert.False(s.T(), other.AccessToken.Valid, "another wallet's row got the caller's tokens")
	assert.False(s.T(), other.RefreshToken.Valid, "another wallet's row got the caller's tokens")

	mockIdentitySvc.AssertExpectations(s.T())
}

func (s *TeslaControllerTestSuite) TestGetVirtualKeyStatus() {
	// given
	settings, logger, repos := s.createTestDependencies()

	// when
	mockTeslaService, mockCredStore := s.setupVirtualKeyStatusMocks()
	repos.Credential = mockCredStore

	tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, logger)
	teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, nil, *tokenManager)
	controller := NewTeslaController(settings, logger, teslaSvc, nil, nil)

	// then
	app := s.setupFiberApp("/v1/virtual-key", "GET", controller.GetVirtualKeyStatus)
	req := test.BuildRequest("GET", "/v1/virtual-key?vin="+vin, "")
	assert.NoError(s.T(), test.GenerateJWT(req))

	resp, err := app.Test(req)

	// verify
	require.NoError(s.T(), err)
	assert.Equal(s.T(), fiber.StatusOK, resp.StatusCode)
	s.assertVirtualKeyStatusResponse(resp)

	mockCredStore.AssertExpectations(s.T())
	mockTeslaService.AssertExpectations(s.T())
}

// The action says what the person has to do before the car can send data, before
// anything is minted.
func (s *TeslaControllerTestSuite) TestGetVirtualKeyStatusAction() {
	for _, tt := range []struct {
		name   string
		fleet  core.VehicleFleetStatus
		status string
		action string
	}{
		{
			name:   "key needed",
			fleet:  core.VehicleFleetStatus{VehicleCommandProtocolRequired: true},
			status: "Unpaired", action: service.ActionOpenTeslaDeeplink,
		},
		{
			name:   "key paired",
			fleet:  core.VehicleFleetStatus{VehicleCommandProtocolRequired: true, KeyPaired: true},
			status: "Paired", action: service.ActionSetTelemetryConfig,
		},
		{
			name:   "streaming allowed, no key needed",
			fleet:  core.VehicleFleetStatus{FirmwareVersion: "2025.21.11", SafetyScreenStreamingToggleEnabled: new(true)},
			status: "Unpaired", action: service.ActionSetTelemetryConfig,
		},
		{
			name:   "streaming switched off in the car",
			fleet:  core.VehicleFleetStatus{FirmwareVersion: "2025.21.11", SafetyScreenStreamingToggleEnabled: new(false)},
			status: "Unpaired", action: service.ActionPromptToggle,
		},
		{
			name:   "firmware too old",
			fleet:  core.VehicleFleetStatus{FirmwareVersion: "2024.1.1"},
			status: "Unpaired", action: service.ActionUpdateFirmware,
		},
		{
			name:   "polled car needs nothing from the person",
			fleet:  core.VehicleFleetStatus{FirmwareVersion: "2025.21.11", DiscountedDeviceData: true},
			status: "Incapable", action: service.ActionSetTelemetryConfig,
		},
		{
			name:   "unreadable firmware",
			fleet:  core.VehicleFleetStatus{FirmwareVersion: "garbage"},
			status: "Unpaired", action: "",
		},
	} {
		s.Run(tt.name, func() {
			settings, logger, repos := s.createTestDependencies()
			mockTeslaService, mockCredStore, _, _ := s.setupGenericMocks(MockConfig{FleetStatus: &tt.fleet, NeedsCredStore: true})
			repos.Credential = mockCredStore
			tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, nil, *tokenManager)
			controller := NewTeslaController(settings, logger, teslaSvc, nil, nil)

			app := s.setupFiberApp("/v1/virtual-key", "GET", controller.GetVirtualKeyStatus)
			req := test.BuildRequest("GET", "/v1/virtual-key?vin="+vin, "")
			s.Require().NoError(test.GenerateJWT(req))
			resp, err := app.Test(req)
			s.Require().NoError(err)

			var body map[string]any
			s.assertJSONResponse(resp, &body, fiber.StatusOK)
			s.Equal(tt.status, body["status"])
			if tt.action == "" {
				s.NotContains(body, "action")
			} else {
				s.Equal(tt.action, body["action"])
			}
		})
	}
}

// One car DIMO can't read must not hide the others on the account.
func (s *TeslaControllerTestSuite) TestListVehiclesSkipsUnreadableCars() {
	const unreadable = "1HGCM82633A000001"
	for _, tt := range []struct {
		name   string
		vins   []string
		status int
		listed []string
	}{
		{"no cars", nil, fiber.StatusOK, []string{}},
		{"first can't be decoded", []string{unreadable, vin}, fiber.StatusOK, []string{vin}},
		{"last can't be decoded", []string{vin, unreadable}, fiber.StatusOK, []string{vin}},
		{"none can be decoded", []string{unreadable}, fiber.StatusFailedDependency, nil},
	} {
		s.Run(tt.name, func() {
			settings, logger, repos := s.createTestDependencies()
			token := generateTokenWithClaims()
			tesla := new(test.MockTeslaFleetAPIService)
			tesla.On("CompleteTeslaAuthCodeExchange", mock.Anything, "testAuthCode", "https://example.com/callback").Return(&core.TeslaAuthCodeResponse{
				AccessToken: token, RefreshToken: "mockRefreshToken", Expiry: time.Now().Add(time.Hour),
			}, nil)
			cars := make([]core.TeslaVehicle, 0, len(tt.vins))
			for i, v := range tt.vins {
				cars = append(cars, core.TeslaVehicle{VIN: v, ID: i + 1})
			}
			tesla.On("GetVehicles", mock.Anything, token).Return(cars, nil)
			definitions := new(test.MockDeviceDefinitionsAPIService)
			definitions.On("DecodeVin", unreadable, "USA").Return((*service.DecodeVinResponse)(nil), errors.New("no match"))
			definitions.On("DecodeVin", vin, "USA").Return(&service.DecodeVinResponse{DeviceDefinitionID: "12345"}, nil)
			identity := new(test.MockIdentityAPIService)
			identity.On("FetchDeviceDefinitionByID", "12345").Return(&mods.DeviceDefinition{DeviceDefinitionID: "12345", Model: "Model 3", Year: 2019}, nil)

			repos.Credential = repository.NewTempCredsStore(new(cipher.ROT13Cipher))
			tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, tesla, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, tesla, identity, definitions, nil, *tokenManager)
			app := s.setupTestAppForListVehicles(NewTeslaController(settings, logger, teslaSvc, nil, nil))
			req := httptest.NewRequest("POST", "/v1/vehicles", strings.NewReader(`{"authorizationCode": "testAuthCode", "redirectUri": "https://example.com/callback"}`))
			req.Header.Set("Content-Type", "application/json")
			s.Require().NoError(test.GenerateJWT(req))
			resp, err := app.Test(req)
			s.Require().NoError(err)
			s.Equal(tt.status, resp.StatusCode)
			if tt.status != fiber.StatusOK {
				return
			}
			var body CompleteOAuthExchangeResponseWrapper
			s.assertJSONResponse(resp, &body, fiber.StatusOK)
			got := make([]string, 0)
			for _, v := range body.Vehicles {
				got = append(got, v.VIN)
			}
			s.Equal(tt.listed, got)
		})
	}
}

// A connected car gets its new tokens on reauthentication even while its VIN can't be
// decoded, and is in the answer: clients take a missing car for the wrong Tesla account.
func (s *TeslaControllerTestSuite) TestReauthenticateUnreadableCar() {
	settings, logger, repos := s.createTestDependencies()
	device := models.SyntheticDevice{
		Address: common.HexToAddress(walletAddress).Bytes(), Vin: vin, WalletChildNumber: null.IntFrom(1),
		VehicleTokenID: null.IntFrom(vehicleTokenID), TokenID: null.IntFrom(456),
	}
	s.Require().NoError(device.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))

	token := generateTokenWithClaims()
	tesla := new(test.MockTeslaFleetAPIService)
	tesla.On("CompleteTeslaAuthCodeExchange", mock.Anything, "testAuthCode", "https://example.com/callback").Return(&core.TeslaAuthCodeResponse{
		AccessToken: token, RefreshToken: "mockRefreshToken", Expiry: time.Now().Add(time.Hour),
	}, nil)
	tesla.On("GetVehicles", mock.Anything, token).Return([]core.TeslaVehicle{{VIN: vin, ID: 1}}, nil)
	definitions := new(test.MockDeviceDefinitionsAPIService)
	definitions.On("DecodeVin", vin, "USA").Return((*service.DecodeVinResponse)(nil), errors.New("no match"))
	wallet := common.HexToAddress(walletAddress)
	identity := new(test.MockIdentityAPIService)
	identity.On("FetchVehiclesByWalletAddress", wallet.String()).Return([]mods.Vehicle{{TokenID: vehicleTokenID, Owner: wallet.String()}}, nil)

	repos.Vehicle = repository.NewVehicleRepository(&s.pdb, new(cipher.ROT13Cipher), logger)
	repos.Credential = repository.NewTempCredsStore(new(cipher.ROT13Cipher))
	tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, tesla, logger)
	teslaSvc := service.NewTeslaService(settings, logger, repos, tesla, identity, definitions, nil, *tokenManager)
	app := s.setupTestAppForReauthenticate(NewTeslaController(settings, logger, teslaSvc, nil, nil))
	req := httptest.NewRequest("POST", "/v1/reauthenticate", strings.NewReader(`{"authorizationCode": "testAuthCode", "redirectUri": "https://example.com/callback"}`))
	req.Header.Set("Content-Type", "application/json")
	s.Require().NoError(test.GenerateJWT(req))
	resp, err := app.Test(req)
	s.Require().NoError(err)
	var body CompleteOAuthExchangeResponseWrapper
	s.assertJSONResponse(resp, &body, fiber.StatusOK)
	s.Equal([]mods.TeslaVehicleRes{{ExternalID: "1", VIN: vin}}, body.Vehicles)

	updated, err := repos.Vehicle.GetSyntheticDeviceByVin(s.ctx, vin)
	s.Require().NoError(err)
	s.NotEmpty(updated.AccessToken.String)
	s.NotEmpty(updated.RefreshToken.String)
}

func (s *TeslaControllerTestSuite) TestGetStatus() {
	expectedStartEndpoint := fmt.Sprintf("/v1/telemetry/%d/start", vehicleTokenID)
	testCases := []struct {
		name               string
		fleetStatus        *core.VehicleFleetStatus
		expectedResponse   *mods.StatusDecision
		expectedStatusCode int
		telemetryStatus    bool
		customToken        string // Optional: custom JWT token with specific scopes
		requireScopes      bool   // Whether to set required scopes in settings
	}{
		{
			name: "VehicleCommandProtocolRequired and KeyPaired",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      true,
			},
			telemetryStatus: false,
			expectedResponse: &mods.StatusDecision{
				Message: service.MessageReadyToStartDataFlow,
				Next: &mods.NextAction{
					Method:   "POST",
					Endpoint: expectedStartEndpoint,
				},
			},
			expectedStatusCode: fiber.StatusOK,
		},
		{
			name: "VehicleCommandProtocolRequired and KeyNotPaired",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      false,
			},
			telemetryStatus: false,
			expectedResponse: &mods.StatusDecision{
				Message: service.MessageVirtualKeyNotPaired,
			},
			expectedStatusCode: fiber.StatusOK,
		},
		{
			name: "Firmware too old",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: false,
				FirmwareVersion:                "2023.10.14",
			},
			telemetryStatus: false,
			expectedResponse: &mods.StatusDecision{
				Message: service.MessageFirmwareTooOld,
			},
			expectedStatusCode: fiber.StatusOK,
		},
		{
			name: "Start Polling",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: false,
				FirmwareVersion:                "2025.21.11",
				DiscountedDeviceData:           true,
			},
			telemetryStatus: false,
			expectedResponse: &mods.StatusDecision{
				Message: service.MessageTelemetryConfigured,
			},
			expectedStatusCode: fiber.StatusOK,
		},
		{
			name: "Prompt to Toggle",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired:     false,
				SafetyScreenStreamingToggleEnabled: func(b bool) *bool { return &b }(false),
				FirmwareVersion:                    "2025.21.11",
			},
			telemetryStatus: false,
			expectedResponse: &mods.StatusDecision{
				Message: service.MessageStreamingToggleDisabled,
			},
			expectedStatusCode: fiber.StatusOK,
		},
		{
			name: "SafetyScreenStreamingToggleEnabled",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired:     false,
				SafetyScreenStreamingToggleEnabled: func(b bool) *bool { return &b }(true),
				FirmwareVersion:                    "2025.21.11",
			},
			telemetryStatus: false,
			expectedResponse: &mods.StatusDecision{
				Message: service.MessageReadyToStartDataFlow,
				Next: &mods.NextAction{
					Method:   "POST",
					Endpoint: expectedStartEndpoint,
				},
			},
			expectedStatusCode: fiber.StatusOK,
		},
		{
			name: "Telemetry already configured",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired:     false,
				SafetyScreenStreamingToggleEnabled: func(b bool) *bool { return &b }(true),
				FirmwareVersion:                    "2025.21.11",
			},
			telemetryStatus: true,
			expectedResponse: &mods.StatusDecision{
				Message: service.MessageTelemetryConfigured,
			},
			expectedStatusCode: fiber.StatusOK,
		},
		{
			name: "Missing required scopes",
			fleetStatus: &core.VehicleFleetStatus{
				VehicleCommandProtocolRequired: true,
				KeyPaired:                      true,
			},
			telemetryStatus: false,
			customToken:     createJWTTokenWithScopes([]string{"vehicle_device_data"}), // Missing vehicle_location
			requireScopes:   true,
			expectedResponse: &mods.StatusDecision{
				Action:  service.ActionMissingScopes,
				Message: service.MessageGenericLoginRequired,
			},
			expectedStatusCode: fiber.StatusOK,
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			// given
			settings, logger, repos := s.createTestDependencies()

			// Set required scopes if needed for this test case
			if tc.requireScopes {
				settings.TeslaRequiredScopes = "vehicle_device_data,vehicle_location"
			}

			// when
			var mockTeslaService *test.MockTeslaFleetAPIService
			var mockCredStore *test.MockCredStore

			// Skip fleet status mock setup for missing scopes test since VirtualKeyConnectionStatus won't be called
			if tc.requireScopes {
				// Don't set up VirtualKeyConnectionStatus mock - scope check happens before it's called
				mockTeslaService = new(test.MockTeslaFleetAPIService)
			} else {
				mockTeslaService, mockCredStore = s.setupGetStatusMocks(tc.fleetStatus)
				repos.Credential = mockCredStore

				// Add telemetry status mock for test cases that result in ActionSetTelemetryConfig
				if (tc.fleetStatus.VehicleCommandProtocolRequired && tc.fleetStatus.KeyPaired) ||
					(tc.fleetStatus.SafetyScreenStreamingToggleEnabled != nil && *tc.fleetStatus.SafetyScreenStreamingToggleEnabled) {
					mockTeslaService.On("GetTelemetrySubscriptionStatus", mock.Anything, mock.Anything, vin).Return(&core.VehicleTelemetryStatus{
						Configured: tc.telemetryStatus,
					}, nil)
				}
			}

			mockIdentitySvc := s.setupMockIdentityService()

			tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, mockIdentitySvc, nil, nil, *tokenManager)

			// Create synthetic device with custom token if provided
			var dbVin *models.SyntheticDevice
			if tc.customToken != "" {
				dbVin = s.createTestSyntheticDeviceWithCustomToken(new(cipher.ROT13Cipher), tc.customToken, "")
			} else {
				dbVin = s.createTestSyntheticDeviceWithStatus(new(cipher.ROT13Cipher), "")
			}
			defer func() {
				_, _ = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			}()

			controller := NewTeslaController(settings, logger, teslaSvc, nil, nil)
			app := s.setupTestApp("/v1/:vehicleTokenId/status", "GET", controller.GetStatus)

			// then
			req := test.BuildRequest("GET", fmt.Sprintf("/v1/%d/status", vehicleTokenID), "")
			req.Header.Set("Authorization", "Bearer mockToken")

			resp, err := app.Test(req, -1)
			s.Require().NoError(err)
			s.assertGetStatusResponse(resp, tc.expectedResponse, tc.expectedStatusCode)

			mockTeslaService.AssertExpectations(s.T())
		})
	}
}

func (s *TeslaControllerTestSuite) TestGetStatusNotOwner() {
	// given
	synthDeviceAddressStr := "0xabcdef1234567890abcdef1234567890abcdef12"

	// when
	mockIdentitySvc := new(test.MockIdentityAPIService)
	mockVehicle := &mods.Vehicle{
		Owner:   "0xabcdef1234567890abcdef1234567890abcdef12",
		TokenID: vehicleTokenID,
		SyntheticDevice: mods.SyntheticDevice{
			Address: synthDeviceAddressStr,
		},
	}
	mockIdentitySvc.On("FetchVehicleByTokenID", int64(vehicleTokenID)).Return(mockVehicle, nil)
	mockTeslaService, mockCredStore := s.initMocks()
	logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr})

	vehicleRepo := repository.NewVehicleRepository(&s.pdb, new(cipher.ROT13Cipher), &logger)
	onboardingRepo := repository.NewOnboardingRepository(&s.pdb, &logger)
	repos := &repository.Repositories{
		Vehicle:    vehicleRepo,
		Credential: mockCredStore,
		Onboarding: onboardingRepo,
	}

	settings := config.Settings{DevicesGRPCEndpoint: "localhost:50051"}
	tokenManager := core.NewTeslaTokenManager(new(cipher.ROT13Cipher), repos.Vehicle, mockTeslaService, &logger)
	teslaSvc := service.NewTeslaService(&settings, &logger, repos, mockTeslaService, mockIdentitySvc, nil, nil, *tokenManager)

	controller := func() *TeslaController {
		return NewTeslaController(&settings, &logger, teslaSvc, nil, nil)
	}()
	synthDeviceAddress := common.HexToAddress(synthDeviceAddressStr)
	dbVin := models.SyntheticDevice{
		Address:           synthDeviceAddress.Bytes(),
		Vin:               vin,
		TokenID:           null.NewInt(456, true),
		VehicleTokenID:    null.NewInt(vehicleTokenID, true),
		WalletChildNumber: null.IntFrom(111),
	}

	require.NoError(s.T(), dbVin.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))

	app := s.setupFiberApp("/v1/:vehicleTokenId/status", "GET", controller.GetStatus)

	// then
	req := test.BuildRequest("GET", fmt.Sprintf("/v1/%d/status", vehicleTokenID), "")
	err := generateJWT(req)
	assert.NoError(s.T(), err)

	resp, err := app.Test(req)

	// verify
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), fiber.StatusUnauthorized, resp.StatusCode)
	mockTeslaService.AssertExpectations(s.T())
}

func (s *TeslaControllerTestSuite) TestGetOrRefreshAccessToken() {
	testCases := []struct {
		name              string
		syntheticDevice   *models.SyntheticDevice
		decryptError      error
		decryptedToken    string
		refreshTokenValid bool
		refreshTokenError error
		expectedToken     string
		expectedError     string
	}{
		{
			name: "Valid access token",
			syntheticDevice: &models.SyntheticDevice{
				AccessToken:      null.StringFrom("encryptedAccessToken"),
				RefreshExpiresAt: null.TimeFrom(time.Now().Add(1 * time.Hour)),
			},
			decryptedToken: "validAccessToken",
			expectedToken:  "validAccessToken",
		},
		{
			name: "Refresh token expired",
			syntheticDevice: &models.SyntheticDevice{
				AccessToken:      null.StringFrom("encryptedExpiredAccessToken"),
				RefreshToken:     null.StringFrom("encryptedExpiredRefreshToken"),
				AccessExpiresAt:  null.TimeFrom(time.Now().Add(-1 * time.Hour)),
				RefreshExpiresAt: null.TimeFrom(time.Now().Add(-1 * time.Hour)),
			},
			decryptedToken:    "expiredAccessToken",
			refreshTokenValid: true,
			refreshTokenError: fmt.Errorf("refresh token expired"),
			expectedError:     core.ErrTokenExpired.Error(),
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			// when
			mockCipher := new(test.MockCipher)
			mockCipher.On("Decrypt", tc.syntheticDevice.AccessToken.String).Return(tc.decryptedToken, tc.decryptError)
			if tc.refreshTokenValid {
				mockCipher.On("Decrypt", tc.syntheticDevice.RefreshToken.String).Return(tc.decryptedToken, tc.decryptError)
			}
			mockTeslaService := new(test.MockTeslaFleetAPIService)
			if tc.refreshTokenValid {
				//mockTeslaService := new(test.MockTeslaFleetAPIService)
				mockTeslaService.On("RefreshAccessToken", mock.Anything, tc.syntheticDevice.RefreshToken.String).Return(tc.decryptedToken, tc.refreshTokenError)
			}
			logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr})
			tokenManager := core.NewTeslaTokenManager(mockCipher, nil, mockTeslaService, &logger)

			// then
			token, err := tokenManager.GetOrRefreshAccessToken(context.TODO(), tc.syntheticDevice)

			// verify
			if tc.expectedError != "" {
				s.Require().Error(err)
				s.Contains(err.Error(), tc.expectedError)
			} else {
				s.Require().NoError(err)
				s.Equal(tc.expectedToken, token)
			}

			mockCipher.AssertExpectations(s.T())
		})
	}
}

func (s *TeslaControllerTestSuite) TestGetStatusWithTokenRefreshErrors() {
	testCases := []struct {
		name               string
		refreshError       error
		expectedStatusCode int
		expectedAction     string
		expectedMessage    string
	}{
		{
			name:               "Tesla API consent revoked error",
			refreshError:       fmt.Errorf(`{"error": "login_required", "error_description": "User revoked the consent."}`),
			expectedStatusCode: fiber.StatusOK,
			expectedAction:     service.ActionLoginRequired,
			expectedMessage:    service.MessageConsentRevoked,
		},
		{
			name:               "Tesla API invalid refresh token error",
			refreshError:       fmt.Errorf(`{"error": "login_required", "error_description": "The refresh_token is invalid. Generate a new refresh_token by forcing user to re-authenticate."}`),
			expectedStatusCode: fiber.StatusOK,
			expectedAction:     service.ActionLoginRequired,
			expectedMessage:    service.MessageInvalidRefreshToken,
		},
		{
			name:               "Tesla API refresh token expired error",
			refreshError:       fmt.Errorf(`{"error": "login_required", "error_description": "The refresh_token is expired."}`),
			expectedStatusCode: fiber.StatusOK,
			expectedAction:     service.ActionLoginRequired,
			expectedMessage:    service.MessageRefreshTokenExpired,
		},
		{
			name:               "Tesla API generic login required error",
			refreshError:       fmt.Errorf(`{"error": "login_required", "error_description": "Some other authentication issue."}`),
			expectedStatusCode: fiber.StatusOK,
			expectedAction:     service.ActionLoginRequired,
			expectedMessage:    service.MessageGenericLoginRequired,
		},
		{
			name:               "Tesla API server error (should retry)",
			refreshError:       fmt.Errorf(`{"error": "server_error", "error_description": "Internal server error occurred."}`),
			expectedStatusCode: fiber.StatusOK,
			expectedAction:     service.ActionRetryRefresh,
			expectedMessage:    "Token refresh failed: Internal server error occurred.. Please try again.",
		},
		{
			// How RefreshToken returns it in prod: shttp's status message, wrapped.
			name: "Tesla login_required as RefreshToken returns it",
			refreshError: fmt.Errorf("failed to perform request: %w", shttp.BuildResponseError(401, fmt.Errorf(
				`received non success status code 401 for url https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/token with body: {"error":"login_required","error_description":"user session flushed"}`))),
			expectedStatusCode: fiber.StatusOK,
			expectedAction:     service.ActionLoginRequired,
			expectedMessage:    service.MessageGenericLoginRequired,
		},
		{
			name:               "Non-JSON network error (should retry)",
			refreshError:       fmt.Errorf("network connection timeout"),
			expectedStatusCode: fiber.StatusOK,
			expectedAction:     service.ActionRetryRefresh,
			expectedMessage:    "Token refresh failed: network connection timeout. Please try again.",
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			// given
			settings, logger, repos := s.createTestDependencies()

			// Create mock Tesla service that will return refresh token error
			mockTeslaService := new(test.MockTeslaFleetAPIService)
			// Mock RefreshToken to return the specific error we want to test
			// The second parameter should be the decrypted refresh token value
			mockTeslaService.On("RefreshToken", mock.Anything, "validRefreshToken").Return(nil, tc.refreshError)

			// Create a synthetic device with expired access token to trigger refresh
			cip := new(cipher.ROT13Cipher)
			dbVin := s.createTestSyntheticDeviceWithExpiredTokens(cip)
			defer func() {
				_, _ = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			}()

			// Create token manager and service following the same pattern as TestGetStatus
			tokenManager := core.NewTeslaTokenManager(cip, repos.Vehicle, mockTeslaService, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, nil, *tokenManager)

			controller := NewTeslaController(settings, logger, teslaSvc, nil, nil)
			app := s.setupTestApp("/v1/:vehicleTokenId/status", "GET", controller.GetStatus)

			// when
			req := test.BuildRequest("GET", fmt.Sprintf("/v1/%d/status", vehicleTokenID), "")
			req.Header.Set("Authorization", "Bearer mockToken")

			resp, err := app.Test(req, -1)

			// then
			s.Require().NoError(err)
			s.Equal(tc.expectedStatusCode, resp.StatusCode)

			// Parse response body to check action and message
			var response mods.VehicleStatusResponse
			bodyBytes, err := io.ReadAll(resp.Body)
			s.Require().NoError(err)
			err = json.Unmarshal(bodyBytes, &response)
			s.Require().NoError(err)

			s.Equal(tc.expectedAction, response.Action)
			s.Equal(tc.expectedMessage, response.Message)

			mockTeslaService.AssertExpectations(s.T())
		})
	}
}

func (s *TeslaControllerTestSuite) createTestSyntheticDeviceWithExpiredTokens(cipher cipher.Cipher) *models.SyntheticDevice {
	encryptedAccessToken, _ := cipher.Encrypt("expiredAccessToken")
	encryptedRefreshToken, _ := cipher.Encrypt("validRefreshToken")

	// Set access token as expired to force refresh, but refresh token still valid
	accessExpiredTime := time.Now().Add(-1 * time.Hour).UTC()
	refreshValidTime := time.Now().Add(1 * time.Hour).UTC()

	dbVin := &models.SyntheticDevice{
		Address:           common.HexToAddress("0xabcdef1234567890abcdef1234567890abcdef12").Bytes(),
		Vin:               vin,
		TokenID:           null.NewInt(456, true),
		VehicleTokenID:    null.NewInt(vehicleTokenID, true),
		WalletChildNumber: null.IntFrom(111),
		AccessToken:       null.StringFrom(encryptedAccessToken),
		RefreshToken:      null.StringFrom(encryptedRefreshToken),
		AccessExpiresAt:   null.TimeFrom(accessExpiredTime),
		RefreshExpiresAt:  null.TimeFrom(refreshValidTime),
	}

	require.NoError(s.T(), dbVin.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))
	return dbVin
}

func (s *TeslaControllerTestSuite) TestSubmitCommand() {
	testCases := []struct {
		name                     string
		command                  string
		subscriptionStatus       string
		expectedStatusCode       int
		expectedCommandID        string
		expectedStatus           string
		expectedMessage          string
		saveCommandError         error
		vehicleOwnerMismatch     bool
		syntheticDeviceNotExists bool
		notValidJSON             bool
	}{
		{
			name:               "Successful frunk open command",
			command:            core.CommandFrunkOpen,
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusOK,
			expectedCommandID:  "1",
			expectedStatus:     core.CommandStatusPending,
			expectedMessage:    "Command submitted successfully and queued for execution",
		},
		{
			name:               "Successful trunk open command",
			command:            core.CommandTrunkOpen,
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusOK,
			expectedCommandID:  "2",
			expectedStatus:     core.CommandStatusPending,
			expectedMessage:    "Command submitted successfully and queued for execution",
		},
		{
			name:               "Successful doors lock command",
			command:            core.CommandDoorsLock,
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusOK,
			expectedCommandID:  "3",
			expectedStatus:     core.CommandStatusPending,
			expectedMessage:    "Command submitted successfully and queued for execution",
		},
		{
			name:               "Successful doors unlock command",
			command:            core.CommandDoorsUnlock,
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusOK,
			expectedCommandID:  "4",
			expectedStatus:     core.CommandStatusPending,
			expectedMessage:    "Command submitted successfully and queued for execution",
		},
		{
			name:               "Successful charge start command",
			command:            core.CommandChargeStart,
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusOK,
			expectedCommandID:  "5",
			expectedStatus:     core.CommandStatusPending,
			expectedMessage:    "Command submitted successfully and queued for execution",
		},
		{
			name:               "Successful charge stop command",
			command:            core.CommandChargeStop,
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusOK,
			expectedCommandID:  "6",
			expectedStatus:     core.CommandStatusPending,
			expectedMessage:    "Command submitted successfully and queued for execution",
		},
		{
			name:               "Empty command",
			command:            "",
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusBadRequest,
		},
		{
			name:               "Unsupported command",
			command:            "windows/open",
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusBadRequest,
		},
		{
			name:               "Inactive subscription",
			command:            "frunk/open",
			subscriptionStatus: "inactive",
			expectedStatusCode: fiber.StatusForbidden,
		},
		{
			name:                 "Vehicle ownership mismatch",
			command:              "frunk/open",
			subscriptionStatus:   "active",
			expectedStatusCode:   fiber.StatusUnauthorized,
			vehicleOwnerMismatch: true,
		},
		{
			name:                     "Synthetic device not found",
			command:                  "frunk/open",
			subscriptionStatus:       "active",
			expectedStatusCode:       fiber.StatusNotFound,
			syntheticDeviceNotExists: true,
		},
		{
			name:               "Invalid JSON",
			command:            "frunk/open",
			subscriptionStatus: "active",
			expectedStatusCode: fiber.StatusBadRequest,
			notValidJSON:       true,
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			// given
			settings, logger, repos := s.createTestDependencies()

			// Setup mocks using setupGenericMocks
			config := MockConfig{
				ExpectedCommandID: tc.expectedCommandID,
				CommandRepoError:  tc.saveCommandError,
			}

			mockTeslaService, _, mockIdentitySvc, _ := s.setupGenericMocks(config)

			// Create Tesla service
			cip := new(cipher.ROT13Cipher)
			tokenManager := core.NewTeslaTokenManager(cip, repos.Vehicle, mockTeslaService, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, mockIdentitySvc, nil, nil, *tokenManager)

			// Create synthetic device if needed
			if !tc.syntheticDeviceNotExists {
				dbVin := s.createTestSyntheticDeviceWithStatus(cip, tc.subscriptionStatus)
				defer func() {
					// Delete dependent records in device_command_requests first
					_, err := s.pdb.DBS().Writer.Exec("DELETE FROM device_command_requests")
					require.NoError(s.T(), err, "Failed to delete records from device_command_requests")

					_, err = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
					if err != nil {
						s.T().Logf("failed to delete synthetic device: %v", err)
					}
				}()
			}

			riverClient, _, err := initializeRiver(s.ctx, *logger, &s.settings, mockTeslaService, tokenManager, repos)
			require.NoError(s.T(), err)

			controller := NewTeslaController(settings, logger, teslaSvc, riverClient, repos.Command)
			app := s.setupPrivilegeTestApp("POST", controller.SubmitCommand, []privileges.Privilege{privileges.VehicleCommands})

			// when
			var requestBody string
			if !tc.notValidJSON {
				requestBody = fmt.Sprintf(`{"command": "%s"}`, tc.command)
			} else {
				requestBody = `{"command": "frunk/open"` // Invalid JSON - missing closing brace
			}

			req := httptest.NewRequest("POST", fmt.Sprintf("/v1/commands/%d", vehicleTokenID), strings.NewReader(requestBody))
			req.Header.Set("Content-Type", "application/json")
			if tc.vehicleOwnerMismatch {
				// Generate JWT for a different wallet address
				assert.NoError(s.T(), test.GenerateJWTWithPrivileges(req, []int{2}, "999"))
			} else {
				assert.NoError(s.T(), test.GenerateJWTWithPrivileges(req, []int{2}, fmt.Sprintf("%d", vehicleTokenID)))
			}

			resp, err := app.Test(req)

			// then
			assert.NoError(s.T(), err)
			assert.Equal(s.T(), tc.expectedStatusCode, resp.StatusCode)

			if tc.expectedStatusCode == fiber.StatusOK {
				s.assertSubmitCommandResponse(resp, tc.expectedCommandID, tc.expectedStatus, tc.expectedMessage)
			}

			// Verify mock expectations
			if !tc.notValidJSON && mockIdentitySvc != nil {
				mockIdentitySvc.AssertExpectations(s.T())
			}
		})
	}
}

// testCommandRetryDelay is how long a failed or snoozed command job waits for its
// next attempt in tests. River's default backoff puts a third attempt about 17s
// after the first, and a retry that far out also has to wait for River's
// scheduler, which runs every 5s and only on the elected leader. A delay under
// the scheduler's interval skips the scheduler: River makes the job available again
// right away.
const testCommandRetryDelay = 100 * time.Millisecond

// quickRetryPolicy retries a failed job after testCommandRetryDelay.
type quickRetryPolicy struct{}

func (quickRetryPolicy) NextRetry(*rivertype.JobRow) time.Time {
	return time.Now().Add(testCommandRetryDelay)
}

// waitForCommand waits for the command's job to finish with it, successfully or
// not, and returns the command request.
func (s *TeslaControllerTestSuite) waitForCommand(commands repository.CommandRepository, commandID string) *models.DeviceCommandRequest {
	var commandRequest *models.DeviceCommandRequest
	require.Eventually(s.T(), func() bool {
		var err error
		commandRequest, err = commands.GetCommandRequest(s.ctx, commandID)
		return err == nil && commandRequest.Status != core.CommandStatusPending
	}, 30*time.Second, 20*time.Millisecond, "command %s is still pending", commandID)
	return commandRequest
}

func initializeRiver(ctx context.Context, logger zerolog.Logger, settings *config.Settings, teslaFleetAPI core.TeslaFleetAPIService, tokenManager *core.TeslaTokenManager, repositories *repository.Repositories) (*river.Client[pgx.Tx], *pgxpool.Pool, error) {
	workers := river.NewWorkers()

	// Create and register Tesla command worker
	teslaCommandWorker := work.NewTeslaCommandWorker(teslaFleetAPI, tokenManager, repositories.Command, repositories.Vehicle, &logger, testCommandRetryDelay)
	if err := river.AddWorkerSafely(workers, teslaCommandWorker); err != nil {
		return nil, nil, fmt.Errorf("failed to add Tesla command worker: %w", err)
	}
	logger.Debug().Msg("Added Tesla command worker")

	// Create database pool
	dbURL := settings.DB.BuildConnectionString(true)
	dbPool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to database: %w", err)
	}
	logger.Debug().Msg("DB pool for workers created")

	// Create Tesla command error handler
	errorHandler := work.NewTeslaCommandErrorHandler(logger, repositories)

	// Create River client
	riverClient, err := river.NewClient(riverpgxv5.New(dbPool), &river.Config{
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 100},
			"tesla_commands":   {MaxWorkers: 20}, // Dedicated queue for Tesla commands
		},
		Workers:      workers,
		ErrorHandler: errorHandler,
		// Retry and pick up jobs quickly, so a test that needs every attempt
		// doesn't have to sit through River's backoff.
		RetryPolicy:       quickRetryPolicy{},
		FetchCooldown:     10 * time.Millisecond,
		FetchPollInterval: 50 * time.Millisecond,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create river client: %w", err)
	}

	return riverClient, dbPool, nil
}

func (s *TeslaControllerTestSuite) TestSubmitCommand_IntegrationJobExecution() {
	testCases := []struct {
		name             string
		command          string
		vehicleState     string
		expectWakeUpCall bool
		expectSuccess    bool
	}{
		{
			name:             "successful command with awake vehicle",
			command:          "frunk/open",
			vehicleState:     "online",
			expectWakeUpCall: true,
			expectSuccess:    true,
		},
		{
			name:             "successful command with sleeping vehicle that wakes up",
			command:          "doors/lock",
			vehicleState:     "asleep", // Will wake up after first call
			expectWakeUpCall: true,
			expectSuccess:    true,
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			s.TearDownTest()

			// given - setup mocks
			mockTeslaService := &test.MockTeslaFleetAPIService{}

			// Mock Tesla Fleet API calls
			teslaVehicle := &core.TeslaVehicle{
				ID:    12345,
				VIN:   vin,
				State: tc.vehicleState,
			}

			if tc.vehicleState == "asleep" {
				// First call returns sleeping, second returns online
				mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(&core.TeslaVehicle{
					ID:    12345,
					VIN:   vin,
					State: "asleep",
				}, nil).Once()

				mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(&core.TeslaVehicle{
					ID:    12345,
					VIN:   vin,
					State: "online",
				}, nil).Once()
			} else {
				mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(teslaVehicle, nil).Once()
			}

			if tc.expectSuccess {
				mockTeslaService.On("ExecuteCommand", mock.Anything, mock.AnythingOfType("string"), vin, tc.command).Return(nil)
			}

			// Setup services
			settings, logger, repos := s.createTestDependencies()
			cip := new(cipher.ROT13Cipher)
			tokenManager := core.NewTeslaTokenManager(cip, repos.Vehicle, mockTeslaService, logger)
			teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, nil, *tokenManager)

			// Create synthetic device for the test
			dbVin := s.createTestSyntheticDeviceWithStatus(cip, "active")
			defer func() {
				// Delete dependent records in device_command_requests first
				_, err := s.pdb.DBS().Writer.Exec("DELETE FROM device_command_requests")
				require.NoError(s.T(), err, "Failed to delete records from device_command_requests")

				_, err = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
				if err != nil {
					s.T().Logf("failed to delete synthetic device: %v", err)
				}
			}()

			// Setup River client
			riverClient, _, err := initializeRiver(s.ctx, *logger, &s.settings, mockTeslaService, tokenManager, repos)
			require.NoError(s.T(), err)

			// Start River worker to process jobs
			err = riverClient.Start(s.ctx)
			require.NoError(s.T(), err)
			defer func() {
				if err := riverClient.Stop(s.ctx); err != nil {
					s.T().Logf("failed to stop River client: %v", err)
				}
			}()

			// Setup controller
			controller := NewTeslaController(settings, logger, teslaSvc, riverClient, repos.Command)
			app := s.setupPrivilegeTestApp("POST", controller.SubmitCommand, []privileges.Privilege{privileges.VehicleCommands})

			// when - submit command
			requestBody := fmt.Sprintf(`{"command": "%s"}`, tc.command)
			req := httptest.NewRequest("POST", fmt.Sprintf("/v1/commands/%d", vehicleTokenID), strings.NewReader(requestBody))
			req.Header.Set("Content-Type", "application/json")
			assert.NoError(s.T(), test.GenerateJWTWithPrivileges(req, []int{2}, fmt.Sprintf("%d", vehicleTokenID)))

			resp, err := app.Test(req)
			assert.NoError(s.T(), err)
			assert.Equal(s.T(), fiber.StatusOK, resp.StatusCode)

			// Extract command request ID from response
			var response map[string]interface{}
			body, _ := io.ReadAll(resp.Body)
			// Log the raw response body
			fmt.Printf("Response Body: %s\n", string(body))

			err = json.Unmarshal(body, &response)
			require.NoError(s.T(), err)
			commandID := response["commandId"].(string)

			// then - verify command request status was updated in database
			commandRequest := s.waitForCommand(repos.Command, commandID)

			if tc.expectSuccess {
				assert.Equal(s.T(), core.CommandStatusCompleted, commandRequest.Status)
				assert.False(s.T(), commandRequest.ErrorMessage.Valid)
			}

			// Verify mock expectations
			mockTeslaService.AssertExpectations(s.T())
		})
	}
}

func (s *TeslaControllerTestSuite) TestSubmitCommand_IntegrationWakeUpRetries() {
	s.Run("vehicle fails to wake up after max attempts", func() {
		s.TearDownTest()

		// given - setup mocks
		mockTeslaService := &test.MockTeslaFleetAPIService{}

		// Mock Tesla Fleet API - vehicle never wakes up (always returns "asleep")
		sleepingVehicle := &core.TeslaVehicle{
			ID:    12345,
			VIN:   vin,
			State: "asleep",
		}
		// Should be called 5 times (maxWakeUpAttempts)
		mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(sleepingVehicle, nil).Times(2)

		// Setup services
		settings, logger, repos := s.createTestDependencies()
		cip := new(cipher.ROT13Cipher)
		tokenManager := core.NewTeslaTokenManager(cip, repos.Vehicle, mockTeslaService, logger)
		teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, nil, *tokenManager)

		// Create synthetic device for the test
		dbVin := s.createTestSyntheticDeviceWithStatus(cip, "active")
		defer func() {
			// Delete dependent records in device_command_requests first
			_, err := s.pdb.DBS().Writer.Exec("DELETE FROM device_command_requests")
			require.NoError(s.T(), err, "Failed to delete records from device_command_requests")

			_, err = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			if err != nil {
				s.T().Logf("failed to delete synthetic device: %v", err)
			}
		}()

		// Setup River client
		riverClient, _, err := initializeRiver(s.ctx, *logger, &s.settings, mockTeslaService, tokenManager, repos)
		require.NoError(s.T(), err)

		// Start River worker
		err = riverClient.Start(s.ctx)
		require.NoError(s.T(), err)
		defer func() {
			if err := riverClient.Stop(s.ctx); err != nil {
				s.T().Logf("failed to stop River client: %v", err)
			}
		}()

		// Setup controller
		controller := NewTeslaController(settings, logger, teslaSvc, riverClient, repos.Command)
		app := s.setupPrivilegeTestApp("POST", controller.SubmitCommand, []privileges.Privilege{privileges.VehicleCommands})

		// when - submit command
		requestBody := `{"command": "frunk/open"}`
		req := httptest.NewRequest("POST", fmt.Sprintf("/v1/commands/%d", vehicleTokenID), strings.NewReader(requestBody))
		req.Header.Set("Content-Type", "application/json")
		assert.NoError(s.T(), test.GenerateJWTWithPrivileges(req, []int{2}, fmt.Sprintf("%d", vehicleTokenID)))

		resp, err := app.Test(req)
		assert.NoError(s.T(), err)
		assert.Equal(s.T(), fiber.StatusOK, resp.StatusCode)

		// Extract command request ID
		var response map[string]interface{}
		body, _ := io.ReadAll(resp.Body)
		err = json.Unmarshal(body, &response)
		require.NoError(s.T(), err)
		commandID := response["commandId"].(string)

		// then - verify command failed after max wake attempts
		commandRequest := s.waitForCommand(repos.Command, commandID)

		assert.Equal(s.T(), core.CommandStatusFailed, commandRequest.Status)
		assert.True(s.T(), commandRequest.ErrorMessage.Valid)
		assert.Contains(s.T(), commandRequest.ErrorMessage.String, "failed to wake up after 2 attempts")

		// Verify WakeUpVehicle was called exactly 5 times (no more)
		mockTeslaService.AssertExpectations(s.T())
	})
}

func (s *TeslaControllerTestSuite) TestSubmitCommand_IntegrationRetriableErrors() {
	s.Run("job retries 3 times on retriable errors", func() {
		s.TearDownTest()

		// given - setup mocks
		mockTeslaService := &test.MockTeslaFleetAPIService{}

		// Mock Tesla Fleet API - vehicle wakes up successfully
		onlineVehicle := &core.TeslaVehicle{
			ID:    12345,
			VIN:   vin,
			State: "online",
		}
		// WakeUpVehicle will be called 3 times (one per retry attempt)
		mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(onlineVehicle, nil).Times(3)

		// ExecuteCommand fails with retriable error first 2 times, succeeds on 3rd
		retriableError := fmt.Errorf("network connection failed")
		mockTeslaService.On("ExecuteCommand", mock.Anything, mock.AnythingOfType("string"), vin, "frunk/open").Return(retriableError).Times(2)
		mockTeslaService.On("ExecuteCommand", mock.Anything, mock.AnythingOfType("string"), vin, "frunk/open").Return(nil).Once()

		// Setup services
		settings, logger, repos := s.createTestDependencies()
		cip := new(cipher.ROT13Cipher)
		tokenManager := core.NewTeslaTokenManager(cip, repos.Vehicle, mockTeslaService, logger)
		teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, nil, *tokenManager)

		// Create synthetic device for the test
		dbVin := s.createTestSyntheticDeviceWithStatus(cip, "active")
		defer func() {
			// Delete dependent records in device_command_requests first
			_, err := s.pdb.DBS().Writer.Exec("DELETE FROM device_command_requests")
			require.NoError(s.T(), err, "Failed to delete records from device_command_requests")

			_, err = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			if err != nil {
				s.T().Logf("failed to delete synthetic device: %v", err)
			}
		}()

		// Setup River client
		riverClient, _, err := initializeRiver(s.ctx, *logger, &s.settings, mockTeslaService, tokenManager, repos)
		require.NoError(s.T(), err)

		// Start River worker
		err = riverClient.Start(s.ctx)
		require.NoError(s.T(), err)
		defer func() {
			if err := riverClient.Stop(s.ctx); err != nil {
				s.T().Logf("failed to stop River client: %v", err)
			}
		}()

		// Setup controller
		controller := NewTeslaController(settings, logger, teslaSvc, riverClient, repos.Command)
		app := s.setupPrivilegeTestApp("POST", controller.SubmitCommand, []privileges.Privilege{privileges.VehicleCommands})

		// when - submit command
		requestBody := `{"command": "frunk/open"}`
		req := httptest.NewRequest("POST", fmt.Sprintf("/v1/commands/%d", vehicleTokenID), strings.NewReader(requestBody))
		req.Header.Set("Content-Type", "application/json")
		assert.NoError(s.T(), test.GenerateJWTWithPrivileges(req, []int{2}, fmt.Sprintf("%d", vehicleTokenID)))

		resp, err := app.Test(req)
		assert.NoError(s.T(), err)
		assert.Equal(s.T(), fiber.StatusOK, resp.StatusCode)

		// Extract command request ID
		var response map[string]interface{}
		body, _ := io.ReadAll(resp.Body)
		err = json.Unmarshal(body, &response)
		require.NoError(s.T(), err)
		commandID := response["commandId"].(string)

		// then - verify command eventually succeeded after retries
		commandRequest := s.waitForCommand(repos.Command, commandID)

		assert.Equal(s.T(), core.CommandStatusCompleted, commandRequest.Status)
		assert.False(s.T(), commandRequest.ErrorMessage.Valid)

		// Verify all expected calls were made
		mockTeslaService.AssertExpectations(s.T())
	})
}

func (s *TeslaControllerTestSuite) TestSubmitCommand_WakeUpRetry() {
	s.Run("retries token refresh failures then wakes up vehicle", func() {
		s.TearDownTest()

		// given - setup mocks
		mockTeslaService := &test.MockTeslaFleetAPIService{}

		// Setup repositories and token manager
		settings, logger, repos := s.createTestDependencies()
		cip := new(cipher.ROT13Cipher)
		tokenManager := core.NewTeslaTokenManager(cip, repos.Vehicle, mockTeslaService, logger)

		// Create synthetic device for the test
		dbVin := s.createTestSyntheticDeviceWithStatus(cip, "active")
		defer func() {
			// Delete dependent records in device_command_requests first
			_, err := s.pdb.DBS().Writer.Exec("DELETE FROM device_command_requests")
			require.NoError(s.T(), err, "Failed to delete records from device_command_requests")

			_, err = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			if err != nil {
				s.T().Logf("failed to delete synthetic device: %v", err)
			}
		}()

		// Setup River client
		riverClient, _, err := initializeRiver(s.ctx, *logger, &s.settings, mockTeslaService, tokenManager, repos)
		require.NoError(s.T(), err)

		// Start River worker
		err = riverClient.Start(s.ctx)
		require.NoError(s.T(), err)
		defer func() {
			if err := riverClient.Stop(s.ctx); err != nil {
				s.T().Logf("failed to stop River client: %v", err)
			}
		}()

		// Mock Tesla Fleet API - vehicle is asleep first, then wakes up
		asleepVehicle := &core.TeslaVehicle{
			ID:    12345,
			VIN:   vin,
			State: "asleep",
		}
		onlineVehicle := &core.TeslaVehicle{
			ID:    12345,
			VIN:   vin,
			State: "online",
		}

		// Mock token refresh failures on first 2 attempts, then succeed
		mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(nil, fmt.Errorf("some error")).Times(2)
		// First wake attempt - vehicle still asleep
		mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(asleepVehicle, nil).Once()
		// Second wake attempt - vehicle comes online
		mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(onlineVehicle, nil).Once()
		// Command execution succeeds
		mockTeslaService.On("ExecuteCommand", mock.Anything, mock.AnythingOfType("string"), vin, mock.AnythingOfType("string")).Return(nil).Once()

		// Create Tesla service
		teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, nil, *tokenManager)

		// Setup controller
		controller := NewTeslaController(settings, logger, teslaSvc, riverClient, repos.Command)

		// when - submit command
		app := s.setupPrivilegeTestApp("POST", controller.SubmitCommand, []privileges.Privilege{privileges.VehicleCommands})
		requestBody := `{"command": "frunk/open"}`
		req := httptest.NewRequest("POST", fmt.Sprintf("/v1/commands/%d", vehicleTokenID), strings.NewReader(requestBody))
		req.Header.Set("Content-Type", "application/json")
		assert.NoError(s.T(), test.GenerateJWTWithPrivileges(req, []int{2}, fmt.Sprintf("%d", vehicleTokenID)))

		resp, err := app.Test(req, -1)
		require.NoError(s.T(), err)
		require.Equal(s.T(), 200, resp.StatusCode)

		// Extract command request ID
		var response map[string]interface{}
		body, _ := io.ReadAll(resp.Body)
		err = json.Unmarshal(body, &response)
		require.NoError(s.T(), err)
		commandID := response["commandId"].(string)

		// then - verify command eventually succeeded
		commandRequest := s.waitForCommand(repos.Command, commandID)

		assert.Equal(s.T(), core.CommandStatusCompleted, commandRequest.Status)
		assert.False(s.T(), commandRequest.ErrorMessage.Valid)
		assert.Equal(s.T(), 1, commandRequest.WakeAttempts)

		// Verify all expected calls were made
		mockTeslaService.AssertExpectations(s.T())
	})
}

func (s *TeslaControllerTestSuite) TestSubmitCommand_TokenWakeFailed3Times() {
	s.Run("retries token refresh failures then wakes up vehicle", func() {
		s.TearDownTest()

		// given - setup mocks
		mockTeslaService := &test.MockTeslaFleetAPIService{}

		// Setup repositories and token manager
		settings, logger, repos := s.createTestDependencies()
		cip := new(cipher.ROT13Cipher)
		tokenManager := core.NewTeslaTokenManager(cip, repos.Vehicle, mockTeslaService, logger)

		// Create synthetic device for the test
		dbVin := s.createTestSyntheticDeviceWithStatus(cip, "active")
		defer func() {
			// Delete dependent records in device_command_requests first
			_, err := s.pdb.DBS().Writer.Exec("DELETE FROM device_command_requests")
			require.NoError(s.T(), err, "Failed to delete records from device_command_requests")

			_, err = dbVin.Delete(s.ctx, s.pdb.DBS().Writer)
			if err != nil {
				s.T().Logf("failed to delete synthetic device: %v", err)
			}
		}()

		// Setup River client
		riverClient, _, err := initializeRiver(s.ctx, *logger, &s.settings, mockTeslaService, tokenManager, repos)
		require.NoError(s.T(), err)

		// Start River worker
		err = riverClient.Start(s.ctx)
		require.NoError(s.T(), err)
		defer func() {
			if err := riverClient.Stop(s.ctx); err != nil {
				s.T().Logf("failed to stop River client: %v", err)
			}
		}()

		// Mock token refresh failures on first 2 attempts, then succeed
		mockTeslaService.On("WakeUpVehicle", mock.Anything, mock.AnythingOfType("string"), vin).Return(nil, fmt.Errorf("some error")).Times(3)

		// Create Tesla service
		teslaSvc := service.NewTeslaService(settings, logger, repos, mockTeslaService, nil, nil, nil, *tokenManager)

		// Setup controller
		controller := NewTeslaController(settings, logger, teslaSvc, riverClient, repos.Command)

		// when - submit command
		app := s.setupPrivilegeTestApp("POST", controller.SubmitCommand, []privileges.Privilege{privileges.VehicleCommands})
		requestBody := `{"command": "frunk/open"}`
		req := httptest.NewRequest("POST", fmt.Sprintf("/v1/commands/%d", vehicleTokenID), strings.NewReader(requestBody))
		req.Header.Set("Content-Type", "application/json")
		assert.NoError(s.T(), test.GenerateJWTWithPrivileges(req, []int{2}, fmt.Sprintf("%d", vehicleTokenID)))

		resp, err := app.Test(req, -1)
		require.NoError(s.T(), err)
		require.Equal(s.T(), 200, resp.StatusCode)

		// Extract command request ID
		var response map[string]interface{}
		body, _ := io.ReadAll(resp.Body)
		err = json.Unmarshal(body, &response)
		require.NoError(s.T(), err)
		commandID := response["commandId"].(string)

		// then - verify command failed once the job was out of attempts
		commandRequest := s.waitForCommand(repos.Command, commandID)

		assert.Equal(s.T(), core.CommandStatusFailed, commandRequest.Status)
		assert.True(s.T(), commandRequest.ErrorMessage.Valid)
		assert.Equal(s.T(), 0, commandRequest.WakeAttempts)

		// Verify all expected calls were made
		mockTeslaService.AssertExpectations(s.T())
	})
}

func generateTokenWithClaims() string {
	secretKey := []byte("your-secret-key")

	// Define the claims for the token
	claims := jwt.MapClaims{
		"ethereum_address": walletAddress,
		"iss":              "tesla-oracle",
		"sub":              "user123",
		"aud":              "tesla-api",
		"exp":              time.Now().Add(time.Hour).Unix(),
		"iat":              time.Now().Unix(),
		"scp":              []string{"read:vehicles", "write:telemetry"},
		"ou_code":          "OU12345",
	}

	// Create a new token with the claims
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	// Sign the token with the secret key
	signedToken, err := token.SignedString(secretKey)
	if err != nil {
		fmt.Println("Error signing token:", err)
		return ""
	}
	return signedToken
}

func generateJWT(req *http.Request) error {
	// Define the secret key for signing the token
	secretKey := []byte("your-secret-key")

	// Create claims with the required `ethereum_address`
	claims := jwt.MapClaims{
		"ethereum_address": walletAddress,                    // Valid Ethereum address
		"exp":              time.Now().Add(time.Hour).Unix(), // Token expiration time
	}

	// Create a new token with the claims
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	// Sign the token with the secret key
	signedToken, err := token.SignedString(secretKey)
	if err != nil {
		fmt.Println("Error signing token:", err)
		return err
	}

	req.Header.Set("Authorization", "Bearer "+signedToken)
	return nil
}

func (s *TeslaControllerTestSuite) setupFiberApp(route string, method string, handler fiber.Handler) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"ethereum_address": walletAddress,
		})
		c.Locals("user", token)
		return c.Next()
	})
	app.Use(helpers.NewWalletMiddleware())

	switch method {
	case "GET":
		app.Get(route, handler)
	case "POST":
		app.Post(route, handler)
	case "DELETE":
		app.Delete(route, handler)
	}
	return app
}

func parseResponse(resp *http.Response, target interface{}) error {
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fmt.Printf("failed to close response body: %v\n", err)
		}
	}()
	return json.Unmarshal(bodyBytes, target)
}
func (s *TeslaControllerTestSuite) initMocks() (*test.MockTeslaFleetAPIService, *test.MockCredStore) {
	mockTeslaService := new(test.MockTeslaFleetAPIService)
	mockCredStore := new(test.MockCredStore)
	return mockTeslaService, mockCredStore
}

func (s *TeslaControllerTestSuite) createTestDependencies() (*config.Settings, *zerolog.Logger, *repository.Repositories) {
	wallet := common.HexToAddress(walletAddress)
	settings := &config.Settings{MobileAppDevLicense: wallet, DevicesGRPCEndpoint: "localhost:50051"}
	logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr})

	vehicleRepo := repository.NewVehicleRepository(&s.pdb, new(cipher.ROT13Cipher), &logger)
	onboardingRepo := repository.NewOnboardingRepository(&s.pdb, &logger)
	commandRepo := repository.NewCommandRepository(&s.pdb, &logger)
	mockCredStore := new(test.MockCredStore)

	repos := &repository.Repositories{
		Vehicle:    vehicleRepo,
		Credential: mockCredStore,
		Onboarding: onboardingRepo,
		Command:    commandRepo,
	}

	return settings, &logger, repos
}

func (s *TeslaControllerTestSuite) setupMockIdentityService() *test.MockIdentityAPIService {
	mockIdentitySvc := new(test.MockIdentityAPIService)
	mockVehicle := &mods.Vehicle{
		Owner:   walletAddress,
		TokenID: vehicleTokenID,
		SyntheticDevice: mods.SyntheticDevice{
			Address: "0xabcdef1234567890abcdef1234567890abcdef12",
		},
	}
	mockIdentitySvc.On("FetchVehicleByTokenID", int64(vehicleTokenID)).Return(mockVehicle, nil)
	return mockIdentitySvc
}

func (s *TeslaControllerTestSuite) setupTestAppForListVehicles(controller *TeslaController) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		// Simulate JWT middleware setting the user in Locals with more comprehensive claims
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"ethereum_address": walletAddress,
			"iss":              "tesla-oracle",
			"sub":              "user123",
			"aud":              "tesla-api",
			"exp":              time.Now().Add(time.Hour).Unix(),
			"iat":              time.Now().Unix(),
			"scp":              []string{"read:vehicles", "write:telemetry"},
			"ou_code":          "OU12345",
		})
		c.Locals("user", token)
		return c.Next()
	})
	app.Use(helpers.NewWalletMiddleware())
	app.Post("/v1/vehicles", controller.ListVehicles)
	return app
}

func (s *TeslaControllerTestSuite) setupTestAppForReauthenticate(controller *TeslaController) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		// Simulate JWT middleware setting the user in Locals with more comprehensive claims
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"ethereum_address": walletAddress,
			"iss":              "tesla-oracle",
			"sub":              "user123",
			"aud":              "tesla-api",
			"exp":              time.Now().Add(time.Hour).Unix(),
			"iat":              time.Now().Unix(),
			"scp":              []string{"read:vehicles", "write:telemetry"},
			"ou_code":          "OU12345",
		})
		c.Locals("user", token)
		return c.Next()
	})
	app.Use(helpers.NewWalletMiddleware())
	app.Post("/v1/reauthenticate", controller.Reauthenticate)
	return app
}

func (s *TeslaControllerTestSuite) assertListVehiclesResponse(resp *http.Response) {
	// Read and parse response body
	bodyBytes, err := io.ReadAll(resp.Body)
	assert.NoError(s.T(), err)
	defer func() {
		if err := resp.Body.Close(); err != nil {
			s.T().Logf("failed to close response body: %v", err)
		}
	}()

	var responseWrapper CompleteOAuthExchangeResponseWrapper
	err = json.Unmarshal(bodyBytes, &responseWrapper)
	assert.NoError(s.T(), err)

	expectedVehicles := []mods.TeslaVehicleRes{
		{
			VIN:        vin,
			ExternalID: "1",
			Definition: mods.DeviceDefinitionRes{Make: "", Model: "Model 3", Year: 2019, DeviceDefinitionID: "12345"},
		},
	}
	assert.Equal(s.T(), expectedVehicles, responseWrapper.Vehicles)
}

func (s *TeslaControllerTestSuite) setupListVehiclesMocks() (*test.MockIdentityAPIService, *test.MockTeslaFleetAPIService, *test.MockDeviceDefinitionsAPIService) {
	mockIdentitySvc := new(test.MockIdentityAPIService)
	mockTeslaService := new(test.MockTeslaFleetAPIService)
	mockDDService := new(test.MockDeviceDefinitionsAPIService)

	expectedDeviceDefinition := &mods.DeviceDefinition{
		DeviceDefinitionID: "12345",
		Model:              "Model 3",
		Year:               2019,
	}

	teslaVehicles := []core.TeslaVehicle{
		{
			VIN:       vin,
			ID:        1,
			VehicleID: vehicleTokenID,
		},
	}

	signedToken := generateTokenWithClaims()
	expectedResponse := &core.TeslaAuthCodeResponse{
		AccessToken:  signedToken,
		RefreshToken: "mockRefreshToken",
		Expiry:       time.Now().Add(time.Hour),
		TokenType:    "Bearer",
		Region:       "NA",
	}

	mockDDService.On("DecodeVin", vin, "USA").Return(&service.DecodeVinResponse{
		DeviceDefinitionID: "12345",
		NewTransactionHash: "0xabc123",
	}, nil)
	mockTeslaService.On("CompleteTeslaAuthCodeExchange", mock.Anything, "testAuthCode", "https://example.com/callback").Return(expectedResponse, nil)
	mockTeslaService.On("GetVehicles", mock.Anything, signedToken).Return(teslaVehicles, nil)
	mockIdentitySvc.On("FetchDeviceDefinitionByID", "12345").Return(expectedDeviceDefinition, nil)

	return mockIdentitySvc, mockTeslaService, mockDDService
}

func (s *TeslaControllerTestSuite) setupTestApp(route string, method string, handler func(*fiber.Ctx) error) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"ethereum_address": walletAddress,
		})
		c.Locals("user", token)
		return c.Next()
	})
	app.Use(helpers.NewWalletMiddleware())

	switch method {
	case "POST":
		app.Post(route, handler)
	case "GET":
		app.Get(route, handler)
	}

	return app
}

func (s *TeslaControllerTestSuite) setupPrivilegeTestApp(method string, handler func(*fiber.Ctx) error, requiredPrivileges []privileges.Privilege) *fiber.App {
	app := fiber.New()

	// Use the same privilege middleware as in app.go
	privilegeAuth := jwtware.New(jwtware.Config{
		KeyFunc: func(token *jwt.Token) (interface{}, error) {
			return []byte("your-secret-key"), nil
		},
	})

	logger := zerolog.New(os.Stdout).With().Timestamp().Logger()
	privTokenWare := privilegetoken.New(privilegetoken.Config{Log: &logger})

	// Apply JWT middleware to the group, but privilege middleware to individual routes
	commandsGroup := app.Group("/v1/commands", privilegeAuth)

	privMiddleware := privTokenWare.OneOf(common.HexToAddress("0x45fbCD3ef7361d156e8b16F5538AE36DEdf61Da8"), requiredPrivileges)

	switch method {
	case "POST":
		commandsGroup.Post("/:tokenID", privMiddleware, handler)
	case "GET":
		commandsGroup.Get("/:tokenID", privMiddleware, handler)
	}

	return app
}

func (s *TeslaControllerTestSuite) setupMockServices(fleetStatus *core.VehicleFleetStatus, expectedAction string, limitReached bool) (*test.MockTeslaFleetAPIService, *test.MockLegacyPollScheduler) {
	config := MockConfig{
		FleetStatus:        fleetStatus,
		NeedsPollScheduler: expectedAction == service.ActionStartPolling,
	}

	mockTeslaService, _, _, mockPollScheduler := s.setupGenericMocks(config)

	// Setup action-specific mocks
	switch expectedAction {
	case service.ActionSetTelemetryConfig:
		mockTeslaService.On("SubscribeForTelemetryData", mock.Anything, mock.Anything, vin).Return(nil)
		mockTeslaService.On("GetTelemetrySubscriptionStatus", mock.Anything, mock.Anything, vin).Return(&core.VehicleTelemetryStatus{LimitReached: limitReached}, nil)
	case service.ActionStartPolling:
		s.expectLegacyPollScheduledWhileActive(mockPollScheduler)
	case service.ActionDummy:
		mockTeslaService.On("GetTelemetrySubscriptionStatus", mock.Anything, mock.Anything, vin).Return(&core.VehicleTelemetryStatus{LimitReached: limitReached}, nil)
	}

	return mockTeslaService, mockPollScheduler
}

// expectLegacyPollScheduledWhileActive expects one poll job to be scheduled, and
// checks the device is already active in the DB at that moment: River can run
// the job right away, and the job stops for a device that isn't active.
func (s *TeslaControllerTestSuite) expectLegacyPollScheduledWhileActive(mockPollScheduler *test.MockLegacyPollScheduler) {
	mockPollScheduler.On("ScheduleLegacyPoll", mock.Anything, mock.Anything).
		Run(func(mock.Arguments) { s.assertSubscriptionStatus("active", vehicleTokenID) }).
		Return(nil)
}

func (s *TeslaControllerTestSuite) assertSubscriptionStatus(expectedStatus string, vehicleTokenID int) {
	device, err := models.SyntheticDevices(
		models.SyntheticDeviceWhere.VehicleTokenID.EQ(null.NewInt(vehicleTokenID, true))).One(s.ctx, s.pdb.DBS().Reader)
	require.NoError(s.T(), err)

	assert.True(s.T(), device.SubscriptionStatus.Valid)
	assert.Equal(s.T(), expectedStatus, device.SubscriptionStatus.String)
}

func (s *TeslaControllerTestSuite) assertMockCalls(mockTeslaService *test.MockTeslaFleetAPIService, mockPollScheduler *test.MockLegacyPollScheduler, expectedAction string) {
	switch expectedAction {
	case service.ActionSetTelemetryConfig:
		mockTeslaService.AssertCalled(s.T(), "SubscribeForTelemetryData", mock.Anything, mock.Anything, vin)
		mockTeslaService.AssertExpectations(s.T())
	case service.ActionStartPolling:
		mockPollScheduler.AssertCalled(s.T(), "ScheduleLegacyPoll", mock.Anything, mock.Anything)
	}
}

// Generic mock setup functions to reduce duplication
type MockConfig struct {
	FleetStatus           *core.VehicleFleetStatus
	NeedsCredStore        bool
	NeedsIdentity         bool
	NeedsPollScheduler    bool
	NeedsPartnerToken     bool
	EnableTelemetryStatus bool
	TelemetryStatus       bool
	AccessToken           string
	PartnerToken          string
	NeedsCommandRepo      bool
	CommandRepoError      error
	ExpectedCommandID     string
	VehicleOwnerMismatch  bool
}

func (s *TeslaControllerTestSuite) setupGenericMocks(config MockConfig) (*test.MockTeslaFleetAPIService, *test.MockCredStore, *test.MockIdentityAPIService, *test.MockLegacyPollScheduler) {
	mockTeslaService := new(test.MockTeslaFleetAPIService)
	var mockCredStore *test.MockCredStore
	var mockIdentitySvc *test.MockIdentityAPIService
	var mockPollScheduler *test.MockLegacyPollScheduler

	// Setup access token (default if not specified)
	accessToken := "mockAccessToken"
	if config.AccessToken != "" {
		accessToken = config.AccessToken
	}

	// Setup credential store if needed
	if config.NeedsCredStore {
		walletAdd := common.HexToAddress(walletAddress)
		mockCredStore = new(test.MockCredStore)
		mockCredStore.On("Retrieve", mock.Anything, walletAdd).Return(&repository.Credential{
			AccessToken: accessToken,
		}, nil)
	}

	// Setup identity service if needed
	if config.NeedsIdentity {
		synthDeviceAddressStr := "0xabcdef1234567890abcdef1234567890abcdef12"
		mockIdentitySvc = new(test.MockIdentityAPIService)
		mockVehicle := &mods.Vehicle{
			Owner:   walletAddress,
			TokenID: vehicleTokenID,
			SyntheticDevice: mods.SyntheticDevice{
				Address: synthDeviceAddressStr,
			},
		}
		mockIdentitySvc.On("FetchVehicleByTokenID", int64(vehicleTokenID)).Return(mockVehicle, nil)
	}

	if config.NeedsPollScheduler {
		mockPollScheduler = new(test.MockLegacyPollScheduler)
	}

	// Setup fleet status if provided
	if config.FleetStatus != nil {
		mockTeslaService.On("VirtualKeyConnectionStatus", mock.Anything, accessToken, vin).Return(config.FleetStatus, nil)
	}

	// Setup default telemetry status for status endpoint (when EnableTelemetryStatus is true)
	if config.EnableTelemetryStatus {
		mockTeslaService.On("GetTelemetrySubscriptionStatus", mock.Anything, accessToken, vin).Return(&core.VehicleTelemetryStatus{
			Configured: config.TelemetryStatus,
		}, nil)
	}

	// Setup partner token if needed
	if config.NeedsPartnerToken {
		partnerToken := "someToken"
		if config.PartnerToken != "" {
			partnerToken = config.PartnerToken
		}
		mockTeslaService.On("GetPartnersToken", mock.Anything).Return(&core.PartnersAccessTokenResponse{
			AccessToken: partnerToken,
			ExpiresIn:   22222,
			TokenType:   "Bearer",
		}, nil)
		mockTeslaService.On("UnSubscribeFromTelemetryData", mock.Anything, partnerToken, vin).Return(nil)
	}

	// Setup identity service with ownership mismatch if needed
	if config.VehicleOwnerMismatch {
		mockIdentitySvc = new(test.MockIdentityAPIService)
		mockVehicle := &mods.Vehicle{
			Owner:   "0xdifferentowner123456789abcdef123456789abcdef",
			TokenID: vehicleTokenID,
			SyntheticDevice: mods.SyntheticDevice{
				Address: "0xabcdef1234567890abcdef1234567890abcdef12",
			},
		}
		mockIdentitySvc.On("FetchVehicleByTokenID", int64(vehicleTokenID)).Return(mockVehicle, nil)
	}

	return mockTeslaService, mockCredStore, mockIdentitySvc, mockPollScheduler
}

// Convenience wrappers for common patterns
func (s *TeslaControllerTestSuite) setupVirtualKeyStatusMocks() (*test.MockTeslaFleetAPIService, *test.MockCredStore) {
	fleetStatus := &core.VehicleFleetStatus{
		KeyPaired:                      true,
		VehicleCommandProtocolRequired: true,
		NumberOfKeys:                   1,
	}
	mockTeslaService, mockCredStore, _, _ := s.setupGenericMocks(MockConfig{
		FleetStatus:    fleetStatus,
		NeedsCredStore: true,
	})
	return mockTeslaService, mockCredStore
}

func (s *TeslaControllerTestSuite) setupGetStatusMocks(fleetStatus *core.VehicleFleetStatus) (*test.MockTeslaFleetAPIService, *test.MockCredStore) {
	mockTeslaService, mockCredStore, _, _ := s.setupGenericMocks(MockConfig{
		FleetStatus: fleetStatus,
	})
	return mockTeslaService, mockCredStore
}

func (s *TeslaControllerTestSuite) setupUnsubscribeMocks() (*test.MockTeslaFleetAPIService, *test.MockIdentityAPIService) {
	mockTeslaService, _, mockIdentitySvc, _ := s.setupGenericMocks(MockConfig{
		NeedsIdentity:     true,
		NeedsPartnerToken: true,
	})
	return mockTeslaService, mockIdentitySvc
}

// Generic response assertion function
func (s *TeslaControllerTestSuite) assertJSONResponse(resp *http.Response, target interface{}, expectedStatusCode int) {
	err := parseResponse(resp, target)
	s.Require().NoError(err)
	s.Equal(expectedStatusCode, resp.StatusCode)
}

func (s *TeslaControllerTestSuite) assertVirtualKeyStatusResponse(resp *http.Response) {
	var response mods.VirtualKeyStatusResponse
	s.assertJSONResponse(resp, &response, fiber.StatusOK)

	// Assert the response fields
	assert.True(s.T(), response.Added)
	assert.Equal(s.T(), mods.VirtualKeyStatus(1), response.Status)
}

func (s *TeslaControllerTestSuite) assertGetStatusResponse(resp *http.Response, expectedResponse *mods.StatusDecision, expectedStatusCode int) {
	var actualResponse mods.VehicleStatusResponse
	s.assertJSONResponse(resp, &actualResponse, expectedStatusCode)

	// Assert the response content
	s.Equal(expectedResponse.Message, actualResponse.Message)
	s.Equal(expectedResponse.Next, actualResponse.Next)
	if expectedResponse.Action != "" {
		s.Equal(expectedResponse.Action, actualResponse.Action)
	}
}

// Helper function to assert SubmitCommand response
func (s *TeslaControllerTestSuite) assertSubmitCommandResponse(resp *http.Response, expectedCommandID, expectedStatus, expectedMessage string) {
	var response mods.SubmitCommandResponse
	s.assertJSONResponse(resp, &response, fiber.StatusOK)

	assert.Equal(s.T(), expectedCommandID, response.CommandID)
	assert.Equal(s.T(), expectedStatus, response.Status)
	assert.Equal(s.T(), expectedMessage, response.Message)
}

func (s *TeslaControllerTestSuite) createTestSyntheticDeviceWithStatus(cipher cipher.Cipher, subscriptionStatus string) *models.SyntheticDevice {
	encryptedAccessToken, _ := cipher.Encrypt("mockAccessToken")
	encryptedRefreshToken, _ := cipher.Encrypt("mockRefreshToken")

	currentTime := time.Now()
	accessExpireAt := currentTime.Add(time.Hour)
	refreshExpireAt := currentTime.AddDate(0, 3, 0)

	dbVin := &models.SyntheticDevice{
		Address:           common.HexToAddress("0xabcdef1234567890abcdef1234567890abcdef12").Bytes(),
		Vin:               vin,
		TokenID:           null.NewInt(456, true),
		VehicleTokenID:    null.NewInt(vehicleTokenID, true),
		WalletChildNumber: null.IntFrom(111),
		AccessToken:       null.StringFrom(encryptedAccessToken),
		RefreshToken:      null.StringFrom(encryptedRefreshToken),
		AccessExpiresAt:   null.TimeFrom(accessExpireAt.In(time.UTC)),
		RefreshExpiresAt:  null.TimeFrom(refreshExpireAt.In(time.UTC)),
	}

	if subscriptionStatus != "" {
		dbVin.SubscriptionStatus = null.StringFrom(subscriptionStatus)
	}

	require.NoError(s.T(), dbVin.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))
	return dbVin
}

// createTestSyntheticDeviceWithCustomToken creates a synthetic device with a custom access token (e.g., JWT with specific scopes)
func (s *TeslaControllerTestSuite) createTestSyntheticDeviceWithCustomToken(cipher cipher.Cipher, accessToken string, subscriptionStatus string) *models.SyntheticDevice {
	encryptedAccessToken, _ := cipher.Encrypt(accessToken)
	encryptedRefreshToken, _ := cipher.Encrypt("mockRefreshToken")

	currentTime := time.Now()
	accessExpireAt := currentTime.Add(time.Hour)
	refreshExpireAt := currentTime.AddDate(0, 3, 0)

	dbVin := &models.SyntheticDevice{
		Address:           common.HexToAddress("0xabcdef1234567890abcdef1234567890abcdef12").Bytes(),
		Vin:               vin,
		TokenID:           null.NewInt(456, true),
		VehicleTokenID:    null.NewInt(vehicleTokenID, true),
		WalletChildNumber: null.IntFrom(111),
		AccessToken:       null.StringFrom(encryptedAccessToken),
		RefreshToken:      null.StringFrom(encryptedRefreshToken),
		AccessExpiresAt:   null.TimeFrom(accessExpireAt.In(time.UTC)),
		RefreshExpiresAt:  null.TimeFrom(refreshExpireAt.In(time.UTC)),
	}

	if subscriptionStatus != "" {
		dbVin.SubscriptionStatus = null.StringFrom(subscriptionStatus)
	}

	require.NoError(s.T(), dbVin.Insert(s.ctx, s.pdb.DBS().Writer, boil.Infer()))
	return dbVin
}

// createJWTTokenWithScopes creates a JWT token with the specified scopes
func createJWTTokenWithScopes(scopes []string) string {
	claims := jwt.MapClaims{
		"scp":     scopes,
		"ou_code": "NA",
		"exp":     time.Now().Add(time.Hour).Unix(),
		"iat":     time.Now().Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, _ := token.SignedString([]byte("test-secret"))
	return tokenString
}
