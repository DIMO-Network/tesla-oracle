package bootstrap

import (
	"context"
	"fmt"
	"time"

	"github.com/DIMO-Network/go-transactions"
	"github.com/DIMO-Network/shared/pkg/cipher"
	"github.com/DIMO-Network/shared/pkg/db"
	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/DIMO-Network/tesla-oracle/internal/core"
	"github.com/DIMO-Network/tesla-oracle/internal/onboarding"
	"github.com/DIMO-Network/tesla-oracle/internal/repository"
	"github.com/DIMO-Network/tesla-oracle/internal/service"
	"github.com/DIMO-Network/tesla-oracle/internal/telemetry"
	work "github.com/DIMO-Network/tesla-oracle/internal/workers"
	"github.com/DIMO-Network/tesla-oracle/pkg/wallet"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/rs/zerolog"
)

// Services holds all initialized services
type Services struct {
	DB                       *db.Store
	TransactionsClient       *transactions.Client
	VehicleOnboardService    service.VehicleOnboardService
	IdentityService          service.IdentityAPIService
	DeviceDefinitionsService service.DeviceDefinitionsAPIService
	WalletService            wallet.SDWalletsAPI
	RiverClient              *river.Client[pgx.Tx]
	DBPool                   *pgxpool.Pool
	Repositories             *repository.Repositories
	SyntheticDeviceLookup    service.SyntheticDeviceLookupService
	TeslaFleetAPIService     core.TeslaFleetAPIService
	TokenManager             *core.TeslaTokenManager
	TeslaService             *service.TeslaService
	TelemetryRuntime         *telemetry.Runtime
}

// InitializeServices creates and initializes all application services
func InitializeServices(ctx context.Context, logger *zerolog.Logger, settings *config.Settings) (*Services, error) {
	// Initialize database
	pdb := db.NewDbConnectionFromSettings(ctx, &settings.DB, true)
	pdb.WaitForDB(*logger)

	// Initialize transactions client
	transactionsClient, err := onboarding.NewTransactionsClient(settings)
	if err != nil {
		return nil, fmt.Errorf("failed to create transactions client: %w", err)
	}

	// Initialize services
	identityService := service.NewIdentityAPIService(logger, settings)
	deviceDefinitionsService := service.NewDeviceDefinitionsAPIService(logger, settings)

	// Initialize wallet service
	walletService := wallet.NewSDWalletsService(*logger, settings.SDWalletsSeed)

	// Initialize Tesla Fleet API service
	teslaFleetAPIService, err := core.NewTeslaFleetAPIService(settings, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create Tesla Fleet API service: %w", err)
	}

	// Initialize cipher for services that need encryption
	cip := createCipher(settings, logger)

	// Initialize repositories (moved before Tesla service since it depends on them)
	repositories := initializeRepositories(&pdb, settings, logger, cip)

	// Initialize Tesla token manager
	tokenManager := core.NewTeslaTokenManager(cip, repositories.Vehicle, teslaFleetAPIService, logger)

	syntheticDeviceLookup := service.NewSyntheticDeviceLookupService(repositories.Vehicle)

	// One TLS config (and one renewer in wallet mode) shared by both DIS clients.
	disTLS, disCertNotAfter, err := telemetry.NewDISTLSConfig(ctx, logger, settings)
	if err != nil {
		return nil, fmt.Errorf("failed to build DIS TLS config: %w", err)
	}
	registerDISCertGauge(disCertNotAfter)

	legacyDISClient, err := telemetry.NewDISClient(
		disTLS,
		settings.TeslaDISHost,
		settings.TelemetryRetryBackoffSeconds,
		settings.TelemetryDISRetryLimit,
		logger,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize legacy DIS client: %w", err)
	}

	legacyPollSender := work.NewLegacyPollSender(
		legacyDISClient,
		walletService,
		settings.VehicleNftAddress,
		settings.SyntheticNftAddress,
		settings.TeslaConnectionAddr,
		settings.ChainID,
		logger,
	)

	// Initialize River client with workers (including Tesla command worker)
	riverClient, dbPool, err := initializeRiver(ctx, *logger, settings, identityService, &pdb, transactionsClient, walletService, teslaFleetAPIService, tokenManager, repositories, legacyPollSender)
	if err != nil {
		return nil, fmt.Errorf("failed to create river client: %w", err)
	}

	legacyPollScheduler := work.NewLegacyTeslaPollScheduler(riverClient, logger)

	// Initialize Tesla service with all dependencies
	teslaService := service.NewTeslaService(settings, logger, repositories, teslaFleetAPIService, identityService, deviceDefinitionsService, legacyPollScheduler, *tokenManager)

	// Initialize VehicleOnboardService
	vehicleOnboardService := service.NewVehicleOnboardService(settings, logger, identityService, riverClient, walletService, transactionsClient, repositories)

	telemetryRuntime, err := telemetry.NewRuntime(settings, logger, walletService, syntheticDeviceLookup, disTLS)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize telemetry runtime: %w", err)
	}

	return &Services{
		DB:                       &pdb,
		TransactionsClient:       transactionsClient,
		VehicleOnboardService:    vehicleOnboardService,
		IdentityService:          identityService,
		DeviceDefinitionsService: deviceDefinitionsService,
		WalletService:            walletService,
		RiverClient:              riverClient,
		DBPool:                   dbPool,
		Repositories:             repositories,
		SyntheticDeviceLookup:    syntheticDeviceLookup,
		TeslaFleetAPIService:     teslaFleetAPIService,
		TokenManager:             tokenManager,
		TeslaService:             teslaService,
		TelemetryRuntime:         telemetryRuntime,
	}, nil
}

// initializeRiver creates River client with workers and database pool
func initializeRiver(ctx context.Context, logger zerolog.Logger, settings *config.Settings, identityService service.IdentityAPIService, dbs *db.Store, tr *transactions.Client, ws wallet.SDWalletsAPI, teslaFleetAPI core.TeslaFleetAPIService, tokenManager *core.TeslaTokenManager, repositories *repository.Repositories, legacyPollSender *work.LegacyPollSender) (*river.Client[pgx.Tx], *pgxpool.Pool, error) {
	// Create database pool
	dbURL := settings.DB.BuildConnectionString(true)
	dbPool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to database: %w", err)
	}
	logger.Debug().Msg("DB pool for workers created")

	workers := river.NewWorkers()

	// Create and register workers
	onboardingWorker := onboarding.NewOnboardingWorker(settings, logger, identityService, dbs, tr, ws)
	if err := river.AddWorkerSafely(workers, onboardingWorker); err != nil {
		return nil, nil, fmt.Errorf("failed to add onboarding worker: %w", err)
	}
	logger.Debug().Msg("Added onboarding worker")

	mintRecovery := service.NewMintRecovery(&logger, service.NewRegistryMintLookup(tr), ws, repositories.Onboarding)
	if err := river.AddWorkerSafely(workers, onboarding.NewMintRecoveryWorker(mintRecovery)); err != nil {
		return nil, nil, fmt.Errorf("failed to add mint recovery worker: %w", err)
	}
	logger.Debug().Msg("Added mint recovery worker")

	// Create and register Tesla command worker

	teslaCommandWorker := work.NewTeslaCommandWorker(teslaFleetAPI, tokenManager, repositories.Command, repositories.Vehicle, &logger, 1*time.Minute)
	if err := river.AddWorkerSafely(workers, teslaCommandWorker); err != nil {
		return nil, nil, fmt.Errorf("failed to add Tesla command worker: %w", err)
	}
	logger.Debug().Msg("Added Tesla command worker")

	legacyPollWorker := work.NewLegacyTeslaPollWorker(dbPool, teslaFleetAPI, tokenManager, repositories.Vehicle, legacyPollSender, &logger, 5*time.Minute)
	if err := river.AddWorkerSafely(workers, legacyPollWorker); err != nil {
		return nil, nil, fmt.Errorf("failed to add legacy Tesla poll worker: %w", err)
	}
	logger.Debug().Msg("Added legacy Tesla poll worker")

	// Create Tesla command error handler
	errorHandler := work.NewTeslaCommandErrorHandler(logger, repositories)

	// Create River client
	riverClient, err := river.NewClient(riverpgxv5.New(dbPool), &river.Config{
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 100},
			"tesla_commands":   {MaxWorkers: 20}, // Dedicated queue for Tesla commands
			"tesla_polls":      {MaxWorkers: 20},
		},
		Workers:      workers,
		ErrorHandler: errorHandler,
		PeriodicJobs: []*river.PeriodicJob{onboarding.NewMintRecoveryPeriodicJob()},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create river client: %w", err)
	}

	return riverClient, dbPool, nil
}

// initializeRepositories creates and initializes all repository implementations
func initializeRepositories(pdb *db.Store, settings *config.Settings, logger *zerolog.Logger, cip cipher.Cipher) *repository.Repositories {
	// Initialize vehicle repository
	vehicleRepo := repository.NewVehicleRepository(pdb, cip, logger)

	// Initialize credential repository directly
	credentialRepo := createCredentialStore(settings, logger)

	// Initialize onboarding repository
	onboardingRepo := repository.NewOnboardingRepository(pdb, logger)

	// Initialize command repository
	commandRepo := repository.NewCommandRepository(pdb, logger)

	return &repository.Repositories{
		Vehicle:    vehicleRepo,
		Credential: credentialRepo,
		Onboarding: onboardingRepo,
		Command:    commandRepo,
	}
}

// createCipher creates the appropriate cipher based on environment
func createCipher(settings *config.Settings, logger *zerolog.Logger) cipher.Cipher {
	if settings.Environment == "dev" || settings.IsProduction() {
		return createKMS(settings, logger)
	} else {
		logger.Warn().Msg("Using ROT13 encrypter. Only use this for local testing!")
		return new(cipher.ROT13Cipher)
	}
}

// createCredentialStore creates the in-memory store for credentials between a Tesla
// OAuth exchange and onboarding.
func createCredentialStore(settings *config.Settings, logger *zerolog.Logger) repository.CredentialRepository {
	return repository.NewTempCredsStore(createCipher(settings, logger))
}

// createKMS creates a KMS cipher for encryption
func createKMS(settings *config.Settings, logger *zerolog.Logger) cipher.Cipher {
	// Need AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY to be set.
	awscfg, err := awsconfig.LoadDefaultConfig(context.Background(), awsconfig.WithRegion(settings.AWSRegion))
	if err != nil {
		logger.Fatal().Err(err).Msg("Couldn't create AWS config.")
	}

	return &cipher.KMSCipher{
		KeyID:  settings.KMSKeyID,
		Client: kms.NewFromConfig(awscfg),
	}
}

// Cleanup properly closes all services
func (s *Services) Cleanup() {
	if s.DBPool != nil {
		s.DBPool.Close()
	}
	if s.DB != nil {
		_ = s.DB.DBS().Writer.Close()
		_ = s.DB.DBS().Reader.Close()
	}
}

// registerDISCertGauge exports the NotAfter (unix seconds) of the DIS client certificate in use.
func registerDISCertGauge(notAfter func() time.Time) {
	prometheus.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "dis_client_cert_not_after_seconds",
		Help: "Unix time at which the DIS mTLS client certificate currently in use expires.",
	}, func() float64 { return float64(notAfter().Unix()) }))
}
