package app

import (
	"errors"
	"github.com/DIMO-Network/shared/pkg/middleware/privilegetoken"
	"github.com/DIMO-Network/shared/pkg/privileges"
	"os"
	"strconv"

	"github.com/DIMO-Network/server-garage/pkg/fibercommon"
	"github.com/DIMO-Network/shared/pkg/middleware/metrics"
	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/DIMO-Network/tesla-oracle/internal/controllers"
	"github.com/DIMO-Network/tesla-oracle/internal/controllers/helpers"
	"github.com/DIMO-Network/tesla-oracle/internal/repository"
	"github.com/DIMO-Network/tesla-oracle/internal/service"
	jwtware "github.com/gofiber/contrib/jwt"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	fiberrecover "github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/swagger"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/rs/zerolog"
)

// bodyLimit caps the request body, both as received and after decompression.
const bodyLimit = 5 * 1024 * 1024

func App(
	settings *config.Settings,
	logger *zerolog.Logger,
	teslaService *service.TeslaService,
	vehicleOnboardService service.VehicleOnboardService,
	riverClient *river.Client[pgx.Tx],
	commandRepo repository.CommandRepository,
	signerCheck fiber.Handler,
) *fiber.App {
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			return ErrorHandler(c, err, logger)
		},
		DisableStartupMessage: true,
		ReadBufferSize:        16000,
		BodyLimit:             bodyLimit,
	})
	// First middleware: bound request body decompression before anything reads the body.
	app.Use(fibercommon.DecompressionLimit(bodyLimit))
	app.Use(metrics.HTTPMetricsMiddleware, helpers.KeepReason)

	app.Use(fiberrecover.New(fiberrecover.Config{
		Next:              nil,
		EnableStackTrace:  true,
		StackTraceHandler: nil,
	}))

	if settings.Environment == "local" {
		app.Use(cors.New(cors.Config{
			AllowOrigins:     "*",
			AllowMethods:     "GET,POST,PUT,DELETE,OPTIONS",
			AllowHeaders:     "Origin, Content-Type, Accept, Authorization",
			AllowCredentials: false,
		}))
	} else {
		app.Use(cors.New(cors.Config{
			AllowOrigins:     "https://localdev.dimo.org:8080,https://localtesla.dimo.org:4443",
			AllowMethods:     "GET,POST,PUT,DELETE,OPTIONS",
			AllowHeaders:     "Origin, Content-Type, Accept, Authorization",
			AllowCredentials: true,
		}))
	}

	// serve static content for production
	app.Get("/", loadStaticIndex)

	staticConfig := fiber.Static{
		Compress: true,
		MaxAge:   0,
		Index:    "index.html",
	}

	app.Static("/", "./dist", staticConfig)

	// application routes
	app.Get("/health", healthCheck)
	// Public: Tesla fetches the partner public key here during virtual-key pairing (no auth).
	app.Get(TeslaPublicKeyPath, publicKeyHandler(settings.TeslaPublicKeyPEM))

	// Initialize controllers with services
	teslaCtrl := controllers.NewTeslaController(settings, logger, teslaService, riverClient, commandRepo)
	onboardCtrl := controllers.NewVehicleOnboardController(logger, vehicleOnboardService)

	jwtAuth := jwtware.New(jwtware.Config{
		JWKSetURLs: []string{settings.JwtKeySetURL},
	})

	walletMdw := helpers.NewWalletMiddleware()

	// Middleware to check for vehicle commands privilege
	privilegeAuth := jwtware.New(jwtware.Config{
		JWKSetURLs: []string{settings.TokenExchangeJWTKeySetURL},
	})

	privTokenWare := privilegetoken.New(privilegetoken.Config{Log: logger})

	// add v1 swagger to align with other services
	app.Get("/v1/swagger/*", swagger.HandlerDefault)
	app.Get("/swagger/*", swagger.HandlerDefault)

	v1Group := app.Group("/v1", jwtAuth, walletMdw)
	v1Group.Get("/settings", teslaCtrl.GetSettings)
	v1Group.Post("/vehicles", teslaCtrl.ListVehicles)
	v1Group.Post("/reauthenticate", teslaCtrl.Reauthenticate)
	v1Group.Post("/disconnected", teslaCtrl.GetDisconnectedVehicles)
	v1Group.Get("/:vehicleTokenId/status", teslaCtrl.GetStatus)
	v1Group.Get("/virtual-key", teslaCtrl.GetVirtualKeyStatus)

	vehicleGroup := app.Group("/v1/vehicle", jwtAuth, walletMdw)
	vehicleGroup.Post("/verify", onboardCtrl.VerifyVins)
	vehicleGroup.Get("/mint/status", onboardCtrl.GetMintStatusForVins)
	vehicleGroup.Get("/mint", onboardCtrl.GetMintDataForVins)
	vehicleGroup.Post("/mint", onboardCtrl.SubmitMintDataForVins)
	vehicleGroup.Post("/finalize", onboardCtrl.FinalizeOnboarding)

	telemetryGroup := app.Group("/v1/telemetry", jwtAuth, walletMdw, signerCheck)
	telemetryGroup.Post("/subscribe/:vehicleTokenId", teslaCtrl.TelemetrySubscribe)
	telemetryGroup.Post("/unsubscribe/:vehicleTokenId", teslaCtrl.UnsubscribeTelemetry)
	telemetryGroup.Post("/:vehicleTokenId/start", teslaCtrl.StartDataFlow)

	// we can't use /v1 prefix here because the privilegeAuth middleware requires a different JWT key set URL,
	// if we inherit the same prefix - we also inherit the jwtAuth middleware which uses a different key set URL
	commandsGroup := app.Group("/v1/commands", privilegeAuth)
	commandsGroup.Post("/:tokenID", privTokenWare.OneOf(settings.VehicleNftAddress, []privileges.Privilege{privileges.VehicleCommands}), teslaCtrl.SubmitCommand)
	return app
}

func healthCheck(c *fiber.Ctx) error {
	res := map[string]interface{}{
		"data": "Server is up and running",
	}

	err := c.JSON(res)

	if err != nil {
		return err
	}

	return nil
}

func loadStaticIndex(ctx *fiber.Ctx) error {
	dat, err := os.ReadFile("dist/index.html")
	if err != nil {
		return err
	}
	ctx.Set("Content-Type", "text/html; charset=utf-8")
	return ctx.Status(fiber.StatusOK).Send(dat)
}

// ErrorHandler custom handler to log recovered errors using our logger and return json instead of string
func ErrorHandler(c *fiber.Ctx, err error, logger *zerolog.Logger) error {
	code := fiber.StatusInternalServerError // HTTP 500 by default

	var e *fiber.Error
	isFiberErr := errors.As(err, &e)
	if isFiberErr {
		// Override status code if fiber.Error type
		code = e.Code
	}
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	codeStr := strconv.Itoa(code)

	if code != fiber.StatusNotFound {
		entry := logger.Err(err).Str("httpStatusCode", codeStr).
			Str("httpMethod", c.Method()).
			Str("httpPath", c.Path())
		if user, ok, userErr := helpers.GetOptionalJWTEthAddr(c); userErr == nil && ok {
			entry = entry.Str("user", user.Hex())
		}
		entry.Msg("caught an error from http request")
	}

	return c.Status(code).JSON(ErrorRes{
		Code:    code,
		Message: err.Error(),
		Reason:  helpers.ReasonFor(c, err),
	})
}

type ErrorRes struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	// Reason names the error for clients that act on it. See helpers.ReasonError.
	Reason string `json:"reason,omitempty"`
}
