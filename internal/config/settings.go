package config

import (
	"net/url"

	"github.com/DIMO-Network/shared/pkg/db"
	"github.com/ethereum/go-ethereum/common"
)

type Settings struct {
	Environment                 string      `yaml:"ENVIRONMENT"`
	Port                        int         `yaml:"PORT"`
	GRPCPort                    int         `yaml:"GRPC_PORT"`
	MonPort                     int         `yaml:"MON_PORT"`
	WebPort                     int         `yaml:"WEB_PORT"`
	LogLevel                    string      `yaml:"LOG_LEVEL"`
	ChainID                     int         `yaml:"CHAIN_ID"`
	EnableContractEventConsumer bool        `yaml:"ENABLE_CONTRACT_EVENT_CONSUMER"`
	TopicContractEvent          string      `yaml:"CONTRACT_EVENT_TOPIC"`
	CredentialKTable            string      `yaml:"CREDENTIAL_KTABLE"`
	KafkaBrokers                string      `yaml:"KAFKA_BROKERS"`
	TeslaTelemetryGroup         string      `yaml:"TESLA_TELEMETRY_GROUP"`
	TeslaTelemetryTopic         string      `yaml:"TESLA_TELEMETRY_TOPIC"`
	DB                          db.Settings `yaml:"DB"`
	ServiceName                 string      `yaml:"SERVICE_NAME"`
	JwtKeySetURL                string      `yaml:"JWT_KEY_SET_URL"`
	UseLocalTLS                 bool        `yaml:"USE_LOCAL_TLS"`

	// For temp credentials cache

	// KMS and AWS
	AWSRegion string `yaml:"AWS_REGION"`
	KMSKeyID  string `yaml:"KMS_KEY_ID"`

	IdentityAPIEndpoint          url.URL `yaml:"IDENTITY_API_ENDPOINT"`
	DeviceDefinitionsAPIEndpoint url.URL `yaml:"DEVICE_DEFINITIONS_API_ENDPOINT"`
	DevicesGRPCEndpoint          string  `yaml:"DEVICES_GRPC_ADDR"`
	DisableDevicesGRPC           bool    `yaml:"DISABLE_DEVICES_GRPC" default:"false"`

	DimoAuthURL               url.URL        `yaml:"DIMO_AUTH_URL"`
	DimoAuthClientID          common.Address `yaml:"DIMO_AUTH_CLIENT_ID"`
	DimoAuthDomain            url.URL        `yaml:"DIMO_AUTH_DOMAIN"`
	DimoAuthPrivateKey        string         `yaml:"DIMO_AUTH_PRIVATE_KEY"`
	TokenExchangeJWTKeySetURL string         `yaml:"TOKEN_EXCHANGE_JWK_KEY_SET_URL"`

	DeveloperAAWalletAddress common.Address `yaml:"DEVELOPER_AA_WALLET_ADDRESS"`
	DeveloperPK              string         `yaml:"DEVELOPER_PK"`
	RPCURL                   url.URL        `yaml:"RPC_URL"`
	BundlerURL               url.URL        `yaml:"BUNDLER_URL"`
	RegistryAddress          common.Address `yaml:"REGISTRY_ADDRESS"`
	VehicleNftAddress        common.Address `yaml:"VEHICLE_NFT_ADDRESS"`
	SyntheticNftAddress      common.Address `yaml:"SYNTHETIC_NFT_ADDRESS"`
	SDWalletsSeed            string         `yaml:"SD_WALLETS_SEED"`
	ConnectionTokenID        string         `yaml:"CONNECTION_TOKEN_ID"`

	TeslaClientID               string  `yaml:"TESLA_CLIENT_ID"`
	TeslaClientSecret           string  `yaml:"TESLA_CLIENT_SECRET"`
	TeslaAuthURL                url.URL `yaml:"TESLA_AUTH_URL"`
	TeslaRedirectURL            url.URL `yaml:"TESLA_REDIRECT_URL"`
	TeslaTokenURL               url.URL `yaml:"TESLA_TOKEN_URL"`
	TeslaFleetURL               url.URL `yaml:"TESLA_FLEET_URL"`
	TeslaTelemetryHostName      string  `yaml:"TESLA_TELEMETRY_HOST_NAME"`
	TeslaTelemetryPort          int     `yaml:"TESLA_TELEMETRY_PORT"`
	TeslaTelemetryCACertificate string  `yaml:"TESLA_TELEMETRY_CA_CERTIFICATE"`
	TeslaRequiredScopes         string  `yaml:"TESLA_REQUIRED_SCOPES"`
	TeslaVirtualKeyURL          url.URL `yaml:"TESLA_VIRTUAL_KEY_URL"`
	// TeslaPublicKeyPEM is the Fleet API partner public key served at the virtual-key domain (public, not a secret).
	TeslaPublicKeyPEM string `yaml:"TESLA_PUBLIC_KEY_PEM"`

	SyntheticWalletGRPCAddr string `yaml:"SYNTHETIC_WALLET_GRPC_ADDR"`

	TeslaConnectionAddr             string `yaml:"TESLA_CONNECTION_ADDR"`
	TeslaDISClientTLSCert           string `yaml:"TESLA_DIS_CLIENT_TLS_CERT"`
	TeslaDISClientTLSKey            string `yaml:"TESLA_DIS_CLIENT_TLS_KEY"`
	TeslaDISCACert                  string `yaml:"TESLA_DIS_CA_CERT"`
	TeslaDISWalletPrivateKey        string `yaml:"TESLA_DIS_WALLET_PRIVATE_KEY"`
	StepCAURL                       string `yaml:"STEP_CA_URL"`
	CAConfigURL                     string `yaml:"CA_CONFIG_URL"`
	DISCertRenewBefore              string `yaml:"DIS_CERT_RENEW_BEFORE"`
	TeslaDISHost                    string `yaml:"TESLA_DIS_HOST"`
	TelemetryBatcherDurationSeconds int    `yaml:"BATCHER_DURATION_SECONDS"`
	TelemetryBatcherMaxBytes        int    `yaml:"BATCHER_MAX_BYTES"`
	TelemetryRetryBackoffSeconds    int    `yaml:"RETRY_BACKOFF_SECONDS"`
	TelemetryDISRetryLimit          int    `yaml:"DIS_RETRY_LIMIT"`
	TelemetryMappingRefreshInterval string `yaml:"MAPPING_REFRESH_INTERVAL"`

	// Settings for the partners token
	PartnersTeslaFleetURL string `yaml:"PARTNERS_FLEET_URL"`

	MobileAppDevLicense common.Address `yaml:"MOBILE_APP_DEV_LICENSE"`
	// TokenExchangeGRPCAddr is token-exchange-api's gRPC address, for SignerCheck.
	TokenExchangeGRPCAddr string `yaml:"TOKEN_EXCHANGE_GRPC_ADDR"`
	// SignerCheckMode is enforce (default), log or off.
	SignerCheckMode string `yaml:"SIGNER_CHECK_MODE"`
}

func (app *Settings) IsProduction() bool {
	return app.Environment == "prod" // this string is set in the helm chart values-prod.yaml
}
