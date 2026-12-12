package telemetry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/url"
	"time"

	"github.com/DIMO-Network/oracle-certs/certlib"
	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/ethereum/go-ethereum/common"
	"github.com/rs/zerolog"
)

// NewDISTLSConfig builds the mTLS client config used to talk to DIS, and a function
// returning the NotAfter of the client certificate currently in use.
//
// If TESLA_DIS_WALLET_PRIVATE_KEY is set, the certificate is issued from the connection
// wallet and renewed in the background until ctx is cancelled. Otherwise the static
// TESLA_DIS_CLIENT_TLS_CERT/KEY pair is used. Errors name the offending setting, never its value.
func NewDISTLSConfig(ctx context.Context, logger *zerolog.Logger, s *config.Settings) (*tls.Config, func() time.Time, error) {
	if s.TeslaDISCACert == "" {
		return nil, nil, fmt.Errorf("TESLA_DIS_CA_CERT is required")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.TeslaDISCACert)) {
		return nil, nil, fmt.Errorf("TESLA_DIS_CA_CERT contains no valid certificates")
	}
	cfg := &tls.Config{RootCAs: roots}

	if s.TeslaDISWalletPrivateKey == "" {
		if s.TeslaDISClientTLSCert == "" {
			return nil, nil, fmt.Errorf("TESLA_DIS_CLIENT_TLS_CERT is required")
		}
		if s.TeslaDISClientTLSKey == "" {
			return nil, nil, fmt.Errorf("TESLA_DIS_CLIENT_TLS_KEY is required")
		}
		cert, err := tls.X509KeyPair([]byte(s.TeslaDISClientTLSCert), []byte(s.TeslaDISClientTLSKey))
		if err != nil {
			return nil, nil, fmt.Errorf("loading TESLA_DIS_CLIENT_TLS_CERT and TESLA_DIS_CLIENT_TLS_KEY: %w", err)
		}
		if cert.Leaf == nil {
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				return nil, nil, fmt.Errorf("parsing TESLA_DIS_CLIENT_TLS_CERT: %w", err)
			}
			cert.Leaf = leaf
		}
		cfg.Certificates = []tls.Certificate{cert}
		notAfter := cert.Leaf.NotAfter
		logger.Info().Str("mode", "static").Str("subject", cert.Leaf.Subject.String()).Time("notAfter", notAfter).Msg("DIS client certificate mode.")
		return cfg, func() time.Time { return notAfter }, nil
	}

	// Wallet mode: validate every setting before any network call.
	key, err := certlib.ParseWalletKey(s.TeslaDISWalletPrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("TESLA_DIS_WALLET_PRIVATE_KEY: %w", err)
	}
	if !common.IsHexAddress(s.TeslaConnectionAddr) {
		return nil, nil, fmt.Errorf("TESLA_CONNECTION_ADDR must be a hex address when TESLA_DIS_WALLET_PRIVATE_KEY is set")
	}
	dexURL := s.DimoAuthURL.String()
	for name, v := range map[string]string{"DIMO_AUTH_URL": dexURL, "STEP_CA_URL": s.StepCAURL, "CA_CONFIG_URL": s.CAConfigURL} {
		if v == "" {
			return nil, nil, fmt.Errorf("%s is required when TESLA_DIS_WALLET_PRIVATE_KEY is set", name)
		}
		if u, err := url.Parse(v); err != nil || u.Scheme == "" || u.Host == "" {
			return nil, nil, fmt.Errorf("%s must be an absolute URL", name)
		}
	}
	renewBefore := certlib.DefaultRenewBefore
	if s.DISCertRenewBefore != "" {
		renewBefore, err = time.ParseDuration(s.DISCertRenewBefore)
		if err != nil || renewBefore <= 0 {
			return nil, nil, fmt.Errorf("DIS_CERT_RENEW_BEFORE must be a positive Go duration such as 240h")
		}
	}

	r, err := certlib.NewRenewer(ctx, certlib.RenewerConfig{
		WalletKey:         key,
		ConnectionAddress: common.HexToAddress(s.TeslaConnectionAddr),
		DexURL:            dexURL,
		StepCAURL:         s.StepCAURL,
		CAConfigURL:       s.CAConfigURL,
		RenewBefore:       renewBefore,
		Logger:            *logger,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("issuing DIS client certificate: %w", err)
	}
	logger.Info().Str("mode", "wallet").Str("connectionAddress", common.HexToAddress(s.TeslaConnectionAddr).Hex()).Time("notAfter", r.NotAfter()).Msg("DIS client certificate mode.")
	go r.Run(ctx)
	cfg.GetClientCertificate = r.GetClientCertificate
	return cfg, r.NotAfter, nil
}
