package telemetry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const testWalletKey = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"

func genCertPEM(t *testing.T, notAfter time.Time) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func walletSettings(t *testing.T) *config.Settings {
	t.Helper()
	dex, err := url.Parse("https://dex.invalid")
	require.NoError(t, err)
	caPEM, _ := genCertPEM(t, time.Now().Add(time.Hour))
	return &config.Settings{
		TeslaDISCACert:           caPEM,
		TeslaDISWalletPrivateKey: testWalletKey,
		TeslaConnectionAddr:      "0xc4035Fecb1cc906130423EF05f9C20977F643722",
		DimoAuthURL:              *dex,
		StepCAURL:                "https://ca.invalid",
		CAConfigURL:              "https://cfg.invalid",
	}
}

func TestNewDISTLSConfigStatic(t *testing.T) {
	notAfter := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	certPEM, keyPEM := genCertPEM(t, notAfter)
	cfg, na, err := NewDISTLSConfig(context.Background(), nopLogger(), &config.Settings{TeslaDISCACert: certPEM, TeslaDISClientTLSCert: certPEM, TeslaDISClientTLSKey: keyPEM})
	require.NoError(t, err)
	require.Len(t, cfg.Certificates, 1)
	require.Nil(t, cfg.GetClientCertificate)
	require.True(t, na().Equal(cfg.Certificates[0].Leaf.NotAfter))
	require.True(t, na().Equal(notAfter))
}

func TestNewDISTLSConfigWalletModeRequiresConnection(t *testing.T) {
	s := walletSettings(t)
	s.TeslaConnectionAddr = ""
	_, _, err := NewDISTLSConfig(context.Background(), nopLogger(), s)
	require.ErrorContains(t, err, "TESLA_CONNECTION_ADDR")
}

func TestNewDISTLSConfigWalletModeBadKey(t *testing.T) {
	s := walletSettings(t)
	s.TeslaDISWalletPrivateKey = "zz"
	_, _, err := NewDISTLSConfig(context.Background(), nopLogger(), s)
	require.ErrorContains(t, err, "TESLA_DIS_WALLET_PRIVATE_KEY")
	require.NotContains(t, err.Error(), "zz")
}

func TestNewDISTLSConfigBadRenewBefore(t *testing.T) {
	s := walletSettings(t)
	s.DISCertRenewBefore = "ten days"
	_, _, err := NewDISTLSConfig(context.Background(), nopLogger(), s)
	require.ErrorContains(t, err, "DIS_CERT_RENEW_BEFORE")
}

func nopLogger() *zerolog.Logger {
	l := zerolog.Nop()
	return &l
}
