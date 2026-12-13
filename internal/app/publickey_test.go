package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

const testKeyPEM = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----"

func TestPublicKeyHandlerServesConfiguredKey(t *testing.T) {
	app := fiber.New()
	app.Get(TeslaPublicKeyPath, publicKeyHandler(testKeyPEM))

	resp, err := app.Test(httptest.NewRequest("GET", TeslaPublicKeyPath, nil))
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode)
	require.Equal(t, "text/plain; charset=utf-8", resp.Header.Get(fiber.HeaderContentType))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, testKeyPEM, string(body)) // byte for byte: Tesla verifies against its registered key
}

func TestPublicKeyHandlerNotFoundWhenUnset(t *testing.T) {
	app := fiber.New()
	app.Get(TeslaPublicKeyPath, publicKeyHandler(""))

	resp, err := app.Test(httptest.NewRequest("GET", TeslaPublicKeyPath, nil))
	require.NoError(t, err)
	require.Equal(t, fiber.StatusNotFound, resp.StatusCode)
}

// The chart's keys must stay valid P-256 public keys, one per environment (dev and prod are registered separately).
func TestChartPublicKeysAreDistinctP256(t *testing.T) {
	keys := map[string]string{}
	for _, f := range []string{"values.yaml", "values-prod.yaml"} {
		raw, err := os.ReadFile("../../charts/tesla-oracle/" + f)
		require.NoError(t, err)
		var v struct {
			Env            map[string]string `yaml:"env"`
			PublicKeyRoute struct {
				Enabled   bool     `yaml:"enabled"`
				Hostnames []string `yaml:"hostnames"`
				Paths     []struct {
					Path string `yaml:"path"`
					Type string `yaml:"type"`
				} `yaml:"paths"`
			} `yaml:"publicKeyRoute"`
		}
		require.NoError(t, yaml.Unmarshal(raw, &v), f)
		require.True(t, v.PublicKeyRoute.Enabled, f)
		require.Len(t, v.PublicKeyRoute.Hostnames, 1, f)
		require.Contains(t, v.Env["TESLA_VIRTUAL_KEY_URL"], "/_ak/"+v.PublicKeyRoute.Hostnames[0], f) // pairing link names the served host
		require.Len(t, v.PublicKeyRoute.Paths, 1, f)                                                  // the route serves exactly the handler's path
		require.Equal(t, TeslaPublicKeyPath, v.PublicKeyRoute.Paths[0].Path, f)
		require.Equal(t, "Exact", v.PublicKeyRoute.Paths[0].Type, f)

		block, _ := pem.Decode([]byte(v.Env["TESLA_PUBLIC_KEY_PEM"]))
		require.NotNil(t, block, f)
		require.Equal(t, "PUBLIC KEY", block.Type, f)
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		require.NoError(t, err, f)
		ec, ok := pub.(*ecdsa.PublicKey)
		require.True(t, ok, f)
		require.Equal(t, elliptic.P256(), ec.Curve, f)
		keys[f] = v.Env["TESLA_PUBLIC_KEY_PEM"]
	}
	require.NotEqual(t, keys["values.yaml"], keys["values-prod.yaml"])
}
