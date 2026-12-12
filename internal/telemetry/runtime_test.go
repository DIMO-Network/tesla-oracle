package telemetry

import (
	"testing"

	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/stretchr/testify/require"
)

func TestBatcherMaxBytesDefaultsWhenUnset(t *testing.T) {
	require.Equal(t, defaultBatcherMaxBytes, batcherMaxBytes(&config.Settings{}))
}

func TestBatcherMaxBytesUsesSetting(t *testing.T) {
	require.Equal(t, 4096, batcherMaxBytes(&config.Settings{TelemetryBatcherMaxBytes: 4096}))
}
