package bootstrap

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/IBM/sarama"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func shortRetries(t *testing.T) {
	t.Helper()
	oldMin, oldMax := consumeRetryMin, consumeRetryMax
	consumeRetryMin, consumeRetryMax = time.Millisecond, 4*time.Millisecond
	t.Cleanup(func() { consumeRetryMin, consumeRetryMax = oldMin, oldMax })
}

func TestConsumeLoopRetriesTransientErrors(t *testing.T) {
	shortRetries(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := zerolog.Nop()

	calls := 0
	err := consumeLoop(ctx, &logger, "test", func(context.Context) error {
		calls++
		if calls < 4 {
			return io.EOF // what a consumer sees while a broker restarts
		}
		cancel()
		return nil
	})

	require.NoError(t, err)
	require.Equal(t, 4, calls)
}

func TestConsumeLoopStopsWhenGroupClosed(t *testing.T) {
	shortRetries(t)
	logger := zerolog.Nop()

	calls := 0
	err := consumeLoop(context.Background(), &logger, "test", func(context.Context) error {
		calls++
		return sarama.ErrClosedConsumerGroup
	})

	require.NoError(t, err)
	require.Equal(t, 1, calls)
}

func TestConsumeLoopStopsDuringBackoffWhenContextDone(t *testing.T) {
	oldMin, oldMax := consumeRetryMin, consumeRetryMax
	consumeRetryMin, consumeRetryMax = time.Hour, time.Hour
	t.Cleanup(func() { consumeRetryMin, consumeRetryMax = oldMin, oldMax })

	ctx, cancel := context.WithCancel(context.Background())
	logger := zerolog.Nop()
	done := make(chan error, 1)

	go func() {
		done <- consumeLoop(ctx, &logger, "test", func(context.Context) error { return io.EOF })
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("consumeLoop did not return after the context was cancelled")
	}
}

func TestNewConsumerConfigNeverAutoCreatesTopics(t *testing.T) {
	config := newConsumerConfig()
	require.False(t, config.Metadata.AllowAutoTopicCreation)
	require.Equal(t, sarama.V3_6_0_0, config.Version)
	require.NoError(t, config.Validate())
}
