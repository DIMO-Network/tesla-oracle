package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DIMO-Network/tesla-oracle/internal/config"
	"github.com/DIMO-Network/tesla-oracle/internal/consumer"
	"github.com/IBM/sarama"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
)

// ConsumerManager manages Kafka consumers
type ConsumerManager struct {
	settings *config.Settings
	logger   *zerolog.Logger
	services *Services
}

// NewConsumerManager creates a new consumer manager
func NewConsumerManager(settings *config.Settings, logger *zerolog.Logger, services *Services) *ConsumerManager {
	return &ConsumerManager{
		settings: settings,
		logger:   logger,
		services: services,
	}
}

// StartConsumers starts all Kafka consumers
func (cm *ConsumerManager) StartConsumers(ctx context.Context, group *errgroup.Group) error {
	// Start contract event consumer if enabled
	if cm.settings.EnableContractEventConsumer {
		if err := cm.startContractEventConsumer(ctx, group); err != nil {
			return fmt.Errorf("failed to start contract event consumer: %w", err)
		}
	}

	if err := cm.startTelemetryConsumer(ctx, group); err != nil {
		return fmt.Errorf("failed to start telemetry consumer: %w", err)
	}

	return nil
}

// newConsumerConfig returns the sarama config shared by the consumer groups. Topics come only from
// KafkaTopic resources: a consumer must never auto-create its topic. sarama's default
// (Metadata.AllowAutoTopicCreation = true) recreated topic.contract.event with the broker's default partition
// count on 2026-12-18, while the dev cluster was being rebuilt.
func newConsumerConfig() *sarama.Config {
	config := sarama.NewConfig()
	config.Version = sarama.V3_6_0_0
	config.Metadata.AllowAutoTopicCreation = false
	return config
}

// startContractEventConsumer starts the contract event consumer
func (cm *ConsumerManager) startContractEventConsumer(ctx context.Context, group *errgroup.Group) error {
	config := newConsumerConfig()

	cGroup, err := sarama.NewConsumerGroup([]string{cm.settings.KafkaBrokers}, cm.settings.TopicContractEvent, config)
	if err != nil {
		return fmt.Errorf("error creating consumer group: %w", err)
	}

	proc := consumer.New(*cm.services.DB, cm.services.TeslaService, cm.settings.TopicContractEvent, cm.settings.VehicleNftAddress, cm.logger)

	group.Go(func() error {
		return cm.runContractEventConsumer(ctx, proc, cGroup, cm.settings.TopicContractEvent)
	})

	cm.logger.Info().Msgf("Started contract event consumer for topic: %s", cm.settings.TopicContractEvent)
	return nil
}

func (cm *ConsumerManager) startTelemetryConsumer(ctx context.Context, group *errgroup.Group) error {
	config := newConsumerConfig()

	brokers := strings.Split(cm.settings.KafkaBrokers, ",")
	cGroup, err := sarama.NewConsumerGroup(brokers, cm.services.TelemetryRuntime.Group, config)
	if err != nil {
		return fmt.Errorf("error creating telemetry consumer group: %w", err)
	}

	topics := strings.Split(cm.services.TelemetryRuntime.Topic, ",")
	group.Go(func() error {
		return consumeLoop(ctx, cm.logger, cm.services.TelemetryRuntime.Topic, func(ctx context.Context) error {
			return cGroup.Consume(ctx, topics, cm.services.TelemetryRuntime.Processor)
		})
	})

	cm.logger.Info().Msgf("Started telemetry consumer for topic: %s", cm.services.TelemetryRuntime.Topic)
	return nil
}

// runContractEventConsumer runs the contract event consumer with retry logic
func (cm *ConsumerManager) runContractEventConsumer(ctx context.Context, proc *consumer.Processor, consumer sarama.ConsumerGroup, topic string) error {
	return consumeLoop(ctx, cm.logger, topic, func(ctx context.Context) error {
		return consumer.Consume(ctx, []string{topic}, proc)
	})
}

// Backoff bounds between failed Consume calls. Variables so tests can shorten them.
var (
	consumeRetryMin = time.Second
	consumeRetryMax = 30 * time.Second
)

// consumeLoop calls consume until ctx is done or the consumer group is closed.
// Consume returns nil after every rebalance, and returns an error when a broker
// goes away (EOF, coordinator moved), which is routine during a Kafka rolling
// restart; those errors are logged and retried with capped exponential backoff
// instead of stopping the process.
func consumeLoop(ctx context.Context, logger *zerolog.Logger, name string, consume func(context.Context) error) error {
	backoff := consumeRetryMin
	for {
		logger.Info().Msgf("starting consumer: %s", name)
		err := consume(ctx)
		if errors.Is(err, sarama.ErrClosedConsumerGroup) || ctx.Err() != nil {
			return nil
		}
		if err == nil {
			backoff = consumeRetryMin
			continue
		}

		logger.Warn().Err(err).Str("consumer", name).Dur("retryIn", backoff).Msg("Kafka consume failed, retrying.")
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, consumeRetryMax)
	}
}
