package telemetry

import (
	"time"

	"github.com/IBM/sarama"
	"github.com/rs/zerolog"
)

type Processor struct {
	batcher             *Batcher
	vinMap              *VINMap
	teslaTelemetryTopic string
	waitFor             time.Duration
	logger              *zerolog.Logger
}

func NewProcessor(
	batcher *Batcher,
	vinMap *VINMap,
	teslaTelemetryTopic string,
	batcherDurationSeconds int,
	logger *zerolog.Logger,
) *Processor {
	return &Processor{
		batcher:             batcher,
		vinMap:              vinMap,
		teslaTelemetryTopic: teslaTelemetryTopic,
		waitFor:             time.Duration(batcherDurationSeconds) * time.Second,
		logger:              logger,
	}
}

func (p Processor) Setup(_ sarama.ConsumerGroupSession) error   { return nil }
func (p Processor) Cleanup(_ sarama.ConsumerGroupSession) error { return nil }

func (p Processor) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	batcher := p.batcher.fork()

	ticker := time.NewTicker(p.waitFor)
	defer ticker.Stop()

	var lastOff int64 = -1
	for {
		if batcher.Full() {
			// A vehicle's batch hit the size cap and DIS has not accepted it yet. Stop reading so
			// the batch cannot keep growing; retry on each tick until it is sent or the session ends.
			select {
			case <-session.Context().Done():
				return nil
			case <-ticker.C:
				p.flush(session, claim, batcher, lastOff)
			}
			continue
		}

		select {
		case <-session.Context().Done():
			return nil
		case msg, ok := <-claim.Messages():
			if !ok {
				p.logger.Info().Msg("message channel closed")
				return nil
			}

			vin := string(msg.Key)
			if len(vin) != 17 {
				p.logger.Warn().Str("vin", vin).Msg("invalid vin length. skipping.")
				continue
			}
			p.logger.Debug().Msgf("received data from vin: %s", vin)

			veh, err := p.vinMap.AddOrFetch(session.Context(), vin)
			if err != nil {
				p.logger.Err(err).Str("vin", vin).Msg("failed to fetch vehicle infos by vin")
				continue
			}

			select {
			case <-session.Context().Done():
				return nil
			default:
				batcher.Add(VehicleMetadata{
					synthDevices: veh.synthDevices,
					data:         msg.Value,
				})
			}
			lastOff = msg.Offset

			if batcher.Full() {
				p.flush(session, claim, batcher, lastOff)
			}
		case <-ticker.C:
			p.flush(session, claim, batcher, lastOff)
		}
	}
}

// flush sends every pending batch and, only if all of them were accepted, marks the claim's
// offset past lastOff. Unsent batches stay in the batcher for the next attempt.
func (p Processor) flush(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim, batcher *Batcher, lastOff int64) {
	start := time.Now()
	if err := batcher.SendData(session.Context()); err != nil {
		p.logger.Err(err).Msg("failed to send messages to DIS")
		totalWindowProcessingDuration.WithLabelValues("error").Observe(time.Since(start).Seconds())
		return
	}

	if lastOff != -1 {
		session.MarkOffset(claim.Topic(), claim.Partition(), lastOff+1, "")
	}
	totalWindowProcessingDuration.WithLabelValues("success").Observe(time.Since(start).Seconds())
}
