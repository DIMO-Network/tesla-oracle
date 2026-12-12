package telemetry

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/tesla-oracle/internal/service"
	"github.com/IBM/sarama"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const testVIN = "5YJ3E1EA7KF317000"

type fakeSession struct {
	ctx    context.Context
	mu     sync.Mutex
	marked []int64
}

func (s *fakeSession) Claims() map[string][]int32 { return nil }
func (s *fakeSession) MemberID() string           { return "member" }
func (s *fakeSession) GenerationID() int32        { return 1 }
func (s *fakeSession) MarkOffset(_ string, _ int32, offset int64, _ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.marked = append(s.marked, offset)
}
func (s *fakeSession) Commit()                                          {}
func (s *fakeSession) ResetOffset(_ string, _ int32, _ int64, _ string) {}
func (s *fakeSession) MarkMessage(_ *sarama.ConsumerMessage, _ string)  {}
func (s *fakeSession) Context() context.Context                         { return s.ctx }
func (s *fakeSession) markedOffsets() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int64(nil), s.marked...)
}

type fakeClaim struct {
	msgs chan *sarama.ConsumerMessage
}

func (c *fakeClaim) Topic() string                            { return "topic" }
func (c *fakeClaim) Partition() int32                         { return 0 }
func (c *fakeClaim) InitialOffset() int64                     { return 0 }
func (c *fakeClaim) HighWaterMarkOffset() int64               { return 0 }
func (c *fakeClaim) Messages() <-chan *sarama.ConsumerMessage { return c.msgs }

type countingSender struct {
	mu    sync.Mutex
	sends int
	err   error
}

func (s *countingSender) Send(_ context.Context, _ []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sends++
	return s.err
}

func (s *countingSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sends
}

// startProcessor runs ConsumeClaim with a batch window long enough that the ticker never fires in a test.
func startProcessor(t *testing.T, sender Sender, maxBatchBytes int) (*fakeSession, chan *sarama.ConsumerMessage, context.CancelFunc, <-chan struct{}) {
	t.Helper()
	logger := zerolog.Nop()
	lookup := &stubLookup{devices: []service.SyntheticDeviceInfo{{VehicleTokenID: 11, WalletChildNum: 7, TokenID: 21}}}
	proc := NewProcessor(newTestBatcher(sender, maxBatchBytes), NewVINMap(lookup, time.Hour, &logger), "topic", 3600, &logger)

	ctx, cancel := context.WithCancel(context.Background())
	session := &fakeSession{ctx: ctx}
	msgs := make(chan *sarama.ConsumerMessage)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = proc.ConsumeClaim(session, &fakeClaim{msgs: msgs})
	}()
	t.Cleanup(cancel)
	return session, msgs, cancel, done
}

func message(offset int64, value string) *sarama.ConsumerMessage {
	return &sarama.ConsumerMessage{Key: []byte(testVIN), Value: []byte(value), Offset: offset}
}

func requireReturns(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ConsumeClaim did not return after the session was canceled")
	}
}

func TestConsumeClaimSendsAsSoonAsAVehicleBatchIsFull(t *testing.T) {
	sender := &countingSender{}
	session, msgs, cancel, done := startProcessor(t, sender, 10)

	msgs <- message(5, "123456")
	msgs <- message(6, "123456")

	require.Eventually(t, func() bool { return sender.count() == 1 }, time.Second, 10*time.Millisecond,
		"a full batch is sent without waiting for the batch window")
	require.Eventually(t, func() bool { return len(session.markedOffsets()) == 1 }, time.Second, 10*time.Millisecond)
	require.Equal(t, []int64{7}, session.markedOffsets())

	cancel()
	requireReturns(t, done)
}

func TestConsumeClaimStopsReadingWhileFullBatchCannotBeSent(t *testing.T) {
	sender := &countingSender{err: errors.New("dis unavailable")}
	session, msgs, cancel, done := startProcessor(t, sender, 10)

	msgs <- message(5, "123456789012")
	require.Eventually(t, func() bool { return sender.count() == 1 }, time.Second, 10*time.Millisecond)

	select {
	case msgs <- message(6, "1"):
		t.Fatal("consumed another message while a full batch was still unsent")
	case <-time.After(200 * time.Millisecond):
	}
	require.Empty(t, session.markedOffsets(), "nothing is committed until the batch is accepted")

	cancel()
	requireReturns(t, done)
}
