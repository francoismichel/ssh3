package ssh3

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/francoismichel/ssh3/util"
	"github.com/quic-go/quic-go"
)

type pendingDatagramTestStream struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newPendingDatagramTestStream() *pendingDatagramTestStream {
	return &pendingDatagramTestStream{closed: make(chan struct{})}
}

func (*pendingDatagramTestStream) Read([]byte) (int, error) { return 0, io.EOF }
func (*pendingDatagramTestStream) Write(p []byte) (int, error) {
	return len(p), nil
}
func (*pendingDatagramTestStream) CancelRead(quic.StreamErrorCode) {}
func (stream *pendingDatagramTestStream) Close() error {
	stream.closeOnce.Do(func() { close(stream.closed) })
	return nil
}

func newPendingDatagramTestChannel(manager *channelsManager, id uint64) Channel {
	stream := newPendingDatagramTestStream()
	return NewChannel(
		1, ConversationID{}, id, "pending-datagram-test", 4096,
		stream, stream, nil, manager, false, true, true, 32, nil,
	)
}

func requireChannelOpeningRace(t *testing.T, err error, id util.ChannelID) {
	t.Helper()
	var notFound util.ChannelNotFound
	if !errors.As(err, &notFound) || notFound.ChannelID != id {
		t.Fatalf("queue error = %v, want ChannelNotFound{%d}", err, id)
	}
}

func receivePendingDatagram(t *testing.T, channel Channel) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	datagram, err := channel.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("receive pending datagram: %v", err)
	}
	return datagram
}

func TestPendingDatagramsReuseQueueAndPreserveOrder(t *testing.T) {
	manager := newChannelsManager()
	id := util.ChannelID(17)
	payloads := [][]byte{{1}, {2}, {3}}
	for _, payload := range payloads {
		channel, err := manager.channelOrQueueDatagram(id, payload)
		if channel != nil {
			t.Fatal("pending datagram unexpectedly resolved a live channel")
		}
		requireChannelOpeningRace(t, err, id)
	}
	manager.lock.Lock()
	if got := len(manager.danglingDgramQueues); got != 1 {
		manager.lock.Unlock()
		t.Fatalf("pending queue count = %d, want one reused queue", got)
	}
	manager.lock.Unlock()

	channel := newPendingDatagramTestChannel(manager, uint64(id))
	manager.addChannel(channel)
	for index, expected := range payloads {
		if got := receivePendingDatagram(t, channel); string(got) != string(expected) {
			t.Fatalf("datagram %d = %v, want %v", index, got, expected)
		}
	}
}

func TestPendingDatagramPayloadIsCopied(t *testing.T) {
	manager := newChannelsManager()
	id := util.ChannelID(19)
	payload := []byte{0x41}
	_, err := manager.channelOrQueueDatagram(id, payload)
	requireChannelOpeningRace(t, err, id)
	payload[0] = 0xff

	channel := newPendingDatagramTestChannel(manager, uint64(id))
	manager.addChannel(channel)
	if got := receivePendingDatagram(t, channel); len(got) != 1 || got[0] != 0x41 {
		t.Fatalf("queued datagram changed with caller buffer: %x", got)
	}
}

func TestPendingDatagramsEnforcePerChannelLimit(t *testing.T) {
	manager := newChannelsManager()
	id := util.ChannelID(23)
	for index := 0; index < maxPendingDatagramsPerChannel; index++ {
		_, err := manager.channelOrQueueDatagram(id, []byte{byte(index)})
		requireChannelOpeningRace(t, err, id)
	}
	if _, err := manager.channelOrQueueDatagram(id, []byte{0xff}); !errors.Is(err, errPendingDatagramDropped) {
		t.Fatalf("overflow error = %v, want bounded drop", err)
	}

	channel := newPendingDatagramTestChannel(manager, uint64(id))
	manager.addChannel(channel)
	for index := 0; index < maxPendingDatagramsPerChannel; index++ {
		if got := receivePendingDatagram(t, channel); len(got) != 1 || got[0] != byte(index) {
			t.Fatalf("datagram %d = %v", index, got)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := channel.ReceiveDatagram(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("overflow datagram was retained: %v", err)
	}
}

func TestPendingDatagramsEnforceChannelIDLimit(t *testing.T) {
	manager := newChannelsManager()
	for id := 0; id < maxPendingDatagramChannels; id++ {
		channelID := util.ChannelID(id + 1)
		_, err := manager.channelOrQueueDatagram(channelID, []byte{byte(id)})
		requireChannelOpeningRace(t, err, channelID)
	}
	extraID := util.ChannelID(maxPendingDatagramChannels + 1)
	if _, err := manager.channelOrQueueDatagram(extraID, []byte("drop")); !errors.Is(err, errPendingDatagramDropped) {
		t.Fatalf("extra channel-ID error = %v, want bounded drop", err)
	}
	manager.lock.Lock()
	defer manager.lock.Unlock()
	if got := len(manager.danglingDgramQueues); got != maxPendingDatagramChannels {
		t.Fatalf("pending channel-ID count = %d, want %d", got, maxPendingDatagramChannels)
	}
	if _, exists := manager.danglingDgramQueues[extraID]; exists {
		t.Fatal("overflow channel ID was retained")
	}
}

func TestConversationReceiverContinuesAfterPendingChannelLimit(t *testing.T) {
	const streamID quic.StreamID = 44
	makeDatagram := func(channelID uint64, payload byte) []byte {
		datagram := util.AppendVarInt(nil, uint64(streamID))
		datagram = util.AppendVarInt(datagram, channelID)
		return append(datagram, payload)
	}
	datagrams := make([][]byte, 0, maxPendingDatagramChannels+2)
	for id := 1; id <= maxPendingDatagramChannels+1; id++ {
		datagrams = append(datagrams, makeDatagram(uint64(id), byte(id)))
	}
	// This arrives after the overflowing ID. It must still be appended to the
	// already-bounded queue for channel 1 rather than the receiver exiting.
	datagrams = append(datagrams, makeDatagram(1, 0x7f))
	stream := &scriptedConversationStream{id: streamID, datagrams: datagrams}
	ctx, cancel := context.WithCancelCause(context.Background())
	conversation := &Conversation{
		controlStream:   stream,
		channelsManager: newChannelsManager(),
		context:         ctx,
		cancelContext:   cancel,
	}

	conversation.receiveDatagrams()
	if stream.index != len(datagrams) {
		t.Fatalf("receiver consumed %d datagrams, want %d", stream.index, len(datagrams))
	}
	channel := newPendingDatagramTestChannel(conversation.channelsManager, 1)
	conversation.channelsManager.addChannel(channel)
	if got := receivePendingDatagram(t, channel); len(got) != 1 || got[0] != 1 {
		t.Fatalf("first queued payload = %v, want 1", got)
	}
	if got := receivePendingDatagram(t, channel); len(got) != 1 || got[0] != 0x7f {
		t.Fatalf("post-limit payload = %v, want 0x7f", got)
	}
}

func TestPendingDatagramRaceWithAddChannelDoesNotLosePayload(t *testing.T) {
	for iteration := 0; iteration < 200; iteration++ {
		manager := newChannelsManager()
		id := util.ChannelID(iteration + 1)
		channel := newPendingDatagramTestChannel(manager, uint64(id))
		start := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			<-start
			resolved, err := manager.channelOrQueueDatagram(id, []byte{0x7a})
			if resolved != nil {
				err = resolved.waitAddDatagram(context.Background(), []byte{0x7a})
			} else if err != nil {
				var notFound util.ChannelNotFound
				if !errors.As(err, &notFound) {
					done <- err
					return
				}
				err = nil
			}
			done <- err
		}()
		close(start)
		manager.addChannel(channel)
		if err := <-done; err != nil {
			t.Fatalf("iteration %d: queue datagram: %v", iteration, err)
		}
		if got := receivePendingDatagram(t, channel); string(got) != "z" {
			t.Fatalf("iteration %d: datagram = %q, want z", iteration, got)
		}
	}
}

func TestConversationCloseClearsAndSealsPendingDatagrams(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	manager := newChannelsManager()
	conversation := &Conversation{
		channelsManager: manager,
		context:         ctx,
		cancelContext:   cancel,
	}
	_, err := manager.channelOrQueueDatagram(31, []byte("pending"))
	requireChannelOpeningRace(t, err, 31)

	conversation.Close()
	manager.lock.Lock()
	closed := manager.closed
	pending := len(manager.danglingDgramQueues)
	manager.lock.Unlock()
	if !closed || pending != 0 {
		t.Fatalf("closed=%v pending=%d, want sealed empty manager", closed, pending)
	}
	if _, err := manager.channelOrQueueDatagram(32, []byte("late")); !errors.Is(err, errChannelsManagerClosed) {
		t.Fatalf("late datagram error = %v, want closed manager", err)
	}
}
