package ssh3

import (
	"context"
	"errors"
	"io"
	"net"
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

type notifyingChannelCloseListener struct {
	delegate channelCloseListener
	closed   chan struct{}
}

func (listener *notifyingChannelCloseListener) onChannelClose(channel Channel) {
	listener.delegate.onChannelClose(channel)
	close(listener.closed)
}

type pendingDatagramPipeReader struct {
	*io.PipeReader
}

func (reader *pendingDatagramPipeReader) CancelRead(quic.StreamErrorCode) {
	_ = reader.CloseWithError(net.ErrClosed)
}

type blockingDatagramTestReader struct {
	readStarted chan struct{}
	canceled    chan struct{}
	startOnce   sync.Once
	cancelOnce  sync.Once
}

func newBlockingDatagramTestReader() *blockingDatagramTestReader {
	return &blockingDatagramTestReader{readStarted: make(chan struct{}), canceled: make(chan struct{})}
}

func (reader *blockingDatagramTestReader) Read([]byte) (int, error) {
	reader.startOnce.Do(func() { close(reader.readStarted) })
	<-reader.canceled
	return 0, net.ErrClosed
}

func (reader *blockingDatagramTestReader) CancelRead(quic.StreamErrorCode) {
	reader.cancelOnce.Do(func() { close(reader.canceled) })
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

func newPendingDatagramTestChannelWithQueue(manager *channelsManager, id uint64, queueSize uint64) (Channel, *pendingDatagramTestStream) {
	stream := newPendingDatagramTestStream()
	return NewChannel(
		1, ConversationID{}, id, "pending-datagram-test", 4096,
		stream, stream, nil, manager, false, true, true, queueSize, nil,
	), stream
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

func TestChannelCloseRemovesLiveChannelAndUnblocksDatagramReceiver(t *testing.T) {
	manager := newChannelsManager()
	channel, _ := newPendingDatagramTestChannelWithQueue(manager, 41, 1)
	manager.addChannel(channel)

	received := make(chan error, 1)
	go func() {
		_, err := channel.ReceiveDatagram(context.Background())
		received <- err
	}()
	channel.Close()

	select {
	case err := <-received:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ReceiveDatagram error = %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ReceiveDatagram remained blocked after channel close")
	}
	manager.lock.Lock()
	_, retained := manager.channels[channel.ChannelID()]
	manager.lock.Unlock()
	if retained {
		t.Fatal("closed channel remained registered")
	}
}

func TestLateDatagramForClosedChannelIsDroppedWithoutPendingQueue(t *testing.T) {
	manager := newChannelsManager()
	channel, _ := newPendingDatagramTestChannelWithQueue(manager, 42, 1)
	manager.addChannel(channel)
	channel.Close()

	if _, err := manager.channelOrQueueDatagram(channel.ChannelID(), []byte("late")); !errors.Is(err, errPendingDatagramDropped) {
		t.Fatalf("late datagram error = %v, want %v", err, errPendingDatagramDropped)
	}
	manager.lock.Lock()
	pending := len(manager.danglingDgramQueues)
	manager.lock.Unlock()
	if pending != 0 {
		t.Fatalf("late datagram created %d pending queues", pending)
	}
}

func TestPendingDatagramChannelIDsExpire(t *testing.T) {
	manager := newChannelsManager()
	now := time.Unix(1_700_000_000, 0)
	manager.now = func() time.Time { return now }
	_, err := manager.channelOrQueueDatagram(71, []byte("stale"))
	requireChannelOpeningRace(t, err, 71)
	now = now.Add(pendingDatagramLifetime + time.Nanosecond)
	_, err = manager.channelOrQueueDatagram(73, []byte("fresh"))
	requireChannelOpeningRace(t, err, 73)
	manager.lock.Lock()
	_, staleRetained := manager.danglingDgramQueues[71]
	_, freshRetained := manager.danglingDgramQueues[73]
	manager.lock.Unlock()
	if staleRetained || !freshRetained {
		t.Fatalf("pending queues after expiry: stale=%v fresh=%v", staleRetained, freshRetained)
	}
}

func TestConversationAddDatagramDropsFullLiveQueueWithoutBlocking(t *testing.T) {
	manager := newChannelsManager()
	channel, _ := newPendingDatagramTestChannelWithQueue(manager, 43, 1)
	manager.addChannel(channel)
	conversation := &Conversation{channelsManager: manager}
	makeDatagram := func(payload byte) []byte {
		return append(util.AppendVarInt(nil, channel.ChannelID()), payload)
	}
	if err := conversation.AddDatagram(context.Background(), makeDatagram(1)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- conversation.AddDatagram(context.Background(), makeDatagram(2))
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errPendingDatagramDropped) {
			t.Fatalf("full live queue error = %v, want %v", err, errPendingDatagramDropped)
		}
	case <-time.After(time.Second):
		t.Fatal("full live datagram queue blocked the conversation receiver")
	}
}

func TestConversationReceiverContinuesAfterFullLiveChannelQueue(t *testing.T) {
	const streamID quic.StreamID = 62
	makeDatagram := func(channelID uint64, payload byte) []byte {
		datagram := util.AppendVarInt(nil, uint64(streamID))
		datagram = util.AppendVarInt(datagram, channelID)
		return append(datagram, payload)
	}
	stream := &scriptedConversationStream{
		id: streamID,
		datagrams: [][]byte{
			makeDatagram(61, 1),
			makeDatagram(61, 2), // dropped: channel 61 has capacity one
			makeDatagram(63, 3), // must still reach the unrelated channel
		},
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	manager := newChannelsManager()
	first, _ := newPendingDatagramTestChannelWithQueue(manager, 61, 1)
	second, _ := newPendingDatagramTestChannelWithQueue(manager, 63, 1)
	manager.addChannel(first)
	manager.addChannel(second)
	conversation := &Conversation{
		controlStream:   stream,
		channelsManager: manager,
		context:         ctx,
		cancelContext:   cancel,
	}

	conversation.receiveDatagrams()
	if stream.index != len(stream.datagrams) {
		t.Fatalf("receiver consumed %d datagrams, want %d", stream.index, len(stream.datagrams))
	}
	if got := receivePendingDatagram(t, first); len(got) != 1 || got[0] != 1 {
		t.Fatalf("first channel datagram = %v, want 1", got)
	}
	if got := receivePendingDatagram(t, second); len(got) != 1 || got[0] != 3 {
		t.Fatalf("unrelated channel datagram = %v, want 3", got)
	}
}

func TestConversationCloseCancelsAndClosesLiveChannels(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	manager := newChannelsManager()
	channel, stream := newPendingDatagramTestChannelWithQueue(manager, 47, 1)
	manager.addChannel(channel)
	conversation := &Conversation{channelsManager: manager, context: ctx, cancelContext: cancel}

	conversation.Close()
	select {
	case <-stream.closed:
	case <-time.After(time.Second):
		t.Fatal("live channel stream remained open after conversation close")
	}
	manager.lock.Lock()
	remaining := len(manager.channels)
	manager.lock.Unlock()
	if remaining != 0 {
		t.Fatalf("live channel count after conversation close = %d, want zero", remaining)
	}
}

func TestDatagramChannelPeerFINClosesAndDeregistersChannel(t *testing.T) {
	manager := newChannelsManager()
	closeListener := &notifyingChannelCloseListener{delegate: manager, closed: make(chan struct{})}
	pipeReader, pipeWriter := io.Pipe()
	send := newPendingDatagramTestStream()
	channel := NewChannel(
		1, ConversationID{}, 53, "cmxsafe-direct-udp-v1", 4096,
		&pendingDatagramPipeReader{PipeReader: pipeReader}, send, nil, closeListener,
		false, true, true, 1, nil,
	)
	manager.addChannel(channel)
	channel.startDatagramCloseMonitor()
	if err := pipeWriter.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-send.closed:
	case <-time.After(time.Second):
		t.Fatal("datagram channel remained open after peer FIN")
	}
	select {
	case <-closeListener.closed:
	case <-time.After(time.Second):
		t.Fatal("datagram channel close listener did not complete after peer FIN")
	}
	manager.lock.Lock()
	_, retained := manager.channels[channel.ChannelID()]
	manager.lock.Unlock()
	if retained {
		t.Fatal("peer-closed datagram channel remained registered")
	}
}

func TestDatagramChannelLocalCloseCancelsOpenPeerRead(t *testing.T) {
	manager := newChannelsManager()
	reader := newBlockingDatagramTestReader()
	send := newPendingDatagramTestStream()
	channel := NewChannel(
		1, ConversationID{}, 59, "cmxsafe-direct-udp-v1", 4096,
		reader, send, nil, manager, false, true, true, 1, nil,
	)
	manager.addChannel(channel)
	channel.startDatagramCloseMonitor()
	select {
	case <-reader.readStarted:
	case <-time.After(time.Second):
		t.Fatal("datagram FIN monitor did not start")
	}

	channel.Close()
	select {
	case <-reader.canceled:
	case <-time.After(time.Second):
		t.Fatal("local datagram close did not cancel the peer read half")
	}
	manager.lock.Lock()
	_, retained := manager.channels[channel.ChannelID()]
	manager.lock.Unlock()
	if retained {
		t.Fatal("locally closed datagram channel remained registered")
	}
}
