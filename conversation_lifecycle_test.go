package ssh3

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/francoismichel/ssh3/util"
	"github.com/quic-go/quic-go"
)

func waitConversationCanceled(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("conversation context was not canceled")
	}
}

func TestMonitorConversationControlStreamCancelsOnPeerFIN(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	reader, writer := io.Pipe()
	done := make(chan struct{})
	go func() {
		monitorConversationControlStream(ctx, cancel, reader)
		close(done)
	}()

	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	waitConversationCanceled(t, ctx)
	if cause := context.Cause(ctx); !errors.Is(cause, context.Canceled) {
		t.Fatalf("conversation cancellation cause = %v, want context.Canceled", cause)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("control-stream monitor did not exit")
	}
}

func TestMonitorConversationControlStreamRejectsPayload(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan struct{})
	go func() {
		monitorConversationControlStream(ctx, cancel, &singleByteReader{})
		close(done)
	}()

	waitConversationCanceled(t, ctx)
	if cause := context.Cause(ctx); !errors.Is(cause, errUnexpectedConversationControlData) {
		t.Fatalf("conversation cancellation cause = %v, want protocol error", cause)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("control-stream monitor did not exit")
	}
}

func TestMonitorConversationControlStreamStopsOnLocalCancellation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	reader, writer := io.Pipe()
	done := make(chan struct{})
	go func() {
		monitorConversationControlStream(ctx, cancel, reader)
		close(done)
	}()

	cancel(nil)
	_ = writer.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("control-stream monitor did not stop after local cancellation")
	}
}

type singleByteReader struct{}

func (*singleByteReader) Read(buffer []byte) (int, error) {
	buffer[0] = 1
	return 1, nil
}

type scriptedConversationStream struct {
	id        quic.StreamID
	datagrams [][]byte
	index     int
}

func (*scriptedConversationStream) Read([]byte) (int, error)       { return 0, io.EOF }
func (*scriptedConversationStream) Write(p []byte) (int, error)    { return len(p), nil }
func (*scriptedConversationStream) Close() error                   { return nil }
func (stream *scriptedConversationStream) StreamID() quic.StreamID { return stream.id }
func (*scriptedConversationStream) SendDatagram([]byte) error      { return nil }
func (stream *scriptedConversationStream) ReceiveDatagram(context.Context) ([]byte, error) {
	if stream.index >= len(stream.datagrams) {
		return nil, context.Canceled
	}
	datagram := stream.datagrams[stream.index]
	stream.index++
	return datagram, nil
}

func TestConversationDatagramReceiverContinuesAfterChannelOpeningRace(t *testing.T) {
	const streamID quic.StreamID = 12
	makeDatagram := func(channelID uint64, payload byte) []byte {
		datagram := util.AppendVarInt(nil, uint64(streamID))
		datagram = util.AppendVarInt(datagram, channelID)
		return append(datagram, payload)
	}
	stream := &scriptedConversationStream{
		id: streamID,
		datagrams: [][]byte{
			makeDatagram(4, 0x41),
			makeDatagram(8, 0x42),
		},
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	conversation := &Conversation{
		controlStream:   stream,
		channelsManager: newChannelsManager(),
		context:         ctx,
		cancelContext:   cancel,
	}

	conversation.receiveDatagrams()
	if stream.index != 2 {
		t.Fatalf("received %d scripted datagrams, want both", stream.index)
	}
	conversation.channelsManager.lock.Lock()
	defer conversation.channelsManager.lock.Unlock()
	if len(conversation.channelsManager.danglingDgramQueues) != 2 {
		t.Fatalf("queued %d channel-opening datagrams, want 2", len(conversation.channelsManager.danglingDgramQueues))
	}
}
