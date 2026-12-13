package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type blockingUDPForwardConn struct {
	readStarted chan struct{}
	closed      chan struct{}
	closeOnce   sync.Once
	closeCalls  atomic.Int32
}

func newBlockingUDPForwardConn() *blockingUDPForwardConn {
	return &blockingUDPForwardConn{readStarted: make(chan struct{}), closed: make(chan struct{})}
}

func (conn *blockingUDPForwardConn) ReadFromUDP([]byte) (int, *net.UDPAddr, error) {
	select {
	case <-conn.readStarted:
	default:
		close(conn.readStarted)
	}
	<-conn.closed
	return 0, nil, net.ErrClosed
}

func (*blockingUDPForwardConn) WriteToUDP([]byte, *net.UDPAddr) (int, error) {
	return 0, errors.New("unexpected write")
}

func (conn *blockingUDPForwardConn) Close() error {
	conn.closeCalls.Add(1)
	conn.closeOnce.Do(func() { close(conn.closed) })
	return nil
}

type testUDPForwardChannel struct {
	closed     chan struct{}
	closeOnce  sync.Once
	closeCalls atomic.Int32
	sent       chan struct{}
	sendOnce   sync.Once
}

func newTestUDPForwardChannel() *testUDPForwardChannel {
	return &testUDPForwardChannel{closed: make(chan struct{}), sent: make(chan struct{})}
}

func (channel *testUDPForwardChannel) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-channel.closed:
		return nil, net.ErrClosed
	}
}

func (channel *testUDPForwardChannel) SendDatagram([]byte) error {
	channel.sendOnce.Do(func() { close(channel.sent) })
	return nil
}

func (channel *testUDPForwardChannel) Close() {
	channel.closeCalls.Add(1)
	channel.closeOnce.Do(func() { close(channel.closed) })
}

func TestServeUDPForwardListenerClosesOnContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := newBlockingUDPForwardConn()
	done := make(chan struct{})
	go func() {
		serveUDPForwardListener(ctx, conn, &net.UDPAddr{IP: net.ParseIP("ff35::1"), Port: 24101}, func(*net.UDPAddr, *net.UDPAddr) (udpForwardDatagramChannel, error) {
			return nil, errors.New("opener must not run")
		})
		close(done)
	}()
	select {
	case <-conn.readStarted:
	case <-time.After(time.Second):
		t.Fatal("UDP forwarding listener did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP forwarding listener remained blocked after cancellation")
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("listener Close called %d times, want once", got)
	}
}

func TestForwardingContextClosesListenerOnConversationCancellation(t *testing.T) {
	conversationCtx, closeConversation := context.WithCancel(context.Background())
	runCtx, stop := forwardingContext(context.Background(), conversationCtx)
	defer stop()
	conn := newBlockingUDPForwardConn()
	done := make(chan struct{})
	go func() {
		serveUDPForwardListener(runCtx, conn, &net.UDPAddr{IP: net.ParseIP("ff35::1"), Port: 24101}, func(*net.UDPAddr, *net.UDPAddr) (udpForwardDatagramChannel, error) {
			return nil, errors.New("opener must not run")
		})
		close(done)
	}()
	select {
	case <-conn.readStarted:
	case <-time.After(time.Second):
		t.Fatal("UDP forwarding listener did not start")
	}
	closeConversation()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP forwarding listener survived conversation cancellation")
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("listener Close called %d times, want once", got)
	}
}

func TestUDPForwardingSetEnforcesSourceLimitAndClosesChannels(t *testing.T) {
	set := newUDPForwardingSet(maxUDPForwardSources)
	channels := make([]*testUDPForwardChannel, maxUDPForwardSources)
	for index := range channels {
		channels[index] = newTestUDPForwardChannel()
		if _, err := set.add(fmt.Sprintf("[2001:db8::1]:%d", index+1), channels[index]); err != nil {
			t.Fatalf("add source %d: %v", index, err)
		}
	}
	extra := newTestUDPForwardChannel()
	if _, err := set.add("[2001:db8::2]:65535", extra); !errors.Is(err, errUDPForwardSourceLimit) {
		t.Fatalf("extra source error = %v, want %v", err, errUDPForwardSourceLimit)
	}
	set.closeAll()
	set.closeAll()
	for index, channel := range channels {
		if got := channel.closeCalls.Load(); got != 1 {
			t.Fatalf("channel %d Close called %d times, want once", index, got)
		}
	}
	if got := extra.closeCalls.Load(); got != 0 {
		t.Fatalf("rejected channel Close called %d times", got)
	}
}

func TestUDPForwardingSetExpiresIdleSourceAndRecoversCapacity(t *testing.T) {
	set := newUDPForwardingSetWithIdleTimeout(1, time.Minute)
	channel := newTestUDPForwardChannel()
	if _, err := set.add("[2001:db8::1]:10001", channel); err != nil {
		t.Fatal(err)
	}
	if err := set.hasCapacity(); !errors.Is(err, errUDPForwardSourceLimit) {
		t.Fatalf("capacity before expiry = %v, want %v", err, errUDPForwardSourceLimit)
	}
	set.expireIdle(time.Now().Add(2 * time.Minute))
	if err := set.hasCapacity(); err != nil {
		t.Fatalf("capacity after expiry: %v", err)
	}
	if got := channel.closeCalls.Load(); got != 1 {
		t.Fatalf("expired channel Close called %d times, want once", got)
	}
	if _, ok := set.get("[2001:db8::1]:10001"); ok {
		t.Fatal("expired source remained registered")
	}
}

type oneDatagramUDPForwardConn struct {
	closed     chan struct{}
	closeOnce  sync.Once
	closeCalls atomic.Int32
	delivered  atomic.Bool
}

func newOneDatagramUDPForwardConn() *oneDatagramUDPForwardConn {
	return &oneDatagramUDPForwardConn{closed: make(chan struct{})}
}

func (conn *oneDatagramUDPForwardConn) ReadFromUDP(buf []byte) (int, *net.UDPAddr, error) {
	if conn.delivered.CompareAndSwap(false, true) {
		copy(buf, []byte("multicast"))
		return len("multicast"), &net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: 24102}, nil
	}
	<-conn.closed
	return 0, nil, net.ErrClosed
}

func (*oneDatagramUDPForwardConn) WriteToUDP([]byte, *net.UDPAddr) (int, error) {
	return 0, errors.New("unexpected write")
}

func (conn *oneDatagramUDPForwardConn) Close() error {
	conn.closeCalls.Add(1)
	conn.closeOnce.Do(func() { close(conn.closed) })
	return nil
}

func TestServeUDPForwardListenerStopsChannelsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := newOneDatagramUDPForwardConn()
	channel := newTestUDPForwardChannel()
	done := make(chan struct{})
	go func() {
		serveUDPForwardListener(ctx, conn, &net.UDPAddr{IP: net.ParseIP("ff35::1"), Port: 24101}, func(*net.UDPAddr, *net.UDPAddr) (udpForwardDatagramChannel, error) {
			return channel, nil
		})
		close(done)
	}()
	select {
	case <-channel.sent:
	case <-time.After(time.Second):
		t.Fatal("datagram was not forwarded")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP forwarding goroutines remained alive after cancellation")
	}
	if got := channel.closeCalls.Load(); got != 1 {
		t.Fatalf("channel Close called %d times, want once", got)
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("socket Close called %d times, want once", got)
	}
}
