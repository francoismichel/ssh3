package cmd

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ssh3 "github.com/francoismichel/ssh3"
	ssh3Messages "github.com/francoismichel/ssh3/message"
)

type testReverseSetupChannel struct {
	payload    []byte
	closeCalls int
}

func (channel *testReverseSetupChannel) WriteData(payload []byte, dataType ssh3Messages.SSHDataType) (int, error) {
	if dataType != ssh3Messages.SSH_EXTENDED_DATA_NONE {
		return 0, errors.New("unexpected setup ack data type")
	}
	channel.payload = append([]byte(nil), payload...)
	return len(payload), nil
}

func (channel *testReverseSetupChannel) Close() {
	channel.closeCalls++
}

func TestAcknowledgeReverseSetupClosesRequestChannel(t *testing.T) {
	channel := &testReverseSetupChannel{}
	if err := acknowledgeReverseSetup(channel); err != nil {
		t.Fatal(err)
	}
	if len(channel.payload) != 1 || channel.payload[0] != ssh3.ReverseSetupAckOK {
		t.Fatalf("setup acknowledgement = %v, want OK", channel.payload)
	}
	if channel.closeCalls != 1 {
		t.Fatalf("request channel Close called %d times, want once", channel.closeCalls)
	}
}

type blockingReverseTCPListener struct {
	acceptStarted chan struct{}
	closed        chan struct{}
	closeOnce     sync.Once
	closeCalls    atomic.Int32
}

func newBlockingReverseTCPListener() *blockingReverseTCPListener {
	return &blockingReverseTCPListener{
		acceptStarted: make(chan struct{}),
		closed:        make(chan struct{}),
	}
}

func (l *blockingReverseTCPListener) AcceptTCP() (*net.TCPConn, error) {
	select {
	case <-l.acceptStarted:
	default:
		close(l.acceptStarted)
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *blockingReverseTCPListener) Close() error {
	l.closeCalls.Add(1)
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func TestServeTCPReverseListenerClosesOnContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	listener := newBlockingReverseTCPListener()
	var handlerCalled atomic.Bool
	done := make(chan struct{})
	go func() {
		serveTCPReverseListener(ctx, &net.TCPAddr{IP: net.IPv6loopback, Port: 9000}, listener, func(*net.TCPConn) error {
			handlerCalled.Store(true)
			return nil
		})
		close(done)
	}()

	select {
	case <-listener.acceptStarted:
	case <-time.After(time.Second):
		t.Fatal("listener did not start accepting")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("listener remained blocked after context cancellation")
	}
	if got := listener.closeCalls.Load(); got != 1 {
		t.Fatalf("listener Close called %d times, want exactly once", got)
	}
	if handlerCalled.Load() {
		t.Fatal("connection handler unexpectedly ran")
	}
}

func TestServeTCPReverseListenerReleasesBoundPortOnContextCancellation(t *testing.T) {
	listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		serveTCPReverseListener(ctx, addr, listener, func(conn *net.TCPConn) error {
			conn.Close()
			return nil
		})
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("real TCP listener remained blocked after context cancellation")
	}

	rebound, err := net.ListenTCP("tcp6", addr)
	if err != nil {
		t.Fatalf("reverse listener did not release %s after cancellation: %v", addr, err)
	}
	rebound.Close()
}

func TestServeTCPReverseListenerClosesOnceOnAcceptFailure(t *testing.T) {
	listener := &failingReverseTCPListener{}
	serveTCPReverseListener(context.Background(), &net.TCPAddr{IP: net.IPv6loopback, Port: 9000}, listener, func(*net.TCPConn) error {
		t.Fatal("connection handler must not run")
		return nil
	})
	if got := listener.closeCalls.Load(); got != 1 {
		t.Fatalf("listener Close called %d times, want exactly once", got)
	}
}

type failingReverseTCPListener struct {
	closeCalls atomic.Int32
}

func (*failingReverseTCPListener) AcceptTCP() (*net.TCPConn, error) {
	return nil, errors.New("accept failed")
}

func (l *failingReverseTCPListener) Close() error {
	l.closeCalls.Add(1)
	return nil
}

type blockingReverseUDPConn struct {
	readStarted chan struct{}
	closed      chan struct{}
	closeOnce   sync.Once
	closeCalls  atomic.Int32
}

func newBlockingReverseUDPConn() *blockingReverseUDPConn {
	return &blockingReverseUDPConn{
		readStarted: make(chan struct{}),
		closed:      make(chan struct{}),
	}
}

func (conn *blockingReverseUDPConn) ReadFromUDP([]byte) (int, *net.UDPAddr, error) {
	select {
	case <-conn.readStarted:
	default:
		close(conn.readStarted)
	}
	<-conn.closed
	return 0, nil, net.ErrClosed
}

func (*blockingReverseUDPConn) WriteToUDP([]byte, *net.UDPAddr) (int, error) {
	return 0, errors.New("unexpected write")
}

func (conn *blockingReverseUDPConn) Close() error {
	conn.closeCalls.Add(1)
	conn.closeOnce.Do(func() { close(conn.closed) })
	return nil
}

func TestServeUDPReverseListenerClosesOnContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := newBlockingReverseUDPConn()
	done := make(chan struct{})
	go func() {
		serveUDPReverseListener(ctx, &net.UDPAddr{IP: net.IPv6loopback, Port: 9001}, conn, func(*net.UDPAddr) (reverseUDPDatagramChannel, error) {
			return nil, errors.New("channel opener must not run")
		})
		close(done)
	}()

	select {
	case <-conn.readStarted:
	case <-time.After(time.Second):
		t.Fatal("listener did not start reading")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP listener remained blocked after context cancellation")
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("UDP listener Close called %d times, want exactly once", got)
	}
}

func TestServeUDPReverseListenerReleasesBoundPortOnContextCancellation(t *testing.T) {
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	addr := listener.LocalAddr().(*net.UDPAddr)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		serveUDPReverseListener(ctx, addr, listener, func(*net.UDPAddr) (reverseUDPDatagramChannel, error) {
			return nil, errors.New("channel opener must not run")
		})
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("real UDP listener remained blocked after context cancellation")
	}
	rebound, err := net.ListenUDP("udp6", addr)
	if err != nil {
		t.Fatalf("reverse UDP listener did not release %s after cancellation: %v", addr, err)
	}
	rebound.Close()
}

type testReverseUDPChannel struct {
	closeCalls atomic.Int32
	closed     chan struct{}
	closeOnce  sync.Once
	sent       chan struct{}
	sendOnce   sync.Once
}

func newTestReverseUDPChannel() *testReverseUDPChannel {
	return &testReverseUDPChannel{
		closed: make(chan struct{}),
		sent:   make(chan struct{}),
	}
}

func (channel *testReverseUDPChannel) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-channel.closed:
		return nil, net.ErrClosed
	}
}

func (channel *testReverseUDPChannel) SendDatagram([]byte) error {
	channel.sendOnce.Do(func() { close(channel.sent) })
	return nil
}

func (channel *testReverseUDPChannel) Close() {
	channel.closeCalls.Add(1)
	channel.closeOnce.Do(func() { close(channel.closed) })
}

func TestReverseUDPForwardingSetEnforcesSourceLimitAndClosesChannels(t *testing.T) {
	set := newReverseUDPForwardingSet(2)
	first := newTestReverseUDPChannel()
	second := newTestReverseUDPChannel()
	third := newTestReverseUDPChannel()
	if _, err := set.add("[2001:db8::1]:10001", first); err != nil {
		t.Fatal(err)
	}
	if _, err := set.add("[2001:db8::2]:10002", second); err != nil {
		t.Fatal(err)
	}
	if _, err := set.add("[2001:db8::3]:10003", third); !errors.Is(err, errUDPReverseSourceLimit) {
		t.Fatalf("third source error = %v, want %v", err, errUDPReverseSourceLimit)
	}
	if got := third.closeCalls.Load(); got != 0 {
		t.Fatalf("rejected channel was unexpectedly owned/closed %d times", got)
	}

	set.closeAll()
	set.closeAll()
	if got := first.closeCalls.Load(); got != 1 {
		t.Fatalf("first channel Close called %d times, want once", got)
	}
	if got := second.closeCalls.Load(); got != 1 {
		t.Fatalf("second channel Close called %d times, want once", got)
	}
	if err := set.hasCapacity(); !errors.Is(err, errUDPReverseForwardingsClosed) {
		t.Fatalf("closed set capacity error = %v", err)
	}
}

func TestReverseUDPForwardingSetExpiresIdleSourceAndRecoversCapacity(t *testing.T) {
	set := newReverseUDPForwardingSetWithIdleTimeout(1, time.Minute)
	channel := newTestReverseUDPChannel()
	if _, err := set.add("[2001:db8::1]:10001", channel); err != nil {
		t.Fatal(err)
	}
	if err := set.hasCapacity(); !errors.Is(err, errUDPReverseSourceLimit) {
		t.Fatalf("capacity before expiry = %v, want %v", err, errUDPReverseSourceLimit)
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

func TestMulticastReverseListenerRegistryDeduplicatesAndLimitsPerConversation(t *testing.T) {
	registry := newMulticastReverseListenerRegistry(2)
	first := &net.UDPAddr{IP: net.ParseIP("ff35::1"), Port: 10201}
	second := &net.UDPAddr{IP: net.ParseIP("ff35::2"), Port: 10201}
	third := &net.UDPAddr{IP: net.ParseIP("ff35::3"), Port: 10201}
	firstKey, err := registry.reserve(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.reserve(first); !errors.Is(err, errMulticastReverseListenerDuplicate) {
		t.Fatalf("duplicate reservation error = %v, want %v", err, errMulticastReverseListenerDuplicate)
	}
	if _, err := registry.reserve(second); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.reserve(third); !errors.Is(err, errMulticastReverseListenerLimit) {
		t.Fatalf("over-limit reservation error = %v, want %v", err, errMulticastReverseListenerLimit)
	}
	registry.release(firstKey)
	if _, err := registry.reserve(third); err != nil {
		t.Fatalf("reservation after release: %v", err)
	}
}

type oneDatagramReverseUDPConn struct {
	reads      atomic.Int32
	closed     chan struct{}
	closeOnce  sync.Once
	closeCalls atomic.Int32
}

func newOneDatagramReverseUDPConn() *oneDatagramReverseUDPConn {
	return &oneDatagramReverseUDPConn{closed: make(chan struct{})}
}

func (conn *oneDatagramReverseUDPConn) ReadFromUDP(buf []byte) (int, *net.UDPAddr, error) {
	if conn.reads.Add(1) == 1 {
		payload := []byte("multicast")
		copy(buf, payload)
		return len(payload), &net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: 49152}, nil
	}
	<-conn.closed
	return 0, nil, net.ErrClosed
}

func (*oneDatagramReverseUDPConn) WriteToUDP([]byte, *net.UDPAddr) (int, error) {
	return 0, errors.New("unexpected reverse write")
}

func (conn *oneDatagramReverseUDPConn) Close() error {
	conn.closeCalls.Add(1)
	conn.closeOnce.Do(func() { close(conn.closed) })
	return nil
}

func TestServeUDPReverseListenerStopsPeerGoroutinesAndChannels(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := newOneDatagramReverseUDPConn()
	channel := newTestReverseUDPChannel()
	done := make(chan struct{})
	go func() {
		serveUDPReverseListener(ctx, &net.UDPAddr{IP: net.ParseIP("ff35::1"), Port: 10202}, conn, func(*net.UDPAddr) (reverseUDPDatagramChannel, error) {
			return channel, nil
		})
		close(done)
	}()

	select {
	case <-channel.sent:
	case <-time.After(time.Second):
		t.Fatal("listener did not relay the source datagram")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("listener did not wait for its peer goroutine to stop")
	}
	if got := channel.closeCalls.Load(); got != 1 {
		t.Fatalf("peer channel Close called %d times, want once", got)
	}
	if got := conn.closeCalls.Load(); got != 1 {
		t.Fatalf("UDP connection Close called %d times, want once", got)
	}
}
