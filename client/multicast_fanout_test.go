//go:build linux

package client

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

func TestListenUDPWithAutoMulticastKernelFanout(t *testing.T) {
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("loopback interface unavailable: %v", err)
	}
	group := &net.UDPAddr{IP: net.ParseIP("239.255.42.99")}
	first, err := ListenUDPWithAutoMulticast(group, loopback.Name)
	if err != nil {
		t.Skipf("local multicast unavailable: %v", err)
	}
	defer first.Close()
	group.Port = first.LocalAddr().(*net.UDPAddr).Port

	second, err := ListenUDPWithAutoMulticast(group, loopback.Name)
	if err != nil {
		t.Fatalf("open second listener on %s: %v", group, err)
	}
	defer second.Close()

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	packet := ipv4.NewPacketConn(sender)
	if err := packet.SetMulticastInterface(loopback); err != nil {
		t.Skipf("cannot select loopback for multicast: %v", err)
	}
	if err := packet.SetMulticastLoopback(true); err != nil {
		t.Skipf("cannot enable multicast loopback: %v", err)
	}

	payload := []byte("cmxsafe-kernel-fanout")
	if _, err := packet.WriteTo(payload, nil, group); err != nil {
		t.Skipf("local multicast send unavailable: %v", err)
	}
	for index, listener := range []*net.UDPConn{first, second} {
		if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, len(payload)+1)
		n, _, err := listener.ReadFromUDP(buffer)
		if err != nil {
			t.Fatalf("listener %d did not receive kernel fanout: %v", index+1, err)
		}
		if !bytes.Equal(buffer[:n], payload) {
			t.Fatalf("listener %d received %q, want %q", index+1, buffer[:n], payload)
		}
	}
}
