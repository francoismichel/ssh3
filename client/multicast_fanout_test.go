//go:build linux

package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

func createDummyMulticastInterface(t *testing.T) (*net.Interface, net.IP) {
	t.Helper()
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 is unavailable")
	}
	name := fmt.Sprintf("cmxmt%05d", os.Getpid()%100000)
	_ = exec.Command("ip", "link", "del", name).Run()
	if output, err := exec.Command("ip", "link", "add", name, "type", "dummy").CombinedOutput(); err != nil {
		t.Skipf("CAP_NET_ADMIN is required for multicast kernel regression: %v: %s", err, output)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", name).Run() })
	for _, args := range [][]string{
		{"link", "set", "dev", name, "multicast", "on"},
		{"link", "set", "dev", name, "up"},
		{"-6", "addr", "add", "fd00:ca5e:42::1/64", "dev", name, "nodad"},
	} {
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, output)
		}
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return ifi, net.ParseIP("fd00:ca5e:42::1")
}

func TestMulticastRequiresPinnedUsableInterfaceAndAssignedScope(t *testing.T) {
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:fd00:ca5e:42::8000:1"), Port: 24101}
	if _, err := ListenUDPWithAutoMulticast(group, ""); err == nil {
		t.Fatal("multicast listener accepted an omitted interface")
	}
	if _, err := ListenUDPWithAutoMulticast(group, "lo"); err == nil {
		t.Fatal("multicast listener accepted loopback")
	}
	for _, address := range []string{"ff01::1", "ff02::1", "ff36::1", "ff3f::1"} {
		if err := validateClientMulticastGroup(&net.UDPAddr{IP: net.ParseIP(address), Port: 24101}); err == nil {
			t.Fatalf("invalid multicast scope accepted: %s", address)
		}
	}
	for _, address := range []string{
		"ff33:40:fd00:ca5e:42::8000:1",
		"ff34:40:fd00:ca5e:42::8000:1",
		"ff35:40:fd00:ca5e:42::8000:1",
		"ff38:40:fd00:ca5e:42::8000:1",
		"ff3e:40:fd00:ca5e:42::8000:1",
	} {
		if err := validateClientMulticastGroup(&net.UDPAddr{IP: net.ParseIP(address), Port: 24101}); err != nil {
			t.Fatalf("assigned multicast scope rejected: %s: %v", address, err)
		}
	}
}

func TestListenUDPWithAutoMulticastKeepsUnicastCompatible(t *testing.T) {
	conn, err := ListenUDPWithAutoMulticast(&net.UDPAddr{IP: net.IPv6loopback}, "")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestListenUDPWithAutoMulticastKernelFanoutExcludesUnicast(t *testing.T) {
	ifi, sourceIP := createDummyMulticastInterface(t)
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:fd00:ca5e:42::8000:4242"), Port: 30000 + os.Getpid()%20000}
	first, err := ListenUDPWithAutoMulticast(group, ifi.Name)
	if err != nil {
		t.Fatalf("open first multicast listener: %v", err)
	}
	defer first.Close()
	local := first.LocalAddr().(*net.UDPAddr)
	if !local.IP.Equal(group.IP) || local.Port != group.Port {
		t.Fatalf("listener bound %v, want exact group %v", local, group)
	}
	group.Port = local.Port

	second, err := ListenUDPWithAutoMulticast(group, ifi.Name)
	if err != nil {
		t.Fatalf("open second listener on %s: %v", group, err)
	}
	defer second.Close()
	wrongGroup := &net.UDPAddr{IP: net.ParseIP("ff35:40:fd00:ca5e:42::8000:4243"), Port: group.Port}
	unrelated, err := ListenUDPWithAutoMulticast(wrongGroup, ifi.Name)
	if err != nil {
		t.Fatalf("open unrelated group listener: %v", err)
	}
	defer unrelated.Close()

	sender, err := net.ListenUDP("udp6", &net.UDPAddr{IP: sourceIP})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	packet := ipv6.NewPacketConn(sender)
	if err := packet.SetMulticastInterface(ifi); err != nil {
		t.Fatal(err)
	}
	if err := packet.SetMulticastLoopback(true); err != nil {
		t.Fatal(err)
	}
	payload := []byte("cmxsafe-kernel-fanout")
	if _, err := packet.WriteTo(payload, nil, group); err != nil {
		t.Fatalf("send multicast: %v", err)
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
	if err := unrelated.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := unrelated.ReadFromUDP(make([]byte, 64)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("different group received datagram: %v", err)
	}

	unicast, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: sourceIP, Port: group.Port})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unicast.Write([]byte("unicast-injection")); err != nil {
		unicast.Close()
		t.Fatal(err)
	}
	unicast.Close()
	if err := first.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := first.ReadFromUDP(make([]byte, 64)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("exact group listener accepted unicast on the same port: %v", err)
	}
}

func TestDialMirrorUDPSocketPinsIPv6MulticastInterface(t *testing.T) {
	ifi, sourceIP := createDummyMulticastInterface(t)
	peer := &net.UDPAddr{IP: sourceIP, Port: 24102}
	target := &net.UDPAddr{IP: net.ParseIP("ff35:40:fd00:ca5e:42::8000:4244"), Port: 24103}
	conn, err := dialMirrorUDPSocket(context.Background(), peer, target, ifi.Name)
	if err != nil {
		t.Fatalf("dial mirror multicast socket: %v", err)
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr)
	if !local.IP.Equal(peer.IP) || local.Port != peer.Port {
		t.Fatalf("mirror source = %v, want %v", local, peer)
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var gotInterface, gotLoop int
	if err := raw.Control(func(fd uintptr) {
		gotInterface, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF)
		if err == nil {
			gotLoop, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_LOOP)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if gotInterface != ifi.Index || gotLoop != 1 {
		t.Fatalf("multicast socket interface/loop = %d/%d, want %d/1", gotInterface, gotLoop, ifi.Index)
	}
}

func TestLegacyUDPAPIsFailClosedForMulticastWithoutInterface(t *testing.T) {
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:fd00:ca5e:42::8000:1"), Port: 24101}
	client := &Client{}
	if _, err := client.ForwardUDP(context.Background(), group, group); err == nil {
		t.Fatal("legacy ForwardUDP accepted multicast without an interface")
	}
	if _, err := client.ReverseUDP(context.Background(), group, group); err == nil {
		t.Fatal("legacy ReverseUDP accepted multicast target without an interface")
	}
}
