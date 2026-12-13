// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHelperV2CarriesObservedSourcePort(t *testing.T) {
	request, _, _, err := buildHelperRequest(1007, "tcp6", 49152, &net.UDPAddr{IP: net.ParseIP("2001:db8::20"), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(request[4:6]); got != 2 {
		t.Fatalf("version=%d", got)
	}
	if got := binary.BigEndian.Uint16(request[22:24]); got != 49152 {
		t.Fatalf("source port=%d", got)
	}
}

func TestHelperV2RejectsPrivilegedSourcePort(t *testing.T) {
	if _, _, _, err := buildHelperRequest(1007, "udp6", 53, &net.UDPAddr{IP: net.ParseIP("2001:db8::20"), Port: 443}); err == nil {
		t.Fatal("privileged source port accepted")
	}
}

func TestHelperV2EncodesUDPMulticastConnect(t *testing.T) {
	group := net.ParseIP("ff3e:40:2001:db8::1234")
	request, _, socketType, err := buildHelperRequest(1007, "udp6", 49152, &net.UDPAddr{IP: group, Port: 10201})
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(request[6:8]); got != helperOpConnectUDPMulticast {
		t.Fatalf("operation=%d, want %d", got, helperOpConnectUDPMulticast)
	}
	if socketType != unix.SOCK_DGRAM {
		t.Fatalf("socket type=%d, want SOCK_DGRAM", socketType)
	}
	if got := binary.BigEndian.Uint32(request[16:20]); got != 1007 {
		t.Fatalf("uid=%d", got)
	}
	if got := binary.BigEndian.Uint16(request[20:22]); got != 10201 {
		t.Fatalf("destination port=%d", got)
	}
	if got := binary.BigEndian.Uint16(request[22:24]); got != 49152 {
		t.Fatalf("source port=%d", got)
	}
	if got := net.IP(request[24:40]); !got.Equal(group) {
		t.Fatalf("group=%s, want %s", got, group)
	}
}

func TestHelperV2MulticastConnectRejectsUnsafeDestinations(t *testing.T) {
	tests := []struct {
		name    string
		network string
		addr    *net.UDPAddr
	}{
		{name: "tcp", network: "tcp6", addr: &net.UDPAddr{IP: net.ParseIP("ff3e::1"), Port: 10201}},
		{name: "ipv4", network: "udp6", addr: &net.UDPAddr{IP: net.ParseIP("239.1.2.3"), Port: 10201}},
		{name: "unspecified", network: "udp6", addr: &net.UDPAddr{IP: net.IPv6unspecified, Port: 10201}},
		{name: "loopback", network: "udp6", addr: &net.UDPAddr{IP: net.IPv6loopback, Port: 10201}},
		{name: "link-local-unicast", network: "udp6", addr: &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 10201}},
		{name: "interface-local-multicast", network: "udp6", addr: &net.UDPAddr{IP: net.ParseIP("ff01::1"), Port: 10201}},
		{name: "link-local-multicast", network: "udp6", addr: &net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: 10201}},
		{name: "scoped", network: "udp6", addr: &net.UDPAddr{IP: net.ParseIP("ff3e::1"), Port: 10201, Zone: "eth0"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, _, _, err := buildHelperRequest(1007, test.network, 49152, test.addr); err == nil {
				t.Fatalf("accepted unsafe destination %s", test.addr)
			}
		})
	}
}

func TestHelperV2EncodesUDPMulticastJoin(t *testing.T) {
	group := net.ParseIP("ff3e:40:2001:db8::5678")
	request, _, socketType, err := buildHelperMulticastJoinRequest(1008, &net.UDPAddr{IP: group, Port: 10202})
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(request[4:6]); got != helperVersion {
		t.Fatalf("version=%d", got)
	}
	if got := binary.BigEndian.Uint16(request[6:8]); got != helperOpJoinUDPMulticast {
		t.Fatalf("operation=%d, want %d", got, helperOpJoinUDPMulticast)
	}
	if socketType != unix.SOCK_DGRAM {
		t.Fatalf("socket type=%d, want SOCK_DGRAM", socketType)
	}
	if got := binary.BigEndian.Uint32(request[16:20]); got != 1008 {
		t.Fatalf("uid=%d", got)
	}
	if got := binary.BigEndian.Uint16(request[20:22]); got != 10202 {
		t.Fatalf("group port=%d", got)
	}
	if got := binary.BigEndian.Uint16(request[22:24]); got != 0 {
		t.Fatalf("reserved source port=%d", got)
	}
	if got := net.IP(request[24:40]); !got.Equal(group) {
		t.Fatalf("group=%s, want %s", got, group)
	}
}

func TestHelperV2MulticastJoinRejectsUnsafeGroups(t *testing.T) {
	tests := []struct {
		name string
		addr *net.UDPAddr
	}{
		{name: "unicast", addr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 10202}},
		{name: "ipv4", addr: &net.UDPAddr{IP: net.ParseIP("239.1.2.3"), Port: 10202}},
		{name: "interface-local", addr: &net.UDPAddr{IP: net.ParseIP("ff01::1"), Port: 10202}},
		{name: "link-local", addr: &net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: 10202}},
		{name: "scoped", addr: &net.UDPAddr{IP: net.ParseIP("ff3e::1"), Port: 10202, Zone: "eth0"}},
		{name: "privileged-port", addr: &net.UDPAddr{IP: net.ParseIP("ff3e::1"), Port: 53}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, _, _, err := buildHelperMulticastJoinRequest(1008, test.addr); err == nil {
				t.Fatalf("accepted unsafe group %s", test.addr)
			}
		})
	}
}
