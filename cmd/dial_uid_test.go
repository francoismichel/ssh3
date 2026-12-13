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

func TestHelperMulticastIPv6AcceptsOnlyAssignedNonLocalScopes(t *testing.T) {
	for _, scope := range []byte{3, 4, 5, 8, 14} {
		group := net.IP{0xff, 0x30 | scope, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 1}
		if _, err := validateHelperMulticastIPv6(group); err != nil {
			t.Errorf("assigned scope %d rejected: %v", scope, err)
		}
	}
	for _, scope := range []byte{0, 1, 2, 6, 7, 9, 10, 11, 12, 13, 15} {
		group := net.IP{0xff, 0x30 | scope, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 1}
		if _, err := validateHelperMulticastIPv6(group); err == nil {
			t.Errorf("reserved/local scope %d accepted", scope)
		}
	}
}

func TestHelperV2AcceptsRFC3306SiteLocalGroupWithRFC3307DynamicID(t *testing.T) {
	// ff35:0040:<64-bit unicast prefix>:<32-bit group ID>
	//
	// 0x3 is the RFC 3306 unicast-prefix-based flag, scope 5 is site-local,
	// the prefix length is 64 and RFC 3307 allocates dynamic IDs from the
	// half of the 32-bit space whose high-order bit is one.
	group := net.ParseIP("ff35:0040:fd00:0200:0000:0001:8000:0001")
	if group == nil {
		t.Fatal("could not parse RFC 3306 test group")
	}
	request, _, _, err := buildHelperMulticastJoinRequest(1008, &net.UDPAddr{IP: group, Port: 10202})
	if err != nil {
		t.Fatal(err)
	}
	encoded := net.IP(request[24:40])
	if !encoded.Equal(group) {
		t.Fatalf("encoded group = %s, want %s", encoded, group)
	}
	if got := encoded[1] & 0x0f; got != 5 {
		t.Fatalf("scope = %d, want site-local (5)", got)
	}
	if got := encoded[3]; got != 64 {
		t.Fatalf("prefix length = %d, want 64", got)
	}
	if encoded[12]&0x80 == 0 {
		t.Fatal("RFC 3307 dynamic group ID does not have its high-order bit set")
	}
}

func TestValidateHelperMulticastBoundAddressRequiresExactGroup(t *testing.T) {
	requested := &net.UDPAddr{IP: net.ParseIP("ff35:40:fd00:ca5e:42::8000:1"), Port: 24101}
	if err := validateHelperMulticastBoundAddress(&net.UDPAddr{IP: append(net.IP(nil), requested.IP...), Port: requested.Port}, requested); err != nil {
		t.Fatalf("exact group bind rejected: %v", err)
	}
	for name, local := range map[string]*net.UDPAddr{
		"wildcard":    {IP: net.IPv6unspecified, Port: requested.Port},
		"other-group": {IP: net.ParseIP("ff35:40:fd00:ca5e:42::8000:2"), Port: requested.Port},
		"other-port":  {IP: requested.IP, Port: requested.Port + 1},
		"ipv4":        {IP: net.ParseIP("239.1.1.1"), Port: requested.Port},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateHelperMulticastBoundAddress(local, requested); err == nil {
				t.Fatal("mismatched helper bind accepted")
			}
		})
	}
}
