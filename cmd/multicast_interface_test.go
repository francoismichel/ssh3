package cmd

import (
	"context"
	"net"
	"testing"
)

type recordingUDPStarter struct {
	forwardInterface string
	reverseInterface string
	forwardLocal     *net.UDPAddr
	reverseTarget    *net.UDPAddr
}

func (starter *recordingUDPStarter) ForwardUDPWithInterface(_ context.Context, local, _ *net.UDPAddr, iface string) (*net.UDPAddr, error) {
	starter.forwardInterface = iface
	starter.forwardLocal = local
	return local, nil
}

func (starter *recordingUDPStarter) ReverseUDPWithInterface(_ context.Context, target, _ *net.UDPAddr, iface string) (*net.UDPAddr, error) {
	starter.reverseInterface = iface
	starter.reverseTarget = target
	return target, nil
}

func TestConfiguredUDPForwardsPropagatePinnedMulticastInterface(t *testing.T) {
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:fd00:ca5e:42::8000:1"), Port: 24101}
	pair := udpPair{clientLocal: group, serverRemote: group, source: "multicast"}
	starter := &recordingUDPStarter{}
	if err := startConfiguredUDPForward(context.Background(), starter, pair, "cmxapp0"); err != nil {
		t.Fatal(err)
	}
	if err := startConfiguredUDPReverse(context.Background(), starter, pair, "cmxapp0"); err != nil {
		t.Fatal(err)
	}
	if starter.forwardInterface != "cmxapp0" || starter.reverseInterface != "cmxapp0" {
		t.Fatalf("multicast interface not propagated: forward=%q reverse=%q", starter.forwardInterface, starter.reverseInterface)
	}
	if starter.forwardLocal != group || starter.reverseTarget != group {
		t.Fatal("multicast group tuple was not preserved")
	}
}
