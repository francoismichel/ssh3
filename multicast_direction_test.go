package ssh3

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestMulticastDirectionRegistryAllowsRepeatedPublishAndRejectsSubscribe(t *testing.T) {
	registry := NewMulticastDirectionRegistry()
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::8000:1"), Port: 10201}
	if err := registry.Register(group, MulticastPublish); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(group, MulticastPublish); err != nil {
		t.Fatalf("repeated publish: %v", err)
	}
	if err := registry.Register(group, MulticastSubscribe); !errors.Is(err, ErrMulticastDirectionConflict) {
		t.Fatalf("publish then subscribe error = %v, want %v", err, ErrMulticastDirectionConflict)
	}
}

func TestConversationCloseReleasesAndSealsMulticastDirections(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	conversation := &Conversation{context: ctx, cancelContext: cancel, channelsManager: newChannelsManager()}
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::8000:4"), Port: 10205}
	if err := conversation.RegisterMulticastDirection(group, MulticastPublish); err != nil {
		t.Fatal(err)
	}
	registry := conversation.multicastDirections
	conversation.Close()
	if len(registry.byGroup) != 0 {
		t.Fatalf("conversation retained %d multicast directions after close", len(registry.byGroup))
	}
	if err := conversation.RegisterMulticastDirection(group, MulticastPublish); !errors.Is(err, ErrMulticastDirectionClosed) {
		t.Fatalf("register after conversation close error = %v, want %v", err, ErrMulticastDirectionClosed)
	}
}

func TestMulticastDirectionRegistryAllowsRepeatedSubscribeAndRejectsPublish(t *testing.T) {
	registry := NewMulticastDirectionRegistry()
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::8000:2"), Port: 10202}
	if err := registry.Register(group, MulticastSubscribe); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(group, MulticastSubscribe); err != nil {
		t.Fatalf("repeated subscribe: %v", err)
	}
	if err := registry.Register(group, MulticastPublish); !errors.Is(err, ErrMulticastDirectionConflict) {
		t.Fatalf("subscribe then publish error = %v, want %v", err, ErrMulticastDirectionConflict)
	}
}

func TestMulticastDirectionRegistrySeparatesTuplesAndClearsOnClose(t *testing.T) {
	registry := NewMulticastDirectionRegistry()
	group := net.ParseIP("ff35:40:2001:db8::8000:3")
	if err := registry.Register(&net.UDPAddr{IP: group, Port: 10203}, MulticastPublish); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&net.UDPAddr{IP: group, Port: 10204}, MulticastSubscribe); err != nil {
		t.Fatalf("different port was treated as the same tuple: %v", err)
	}
	registry.Close()
	if len(registry.byGroup) != 0 {
		t.Fatalf("registry retained %d tuples after close", len(registry.byGroup))
	}
	if err := registry.Register(&net.UDPAddr{IP: group, Port: 10203}, MulticastPublish); !errors.Is(err, ErrMulticastDirectionClosed) {
		t.Fatalf("register after close error = %v, want %v", err, ErrMulticastDirectionClosed)
	}
}
