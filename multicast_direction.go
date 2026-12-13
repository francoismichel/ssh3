package ssh3

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
)

type MulticastDirection uint8

const (
	MulticastPublish MulticastDirection = iota + 1
	MulticastSubscribe
)

var (
	ErrMulticastDirectionConflict = errors.New("multicast group direction conflicts with this conversation")
	ErrMulticastDirectionClosed   = errors.New("multicast direction registry is closed")
)

// MulticastDirectionRegistry latches one direction per IPv6 group and port for
// a conversation. Multiple channels in that direction are valid (for example,
// one publish channel per observed UDP source), but mixing publish and
// subscribe would reflect locally delivered multicast back through the tunnel.
type MulticastDirectionRegistry struct {
	mu      sync.Mutex
	closed  bool
	byGroup map[netip.AddrPort]MulticastDirection
}

func NewMulticastDirectionRegistry() *MulticastDirectionRegistry {
	return &MulticastDirectionRegistry{byGroup: make(map[netip.AddrPort]MulticastDirection)}
}

func multicastDirectionKey(group *net.UDPAddr) (netip.AddrPort, error) {
	if group == nil || group.Zone != "" || group.Port < 1 || group.Port > 65535 ||
		group.IP == nil || group.IP.To4() != nil || !group.IP.IsMulticast() {
		return netip.AddrPort{}, errors.New("multicast direction requires an unscoped IPv6 group and valid port")
	}
	address, ok := netip.AddrFromSlice(group.IP.To16())
	if !ok || !address.Is6() || !address.IsMulticast() {
		return netip.AddrPort{}, errors.New("invalid IPv6 multicast group")
	}
	return netip.AddrPortFrom(address, uint16(group.Port)), nil
}

func (registry *MulticastDirectionRegistry) Register(group *net.UDPAddr, direction MulticastDirection) error {
	if direction != MulticastPublish && direction != MulticastSubscribe {
		return fmt.Errorf("invalid multicast direction %d", direction)
	}
	key, err := multicastDirectionKey(group)
	if err != nil {
		return err
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.closed {
		return ErrMulticastDirectionClosed
	}
	if existing, ok := registry.byGroup[key]; ok {
		if existing != direction {
			return fmt.Errorf("%w: %s is already latched to direction %d", ErrMulticastDirectionConflict, key, existing)
		}
		return nil
	}
	registry.byGroup[key] = direction
	return nil
}

func (registry *MulticastDirectionRegistry) Close() {
	registry.mu.Lock()
	registry.closed = true
	clear(registry.byGroup)
	registry.mu.Unlock()
}
