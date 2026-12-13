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

	// MaxMulticastDirectionTuplesPerConversation bounds both committed
	// direction latches and in-flight reservations. Direction latches live for
	// the whole conversation, so leaving this map unbounded would let a peer
	// retain one entry for every failed setup attempt.
	MaxMulticastDirectionTuplesPerConversation = 256
)

var (
	ErrMulticastDirectionConflict            = errors.New("multicast group direction conflicts with this conversation")
	ErrMulticastDirectionClosed              = errors.New("multicast direction registry is closed")
	ErrMulticastDirectionLimit               = errors.New("multicast direction tuple limit reached")
	ErrMulticastDirectionReservationResolved = errors.New("multicast direction reservation is already resolved")
)

type multicastDirectionEntry struct {
	direction MulticastDirection
	pending   uint64
	committed bool
}

type multicastDirectionReservationState uint8

const (
	multicastDirectionReservationPending multicastDirectionReservationState = iota
	multicastDirectionReservationCommitted
	multicastDirectionReservationRolledBack
)

// MulticastDirectionReservation protects a setup attempt from a concurrent
// opposite-direction setup. Callers must Commit after the external resource is
// ready or Rollback on every failure path. Both methods are safe to call more
// than once; Rollback after Commit is a no-op.
type MulticastDirectionReservation struct {
	registry  *MulticastDirectionRegistry
	key       netip.AddrPort
	direction MulticastDirection
	entry     *multicastDirectionEntry

	mu    sync.Mutex
	state multicastDirectionReservationState
}

// MulticastDirectionRegistry latches one direction per IPv6 group and port for
// a conversation. Multiple reservations and channels in that direction are
// valid (for example, one publish channel per observed UDP source), but mixing
// publish and subscribe would reflect locally delivered multicast back through
// the tunnel. In-flight reservations count towards max so failed setup floods
// cannot bypass the conversation bound.
type MulticastDirectionRegistry struct {
	mu      sync.Mutex
	closed  bool
	max     int
	byGroup map[netip.AddrPort]*multicastDirectionEntry
}

func NewMulticastDirectionRegistry() *MulticastDirectionRegistry {
	return newMulticastDirectionRegistry(MaxMulticastDirectionTuplesPerConversation)
}

func newMulticastDirectionRegistry(max int) *MulticastDirectionRegistry {
	if max < 0 {
		max = 0
	}
	return &MulticastDirectionRegistry{
		max:     max,
		byGroup: make(map[netip.AddrPort]*multicastDirectionEntry),
	}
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

func validateMulticastDirection(direction MulticastDirection) error {
	if direction != MulticastPublish && direction != MulticastSubscribe {
		return fmt.Errorf("invalid multicast direction %d", direction)
	}
	return nil
}

// Reserve claims a tuple for one setup attempt. A same-direction reservation
// may share the entry, while an opposite direction fails immediately even
// before either setup commits.
func (registry *MulticastDirectionRegistry) Reserve(group *net.UDPAddr, direction MulticastDirection) (*MulticastDirectionReservation, error) {
	if err := validateMulticastDirection(direction); err != nil {
		return nil, err
	}
	key, err := multicastDirectionKey(group)
	if err != nil {
		return nil, err
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.closed {
		return nil, ErrMulticastDirectionClosed
	}
	entry, ok := registry.byGroup[key]
	if ok {
		if entry.direction != direction {
			return nil, fmt.Errorf("%w: %s is already reserved or latched to direction %d", ErrMulticastDirectionConflict, key, entry.direction)
		}
	} else {
		if len(registry.byGroup) >= registry.max {
			return nil, fmt.Errorf("%w: maximum %d tuples per conversation", ErrMulticastDirectionLimit, registry.max)
		}
		entry = &multicastDirectionEntry{direction: direction}
		registry.byGroup[key] = entry
	}
	if entry.pending == ^uint64(0) {
		return nil, fmt.Errorf("%w: too many reservations for %s", ErrMulticastDirectionLimit, key)
	}
	entry.pending++
	return &MulticastDirectionReservation{
		registry:  registry,
		key:       key,
		direction: direction,
		entry:     entry,
		state:     multicastDirectionReservationPending,
	}, nil
}

// Commit turns this setup reservation into a conversation-lifetime latch.
func (reservation *MulticastDirectionReservation) Commit() error {
	if reservation == nil {
		return errors.New("nil multicast direction reservation")
	}
	reservation.mu.Lock()
	defer reservation.mu.Unlock()
	switch reservation.state {
	case multicastDirectionReservationCommitted:
		return nil
	case multicastDirectionReservationRolledBack:
		return ErrMulticastDirectionReservationResolved
	}

	registry := reservation.registry
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.closed {
		return ErrMulticastDirectionClosed
	}
	entry, ok := registry.byGroup[reservation.key]
	if !ok || entry != reservation.entry || entry.direction != reservation.direction || entry.pending == 0 {
		return ErrMulticastDirectionReservationResolved
	}
	entry.pending--
	entry.committed = true
	reservation.state = multicastDirectionReservationCommitted
	return nil
}

// Rollback releases only this setup attempt. The tuple is removed when this
// was the final pending attempt and no same-direction setup has committed.
func (reservation *MulticastDirectionReservation) Rollback() {
	if reservation == nil {
		return
	}
	reservation.mu.Lock()
	defer reservation.mu.Unlock()
	if reservation.state != multicastDirectionReservationPending {
		return
	}
	registry := reservation.registry
	registry.mu.Lock()
	if !registry.closed {
		if entry, ok := registry.byGroup[reservation.key]; ok && entry == reservation.entry && entry.pending > 0 {
			entry.pending--
			if entry.pending == 0 && !entry.committed {
				delete(registry.byGroup, reservation.key)
			}
		}
	}
	registry.mu.Unlock()
	reservation.state = multicastDirectionReservationRolledBack
}

// Register is the one-step form used when the external setup already
// succeeded. Multi-stage setup paths should use Reserve, Commit and Rollback.
func (registry *MulticastDirectionRegistry) Register(group *net.UDPAddr, direction MulticastDirection) error {
	reservation, err := registry.Reserve(group, direction)
	if err != nil {
		return err
	}
	defer reservation.Rollback()
	return reservation.Commit()
}

func (registry *MulticastDirectionRegistry) Close() {
	registry.mu.Lock()
	registry.closed = true
	clear(registry.byGroup)
	registry.mu.Unlock()
}
