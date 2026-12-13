package ssh3

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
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

func TestConversationCloseInvalidatesPendingMulticastDirectionReservation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	conversation := &Conversation{context: ctx, cancelContext: cancel, channelsManager: newChannelsManager()}
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::8000:40"), Port: 10207}
	reservation, err := conversation.ReserveMulticastDirection(group, MulticastPublish)
	if err != nil {
		t.Fatal(err)
	}
	registry := conversation.multicastDirections
	conversation.Close()
	if err := reservation.Commit(); !errors.Is(err, ErrMulticastDirectionClosed) {
		t.Fatalf("pending commit after conversation close = %v, want %v", err, ErrMulticastDirectionClosed)
	}
	reservation.Rollback()
	if got := len(registry.byGroup); got != 0 {
		t.Fatalf("closed conversation retained %d tuples", got)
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

func TestMulticastDirectionReservationsRollbackWithoutPoisoningTuple(t *testing.T) {
	registry := NewMulticastDirectionRegistry()
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::8000:5"), Port: 10206}
	first, err := registry.Reserve(group, MulticastPublish)
	if err != nil {
		t.Fatal(err)
	}
	second, err := registry.Reserve(group, MulticastPublish)
	if err != nil {
		t.Fatal(err)
	}
	first.Rollback()
	if _, err := registry.Reserve(group, MulticastSubscribe); !errors.Is(err, ErrMulticastDirectionConflict) {
		t.Fatalf("opposite direction while same-direction reservation remains = %v, want %v", err, ErrMulticastDirectionConflict)
	}
	second.Rollback()
	if got := len(registry.byGroup); got != 0 {
		t.Fatalf("rolled-back tuple count = %d, want zero", got)
	}

	subscribe, err := registry.Reserve(group, MulticastSubscribe)
	if err != nil {
		t.Fatalf("reserve opposite direction after complete rollback: %v", err)
	}
	defer subscribe.Rollback()
	if err := subscribe.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Reserve(group, MulticastPublish); !errors.Is(err, ErrMulticastDirectionConflict) {
		t.Fatalf("opposite direction after commit = %v, want %v", err, ErrMulticastDirectionConflict)
	}
}

func TestMulticastDirectionRegistryBoundsPendingAndCommittedTuples(t *testing.T) {
	registry := newMulticastDirectionRegistry(2)
	groups := []*net.UDPAddr{
		{IP: net.ParseIP("ff35:40:2001:db8::8000:10"), Port: 10300},
		{IP: net.ParseIP("ff35:40:2001:db8::8000:11"), Port: 10300},
		{IP: net.ParseIP("ff35:40:2001:db8::8000:12"), Port: 10300},
	}
	committed, err := registry.Reserve(groups[0], MulticastPublish)
	if err != nil {
		t.Fatal(err)
	}
	if err := committed.Commit(); err != nil {
		t.Fatal(err)
	}
	pending, err := registry.Reserve(groups[1], MulticastSubscribe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Reserve(groups[2], MulticastPublish); !errors.Is(err, ErrMulticastDirectionLimit) {
		t.Fatalf("third tuple error = %v, want %v", err, ErrMulticastDirectionLimit)
	}
	sameTuple, err := registry.Reserve(groups[0], MulticastPublish)
	if err != nil {
		t.Fatalf("same-direction reservation at tuple limit: %v", err)
	}
	sameTuple.Rollback()
	pending.Rollback()
	third, err := registry.Reserve(groups[2], MulticastPublish)
	if err != nil {
		t.Fatalf("reservation after pending rollback: %v", err)
	}
	third.Rollback()
	if got := len(registry.byGroup); got != 1 {
		t.Fatalf("tuple count after rollbacks = %d, want one committed latch", got)
	}
}

func TestMulticastDirectionReservationsConcurrentSameDirectionAndOppositeFailClosed(t *testing.T) {
	registry := NewMulticastDirectionRegistry()
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::8000:20"), Port: 10400}
	const reservationCount = 64
	reservations := make([]*MulticastDirectionReservation, reservationCount)
	errorsByIndex := make([]error, reservationCount)
	start := make(chan struct{})
	var reserveWG sync.WaitGroup
	reserveWG.Add(reservationCount)
	for index := range reservations {
		go func(index int) {
			defer reserveWG.Done()
			<-start
			reservations[index], errorsByIndex[index] = registry.Reserve(group, MulticastPublish)
		}(index)
	}
	close(start)
	reserveWG.Wait()
	for index, err := range errorsByIndex {
		if err != nil {
			t.Fatalf("same-direction reservation %d: %v", index, err)
		}
	}
	if _, err := registry.Reserve(group, MulticastSubscribe); !errors.Is(err, ErrMulticastDirectionConflict) {
		t.Fatalf("opposite concurrent direction error = %v, want %v", err, ErrMulticastDirectionConflict)
	}

	var resolveWG sync.WaitGroup
	resolveWG.Add(reservationCount)
	for index, reservation := range reservations {
		go func(index int, reservation *MulticastDirectionReservation) {
			defer resolveWG.Done()
			if index%2 == 0 {
				errorsByIndex[index] = reservation.Commit()
				return
			}
			reservation.Rollback()
		}(index, reservation)
	}
	resolveWG.Wait()
	for index := 0; index < reservationCount; index += 2 {
		if err := errorsByIndex[index]; err != nil {
			t.Fatalf("commit reservation %d: %v", index, err)
		}
	}
	key, err := multicastDirectionKey(group)
	if err != nil {
		t.Fatal(err)
	}
	registry.mu.Lock()
	entry := registry.byGroup[key]
	if entry == nil || !entry.committed || entry.pending != 0 {
		registry.mu.Unlock()
		t.Fatalf("resolved entry = %+v, want committed with no pending reservations", entry)
	}
	registry.mu.Unlock()
	if _, err := registry.Reserve(group, MulticastSubscribe); !errors.Is(err, ErrMulticastDirectionConflict) {
		t.Fatalf("opposite direction after concurrent commit = %v, want %v", err, ErrMulticastDirectionConflict)
	}
}

func TestMulticastDirectionOppositeReservationsRaceFailClosed(t *testing.T) {
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::8000:21"), Port: 10401}
	for iteration := 0; iteration < 200; iteration++ {
		registry := NewMulticastDirectionRegistry()
		start := make(chan struct{})
		reservations := make([]*MulticastDirectionReservation, 2)
		errorsByIndex := make([]error, 2)
		directions := []MulticastDirection{MulticastPublish, MulticastSubscribe}
		var wg sync.WaitGroup
		wg.Add(2)
		for index := range directions {
			go func(index int) {
				defer wg.Done()
				<-start
				reservations[index], errorsByIndex[index] = registry.Reserve(group, directions[index])
			}(index)
		}
		close(start)
		wg.Wait()

		winner := -1
		for index, err := range errorsByIndex {
			if err == nil {
				if winner != -1 {
					t.Fatalf("iteration %d: both opposite directions reserved", iteration)
				}
				winner = index
				continue
			}
			if !errors.Is(err, ErrMulticastDirectionConflict) {
				t.Fatalf("iteration %d direction %d: %v", iteration, directions[index], err)
			}
		}
		if winner == -1 {
			t.Fatalf("iteration %d: neither direction reserved", iteration)
		}
		reservations[winner].Rollback()
		if got := len(registry.byGroup); got != 0 {
			t.Fatalf("iteration %d: rollback retained %d tuples", iteration, got)
		}
	}
}

func TestMulticastDirectionRegistryCloseRacesWithPendingResolution(t *testing.T) {
	registry := NewMulticastDirectionRegistry()
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::8000:30"), Port: 10500}
	const reservationCount = 64
	reservations := make([]*MulticastDirectionReservation, reservationCount)
	for index := range reservations {
		reservation, err := registry.Reserve(group, MulticastPublish)
		if err != nil {
			t.Fatalf("reserve %d: %v", index, err)
		}
		reservations[index] = reservation
	}
	start := make(chan struct{})
	errorsByIndex := make([]error, reservationCount)
	var wg sync.WaitGroup
	wg.Add(reservationCount + 1)
	go func() {
		defer wg.Done()
		<-start
		registry.Close()
	}()
	for index, reservation := range reservations {
		go func(index int, reservation *MulticastDirectionReservation) {
			defer wg.Done()
			<-start
			if index%2 == 0 {
				errorsByIndex[index] = reservation.Commit()
				return
			}
			reservation.Rollback()
		}(index, reservation)
	}
	close(start)
	wg.Wait()
	for index := 0; index < reservationCount; index += 2 {
		if err := errorsByIndex[index]; err != nil && !errors.Is(err, ErrMulticastDirectionClosed) {
			t.Fatalf("commit racing with close %d = %v", index, err)
		}
	}
	if got := len(registry.byGroup); got != 0 {
		t.Fatalf("closed registry retained %d tuples", got)
	}
	if _, err := registry.Reserve(group, MulticastPublish); !errors.Is(err, ErrMulticastDirectionClosed) {
		t.Fatalf("reserve after close = %v, want %v", err, ErrMulticastDirectionClosed)
	}
}

func TestMulticastDirectionRegistryDefaultLimitIsExplicit(t *testing.T) {
	registry := NewMulticastDirectionRegistry()
	for index := 0; index < MaxMulticastDirectionTuplesPerConversation; index++ {
		group := &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("ff35:40:2001:db8::%x", index+1)), Port: 10600}
		reservation, err := registry.Reserve(group, MulticastPublish)
		if err != nil {
			t.Fatalf("reserve tuple %d: %v", index, err)
		}
		if err := reservation.Commit(); err != nil {
			t.Fatalf("commit tuple %d: %v", index, err)
		}
	}
	overflow := &net.UDPAddr{IP: net.ParseIP("ff35:40:2001:db8::ffff"), Port: 10600}
	if _, err := registry.Reserve(overflow, MulticastPublish); !errors.Is(err, ErrMulticastDirectionLimit) {
		t.Fatalf("default limit overflow = %v, want %v", err, ErrMulticastDirectionLimit)
	}
}
