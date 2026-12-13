package ssh3

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/francoismichel/ssh3/util"
	"github.com/quic-go/quic-go"
)

const (
	maxPendingDatagramChannels    = 256
	maxPendingDatagramsPerChannel = 10
	maxClosedDatagramChannelIDs   = 256
	pendingDatagramLifetime       = 10 * time.Second
)

var (
	errPendingDatagramDropped = errors.New("pending datagram dropped")
	errChannelsManagerClosed  = errors.New("channels manager is closed")
)

type ControlStreamID = uint64

type conversationsManager struct {
	connection    *quic.Conn
	conversations map[ControlStreamID]*Conversation
	lock          sync.Mutex
}

func newConversationManager(connection *quic.Conn) *conversationsManager {
	return &conversationsManager{connection: connection, conversations: make(map[ControlStreamID]*Conversation)}
}

func (m *conversationsManager) addConversation(conversation *Conversation) {
	m.lock.Lock()
	defer m.lock.Unlock()
	m.conversations[uint64(conversation.controlStream.StreamID())] = conversation
}

func (m *conversationsManager) getConversation(id ControlStreamID) (*Conversation, bool) {
	m.lock.Lock()
	defer m.lock.Unlock()
	conv, ok := m.conversations[id]
	return conv, ok
}

func (m *conversationsManager) removeConversation(conversation *Conversation) {
	m.lock.Lock()
	defer m.lock.Unlock()
	delete(m.conversations, uint64(conversation.controlStream.StreamID()))
}

type channelsManager struct {
	channels             map[util.ChannelID]Channel
	danglingDgramQueues  map[util.ChannelID]*util.DatagramsQueue
	danglingDgramCreated map[util.ChannelID]time.Time
	closedChannelIDs     map[util.ChannelID]struct{}
	closedChannelOrder   []util.ChannelID
	closed               bool
	lock                 sync.Mutex
	now                  func() time.Time
}

func newChannelsManager() *channelsManager {
	return &channelsManager{
		channels:             make(map[util.ChannelID]Channel),
		danglingDgramQueues:  make(map[util.ChannelID]*util.DatagramsQueue),
		danglingDgramCreated: make(map[util.ChannelID]time.Time),
		closedChannelIDs:     make(map[util.ChannelID]struct{}),
		now:                  time.Now,
	}
}

func (m *channelsManager) pruneExpiredPendingLocked(now time.Time) {
	for id, created := range m.danglingDgramCreated {
		if now.Sub(created) >= pendingDatagramLifetime {
			delete(m.danglingDgramCreated, id)
			delete(m.danglingDgramQueues, id)
		}
	}
}

func (m *channelsManager) addChannel(channel Channel) {
	m.lock.Lock()
	if m.closed {
		m.lock.Unlock()
		channel.CancelRead()
		channel.Close()
		return
	}
	m.pruneExpiredPendingLocked(m.now())
	if dgramsQueue, ok := m.danglingDgramQueues[channel.ChannelID()]; ok {
		channel.setDgramQueue(dgramsQueue)
		delete(m.danglingDgramQueues, channel.ChannelID())
		delete(m.danglingDgramCreated, channel.ChannelID())
	}
	delete(m.closedChannelIDs, channel.ChannelID())
	m.channels[util.ChannelID(channel.ChannelID())] = channel
	m.lock.Unlock()
}

// channelOrQueueDatagram atomically resolves a live channel or queues a
// datagram for the narrow race in which its channel stream is still being
// registered.  Pending IDs and per-ID payloads are both bounded so an
// authenticated peer cannot grow memory by sending arbitrary channel IDs.
func (m *channelsManager) channelOrQueueDatagram(id util.ChannelID, datagram []byte) (Channel, error) {
	m.lock.Lock()
	defer m.lock.Unlock()
	if m.closed {
		return nil, errChannelsManagerClosed
	}
	if _, closed := m.closedChannelIDs[id]; closed {
		return nil, fmt.Errorf("%w: channel %d is already closed", errPendingDatagramDropped, id)
	}
	m.pruneExpiredPendingLocked(m.now())
	if channel, ok := m.channels[id]; ok {
		return channel, nil
	}
	queue, ok := m.danglingDgramQueues[id]
	if !ok {
		if len(m.danglingDgramQueues) >= maxPendingDatagramChannels {
			return nil, fmt.Errorf("%w: pending channel-ID limit %d reached", errPendingDatagramDropped, maxPendingDatagramChannels)
		}
		queue = util.NewDatagramsQueue(maxPendingDatagramsPerChannel)
		m.danglingDgramQueues[id] = queue
		m.danglingDgramCreated[id] = m.now()
	}
	// ReceiveDatagram owns its input only for the duration of the call. Keep an
	// independent copy while the channel-opening race is unresolved.
	payload := append([]byte(nil), datagram...)
	if !queue.Add(payload) {
		return nil, fmt.Errorf("%w: channel %d pending queue limit %d reached", errPendingDatagramDropped, id, maxPendingDatagramsPerChannel)
	}
	return nil, util.ChannelNotFound{ChannelID: id}
}

func (m *channelsManager) removeChannel(channel Channel) {
	m.lock.Lock()
	defer m.lock.Unlock()
	id := util.ChannelID(channel.ChannelID())
	if _, exists := m.channels[id]; !exists {
		return
	}
	delete(m.channels, id)
	if _, exists := m.closedChannelIDs[id]; exists {
		return
	}
	if len(m.closedChannelOrder) >= maxClosedDatagramChannelIDs {
		oldest := m.closedChannelOrder[0]
		m.closedChannelOrder = m.closedChannelOrder[1:]
		delete(m.closedChannelIDs, oldest)
	}
	m.closedChannelIDs[id] = struct{}{}
	m.closedChannelOrder = append(m.closedChannelOrder, id)
}

func (m *channelsManager) onChannelClose(channel Channel) {
	m.removeChannel(channel)
}

// close prevents a concurrent receiver from recreating pending queues after
// Conversation.Close and releases every payload still awaiting a channel.
func (m *channelsManager) close() {
	m.lock.Lock()
	if m.closed {
		m.lock.Unlock()
		return
	}
	m.closed = true
	clear(m.danglingDgramQueues)
	clear(m.danglingDgramCreated)
	clear(m.closedChannelIDs)
	m.closedChannelOrder = nil
	channels := make([]Channel, 0, len(m.channels))
	for id, channel := range m.channels {
		channels = append(channels, channel)
		delete(m.channels, id)
	}
	m.lock.Unlock()
	// Never close a channel while holding the manager lock: Channel.Close
	// calls back into onChannelClose.
	for _, channel := range channels {
		channel.CancelRead()
		channel.Close()
	}
}
