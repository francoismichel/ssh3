package ssh3

import (
	"errors"
	"fmt"
	"sync"

	"github.com/francoismichel/ssh3/util"
	"github.com/quic-go/quic-go"
)

const (
	maxPendingDatagramChannels    = 256
	maxPendingDatagramsPerChannel = 10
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
	channels            map[util.ChannelID]Channel
	danglingDgramQueues map[util.ChannelID]*util.DatagramsQueue
	closed              bool
	lock                sync.Mutex
}

func newChannelsManager() *channelsManager {
	return &channelsManager{channels: make(map[util.ChannelID]Channel), danglingDgramQueues: make(map[util.ChannelID]*util.DatagramsQueue)}
}

func (m *channelsManager) addChannel(channel Channel) {
	m.lock.Lock()
	if m.closed {
		m.lock.Unlock()
		channel.Close()
		return
	}
	if dgramsQueue, ok := m.danglingDgramQueues[channel.ChannelID()]; ok {
		channel.setDgramQueue(dgramsQueue)
		delete(m.danglingDgramQueues, channel.ChannelID())
	}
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
	delete(m.channels, util.ChannelID(channel.ChannelID()))
}

func (m *channelsManager) onChannelClose(channel Channel) {
	m.removeChannel(channel)
}

// close prevents a concurrent receiver from recreating pending queues after
// Conversation.Close and releases every payload still awaiting a channel.
func (m *channelsManager) close() {
	m.lock.Lock()
	m.closed = true
	clear(m.danglingDgramQueues)
	m.lock.Unlock()
}
