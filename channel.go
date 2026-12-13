package ssh3

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	ssh3 "github.com/francoismichel/ssh3/message"
	"github.com/francoismichel/ssh3/util"

	"github.com/quic-go/quic-go"
)

type ChannelOpenFailure struct {
	ReasonCode uint64
	ErrorMsg   string
}

func (e ChannelOpenFailure) Error() string {
	return fmt.Sprintf("Channel open failure: reason: %d: %s", e.ReasonCode, e.ErrorMsg)
}

type MessageOnNonConfirmedChannel struct {
	message ssh3.Message
}

func (e MessageOnNonConfirmedChannel) Error() string {
	return fmt.Sprintf("A message of type %T has been received on a non-confirmed channel", e.message)
}

type ReceivedDatagramOnNonDatagramChannel struct {
	channelID uint64
}

func (e ReceivedDatagramOnNonDatagramChannel) Error() string {
	return fmt.Sprintf("a datagram has been received on non-datagram channel %d", e.channelID)
}

type SentDatagramOnNonDatagramChannel struct {
	channelID uint64
}

func (e SentDatagramOnNonDatagramChannel) Error() string {
	return fmt.Sprintf("a datagram has been sent on non-datagram channel %d", e.channelID)
}

type PtyReqHandler func(channel Channel, request ssh3.PtyRequest, wantReply bool)
type X11ReqHandler func(channel Channel, request ssh3.X11Request, wantReply bool)
type ShellReqHandler func(channel Channel, request ssh3.ShellRequest, wantReply bool)
type ExecReqHandler func(channel Channel, request ssh3.ExecRequest, wantReply bool)
type SubsystemReqHandler func(channel Channel, request ssh3.SubsystemRequest, wantReply bool)
type WindowChangeReqHandler func(channel Channel, request ssh3.WindowChangeRequest, wantReply bool)
type SignalReqHandler func(channel Channel, request ssh3.SignalRequest, wantReply bool)
type ExitStatusReqHandler func(channel Channel, request ssh3.ExitStatusRequest, wantReply bool)
type ExitSignalReqHandler func(channel Channel, request ssh3.ExitSignalRequest, wantReply bool)

type ChannelDataHandler func(channel Channel, dataType ssh3.SSHDataType, data string)

type channelCloseListener interface {
	onChannelClose(channel Channel)
}

type ChannelInfo struct {
	MaxPacketSize        uint64
	ConversationStreamID uint64
	ConversationID       ConversationID
	ChannelID            uint64
	ChannelType          string
}

type Channel interface {
	ChannelID() util.ChannelID
	ConversationID() ConversationID
	ConversationStreamID() uint64
	NextMessage() (ssh3.Message, error)
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	SendDatagram(datagram []byte) error
	SendRequest(r *ssh3.ChannelRequestMessage) error
	CancelRead()
	Close()
	MaxPacketSize() uint64
	WriteData(dataBuf []byte, dataType ssh3.SSHDataType) (int, error)
	ChannelType() string
	confirmChannel(maxPacketSize uint64) error
	setDatagramSender(func(datagram []byte) error)
	waitAddDatagram(ctx context.Context, datagram []byte) error
	addDatagram(datagram []byte) bool
	maybeSendHeader() error
	setDgramQueue(*util.DatagramsQueue)
	startDatagramCloseMonitor()
}

type channelImpl struct {
	ChannelInfo
	confirmSent     bool
	confirmReceived bool
	header          []byte

	datagramSender util.SSH3DatagramSenderFunc

	channelCloseListener
	closeOnce   sync.Once
	monitorOnce sync.Once
	closed      chan struct{}

	recv interface {
		io.Reader
		CancelRead(quic.StreamErrorCode)
	}
	send           io.WriteCloser
	datagramsQueue *util.DatagramsQueue
	PtyReqHandler
	X11ReqHandler
	ShellReqHandler
	ExecReqHandler
	SubsystemReqHandler
	WindowChangeReqHandler
	SignalReqHandler
	ExitStatusReqHandler
	ExitSignalReqHandler

	ChannelDataHandler
}

type UDPForwardingChannelImpl struct {
	RemoteAddr *net.UDPAddr
	SourcePort uint16
	LocalAddr  *net.UDPAddr
	Channel
}

type TCPForwardingChannelImpl struct {
	RemoteAddr *net.TCPAddr
	SourcePort uint16
	Channel
}

type TCPReverseForwardingChannelImpl struct {
	RemoteAddr *net.TCPAddr
	LocalAddr  *net.TCPAddr
	Channel
}

type TCPOpenReverseForwardingChannelImpl struct {
	// BindAddr is the server-side listening address that produced this
	// data channel.  The client uses it to route the channel to the
	// matching reverse-forward handler (see Client.reverseDispatcher).
	BindAddr *net.TCPAddr
	PeerAddr *net.TCPAddr
	Channel
}

type UDPReverseForwardingChannelImpl struct {
	RemoteAddr *net.UDPAddr
	LocalAddr  *net.UDPAddr
	Channel
}

type UDPOpenReverseForwardingChannelImpl struct {
	// BindAddr is the server-side listening address that produced this
	// data channel; see TCPOpenReverseForwardingChannelImpl.
	BindAddr *net.UDPAddr
	PeerAddr *net.UDPAddr
	Channel
}

// Reverse-forward setup handshake.
//
// Server-side reverse forwarding ("-R" in OpenSSH terms) requires the server
// to bind a listening socket on behalf of the client.  That bind may fail
// (port already in use, permission denied, address not available...) and
// the client needs to know about the failure - otherwise it would proceed
// to exec the user's command on top of a broken forwarding, exactly like
// OpenSSH does when ExitOnForwardFailure is left at its default.
//
// To convey that result, the client and server use the same channel that
// already carries the reverse-forward request (the "request-reverse-tcp"
// or "request-reverse-udp" channel created by Conversation.Request*
// ReverseChannel).  Immediately after the server attempts to open the
// listener it writes exactly one data message back on that channel; the
// client reads it before closing the channel.
//
// Wire format of the data message
// -------------------------------
//
// The message body is at least one byte:
//
//		+--------+------------------+
//		| status |   reason (utf-8) |   (reason present only when status == Fail)
//		+--------+------------------+
//		  1 byte    0..N bytes
//
//	  status == ReverseSetupAckOK   (0x00):
//	      listener opened successfully, no reason bytes follow.
//	  status == ReverseSetupAckFail (0x01):
//	      listener could not be opened; the bytes that follow are a UTF-8
//	      reason string suitable for surfacing to the user verbatim.
//
// The whole body is framed as a single ssh3 SSH_MSG_CHANNEL_DATA message
// with DataType = SSH_EXTENDED_DATA_NONE, so framing comes from the SSH3
// layer; there is no per-handshake length field.
//
// Backwards compatibility
// -----------------------
//
// A server that does not implement this handshake (the original PR #148
// baseline) simply never writes anything on the request channel and lets
// it close.  The client treats "EOF before any data" and "read timeout"
// as that legacy case: it logs a warning and continues, so that newer
// clients keep working against older servers.  Any data *other* than a
// recognised OK/Fail opcode is treated as a protocol error - silently
// accepting unknown payloads here would defeat the point of the
// handshake.
const (
	ReverseSetupAckOK   byte = 0x00
	ReverseSetupAckFail byte = 0x01
)

func buildHeader(conversationStreamID uint64, channelType string, maxPacketSize uint64, additionalBytes []byte) []byte {
	channelTypeBuf := make([]byte, util.SSHStringLen(channelType))
	util.WriteSSHString(channelTypeBuf, channelType)

	buf := util.AppendVarInt(nil, 0xaf3627e6)
	buf = util.AppendVarInt(buf, conversationStreamID)
	buf = append(buf, channelTypeBuf...)
	buf = util.AppendVarInt(buf, maxPacketSize)
	if additionalBytes != nil {
		buf = append(buf, additionalBytes...)
	}
	return buf
}

func buildForwardingChannelAdditionalBytes(remoteAddr net.IP, port uint16) []byte {
	var buf []byte

	var addressFamily util.SSHForwardingAddressFamily
	if len(remoteAddr) == 4 {
		addressFamily = util.SSHAFIpv4
	} else {
		addressFamily = util.SSHAFIpv6
	}

	buf = util.AppendVarInt(buf, addressFamily)

	buf = append(buf, remoteAddr...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	buf = append(buf, portBuf[:]...)
	return buf
}

const (
	cmxsafeWireMagic   uint32 = 0x434d5853 // "CMXS"
	cmxsafeWireVersion byte   = 1
)

// buildCMXsafeDirectAdditionalBytes carries only the source port observed at
// the ingress client.  The source IP is deliberately absent: the gateway must
// derive it from the authenticated UID and never trust client-supplied identity.
func buildCMXsafeDirectAdditionalBytes(sourcePort uint16, remoteAddr net.IP, remotePort uint16) ([]byte, error) {
	if sourcePort == 0 {
		return nil, errors.New("CMXsafe source port must be non-zero")
	}
	buf := make([]byte, 7)
	binary.BigEndian.PutUint32(buf[0:4], cmxsafeWireMagic)
	buf[4] = cmxsafeWireVersion
	binary.BigEndian.PutUint16(buf[5:7], sourcePort)
	return append(buf, buildForwardingChannelAdditionalBytes(remoteAddr, remotePort)...), nil
}

func parseCMXsafeDirectHeader(channelID uint64, r util.Reader) (uint16, net.IP, uint16, error) {
	prefix := make([]byte, 7)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return 0, nil, 0, fmt.Errorf("CMXsafe v1 direct header: %w", err)
	}
	if binary.BigEndian.Uint32(prefix[:4]) != cmxsafeWireMagic {
		return 0, nil, 0, errors.New("legacy or invalid direct-forward wire header; CMXsafe v1 is required")
	}
	if prefix[4] != cmxsafeWireVersion {
		return 0, nil, 0, fmt.Errorf("unsupported CMXsafe wire version %d", prefix[4])
	}
	sourcePort := binary.BigEndian.Uint16(prefix[5:7])
	if sourcePort == 0 {
		return 0, nil, 0, errors.New("CMXsafe direct-forward source port is zero")
	}
	ip, port, err := parseForwardingHeader(channelID, r)
	return sourcePort, ip, port, err
}

func buildCMXsafeReverseOpenAdditionalBytes(bindIP net.IP, bindPort uint16, peerIP net.IP, peerPort uint16) ([]byte, error) {
	if peerPort == 0 || peerIP.To4() != nil || peerIP.To16() == nil {
		return nil, errors.New("CMXsafe reverse peer must be IPv6 with a non-zero port")
	}
	buf := make([]byte, 5)
	binary.BigEndian.PutUint32(buf[:4], cmxsafeWireMagic)
	buf[4] = cmxsafeWireVersion
	buf = append(buf, buildForwardingChannelAdditionalBytes(bindIP, bindPort)...)
	buf = append(buf, buildForwardingChannelAdditionalBytes(peerIP.To16(), peerPort)...)
	return buf, nil
}

func parseCMXsafeReverseOpenHeader(channelID uint64, r util.Reader) (net.IP, uint16, net.IP, uint16, error) {
	prefix := make([]byte, 5)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return nil, 0, nil, 0, fmt.Errorf("CMXsafe v1 reverse-open header: %w", err)
	}
	if binary.BigEndian.Uint32(prefix[:4]) != cmxsafeWireMagic || prefix[4] != cmxsafeWireVersion {
		return nil, 0, nil, 0, errors.New("legacy or unsupported reverse-open wire header; CMXsafe v1 is required")
	}
	bindIP, bindPort, err := parseForwardingHeader(channelID, r)
	if err != nil {
		return nil, 0, nil, 0, fmt.Errorf("parse reverse bind tuple: %w", err)
	}
	peerIP, peerPort, err := parseForwardingHeader(channelID, r)
	if err != nil {
		return nil, 0, nil, 0, fmt.Errorf("parse reverse peer tuple: %w", err)
	}
	if peerIP.To4() != nil || peerIP.To16() == nil || peerPort == 0 {
		return nil, 0, nil, 0, errors.New("reverse peer tuple must be IPv6 with a non-zero port")
	}
	return bindIP, bindPort, peerIP.To16(), peerPort, nil
}

// buildRequestReverseChannelAdditionalBytes serialises the two address
// pairs carried by a request-reverse-{tcp,udp} channel header: the
// server-side bind address first, then the client-side target address.
// The encoding for each pair is the same one buildForwardingChannelAdditionalBytes
// uses (varint address family, raw address bytes, big-endian uint16 port).
//
// This function replaces two near-identical helpers
// (buildRequestTCPReverseChannelAdditionalBytes and the UDP one) and drops
// the duplicate-port-trailer workaround they carried.  That trailer was
// a workaround for parseRequestReverseHeader using bare io.Reader.Read on
// the address bytes: Read is not required to return as many bytes as the
// slice can hold, and on a short read the next 2 bytes of the port slot
// were silently being consumed as part of the previous address.  The
// parser now uses io.ReadFull, so the wire format is back to one port per
// pair and the workaround can go.
func buildRequestReverseChannelAdditionalBytes(localAddr net.IP, localPort uint16, remoteAddr net.IP, remotePort uint16) []byte {
	buf := buildForwardingChannelAdditionalBytes(localAddr, localPort)
	buf = append(buf, buildForwardingChannelAdditionalBytes(remoteAddr, remotePort)...)
	return buf
}

func parseHeader(channelID uint64, r util.Reader) (conversationControlStreamID ControlStreamID, channelType string, maxPacketSize uint64, err error) {
	conversationControlStreamID, err = util.ReadVarInt(r)
	if err != nil {
		return 0, "", 0, err
	}
	channelType, err = util.ParseSSHString(r)
	if err != nil {
		return 0, "", 0, err
	}
	maxPacketSize, err = util.ReadVarInt(r)
	if err != nil {
		return 0, "", 0, err
	}
	return conversationControlStreamID, channelType, maxPacketSize, nil
}

func parseForwardingHeader(channelID uint64, buf util.Reader) (net.IP, uint16, error) {
	addressFamily, err := util.ReadVarInt(buf)
	if err != nil {
		return nil, 0, err
	}

	var address net.IP
	if addressFamily == util.SSHAFIpv4 {
		address = make([]byte, 4)
	} else if addressFamily == util.SSHAFIpv6 {
		address = make([]byte, 16)
	} else {
		return nil, 0, fmt.Errorf("invalid address family: %d", addressFamily)
	}

	// io.Reader.Read does not guarantee filling the whole slice in one
	// call; use io.ReadFull so the next field does not silently consume
	// the leftover bytes of this one.  (That bug is what previously
	// required buildRequestReverseChannelAdditionalBytes to emit a
	// duplicated port trailer to "make the port arrive".)
	if _, err = io.ReadFull(buf, address); err != nil {
		return nil, 0, err
	}

	var portBuf [2]byte
	if _, err = io.ReadFull(buf, portBuf[:]); err != nil {
		return nil, 0, err
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	return address, port, nil
}

func parseRequestReverseHeader(channelID uint64, buf util.Reader) (net.IP, uint16, net.IP, uint16, error) {
	// Two consecutive forwarding-header pairs: the server-bind address
	// first, then the client-target address.  See parseForwardingHeader
	// for the io.ReadFull rationale (and the previous "duplicate the
	// port" workaround it makes obsolete).
	localAddress, localPort, err := parseForwardingHeader(channelID, buf)
	if err != nil {
		return nil, 0, nil, 0, fmt.Errorf("parse local address: %w", err)
	}
	remoteAddress, remotePort, err := parseForwardingHeader(channelID, buf)
	if err != nil {
		return nil, 0, nil, 0, fmt.Errorf("parse remote address: %w", err)
	}
	return localAddress, localPort, remoteAddress, remotePort, nil
}

func parseUDPForwardingHeader(channelID uint64, buf util.Reader) (*net.UDPAddr, error) {
	address, port, err := parseForwardingHeader(channelID, buf)
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{
		IP:   address,
		Port: int(port),
	}, nil
}

func parseTCPForwardingHeader(channelID uint64, buf util.Reader) (*net.TCPAddr, error) {
	address, port, err := parseForwardingHeader(channelID, buf)
	if err != nil {
		return nil, err
	}
	return &net.TCPAddr{
		IP:   address,
		Port: int(port),
	}, nil
}

func parseTCPRequestReverseHeader(channelID uint64, buf util.Reader) (*net.TCPAddr, *net.TCPAddr, error) {
	localaddress, localport, remoteaddress, remoteport, err := parseRequestReverseHeader(channelID, buf)
	if err != nil {
		return nil, nil, err
	}
	return &net.TCPAddr{
			IP:   localaddress,
			Port: int(localport),
		}, &net.TCPAddr{
			IP:   remoteaddress,
			Port: int(remoteport),
		}, nil
}

func parseUDPRequestReverseHeader(channelID uint64, buf util.Reader) (*net.UDPAddr, *net.UDPAddr, error) {
	localaddress, localport, remoteaddress, remoteport, err := parseRequestReverseHeader(channelID, buf)
	if err != nil {
		return nil, nil, err
	}
	return &net.UDPAddr{
			IP:   localaddress,
			Port: int(localport),
		}, &net.UDPAddr{
			IP:   remoteaddress,
			Port: int(remoteport),
		}, nil
}

func NewChannel(conversationStreamID uint64, conversationID ConversationID, channelID uint64, channelType string, maxPacketSize uint64, recv interface {
	io.Reader
	CancelRead(quic.StreamErrorCode)
},
	send io.WriteCloser, datagramSender util.SSH3DatagramSenderFunc, channelCloseListener channelCloseListener, sendHeader bool, confirmSent bool,
	confirmReceived bool, datagramsQueueSize uint64, additonalHeaderBytes []byte) Channel {
	var header []byte = nil
	if sendHeader {
		header = buildHeader(conversationStreamID, channelType, maxPacketSize, additonalHeaderBytes)
	}
	return &channelImpl{
		ChannelInfo: ChannelInfo{
			MaxPacketSize:        maxPacketSize,
			ConversationStreamID: conversationStreamID,
			ConversationID:       conversationID,
			ChannelID:            channelID,
			ChannelType:          channelType,
		},
		recv:                 recv,
		send:                 send,
		datagramsQueue:       util.NewDatagramsQueue(datagramsQueueSize),
		datagramSender:       datagramSender,
		channelCloseListener: channelCloseListener,
		closed:               make(chan struct{}),
		header:               header,
		confirmSent:          confirmSent,
		confirmReceived:      confirmReceived,
	}
}

func (c *channelImpl) ChannelID() util.ChannelID {
	return c.ChannelInfo.ChannelID
}

func (c *channelImpl) ConversationStreamID() uint64 {
	return c.ChannelInfo.ConversationStreamID
}

func (c *channelImpl) ConversationID() ConversationID {
	return c.ChannelInfo.ConversationID
}

// / The error is EOF only if no bytes were read. If an EOF happens
// / after reading some but not all the bytes, nextMessage returns
// / ErrUnexpectedEOF.
func (c *channelImpl) nextMessage() (ssh3.Message, error) {
	return ssh3.ParseMessage(util.NewReader(c.recv))
}

// The returned  message will neither be ChannelOpenConfirmationMessage nor ChannelOpenFailureMessage
// as this function handles it internally
func (c *channelImpl) NextMessage() (ssh3.Message, error) {
	genericMessage, err := c.nextMessage()
	if err != nil {
		return nil, err
	}

	switch message := genericMessage.(type) {
	case *ssh3.ChannelOpenConfirmationMessage:
		c.confirmReceived = true
		// let's read the next message
		return c.NextMessage()
	case *ssh3.ChannelOpenFailureMessage:
		return nil, ChannelOpenFailure{ReasonCode: message.ReasonCode, ErrorMsg: message.ErrorMessageUTF8}
	}

	// TODO: might be problematic if a peer already sends data along the channel opening
	if !c.confirmSent {
		return nil, MessageOnNonConfirmedChannel{message: genericMessage}
	}
	return genericMessage, nil
}

func (c *channelImpl) maybeSendHeader() error {
	if len(c.header) > 0 {
		written, err := c.send.Write(c.header)
		if err != nil {
			return err
		}
		c.header = c.header[written:]
	}
	return nil
}

func (c *channelImpl) WriteData(dataBuf []byte, dataType ssh3.SSHDataType) (int, error) {
	err := c.maybeSendHeader()
	if err != nil {
		return 0, err
	}
	written := 0
	for len(dataBuf) > 0 {
		dataMsg := &ssh3.DataOrExtendedDataMessage{
			DataType: dataType,
			Data:     "",
		}
		emptyMsgLen := dataMsg.Length()
		msgLen := util.MinUint64(c.ChannelInfo.MaxPacketSize-uint64(emptyMsgLen), uint64(len(dataBuf)))

		dataMsg.Data = string(dataBuf[:msgLen])
		dataBuf = dataBuf[msgLen:]
		// TODO: avoid unnecessary copies and buffer creations
		msgBuf := make([]byte, dataMsg.Length())
		_, err := dataMsg.Write(msgBuf)
		if err != nil {
			return written, err
		}
		n, err := c.send.Write(msgBuf)
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func (c *channelImpl) confirmChannel(maxPacketSize uint64) error {
	err := c.sendMessage(&ssh3.ChannelOpenConfirmationMessage{MaxPacketSize: maxPacketSize})
	if err == nil {
		c.confirmSent = true
	}
	return err
}

func (c *channelImpl) sendMessage(m ssh3.Message) error {
	err := c.maybeSendHeader()
	if err != nil {
		return err
	}
	buf := make([]byte, m.Length())
	_, err = m.Write(buf)
	if err != nil {
		return err
	}
	c.send.Write(buf)
	return nil
}

// blocks until the datagram is added
func (c *channelImpl) waitAddDatagram(ctx context.Context, datagram []byte) error {
	return c.datagramsQueue.WaitAddUntilClosed(ctx, c.closed, datagram)
}

// addDatagram never blocks. HTTP/3 datagrams are unreliable by design, so a
// full per-channel queue must drop instead of stalling the conversation-wide
// receiver and starving unrelated channels.
func (c *channelImpl) addDatagram(datagram []byte) bool {
	select {
	case <-c.closed:
		return false
	default:
	}
	return c.datagramsQueue.Add(datagram)
}

func (c *channelImpl) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.datagramsQueue.WaitNextUntilClosed(ctx, c.closed)
}

func (c *channelImpl) SendDatagram(datagram []byte) error {
	select {
	case <-c.closed:
		return net.ErrClosed
	default:
	}
	c.maybeSendHeader()
	if c.datagramSender == nil {
		return SentDatagramOnNonDatagramChannel{c.ChannelID()}
	}
	return c.datagramSender(datagram)
}

func (c *channelImpl) SendRequest(r *ssh3.ChannelRequestMessage) error {
	//TODO: make it thread safe
	return c.sendMessage(r)
}

func (c *channelImpl) CancelRead() {
	c.recv.CancelRead(42)
}

func (c *channelImpl) Close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		// UDP data channels use the stream only for their open handshake and
		// lifetime signal. Once the datagram channel is closed there is no
		// remaining read half to preserve, so cancel it as well. This prevents
		// the FIN monitor from surviving an idle-source expiry when a peer does
		// not close its own write half.
		if c.ChannelType() == "cmxsafe-direct-udp-v1" || c.ChannelType() == "cmxsafe-open-reverse-udp-v1" {
			c.recv.CancelRead(42)
		}
		_ = c.send.Close()
		if c.channelCloseListener != nil {
			c.channelCloseListener.onChannelClose(c)
		}
	})
}

// startDatagramCloseMonitor is used only by UDP data channels. Their payload
// travels in HTTP/3 datagrams, so no regular stream reader would otherwise
// observe the peer's FIN and release the channel from its conversation.
func (c *channelImpl) startDatagramCloseMonitor() {
	c.monitorOnce.Do(func() {
		select {
		case <-c.closed:
			return
		default:
		}
		go func() {
			for {
				message, err := c.NextMessage()
				if err != nil {
					c.Close()
					return
				}
				if message != nil {
					// UDP data channels carry no stream payload after their
					// open confirmation. Treat any such payload as a protocol
					// error and stop retaining the channel.
					c.CancelRead()
					c.Close()
					return
				}
			}
		}()
	})
}

func (c *channelImpl) MaxPacketSize() uint64 {
	return c.ChannelInfo.MaxPacketSize
}

func (c *channelImpl) ChannelType() string {
	return c.ChannelInfo.ChannelType
}

func (c *channelImpl) setDatagramSender(datagramSender func(datagram []byte) error) {
	c.datagramSender = datagramSender
}

func (c *channelImpl) setDgramQueue(q *util.DatagramsQueue) {
	c.datagramsQueue = q
}
