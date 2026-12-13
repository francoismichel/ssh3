package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	_ "net/http/pprof"

	"github.com/caddyserver/certmagic"
	"github.com/creack/pty"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	ssh3 "github.com/francoismichel/ssh3"
	"github.com/francoismichel/ssh3/internal"
	ssh3Messages "github.com/francoismichel/ssh3/message"
	"github.com/francoismichel/ssh3/server_auth"
	util "github.com/francoismichel/ssh3/util"
	"github.com/francoismichel/ssh3/util/unix_util"
)

func dropOversizedDatagram(err error) bool {
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		return false
	}
	log.Warn().Int64("max_datagram_payload_size", tooLarge.MaxDatagramPayloadSize).
		Msg("dropping oversized UDP datagram while QUIC path MTU converges")
	return true
}

var signals = map[string]os.Signal{
	"SIGABRT":   syscall.Signal(0x6),
	"SIGALRM":   syscall.Signal(0xe),
	"SIGBUS":    syscall.Signal(0x7),
	"SIGCHLD":   syscall.Signal(0x11),
	"SIGCLD":    syscall.Signal(0x11),
	"SIGCONT":   syscall.Signal(0x12),
	"SIGFPE":    syscall.Signal(0x8),
	"SIGHUP":    syscall.Signal(0x1),
	"SIGILL":    syscall.Signal(0x4),
	"SIGINT":    syscall.Signal(0x2),
	"SIGIO":     syscall.Signal(0x1d),
	"SIGIOT":    syscall.Signal(0x6),
	"SIGKILL":   syscall.Signal(0x9),
	"SIGPIPE":   syscall.Signal(0xd),
	"SIGPOLL":   syscall.Signal(0x1d),
	"SIGPROF":   syscall.Signal(0x1b),
	"SIGPWR":    syscall.Signal(0x1e),
	"SIGQUIT":   syscall.Signal(0x3),
	"SIGSEGV":   syscall.Signal(0xb),
	"SIGSTKFLT": syscall.Signal(0x10),
	"SIGSTOP":   syscall.Signal(0x13),
	"SIGSYS":    syscall.Signal(0x1f),
	"SIGTERM":   syscall.Signal(0xf),
	"SIGTRAP":   syscall.Signal(0x5),
	"SIGTSTP":   syscall.Signal(0x14),
	"SIGTTIN":   syscall.Signal(0x15),
	"SIGTTOU":   syscall.Signal(0x16),
	"SIGUNUSED": syscall.Signal(0x1f),
	"SIGURG":    syscall.Signal(0x17),
	"SIGUSR1":   syscall.Signal(0xa),
	"SIGUSR2":   syscall.Signal(0xc),
	"SIGVTALRM": syscall.Signal(0x1a),
	"SIGWINCH":  syscall.Signal(0x1c),
	"SIGXCPU":   syscall.Signal(0x18),
	"SIGXFSZ":   syscall.Signal(0x19),
}

type channelType uint64

const (
	LARVAL = channelType(iota)
	OPEN
)

type openPty struct {
	pty     *os.File // pty used by the server/user to communicate with the running process
	tty     *os.File // tty used by the running process to communicate with the server/user
	winSize *pty.Winsize
	term    string
}

type runningCommand struct {
	exec.Cmd
	stdoutR io.Reader
	stderrR io.Reader
	stdinW  io.Writer
}

type runningSession struct {
	channelState        channelType
	pty                 *openPty
	runningCmd          *runningCommand
	authAgentSocketPath string
}

// var runningSessions = make(map[ssh3.Channel]*runningSession)
var runningSessions = util.NewSyncMap[ssh3.Channel, *runningSession]()

func setWinsize(f *os.File, charWidth, charHeight, pixWidth, pixHeight uint64) {
	syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCSWINSZ),
		uintptr(unsafe.Pointer(&struct{ h, w, x, y uint16 }{uint16(charHeight), uint16(charWidth), uint16(pixWidth), uint16(pixHeight)})))
}

// Size is needed by the /demo/upload handler to determine the size of the uploaded file
type Size interface {
	Size() int64
}

func setupEnv(user *unix_util.User, runningCommand *runningCommand, authAgentSocketPath string) {
	// TODO: set the environment like in do_setup_env of https://github.com/openssh/openssh-portable/blob/master/session.c
	runningCommand.Cmd.Env = append(runningCommand.Cmd.Env,
		fmt.Sprintf("HOME=%s", user.Dir),
		fmt.Sprintf("USER=%s", user.Username),
		fmt.Sprintf("PATH=%s", "/usr/bin:/bin:/usr/sbin:/sbin"),
	)
	if authAgentSocketPath != "" {
		runningCommand.Cmd.Env = append(runningCommand.Cmd.Env, fmt.Sprintf("SSH_AUTH_SOCK=%s", authAgentSocketPath))
	}
}

func forwardUDPInBackground(ctx context.Context, channel ssh3.Channel, conn *net.UDPConn) {
	go func() {
		defer conn.Close()
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			datagram, err := channel.ReceiveDatagram(ctx)
			if err != nil {
				log.Error().Msgf("could not receive datagram: %s", err)
				return
			}
			_, err = conn.Write(datagram)
			if err != nil {
				log.Error().Msgf("could not write datagram on UDP socket: %s", err)
				return
			}
		}
	}()

	go func() {
		defer channel.Close()
		defer conn.Close()
		buf := make([]byte, 1500)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			n, err := conn.Read(buf)
			if err != nil {
				log.Error().Msgf("could read datagram on UDP socket: %s", err)
				return
			}
			err = channel.SendDatagram(buf[:n])
			if err != nil {
				if dropOversizedDatagram(err) {
					continue
				}
				log.Error().Msgf("could send datagram on channel: %s", err)
				return
			}
		}
	}()
}

func forwardTCPInBackground(ctx context.Context, channel ssh3.Channel, conn *net.TCPConn) {
	var pumps sync.WaitGroup
	pumps.Add(2)
	stopContextClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		channel.CancelRead()
		channel.Close()
	})
	go func() {
		defer pumps.Done()
		defer conn.CloseWrite()
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			genericMessage, err := channel.NextMessage()
			if errors.Is(err, io.EOF) {
				log.Info().Msgf("eof on tcp-forwarding channel %d", channel.ChannelID())
			} else if err != nil {
				log.Error().Msgf("could get message from tcp forwarding channel: %s", err)
				return
			}

			// nothing to process
			if genericMessage == nil {
				return
			}

			switch message := genericMessage.(type) {
			case *ssh3Messages.DataOrExtendedDataMessage:
				if message.DataType == ssh3Messages.SSH_EXTENDED_DATA_NONE {
					_, err := conn.Write([]byte(message.Data))
					if err != nil {
						log.Error().Msgf("could not write data on TCP socket: %s", err)
						// signal the write error to the peer
						channel.CancelRead()
						return
					}
				} else {
					log.Warn().Msgf("ignoring message data of unexpected type %d on TCP forwarding channel %d", message.DataType, channel.ChannelID())
				}
			default:
				log.Warn().Msgf("ignoring message of type %T on TCP forwarding channel %d", message, channel.ChannelID())
			}
		}
	}()

	go func() {
		defer pumps.Done()
		defer channel.Close()
		defer conn.CloseRead()
		buf := make([]byte, channel.MaxPacketSize())
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			n, err := conn.Read(buf)
			if err != nil && !errors.Is(err, io.EOF) {
				log.Error().Msgf("could read data on TCP socket: %s", err)
				return
			}
			_, errWrite := channel.WriteData(buf[:n], ssh3Messages.SSH_EXTENDED_DATA_NONE)
			if errWrite != nil {
				switch quicErr := errWrite.(type) {
				case *quic.StreamError:
					if quicErr.Remote && quicErr.ErrorCode == 42 {
						log.Info().Msgf("writing was canceled by the remote, closing the socket")
					} else {
						log.Error().Msgf("unhandled quic stream error: %+v", quicErr)
					}
				default:
					log.Error().Msgf("could send data on channel: %s", errWrite)
				}
				return
			}
			if errors.Is(err, io.EOF) {
				return
			}
		}
	}()
	go func() {
		pumps.Wait()
		stopContextClose()
		_ = conn.Close()
		channel.Close()
	}()
}

func forwardReverseTCPInBackground(ctx context.Context, channel ssh3.Channel, conn *net.TCPConn) {
	var pumps sync.WaitGroup
	pumps.Add(2)
	stopContextClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		channel.CancelRead()
		channel.Close()
	})
	go func() {
		defer pumps.Done()
		defer channel.Close()
		defer conn.CloseRead()
		buf := make([]byte, channel.MaxPacketSize())
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			n, err := conn.Read(buf)
			if err != nil && err != io.EOF {
				log.Error().Msgf("could read data on TCP socket: %s", err)
				return
			}
			_, errWrite := channel.WriteData(buf[:n], ssh3Messages.SSH_EXTENDED_DATA_NONE)
			if errWrite != nil {
				switch quicErr := errWrite.(type) {
				case *quic.StreamError:
					if quicErr.Remote && quicErr.ErrorCode == 42 {
						log.Info().Msgf("writing was canceled by the remote, closing the socket: %s", errWrite)
					} else {
						log.Error().Msgf("unhandled quic stream error: %+v", quicErr)
					}
				default:
					log.Error().Msgf("could send data on channel: %s", errWrite)
				}
				return
			}
			if err == io.EOF {
				return
			}
		}
	}()

	go func() {
		defer pumps.Done()
		defer conn.CloseWrite()
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			genericMessage, err := channel.NextMessage()
			if err == io.EOF {
				log.Info().Msgf("eof on reverse-tcp-forwarding channel %d", channel.ChannelID())
			} else if err != nil {
				log.Error().Msgf("could get message from tcp forwarding channel: %s", err)
				return
			}

			// nothing to process
			if genericMessage == nil {
				return
			}

			switch message := genericMessage.(type) {
			case *ssh3Messages.DataOrExtendedDataMessage:
				if message.DataType == ssh3Messages.SSH_EXTENDED_DATA_NONE {
					_, err := conn.Write([]byte(message.Data))
					if err != nil {
						log.Error().Msgf("could not write data on TCP socket: %s", err)
						// signal the write error to the peer
						channel.CancelRead()
						return
					}
				} else {
					log.Warn().Msgf("ignoring message data of unexpected type %d on TCP forwarding channel %d", message.DataType, channel.ChannelID())
				}
			default:
				log.Warn().Msgf("ignoring message of type %T on TCP forwarding channel %d", message, channel.ChannelID())
			}
		}
	}()
	go func() {
		pumps.Wait()
		stopContextClose()
		_ = conn.Close()
		channel.Close()
	}()
}

func execCmdInBackground(channel ssh3.Channel, openPty *openPty, user *unix_util.User, runningCommand *runningCommand, authAgentSocketPath string) error {
	setupEnv(user, runningCommand, authAgentSocketPath)
	if openPty != nil {
		err := unix_util.StartWithSizeAndPty(&runningCommand.Cmd, openPty.winSize, openPty.pty, openPty.tty)
		if err != nil {
			return err
		}
	} else {
		err := runningCommand.Start()
		if err != nil {
			return err
		}
	}

	go func() {

		type readResult struct {
			data []byte
			err  error
		}

		stdoutChan := make(chan readResult, 1)
		stderrChan := make(chan readResult, 1)
		execResultChan := make(chan error, 1)
		execExitStatus := uint64(0)

		readStdout := func() {
			defer close(stdoutChan)
			if runningCommand.stdoutR != nil {
				for {
					buf := make([]byte, channel.MaxPacketSize())
					n, err := runningCommand.stdoutR.Read(buf)
					out := make([]byte, n)
					copy(out, buf[:n])
					stdoutChan <- readResult{data: out, err: err}
					if err != nil {
						return
					}
				}
			}
		}
		readStderr := func() {
			defer close(stderrChan)
			if runningCommand.stderrR != nil {
				for {
					buf := make([]byte, channel.MaxPacketSize())
					n, err := runningCommand.stderrR.Read(buf)
					out := make([]byte, n)
					copy(out, buf[:n])
					stderrChan <- readResult{data: out, err: err}
					if err != nil {
						return
					}
				}
			}
		}

		go readStdout()
		go readStderr()
		go func() {
			execResultChan <- runningCommand.Wait()
			close(execResultChan)
		}()

		for {
			select {
			case stdoutResult, ok := <-stdoutChan:
				if !ok {
					// disable the channel: a select on a nil is always blocking
					stdoutChan = nil
				} else {
					buf, err := stdoutResult.data, stdoutResult.err
					// an error could be returned but still with relevant data, so first send the data
					_, err2 := channel.WriteData(buf, ssh3Messages.SSH_EXTENDED_DATA_NONE)
					if err2 != nil {
						log.Error().Msgf("could not write the pty's output in an SSH message: %+v\n", err)
						return
					}
					if err != nil && !errors.Is(err, io.EOF) {
						log.Info().Msgf("could not read the pty's output, it might have been closed by the running process: %s", err)
					}
				}

			case stderrResult, ok := <-stderrChan:
				if !ok {
					// disable the channel: a select on a nil is always blocking
					stderrChan = nil
				} else {
					buf, err := stderrResult.data, stderrResult.err
					_, err2 := channel.WriteData(buf, ssh3Messages.SSH_EXTENDED_DATA_STDERR)
					if err2 != nil {
						log.Error().Msgf("could not write the pty's output in an SSH message: %+v\n", err)
						return
					}
					if err != nil && !errors.Is(err, io.EOF) {
						log.Info().Msgf("could not read the pty's error output, it might have been closed by the running process: %s", err)
					}
				}

			case err, ok := <-execResultChan:
				if !ok {
					// disable the channel: a select on a nil is always blocking
					execResultChan = nil
				} else {
					execExitStatus = uint64(0)
					if err != nil {
						if exitError, ok := err.(*exec.ExitError); ok {
							execExitStatus = uint64(exitError.ExitCode())
						}
					}
				}
			}
			if stdoutChan == nil && stderrChan == nil && execResultChan == nil {
				err := channel.SendRequest(&ssh3Messages.ChannelRequestMessage{
					WantReply:      false,
					ChannelRequest: &ssh3Messages.ExitStatusRequest{ExitStatus: execExitStatus},
				})
				if err != nil {
					log.Error().Msgf("Could not send exit status message to the peer: %s", err)
				}
				// both channels are closed, nothing else to do, return
				return
			}
		}
	}()
	return nil
}

func newPtyReq(user *unix_util.User, policy ssh3.AuthorizationPolicy, channel ssh3.Channel, request ssh3Messages.PtyRequest, wantReply bool) error {
	if policy.NoPTY {
		return fmt.Errorf("PTY denied by authenticated identity policy")
	}
	var session *runningSession
	session, ok := runningSessions.Get(channel)
	if !ok {
		return fmt.Errorf("internal error: cannot find session for current channel")
	}

	if session.channelState != LARVAL {
		return fmt.Errorf("cannot request new pty on already established session")
	}

	if session.pty != nil {
		return fmt.Errorf("cannot request new pty on a channel with an already existing pty")
	}
	winSize := &pty.Winsize{Rows: uint16(request.CharHeight), Cols: uint16(request.CharWidth), X: uint16(request.PixelWidth), Y: uint16(request.PixelHeight)}
	pty, tty, err := pty.Open()
	if err != nil {
		return err
	}

	setWinsize(pty, request.CharWidth, request.CharHeight, request.PixelWidth, request.PixelHeight)

	session.pty = &openPty{
		pty:     pty,
		tty:     tty,
		term:    request.Term,
		winSize: winSize,
	}

	return nil
}

func newX11Req(user *unix_util.User, channel ssh3.Channel, request ssh3Messages.X11Request, wantReply bool) error {
	return fmt.Errorf("%T not implemented", request)
}

func newCommand(user *unix_util.User, channel ssh3.Channel, loginShell bool, originalCommand *string, command string, args ...string) error {
	if originalCommand != nil && strings.IndexByte(*originalCommand, 0) >= 0 {
		return fmt.Errorf("original command contains NUL")
	}
	var session *runningSession
	session, ok := runningSessions.Get(channel)
	if !ok {
		return fmt.Errorf("internal error: cannot find session for current channel")
	}

	if session.channelState != LARVAL {
		return fmt.Errorf("cannot request new shell on already established session")
	}

	env := ""
	if session.pty != nil {
		env = fmt.Sprintf("TERM=%s", session.pty.term)
	}

	var stdoutR, stderrR, stdinR io.Reader
	var stdoutW, stderrW, stdinW io.Writer
	var err error = nil
	var cmd *exec.Cmd

	if session.pty != nil {
		stdoutW = session.pty.tty
		stderrW = session.pty.tty
		stdinR = session.pty.tty

		stdoutR = session.pty.pty
		stderrR = nil
		stdinW = session.pty.pty
		cmd, _, _, _, err = user.CreateCommand(env, stdoutW, stderrW, stdinR, loginShell, command, args...)
	} else {
		stdoutR, stdoutW, err = os.Pipe()
		if err != nil {
			return err
		}
		stderrR, stderrW, err = os.Pipe()
		if err != nil {
			return err
		}
		stdinR, stdinW, err = os.Pipe()
		if err != nil {
			return err
		}
		cmd, stdoutR, stderrR, stdinW, err = user.CreateCommandPipeOutput(env, loginShell, command, args...)
	}

	if err != nil {
		return err
	}
	if originalCommand != nil {
		cmd.Env = append(cmd.Env, "SSH_ORIGINAL_COMMAND="+*originalCommand)
	}

	runningCommand := &runningCommand{
		Cmd:     *cmd,
		stdoutR: stdoutR,
		stderrR: stderrR,
		stdinW:  stdinW,
	}

	session.runningCmd = runningCommand

	session.channelState = OPEN

	return execCmdInBackground(channel, session.pty, user, session.runningCmd, session.authAgentSocketPath)
}

func newShellReq(user *unix_util.User, policy ssh3.AuthorizationPolicy, channel ssh3.Channel, wantReply bool) error {
	if policy.HasForceCommand {
		originalCommand := ""
		return newCommand(user, channel, false, &originalCommand, user.Shell, "-c", policy.ForceCommand)
	}
	return newCommand(user, channel, true, nil, user.Shell)
}

// similar behaviour to OpenSSH; exec requests are just pasted in the user's shell
func newCommandInShellReq(user *unix_util.User, policy ssh3.AuthorizationPolicy, channel ssh3.Channel, wantReply bool, command string) error {
	if policy.HasForceCommand {
		return newCommand(user, channel, false, &command, user.Shell, "-c", policy.ForceCommand)
	}
	return newCommand(user, channel, false, nil, user.Shell, "-c", command)
}

func newSubsystemReq(user *unix_util.User, channel ssh3.Channel, request ssh3Messages.SubsystemRequest, wantReply bool) error {
	return fmt.Errorf("%T not implemented", request)
}

func newWindowChangeReq(user *unix_util.User, channel ssh3.Channel, request ssh3Messages.WindowChangeRequest, wantReply bool) error {
	return fmt.Errorf("%T not implemented", request)
}

func newSignalReq(user *unix_util.User, channel ssh3.Channel, request ssh3Messages.SignalRequest, wantReply bool) error {
	runningSession, ok := runningSessions.Get(channel)
	if !ok {
		return fmt.Errorf("could not find running session for channel %d (conv %d)", channel.ChannelID(), channel.ConversationID())
	}

	if runningSession.channelState == LARVAL {
		return fmt.Errorf("cannot send signal for channel in LARVAL state (channel %d, conv %d)", channel.ChannelID(), channel.ConversationID())
	}

	switch channel.ChannelType() {
	case "session":
		if runningSession.runningCmd == nil {
			return fmt.Errorf("there is no running command on Channel %d (conv %d) to feed the received data", channel.ChannelID(), channel.ConversationID())
		}
		signal, ok := signals["SIG"+request.SignalNameWithoutSig]
		if !ok {
			return fmt.Errorf("unhandled signal SIG%s", request.SignalNameWithoutSig)
		}
		runningSession.runningCmd.Process.Signal(signal)
	default:
		return fmt.Errorf("channel type %s not implemented", channel.ChannelType())
	}
	return nil
}

func newExitStatusReq(user *unix_util.User, channel ssh3.Channel, request ssh3Messages.ExitStatusRequest, wantReply bool) error {
	return fmt.Errorf("%T not implemented", request)
}

func newExitSignalReq(user *unix_util.User, channel ssh3.Channel, request ssh3Messages.ExitSignalRequest, wantReply bool) error {
	return fmt.Errorf("%T not implemented", request)
}

func handleUDPForwardingChannel(ctx context.Context, user *unix_util.User, conv *ssh3.Conversation, channel *ssh3.UDPForwardingChannelImpl) error {
	if !conv.AuthorizationPolicy().CanOpen(channel.RemoteAddr.IP, channel.RemoteAddr.Port) {
		return fmt.Errorf("UDP forwarding to %s denied by authenticated identity policy", channel.RemoteAddr)
	}
	var directionReservation *ssh3.MulticastDirectionReservation
	if channel.RemoteAddr.IP.IsMulticast() {
		var err error
		directionReservation, err = conv.ReserveMulticastDirection(channel.RemoteAddr, ssh3.MulticastPublish)
		if err != nil {
			return err
		}
		defer directionReservation.Rollback()
	}
	if user.Uid > uint64(^uint32(0)) {
		return fmt.Errorf("authenticated uid %d exceeds helper protocol", user.Uid)
	}
	conn, err := dialIdentityUDP(uint32(user.Uid), channel.SourcePort, channel.RemoteAddr)
	if err != nil {
		return err
	}
	if directionReservation != nil {
		if err := directionReservation.Commit(); err != nil {
			conn.Close()
			return fmt.Errorf("commit multicast publish direction for %s: %w", channel.RemoteAddr, err)
		}
	}
	forwardUDPInBackground(ctx, channel, conn)
	return nil
}

func handleTCPForwardingChannel(ctx context.Context, user *unix_util.User, conv *ssh3.Conversation, channel *ssh3.TCPForwardingChannelImpl) error {
	if !conv.AuthorizationPolicy().CanOpen(channel.RemoteAddr.IP, channel.RemoteAddr.Port) {
		return fmt.Errorf("TCP forwarding to %s denied by authenticated identity policy", channel.RemoteAddr)
	}
	if user.Uid > uint64(^uint32(0)) {
		return fmt.Errorf("authenticated uid %d exceeds helper protocol", user.Uid)
	}
	conn, err := dialIdentityTCP(uint32(user.Uid), channel.SourcePort, channel.RemoteAddr)
	if err != nil {
		return err
	}
	forwardTCPInBackground(ctx, channel, conn)
	return nil
}

// Wire-protocol for the reverse-forward setup acknowledgement.  After
// receiving a request-reverse-{tcp,udp} channel the server attempts to open
// the requested listener and immediately writes a single status byte back to
// the client on the same channel using the ssh3.ReverseSetupAck{OK,Fail}
// constants (see channel.go).
//
// writeReverseSetupAck sends one such status message.  The caller is
// responsible for tearing down any resources (listener, channel) if the
// write fails: a successful Listen* followed by a failed ack write means
// the client has timed us out and the listener would otherwise be orphaned
// on this side.
type reverseSetupChannel interface {
	WriteData([]byte, ssh3Messages.SSHDataType) (int, error)
	Close()
}

func writeReverseSetupAck(channel reverseSetupChannel, status byte, reason string) error {
	buf := append([]byte{status}, []byte(reason)...)
	if _, err := channel.WriteData(buf, ssh3Messages.SSH_EXTENDED_DATA_NONE); err != nil {
		return fmt.Errorf("write reverse-forward setup ack: %w", err)
	}
	return nil
}

// acknowledgeReverseSetup completes the one-message setup exchange. The
// listener has its own conversation-scoped lifetime; retaining this request
// channel after a successful acknowledgement would only leak it in the
// conversation's channel registry.
func acknowledgeReverseSetup(channel reverseSetupChannel) error {
	if err := writeReverseSetupAck(channel, ssh3.ReverseSetupAckOK, ""); err != nil {
		return err
	}
	channel.Close()
	return nil
}

type reverseTCPListener interface {
	AcceptTCP() (*net.TCPConn, error)
	Close() error
}

// serveTCPReverseListener owns listener for exactly the lifetime of ctx (or
// until the accept loop fails). Closing is guarded because context
// cancellation and an accept failure can happen concurrently.
func serveTCPReverseListener(ctx context.Context, localAddr *net.TCPAddr, listener reverseTCPListener, handleConn func(*net.TCPConn) error) {
	var closeOnce sync.Once
	closeListener := func() {
		closeOnce.Do(func() { _ = listener.Close() })
	}
	stopContextClose := context.AfterFunc(ctx, closeListener)
	defer func() {
		stopContextClose()
		closeListener()
	}()

	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				log.Error().Msgf("could not accept on TCP listener %s: %s", localAddr, err)
			}
			return
		}
		if err := handleConn(conn); err != nil {
			conn.Close()
			log.Error().Msgf("could not handle connection on reverse TCP listener %s: %s", localAddr, err)
			return
		}
	}
}

// Copied from client.go ForwardTCP()
func handleTCPReverseForwardingChannel(ctx context.Context, user *unix_util.User, conv *ssh3.Conversation, channel *ssh3.TCPReverseForwardingChannelImpl) error {
	if !conv.AuthorizationPolicy().CanListen(channel.LocalAddr.IP, channel.LocalAddr.Port) {
		err := fmt.Errorf("reverse TCP listener %s denied by authenticated identity policy", channel.LocalAddr)
		_ = writeReverseSetupAck(channel, ssh3.ReverseSetupAckFail, err.Error())
		channel.Close()
		return err
	}
	if user.Uid > uint64(^uint32(0)) {
		return fmt.Errorf("authenticated uid %d exceeds helper protocol", user.Uid)
	}
	conn, err := listenIdentityTCP(uint32(user.Uid), channel.LocalAddr)
	if err != nil {
		log.Error().Msgf("could not listen on TCP %s: %s", channel.LocalAddr, err)
		// Best-effort: tell the client why we are giving up.  We do not
		// care if this ack write also fails - the channel is about to
		// be closed and the client will see EOF.
		_ = writeReverseSetupAck(channel, ssh3.ReverseSetupAckFail, fmt.Sprintf("listen tcp %s: %s", channel.LocalAddr, err))
		channel.Close()
		return err
	}
	if ackErr := acknowledgeReverseSetup(channel); ackErr != nil {
		// We successfully opened the listener but the client is no
		// longer there to receive our confirmation (e.g. it hit its
		// own ack timeout).  Closing the listener here prevents a
		// resource leak: without this, the socket would stay bound
		// and silently accept connections that nobody would ever
		// relay through the QUIC tunnel.
		log.Error().Msgf("reverse TCP %s: ack write failed, closing orphan listener: %s", channel.LocalAddr, ackErr)
		conn.Close()
		channel.Close()
		return ackErr
	}

	go serveTCPReverseListener(ctx, channel.LocalAddr, conn, func(conn *net.TCPConn) error {
		peer, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || peer.IP.To4() != nil || peer.IP.To16() == nil || peer.Port == 0 {
			conn.Close()
			log.Error().Msgf("CMXsafe reverse TCP requires an observed IPv6 peer tuple, got %v", conn.RemoteAddr())
			return nil
		}
		forwardingChannel, err := conv.OpenTCPReverseForwardingChannel(30000, 10, channel.LocalAddr, peer)
		if err != nil {
			return fmt.Errorf("open new TCP reverse forwarding channel: %w", err)
		}
		forwardReverseTCPInBackground(ctx, forwardingChannel, conn)
		return nil
	})
	return nil
}

const (
	maxUDPReverseSources                        = 256
	udpReverseSourceIdleTimeout                 = 2 * time.Minute
	maxMulticastReverseListenersPerConversation = 64
)

var (
	errUDPReverseSourceLimit             = errors.New("reverse UDP source limit reached")
	errUDPReverseForwardingsClosed       = errors.New("reverse UDP forwarding set is closed")
	errMulticastReverseListenerDuplicate = errors.New("multicast reverse listener already exists in this conversation")
	errMulticastReverseListenerLimit     = errors.New("multicast reverse listener limit reached")
)

type multicastReverseListenerRegistry struct {
	mu      sync.Mutex
	max     int
	entries map[string]struct{}
}

func newMulticastReverseListenerRegistry(max int) *multicastReverseListenerRegistry {
	return &multicastReverseListenerRegistry{max: max, entries: make(map[string]struct{})}
}

func (registry *multicastReverseListenerRegistry) reserve(address *net.UDPAddr) (string, error) {
	if address == nil || !address.IP.IsMulticast() {
		return "", errors.New("multicast listener reservation requires a multicast address")
	}
	key := address.String()
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, exists := registry.entries[key]; exists {
		return "", fmt.Errorf("%w: %s", errMulticastReverseListenerDuplicate, key)
	}
	if len(registry.entries) >= registry.max {
		return "", fmt.Errorf("%w: maximum %d", errMulticastReverseListenerLimit, registry.max)
	}
	registry.entries[key] = struct{}{}
	return key, nil
}

func (registry *multicastReverseListenerRegistry) release(key string) {
	if key == "" {
		return
	}
	registry.mu.Lock()
	delete(registry.entries, key)
	registry.mu.Unlock()
}

type reverseUDPPacketConn interface {
	ReadFromUDP([]byte) (int, *net.UDPAddr, error)
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
	Close() error
}

type reverseUDPDatagramChannel interface {
	ReceiveDatagram(context.Context) ([]byte, error)
	SendDatagram([]byte) error
	Close()
}

type reverseUDPForwarding struct {
	channel      reverseUDPDatagramChannel
	lastActivity time.Time
	closeOnce    sync.Once
}

func (forwarding *reverseUDPForwarding) close() {
	forwarding.closeOnce.Do(forwarding.channel.Close)
}

// reverseUDPForwardingSet bounds all peer-specific channels owned by one
// reverse listener. A peer can disappear concurrently with the read loop, so
// removals are conditional on the exact forwarding instance.
type reverseUDPForwardingSet struct {
	mu          sync.Mutex
	max         int
	idleTimeout time.Duration
	closed      bool
	bySource    map[string]*reverseUDPForwarding
}

func newReverseUDPForwardingSet(max int) *reverseUDPForwardingSet {
	return newReverseUDPForwardingSetWithIdleTimeout(max, udpReverseSourceIdleTimeout)
}

func newReverseUDPForwardingSetWithIdleTimeout(max int, idleTimeout time.Duration) *reverseUDPForwardingSet {
	return &reverseUDPForwardingSet{
		max:         max,
		idleTimeout: idleTimeout,
		bySource:    make(map[string]*reverseUDPForwarding),
	}
}

func (set *reverseUDPForwardingSet) get(source string) (*reverseUDPForwarding, bool) {
	set.mu.Lock()
	defer set.mu.Unlock()
	forwarding, ok := set.bySource[source]
	if ok {
		forwarding.lastActivity = time.Now()
	}
	return forwarding, ok
}

func (set *reverseUDPForwardingSet) touch(source string, expected *reverseUDPForwarding) bool {
	set.mu.Lock()
	defer set.mu.Unlock()
	forwarding, ok := set.bySource[source]
	if !ok || forwarding != expected {
		return false
	}
	forwarding.lastActivity = time.Now()
	return true
}

func (set *reverseUDPForwardingSet) expireIdle(now time.Time) {
	set.mu.Lock()
	if set.closed || set.idleTimeout <= 0 {
		set.mu.Unlock()
		return
	}
	expired := make([]*reverseUDPForwarding, 0)
	for source, forwarding := range set.bySource {
		if now.Sub(forwarding.lastActivity) >= set.idleTimeout {
			delete(set.bySource, source)
			expired = append(expired, forwarding)
		}
	}
	set.mu.Unlock()
	for _, forwarding := range expired {
		forwarding.close()
	}
}

func (set *reverseUDPForwardingSet) hasCapacity() error {
	set.expireIdle(time.Now())
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.closed {
		return errUDPReverseForwardingsClosed
	}
	if len(set.bySource) >= set.max {
		return errUDPReverseSourceLimit
	}
	return nil
}

func (set *reverseUDPForwardingSet) add(source string, channel reverseUDPDatagramChannel) (*reverseUDPForwarding, error) {
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.closed {
		return nil, errUDPReverseForwardingsClosed
	}
	if forwarding, ok := set.bySource[source]; ok {
		return forwarding, nil
	}
	if len(set.bySource) >= set.max {
		return nil, errUDPReverseSourceLimit
	}
	forwarding := &reverseUDPForwarding{channel: channel, lastActivity: time.Now()}
	set.bySource[source] = forwarding
	return forwarding, nil
}

func (set *reverseUDPForwardingSet) remove(source string, expected *reverseUDPForwarding) {
	set.mu.Lock()
	forwarding, ok := set.bySource[source]
	if ok && forwarding == expected {
		delete(set.bySource, source)
	} else {
		forwarding = nil
	}
	set.mu.Unlock()
	if forwarding != nil {
		forwarding.close()
	}
}

func (set *reverseUDPForwardingSet) closeAll() {
	set.mu.Lock()
	set.closed = true
	forwardings := make([]*reverseUDPForwarding, 0, len(set.bySource))
	for source, forwarding := range set.bySource {
		forwardings = append(forwardings, forwarding)
		delete(set.bySource, source)
	}
	set.mu.Unlock()
	for _, forwarding := range forwardings {
		forwarding.close()
	}
}

// serveUDPReverseListener owns conn, every peer-specific SSH3 channel and all
// of their goroutines for exactly the lifetime of ctx (or until the socket
// fails). This is especially important for multicast joins: closing conn is
// what removes the kernel membership when an authenticated session ends.
func serveUDPReverseListener(
	ctx context.Context,
	localAddr *net.UDPAddr,
	conn reverseUDPPacketConn,
	openChannel func(*net.UDPAddr) (reverseUDPDatagramChannel, error),
) {
	runCtx, cancel := context.WithCancel(ctx)
	forwardings := newReverseUDPForwardingSet(maxUDPReverseSources)
	var goroutines sync.WaitGroup
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() { _ = conn.Close() })
	}
	stopContextClose := context.AfterFunc(runCtx, closeConn)
	defer func() {
		cancel()
		stopContextClose()
		closeConn()
		forwardings.closeAll()
		goroutines.Wait()
	}()

	buf := make([]byte, 1500)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if runCtx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				log.Error().Msgf("could not read on reverse UDP socket %s: %s", localAddr, err)
			}
			return
		}
		if addr.IP.To4() != nil || addr.IP.To16() == nil || addr.Port == 0 {
			log.Error().Msgf("CMXsafe reverse UDP requires an observed IPv6 peer tuple, got %v", addr)
			continue
		}

		// Do not retain memory owned by the net package beyond this iteration.
		peer := &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
		source := peer.String()
		forwarding, ok := forwardings.get(source)
		if !ok {
			if err := forwardings.hasCapacity(); err != nil {
				if errors.Is(err, errUDPReverseSourceLimit) {
					log.Warn().Int("max_sources", maxUDPReverseSources).
						Msgf("dropping datagram from new reverse UDP source %s", source)
					continue
				}
				return
			}

			channel, err := openChannel(peer)
			if err != nil {
				log.Error().Msgf("could not open new UDP reverse forwarding channel: %s", err)
				return
			}
			forwarding, err = forwardings.add(source, channel)
			if err != nil {
				channel.Close()
				if errors.Is(err, errUDPReverseSourceLimit) {
					continue
				}
				return
			}

			goroutines.Add(1)
			go func(source string, peer *net.UDPAddr, forwarding *reverseUDPForwarding) {
				defer goroutines.Done()
				defer forwardings.remove(source, forwarding)
				for {
					dgram, err := forwarding.channel.ReceiveDatagram(runCtx)
					if err != nil {
						if runCtx.Err() == nil {
							log.Error().Msgf("could not receive datagram on reverse UDP channel: %s", err)
						}
						return
					}
					if !forwardings.touch(source, forwarding) {
						return
					}
					if _, err := conn.WriteToUDP(dgram, peer); err != nil {
						if runCtx.Err() == nil && !errors.Is(err, net.ErrClosed) {
							log.Error().Msgf("could not write datagram on reverse UDP socket: %s", err)
						}
						return
					}
				}
			}(source, peer, forwarding)
		}

		if err := forwarding.channel.SendDatagram(buf[:n]); err != nil {
			if dropOversizedDatagram(err) {
				continue
			}
			forwardings.remove(source, forwarding)
			log.Error().Msgf("could not send reverse UDP datagram: %s", err)
			return
		}
	}
}

func handleUDPReverseForwardingChannel(ctx context.Context, user *unix_util.User, conv *ssh3.Conversation, multicastListeners *multicastReverseListenerRegistry, ch *ssh3.UDPReverseForwardingChannelImpl) error {
	if !conv.AuthorizationPolicy().CanListen(ch.LocalAddr.IP, ch.LocalAddr.Port) {
		err := fmt.Errorf("reverse UDP listener %s denied by authenticated identity policy", ch.LocalAddr)
		_ = writeReverseSetupAck(ch, ssh3.ReverseSetupAckFail, err.Error())
		ch.Close()
		return err
	}
	if user.Uid > uint64(^uint32(0)) {
		return fmt.Errorf("authenticated uid %d exceeds helper protocol", user.Uid)
	}
	var multicastReservation string
	var directionReservation *ssh3.MulticastDirectionReservation
	if ch.LocalAddr != nil && ch.LocalAddr.IP.IsMulticast() {
		var err error
		directionReservation, err = conv.ReserveMulticastDirection(ch.LocalAddr, ssh3.MulticastSubscribe)
		if err != nil {
			_ = writeReverseSetupAck(ch, ssh3.ReverseSetupAckFail, err.Error())
			ch.Close()
			return err
		}
		defer directionReservation.Rollback()
		multicastReservation, err = multicastListeners.reserve(ch.LocalAddr)
		if err != nil {
			_ = writeReverseSetupAck(ch, ssh3.ReverseSetupAckFail, err.Error())
			ch.Close()
			return err
		}
	}
	reservationOwnedByHandler := multicastReservation != ""
	defer func() {
		if reservationOwnedByHandler {
			multicastListeners.release(multicastReservation)
		}
	}()
	var conn *net.UDPConn
	var err error
	if ch.LocalAddr != nil && ch.LocalAddr.IP.IsMulticast() {
		conn, err = bindIdentityUDPMulticast(uint32(user.Uid), ch.LocalAddr)
	} else {
		conn, err = bindIdentityUDP(uint32(user.Uid), ch.LocalAddr)
	}
	if err != nil {
		log.Error().Msgf("could not listen on UDP %s: %s", ch.LocalAddr, err)
		_ = writeReverseSetupAck(ch, ssh3.ReverseSetupAckFail, fmt.Sprintf("listen udp %s: %s", ch.LocalAddr, err))
		ch.Close()
		return err
	}
	if ackErr := acknowledgeReverseSetup(ch); ackErr != nil {
		// See handleTCPReverseForwardingChannel for the rationale: a
		// successful Listen followed by a failed ack write must not
		// leave the listener bound on this side.
		log.Error().Msgf("reverse UDP %s: ack write failed, closing orphan listener: %s", ch.LocalAddr, ackErr)
		conn.Close()
		ch.Close()
		return ackErr
	}
	if directionReservation != nil {
		if err := directionReservation.Commit(); err != nil {
			conn.Close()
			ch.Close()
			return fmt.Errorf("commit multicast subscribe direction for %s: %w", ch.LocalAddr, err)
		}
	}
	go func() {
		defer multicastListeners.release(multicastReservation)
		serveUDPReverseListener(ctx, ch.LocalAddr, conn, func(addr *net.UDPAddr) (reverseUDPDatagramChannel, error) {
			return conv.OpenUDPReverseForwardingChannel(30000, 10, ch.LocalAddr, addr)
		})
	}()
	reservationOwnedByHandler = false
	return nil
}

func newDataReq(user *unix_util.User, channel ssh3.Channel, request ssh3Messages.DataOrExtendedDataMessage) error {
	runningSession, ok := runningSessions.Get(channel)
	if !ok {
		return fmt.Errorf("could not find running session for channel %d (conv %d)", channel.ChannelID(), channel.ConversationID())
	}

	if runningSession.channelState == LARVAL {
		return fmt.Errorf("cannot receive data for channel in LARVAL state (channel %d, conv %d)", channel.ChannelID(), channel.ConversationID())
	}

	switch channel.ChannelType() {
	case "session":
		if runningSession.runningCmd == nil {
			return fmt.Errorf("there is no running command on Channel %d (conv %d) to feed the received data", channel.ChannelID(), channel.ConversationID())
		}
		switch request.DataType {
		case ssh3Messages.SSH_EXTENDED_DATA_NONE:
			runningSession.runningCmd.stdinW.Write([]byte(request.Data))
		default:
			return fmt.Errorf("extended data type forbidden server PTY")
		}
	default:
		return fmt.Errorf("channel type %s not implemented", channel.ChannelType())
	}
	return nil
}

func handleAuthAgentSocketConn(conn net.Conn, conversation *ssh3.Conversation) {
	channel, err := conversation.OpenChannel("agent-connection", 30000, 10)
	if err != nil {
		log.Error().Msgf("could not open channel from server: %s", err.Error())
		return
	}
	go func() {
		defer channel.Close()
		buf := make([]byte, channel.MaxPacketSize())
		for {
			n, err := conn.Read(buf)
			if err != nil {
				log.Info().Msgf("could not read data socket %d: %s", channel.ChannelID(), err.Error())
				return
			}
			_, err = channel.WriteData(buf[:n], ssh3Messages.SSH_EXTENDED_DATA_NONE)
			if err != nil {
				log.Info().Msgf("could not write data on agent channel %d: %s", channel.ChannelID(), err.Error())
				return
			}
		}
	}()
	for {
		genericMessage, err := channel.NextMessage()
		if err != nil {
			log.Error().Msgf("could not get data from channel %d: %s", channel.ChannelID(), err.Error())
			return
		}
		switch message := genericMessage.(type) {
		case *ssh3Messages.DataOrExtendedDataMessage:
			_, err := conn.Write([]byte(message.Data))
			if err != nil {
				log.Error().Msgf("could not write data to channel %d: %s", channel.ChannelID(), err.Error())
				return
			}
		default:
			log.Error().Msgf("unhandled message type on agent channel %T", message)
			return
		}
	}
}

func listenAndAcceptAuthSockets(cancel context.CancelCauseFunc, conversation *ssh3.Conversation, listener net.Listener, maxSSHPacketSize uint64) {
	defer cancel(nil)
	defer listener.Close()
	for {
		log.Debug().Msg("waiting for new agent connections to forward")
		conn, err := listener.Accept()
		if err != nil {
			log.Error().Msgf("error while listening for agent connections: %s", err.Error())
			cancel(err)
			return
		}
		// new ssh agent client
		go handleAuthAgentSocketConn(conn, conversation)
	}
}

func openAgentSocketAndForwardAgent(parent context.Context, conv *ssh3.Conversation, user *unix_util.User) (string, error) {
	ctx, cancel := context.WithCancelCause(parent)
	sockPath, err := unix_util.NewUnixSocketPath()
	if err != nil {
		cancel(err)
		return "", err
	}

	var listener net.ListenConfig
	agentSock, err := listener.Listen(ctx, "unix", sockPath)
	if err != nil {
		log.Error().Msgf("could not listen on agent socket: %s", err.Error())
		cancel(err)
		return "", err
	}

	sockDir := path.Dir(sockPath)
	err = os.Chown(sockDir, int(user.Uid), int(user.Gid))
	if err != nil {
		log.Error().Msgf("could chown the directory of the listening socket at %s: %s", sockPath, err.Error())
		cancel(err)
		return "", err
	}
	err = os.Chown(sockPath, int(user.Uid), int(user.Gid))
	if err != nil {
		log.Error().Msgf("could chown the listening socket at %s: %s", sockPath, err.Error())
		cancel(err)
		return "", err
	}

	go listenAndAcceptAuthSockets(cancel, conv, agentSock, 30000)
	return sockPath, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return !os.IsNotExist(err)
}

type autogenCertificates []string

func (i *autogenCertificates) String() string {
	return fmt.Sprint(*i)
}

func (i *autogenCertificates) Set(value string) error {
	*i = append(*i, value)
	return nil
}

func ServerMain() int {
	bindAddr := flag.String("bind", "[::]:443", "the address:port pair to listen to, e.g. 0.0.0.0:443")
	verbose := flag.Bool("v", false, "verbose mode, if set")
	displayVersion := flag.Bool("version", false, "if set, displays the software version on standard output and exit")
	urlPath := flag.String("url-path", "/ssh3-term", "the secret URL path on which the ssh3 server listens")
	generateSelfSignedCert := flag.Bool("generate-selfsigned-cert", false, "if set, generates a self-self-signed cerificate and key "+
		"that will be stored at the paths indicated by the -cert and -key args (they must not already exist)")
	certPath := flag.String("cert", "./cert.pem", "the filename of the server certificate (or fullchain)")
	keyPath := flag.String("key", "./priv.key", "the filename of the certificate private key")
	cmxsafeGatewayName := flag.String("cmxsafe-gateway-name", "", "logical CMXsafe gateway name; enables strict direct-trust TLS mode")
	cmxsafeSessionStartHook := flag.String("cmxsafe-session-start-hook", "", "absolute executable path invoked after CMXsafe authentication and before accepting channels")
	cmxsafeSessionEndHook := flag.String("cmxsafe-session-end-hook", "", "absolute executable path invoked once when a CMXsafe conversation ends")
	cmxsafeSessionHookTimeout := flag.Duration("cmxsafe-session-hook-timeout", 5*time.Second, "maximum runtime for each CMXsafe session hook")
	var autogenCertificates autogenCertificates
	flag.Var(&autogenCertificates, "generate-public-cert", "Automatically produce and use a valid public certificate using"+
		"Let's Encrypt for the provided domain name. The flag can be used several times to generate several certificates."+
		"If certificates have already been generated previously using this flag, "+
		"they will simply be reused without being regenerated. The public certificates are automatically renewed as long as the "+
		"server is running. Automatically-generated IP public certificates are not available yet.")
	enablePasswordLogin := false
	if unix_util.PasswordAuthAvailable() {
		flag.BoolVar(&enablePasswordLogin, "enable-password-login", false, "if set, enable password authentication (disabled by default)")
	}
	flag.Parse()
	if err := validateCMXsafeSessionHookConfiguration(*cmxsafeGatewayName, *cmxsafeSessionStartHook, *cmxsafeSessionEndHook, *cmxsafeSessionHookTimeout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return -1
	}
	if *cmxsafeGatewayName != "" && (*generateSelfSignedCert || len(autogenCertificates) != 0) {
		fmt.Fprintln(os.Stderr, "CMXsafe gateway mode requires an explicitly provisioned -cert/-key pair and cannot generate certificates")
		return -1
	}

	if *displayVersion {
		fmt.Fprintln(os.Stdout, filepath.Base(os.Args[0]), "version", ssh3.GetCurrentSoftwareVersion())
		return 0
	}

	internal.CloseClientPluginsRegistry()
	internal.CloseServerPluginsRegistry()

	if !enablePasswordLogin {
		fmt.Fprintln(os.Stderr, "password login is disabled")
	}

	certPathExists := fileExists(*certPath)
	keyPathExists := fileExists(*keyPath)

	// handle bad case where one of the cert or key path is valid but not the other
	badCertificatesConf := (certPathExists && !keyPathExists) ||
		(!certPathExists && keyPathExists) ||
		(!certPathExists && !keyPathExists && !*generateSelfSignedCert && len(autogenCertificates) == 0) // no certificate available whatsoever

	if badCertificatesConf {
		if !certPathExists {
			fmt.Fprintf(os.Stderr, "the \"%s\" certificate file does not exist\n", *certPath)
		}
		if !keyPathExists {
			fmt.Fprintf(os.Stderr, "the \"%s\" certificate private key file does not exist\n", *keyPath)
		}
		fmt.Fprintln(os.Stderr, "No certificate available for the QUIC connection.")
		fmt.Fprintln(os.Stderr, "If you have no certificate and want a security comparable to traditional SSH host keys, "+
			"you can generate a self-signed certificate using the -generate-selfsigned-cert arg or using the following script:")
		fmt.Fprintln(os.Stderr, "https://github.com/francoismichel/ssh3/blob/main/generate_openssl_selfsigned_certificate.sh")
		return -1
	} else if *generateSelfSignedCert {
		if certPathExists {
			fmt.Fprintf(os.Stderr, "asked for generating a certificate but the \"%s\" file already exists\n", *certPath)
		}
		if keyPathExists {
			fmt.Fprintf(os.Stderr, "asked for generating a private key but the \"%s\" file already exists\n", *keyPath)
		}
		if certPathExists || keyPathExists {
			return -1
		}
		pubkey, privkey, err := util.GenerateKey()
		if err != nil {
			fmt.Fprintf(os.Stderr, "could not generate private key: %s\n", err)
			return -1
		}
		cert, err := util.GenerateCert(privkey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "could not generate certificate: %s\n", err)
			return -1
		}

		err = util.DumpCertAndKeyToFiles(cert, pubkey, privkey, *certPath, *keyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "could not save certificate and key to files: %s\n", err)
			return -1
		}

		certPathExists = true
		keyPathExists = true
	}

	if *verbose {
		log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
		util.ConfigureLogger("debug")
	} else {
		util.ConfigureLogger(os.Getenv("SSH3_LOG_LEVEL"))

		logFileName := os.Getenv("SSH3_LOG_FILE")
		if logFileName == "" {
			logFileName = "/var/log/ssh3.log"
		}
		logFile, err := os.OpenFile(logFileName, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot open log file %s: %s\n", logFileName, err.Error())
			return -1
		}
		log.Logger = log.Output(logFile)
	}

	tlsConfig := &tls.Config{}
	if len(autogenCertificates) > 0 {
		var zapLevel zapcore.Level
		switch zerolog.GlobalLevel() {
		case zerolog.TraceLevel:
			fallthrough
		case zerolog.DebugLevel:
			zapLevel = zap.DebugLevel
		case zerolog.InfoLevel:
			zapLevel = zap.InfoLevel
		case zerolog.WarnLevel:
			zapLevel = zap.WarnLevel
		case zerolog.ErrorLevel:
			zapLevel = zap.ErrorLevel
		}
		certmagic.Default.Logger = zap.New(zapcore.NewCore(
			zapcore.NewConsoleEncoder(zap.NewProductionEncoderConfig()),
			os.Stderr,
			zapLevel,
		))
		certmagic.Default.Logger = certmagic.Default.Logger.Named("github.com/caddyserver/certmagic")

		var err error
		fmt.Fprintln(os.Stderr, "Generate public certificates...")
		tlsConfig, err = certmagic.TLS(autogenCertificates)
		if err != nil {
			fmt.Fprintf(os.Stderr, "could not generate public certificates: %s\n", err)
			return -1
		}
		fmt.Fprintln(os.Stderr, "Successfully generated public certificates")
	}

	if certPathExists && keyPathExists {
		certificate, err := tls.LoadX509KeyPair(*certPath, *keyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Could not load -cert and -key pair: %s\n", err)
			return -1
		}
		if *cmxsafeGatewayName != "" {
			if err := validateGatewayServerKeyPair(certificate, *cmxsafeGatewayName, time.Now()); err != nil {
				fmt.Fprintf(os.Stderr, "invalid CMXsafe gateway certificate: %s\n", err)
				return -1
			}
			tlsConfig.MinVersion = tls.VersionTLS13
			tlsConfig.MaxVersion = tls.VersionTLS13
		}
		tlsConfig.Certificates = append(tlsConfig.Certificates, certificate)
	}

	log.Debug().Msgf("version %s", ssh3.GetCurrentSoftwareVersion())

	quicConf := &quic.Config{
		Allow0RTT:             false,
		KeepAlivePeriod:       1 * time.Second,
		EnableDatagrams:       true,
		MaxIncomingStreams:    10000, // client-initiated bidi streams allowed
		MaxIncomingUniStreams: 10000, // client-initiated uni streams allowed
	}

	var err error

	server := http3.Server{
		Handler:         nil,
		Addr:            *bindAddr,
		QUICConfig:      quicConf,
		EnableDatagrams: true,
		TLSConfig:       tlsConfig,
	}

	mux := http.NewServeMux()
	sessionHooks, err := newCMXsafeSessionHooks(*cmxsafeSessionStartHook, *cmxsafeSessionEndHook, *cmxsafeSessionHookTimeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return -1
	}
	ssh3Server := ssh3.NewServer(30000, 10, &server, func(authenticatedUsername string, conv *ssh3.Conversation) error {
		authenticatedUser, err := unix_util.GetUser(authenticatedUsername)
		if err != nil {
			return err
		}
		authorizationPolicy := conv.AuthorizationPolicy()
		if !authorizationPolicy.Initialized {
			return fmt.Errorf("authenticated conversation has no authorization policy")
		}
		finishSessionHooks, err := sessionHooks.begin(conv.Context(), authenticatedUsername)
		if err != nil {
			return err
		}
		defer finishSessionHooks()
		multicastListeners := newMulticastReverseListenerRegistry(maxMulticastReverseListenersPerConversation)
		for {
			channel, err := conv.AcceptChannel(conv.Context())
			if err != nil {
				return err
			}

			switch c := channel.(type) {
			case *ssh3.UDPForwardingChannelImpl:
				if err := handleUDPForwardingChannel(conv.Context(), authenticatedUser, conv, c); err != nil {
					log.Error().Err(err).Uint64("channel_id", uint64(c.ChannelID())).Msg("handle UDP forwarding channel")
					c.Close()
				}
			case *ssh3.TCPForwardingChannelImpl:
				if err := handleTCPForwardingChannel(conv.Context(), authenticatedUser, conv, c); err != nil {
					log.Error().Err(err).Uint64("channel_id", uint64(c.ChannelID())).Msg("handle TCP forwarding channel")
					c.Close()
				}
			case *ssh3.TCPReverseForwardingChannelImpl:
				if err := handleTCPReverseForwardingChannel(conv.Context(), authenticatedUser, conv, c); err != nil {
					log.Error().Err(err).Uint64("channel_id", uint64(c.ChannelID())).Msg("handle reverse TCP forwarding channel")
				}
			case *ssh3.UDPReverseForwardingChannelImpl:
				if err := handleUDPReverseForwardingChannel(conv.Context(), authenticatedUser, conv, multicastListeners, c); err != nil {
					log.Error().Err(err).Uint64("channel_id", uint64(c.ChannelID())).Msg("handle reverse UDP forwarding channel")
				}
			default:
				runningSessions.Insert(channel, &runningSession{
					channelState: LARVAL,
					pty:          nil,
					runningCmd:   nil,
				})
				go func() {
					// handle the main sessionChannel, once it ends, the whole conversation ends
					defer channel.Close()
					defer conv.Close()
					for {
						genericMessage, err := channel.NextMessage()
						if errors.Is(err, net.ErrClosed) {
							log.Debug().Msgf("the connection was closed by the application: %s", err)
							return
						} else if err != nil && !errors.Is(err, io.EOF) {
							log.Error().Msgf("error when getting message: %s", err)
							return
						}
						if genericMessage == nil {
							return
						}
						switch message := genericMessage.(type) {
						case *ssh3Messages.ChannelRequestMessage:
							switch requestMessage := message.ChannelRequest.(type) {
							case *ssh3Messages.PtyRequest:
								err = newPtyReq(authenticatedUser, authorizationPolicy, channel, *requestMessage, message.WantReply)
							case *ssh3Messages.X11Request:
								err = newX11Req(authenticatedUser, channel, *requestMessage, message.WantReply)
							case *ssh3Messages.ShellRequest:
								err = newShellReq(authenticatedUser, authorizationPolicy, channel, message.WantReply)
							case *ssh3Messages.ExecRequest:
								err = newCommandInShellReq(authenticatedUser, authorizationPolicy, channel, message.WantReply, requestMessage.Command)
							case *ssh3Messages.SubsystemRequest:
								err = newSubsystemReq(authenticatedUser, channel, *requestMessage, message.WantReply)
							case *ssh3Messages.WindowChangeRequest:
								err = newWindowChangeReq(authenticatedUser, channel, *requestMessage, message.WantReply)
							case *ssh3Messages.SignalRequest:
								err = newSignalReq(authenticatedUser, channel, *requestMessage, message.WantReply)
							case *ssh3Messages.ExitStatusRequest:
								err = newExitStatusReq(authenticatedUser, channel, *requestMessage, message.WantReply)
							case *ssh3Messages.ExitSignalRequest:
								err = newExitSignalReq(authenticatedUser, channel, *requestMessage, message.WantReply)
							}
						case *ssh3Messages.DataOrExtendedDataMessage:
							runningSession, ok := runningSessions.Get(channel)
							if ok && runningSession.channelState == LARVAL {
								if message.Data == string("forward-agent") {
									if authorizationPolicy.NoAgentForwarding {
										err = fmt.Errorf("agent forwarding denied by authenticated identity policy")
									} else {
										runningSession.authAgentSocketPath, err = openAgentSocketAndForwardAgent(conv.Context(), conv, authenticatedUser)
									}
								} else {
									// invalid data on larval state
									err = fmt.Errorf("invalid data on ssh channel with LARVAL state")
								}
							} else {
								err = newDataReq(authenticatedUser, channel, *message)
							}
						}
						if err != nil {
							log.Error().Msgf("error while processing message: %+v: %+v\n", genericMessage, err)
							return
						}
					}
				}()
			}

		}
	})
	ssh3Handler := ssh3Server.GetHTTPHandlerFunc(context.Background())
	handler, err := server_auth.HandleAuths(context.Background(), enablePasswordLogin, 30000, ssh3Handler)
	if err != nil {
		log.Error().Msgf("Could not get authentication handlers: %s", err)
		return -1
	}
	mux.HandleFunc(*urlPath, handler)
	server.Handler = mux
	outputMessage := fmt.Sprintf("Server started, listening on %s%s", *bindAddr, *urlPath)
	fmt.Fprintln(os.Stderr, outputMessage)
	log.Info().Msg(outputMessage)
	err = ssh3Server.ListenAndServe(10)

	if err != nil {
		log.Error().Msgf("error while serving HTTP connection: %s", err)
		return -1
	}

	return 0
}
