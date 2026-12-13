package cmd

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	osuser "os/user"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/francoismichel/ssh3"
	"github.com/francoismichel/ssh3/auth/oidc"
	"github.com/francoismichel/ssh3/client"
	client_config "github.com/francoismichel/ssh3/client/config"
	"github.com/francoismichel/ssh3/internal"
	"github.com/francoismichel/ssh3/util"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/ssh/agent"

	"github.com/kevinburke/ssh_config"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func homedir() string {
	user, err := osuser.Current()
	if err == nil {
		return user.HomeDir
	} else {
		return os.Getenv("HOME")
	}
}

// Prepares the QUIC connection that will be used by SSH3
// If non-nil, use udpConn as transport (can be used for proxy jump)
// Otherwise, create a UDPConn from udp://host:port
func setupQUICConnection(ctx context.Context, skipHostVerification bool, gatewayTrust *gatewayTrustBundle, keylog io.Writer, ssh3Dir string, certPool *x509.CertPool, knownHostsPath string, knownHosts ssh3.KnownHosts,
	oidcConfig []*oidc.OIDCConfig, options *client_config.Config, proxyRemoteAddr *net.UDPAddr, tty *os.File) (*quic.Conn, int) {

	var err error
	remoteAddr := proxyRemoteAddr
	if remoteAddr == nil {
		remoteAddr, err = net.ResolveUDPAddr("udp", options.URLHostnamePort())
		if err != nil {
			log.Error().Msgf("could not resolve UDP address: %s", err)
			return nil, -1
		}
	}

	netString := "udp"
	if runtime.GOOS == "darwin" {
		// on MacOS, the don't fragment (DF) bit is not set on dual-stack socket ("udp")
		// This causes quic-go to not perform MTU discovery which can prevent the proxy jump from working at all.
		// cf: - https://github.com/francoismichel/ssh3/issues/129
		//     - https://github.com/quic-go/quic-go/issues/3793
		//
		// The fix here is to not use a dual-stack socket on MacOS and detect the IP version from the resolved peer address.

		if remoteAddr.IP.To4() != nil {
			// it is a v4 address
			netString = "udp4"
		} else {
			// it is a v6 address
			netString = "udp6"
		}
	}

	udpConn, err := net.ListenUDP(netString, nil)
	if err != nil {
		log.Error().Msgf("could not create UDP connection: %s", err)
		return nil, -1
	}

	tlsConf := &tls.Config{
		RootCAs:            certPool,
		InsecureSkipVerify: skipHostVerification,
		NextProtos:         []string{http3.NextProtoH3},
		KeyLogWriter:       keylog,
		ServerName:         options.Hostname(),
	}
	if gatewayTrust != nil {
		tlsConf = gatewayTrust.tlsConfig(keylog)
	}

	var qconf quic.Config

	qconf.MaxIncomingUniStreams = 10000
	qconf.MaxIncomingStreams = 10000
	qconf.Allow0RTT = false
	qconf.EnableDatagrams = true
	qconf.KeepAlivePeriod = 1 * time.Second
	if proxyRemoteAddr != nil {
		// The inner QUIC connection is carried in SSH3 datagrams. Start at the
		// QUIC minimum so the outer connection has room for its HTTP/3 context
		// and SSH3 channel identifiers while path MTU discovery converges.
		qconf.InitialPacketSize = 1200
		qconf.DisablePathMTUDiscovery = true
	}

	if gatewayTrust == nil {
		if certs, ok := knownHosts[options.CanonicalHostFormat()]; ok {
			foundSelfsignedSSH3 := false

			for _, cert := range certs {
				certPool.AddCert(cert)
				if cert.VerifyHostname("selfsigned.ssh3") == nil {
					foundSelfsignedSSH3 = true
				}
			}

			// If no IP SAN was in the cert, then assume the self-signed cert at least matches the .ssh3 TLD
			if foundSelfsignedSSH3 {
				// Put "ssh3" as ServerName so that the TLS verification can succeed
				// Otherwise, TLS refuses to validate a certificate without IP SANs
				// if the hostname is an IP address.
				tlsConf.ServerName = "selfsigned.ssh3"
			}
		}
	}

	log.Debug().Msgf("dialing QUIC host at %s", remoteAddr)
	qClient, err := quic.DialEarly(ctx,
		udpConn,
		remoteAddr,
		tlsConf,
		&qconf)
	if err != nil {
		if gatewayTrust != nil {
			log.Error().Msgf("gateway %q failed direct certificate verification: %s", gatewayTrust.GatewayID, err)
			return nil, -1
		}
		if transportErr, ok := err.(*quic.TransportError); ok {
			if transportErr.ErrorCode.IsCryptoError() {
				log.Debug().Msgf("received QUIC crypto error on first connection attempt: %s", err)
				if tty == nil {
					log.Error().Msgf("insecure server cert in non-terminal session, aborting")
					return nil, -1
				}
				if _, ok := knownHosts[options.CanonicalHostFormat()]; ok {
					log.Error().Msgf("The server certificate cannot be verified using the one installed in %s. "+
						"If you did not change the server certificate, it could be a machine-in-the-middle attack. "+
						"TLS error: %s", knownHostsPath, err)
					log.Error().Msgf("Aborting.")
					return nil, -1
				}
				// bad certificates, let's mimic the OpenSSH's behaviour similar to host keys
				tlsConf.InsecureSkipVerify = true
				var peerCertificate *x509.Certificate
				certError := fmt.Errorf("we don't want to start a totally insecure connection")
				tlsConf.VerifyConnection = func(ctx tls.ConnectionState) error {
					peerCertificate = ctx.PeerCertificates[0]
					return certError
				}

				_, err := quic.DialEarly(ctx,
					udpConn,
					remoteAddr,
					tlsConf,
					&qconf)
				if !errors.Is(err, certError) {
					log.Error().Msgf("could not create client QUIC connection: %s", err)
					return nil, -1
				}
				// let's first check that the certificate is self-signed
				if err := peerCertificate.CheckSignatureFrom(peerCertificate); err != nil {
					log.Error().Msgf("the peer provided an unknown, insecure certificate, that is not self-signed: %s", err)
					return nil, -1
				}
				// first, carriage return
				_, _ = tty.WriteString("\r")
				_, err = tty.WriteString("Received an unknown self-signed certificate from the server.\n\r" +
					"We recommend not using self-signed certificates.\n\r" +
					"This session is vulnerable a machine-in-the-middle attack.\n\r" +
					"Certificate fingerprint: " +
					"SHA256 " + util.Sha256Fingerprint(peerCertificate.Raw) + "\n\r" +
					"Do you want to add this certificate to ~/.ssh3/known_hosts (yes/no)? ")
				if err != nil {
					log.Error().Msgf("cound not write on /dev/tty: %s", err)
					return nil, -1
				}

				answer := ""
				reader := bufio.NewReader(tty)
				for {
					answer, _ = reader.ReadString('\n')
					answer = strings.TrimSpace(answer)
					_, _ = tty.WriteString("\r") // always ensure a carriage return
					if answer == "yes" || answer == "no" {
						break
					}
					tty.WriteString("Invalid answer, answer \"yes\" or \"no\" ")
				}
				if answer == "no" {
					log.Info().Msg("Connection aborted")
					return nil, 0
				}
				if err := ssh3.AppendKnownHost(knownHostsPath, options.CanonicalHostFormat(), peerCertificate); err != nil {
					log.Error().Msgf("could not append known host to %s: %s", knownHostsPath, err)
					return nil, -1
				}
				tty.WriteString(fmt.Sprintf("Successfully added the certificate to %s, please rerun the command\n\r", knownHostsPath))
				return nil, 0
			}
		}
		log.Error().Msgf("could not establish client QUIC connection: %s", err)
		return nil, -1
	}

	return qClient, 0
}

func parseAddrPort(addrPort string) (localIP net.IP, localPort int, remoteIP net.IP, remotePort int, err error) {
	array := strings.Split(addrPort, "@")
	if len(array) != 2 {
		return nil, 0, nil, 0, fmt.Errorf("expected <port>/<ip>@<port>/<ip>, got %q", addrPort)
	}
	subarray := strings.Split(array[0], "/")
	if len(subarray) != 2 {
		return nil, 0, nil, 0, fmt.Errorf("expected <port>/<ip> on the left of '@', got %q", array[0])
	}
	localIP = net.ParseIP(subarray[1])
	if localIP == nil {
		return nil, 0, nil, 0, fmt.Errorf("could not parse IP %s", subarray[1])
	}
	localPort, err = strconv.Atoi(subarray[0])
	if err != nil {
		return nil, 0, nil, 0, fmt.Errorf("could not convert %s to int: %s", subarray[0], err)
	} else if localPort < 0 || localPort > 0xFFFF {
		return nil, 0, nil, 0, fmt.Errorf("port out of range [0, 65535]: %d", localPort)
	}
	subarray = strings.Split(array[1], "/")
	if len(subarray) != 2 {
		return nil, 0, nil, 0, fmt.Errorf("expected <port>/<ip> on the right of '@', got %q", array[1])
	}
	remoteIP = net.ParseIP(subarray[1])
	if remoteIP == nil {
		return nil, 0, nil, 0, fmt.Errorf("could not parse IP %s", subarray[1])
	}
	remotePort, err = strconv.Atoi(subarray[0])
	if err != nil {
		return nil, 0, nil, 0, fmt.Errorf("could not convert %s to int: %s", array[0], err)
	} else if remotePort < 0 || remotePort > 0xFFFF {
		return nil, 0, nil, 0, fmt.Errorf("port out of range [0, 65535]: %d", remotePort)
	}
	return localIP, localPort, remoteIP, remotePort, err
}

// stringList is a flag.Value that collects every -flag occurrence into a
// slice, so users can pass e.g.
//
//	-forward-tcp A1 -forward-tcp A2
//
// instead of being limited to a single -forward-tcp value.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ", ") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// localIPOrLoopback picks a sensible bind IP for the "local" side of a
// forward/reverse spec when the user did not explicitly specify one (the
// historical PR-148 syntax always forces a /<ip> suffix, but if the user
// gave 0.0.0.0 we still honour it).  Both arguments come from parseAddrPort
// in the order (localIP, remoteIP); the address family of localIP is aligned
// to remoteIP's, defaulting to the matching loopback if no parseable address
// was given.
func localIPOrLoopback(localIP, remoteIP net.IP) (net.IP, error) {
	if remoteIP.To4() != nil {
		if localIP.To4() != nil {
			return localIP.To4(), nil
		}
		return net.IPv4(127, 0, 0, 1), nil
	}
	if remoteIP.To16() != nil {
		if localIP.To16() != nil {
			return localIP.To16(), nil
		}
		return net.IPv6loopback, nil
	}
	return nil, fmt.Errorf("unrecognized IP length %d", len(remoteIP))
}

// tcpPair represents one parsed -forward-tcp / -reverse-tcp specification.
// The naming follows the wire-protocol convention used by ssh3:
//   - clientLocal  = address on the client side (forward: where the client
//     listens; reverse: where the client dials back to).
//   - serverRemote = address on the server side (forward: where the server
//     dials to; reverse: where the server listens).
type tcpPair struct {
	clientLocal  *net.TCPAddr
	serverRemote *net.TCPAddr
	source       string
}

type udpPair struct {
	clientLocal  *net.UDPAddr
	serverRemote *net.UDPAddr
	source       string
}

type udpForwardStarter interface {
	ForwardUDPWithInterface(context.Context, *net.UDPAddr, *net.UDPAddr, string) (*net.UDPAddr, error)
}

type udpReverseStarter interface {
	ReverseUDPWithInterface(context.Context, *net.UDPAddr, *net.UDPAddr, string) (*net.UDPAddr, error)
}

func startConfiguredUDPForward(ctx context.Context, forwarder udpForwardStarter, pair udpPair, multicastInterface string) error {
	_, err := forwarder.ForwardUDPWithInterface(ctx, pair.clientLocal, pair.serverRemote, multicastInterface)
	return err
}

func startConfiguredUDPReverse(ctx context.Context, forwarder udpReverseStarter, pair udpPair, multicastInterface string) error {
	_, err := forwarder.ReverseUDPWithInterface(ctx, pair.clientLocal, pair.serverRemote, multicastInterface)
	return err
}

func parseTCPPair(spec string) (tcpPair, error) {
	localIP, localPort, remoteIP, remotePort, err := parseAddrPort(spec)
	if err != nil {
		return tcpPair{}, err
	}
	boundLocalIP, err := localIPOrLoopback(localIP, remoteIP)
	if err != nil {
		return tcpPair{}, err
	}
	return tcpPair{
		clientLocal:  &net.TCPAddr{IP: boundLocalIP, Port: localPort},
		serverRemote: &net.TCPAddr{IP: remoteIP, Port: remotePort},
		source:       spec,
	}, nil
}

func parseUDPPair(spec string) (udpPair, error) {
	localIP, localPort, remoteIP, remotePort, err := parseAddrPort(spec)
	if err != nil {
		return udpPair{}, err
	}
	boundLocalIP, err := localIPOrLoopback(localIP, remoteIP)
	if err != nil {
		return udpPair{}, err
	}
	return udpPair{
		clientLocal:  &net.UDPAddr{IP: boundLocalIP, Port: localPort},
		serverRemote: &net.UDPAddr{IP: remoteIP, Port: remotePort},
		source:       spec,
	}, nil
}

// parseTCPPairList expands one repeated-flag value into one or more tcpPair
// values.  A single value may carry several comma-separated specs (kept for
// backwards compatibility with PR-148's "multicast" UDP syntax, also accepted
// for TCP for symmetry).
func parseTCPPairList(values []string) ([]tcpPair, error) {
	var out []tcpPair
	for _, raw := range values {
		for _, p := range strings.Split(raw, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			pair, err := parseTCPPair(p)
			if err != nil {
				return nil, fmt.Errorf("TCP forwarding spec %q: %w", p, err)
			}
			out = append(out, pair)
		}
	}
	return out, nil
}

func parseUDPPairList(values []string) ([]udpPair, error) {
	var out []udpPair
	for _, raw := range values {
		for _, p := range strings.Split(raw, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			pair, err := parseUDPPair(p)
			if err != nil {
				return nil, fmt.Errorf("UDP forwarding spec %q: %w", p, err)
			}
			out = append(out, pair)
		}
	}
	return out, nil
}

func getConfigOptions(hostUrl *url.URL, sshConfig *ssh_config.Config, optionParsers map[client_config.OptionName]client_config.OptionParser) (*client_config.Config, error) {
	urlHostname, urlPort := hostUrl.Hostname(), hostUrl.Port()

	configHostname, configPort, configUser, configUrlPath, configAuthMethods, pluginOptions, err := ssh3.GetConfigForHost(urlHostname, sshConfig, optionParsers)
	if err != nil {
		log.Error().Msgf("Could not get config for %s: %s", urlHostname, err)
		return nil, err
	}

	hostname := configHostname
	if hostname == "" {
		hostname = urlHostname
	}

	port := 443
	if urlPort != "" {
		if parsedPort, err := strconv.Atoi(urlPort); err == nil && parsedPort < 0xffff {
			// There is a port in the CLI and the port is valid. Use the CLI port.
			port = parsedPort
		} else {
			// There is a port in the CLI but it is not valid.
			// use WithLevel(zerolog.FatalLevel) to log a fatal level, but let us handle
			// program termination. log.Fatal() exits with os.Exit(1).
			log.WithLevel(zerolog.FatalLevel).Str("Port", urlPort).Err(err).Msg("cli contains an invalid port")
			fmt.Fprintf(os.Stderr, "Bad port '%s'\n", urlPort)
			return nil, err
		}
	} else if configPort != -1 {
		// There is no port in the CLI, but one in a config file. Use the config port.
		port = configPort
	}

	username := hostUrl.User.Username()
	if username == "" {
		username = hostUrl.Query().Get("user")
	}
	if username == "" {
		username = configUser
	}
	if username == "" {
		u, err := osuser.Current()
		if err == nil {
			username = u.Username
		} else {
			log.Error().Msgf("could not get current username: %s", err)
		}
	}
	if username == "" {
		return nil, fmt.Errorf("no username could be found")
	}

	urlPath := hostUrl.Path
	if urlPath == "" {
		urlPath = configUrlPath
	}
	return client_config.NewConfig(username, hostname, port, urlPath, configAuthMethods, pluginOptions)
}

func getConnectionMaterialFromURL(hostUrl *url.URL, sshConfig *ssh_config.Config, cliAuthMethods []interface{}, cliOptions map[client_config.OptionName]client_config.Option, optionParsers map[client_config.OptionName]client_config.OptionParser) (agent.ExtendedAgent, *client_config.Config, error) {
	configOptions, err := getConfigOptions(hostUrl, sshConfig, optionParsers)
	if err != nil {
		return nil, nil, fmt.Errorf("could not apply config to %s: %s", hostUrl, err)
	}

	var agentClient agent.ExtendedAgent
	socketPath := os.Getenv("SSH_AUTH_SOCK")
	if socketPath != "" {
		conn, err := net.Dial("unix", socketPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to open SSH_AUTH_SOCK: %s", err)
		}
		agentClient = agent.NewClient(conn)
	}

	var authMethods []interface{}
	authMethods = append(authMethods, cliAuthMethods...)
	authMethods = append(authMethods, configOptions.AuthMethods()...)

	pluginOptionsFromConfig := configOptions.Options()
	for k, v := range cliOptions {
		if _, ok := pluginOptionsFromConfig[k]; ok {
			log.Debug().Msgf("override config option %s by the value provided by the CLI", k)
		}
		pluginOptionsFromConfig[k] = v
	}

	options, err := client_config.NewConfig(configOptions.Username(), configOptions.Hostname(), configOptions.Port(), configOptions.UrlPath(), authMethods, configOptions.Options())
	if err != nil {
		return nil, nil, fmt.Errorf("could not instantiate invalid options: %s", err)
	}
	return agentClient, options, nil
}

type FlagValue struct {
	pluginOptionName client_config.OptionName
	val              string
	parsedOption     client_config.Option
	client_config.CLIOptionParser
}

func NewFlagValue(optionName client_config.OptionName, parser client_config.CLIOptionParser) *FlagValue {
	return &FlagValue{
		pluginOptionName: optionName,
		CLIOptionParser:  parser,
	}
}

func (v *FlagValue) String() string {
	if v == nil {
		return ""
	}
	return v.val
}

func (v *FlagValue) Set(s string) (err error) {
	if v.CLIOptionParser.IsBoolFlag() {
		switch s {
		case "true":
			s = "yes"
		case "false":
			s = "no"
		default:
			return fmt.Errorf("when parsing a boolean flag, the input should be \"true\" or \"false\"")
		}
	}
	v.val = s
	v.parsedOption, err = v.CLIOptionParser.Parse([]string{s})
	if err != nil {
		return err
	}
	return nil
}

func (v *FlagValue) IsBoolFlag() bool {
	return v.CLIOptionParser.IsBoolFlag()
}

func ClientMain() int {
	internal.CloseClientPluginsRegistry()
	internal.CloseServerPluginsRegistry()

	// for other auth-related CLI args, go see auth/plugins, as they define plugin-specific auth CLI args and config options, such a pubkey/privkey-based auth
	keyLogFile := flag.String("keylog", "", "Write QUIC TLS keys and master secret in the specified keylog file: only for debugging purpose")
	passwordAuthentication := flag.Bool("use-password", false, "if set, do classical password authentication")
	insecure := flag.Bool("insecure", false, "if set, skip server certificate verification")
	gatewayTrustManifest := flag.String("cmxsafe-gateway-trust", "", "CMXsafe direct gateway trust manifest (disables system roots, known_hosts and TOFU)")
	proxyGatewayTrustManifest := flag.String("cmxsafe-proxy-gateway-trust", "", "CMXsafe direct gateway trust manifest for the proxy-jump gateway")
	issuerUrl := flag.String("use-oidc", "", "if set, force the use of OpenID Connect with the specified issuer url as parameter (it opens a browser window)")
	oidcConfigFileName := flag.String("oidc-config", "", "OpenID Connect json config file containing the \"client_id\" and \"client_secret\" fields needed for most identity providers")
	verbose := flag.Bool("v", false, "if set, enable verbose mode")
	displayVersion := flag.Bool("version", false, "if set, displays the software version on standard output and exit")
	noPKCE := flag.Bool("no-pkce", false, "if set perform PKCE challenge-response with oidc")
	forwardSSHAgent := flag.Bool("forward-agent", false, "if set, forwards ssh agent to be used with sshv2 connections on the remote host")
	noSession := flag.Bool("no-session", false, "do not open a remote session; keep configured forwards active until the connection closes or a signal is received (OpenSSH -N equivalent)")
	multicastInterface := flag.String("multicast-interface", "", "endpoint interface used for local UDP multicast membership and delivery; required when a forward listens on, or a reverse forward targets, a multicast group")
	var forwardUDPSpecs stringList
	flag.Var(&forwardUDPSpecs, "forward-udp", "if set, forward a UDP socket. Syntax: <local_bind_port>/<local_bind_ip>@<remote_port>/<remote_ip>. The client opens a UDP socket on local_bind_ip:local_bind_port and relays datagrams over the QUIC tunnel to the server, which sends them to remote_ip:remote_port. May be specified multiple times; a single value may also carry several comma-separated specs (used for UDP multicast groups).")
	var forwardTCPSpecs stringList
	flag.Var(&forwardTCPSpecs, "forward-tcp", "if set, forward a TCP socket. Syntax: <local_bind_port>/<local_bind_ip>@<remote_port>/<remote_ip>. The client listens on local_bind_ip:local_bind_port (use 0.0.0.0 to bind on every interface) and relays each accepted connection over the QUIC tunnel to the server, which dials remote_ip:remote_port. May be specified multiple times.")
	var reverseTCPSpecs stringList
	flag.Var(&reverseTCPSpecs, "reverse-tcp", "if set, request a reverse TCP forward. Syntax: <client_target_port>/<client_target_ip>@<server_bind_port>/<server_bind_ip>. The server opens a listener on server_bind_ip:server_bind_port and relays each incoming connection back to the client, which dials client_target_ip:client_target_port locally. May be specified multiple times.")
	var reverseUDPSpecs stringList
	flag.Var(&reverseUDPSpecs, "reverse-udp", "if set, request a reverse UDP forward. Syntax: <client_target_port>/<client_target_ip>@<server_bind_port>/<server_bind_ip>. The server opens a UDP socket on server_bind_ip:server_bind_port and relays datagrams back to the client, which sends them to client_target_ip:client_target_port locally. May be specified multiple times; a single value may also carry several comma-separated specs (used for UDP multicast groups).")
	proxyJump := flag.String("proxy-jump", "", "if set, performs a proxy jump using the specified remote host as proxy (requires server with version >= 0.1.5)")

	var flagValues []*FlagValue
	cliParsers, err := internal.GetPluginsCLIArgs()
	if err != nil {
		log.Error().Msgf("error when retrieving plugins-defined CLI args: %s", err)
		return -1
	}
	for name, parser := range cliParsers {
		log.Debug().Msgf("Adding plugin-provided CLI arg: \"%s\"", parser.FlagName())
		flagValue := NewFlagValue(name, parser)
		flagValues = append(flagValues, flagValue)
		flag.Var(flagValue, parser.FlagName(), parser.Usage())
	}

	flag.Parse()
	args := flag.Args()
	if *insecure && (*gatewayTrustManifest != "" || *proxyGatewayTrustManifest != "") {
		log.Error().Msg("-insecure cannot be combined with CMXsafe direct gateway trust")
		return -1
	}

	if *displayVersion {
		fmt.Fprintln(os.Stdout, filepath.Base(os.Args[0]), "version", ssh3.GetCurrentSoftwareVersion())
		return 0
	}

	cliOptions := make(map[client_config.OptionName]client_config.Option)
	// gather the parsed CLI options
	for _, v := range flagValues {
		cliOptions[v.pluginOptionName] = v.parsedOption
	}

	useOIDC := *issuerUrl != ""

	ssh3Dir := path.Join(homedir(), ".ssh3")
	os.MkdirAll(ssh3Dir, 0700)

	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
	if *verbose && os.Getenv("SSH3_LOG_LEVEL") != "trace" {
		util.ConfigureLogger("debug")
	} else {
		util.ConfigureLogger(os.Getenv("SSH3_LOG_LEVEL"))
	}

	if len(args) == 0 {
		log.Error().Msgf("no remote host specified, exit")
		flag.Usage()
		os.Exit(-1)
	}

	log.Debug().Msgf("version %s", ssh3.GetCurrentSoftwareVersion())

	if *noPKCE {
		log.Warn().Msgf("Disabling PKCE is considered insecure to machine-in-the-middle attacks. Consider enabling PKCE by default!")
	}

	knownHostsPath := path.Join(ssh3Dir, "known_hosts")
	knownHosts, skippedLines, err := ssh3.ParseKnownHosts(knownHostsPath)
	if len(skippedLines) != 0 {
		stringSkippedLines := []string{}
		for _, lineNumber := range skippedLines {
			stringSkippedLines = append(stringSkippedLines, fmt.Sprintf("%d", lineNumber))
		}
		log.Warn().Msgf("the following lines in %s are invalid: %s", knownHostsPath, strings.Join(stringSkippedLines, ", "))
	}
	if err != nil {
		log.Error().Msgf("there was an error when parsing known hosts: %s", err)
	}

	var tty *os.File
	if *gatewayTrustManifest == "" && *proxyGatewayTrustManifest == "" {
		tty, err = os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			tty = nil
		}
	}

	urlFromParam := args[0]
	if !strings.HasPrefix(urlFromParam, "https://") {
		urlFromParam = fmt.Sprintf("https://%s", urlFromParam)
	}
	command := args[1:]
	if err := validateNoSessionOptions(*noSession, *forwardSSHAgent, command); err != nil {
		log.Error().Msg(err.Error())
		return -1
	}

	// Parse every -forward-tcp/-forward-udp/-reverse-tcp/-reverse-udp spec up
	// front so that a typo aborts startup before we open any sockets or dial
	// the server.
	forwardTCPPairs, err := parseTCPPairList(forwardTCPSpecs)
	if err != nil {
		log.Error().Msgf("%s", err)
		return -1
	}
	forwardUDPPairs, err := parseUDPPairList(forwardUDPSpecs)
	if err != nil {
		log.Error().Msgf("%s", err)
		return -1
	}
	reverseTCPPairs, err := parseTCPPairList(reverseTCPSpecs)
	if err != nil {
		log.Error().Msgf("%s", err)
		return -1
	}
	reverseUDPPairs, err := parseUDPPairList(reverseUDPSpecs)
	if err != nil {
		log.Error().Msgf("%s", err)
		return -1
	}

	var sshConfig *ssh_config.Config
	var configBytes []byte
	configPath := path.Join(homedir(), ".ssh", "config")
	configBytes, err = os.ReadFile(configPath)
	if err == nil {
		sshConfig, err = ssh_config.DecodeBytes(configBytes)
		if err != nil {
			log.Warn().Msgf("could not parse %s: %s, ignoring config", configPath, err)
			sshConfig = nil
		}
	} else if !os.IsNotExist(err) {
		log.Warn().Msgf("could not open %s: %s, ignoring config", configPath, err)
		sshConfig = nil
	}

	// default to oidc if no password or privkey
	var oidcConfig oidc.OIDCIssuerConfig = nil
	var oidcConfigFile *os.File = nil
	if *oidcConfigFileName == "" {
		defaultFileName := path.Join(ssh3Dir, "oidc_config.json")
		log.Debug().Msgf("no OIDC config file specified, use default file: %s", defaultFileName)
		oidcConfigFile, err = os.Open(defaultFileName)
		if os.IsNotExist(err) {
			log.Debug().Msgf("%s does not exist", defaultFileName)
		} else if err != nil {
			log.Warn().Msgf("could not open %s: %s", defaultFileName, err.Error())
		}
	} else {
		log.Debug().Msgf("open OIDC config from %s", *oidcConfigFileName)
		oidcConfigFile, err = os.Open(*oidcConfigFileName)
		if err != nil {
			log.Error().Msgf("could not open %s: %s", *oidcConfigFileName, err.Error())
			return -1
		}
	}

	if oidcConfigFile != nil {
		data, err := io.ReadAll(oidcConfigFile)
		if err != nil {
			log.Error().Msgf("could not read oidc config file: %s", err.Error())
			return -1
		}
		if err = json.Unmarshal(data, &oidcConfig); err != nil {
			log.Error().Msgf("could not parse oidc config file: %s", err.Error())
			return -1
		}
		log.Debug().Msgf("successfully parsed OIDC config")
	}

	var keyLog io.Writer
	if len(*keyLogFile) > 0 {
		f, err := os.Create(*keyLogFile)
		if err != nil {
			log.Fatal().Msgf("%s", err)
		}
		defer f.Close()
		keyLog = f
	}

	var gatewayTrust *gatewayTrustBundle
	if *gatewayTrustManifest != "" {
		gatewayTrust, err = loadGatewayTrustBundle(*gatewayTrustManifest, time.Now())
		if err != nil {
			log.Error().Msgf("could not load CMXsafe gateway trust: %s", err)
			return -1
		}
	}
	var proxyGatewayTrust *gatewayTrustBundle
	if *proxyGatewayTrustManifest != "" {
		proxyGatewayTrust, err = loadGatewayTrustBundle(*proxyGatewayTrustManifest, time.Now())
		if err != nil {
			log.Error().Msgf("could not load CMXsafe proxy gateway trust: %s", err)
			return -1
		}
	}

	var cliAuthMethods []interface{}
	// Only do privkey and agent auth if OIDC is not asked explicitly
	if !useOIDC {
		if *passwordAuthentication {
			cliAuthMethods = append(cliAuthMethods, ssh3.NewPasswordAuthMethod())
		}
	} else {
		// for now, only perform OIDC if it was explicitly asked by the user
		if *issuerUrl != "" {
			log.Debug().Msgf("add OIDC auth, %d issuers in configs", len(oidcConfig))
			for _, issuerConfig := range oidcConfig {
				if *issuerUrl == issuerConfig.IssuerUrl {
					log.Debug().Msgf("found issuer %s matching the issuer specified in the command-line", issuerConfig.IssuerUrl)
					cliAuthMethods = append(cliAuthMethods, ssh3.NewOidcAuthMethod(!*noPKCE, issuerConfig))
				} else {
					log.Debug().Msgf("issuer %s does not match issuer URL %s specified in the command-line", issuerConfig.IssuerUrl, *issuerUrl)
				}
			}
		} else {
			log.Error().Msgf("OIDC was asked explicitly but did not find suitable issuer URL")
			return -1
		}
	}

	parsedUrl, err := url.Parse(urlFromParam)
	if err != nil {
		log.Error().Msgf("could not parse URL: %s", err)
		return -1
	}

	ctx := context.Background()

	pool, err := x509.SystemCertPool()
	if err != nil {
		log.Fatal().Msgf("%s", err)
	}

	optionsParsers, err := internal.GetPluginsClientOptionsParsers()
	if err != nil {
		log.Error().Msgf("Could not get plugins options parsers: %s", err)
		return -1
	}
	agentClient, options, err := getConnectionMaterialFromURL(parsedUrl, sshConfig, cliAuthMethods, cliOptions, optionsParsers)
	if err != nil {
		log.Error().Msgf("Could not get connection material for %s: %s", parsedUrl, err)
		return -1
	}

	if *proxyJump == "" && sshConfig != nil {
		*proxyJump, err = sshConfig.Get(parsedUrl.Hostname(), "UDPProxyJump")
		if err != nil {
			log.Error().Msgf("Could not get UDPProxyJump config value: %s", err)
			return -1
		}
	}
	if *proxyGatewayTrustManifest != "" && *proxyJump == "" {
		log.Error().Msg("-cmxsafe-proxy-gateway-trust requires a proxy jump")
		return -1
	}
	if *proxyJump != "" && ((*gatewayTrustManifest == "") != (*proxyGatewayTrustManifest == "")) {
		log.Error().Msg("CMXsafe proxy jumps require separate direct-trust manifests for both proxy and destination")
		return -1
	}

	var proxyAddress *net.UDPAddr
	if *proxyJump != "" {
		if !strings.HasPrefix(*proxyJump, "https://") {
			*proxyJump = fmt.Sprintf("https://%s", *proxyJump)
		}
		proxyParsedUrl, err := url.Parse(*proxyJump)
		if err != nil {
			log.Error().Msgf("Could not parse proxy host URL %s: %s", *proxyJump, err)
			return -1
		}
		proxyAgentClient, proxyOptions, err := getConnectionMaterialFromURL(proxyParsedUrl, sshConfig, cliAuthMethods, cliOptions, optionsParsers)
		if err != nil {
			log.Error().Msgf("Could not get connection material for proxy %s: %s", proxyParsedUrl, err)
			return -1
		}
		qconn, status := setupQUICConnection(ctx, *insecure, proxyGatewayTrust, keyLog, ssh3Dir, pool, knownHostsPath, knownHosts, oidcConfig, proxyOptions, nil, tty)

		if qconn == nil {
			if status != 0 {
				log.Error().Msgf("could not setup transport for proxy client.")
			}
			return status
		}

		roundTripper := &http3.Transport{
			EnableDatagrams: true,
		}

		proxyClient, err := client.Dial(ctx, proxyOptions, qconn, roundTripper, proxyAgentClient)
		if err != nil {
			log.Error().Msgf("could not establish SSH3 proxy conversation: %s", err)
			return -1
		}

		baseAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
		if err != nil {
			log.Error().Msgf("Could not resolve 127.0.0.1:0: %s", err)
			return -1
		}
		remoteAddr, err := net.ResolveUDPAddr("udp", options.URLHostnamePort())
		if err != nil {
			log.Error().Msgf("Could not resolve remote address %s: %s", options.URLHostnamePort(), err)
			return -1
		}
		addr, err := proxyClient.ForwardUDP(ctx, baseAddr, remoteAddr)
		if err != nil {
			log.Error().Msgf("Could not forward UDP for proxy jump: %s", err)
			return -1
		}
		proxyAddress = addr
		log.Debug().Msgf("started proxy jump at %s", proxyAddress)
	}

	qconn, status := setupQUICConnection(ctx, *insecure, gatewayTrust, keyLog, ssh3Dir, pool, knownHostsPath, knownHosts, oidcConfig, options, proxyAddress, tty)

	if qconn == nil {
		if status != 0 {
			log.Error().Msgf("could not setup transport for client: %s", err)
		}
		return status
	}

	roundTripper := &http3.Transport{
		EnableDatagrams: true,
	}

	c, err := client.Dial(ctx, options, qconn, roundTripper, agentClient)
	if err != nil {
		log.Error().Msgf("could not dial %s: %s", options.CanonicalHostFormat(), err)
		return -1
	}
	defer c.Close()
	for _, pair := range forwardTCPPairs {
		if _, err := c.ForwardTCP(ctx, pair.clientLocal, pair.serverRemote); err != nil {
			log.Error().Msgf("could not forward TCP %s: %s", pair.source, err)
			return -1
		}
	}
	for _, pair := range forwardUDPPairs {
		if err := startConfiguredUDPForward(ctx, c, pair, *multicastInterface); err != nil {
			log.Error().Msgf("could not forward UDP %s: %s", pair.source, err)
			return -1
		}
	}

	// Reverse forwards involve a server-side bind plus a setup-ack
	// handshake.  With a server that does not implement the ack (the
	// PR-148 baseline) each Reverse* call blocks until its 5-second
	// fallback timeout fires.  Doing them serially would cost up to
	// N * 5 seconds at startup for N reverse forwards - bad enough that
	// it would make legacy interop unusable for the autossh-style
	// "bundle three forwards in one ssh3 invocation" workflow.  Drive
	// the setup concurrently and abort the whole batch if any one
	// fails (OpenSSH ExitOnForwardFailure semantics).
	if n := len(reverseTCPPairs) + len(reverseUDPPairs); n > 0 {
		errCh := make(chan error, n)
		var wg sync.WaitGroup
		for _, pair := range reverseTCPPairs {
			pair := pair
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := c.ReverseTCP(ctx, pair.clientLocal, pair.serverRemote); err != nil {
					errCh <- fmt.Errorf("reverse TCP %s: %w", pair.source, err)
				}
			}()
		}
		for _, pair := range reverseUDPPairs {
			pair := pair
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := startConfiguredUDPReverse(ctx, c, pair, *multicastInterface); err != nil {
					errCh <- fmt.Errorf("reverse UDP %s: %w", pair.source, err)
				}
			}()
		}
		wg.Wait()
		close(errCh)
		var firstErr error
		for e := range errCh {
			if firstErr == nil {
				firstErr = e
			} else {
				// Surface every error, but only the first one
				// causes the non-zero exit so the user sees them all.
				log.Error().Msgf("%s", e)
			}
		}
		if firstErr != nil {
			log.Error().Msgf("%s", firstErr)
			return -1
		}
	}

	if *noSession {
		shutdownCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		defer stop()
		if err := waitWithoutSession(c.Context(), shutdownCtx); err != nil {
			log.Error().Msgf("forwarding-only connection ended: %s", err)
			return -1
		}
		return 0
	}

	err = c.RunSession(tty, *forwardSSHAgent, command...)
	switch sessionError := err.(type) {
	case client.ExitStatus:
		log.Info().Msgf("the process exited with status %d", sessionError.StatusCode)
		return sessionError.StatusCode
	case client.ExitSignal:
		log.Error().Msgf("the process exited with signal %s: %s", sessionError.Signal, sessionError.ErrorMessageUTF8)
		return -1
	default:
		log.Error().Msgf("an error was encountered when running the session: %s", sessionError)
		return -1
	}
}
