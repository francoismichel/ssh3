
<div align=center>
<img src="resources/figures/ssh3.png" style="display: block; width: 60%">
</div>

> [!NOTE]
> SSH3 is probably going to change its name. It is still the SSH Connection Protocol (RFC4254) running on top of HTTP/3 Extended connect, but the required changes are heavy and
> too distant from the philosophy of popular SSH implementations to be considered for integration. The [specification draft](https://datatracker.ietf.org/doc/draft-michel-remote-terminal-http3/) has already been renamed ("Remote Terminals over HTTP/3"),
> but we need some time to come up with a nice permanent name.

# SSH3: faster and rich secure shell using HTTP/3

> **CMXsafe identity/mirror fork.** This branch is based on SSH3 pull request
> [#166](https://github.com/francoismichel/ssh3/pull/166) and adds the strict,
> versioned CMXsafe socket path described below. It is not wire-compatible with
> legacy direct/reverse forwarding: peers fail clearly instead of silently
> losing identity metadata.

## CMXsafe Identity and Mirror Sockets

### Platform scope

The CMXsafe integration in this fork is **Linux-only**. It depends on Linux
Unix-socket credential and descriptor-passing APIs (`SO_PEERCRED`,
`SCM_RIGHTS`), UID-owned sockets and the Linux endpoint address manager.
macOS, Windows and BSD builds from upstream SSH3 are not supported by this
branch. The inherited portability workflows remain available for manual
upstream comparison, but do not run automatically on pull requests.

For a direct TCP/UDP forward, the SSH3 client sends a CMXsafe-v1 header carrying
only the source port it observed at ingress. It never supplies a source IP. The
gateway derives the canonical IPv6 identity from the authenticated Unix UID and
asks the separately installed `ssh3-uid-helper` v2 daemon to create a socket
bound to that IPv6 and observed port. The descriptor is returned with
`SCM_RIGHTS`; there is no root-owned network-socket fallback.

For reverse TCP/UDP, the gateway sends the peer tuple it actually observed to
the SSH3 client. The client validates that it is a non-reserved IPv6 address
and an unprivileged port, asks `cmxsafe-endpointd` to install the peer `/128`,
and creates the target connection with `LocalAddr` equal to that peer tuple.
The address lease is released when forwarding ends. Failure to contact either
helper fails the affected channel closed.

Runtime dependencies:

- `ssh3-uid-helper` protocol v2 at `/run/ssh3-helper/helper.sock`. The v2 request
  assigns bytes 22..23 of the v1 reserved field to the observed source port;
  operations 6/7 explicitly connect to or join an IPv6 multicast group while
  preserving the same 40-byte request. UID remains the only supplied identity
  and the daemon derives source IPv6.
  The client was derived from Younes Douici's original
  [`ssh3-uid-helper`](https://github.com/YounesD75/ssh3-uid-helper) work, with
  permission from the rights holder, and carries Apache-2.0 attribution.
- `cmxsafe-endpointd` v1 at `/run/cmxsafe/endpointd.sock`, overridable with
  `CMXSAFE_ENDPOINTD_SOCK`. Requests are `v1 ensure/release peer <lease_id>`,
  where `lease_id` is the SSH3 channel ID. Endpointd binds that lease to the
  Unix `SO_PEERCRED` identity (PID and process start time), never to caller-
  provided process ownership text.

The gateway and endpoint must have the canonical IPv6 addresses configured as
specified by CMXsafe. IPv4, loopback, link-local, zero/privileged mirror ports,
unknown protocol versions, and missing helpers are rejected. Multicast is
available only through the explicit protocol-v2 UDP operations: a permitted
forward may connect from the authenticated endpoint's canonical IPv6 to an
unscoped IPv6 multicast group, and a permitted reverse forward may obtain a
reusable socket bound to the exact `group:port` and joined to that group on the
helper's operator-pinned interface. Each authorized session owns one such
socket; the kernel performs fanout to sockets joined to the same group/port.
The exact bind excludes unrelated unicast traffic sent to the same port.

When a client-side `-forward-udp` listens on a multicast group, or a
`-reverse-udp` delivers to a local multicast group, the client additionally
requires `-multicast-interface IFACE`. The interface must exist, be up,
multicast-capable and non-loopback. SSH3 binds the exact group, joins only that
interface, and closes the membership and all per-source channels with the
conversation. It never falls back to joining every interface. These
exceptions do not make a multicast address a canonical identity or relax the
UID ownership check on returned descriptors.

CMXsafe multicast v1 is deliberately single-direction per `group:port` and
SSH3 conversation. `-forward-udp` latches that tuple to publish;
`-reverse-udp` latches it to subscribe. Repeating channels in the same
direction is allowed, but attempting both directions for the same tuple fails
closed on both the client and gateway. This prevents a locally delivered
subscription datagram from being captured and published back into the group.
Switching direction requires a new conversation (the control-plane mode change
already requires a restart). A conversation may latch or reserve at most 256
distinct multicast tuples and may own at most 64 distinct multicast reverse
listeners; duplicate listeners are rejected. Failed setup attempts roll back
their direction reservation. Each UDP listener keeps at most 256 source
channels and expires an idle source after two minutes when new capacity is
needed.

Library integrations must give `client.Dial` exclusive ownership of the QUIC
connection. This fork supports one SSH3 conversation per client QUIC
connection; `Client.Close` closes both the conversation and that transport so
the gateway can revoke conversation-scoped listeners immediately. Callers must
not reuse the same `quic.Conn` for another conversation.

Verification for this fork:

```bash
gofmt -w <modified-go-files>
go test ./...
go test -race ./...
go build ./cmd/ssh3 ./cmd/ssh3-server
```

The automatic `CMXsafe Linux` GitHub Actions workflow runs those checks on
Ubuntu 22.04 for pushes, pull requests and manual dispatch. Kernel-level E2E
tests additionally require compatible `ssh3-uid-helper` v2 and
`cmxsafe-endpointd` v1 daemons and are therefore run in the privileged CMXsafe
test environment rather than on an unconfigured hosted runner.
SSH3 is a complete revisit of the SSH
protocol, mapping its semantics on top of the HTTP mechanisms. It comes from our research work and we (researchers) recently proposed it as an [Internet-Draft](https://www.ietf.org/how/ids/) ([draft-michel-remote-terminal-http3-00](https://datatracker.ietf.org/doc/draft-michel-remote-terminal-http3/)).

In a nutshell, SSH3 uses [QUIC](https://datatracker.ietf.org/doc/html/rfc9000)+[TLS1.3](https://datatracker.ietf.org/doc/html/rfc8446) for
secure channel establishment and the [HTTP Authorization](https://www.rfc-editor.org/rfc/rfc9110.html#name-authorization) mechanisms for user authentication.
Among others, SSH3 allows the following improvements:
- Significantly faster session establishment
- New HTTP authentication methods such as [OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749) and [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) in addition to classical SSH authentication
- Robustness to port scanning attacks: your SSH3 server can be made **invisible** to other Internet users
- UDP port forwarding in addition to classical TCP port forwarding
- All the features allowed by the modern QUIC protocol: including connection migration (soon) and multipath connections

> [!TIP]
> Quickly want to get started ? Checkout how to [install SSH3](#installing-ssh3). You will learn to [setup an SSH3 server](#deploying-an-ssh3-server) and [use the SSH3 client](#using-the-ssh3-client).

## ⚡ SSH3 is faster
Faster for session establishment, not throughput ! SSH3 offers a significantly faster session establishment than SSHv2. Establishing a new session with SSHv2 can take 5 to 7 network round-trip times, which can easily be noticed by the user. SSH3 only needs 3 round-trip times. The keystroke latency in a running session is unchanged.

<p align="center">
<img src="resources/figures/ssh3_100ms_rtt.gif"/>
<i>SSH3 (top) VS SSHv2 (bottom) session establishement with a 100ms ping towards the server.</i>
</p>

## 🔒 SSH3 security
While SSHv2 defines its own protocols for user authentication and secure channel establishment, SSH3 relies on the robust and time-tested mechanisms of TLS 1.3, QUIC and HTTP. These protocols are already extensively used to secure security-critical applications on the Internet such as e-commerce and Internet banking.

SSH3 already implements the common password-based and public-key (RSA and EdDSA/ed25519) authentication methods. It also supports new authentication methods such as OAuth 2.0 and allows logging in to your servers using your Google/Microsoft/Github accounts.

### 🧪 SSH3 is still experimental
While SSH3 shows promise for faster session establishment, it is still at an early proof-of-concept stage. As with any new complex protocol, **expert cryptographic review over an extended timeframe is required before reasonable security conclusions can be made**.

We are developing SSH3 as an open source project to facilitate community feedback and analysis. However, we **cannot yet endorse its appropriateness for production systems** without further peer review. Please collaborate with us if you have relevant expertise!

### 🥷 Do not deploy the SSH3 server on your production servers for now
Given the current prototype state, we advise *testing SSH3 in sandboxed environments or private networks*. Be aware that making experimental servers directly Internet-accessible could introduce risk before thorough security vetting.

While [hiding](#-your-ssh3-public-server-can-be-hidden) servers behind secret paths has potential benefits, it does not negate the need for rigorous vulnerability analysis before entering production. We are excited by SSH3's future possibilities but encourage additional scrutiny first.

## 🥷 Your SSH3 public server can be hidden
Using SSH3, you can avoid the usual stress of scanning and dictionary attacks against your SSH server. Similarly to your secret Google Drive documents, your SSH3 server can be hidden behind a secret link and only answer to authentication attempts that made an HTTP request to this specific link, like the following:

    ssh3-server -bind 192.0.2.0:443 -url-path <my-long-secret>

By replacing `<my-long-secret>` by, let's say, the random value `M3MzkxYWMxMjYxMjc5YzJkODZiMTAyMjU`, your SSH3 server will only answer to SSH3 connection attempts made to the URL `https://192.0.2.0:443/M3MzkxYWMxMjYxMjc5YzJkODZiMTAyMjU` and it will respond a `404 Not Found` to other requests. Attackers and crawlers on the Internet can therefore not detect the presence of your SSH3 server. They will only see a simple web server answering 404 status codes to every request.

**NOTE WELL**: placing your SSH3 server behind a secret URL may reduce the impact of scanning attacks but will and must *never* replace classical authentication mechanisms. The secret link should only be used to avoid your host to be discovered. Knowing the secret URL should not grant someone access to your server. Use the classical authentication mechanisms described above to protect your server. 

## 💐 SSH3 is already feature-rich
SSH3 provides new feature that could not be provided by the SSHv2 protocol.

### Brand new features
- **UDP port forwarding**: you can now access your QUIC, DNS, RTP or any UDP-based server that are only reachable from your SSH3 host.
UDP packets are forwarded using QUIC datagrams.
- **X.509 certificates**: you can now use your classical HTTPS certificates to authenticate your SSH3 server. This mechanism is more secure than the classical SSHv2 host key mechanism. Certificates can be obtained easily using LetsEncrypt for instance.
- **Hiding** your server behind a secret link.
- **Keyless** secure user authentication using **OpenID Connect**. You can connect to your SSH3 server using the SSO of your company or your Google/Github account, and you don't need to copy the public keys of your users anymore.

### Famous OpenSSH features implemented
This SSH3 implementation already provides many of the popular features of OpenSSH, so if you are used to OpenSSH, the process of adopting SSH3 will be smooth. Here is a list of some OpenSSH features that SSH3 also implements:
- Parses `~/.ssh/authorized_keys` on the server
- Certificate-based server authentication
- `known_hosts` mechanism when X.509 certificates are not used.
- Automatically using the `ssh-agent` for public key authentication
- SSH agent forwarding to use your local keys on your remote server
- Direct TCP port forwarding (reverse port forwarding will be implemented in the future)
- Proxy jump (see the `-proxy-jump` parameter). If A is an SSH3 client and B and C are both SSH3 servers, you can connect from A to C using B as a gateway/proxy. The proxy uses UDP forwarding to forward the QUIC packets from A to C, so B cannot decrypt the traffic A<->C SSH3 traffic.
- Parses `~/.ssh/config` on the client and handles the `Hostname`, `User`, `Port` and `IdentityFile` config options (the other options are currently ignored). Also parses a new `UDPProxyJump` that behaves similarly to OpenSSH's `ProxyJump`.

## 🙏 Community support
Help us progress SSH3 responsibly! We welcome capable security researchers to review our codebase and provide feedback. Please also connect us with relevant standards bodies to potentially advance SSH3 through the formal IETF/IRTF processes over time.

With collaborative assistance, we hope to iteratively improve SSH3 towards safe production readiness. But we cannot credibly make definitive security claims without evidence of extensive expert cryptographic review and adoption by respected security authorities. Let's work together to realize SSH3's possibilities!

## Installing SSH3
You can either download the last [release binaries](https://github.com/francoismichel/ssh3/releases),
[install it using `go install`](#installing-ssh3-and-ssh3-server-using-go-install) or generate these binaries yourself by compiling the code from source.

> [!TIP]
> SSH3 is still experimental and is the fruit of a research work. If you are afraid of deploying publicly a new SSH3 server, you can use the
> [secret path](#-your-ssh3-public-server-can-be-hidden) feature of SSH3 to hide it behing a secret URL.

### Installing ssh3 and ssh3-server using Go install
```bash
go install github.com/francoismichel/ssh3/cmd/...@latest
```



### Compiling SSH3 from source
You need a recent [Golang](https://go.dev/dl/) version to do this.
Downloading the source code and compiling the binaries can be done with the following steps:

```bash
git clone https://github.com/francoismichel/ssh3    # clone the repo
cd ssh3
go build -o ssh3 cmd/ssh3/main.go                        # build the client
CGO_ENABLED=1 go build -o ssh3-server cmd/ssh3-server/main.go   # build the server, requires having gcc installed
```

If you have root/sudo privileges and you want to make ssh3 accessible to all you users,
you can then directly copy the binaries to `/usr/bin`:

```bash
cp ssh3 /usr/bin/ && cp ssh3-server /usr/bin
```

Otherwise, you can simply add the executables to your `PATH` environment variable by adding
the following line at the end of your `.bashrc` or equivalent:

```bash
export PATH=$PATH:/path/to/the/ssh3/directory
```

### Deploying an SSH3 server
Before connecting to your host, you need to deploy an SSH3 server on it. There is currently
no SSH3 daemon, so right now, you will have to run the `ssh3-server` executable in background
using `screen` or a similar utility.


> [!NOTE]
> As SSH3 runs on top of HTTP/3, a server needs an X.509 certificate and its corresponding private key. Public certificates can be generated automatically for your public domain name through Let's Encrypt using the `-generate-public-cert` command-line argument on the server. If you do not want to generate a certificate signed by a real certificate authority or if you don't have any public domain name, you can generate a self-signed one using the `-generate-selfsigned-cert` command-line argument. Self-signed certificates provide you with similar security guarantees to SSHv2's host keys mechanism, with the same security issue: you may be vulnerable to machine-in-the-middle attacks during your first connection to your server. Using real certificates signed by public certificate authorities such as Let's Encrypt avoids this issue.


Here is the usage of the `ssh3-server` executable:

```
Usage of ./ssh3-server:
  -bind string
        the address:port pair to listen to, e.g. 0.0.0.0:443 (default "[::]:443")
  -cert string
        the filename of the server certificate (or fullchain) (default "./cert.pem")
  -key string
        the filename of the certificate private key (default "./priv.key")
  -enable-password-login
        if set, enable password authentication (disabled by default)
  -generate-public-cert value
        Automatically produce and use a valid public certificate usingLet's Encrypt for the provided domain name. The flag can be used several times to generate several certificates.If certificates have already been generated previously using this flag, they will simply be reused without being regenerated. The public certificates are automatically renewed as long as the server is running. Automatically-generated IP public certificates are not available yet.
  -generate-selfsigned-cert
        if set, generates a self-self-signed cerificate and key that will be stored at the paths indicated by the -cert and -key args (they must not already exist)
  -url-path string
        the secret URL path on which the ssh3 server listens (default "/ssh3-term")
  -v    verbose mode, if set
  -version
        if set, displays the software version on standard output and exit
```

The following command starts a public SSH3 server on port 443 with a valid Let's Encrypt public certificate
for domain `my-domain.example.org` and answers to new sessions requests querying the `/ssh3` URL path:

    ssh3-server -generate-public-cert my-domain.example.org -url-path /ssh3

If you don't have a public domain name (i.e. only an IP address), you can either use an existing certificate
for your IP address using the `-cert` and `-key` arguments or generate a self-signed certificate using the
`-generate-selfsigned-cert` argument.

If you have existing certificates and keys, you can run the server as follows to use them=

    ssh3-server -cert /path/to/cert/or/fullchain -key /path/to/cert/private/key -url-path /ssh3

#### CMXsafe direct gateway trust

CMXsafe can trust a gateway certificate directly, without a public or private
CA. Start every replica of one logical gateway with the same certificate and
private key mounted read-only:

    ssh3-server -cmxsafe-gateway-name gateway-a.cmxsafe \
      -cert /run/cmxsafe/tls/cert.pem -key /run/cmxsafe/tls/key.pem

Strict gateway mode requires TLS 1.3 and validates the certificate before
binding: it must be a currently valid non-CA leaf, explicitly allow
`ServerAuth`, and contain the exact logical gateway name as a SAN. Certificate
autogeneration is rejected in this mode.

Provision the dedicated long-lived Ed25519 certificate before starting the
gateway (the command refuses to overwrite either destination):

    ssh3-cmxsafe-cert -gateway-name gateway-a.cmxsafe \
      -cert /run/cmxsafe/tls/cert.pem -key /run/cmxsafe/tls/key.pem

The certificate is self-signed, valid for 1,000 years, and contains exactly
the requested DNS name or IP address as its SAN. The command prints its
SHA-256 DER fingerprint for the trust manifest and its UTC `not_after` value.
The private key is written with mode `0600` and the certificate with `0644`.
Normal certificate validity checks remain enabled on the server and client.

The client consumes a versioned manifest next to the pinned PEM files:

```json
{
  "version": 1,
  "gateway_id": "gateway-a",
  "server_name": "gateway-a.cmxsafe",
  "certificates": [
    {
      "state": "active",
      "certificate_file": "active.pem",
      "sha256": "<SHA-256 of certificate DER>"
    },
    {
      "state": "next",
      "certificate_file": "next.pem",
      "sha256": "<SHA-256 of certificate DER>"
    }
  ]
}
```

Connect with `-cmxsafe-gateway-trust /path/to/manifest.json`. This mode uses
only the exact `active`/`next` certificates: it does not use system roots,
`known_hosts`, TOFU, or `-insecure`. Proxy jumps require a distinct
`-cmxsafe-proxy-gateway-trust` manifest so proxy and destination trust cannot
be mixed. The bundle contains no gateway private key.

CMXsafe releases are published only from `cmxsafe-v*` tags. Each prerelease
contains reproducible Linux `amd64` and `arm64` bundles, SHA-256 checksums, an
SPDX SBOM, a `cmxsafe-component.json` capability manifest, a keyless Sigstore
bundle for `SHA256SUMS`, and GitHub build provenance. The dashboard must pin an
approved artifact digest; it must not download a mutable branch or build SSH3
at runtime.

> [!NOTE]
> Similarly to OpenSSH, the server must be run with root priviledges to log in as other users.

#### Authorized keys and authorized identities
By default, the SSH3 server will look for identities in the `~/.ssh/authorized_keys` and `~/.ssh3/authorized_identities` files for each user.
`~/.ssh3/authorized_identities` allows new identities such as OpenID Connect (`oidc`) discussed [below](#openid-connect-authentication-still-experimental).
Popular key types such as `rsa`, `ed25519` and keys in the OpenSSH format can be used.

For public-key identities, SSH3 enforces the OpenSSH options emitted by
CMXsafe: `command="..."`, `no-pty`, `permitopen="..."`,
`permitlisten="..."`, `no-port-forwarding`, `no-agent-forwarding`,
`no-X11-forwarding`, `restrict`, and `port-forwarding`. Unknown or malformed
options fail closed. Forwarding permissions accept IP literals (or `*`), and
apply to TCP and UDP. A forced command receives the requested command only in
`SSH_ORIGINAL_COMMAND` and runs with the authenticated user's UID, primary GID,
and supplementary groups.

CMXsafe public-key authentication binds the signed JWT `jti` claim to the
conversation identifier derived from the TLS exporter.  The signed `iat` and
`exp` claims remain present for wire compatibility and must describe a short,
internally consistent interval, but they are not compared with the server wall
clock.  A proof captured from one QUIC/TLS connection therefore cannot be
replayed in another, while loss or manipulation of NTP cannot deny public-key
authentication.  This exception is limited to public-key identities; OIDC
tokens retain their normal time-based validation.

#### CMXsafe session lifecycle hooks

Strict CMXsafe gateway mode can optionally invoke external lifecycle hooks:

```bash
ssh3-server \
  -cmxsafe-gateway-name gateway.example \
  -cmxsafe-session-start-hook /usr/libexec/cmxsafe-session-start \
  -cmxsafe-session-end-hook /usr/libexec/cmxsafe-session-end \
  -cmxsafe-session-hook-timeout 5s \
  -cert /run/cmxsafe/active.pem -key /run/cmxsafe/active.key
```

The start hook runs synchronously after authentication and policy loading but
before the server accepts any channel. A failure or timeout rejects the
conversation. The end hook runs exactly once when the conversation handler
returns, including after a failed start, so it can remove a partial allocation.
Its failure is logged without command output or hook environment values and
does not replace the conversation result.

Hooks are executed directly, without a shell or interpolated arguments. Both
receive `CMXSAFE_USERNAME`, the same `CMXSAFE_SESSION_ID`, and
`CMXSAFE_SERVER_ID` in their environment. Both IDs are 32 cryptographically
random bytes encoded as lowercase hexadecimal. The session ID is an opaque
lease identifier unique to the conversation. The server ID is generated once
when the hooks are configured, remains stable for the life of that server
process, and changes after a restart. Failure to generate either ID fails
closed. Hook paths must be absolute. These flags are rejected unless
`-cmxsafe-gateway-name` enables strict CMXsafe mode; when they are omitted,
server behavior is unchanged.

### Using the SSH3 client
Once you have an SSH3 server running, you can connect to it using the SSH3 client similarly to what
you did with your classical SSHv2 tool.

Here is the usage of the `ssh3` executable:

```
Usage of ssh3:
  -pubkey-for-agent string
        if set, use an agent key whose public key matches the one in the specified path
  -privkey string
        private key file
  -use-password
        if set, do classical password authentication
  -forward-agent
        if set, forwards ssh agent to be used with sshv2 connections on the remote host
  -no-session
        do not open a remote session; keep configured forwards active until the connection closes or a signal is received (OpenSSH -N equivalent)
  -forward-tcp string
        if set, take a localport/remoteip@remoteport forwarding localhost@localport towards remoteip@remoteport
  -forward-udp string
        if set, take a localport/remoteip@remoteport forwarding localhost@localport towards remoteip@remoteport
  -multicast-interface string
        endpoint interface used for local UDP multicast membership and delivery; required for multicast local listeners/targets
  -proxy-jump string
    	if set, performs a proxy jump using the specified remote host as proxy
  -insecure
        if set, skip server certificate verification
  -keylog string
        Write QUIC TLS keys and master secret in the specified keylog file: only for debugging purpose
  -use-oidc string
        if set, force the use of OpenID Connect with the specified issuer url as parameter
  -oidc-config string
        OpenID Connect json config file containing the "client_id" and "client_secret" fields needed for most identity providers
  -do-pkce
        if set, perform PKCE challenge-response with oidc
  -v    if set, enable verbose mode
```

#### Private-key authentication
You can connect to your SSH3 server at my-server.example.org listening on `/my-secret-path` using the private key located in `~/.ssh/id_rsa` with the following command:

      ssh3 -privkey ~/.ssh/id_rsa username@my-server.example.org/my-secret-path

#### Agent-based private key authentication
The SSH3 client works with the OpenSSH agent and uses the classical `SSH_AUTH_SOCK` environment variable to
communicate with this agent. Similarly to OpenSSH, SSH3 will list the keys provided by the SSH agent
and connect using the first key listen by the agent by default.
If you want to specify a specific key to use with the agent, you can either specify the private key
directly with the `-privkey` argument like above, or specify the corresponding public key using the
`-pubkey-for-agent` argument. This allows you to authenticate in situations where only the agent has
a direct access to the private key but you only have access to the public key.

#### Password-based authentication
While discouraged, you can connect to your server using passwords (if explicitly enabled on the `ssh3-server`)
with the following command:

      ssh3 -use-password username@my-server.example.org/my-secret-path

#### Forwarding without a remote session

Use `-no-session` (the SSH3 equivalent of OpenSSH's `-N`) when the connection
exists only to carry direct or reverse forwards. The client establishes every
configured forward and then remains active until it receives `SIGINT`,
`SIGTERM`, or `SIGHUP`, or until the SSH3 connection closes. It does not open a
session channel, request a shell, execute a remote command, or trigger a forced
command configured for session channels.

For example, keep a reverse TCP forward active without starting a remote shell:

      ssh3 -no-session -reverse-tcp 9000/127.0.0.1@9000/:: \
        username@my-server.example.org/my-secret-path

`-no-session` cannot be combined with a remote command or `-forward-agent`.
Without this flag, the existing shell/command behavior is unchanged.

#### Config-based session establishment
`ssh3` parses your OpenSSH config. Currently, it only handles the `Hostname`; `User`, `Port` and `IdentityFile` OpenSSH options.
It also adds new option only used by SSH3, such as `URLPath` or `UDPProxyJump`. `URLPath` allows you to omit the secret URL path in your
SSH3 command. `UDPProxyJump` allows you to perform SSH3 (#proxy-jump)[Proxy Jump] and has the same meaning as the `-proxy-jump` command-line argument.
Let's say you have the following lines in your OpenSSH config located in `~/.ssh/config` :
```
IgnoreUnknown URLPath
Host my-server
  HostName 192.0.2.0
  User username
  IdentityFile ~/.ssh/id_rsa
  URLPath /my-secret-path
```

Similarly to what OpenSSH does, the following `ssh3` command will connect you to the SSH3 server running on 192.0.2.0 on UDP port 443 using public key authentication with the private key located in `.ssh/id_rsa` :

      ssh3 my-server/my-secret-path

If you do not want a config-based utilization of SSH3, you can read the sections below to see how to use the CLI parameters of `ssh3`.

#### OpenID Connect authentication (still experimental)
This feature allows you to connect using an external identity provider such as the one
of your company or any other provider that implements the OpenID Connect standard, such as Google Identity,
Github or Microsoft Entra. The authentication flow is illustrated in the GIF below.

<div align="center">
<img src="resources/figures/ssh3_oidc.gif" width=75%>

*Secure connection without private key using a Google account.*
</div>

The way it connects to your identity provider is configured in a file named `~/.ssh3/oidc_config.json`.
Below is an example `config.json` file for use with a Google account. This configuration file is an array
and can contain several identity providers configurations.
```json
[
    {
        "issuer_url": "https://accounts.google.com",
        "client_id": "<your_client_id>",
        "client_secret": "<your_client_secret>"
    }
]
```
This might change in the future, but currently, to make this feature work with your Google account, you will need to setup a new experimental application in your Google Cloud console and add your email as authorized users.
This will provide you with a `client_id` and a `client_secret` that you can then set in your `~/.ssh3/oidc_config.json`. On the server side, you just have to add the following line in your `~/.ssh3/authorized_identities`:

```
oidc <client_id> https://accounts.google.com <email>
```
We currently consider removing the need of setting the client_id in the `authorized_identities` file in the future.

#### Proxy jump
It is often the case that some SSH hosts can only be accessed through a gateway. SSH3 allows you to perform a Proxy Jump similarly to what is proposed by OpenSSH.
You can connect from A to C using B as a gateway/proxy. B and C must both be running a valid SSH3 server. This works by establishing UDP port forwarding on B to forward QUIC packets from A to C.
The connection from A to C is therefore fully end-to-end and B cannot decrypt or alter the SSH3 traffic between A and C.
