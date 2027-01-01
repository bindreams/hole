// Command ex-ray is a SIP003 plugin for Shadowsocks, built on v2ray-core. It
// carries the connection over WebSocket or QUIC, optionally over TLS with ECH,
// and is wire-compatible with shadowsocks/v2ray-plugin. It reports readiness to
// its parent as sitrep events on stdout. See README.md.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	core "github.com/v2fly/v2ray-core/v5"
	v2net "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/transport/internet/tls"
)

// VERSION is the string `-version` prints. It is "ex-ray" unless a build
// overrides it with `-ldflags -X main.VERSION=...`.
var VERSION = "ex-ray"

// failFatal reports err as a `fatal` sitrep and exits with ex-ray's
// config-class-error code (23), distinct from other exit codes so a
// supervisor does not treat a bad config as a crash worth restarting.
//
// err.Error() becomes the sitrep `detail`, so it must not embed operator-supplied
// option values (see redactedError).
func failFatal(err error) {
	emitFatal(err.Error(), nil)
	logFatal(err.Error())
	os.Exit(23)
}

// parseOptsIntoFlags applies the SIP003 environment (SS_PLUGIN_OPTIONS and the
// SS_* address variables, via parseEnv) to the package-level flag pointers, on
// top of whatever flag.Parse left there. Run it before registerTCPKeepAlive and
// buildV2Ray, both of which read the flags.
//
// A non-nil return is fatal: the caller must emit a `fatal` sitrep and exit
// non-zero rather than proceed with partially-applied flags. Option values are
// never echoed in the error. The per-option rules are the shared block at the
// top of options.go and each parse*Option helper's doc.
//
// localAddr/localPort always name the inbound listener this process binds, in
// both modes:
//   - client mode: localAddr/localPort come from SS_LOCAL_* (the Shadowsocks
//     client's plugin-facing endpoint), remoteAddr/remotePort from SS_REMOTE_*.
//   - server mode: this function swaps the pairs. SIP003 passes a server-side
//     plugin its public endpoint in SS_REMOTE_* and the address of the server to
//     forward into in SS_LOCAL_*, so localAddr/localPort take the SS_REMOTE_*
//     values and remoteAddr/remotePort take SS_LOCAL_*.
//
// Under `*server` a `localAddr` option therefore lands in *remoteAddr and a
// `remoteAddr` option in *localAddr, likewise for ports.
func parseOptsIntoFlags() error {
	opts, err := parseEnv()
	if err != nil {
		// Returned as is: parseEnv's two fault classes (a malformed
		// SS_PLUGIN_OPTIONS, an incomplete SS_* set) each name themselves.
		return err
	}

	if c, b := opts.Get("mode"); b {
		*mode = c
	}
	if err := parseIntOption(opts, "mux", mux); err != nil {
		return err
	}
	if err := parseIntOption(opts, "tcp-keepalive", tcpKeepAlive); err != nil {
		return err
	}
	if err := parseBoolOption(opts, "tls", tlsEnabled); err != nil {
		return err
	}
	if err := parseStringOption(opts, "host", host, false); err != nil {
		return err
	}
	if err := parseStringOption(opts, "path", path, false); err != nil {
		return err
	}
	// An empty cert/certRaw/key means "use the default" (server mode falls back to
	// ~/.acme.sh, see buildTLSConfig), so it is not fatal, unlike host/path above.
	if err := parseStringOption(opts, "cert", cert, true); err != nil {
		return err
	}
	if err := parseStringOption(opts, "certRaw", certRaw, true); err != nil {
		return err
	}
	if err := parseStringOption(opts, "key", key, true); err != nil {
		return err
	}
	// An empty loglevel is fatal like host/path: its default spelling is "warning"
	// or an absent key, and "loglevel=" would silently discard a CLI-set -loglevel.
	if err := parseStringOption(opts, "loglevel", logLevel, false); err != nil {
		return err
	}
	if err := parseBoolOption(opts, "server", server); err != nil {
		return err
	}
	// These four are assigned raw, with no parse*Option validation; the checks
	// on them are listenAddr (localAddr, localPort) and generateConfig (remoteAddr,
	// remotePort). A bare key (no `=`) reads as "1"
	// (see parsePluginOptions), so a bare `remoteAddr` sets the upstream
	// destination to the domain "1" and a bare `localPort` or `remotePort` sets
	// port 1; none of those checks rejects that.
	if c, b := opts.Get("localAddr"); b {
		if *server {
			*remoteAddr = c
		} else {
			*localAddr = c
		}
	}
	if c, b := opts.Get("localPort"); b {
		if *server {
			*remotePort = c
		} else {
			*localPort = c
		}
	}
	if c, b := opts.Get("remoteAddr"); b {
		if *server {
			*localAddr = c
		} else {
			*remoteAddr = c
		}
	}
	if c, b := opts.Get("remotePort"); b {
		if *server {
			*localPort = c
		} else {
			*remotePort = c
		}
	}

	if err := parseBoolOption(opts, "fastOpen", fastOpen); err != nil {
		return err
	}

	if err := parseBoolOption(opts, "__android_vpn", vpn); err != nil {
		return err
	}

	if err := parseIntOption(opts, "fwmark", fwmark); err != nil {
		return err
	}

	if err := parseEchOption(opts, echMode); err != nil {
		return err
	}
	if err := parseURLOption(opts, "ech-doh", echDoh); err != nil {
		return err
	}

	if *vpn {
		registerControlFunc()
	}

	return nil
}

// buildV2Ray generates the v2ray-core config and constructs the instance,
// returning it with generateConfig's client TLS config (nil for a server or
// plaintext client).
// parseOptsIntoFlags must have run first.
func buildV2Ray() (core.Server, *tls.Config, error) {
	config, clientTLS, err := generateConfig()
	if err != nil {
		return nil, nil, newError("failed to parse config").Base(err)
	}
	instance, err := core.New(config)
	if err != nil {
		return nil, nil, newError("failed to create v2ray instance").Base(err)
	}
	return instance, clientTLS, nil
}

// listenerNetwork reports the transport of the inbound listener ex-ray binds,
// from the *server and *mode flags: "udp" for server+quic (the quic inbound faces
// the remote client), "tcp" for everything else. Client mode is TCP even with
// mode=quic, because quic then applies only to the upstream hop. main reports the
// result as the `transports` value of the `ready` sitrep. An unknown *mode
// returns "tcp" and is rejected by generateConfig before `ready` is emitted.
func listenerNetwork() string {
	if *server && *mode == "quic" {
		return "udp"
	}
	return "tcp"
}

// printCoreVersion logs v2ray-core's version statement to stderr.
func printCoreVersion() {
	version := core.VersionStatement()
	for _, s := range version {
		logInfo(s)
	}
}

// printVersion writes the `-version` banner to stdout.
func printVersion() {
	fmt.Println("ex-ray", VERSION)
	fmt.Println("Go version", runtime.Version())
	fmt.Println("Yet another SIP003 plugin for shadowsocks")
}

// lookupUnlessStopped runs lookup, returning early with stopped set when a signal
// arrives on stop first.
func lookupUnlessStopped(lookup func() error, stop <-chan os.Signal) (stopped bool, err error) {
	done := make(chan error, 1)
	go func() { done <- lookup() }()
	select {
	case <-stop:
		return true, nil
	case err := <-done:
		return resultAfterLookup(err, stop)
	}
}

// resultAfterLookup is lookupUnlessStopped's result once lookup returned err: a
// signal already pending on stop still counts as a stop.
func resultAfterLookup(err error, stop <-chan os.Signal) (stopped bool, _ error) {
	select {
	case <-stop:
		return true, nil
	default:
		return false, err
	}
}

func main() {
	flag.Parse()

	if *version {
		// --version prints to stdout and exits before any sitrep emission, so
		// it is NOT part of the sitrep stream. Return early.
		printVersion()
		return
	}

	// hello must be the first sitrep line; nothing else may write to stdout before
	// it on this path. logInit and printCoreVersion log to stderr.
	emitHello()

	logInit()
	printCoreVersion()

	if err := parseOptsIntoFlags(); err != nil {
		failFatal(err)
	}

	// Must precede core.New: the vendored app/proxyman/outbound reads the registered
	// dialer controllers when it builds each handler's dialer.
	if err := registerTCPKeepAlive(); err != nil {
		failFatal(err)
	}

	// The address v2ray-core binds and that emitReady reports (see
	// parseOptsIntoFlags for the client/server mapping).
	listenHost, listenPort, err := listenAddr()
	if err != nil {
		failFatal(err)
	}
	localListenAddr := net.JoinHostPort(listenHost.IP().String(), listenPort.String())

	// The transport the inbound listener binds, reported as the sitrep transports.
	network := listenerNetwork()

	server, clientTLS, err := buildV2Ray()
	if err != nil {
		failFatal(err)
	}

	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)

	// A bind conflict is retryable by the host; any other Start failure is fatal.
	// The bind_conflict addr is the failed endpoint the classifier reports, or
	// localListenAddr when it reports none, so it is never empty (a host cannot
	// parse an empty one). The generic fatal detail is a fixed string, because
	// v2ray-core's Start error can embed *localAddr or *localPort verbatim; the
	// raw error still goes to stderr via logFatal.
	if err := server.Start(); err != nil {
		if errno, addr, ok := classifyBindError(err); ok {
			if addr == "" {
				addr = localListenAddr
			}
			emitBindConflict(errno, addr)
		} else {
			emitFatal("failed to start the v2ray-core inbound listener", nil)
		}
		logFatal("failed to start server:", err.Error())
		os.Exit(1)
	}

	defer func() {
		err := server.Close()
		if err != nil {
			logWarn(err.Error())
		}
	}()

	// The first ECH lookup, the only one a dial waits on. It reaches the resolver
	// directly, outside the tunnel, unless a lockdown cover blocks it. Every
	// dial goes to remoteAddr, which names the lookup when host leaves no name.
	if clientTLS != nil {
		stopped, err := lookupUnlessStopped(func() error { return tls.PrefetchECH(clientTLS, v2net.ParseAddress(*remoteAddr)) }, osSignals)
		if stopped {
			logInfo("stopped during the startup ECH lookup")
			return
		}
		if err != nil {
			logWarn("no ECH config at startup:", err.Error())
			if errors.Is(err, tls.ErrECHLookupNameNotADomain) {
				failFatal(errors.New("ech=" + echRequired + " needs the server name (host), or the server address when host leaves no name, to be a domain"))
			}
			detail := "the server's ECH config could not be looked up: no usable answer from the DoH resolver, and ech=" + *echMode + " does not connect without the answer"
			if errors.Is(err, tls.ErrNoECHConfigPublished) {
				detail = "the server's domain publishes no ECH config, and ech=" + echRequired + " does not connect without one"
			}
			// Not a config error, so it exits as a Start failure does.
			emitFatal(detail, nil)
			logFatal(detail)
			os.Exit(1)
		}
	}

	// Start is synchronous through the listener bind, so the listener is accepting
	// once it returns nil. listenAddr refuses port 0, so the requested port is the
	// bound port.
	emitReady(localListenAddr, []string{network})

	<-osSignals
}
