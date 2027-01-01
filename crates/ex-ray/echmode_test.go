package main

import (
	"bytes"
	gotls "crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// A deprecated word is read as the mode that replaced it and warned about once,
// whether it came as the option or as the flag. The option wins over the flag.
func TestEchModeWords(t *testing.T) {
	for _, c := range []struct {
		desc, flag, options, want string
		wantLog                   string
	}{
		{"default", "", "", "advertised", ""},
		{"disabled", "", "ech=disabled", "disabled", ""},
		{"advertised", "", "ech=advertised", "advertised", ""},
		{"required", "", "ech=required", "required", ""},
		{"never", "", "ech=never", "disabled", "ech=never is deprecated, use ech=disabled"},
		{"auto", "", "ech=auto", "advertised", "ech=auto is deprecated, use ech=advertised"},
		{"always", "", "ech=always", "required", "ech=always is deprecated, use ech=required"},
		{"deprecated flag", "always", "", "required", "ech=always is deprecated, use ech=required"},
		{"option over a deprecated flag", "always", "ech=disabled", "disabled", ""},
		{"deprecated option over a flag", "required", "ech=auto", "advertised", "ech=auto is deprecated, use ech=advertised"},
	} {
		t.Run(c.desc, func(t *testing.T) {
			withEnv(t, c.options)
			if c.flag != "" {
				*echMode = c.flag
			}
			var logged bytes.Buffer
			log.SetOutput(&logged)
			defer log.SetOutput(os.Stderr)
			if err := parseOptsIntoFlags(); err != nil {
				t.Fatalf("parseOptsIntoFlags(): %v", err)
			}
			if *echMode != c.want {
				t.Errorf("mode = %q, want %q", *echMode, c.want)
			}
			wantLines := 0
			if c.wantLog != "" {
				wantLines = 1
			}
			if got := logged.String(); strings.Count(got, "\n") != wantLines || !strings.Contains(got, c.wantLog) {
				t.Errorf("logged %q, want %d line saying %q", got, wantLines, c.wantLog)
			}
		})
	}
}

// echConfigList is an ECHConfigList of one config (RFC 9849, section 4) for a server
// that answers for publicName. Nobody holds its key.
func echConfigList(publicName string) []byte {
	prefixed := func(b []byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) //nolint:gosec // G115: a few dozen bytes.
	}
	key := make([]byte, 32)
	key[0] = 9 // the X25519 base point, a valid public key

	contents := []byte{1, 0x00, 0x20} // config id, DHKEM(X25519, HKDF-SHA256)
	contents = append(contents, prefixed(key)...)
	contents = append(contents, prefixed([]byte{0, 1, 0, 1})...) // HKDF-SHA256, AES-128-GCM
	contents = append(contents, 32, byte(len(publicName)))       //nolint:gosec // G115: a short test name.
	contents = append(contents, publicName...)
	contents = append(contents, 0, 0) // no extensions
	return prefixed(append([]byte{0xfe, 0x0d}, prefixed(contents)...))
}

// startDoH starts a resolver over plain HTTP that answers a query with respond's
// reply, and with an unusable body where that is nil. ex-ray checks for https only
// in the ech-doh option, so the URL is passed as the flag.
func startDoH(t *testing.T, respond func(q *dns.Msg) *dns.Msg) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if err != nil || query.Unpack(body) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := respond(query)
		if reply == nil {
			_, _ = w.Write([]byte("no DNS message"))
			return
		}
		rcode := reply.Rcode
		reply.SetReply(query)
		reply.Rcode = rcode
		packed, err := reply.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// startSilentDoH starts a resolver whose connections open and never get an answer.
func startSilentDoH(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return "http://" + ln.Addr().String()
}

// startClientHelloRecorder starts a TLS server that refuses every ClientHello. It
// returns its address and the server names it was shown, in order.
func startClientHelloRecorder(t *testing.T) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); _ = ln.Close() })
	names := make(chan string)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = gotls.Server(conn, &gotls.Config{
				MinVersion: gotls.VersionTLS12,
				GetConfigForClient: func(hello *gotls.ClientHelloInfo) (*gotls.Config, error) {
					select {
					case names <- hello.ServerName:
					case <-done:
					}
					return nil, errors.New("the test needs only the ClientHello")
				},
			}).Handshake()
			_ = conn.Close()
		}
	}()
	return ln.Addr().String(), names
}

// sendThroughExRay sends traffic to the local port of a running ex-ray and returns
// the server name its dial then shows in the ClientHello.
func sendThroughExRay(t *testing.T, port string, names <-chan string) string {
	t.Helper()
	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("dialing ex-ray: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("traffic")); err != nil {
		t.Fatalf("sending through ex-ray: %v", err)
	}
	refused := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, conn); close(refused) }()
	select {
	case name := <-names:
		return name
	case <-refused:
		t.Fatal("ex-ray refused the connection without sending a ClientHello")
		return ""
	}
}

// requireNoClientHello fails if the recorder at addr was sent a ClientHello that
// nobody has read. The recorder takes connections in order, so one that was sent
// comes before the one made here.
func requireNoClientHello(t *testing.T, addr string, names <-chan string) {
	t.Helper()
	const marker = "marker.example"
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dialing the recorder: %v", err)
	}
	defer func() { _ = conn.Close() }()
	go func() {
		_ = gotls.Client(conn, &gotls.Config{ServerName: marker, MinVersion: gotls.VersionTLS12}).Handshake()
	}()
	if got := <-names; got != marker {
		t.Errorf("the failed start sent a ClientHello for %q", got)
	}
}

// startEnd is how a start ends: with a fatal detail and exit code, or ready, after
// which a dial shows serverName in the ClientHello.
type startEnd struct {
	detail     string
	exit       int
	serverName string
}

// The name a connection shows the network in each mode, for each way the lookup can
// end, read from the ClientHello the real main sends. A start that must not connect
// ends before ready and sends none.
func TestEchModeDecidesTheServerNameOnTheWire(t *testing.T) {
	const server, public = "server.example", "public.example"

	connects := func(name string) startEnd { return startEnd{"", 0, name} }
	failed := func(mode string) startEnd {
		return startEnd{"the server's ECH config could not be looked up: no usable answer from the DoH resolver, and ech=" + mode + " does not connect without the answer", 1, ""}
	}
	notPublished := startEnd{"the server's domain publishes no ECH config, and ech=required does not connect without one", 1, ""}
	notADomain := startEnd{"ech=required needs the server name (host), or the server address when host leaves no name, to be a domain", 23, ""}
	noResolver := startEnd{"ech=required requires ech-doh", 23, ""}

	rcode := func(rcode int) func(*testing.T) string {
		return func(t *testing.T) string {
			return startDoH(t, func(*dns.Msg) *dns.Msg { return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: rcode}} })
		}
	}
	for _, c := range []struct {
		desc                           string
		host                           string
		doh                            func(*testing.T) string
		disabled, advertised, required startEnd
	}{
		{"config", server, func(t *testing.T) string {
			return startDoH(t, func(q *dns.Msg) *dns.Msg {
				return &dns.Msg{Answer: []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
					Hdr:      dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
					Priority: 1,
					Target:   ".",
					Value:    []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: echConfigList(public)}},
				}}}}
			})
		}, connects(server), connects(public), connects(public)},
		{"NODATA", server, rcode(dns.RcodeSuccess), connects(server), connects(server), notPublished},
		{"NXDOMAIN", server, rcode(dns.RcodeNameError), connects(server), connects(server), notPublished},
		{"SERVFAIL", server, rcode(dns.RcodeServerFailure), connects(server), failed("advertised"), failed("required")},
		{"timeout", server, startSilentDoH, connects(server), failed("advertised"), failed("required")},
		{"unusable reply", server, func(t *testing.T) string {
			return startDoH(t, func(*dns.Msg) *dns.Msg { return nil })
		}, connects(server), failed("advertised"), failed("required")},
		{"no connection", server, func(*testing.T) string { return "http://127.0.0.1:1" }, connects(server), failed("advertised"), failed("required")},
		// TLS sends no server name for an IP address.
		{"no domain", "127.0.0.1", rcode(dns.RcodeSuccess), connects(""), connects(""), notADomain},
		{"no resolver", server, func(*testing.T) string { return "" }, connects(server), connects(server), noResolver},
	} {
		for word, want := range map[string]startEnd{
			"disabled": c.disabled, "never": c.disabled,
			"advertised": c.advertised, "auto": c.advertised,
			"required": c.required, "always": c.required,
		} {
			t.Run(c.desc+"/"+word, func(t *testing.T) {
				t.Parallel()
				remote, names := startClientHelloRecorder(t)
				host, port, err := net.SplitHostPort(remote)
				if err != nil {
					t.Fatalf("SplitHostPort: %v", err)
				}
				doh := "-ech-doh=" + c.doh(t)
				for {
					local := freeTCPPort(t)
					var shown string
					_, terminal, exit, stderr := runExRaySubprocessWhile(t, map[string]string{
						"SS_REMOTE_HOST":    host,
						"SS_REMOTE_PORT":    port,
						"SS_LOCAL_HOST":     "127.0.0.1",
						"SS_LOCAL_PORT":     local,
						"SS_PLUGIN_OPTIONS": "tls;path=/;mux=0;host=" + c.host + ";ech=" + word,
					}, func() { shown = sendThroughExRay(t, local, names) }, doh)
					if terminal["event"] == "bind_conflict" {
						errno, _ := terminal["errno"].(float64)
						if isAddrInUse(int(errno)) {
							continue
						}
					}
					if warned := strings.Count(stderr, "ech="+word+" is deprecated"); warned != map[string]int{"never": 1, "auto": 1, "always": 1}[word] {
						t.Errorf("%d deprecation warnings for ech=%s; stderr:\n%s", warned, word, stderr)
					}
					if want.detail == "" {
						if terminal["event"] != "ready" {
							t.Fatalf("terminal event = %v, want ready", terminal)
						}
						if shown != want.serverName {
							t.Errorf("the ClientHello names %q, want %q", shown, want.serverName)
						}
						return
					}
					detail, _ := terminal["detail"].(string)
					if terminal["event"] != "fatal" || !strings.Contains(detail, want.detail) || exit != want.exit {
						t.Errorf("terminal event = %v, exit code %d; want fatal with detail %q, exit code %d", terminal, exit, want.detail, want.exit)
					}
					requireNoClientHello(t, remote, names)
					return
				}
			})
		}
	}
}
