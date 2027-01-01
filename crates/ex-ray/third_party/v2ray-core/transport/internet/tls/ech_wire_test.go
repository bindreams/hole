//go:build go1.24
// +build go1.24

package tls_test

import (
	"bytes"
	gotls "crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/v2fly/v2ray-core/v5/common"
	commonnet "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/transport/internet/security"
	. "github.com/v2fly/v2ray-core/v5/transport/internet/tls"
	"github.com/v2fly/v2ray-core/v5/transport/internet/tls/utls"
)

func utlsEngine(imitate string) func(*Config) (security.Engine, error) {
	return func(c *Config) (security.Engine, error) {
		return utls.NewUTLSSecurityEngineFromConfig(&utls.Config{TlsConfig: c, Imitate: imitate})
	}
}

// dialedName makes one dial through engine and returns the server name of the
// ClientHello it sent, and every byte it sent: none when it sent no ClientHello.
func dialedName(t *testing.T, engine security.Engine) (string, []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer ln.Close()
	seen := make(chan string, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_ = gotls.Server(raw, &gotls.Config{
			GetConfigForClient: func(hello *gotls.ClientHelloInfo) (*gotls.Config, error) {
				seen <- hello.ServerName
				return nil, errors.New("the test needs only the ClientHello")
			},
		}).Handshake()
	}()

	var mu sync.Mutex
	sent := &bytes.Buffer{}
	conn, err := DialClientWithECHRetry(engine, func() (net.Conn, error) {
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		return recordingConn{Conn: raw, mu: &mu, buf: sent}, nil
	}, security.OptionWithDestination{Dest: commonnet.TCPDestination(commonnet.LocalHostIP, 443)})
	if err == nil {
		conn.Close()
		t.Fatal("the server refuses every ClientHello, so no dial can succeed")
	}
	if sent.Len() == 0 {
		return "", nil
	}
	return <-seen, sent.Bytes()
}

// What a dial shows the network.
type shown string

const (
	nothing    shown = "no ClientHello"
	publicName shown = "the public name"
	serverName shown = "the server's name"
)

// A dial shows the server's name only after an answer that the domain has no ECH
// config, or where there is nothing to look up. Every failure keeps it back,
// whatever engine dials.
func TestDialShowsTheServerNameOnlyWhenThereIsNoECH(t *testing.T) {
	srv := newECHTestServer(t)

	answers := func(reply func(*dns.Msg) *dns.Msg) func(*testing.T) string {
		return func(t *testing.T) string { return FakeDoHForTest(t, reply) }
	}
	config := func(ech []byte) func(*testing.T) string {
		return answers(func(q *dns.Msg) *dns.Msg {
			return &dns.Msg{Answer: []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
				Hdr:      dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
				Priority: 1,
				Target:   ".",
				Value:    []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: ech}},
			}}}}
		})
	}
	rcode := func(rcode int) func(*testing.T) string {
		return answers(func(*dns.Msg) *dns.Msg { return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: rcode}} })
	}
	lookups := []struct {
		desc      string
		doh       func(*testing.T) string
		isAddress bool // the server name is an IP address
		// What is shown by an engine that can carry ECH, by one that cannot, and by
		// the first under RequireEch. The second shows nothing under RequireEch.
		carrying, unable, required shown
	}{
		{"config", config(srv.echConfigList), false, publicName, nothing, publicName},
		{"NODATA", rcode(dns.RcodeSuccess), false, serverName, serverName, nothing},
		{"NXDOMAIN", rcode(dns.RcodeNameError), false, serverName, serverName, nothing},
		{"SERVFAIL", rcode(dns.RcodeServerFailure), false, nothing, nothing, nothing},
		{"HTTP error", answers(func(*dns.Msg) *dns.Msg { return nil }), false, nothing, nothing, nothing},
		{"no connection", func(*testing.T) string { return "https://127.0.0.1:1/dns-query" }, false, nothing, nothing, nothing},
		{"timeout", UnansweringDoHForTest, false, nothing, nothing, nothing},
		{"unusable reply", func(t *testing.T) string {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("no DNS message")) }))
			t.Cleanup(s.Close)
			return s.URL
		}, false, nothing, nothing, nothing},
		{"unreadable config", config([]byte{1, 2, 3}), false, nothing, nothing, nothing},
		{"no domain", rcode(dns.RcodeSuccess), true, serverName, serverName, nothing},
		{"no resolver", func(*testing.T) string { return "" }, false, serverName, serverName, nothing},
	}
	engines := []struct {
		desc    string
		build   func(*Config) (security.Engine, error)
		carries bool
	}{
		{"crypto-tls", NewTLSSecurityEngineFromConfig, true},
		{"uTLS chrome", utlsEngine("chrome_auto"), true},
		{"uTLS edge", utlsEngine("edge_auto"), false},
	}
	for i, l := range lookups {
		for j, e := range engines {
			for _, requireEch := range []bool{false, true} {
				want := l.carrying
				switch {
				case !e.carries && requireEch:
					want = nothing
				case !e.carries:
					want = l.unable
				case requireEch:
					want = l.required
				}
				t.Run(fmt.Sprintf("%s/%s/required=%v", l.desc, e.desc, requireEch), func(t *testing.T) {
					t.Parallel()
					name := fmt.Sprintf("wire-%d-%d-%v.example", i, j, requireEch)
					if l.isAddress {
						name = "192.0.2.7"
					}
					t.Cleanup(func() { DeleteECHCacheEntryForTest(name) })
					engine, err := e.build(&Config{ServerName: name, Ech_DOHserver: l.doh(t), RequireEch: requireEch})
					common.Must(err)

					helloName, sent := dialedName(t, engine)
					got := serverName
					switch {
					case len(sent) == 0:
						got = nothing
					case helloName == srv.publicName && !bytes.Contains(sent, []byte(name)):
						got = publicName
					}
					if got != want {
						t.Errorf("the dial showed %s (SNI %q), want %s", got, helloName, want)
					}
				})
			}
		}
	}
}
