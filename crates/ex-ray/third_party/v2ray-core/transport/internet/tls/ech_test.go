//go:build go1.23
// +build go1.23

package tls

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/v2fly/v2ray-core/v5/common/log"
	"github.com/v2fly/v2ray-core/v5/common/net"
)

// An empty (zero-length) DoH ECH record is "unobtainable", not a usable config:
// ApplyECH must return an error and leave EncryptedClientHelloConfigList empty so
// the dial-path gate fires. The cache is seeded so the empty record is reached
// without any network. (A server advertising an empty SVCB ECH value would
// otherwise silently pass the gate.)
func TestApplyECHRejectsEmptyRecord(t *testing.T) {
	const domain = "empty-ech.example"
	mutex.Lock()
	dnsCache[domain] = record{record: []byte{}, refresh: time.Now().Add(time.Hour)}
	mutex.Unlock()
	defer func() {
		mutex.Lock()
		delete(dnsCache, domain)
		mutex.Unlock()
	}()

	c := &Config{ServerName: domain, Ech_DOHserver: "https://127.0.0.1:1/dns-query"}
	cfg := &tls.Config{ServerName: domain}
	if err := ApplyECH(c, cfg); err == nil {
		t.Fatal("ApplyECH must reject an empty ECH record")
	}
	if len(cfg.EncryptedClientHelloConfigList) != 0 {
		t.Fatal("ApplyECH must not apply an empty ECH record")
	}
}

// ApplyECH keys the DoH lookup on the RESOLVED config.ServerName, not the proto
// c.ServerName: a config with an empty proto ServerName but a destination domain
// (which WithDestination wrote into config.ServerName before GetTLSConfig calls
// ApplyECH) must still resolve a key and reach the cache, not abort as no-SNI.
func TestApplyECHKeysOnResolvedServerName(t *testing.T) {
	const domain = "resolved-sni.example"
	mutex.Lock()
	dnsCache[domain] = record{record: []byte{0x09}, refresh: time.Now().Add(time.Hour)}
	mutex.Unlock()
	t.Cleanup(func() {
		mutex.Lock()
		delete(dnsCache, domain)
		mutex.Unlock()
	})

	c := &Config{Ech_DOHserver: "https://127.0.0.1:1/dns-query"} // empty proto ServerName
	cfg := &tls.Config{ServerName: domain}                       // WithDestination already resolved it
	if err := ApplyECH(c, cfg); err != nil {
		t.Fatalf("ApplyECH must key on the resolved ServerName, got: %v", err)
	}
	if string(cfg.EncryptedClientHelloConfigList) != string([]byte{0x09}) {
		t.Fatalf("ApplyECH must apply the cached config for the resolved domain, got %v", cfg.EncryptedClientHelloConfigList)
	}
}

func TestPrefetchECHFillsCache(t *testing.T) {
	const domain = "prefetch.example"
	cleanCache(t, domain)
	ech := []byte{0x0a}
	doh := newFakeDoH(t, false, positiveReply(domain, 60, ech))

	if err := PrefetchECH(&Config{ServerName: domain, Ech_DOHserver: doh.url}, net.DomainAddress("destination.example")); err != nil {
		t.Fatalf("PrefetchECH() error = %v", err)
	}
	if rec, found := cachedEntry(domain); !found || string(rec.record) != string(ech) {
		t.Fatalf("entry = %+v (found %v), want config %x", rec, found, ech)
	}
}

// RequireEch against a domain that publishes no ECH config could never dial; the
// prefetch reports it, while without RequireEch it is accepted.
func TestPrefetchECHRequiredRefusesNegativeAnswer(t *testing.T) {
	for _, requireEch := range []bool{true, false} {
		domain := "prefetch-negative-" + map[bool]string{true: "required", false: "not-required"}[requireEch] + ".example"
		cleanCache(t, domain)
		doh := newFakeDoH(t, false, nodataReply(300))

		err := PrefetchECH(&Config{ServerName: domain, Ech_DOHserver: doh.url, RequireEch: requireEch}, net.DomainAddress("destination.example"))
		if requireEch && err == nil {
			t.Fatal("RequireEch: PrefetchECH() must fail on a negative answer")
		}
		if !requireEch && err != nil {
			t.Fatalf("without RequireEch: PrefetchECH() error = %v, want nil", err)
		}
	}
}

// A connection opened before the routes exist must not carry a later refresh:
// the shared client holds none from the prefetch.
func TestPrefetchECHLeavesNoIdleConnection(t *testing.T) {
	const domain = "prefetch-idle.example"
	cleanCache(t, domain)
	doh := newFakeDoH(t, false, positiveReply(domain, 60, []byte{0x0b}))

	if err := PrefetchECH(&Config{ServerName: domain, Ech_DOHserver: doh.url}, net.DomainAddress("destination.example")); err != nil {
		t.Fatalf("PrefetchECH() error = %v", err)
	}
	if _, err := dohQuery(dohClient, doh.url, domain); err != nil {
		t.Fatalf("dohQuery() error = %v", err)
	}
	if got := doh.conns.Load(); got != 2 {
		t.Fatalf("connections = %d, want 2 (the query after the prefetch opens its own)", got)
	}
}

// Under RequireEch a server name that is an IP gives every dial no domain to look
// up, so no dial could succeed.
func TestPrefetchECHRequiredRefusesIPServerName(t *testing.T) {
	doh := newFakeDoH(t, false, positiveReply("127.0.0.1", 60, []byte{0x0e}))

	if err := PrefetchECH(&Config{ServerName: "127.0.0.1", Ech_DOHserver: doh.url, RequireEch: true}, net.DomainAddress("destination.example")); err == nil {
		t.Fatal("RequireEch: PrefetchECH() must fail without a domain to look up")
	}
	if got := doh.requests.Load(); got != 0 {
		t.Fatalf("DoH requests = %d, want 0", got)
	}
}

// The lookup name is the ECH query domain when set, so the refusal must not blame
// the server name, which here is a domain.
func TestPrefetchECHRequiredRefusalNamesTheLookupName(t *testing.T) {
	doh := newFakeDoH(t, false, positiveReply("127.0.0.1", 60, []byte{0x0e}))

	c := &Config{ServerName: "server.example", EchQueryDomain: "127.0.0.1", Ech_DOHserver: doh.url, RequireEch: true}
	err := PrefetchECH(c, net.DomainAddress("destination.example"))
	if err == nil {
		t.Fatal("RequireEch: PrefetchECH() must fail without a domain to look up")
	}
	if !strings.Contains(err.Error(), "the ECH lookup name") {
		t.Fatalf("PrefetchECH() error = %q, want it to name the ECH lookup name", err)
	}
}

// Under RequireEch only a lookup name that is not a domain is a config error; a
// failed lookup or a domain without an ECH config says nothing about the config.
func TestPrefetchECHRequiredConfigErrorIsOnlyANonDomainName(t *testing.T) {
	serving := func(reply func(*dns.Msg) *dns.Msg) func(*testing.T) string {
		return func(t *testing.T) string { return newFakeDoH(t, false, reply).url }
	}
	cases := []struct {
		desc           string
		serverName     string
		echQueryDomain string
		doh            func(t *testing.T) string
		configError    bool
	}{
		{"IP server name", "127.0.0.1", "", serving(nodataReply(300)), true},
		{"IP ECH query domain", "server.example", "127.0.0.1", serving(nodataReply(300)), true},
		{"unreachable resolver", "", "", func(*testing.T) string { return "https://127.0.0.1:1/dns-query" }, false},
		{"HTTP error", "", "", serving(func(*dns.Msg) *dns.Msg { return nil }), false},
		{"SERVFAIL", "", "", serving(func(*dns.Msg) *dns.Msg { return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure}} }), false},
		{"no ECH config published", "", "", serving(nodataReply(300)), false},
	}
	for i, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			serverName := c.serverName
			if serverName == "" {
				serverName = fmt.Sprintf("prefetch-config-error-%d.example", i)
			}
			cleanCache(t, serverName)
			err := PrefetchECH(&Config{
				ServerName:     serverName,
				EchQueryDomain: c.echQueryDomain,
				Ech_DOHserver:  c.doh(t),
				RequireEch:     true,
			}, net.DomainAddress("destination.example"))
			if err == nil {
				t.Fatal("RequireEch: PrefetchECH() must fail")
			}
			if got := errors.Is(err, ErrECHLookupNameNotADomain); got != c.configError {
				t.Fatalf("errors.Is(%q, ErrECHLookupNameNotADomain) = %v, want %v", err, got, c.configError)
			}
		})
	}
}

func TestPrefetchECHNoopWithoutDoHOrDomain(t *testing.T) {
	doh := newFakeDoH(t, false, positiveReply("noop.example", 60, []byte{0x0c}))
	cases := map[string]*Config{
		"static config":  {ServerName: "noop.example", Ech_DOHserver: doh.url, EchConfig: []byte{0x0d}},
		"IP server name": {ServerName: "127.0.0.1", Ech_DOHserver: doh.url},
		"no DoH":         {ServerName: "noop.example"},
	}
	for desc, c := range cases {
		t.Run(desc, func(t *testing.T) {
			cleanCache(t, "noop.example")
			if err := PrefetchECH(c, net.DomainAddress("destination.example")); err != nil {
				t.Fatalf("PrefetchECH() error = %v", err)
			}
			if _, found := cachedEntry("noop.example"); found {
				t.Fatal("a no-op prefetch must not fill the cache")
			}
		})
	}
	if got := doh.requests.Load(); got != 0 {
		t.Fatalf("DoH requests = %d, want 0", got)
	}
}

// Without RequireEch a destination ECH cannot apply to is expected, so dialing it
// writes no Error line: a domain that publishes no ECH config logs one Debug line
// for its answer, not one per dial; an IP name has nothing to look up. A failed
// lookup stays an Error, and so does everything under RequireEch, which refuses
// the dial.
func TestGetTLSConfigLogsMissingECHAtErrorOnlyWhenItIsAFailure(t *testing.T) {
	cases := []struct {
		desc       string
		config     func(t *testing.T, domain string) *Config
		wantErrors bool
		wantDebugs int // lines saying the domain publishes no ECH config
	}{
		{"not required, domain publishes no ECH config", func(t *testing.T, domain string) *Config {
			return &Config{ServerName: domain, Ech_DOHserver: newFakeDoH(t, false, nodataReply(300)).url}
		}, false, 1},
		{"not required, IP server name", func(t *testing.T, domain string) *Config {
			return &Config{ServerName: "127.0.0.1", Ech_DOHserver: "https://127.0.0.1:1/dns-query"}
		}, false, 0},
		{"not required, resolver unreachable", func(t *testing.T, domain string) *Config {
			return &Config{ServerName: domain, Ech_DOHserver: "https://127.0.0.1:1/dns-query"}
		}, true, 0},
		{"required, domain publishes no ECH config", func(t *testing.T, domain string) *Config {
			return &Config{ServerName: domain, RequireEch: true, Ech_DOHserver: newFakeDoH(t, false, nodataReply(300)).url}
		}, true, 1},
		{"required, IP server name", func(t *testing.T, domain string) *Config {
			return &Config{ServerName: "127.0.0.1", RequireEch: true, Ech_DOHserver: "https://127.0.0.1:1/dns-query"}
		}, true, 0},
	}
	for i, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			// A domain of its own: lookups still in flight from another case are shared by name.
			domain := fmt.Sprintf("no-ech-log-%d.example", i)
			cleanCache(t, domain)
			config := c.config(t, domain)
			var sink allLogs
			log.RegisterHandler(&sink)
			t.Cleanup(func() { log.RegisterHandler(discardInternalLog{}) })

			for range 3 { // three dials
				config.GetTLSConfig()
			}
			awaitLookups(domain)

			// Only this case's lines: a dial's own, and its domain's lookups.
			errors, debugs := 0, 0
			for _, msg := range sink.all() {
				if strings.Contains(msg, "[Error]") && (strings.Contains(msg, "unable to set ECH") || strings.Contains(msg, "ECH lookup for "+domain+" ")) {
					errors++
				}
				if strings.Contains(msg, "[Debug]") && strings.Contains(msg, domain+" publishes no ECH config") {
					debugs++
				}
			}
			if (errors > 0) != c.wantErrors {
				t.Errorf("Error lines = %d, want some = %v; log: %q", errors, c.wantErrors, sink.all())
			}
			if debugs != c.wantDebugs {
				t.Errorf("'publishes no ECH config' Debug lines = %d, want %d; log: %q", debugs, c.wantDebugs, sink.all())
			}
		})
	}
}

// A failed lookup is logged by its transition, per domain: the first failure, and
// the first after a success, at Error; failures while already failing at Debug; the
// first success after failures at Warning (the default level shows where an outage
// ends). So an outage makes one Error line, not one per dial, and no failure goes
// unlogged. The same holds wherever the attempt is made: the one a dial waits on, a
// later one a dial starts in the background, and a refresh of a config still being
// served.
func TestFailedECHLookupsAreLoggedByTransition(t *testing.T) {
	const unreachable = "https://127.0.0.1:1/dns-query"
	// count is the lines at level about domain's lookups: another test's lookup
	// may log into this sink.
	count := func(sink *allLogs, domain, level, text string) int {
		n := 0
		for _, msg := range sink.all() {
			if strings.Contains(msg, "["+level+"]") && strings.Contains(msg, "ECH lookup for "+domain+" "+text) {
				n++
			}
		}
		return n
	}
	register := func(t *testing.T) *allLogs {
		sink := &allLogs{}
		log.RegisterHandler(sink)
		t.Cleanup(func() { log.RegisterHandler(discardInternalLog{}) })
		return sink
	}

	t.Run("failures, a recovery, failures again", func(t *testing.T) {
		const domain = "failed-lookup-transitions.example"
		cleanCache(t, domain)
		var answering atomic.Bool
		doh := newFakeDoH(t, false, func(q *dns.Msg) *dns.Msg {
			if !answering.Load() {
				return nil
			}
			return positiveReply(domain, 0, []byte{0x22})(q) // due for refresh at once
		})
		sink := register(t)
		lookup := func() { <-startLookup(domain, doh.url, dohClient) }
		want := func(step string, errors, stillFailing, recovered int) {
			t.Helper()
			if got := count(sink, domain, "Error", "failed"); got != errors {
				t.Errorf("%s: Error lines = %d, want %d; log: %q", step, got, errors, sink.all())
			}
			if got := count(sink, domain, "Debug", "still failing"); got != stillFailing {
				t.Errorf("%s: 'still failing' Debug lines = %d, want %d; log: %q", step, got, stillFailing, sink.all())
			}
			if got := count(sink, domain, "Warning", "recovered"); got != recovered {
				t.Errorf("%s: 'recovered' Warning lines = %d, want %d; log: %q", step, got, recovered, sink.all())
			}
		}

		lookup() // the lookup a dial waits on
		want("first failure", 1, 0, 0)
		lookup() // a retry a later dial starts
		lookup()
		want("two more failures", 1, 2, 0)

		answering.Store(true)
		lookup()
		want("recovery", 1, 2, 1)

		answering.Store(false)
		lookup() // a failed refresh of the served config
		want("first failure after a success", 2, 2, 1)
		lookup()
		want("a failure while failing", 2, 3, 1)

		answering.Store(true)
		lookup()
		want("second recovery", 2, 3, 2)
	})

	t.Run("a dial's own lookups", func(t *testing.T) {
		const domain = "failed-dials-logged.example"
		cleanCache(t, domain)
		sink := register(t)
		config := &Config{ServerName: domain, Ech_DOHserver: unreachable}

		config.GetTLSConfig() // the dial waits on the first lookup, which fails
		config.GetTLSConfig() // finds the failure marker and starts another lookup in the background
		awaitLookups(domain)
		if got := count(sink, domain, "Error", "failed"); got != 1 {
			t.Errorf("Error lines = %d across the failed dials, want 1; log: %q", got, sink.all())
		}
		if count(sink, domain, "Debug", "still failing") == 0 {
			t.Errorf("a failed retry was not logged: %q", sink.all())
		}
	})

	t.Run("a refresh of a served config", func(t *testing.T) {
		const domain = "failed-refresh-logged.example"
		cleanCache(t, domain)
		config := []byte{0x21}
		seedEntry(domain, record{record: config, refresh: time.Now().Add(-time.Minute)})
		sink := register(t)

		got, err := QueryRecord(domain, unreachable) // serves the config, refreshes in the background
		if err != nil || string(got) != string(config) {
			t.Fatalf("QueryRecord() = %x, %v, want the served config", got, err)
		}
		awaitLookups(domain)
		if got := count(sink, domain, "Error", "failed"); got != 1 {
			t.Errorf("Error lines = %d for the failed refresh, want 1; log: %q", got, sink.all())
		}
	})
}

// A name whose lookup failed is not a name that publishes no config: every dial
// that finds no config because the lookup failed, the first or a later one, sees
// the failure, and only an answer says "none".
func TestApplyECHTellsAFailedLookupFromNoConfig(t *testing.T) {
	cases := []struct {
		desc string
		doh  func(t *testing.T) string
		want error
	}{
		{"resolver unreachable", func(*testing.T) string { return "https://127.0.0.1:1/dns-query" }, errECHLookupFailed},
		{"domain publishes no ECH config", func(t *testing.T) string { return newFakeDoH(t, false, nodataReply(300)).url }, errNoECHConfig},
	}
	for i, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			domain := fmt.Sprintf("failed-or-none-%d.example", i)
			cleanCache(t, domain)
			config := &Config{ServerName: domain, Ech_DOHserver: c.doh(t)}
			for dial := 1; dial <= 3; dial++ {
				if err := ApplyECH(config, &tls.Config{ServerName: domain}); !errors.Is(err, c.want) {
					t.Fatalf("dial %d: ApplyECH() error = %v, want %v", dial, err, c.want)
				}
			}
		})
	}
}

// With no server name, each dial takes it from the server address, so that is the
// name the first lookup is made for; RequireEch against an address that is not a
// domain could never dial, and is refused before any request.
func TestPrefetchECHWithoutServerNameUsesTheServerAddress(t *testing.T) {
	cases := []struct {
		desc       string
		config     *Config
		server     net.Address
		wantLookup string // the domain looked up, "" for none
		wantErr    error
	}{
		{"domain address", &Config{}, net.DomainAddress("server-address.example"), "server-address.example", nil},
		{"domain address, RequireEch", &Config{RequireEch: true}, net.DomainAddress("server-address.example"), "server-address.example", nil},
		{"configured name wins", &Config{ServerName: "configured.example"}, net.DomainAddress("server-address.example"), "configured.example", nil},
		{"query domain wins", &Config{EchQueryDomain: "query.example"}, net.DomainAddress("server-address.example"), "query.example", nil},
		{"IP address", &Config{}, net.ParseAddress("192.0.2.1"), "", nil},
		{"IP address, RequireEch", &Config{RequireEch: true}, net.ParseAddress("192.0.2.1"), "", ErrECHLookupNameNotADomain},
		{"IPv6 address, RequireEch", &Config{RequireEch: true}, net.ParseAddress("2001:db8::1"), "", ErrECHLookupNameNotADomain},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			for _, domain := range []string{"server-address.example", "configured.example", "query.example"} {
				cleanCache(t, domain)
			}
			ech := []byte{0x0f}
			doh := newFakeDoH(t, false, func(q *dns.Msg) *dns.Msg {
				return &dns.Msg{Answer: []dns.RR{httpsRR(strings.TrimSuffix(q.Question[0].Name, "."), 60, 1, ech)}}
			})
			c.config.Ech_DOHserver = doh.url

			err := PrefetchECH(c.config, c.server)
			if !errors.Is(err, c.wantErr) {
				t.Fatalf("PrefetchECH() error = %v, want %v", err, c.wantErr)
			}
			wantRequests := int32(0)
			if c.wantLookup != "" {
				wantRequests = 1
			}
			if got := doh.requests.Load(); got != wantRequests {
				t.Fatalf("DoH requests = %d, want %d", got, wantRequests)
			}
			if c.wantLookup != "" {
				if rec, found := cachedEntry(c.wantLookup); !found || string(rec.record) != string(ech) {
					t.Fatalf("entry for %s = %+v (found %v), want config %x", c.wantLookup, rec, found, ech)
				}
			}
		})
	}
}
