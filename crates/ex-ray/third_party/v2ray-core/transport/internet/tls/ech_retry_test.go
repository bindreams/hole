//go:build go1.23
// +build go1.23

package tls

import (
	"testing"
	"time"

	"github.com/v2fly/v2ray-core/v5/common/log"
	"github.com/v2fly/v2ray-core/v5/transport/internet/security"
)

// internalCaptureLog records the last v2ray-core log message for an in-package
// test; the external config_test.go helper is not visible from package tls.
// discardInternalLog restores a no-op handler (RegisterHandler panics on nil).
type internalCaptureLog struct{ msg string }

func (c *internalCaptureLog) Handle(m log.Message) { c.msg = m.String() }
func (c *internalCaptureLog) last() string         { return c.msg }

type discardInternalLog struct{}

func (discardInternalLog) Handle(log.Message) {}

// echCacheDomain is the single source of the DoH/cache key: echQueryDomain when
// set, else the (already-resolved) serverName, and "" when neither resolves to a
// domain (an IP SNI has nothing to key a DoH lookup on).
func TestEchCacheDomain(t *testing.T) {
	cases := []struct {
		desc           string
		echQueryDomain string
		serverName     string
		want           string
	}{
		{"server name", "", "example.com", "example.com"},
		{"query domain overrides server name", "ech.example.org", "example.com", "ech.example.org"},
		{"ipv4 server name", "", "127.0.0.1", ""},
		{"ipv6 server name", "", "::1", ""},
		{"empty", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			if got := echCacheDomain(c.echQueryDomain, c.serverName); got != c.want {
				t.Fatalf("echCacheDomain() = %q, want %q", got, c.want)
			}
		})
	}
}

// RefreshECHCache writes retry_configs only into an entry that holds a config:
// the DNS record's TTL is the only source of a lifetime, so with no such entry it
// writes nothing.
func TestRefreshECHCacheWithoutConfigWritesNothing(t *testing.T) {
	cases := map[string]*record{
		"absent":   nil,
		"negative": {expire: time.Now().Add(time.Hour), refresh: time.Now().Add(time.Hour)},
		"marker":   {},
	}
	for desc, seed := range cases {
		t.Run(desc, func(t *testing.T) {
			domain := "refresh-" + desc + ".example"
			mutex.Lock()
			delete(dnsCache, domain)
			if seed != nil {
				dnsCache[domain] = *seed
			}
			mutex.Unlock()
			t.Cleanup(func() { DeleteECHCacheEntryForTest(domain) })

			RefreshECHCache(&Config{ServerName: domain}, domain, []byte{0xAB, 0xCD})

			mutex.RLock()
			rec, found := dnsCache[domain]
			mutex.RUnlock()
			if seed == nil {
				if found {
					t.Fatal("no entry must be created")
				}
				return
			}
			if string(rec.record) != string(seed.record) || !rec.expire.Equal(seed.expire) || !rec.refresh.Equal(seed.refresh) {
				t.Fatalf("entry = %+v, want unchanged %+v", rec, *seed)
			}
		})
	}
}

// An entry holding a config takes the retry_configs and keeps its expiry and
// refresh point EXACTLY, so the DoH-derived TTL is not clobbered. An expired entry
// is updated too: it is still being served.
func TestRefreshECHCachePreservesUnexpiredTTL(t *testing.T) {
	now := time.Now()
	cases := map[string]record{
		"live":    {record: []byte{0x01}, expire: now.Add(9999 * time.Hour), refresh: now.Add(5000 * time.Hour)},
		"expired": {record: []byte{0x01}, expire: now.Add(-time.Hour), refresh: now.Add(-2 * time.Hour)},
	}
	for desc, seed := range cases {
		t.Run(desc, func(t *testing.T) {
			domain := "refresh-keep-" + desc + ".example"
			seedEntry(domain, seed)
			t.Cleanup(func() { DeleteECHCacheEntryForTest(domain) })

			RefreshECHCache(&Config{ServerName: domain}, domain, []byte{0x02, 0x03})

			rec, _ := cachedEntry(domain)
			if string(rec.record) != string([]byte{0x02, 0x03}) {
				t.Fatalf("bytes not refreshed: %v", rec.record)
			}
			if !rec.expire.Equal(seed.expire) || !rec.refresh.Equal(seed.refresh) {
				t.Fatalf("times = %v, %v; want exactly the seeded %v, %v", rec.expire, rec.refresh, seed.expire, seed.refresh)
			}
		})
	}
}

// Empty retry_configs is a plain no-op: nothing to store, no log breadcrumb.
func TestRefreshECHCacheEmptyIsNoOp(t *testing.T) {
	const domain = "refresh-empty.example"
	mutex.Lock()
	delete(dnsCache, domain)
	mutex.Unlock()

	RefreshECHCache(&Config{ServerName: domain}, domain, nil)

	mutex.RLock()
	_, found := dnsCache[domain]
	mutex.RUnlock()
	if found {
		t.Fatal("empty retry_configs must not write a cache entry")
	}
}

// retry_configs arriving with no SNI domain to key the cache (IP SNI, no
// EchQueryDomain) cannot be stored; emit a breadcrumb so the dropped best-effort
// refresh is observable, and write nothing.
func TestRefreshECHCacheNoDomainLogsBreadcrumb(t *testing.T) {
	var sink internalCaptureLog
	log.RegisterHandler(&sink)
	t.Cleanup(func() { log.RegisterHandler(discardInternalLog{}) })

	RefreshECHCache(&Config{ServerName: "127.0.0.1"}, "127.0.0.1", []byte{0x01})

	if msg := sink.last(); msg == "" {
		t.Fatal("retry_configs with no keyable domain must emit a debug breadcrumb")
	}
}

// forceHandshake must observe the ECH rejection via Handshake(); a conn that
// lacks Handshake() is an unexpected engine — a contract violation, not a silent
// success. Returning nil would let an un-handshaked conn pass as established.
type noHandshakeConn struct{ security.Conn }

func TestForceHandshakeContractViolation(t *testing.T) {
	err := forceHandshake(noHandshakeConn{})
	if err == nil {
		t.Fatal("a conn lacking Handshake() must return a contract-violation error, not nil")
	}
}
