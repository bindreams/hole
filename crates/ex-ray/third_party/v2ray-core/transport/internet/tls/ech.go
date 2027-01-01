//go:build go1.23
// +build go1.23

package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/transport/internet"
)

// echCacheDomain is the single source of the DoH/cache key: echQueryDomain when
// set, else serverName, and "" when neither resolves to a domain. ApplyECH and
// RefreshECHCache both key on it so a retry-config refresh lands under the key a
// future dial reads. Pass the same serverName ApplyECH sees (the resolved
// config.ServerName) so the keys match.
func echCacheDomain(echQueryDomain, serverName string) string {
	domain := echQueryDomain
	if domain == "" {
		domain = serverName
	}
	if addr := net.ParseAddress(domain); addr.Family().IsDomain() {
		return addr.Domain()
	}
	return ""
}

// dialServerName is the server name a dial to dest handshakes with: the
// configured name, else dest's address (WithDestination).
func (c *Config) dialServerName(dest net.Destination) string {
	config := &tls.Config{ServerName: c.parseServerName()}
	WithDestination(dest)(config)
	return config.ServerName
}

func ApplyECH(c *Config, config *tls.Config) error {
	var ECHConfig []byte
	var err error

	if len(c.EchConfig) > 0 {
		ECHConfig = c.EchConfig
	} else { // ECH config > DOH lookup
		domain := echCacheDomain(c.EchQueryDomain, config.ServerName)
		if domain == "" {
			return errNoECHName
		}
		ECHConfig, err = QueryRecord(domain, c.Ech_DOHserver)
		if err != nil {
			return err
		}
	}

	// No config (the domain publishes none, or an empty one): leave the list empty
	// and let the dial path decide (echRefusal).
	if len(ECHConfig) == 0 {
		return errNoECHConfig
	}

	config.EncryptedClientHelloConfigList = ECHConfig
	return nil
}

// ErrECHLookupNameNotADomain is PrefetchECH's error under RequireEch when the
// configured lookup name is not a domain: a config error, unlike a failed lookup.
var ErrECHLookupNameNotADomain = errors.New("the ECH lookup name (the ECH query domain, else the server name, else the server address) is not a domain, so the required ECH config cannot be looked up")

// ErrNoECHConfigPublished is PrefetchECH's error under RequireEch when the domain
// publishes no ECH config: an answer, unlike a failed lookup.
var ErrNoECHConfigPublished = errors.New("the server's domain publishes no ECH config, and one is required")

// PrefetchECH makes the first ECH lookup for c, the only one a dial waits on, so
// it runs before the tunnel's routes exist. A failed lookup is an error. Under
// RequireEch an answer with no config is one too (ErrNoECHConfigPublished), as is a
// configured name that is not a domain (ErrECHLookupNameNotADomain): no dial could
// succeed. server is the address
// every dial goes to, which names the lookup when c has no server name. A no-op
// unless c looks up ECH over DoH for a domain.
func PrefetchECH(c *Config, server net.Address) error {
	if len(c.EchConfig) > 0 || c.Ech_DOHserver == "" {
		return nil
	}
	domain := echCacheDomain(c.EchQueryDomain, c.dialServerName(net.Destination{Address: server}))
	if domain == "" {
		if c.RequireEch {
			return ErrECHLookupNameNotADomain
		}
		return nil
	}
	// Its own client, so refreshes on dohClient dial through the routes, never over
	// this connection.
	client := newDoHClient()
	defer client.CloseIdleConnections()
	res := <-startLookup(domain, c.Ech_DOHserver, client)
	if res.Err != nil {
		return res.Err
	}
	if config := res.Val.([]byte); c.RequireEch && len(config) == 0 {
		return ErrNoECHConfigPublished
	}
	return nil
}

// RefreshECHCache stores the server's retry_configs so FUTURE dials skip the
// stale config; the current connection's retry threads them directly, so this is
// best-effort. serverName is the resolved config.ServerName the rejected dial
// used, so the write keys identically to a future ApplyECH lookup. No-op on empty
// configs. retry_configs with no keyable domain (IP SNI, no EchQueryDomain) leaves
// a debug breadcrumb and writes nothing. Only an entry holding a config is
// updated, one due for refresh included since it is still served, and it keeps
// its refresh point: only the DNS record's TTL sets it.
func RefreshECHCache(c *Config, serverName string, retryConfigs []byte) {
	if len(retryConfigs) == 0 {
		return
	}
	echQueryDomain := ""
	if c != nil {
		echQueryDomain = c.EchQueryDomain
	}
	domain := echCacheDomain(echQueryDomain, serverName)
	if domain == "" {
		newError("ECH retry_configs received but no SNI domain to key the cache; future dials retry per-connection").AtDebug().WriteToLog()
		return
	}

	mutex.Lock()
	defer mutex.Unlock()
	rec, found := dnsCache[domain]
	if !found || len(rec.record) == 0 {
		return
	}
	rec.record = retryConfigs
	dnsCache[domain] = rec
}

// record is a cached echAnswer; an empty record means the domain publishes no
// ECH config. It is served until a later lookup replaces it. The TTL sets only
// refresh (half the TTL, RFC 2131's T1), from which a dial starts a new lookup. A
// failed first lookup leaves a marker: empty, with a zero refresh point. failing
// is set while the latest lookup failed, so a log line is written when that
// changes, not at every attempt.
type record struct {
	record  []byte
	refresh time.Time
	failing bool
}

// isFailureMarker reports whether the entry only records that no lookup has
// succeeded yet. An answer, even one without a config, always has a refresh point.
func (r record) isFailureMarker() bool {
	return len(r.record) == 0 && r.refresh.IsZero()
}

// errECHLookupFailed is QueryRecord's error when no lookup for the domain has
// succeeded, unlike a nil error with no config, which is an answer. Each failed
// attempt is logged where it is made, so a caller does not log it again.
var errECHLookupFailed = errors.New("ECH lookup failed")

var (
	dnsCache = make(map[string]record)
	mutex    sync.RWMutex

	// echLookups makes concurrent dials for one domain share a DoH lookup.
	echLookups singleflight.Group

	// dohClient is shared so queries reuse its connections.
	dohClient = newDoHClient()
)

// newDoHClient builds a DoH client. The timeout bounds a resolver that never
// answers.
func newDoHClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			IdleConnTimeout:   90 * time.Second,
			ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dest, err := net.ParseDestination(network + ":" + addr)
				if err != nil {
					return nil, err
				}
				return internet.DialSystem(ctx, dest, nil)
			},
		},
	}
}

type lookupResult = singleflight.Result

func cachedEntry(domain string) (record, bool) {
	mutex.RLock()
	defer mutex.RUnlock()
	rec, found := dnsCache[domain]
	return rec, found
}

// QueryRecord returns domain's ECH config, empty when it publishes none. With a
// cache entry it returns at once, starting a background lookup once the entry is
// due for refresh, so a dial never waits on a lookup routed through the tunnel.
// Only the first lookup is waited on. While no lookup has succeeded, the error is
// errECHLookupFailed.
func QueryRecord(domain string, server string) ([]byte, error) {
	if rec, found := cachedEntry(domain); found {
		if !time.Now().Before(rec.refresh) {
			startLookup(domain, server, dohClient)
		}
		if rec.isFailureMarker() {
			return nil, errECHLookupFailed
		}
		return rec.record, nil
	}
	res := <-startLookup(domain, server, dohClient)
	if res.Err != nil {
		return nil, fmt.Errorf("%w: %w", errECHLookupFailed, res.Err)
	}
	return res.Val.([]byte), nil
}

// startLookup starts a DoH lookup for domain, or joins the one in flight, and
// caches its answer until a later lookup replaces it, due for refresh at half the
// answer's TTL. A failure keeps the last answer, or leaves a marker when there is
// none. Each attempt retries on the next dial, so what is logged is the change: a
// first failure (or one after a success) at Error, a failure while failing at
// Debug, the first success after failures at Warning (the default log level then
// shows where an outage ends).
func startLookup(domain string, server string, client *http.Client) <-chan lookupResult {
	return echLookups.DoChan(domain, func() (interface{}, error) {
		if rec, found := cachedEntry(domain); found && time.Now().Before(rec.refresh) {
			return rec.record, nil
		}
		newError("Trying to query ECH config for domain: ", domain, " with ECH server: ", server).AtDebug().WriteToLog()
		answer, err := dohQuery(client, server, domain)
		now := time.Now()
		mutex.Lock()
		defer mutex.Unlock()
		if err != nil {
			rec := dnsCache[domain] // the last answer, or the zero marker
			if rec.failing {
				// Not Base(err): a wrapped error's severity is the more severe of the two.
				newError("ECH lookup for ", domain, " still failing: ", err).AtDebug().WriteToLog()
			} else {
				newError("ECH lookup for ", domain, " failed").Base(err).AtError().WriteToLog()
			}
			rec.failing = true
			dnsCache[domain] = rec
			return nil, err
		}
		if dnsCache[domain].failing {
			newError("ECH lookup for ", domain, " recovered").AtWarning().WriteToLog()
		}
		dnsCache[domain] = record{record: answer.config, refresh: now.Add(answer.ttl / 2)}
		return answer.config, nil
	})
}

// echAnswer is what a DoH answer says about a domain's ECH config: the config, or
// none (empty config), and how long that holds.
type echAnswer struct {
	config []byte
	ttl    time.Duration
}

func dohQuery(client *http.Client, server string, domain string) (echAnswer, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeHTTPS)
	m.Id = 0
	msg, err := m.Pack()
	if err != nil {
		return echAnswer{}, err
	}
	req, err := http.NewRequest("POST", server, bytes.NewReader(msg))
	if err != nil {
		return echAnswer{}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return echAnswer{}, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return echAnswer{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return echAnswer{}, newError("query failed with response code:", resp.StatusCode)
	}
	respMsg := new(dns.Msg)
	if err := respMsg.Unpack(respBody); err != nil {
		return echAnswer{}, err
	}
	answer, err := parseECHAnswer(respMsg, domain, server)
	if err != nil {
		return echAnswer{}, err
	}
	if len(answer.config) == 0 {
		newError("ECH answer: ", domain, " publishes no ECH config, TTL ", answer.ttl).AtDebug().WriteToLog()
	} else {
		newError("ECH answer: config of ", len(answer.config), " bytes, TTL ", answer.ttl).AtDebug().WriteToLog()
	}
	return answer, nil
}

// parseECHAnswer reads an HTTPS-query response for domain. It follows CNAMEs, and
// the TTL is the minimum over every record used. An AliasMode record at the end of
// the chain makes the answer one without a config, whatever the ServiceMode records
// beside it hold (RFC 9460 §2.4.2). With no HTTPS record at the end
// of the chain, the TTL is the negative TTL of RFC 2308 §5, from the authority
// SOA; with no SOA its TTL is 0, and a warning names server. A TTL with the high
// bit set reads as 0 (RFC 2181 §8). Any Rcode other than NOERROR and NXDOMAIN is
// a failed lookup, not an answer.
func parseECHAnswer(msg *dns.Msg, domain string, server string) (echAnswer, error) {
	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		return echAnswer{}, newError("ECH query failed with rcode ", dns.RcodeToString[msg.Rcode])
	}

	name := dns.CanonicalName(domain)
	ttl := uint32(math.MaxUint32)
	visited := map[string]bool{}
	for !visited[name] {
		visited[name] = true
		next := ""
		for _, rr := range msg.Answer {
			if cname, ok := rr.(*dns.CNAME); ok && dns.CanonicalName(cname.Hdr.Name) == name {
				ttl = min(ttl, rrTTL(cname.Hdr.Ttl))
				next = dns.CanonicalName(cname.Target)
				break
			}
		}
		if next == "" {
			break
		}
		name = next
	}

	var best *dns.SVCBECHConfig
	var bestPriority uint16
	haveHTTPS, haveAlias := false, false
	for _, rr := range msg.Answer {
		https, ok := rr.(*dns.HTTPS)
		if !ok || dns.CanonicalName(https.Hdr.Name) != name {
			continue
		}
		haveHTTPS = true
		ttl = min(ttl, rrTTL(https.Hdr.Ttl))
		// An AliasMode record (priority 0) carries no ECH; its target is not followed.
		if https.Priority == 0 {
			haveAlias = true
			continue
		}
		for _, v := range https.Value {
			if ech, ok := v.(*dns.SVCBECHConfig); ok && (best == nil || https.Priority < bestPriority) {
				best, bestPriority = ech, https.Priority
			}
		}
	}
	if best != nil && !haveAlias {
		return echAnswer{config: best.ECH, ttl: time.Duration(ttl) * time.Second}, nil
	}
	if haveHTTPS {
		return echAnswer{ttl: time.Duration(ttl) * time.Second}, nil
	}

	for _, rr := range msg.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			ttl = min(ttl, rrTTL(soa.Hdr.Ttl), rrTTL(soa.Minttl))
			return echAnswer{ttl: time.Duration(ttl) * time.Second}, nil
		}
	}
	newError("ECH resolver ", server, " sent a negative answer without an SOA, so it cannot be cached; every dial will query it again").AtWarning().WriteToLog()
	return echAnswer{}, nil
}

func rrTTL(ttl uint32) uint32 {
	if ttl&0x80000000 != 0 {
		return 0
	}
	return ttl
}
