//go:build go1.23
// +build go1.23

package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"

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

func ApplyECH(c *Config, config *tls.Config) error {
	var ECHConfig []byte
	var err error

	if len(c.EchConfig) > 0 {
		ECHConfig = c.EchConfig
	} else { // ECH config > DOH lookup
		domain := echCacheDomain(c.EchQueryDomain, config.ServerName)
		if domain == "" {
			return newError("Using DOH for ECH needs SNI")
		}
		ECHConfig, err = QueryRecord(domain, c.Ech_DOHserver)
		if err != nil {
			return err
		}
	}

	// An empty record is unobtainable, not a usable config: leave the list empty
	// so the dial-path require-ECH gate fires instead of handshaking ECH-less.
	if len(ECHConfig) == 0 {
		return newError("empty ECH config")
	}

	config.EncryptedClientHelloConfigList = ECHConfig
	return nil
}

// RefreshECHCache stores the server's retry_configs so FUTURE dials skip the
// stale config; the current connection's retry threads them directly, so this is
// best-effort. serverName is the resolved config.ServerName the rejected dial
// used, so the write keys identically to a future ApplyECH lookup. No-op on empty
// configs. retry_configs with no keyable domain (IP SNI, no EchQueryDomain) leaves
// a debug breadcrumb and writes nothing. Keeps an un-expired entry's expiry so a
// fresh DoH TTL is not clobbered.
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
	rec := dnsCache[domain]
	rec.record = retryConfigs
	if !rec.expire.After(time.Now()) {
		rec.expire = time.Now().Add(600 * time.Second)
	}
	dnsCache[domain] = rec
}

type record struct {
	record []byte
	expire time.Time
}

var (
	dnsCache = make(map[string]record)
	mutex    sync.RWMutex
)

func QueryRecord(domain string, server string) ([]byte, error) {
	mutex.Lock()
	rec, found := dnsCache[domain]
	if found && rec.expire.After(time.Now()) {
		mutex.Unlock()
		return rec.record, nil
	}
	mutex.Unlock()

	newError("Trying to query ECH config for domain: ", domain, " with ECH server: ", server).AtDebug().WriteToLog()
	answer, err := dohQuery(server, domain)
	if err != nil {
		return []byte{}, err
	}

	mutex.Lock()
	defer mutex.Unlock()
	rec.record = answer.config
	rec.expire = time.Now().Add(answer.ttl)
	dnsCache[domain] = rec
	return answer.config, nil
}

// echAnswer is what a DoH answer says about a domain's ECH config: the config, or
// none (empty config), and how long that holds. A zero ttl must not be cached.
type echAnswer struct {
	config []byte
	ttl    time.Duration
}

func dohQuery(server string, domain string) (echAnswer, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeHTTPS)
	m.Id = 0
	msg, err := m.Pack()
	if err != nil {
		return echAnswer{}, err
	}
	tr := &http.Transport{
		IdleConnTimeout:   90 * time.Second,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := net.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, err
			}
			conn, err := internet.DialSystem(ctx, dest, nil)
			if err != nil {
				return nil, err
			}
			return conn, nil
		},
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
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
	answer, err := parseECHAnswer(respMsg, domain)
	if err != nil {
		return echAnswer{}, err
	}
	newError("ECH answer for ", domain, ": config of ", len(answer.config), " bytes, TTL ", answer.ttl).AtDebug().WriteToLog()
	return answer, nil
}

// parseECHAnswer reads an HTTPS-query response for domain. It follows CNAMEs, and
// the TTL is the minimum over every record used. With no HTTPS record at the end
// of the chain, the TTL is the negative TTL of RFC 2308 §5, from the authority
// SOA; with no SOA the answer is not cacheable. Any Rcode other than NOERROR and
// NXDOMAIN is a failed lookup, not an answer.
func parseECHAnswer(msg *dns.Msg, domain string) (echAnswer, error) {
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
				ttl = min(ttl, cname.Hdr.Ttl)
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
	haveHTTPS := false
	for _, rr := range msg.Answer {
		https, ok := rr.(*dns.HTTPS)
		if !ok || dns.CanonicalName(https.Hdr.Name) != name || https.Priority == 0 {
			continue
		}
		haveHTTPS = true
		ttl = min(ttl, https.Hdr.Ttl)
		for _, v := range https.Value {
			if ech, ok := v.(*dns.SVCBECHConfig); ok && (best == nil || https.Priority < bestPriority) {
				best, bestPriority = ech, https.Priority
			}
		}
	}
	if best != nil {
		return echAnswer{config: best.ECH, ttl: time.Duration(ttl) * time.Second}, nil
	}
	if haveHTTPS {
		return echAnswer{ttl: time.Duration(ttl) * time.Second}, nil
	}

	for _, rr := range msg.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			ttl = min(ttl, soa.Hdr.Ttl, soa.Minttl)
			return echAnswer{ttl: time.Duration(ttl) * time.Second}, nil
		}
	}
	return echAnswer{}, nil
}
