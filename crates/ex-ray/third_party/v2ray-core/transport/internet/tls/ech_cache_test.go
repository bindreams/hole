//go:build go1.23
// +build go1.23

package tls

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/v2fly/v2ray-core/v5/common/log"
)

// fakeDoH is a plain-HTTP DoH server. respond builds the reply to each query; a
// nil reply is an HTTP 500. With hold set, each request signals arrived and waits
// for release before replying.
type fakeDoH struct {
	url      string
	requests atomic.Int32
	hold     bool
	arrived  chan struct{}
	release  chan struct{}
}

func newFakeDoH(t *testing.T, hold bool, respond func(q *dns.Msg) *dns.Msg) *fakeDoH {
	f := &fakeDoH{hold: hold, arrived: make(chan struct{}, 16), release: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		if f.hold {
			f.arrived <- struct{}{}
			<-f.release
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply := respond(q)
		if reply == nil {
			http.Error(w, "fail", http.StatusInternalServerError)
			return
		}
		rcode := reply.Rcode
		reply.SetReply(q)
		reply.Rcode = rcode
		out, err := reply.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL + "/dns-query"
	return f
}

func positiveReply(domain string, ttl uint32, ech []byte) func(*dns.Msg) *dns.Msg {
	return func(*dns.Msg) *dns.Msg {
		return &dns.Msg{Answer: []dns.RR{httpsRR(domain, ttl, 1, ech)}}
	}
}

func nodataReply(soaTTL uint32) func(*dns.Msg) *dns.Msg {
	return func(*dns.Msg) *dns.Msg {
		return &dns.Msg{Ns: []dns.RR{soaRR("example", soaTTL, soaTTL)}}
	}
}

type allLogs struct {
	mu   sync.Mutex
	msgs []string
}

func (l *allLogs) Handle(m log.Message) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, m.String())
}

func (l *allLogs) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.msgs...)
}

func cleanCache(t *testing.T, domain string) {
	DeleteECHCacheEntryForTest(domain)
	t.Cleanup(func() { DeleteECHCacheEntryForTest(domain) })
}

func cachedEntry(domain string) (record, bool) {
	mutex.RLock()
	defer mutex.RUnlock()
	rec, found := dnsCache[domain]
	return rec, found
}

func assertExpiresIn(t *testing.T, rec record, before, after time.Time, ttl time.Duration) {
	t.Helper()
	if rec.expire.Before(before.Add(ttl)) || rec.expire.After(after.Add(ttl)) {
		t.Fatalf("expiry %v not in [%v, %v]", rec.expire, before.Add(ttl), after.Add(ttl))
	}
}

func TestQueryRecordCachesNegativeAnswer(t *testing.T) {
	const domain = "negative.example"
	cleanCache(t, domain)
	doh := newFakeDoH(t, false, nodataReply(300))

	before := time.Now()
	for i := 0; i < 2; i++ {
		config, err := QueryRecord(domain, doh.url)
		if err != nil {
			t.Fatalf("QueryRecord() error = %v", err)
		}
		if len(config) != 0 {
			t.Fatalf("config = %x, want none", config)
		}
	}
	after := time.Now()

	if got := doh.requests.Load(); got != 1 {
		t.Fatalf("DoH requests = %d, want 1", got)
	}
	rec, found := cachedEntry(domain)
	if !found {
		t.Fatal("negative answer must be cached")
	}
	assertExpiresIn(t, rec, before, after, 300*time.Second)
}

func TestQueryRecordCachesPositiveForRecordTTL(t *testing.T) {
	const domain = "positive.example"
	cleanCache(t, domain)
	ech := []byte{0x00, 0x05}
	doh := newFakeDoH(t, false, positiveReply(domain, 30, ech))

	before := time.Now()
	config, err := QueryRecord(domain, doh.url)
	after := time.Now()
	if err != nil {
		t.Fatalf("QueryRecord() error = %v", err)
	}
	if !bytes.Equal(config, ech) {
		t.Fatalf("config = %x, want %x", config, ech)
	}
	rec, _ := cachedEntry(domain)
	assertExpiresIn(t, rec, before, after, 30*time.Second)
}

func TestQueryRecordRequeriesExpiredEntry(t *testing.T) {
	const domain = "expired.example"
	cleanCache(t, domain)
	mutex.Lock()
	dnsCache[domain] = record{record: []byte{0x01}, expire: time.Now().Add(-time.Second)}
	mutex.Unlock()
	ech := []byte{0x02}
	doh := newFakeDoH(t, false, positiveReply(domain, 60, ech))

	config, err := QueryRecord(domain, doh.url)
	if err != nil {
		t.Fatalf("QueryRecord() error = %v", err)
	}
	if !bytes.Equal(config, ech) || doh.requests.Load() != 1 {
		t.Fatalf("config = %x after %d requests, want %x after 1", config, doh.requests.Load(), ech)
	}
}

func TestQueryRecordZeroTTLNotCached(t *testing.T) {
	const domain = "zero-ttl.example"
	cleanCache(t, domain)
	doh := newFakeDoH(t, false, positiveReply(domain, 0, []byte{0x03}))

	for i := 0; i < 2; i++ {
		if _, err := QueryRecord(domain, doh.url); err != nil {
			t.Fatalf("QueryRecord() error = %v", err)
		}
	}
	if got := doh.requests.Load(); got != 2 {
		t.Fatalf("DoH requests = %d, want 2", got)
	}
	if _, found := cachedEntry(domain); found {
		t.Fatal("a zero-TTL answer must not be cached")
	}
}

// A failed lookup says nothing about the domain: it is not cached, so the next
// dial asks again.
func TestQueryRecordFailureNotCached(t *testing.T) {
	replies := map[string]func(*dns.Msg) *dns.Msg{
		"http-500": func(*dns.Msg) *dns.Msg { return nil },
		"servfail": func(*dns.Msg) *dns.Msg { return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure}} },
	}
	for desc, reply := range replies {
		t.Run(desc, func(t *testing.T) {
			domain := "failure-" + desc + ".example"
			cleanCache(t, domain)
			doh := newFakeDoH(t, false, reply)

			for i := 0; i < 2; i++ {
				if _, err := QueryRecord(domain, doh.url); err == nil {
					t.Fatal("QueryRecord() must fail")
				}
			}
			if got := doh.requests.Load(); got != 2 {
				t.Fatalf("DoH requests = %d, want 2", got)
			}
			if _, found := cachedEntry(domain); found {
				t.Fatal("a failed lookup must not be cached")
			}
		})
	}
}

// A lookup started while one for the same domain is in flight joins it.
func TestStartLookupSharesInFlight(t *testing.T) {
	const domain = "inflight.example"
	cleanCache(t, domain)
	doh := newFakeDoH(t, true, positiveReply(domain, 60, []byte{0x04}))

	first := startLookup(domain, doh.url)
	<-doh.arrived
	second := startLookup(domain, doh.url)
	close(doh.release)

	for _, ch := range []<-chan lookupResult{first, second} {
		res := <-ch
		if res.Err != nil {
			t.Fatalf("lookup error = %v", res.Err)
		}
		if !res.Shared {
			t.Fatal("both callers must share one lookup")
		}
	}
	if got := doh.requests.Load(); got != 1 {
		t.Fatalf("DoH requests = %d, want 1", got)
	}
}

// A negative answer with no SOA cannot be cached (RFC 2308 §5). The warning names
// the resolver, so the per-dial lookup it causes has a visible cause.
func TestQueryRecordNoSOAWarnsAndIsNotCached(t *testing.T) {
	const domain = "no-soa.example"
	cleanCache(t, domain)
	doh := newFakeDoH(t, false, func(*dns.Msg) *dns.Msg { return &dns.Msg{} })
	var sink allLogs
	log.RegisterHandler(&sink)
	t.Cleanup(func() { log.RegisterHandler(discardInternalLog{}) })

	config, err := QueryRecord(domain, doh.url)
	if err != nil || len(config) != 0 {
		t.Fatalf("QueryRecord() = %x, %v; want no config, no error", config, err)
	}
	if _, found := cachedEntry(domain); found {
		t.Fatal("a negative answer with no SOA must not be cached")
	}
	for _, msg := range sink.all() {
		if strings.Contains(msg, "[Warning]") && strings.Contains(msg, doh.url) {
			return
		}
	}
	t.Fatalf("want a warning naming the resolver, got %q", sink.all())
}
