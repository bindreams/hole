//go:build go1.23
// +build go1.23

package tls

import (
	"bytes"
	"errors"
	"io"
	"net"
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
// for unhold before replying. conns counts accepted connections.
type fakeDoH struct {
	url         string
	requests    atomic.Int32
	conns       atomic.Int32
	hold        atomic.Bool
	arrived     chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
}

func (f *fakeDoH) unhold() { f.releaseOnce.Do(func() { close(f.release) }) }

func newFakeDoH(t *testing.T, hold bool, respond func(q *dns.Msg) *dns.Msg) *fakeDoH {
	f := &fakeDoH{arrived: make(chan struct{}, 16), release: make(chan struct{})}
	f.hold.Store(hold)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		if f.hold.Load() {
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
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			f.conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	// Runs before srv.Close, which waits for held handlers, when a test fails early.
	t.Cleanup(f.unhold)
	f.url = srv.URL + "/dns-query"
	return f
}

// FakeDoHForTest starts a fakeDoH for an external-package test and returns its URL.
func FakeDoHForTest(t *testing.T, respond func(q *dns.Msg) *dns.Msg) string {
	return newFakeDoH(t, false, respond).url
}

// UnansweringDoHForTest starts a resolver that takes a query and does not answer it
// while the test runs, so a lookup ends at the DoH client's timeout.
func UnansweringDoHForTest(t *testing.T) string {
	return newFakeDoH(t, true, func(*dns.Msg) *dns.Msg { return nil }).url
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

// cleanCache empties domain's cache entry now and when the test ends, after any
// lookup for domain the test started in the background, so none outlives the test
// to log into a later one's sink.
func cleanCache(t *testing.T, domain string) {
	DeleteECHCacheEntryForTest(domain)
	t.Cleanup(func() {
		awaitLookups(domain)
		DeleteECHCacheEntryForTest(domain)
	})
}

// awaitLookups returns once no lookup for domain is in flight: it joins the one in
// flight, or runs an empty call when there is none.
func awaitLookups(domain string) {
	<-echLookups.DoChan(domain, func() (interface{}, error) { return nil, nil })
}

func seedEntry(domain string, rec record) {
	mutex.Lock()
	defer mutex.Unlock()
	dnsCache[domain] = rec
}

// assertBetween checks that got lies in [before+d, after+d].
func assertBetween(t *testing.T, what string, got, before, after time.Time, d time.Duration) {
	t.Helper()
	if got.Before(before.Add(d)) || got.After(after.Add(d)) {
		t.Fatalf("%s %v not in [%v, %v]", what, got, before.Add(d), after.Add(d))
	}
}

// joinHeldLookup joins the lookup in flight for domain, releases the server and
// returns the result, so no request outlives the test. A result that was not
// shared means no lookup was in flight.
func joinHeldLookup(t *testing.T, doh *fakeDoH, domain string) lookupResult {
	t.Helper()
	joined := startLookup(domain, doh.url, dohClient)
	doh.unhold()
	res := <-joined
	if !res.Shared {
		t.Fatal("no lookup was in flight to join")
	}
	return res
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
	assertBetween(t, "refresh point", rec.refresh, before, after, 150*time.Second)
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
	assertBetween(t, "refresh point", rec.refresh, before, after, 15*time.Second)
}

func TestQueryRecordBeforeRefreshPointMakesNoRequest(t *testing.T) {
	const domain = "before-refresh.example"
	cleanCache(t, domain)
	now := time.Now()
	seedEntry(domain, record{record: []byte{0x01}, refresh: now.Add(time.Hour)})
	doh := newFakeDoH(t, false, positiveReply(domain, 60, []byte{0x02}))

	config, err := QueryRecord(domain, doh.url)
	if err != nil || !bytes.Equal(config, []byte{0x01}) {
		t.Fatalf("QueryRecord() = %x, %v; want the cached 01", config, err)
	}
	if got := doh.requests.Load(); got != 0 {
		t.Fatalf("DoH requests = %d, want 0", got)
	}
}

// An entry past its refresh point is returned without waiting on the held
// refresh, which then replaces it.
func TestQueryRecordServesWhileRefreshing(t *testing.T) {
	const domain = "serve-while-refreshing.example"
	cleanCache(t, domain)
	seed := record{record: []byte{0x01}, refresh: time.Now().Add(-time.Second)}
	seedEntry(domain, seed)
	fresh := []byte{0x02}
	doh := newFakeDoH(t, true, positiveReply(domain, 60, fresh))

	config, err := QueryRecord(domain, doh.url)
	if err != nil || !bytes.Equal(config, seed.record) {
		t.Fatalf("QueryRecord() = %x, %v; want the cached %x", config, err, seed.record)
	}
	if res := joinHeldLookup(t, doh, domain); res.Err != nil {
		t.Fatalf("refresh error = %v", res.Err)
	}
	if rec, _ := cachedEntry(domain); !bytes.Equal(rec.record, fresh) {
		t.Fatalf("entry = %x after the refresh, want %x", rec.record, fresh)
	}
	if got := doh.requests.Load(); got != 1 {
		t.Fatalf("DoH requests = %d, want 1", got)
	}
}

func TestQueryRecordFailedRefreshKeepsLastAnswer(t *testing.T) {
	const domain = "failed-refresh.example"
	cleanCache(t, domain)
	seed := record{record: []byte{0x01}, refresh: time.Now().Add(-time.Second)}
	seedEntry(domain, seed)
	doh := newFakeDoH(t, true, func(*dns.Msg) *dns.Msg { return nil })

	config, err := QueryRecord(domain, doh.url)
	if err != nil || !bytes.Equal(config, seed.record) {
		t.Fatalf("QueryRecord() = %x, %v; want the cached 01", config, err)
	}
	if res := joinHeldLookup(t, doh, domain); res.Err == nil {
		t.Fatal("the refresh must fail")
	}
	rec, _ := cachedEntry(domain)
	if !bytes.Equal(rec.record, seed.record) || !rec.refresh.Equal(seed.refresh) {
		t.Fatalf("entry = %+v, want unchanged %+v", rec, seed)
	}
}

// After a failed first lookup, dials stop waiting on the resolver: the next one
// gets the failure at once, with no config, while a new lookup runs behind it.
func TestQueryRecordColdFailureLeavesMarker(t *testing.T) {
	const domain = "cold-failure.example"
	cleanCache(t, domain)
	doh := newFakeDoH(t, false, func(*dns.Msg) *dns.Msg { return nil })

	if _, err := QueryRecord(domain, doh.url); err == nil {
		t.Fatal("the first QueryRecord() must fail")
	}
	doh.hold.Store(true)
	config, err := QueryRecord(domain, doh.url)
	if !errors.Is(err, errECHLookupFailed) || len(config) != 0 {
		t.Fatalf("QueryRecord() = %x, %v; want no config, errECHLookupFailed", config, err)
	}
	if res := joinHeldLookup(t, doh, domain); res.Err == nil {
		t.Fatal("the background lookup must fail")
	}
	if got := doh.requests.Load(); got != 2 {
		t.Fatalf("DoH requests = %d, want 2", got)
	}
}

// A failed lookup says nothing about the domain: the call fails, and the marker it
// leaves is due for refresh at once.
func TestQueryRecordFailureIsNotANegativeAnswer(t *testing.T) {
	replies := map[string]func(*dns.Msg) *dns.Msg{
		"http-500": func(*dns.Msg) *dns.Msg { return nil },
		"servfail": func(*dns.Msg) *dns.Msg { return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure}} },
	}
	for desc, reply := range replies {
		t.Run(desc, func(t *testing.T) {
			domain := "failure-" + desc + ".example"
			cleanCache(t, domain)
			doh := newFakeDoH(t, false, reply)

			if _, err := QueryRecord(domain, doh.url); err == nil {
				t.Fatal("QueryRecord() must fail")
			}
			rec, found := cachedEntry(domain)
			if !found || len(rec.record) != 0 || !rec.refresh.IsZero() {
				t.Fatalf("entry = %+v (found %v), want a marker with zero times", rec, found)
			}
		})
	}
}

// A lookup started while one for the same domain is in flight joins it.
func TestStartLookupSharesInFlight(t *testing.T) {
	const domain = "inflight.example"
	cleanCache(t, domain)
	doh := newFakeDoH(t, true, positiveReply(domain, 60, []byte{0x04}))

	first := startLookup(domain, doh.url, dohClient)
	<-doh.arrived
	second := startLookup(domain, doh.url, dohClient)
	doh.unhold()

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

// A zero-TTL answer is served, and the next dial refreshes it.
func TestQueryRecordZeroTTLIsStaleOnArrival(t *testing.T) {
	const domain = "zero-ttl.example"
	cleanCache(t, domain)
	ech := []byte{0x03}
	doh := newFakeDoH(t, false, positiveReply(domain, 0, ech))

	if _, err := QueryRecord(domain, doh.url); err != nil {
		t.Fatalf("QueryRecord() error = %v", err)
	}
	after := time.Now()
	rec, found := cachedEntry(domain)
	if !found || rec.refresh.IsZero() || rec.refresh.After(after) {
		t.Fatalf("entry = %+v (found %v), want one stale on arrival", rec, found)
	}

	doh.hold.Store(true)
	config, err := QueryRecord(domain, doh.url)
	if err != nil || !bytes.Equal(config, ech) {
		t.Fatalf("QueryRecord() = %x, %v; want the cached %x", config, err, ech)
	}
	if res := joinHeldLookup(t, doh, domain); res.Err != nil {
		t.Fatalf("refresh error = %v", res.Err)
	}
	if got := doh.requests.Load(); got != 2 {
		t.Fatalf("DoH requests = %d, want 2", got)
	}
}

// A negative answer with no SOA has no TTL (RFC 2308 §5). The warning names the
// resolver, so the per-dial lookup it causes has a visible cause.
func TestQueryRecordNoSOAWarnsAndIsStaleOnArrival(t *testing.T) {
	const domain = "no-soa.example"
	cleanCache(t, domain)
	doh := newFakeDoH(t, false, func(*dns.Msg) *dns.Msg { return &dns.Msg{} })
	var sink allLogs
	log.RegisterHandler(&sink)
	t.Cleanup(func() { log.RegisterHandler(discardInternalLog{}) })

	config, err := QueryRecord(domain, doh.url)
	after := time.Now()
	if err != nil || len(config) != 0 {
		t.Fatalf("QueryRecord() = %x, %v; want no config, no error", config, err)
	}
	rec, found := cachedEntry(domain)
	if !found || rec.refresh.IsZero() || rec.refresh.After(after) {
		t.Fatalf("entry = %+v (found %v), want one stale on arrival", rec, found)
	}
	for _, msg := range sink.all() {
		if strings.Contains(msg, "[Warning]") && strings.Contains(msg, doh.url) {
			return
		}
	}
	t.Fatalf("want a warning naming the resolver, got %q", sink.all())
}
