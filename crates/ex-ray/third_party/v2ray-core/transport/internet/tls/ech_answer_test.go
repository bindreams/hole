//go:build go1.23
// +build go1.23

package tls

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/v2fly/v2ray-core/v5/common/log"
)

func hdr(name string, rrtype uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: dns.Fqdn(name), Rrtype: rrtype, Class: dns.ClassINET, Ttl: ttl}
}

func httpsRR(name string, ttl uint32, priority uint16, ech []byte) *dns.HTTPS {
	rr := &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr(name, dns.TypeHTTPS, ttl), Priority: priority, Target: "."}}
	rr.Value = append(rr.Value, &dns.SVCBAlpn{Alpn: []string{"h2"}})
	if ech != nil {
		rr.Value = append(rr.Value, &dns.SVCBECHConfig{ECH: ech})
	}
	return rr
}

func cnameRR(name, target string, ttl uint32) *dns.CNAME {
	return &dns.CNAME{Hdr: hdr(name, dns.TypeCNAME, ttl), Target: dns.Fqdn(target)}
}

func soaRR(zone string, ttl, minttl uint32) *dns.SOA {
	return &dns.SOA{Hdr: hdr(zone, dns.TypeSOA, ttl), Ns: "ns.example.", Mbox: "host.example.", Minttl: minttl}
}

func answerMsg(rcode int, answer []dns.RR, authority []dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("server.example"), dns.TypeHTTPS)
	m.Response = true
	m.Rcode = rcode
	m.Answer = answer
	m.Ns = authority
	return m
}

func TestParseECHAnswer(t *testing.T) {
	ech := []byte{0x00, 0x05, 0xfe, 0x0d}
	other := []byte{0x00, 0x05, 0xfe, 0x0e}
	cases := []struct {
		desc        string
		msg         *dns.Msg
		wantConfig  []byte
		wantTTL     time.Duration
		wantWarning bool
	}{
		{
			desc:       "config, record TTL below the old floor",
			msg:        answerMsg(dns.RcodeSuccess, []dns.RR{httpsRR("server.example", 30, 1, ech)}, nil),
			wantConfig: ech,
			wantTTL:    30 * time.Second,
		},
		{
			desc: "config through a CNAME takes the chain's minimum TTL",
			msg: answerMsg(dns.RcodeSuccess, []dns.RR{
				cnameRR("server.example", "edge.example", 20),
				httpsRR("edge.example", 300, 1, ech),
			}, nil),
			wantConfig: ech,
			wantTTL:    20 * time.Second,
		},
		{
			desc:       "owner name differs in case",
			msg:        answerMsg(dns.RcodeSuccess, []dns.RR{httpsRR("SERVER.Example", 30, 1, ech)}, nil),
			wantConfig: ech,
			wantTTL:    30 * time.Second,
		},
		{
			desc: "lowest priority number carrying ech wins",
			msg: answerMsg(dns.RcodeSuccess, []dns.RR{
				httpsRR("server.example", 60, 3, other),
				httpsRR("server.example", 60, 1, nil),
				httpsRR("server.example", 60, 2, ech),
			}, nil),
			wantConfig: ech,
			wantTTL:    60 * time.Second,
		},
		{
			desc:    "HTTPS record without ech is a negative answer with its TTL",
			msg:     answerMsg(dns.RcodeSuccess, []dns.RR{httpsRR("server.example", 120, 1, nil)}, nil),
			wantTTL: 120 * time.Second,
		},
		{
			desc: "AliasMode HTTPS record is an answer without ech, with its TTL",
			msg: answerMsg(dns.RcodeSuccess, []dns.RR{
				&dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr("server.example", dns.TypeHTTPS, 90), Priority: 0, Target: "pool.example."}},
			}, nil),
			wantTTL: 90 * time.Second,
		},
		{
			// RFC 9460 §2.4.2: an AliasMode record makes the client ignore the RRset's ServiceMode records.
			desc: "AliasMode beside a ServiceMode record with ech is an answer without ech",
			msg: answerMsg(dns.RcodeSuccess, []dns.RR{
				httpsRR("server.example", 60, 1, ech),
				&dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr("server.example", dns.TypeHTTPS, 300), Priority: 0, Target: "pool.example."}},
			}, nil),
			wantTTL: 60 * time.Second,
		},
		{
			desc:    "NODATA: SOA header TTL below its minimum",
			msg:     answerMsg(dns.RcodeSuccess, nil, []dns.RR{soaRR("example", 2888, 3600)}),
			wantTTL: 2888 * time.Second,
		},
		{
			desc:    "NXDOMAIN: SOA minimum below its header TTL",
			msg:     answerMsg(dns.RcodeNameError, nil, []dns.RR{soaRR("example", 1800, 600)}),
			wantTTL: 600 * time.Second,
		},
		{
			desc: "NODATA through a CNAME takes the chain's minimum TTL",
			msg: answerMsg(dns.RcodeSuccess,
				[]dns.RR{cnameRR("server.example", "edge.example", 60)},
				[]dns.RR{soaRR("example", 1800, 1800)}),
			wantTTL: 60 * time.Second,
		},
		{
			desc:        "NODATA without an SOA is not cacheable",
			msg:         answerMsg(dns.RcodeSuccess, nil, nil),
			wantWarning: true,
		},
		{
			desc:       "a TTL with the high bit set reads as zero",
			msg:        answerMsg(dns.RcodeSuccess, []dns.RR{httpsRR("server.example", 0x80000010, 1, ech)}, nil),
			wantConfig: ech,
		},
		{
			desc: "an SOA TTL with the high bit set reads as zero",
			msg:  answerMsg(dns.RcodeSuccess, nil, []dns.RR{soaRR("example", 0x80000010, 600)}),
		},
		{
			desc: "a CNAME loop ends",
			msg: answerMsg(dns.RcodeSuccess, []dns.RR{
				cnameRR("server.example", "edge.example", 60),
				cnameRR("edge.example", "server.example", 60),
			}, []dns.RR{soaRR("example", 300, 300)}),
			wantTTL: 60 * time.Second,
		},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			var sink allLogs
			log.RegisterHandler(&sink)
			t.Cleanup(func() { log.RegisterHandler(discardInternalLog{}) })

			got, err := parseECHAnswer(c.msg, "server.example", "https://resolver.test/dns-query")
			if err != nil {
				t.Fatalf("parseECHAnswer() error = %v", err)
			}
			if !bytes.Equal(got.config, c.wantConfig) {
				t.Fatalf("config = %x, want %x", got.config, c.wantConfig)
			}
			if got.ttl != c.wantTTL {
				t.Fatalf("ttl = %v, want %v", got.ttl, c.wantTTL)
			}
			warned := false
			for _, msg := range sink.all() {
				warned = warned || strings.Contains(msg, "[Warning]")
			}
			if warned != c.wantWarning {
				t.Fatalf("warning logged = %v, want %v; logs: %q", warned, c.wantWarning, sink.all())
			}
		})
	}
}

// A resolver that failed says nothing about the domain: it must not read as "no ECH config".
func TestParseECHAnswerFailureRcodes(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeFormatError} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			msg := answerMsg(rcode, nil, []dns.RR{soaRR("example", 300, 300)})
			if _, err := parseECHAnswer(msg, "server.example", "https://resolver.test/dns-query"); err == nil {
				t.Fatal("parseECHAnswer() must fail")
			}
		})
	}
}
