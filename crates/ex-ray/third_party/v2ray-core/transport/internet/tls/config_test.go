package tls_test

import (
	gotls "crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/common/protocol/tls/cert"
	"github.com/v2fly/v2ray-core/v5/common/serial"
	. "github.com/v2fly/v2ray-core/v5/transport/internet/tls"
)

func TestCertificateIssuing(t *testing.T) {
	certificate := ParseCertificate(cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign)))
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	c := &Config{
		Certificate: []*Certificate{
			certificate,
		},
	}

	tlsConfig := c.GetTLSConfig()
	v2rayCert, err := tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
		ServerName: "www.v2fly.org",
	})
	common.Must(err)

	x509Cert, err := x509.ParseCertificate(v2rayCert.Certificate[0])
	common.Must(err)
	if !x509Cert.NotAfter.After(time.Now()) {
		t.Error("NotAfter: ", x509Cert.NotAfter)
	}
}

func TestExpiredCertificate(t *testing.T) {
	caCert := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	expiredCert := cert.MustGenerate(caCert, cert.NotAfter(time.Now().Add(time.Minute*-2)), cert.CommonName("www.v2fly.org"), cert.DNSNames("www.v2fly.org"))

	certificate := ParseCertificate(caCert)
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	certificate2 := ParseCertificate(expiredCert)

	c := &Config{
		Certificate: []*Certificate{
			certificate,
			certificate2,
		},
	}

	tlsConfig := c.GetTLSConfig()
	v2rayCert, err := tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
		ServerName: "www.v2fly.org",
	})
	common.Must(err)

	x509Cert, err := x509.ParseCertificate(v2rayCert.Certificate[0])
	common.Must(err)
	if !x509Cert.NotAfter.After(time.Now()) {
		t.Error("NotAfter: ", x509Cert.NotAfter)
	}
}

func TestInsecureCertificates(t *testing.T) {
	c := &Config{}

	tlsConfig := c.GetTLSConfig()
	if len(tlsConfig.CipherSuites) > 0 {
		t.Fatal("Unexpected tls cipher suites list: ", tlsConfig.CipherSuites)
	}
}

func BenchmarkCertificateIssuing(b *testing.B) {
	certificate := ParseCertificate(cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign)))
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	c := &Config{
		Certificate: []*Certificate{
			certificate,
		},
	}

	tlsConfig := c.GetTLSConfig()
	lenCerts := len(tlsConfig.Certificates)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, _ = tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
			ServerName: "www.v2fly.org",
		})
		delete(tlsConfig.NameToCertificate, "www.v2fly.org")
		tlsConfig.Certificates = tlsConfig.Certificates[:lenCerts]
	}
}

// With RequireEch, the engine must abort the dial when the ECH config can't be
// obtained, before any ClientHello is written, so the cleartext SNI never hits
// the wire. The DoH URL points at a closed port, so ApplyECH fails offline
// (leaving EncryptedClientHelloConfigList nil) without any network; the gate
// then returns an error from Client instead of constructing the TLS conn.
func TestEngineClientRequireEchGatesUnobtainableConfig(t *testing.T) {
	c := &Config{ServerName: "example.com", Ech_DOHserver: "https://127.0.0.1:1/dns-query", RequireEch: true}
	engine, err := NewTLSSecurityEngineFromConfig(c)
	common.Must(err)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	conn, err := engine.Client(client)
	if err == nil {
		t.Fatal("RequireEch + unobtainable ECH config must make Client return an error (no handshake)")
	}
	if conn != nil {
		t.Fatal("gated Client must not return a connection")
	}
}

// RequireEch must survive the protobuf wire: ex-ray sets it on the tls.Config,
// serializes via serial.ToTypedMessage, and v2ray deserializes before reading
// it. A getter-only struct field with no descriptor would be dropped here.
func TestConfigRequireEchRoundTrip(t *testing.T) {
	for _, want := range []bool{true, false} {
		typed := serial.ToTypedMessage(&Config{ServerName: "example.com", RequireEch: want})
		msg, err := serial.GetInstanceOf(typed)
		common.Must(err)
		got := msg.(*Config).GetRequireEch()
		if got != want {
			t.Errorf("RequireEch round-trip = %v, want %v", got, want)
		}
	}
}

// GetTLSConfigForClient bundles build + the ECH gate: a config that could not be
// looked up must fail closed (nil cfg, error) before a cleartext-SNI hello.
func TestGetTLSConfigForClient(t *testing.T) {
	for _, requireEch := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed lookup, require_ech %v", requireEch), func(t *testing.T) {
			c := &Config{ServerName: "example.com", Ech_DOHserver: "https://127.0.0.1:1/dns-query", RequireEch: requireEch}
			cfg, err := c.GetTLSConfigForClient()
			if err == nil {
				t.Fatal("a failed lookup must return an error")
			}
			if cfg != nil {
				t.Fatal("failed-closed factory must return a nil config")
			}
		})
	}
	t.Run("nil receiver", func(t *testing.T) {
		cfg, err := (*Config)(nil).GetTLSConfigForClient()
		if err != nil {
			t.Fatalf("nil receiver must not error: %v", err)
		}
		if cfg == nil {
			t.Fatal("nil receiver must build a default config")
		}
	})
}

// An engine that cannot carry ECH may dial only where no ECH config is called for;
// its refusal names the engine.
func TestGetTLSConfigForUnsupportedClient(t *testing.T) {
	for _, c := range []struct {
		desc    string
		config  *Config
		refused bool
	}{
		{"nil config", nil, false},
		{"no ECH source", &Config{ServerName: "example.com"}, false},
		{"no ECH source, required", &Config{ServerName: "example.com", RequireEch: true}, true},
		{"failed lookup", &Config{ServerName: "example.com", Ech_DOHserver: "https://127.0.0.1:1/dns-query"}, true},
		{"an ECH config", &Config{ServerName: "example.com", EchConfig: []byte{1}}, true},
	} {
		t.Run(c.desc, func(t *testing.T) {
			cfg, err := c.config.GetTLSConfigForUnsupportedClient("widget engine")
			if (err != nil) != c.refused || (cfg == nil) != c.refused {
				t.Fatalf("config %v, error %v; want refused = %v", cfg, err, c.refused)
			}
			if c.refused && !strings.Contains(err.Error(), "widget engine") {
				t.Fatalf("the refusal must name the engine, got: %v", err)
			}
		})
	}
}
