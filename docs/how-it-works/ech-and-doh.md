# ECH and DoH

When a client opens a TLS connection, the first message it sends, the ClientHello, normally carries the name of the
server it wants to reach in the clear, as the server name indication ({term}`SNI`). Anyone watching the network can read
it. For a proxy that is a problem: the name of the server's domain is visible, and a network that wants to block the
proxy can block that name. Hole uses two techniques so that the name is not exposed: {term}`ECH` and {term}`DoH`.

## ECH hides the server's name

Encrypted Client Hello encrypts the real server name inside the ClientHello. The server's domain publishes an *ECH
config* in its DNS records, and the client uses it to wrap the real name. An observer sees only the public name
that config carries.

In Hole, ECH is done by {term}`ex-ray`, for the connection from the plugin to your server, and it hides the proxy
server's domain, not the sites you browse. It applies only when the plugin's options turn TLS on.

### ECH modes

The `ech` plugin option has three values:

| What happens                                     | `disabled`                        | `advertised` (the default)            | `required`                            |
| ------------------------------------------------ | --------------------------------- | ------------------------------------- | ------------------------------------- |
| The domain publishes an ECH config               | Connects, with the name visible   | Connects with ECH                     | Connects with ECH                     |
| A resolver answers that the domain has none      | Connects, with the name visible   | Connects, with the name visible       | The connection fails                  |
| The lookup fails                                 | No lookup is made                 | The connection fails                  | The connection fails                  |
| `host` is an IP address, so nothing is looked up | Connects; there is no name to see | Connects; there is no name to see     | The connection fails                  |
| The network drops connections that use ECH       | Not affected                      | The connection fails                  | The connection fails                  |
| The server rejects ECH and sends new configs     | Not affected                      | Retries the connection once with them | Retries the connection once with them |
| The server rejects ECH and sends no new configs  | Not affected                      | The connection fails                  | The connection fails                  |

- **`advertised`** suits nearly everybody. The name is hidden whenever the server can hide it, and a server without ECH
  still works.
- **`required`** is for a server whose operator counts a connection without ECH as a breach. It also refuses a server
  whose domain stops publishing its config.
- **`disabled`** is for a network that drops connections using ECH. A home connection in Moscow did so in November 2026
  ([measurements](../knowledge-base/field-reports/2026-11-cloudflare-and-direct-tunnels.md)).

A failed lookup is a resolver that cannot be reached or does not answer in time, an error from it, or a reply that
cannot be used. A reply that the domain does not exist, or that it has no HTTPS record, is an answer.

No mode connects without ECH after a failure. Whoever can drop ECH connections or block the lookup could then make the
client show the name, which is what ECH is there to prevent. [RFC 9460](https://www.rfc-editor.org/rfc/rfc9460#section-3.1)
asks the same of a client that looks up over DoH.

Hole is stricter than [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849#section-6.1.6) in one case. Where a server
rejects ECH and sends no new configs, the RFC suggests trying again without ECH; Hole's connection fails.

With no resolver to ask, there is no lookup: `advertised` connects with the name visible, and `required` refuses to
start. Hole names a resolver unless its DNS settings list none and the config carries none.

The values were once called `never`, `auto` and `always`. ex-ray still reads them as `disabled`, `advertised` and
`required`, and logs a warning.

```{dropdown} When the server rotates its ECH key
A server can rotate its ECH key. A client holding an old config is rejected, and the rejection carries the new
configs (`retry_configs`, RFC 9849). ex-ray retries once with them and also refreshes its cached copy, so a rotation
costs one extra handshake and not a failed connection. The cache lives in ex-ray's patched copy of v2ray-core; see
{src}`the vendoring notes <crates/ex-ray/third_party/VENDORING.md#the-ech-patch-in-v2ray-core>`.
```

## DoH carries the lookups Hole must make privately

ECH needs a DNS lookup, and so does finding the server's address in the first place. A lookup over ordinary DNS is
visible to the network and can be altered by it. Hole therefore does three jobs over DoH, which sends the DNS query
inside an HTTPS connection to a resolver:

1. **Finding the server.** Before it connects, Hole looks up the server's name over DoH, through the resolvers in
   its DNS settings, and never through the operating system. The connection to the resolver is made straight to the
   resolver's address. Where Hole knows the provider, its name is sent as the server name and checked against the
   certificate. A server given as an IP address needs no lookup.
1. **Fetching the ECH config.** ex-ray asks a DoH resolver for the ECH config of the TLS server name, which is the
   plugin's `host` option (default `cloudfront.com`), and its lookup supports only DoH. What a failed lookup means
   depends on the [ECH mode](#ech-modes).
1. **DNS inside the tunnel,** when the DNS protocol is DoH, which is the default. See [DNS through the
   tunnel](dns.md).

The first lookup is the strictest. If no resolver answers properly, Hole does not fall back to the operating system:
the connection fails with a message that says what went wrong, for instance that a resolver's certificate could not be
verified, which can mean something on the network is intercepting encrypted connections. The only way around it is the
**Allow insecure bootstrap** setting, off by default, which lets a failed lookup fall back to the computer's ordinary
DNS. It exists for networks where every DoH resolver is blocked; with it on, the network can see which server you looked
up, and could change the answer. It applies whether or not the {term}`DNS forwarder` is on.

A resolver you add yourself must therefore speak DoH, since the server lookup always uses it, whichever protocol you
chose for DNS in the tunnel. For an address Hole has no entry for, it asks `https://<ip>/dns-query` on port 443 and checks
the certificate against the IP address, so the resolver's certificate has to list that address. A resolver whose
certificate carries only a hostname fails the lookup.

## Which resolver ex-ray is told to use

Hole gives ex-ray the address of one resolver, as a URL of the form `https://<ip>/dns-query` with an IP address and no
name. A name in that URL would send ex-ray to the system's DNS to find the resolver, which is the lookup this design
avoids. ex-ray accepts one URL and does not fail over to another, so Hole names a resolver that has answered: the one that
found the server's address. For a server given as an IP address there was no such lookup, so where ex-ray will ask one of
Hole's resolvers, Hole first asks them in order for the name servers of the DNS root, which tells them nothing about the
server, and names the first that answers. When no resolver completes an exchange, it names the first IPv4 resolver in the
settings, or the first one at all.

```{dropdown} When the config also sets ech-doh
A plugin's options may carry an `ech-doh` of their own. Hole replaces it only when its own resolver answered the server
lookup, or when the option names a host rather than an IP address, since that would cost a system DNS lookup. Otherwise the
option in the config stands. The logic is `hole_ech_doh_outranks` in {src}`crates/bridge/src/proxy/plugin.rs`.
```

## How long ex-ray keeps an ECH config

ex-ray looks up the ECH config of the server's domain when it starts, before it reports ready. Hole routes traffic into
the tunnel only after the plugin reports ready, so this first lookup goes to the resolver directly; a kill-switch block
already in force has no rule for that resolver and can stop it, and with it the connection ([#753](https://github.com/bindreams/hole/issues/753)).
ex-ray keeps the answer for its {term}`TTL`: the shortest TTL among the records the answer is made of, which are the
domain's HTTPS record and any CNAME in front of it. When the domain has no HTTPS record at all, it is the negative TTL
that the resolver sends with the answer ([RFC 2308](https://www.rfc-editor.org/rfc/rfc2308#section-5)).

Once half of that time has passed, the next connection ex-ray opens to the server starts a new lookup in the
background. While Hole routes traffic through the tunnel, that lookup goes through it too, and the connection that
carries it uses the config ex-ray already holds, so no connection waits for a lookup. While new lookups fail, ex-ray
keeps using the last answer, past its TTL if need be, and tries again with each new connection.

| Situation while connected                            | `advertised`                                                                                                                          | `required`                                                                                                                            |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| The domain stops publishing its ECH config           | Once a lookup returns no config, new connections show the name.                                                                       | Once a lookup returns no config, new connections fail. Reconnecting fails too, until the resolver returns a config again.             |
| The domain had no ECH config at the start            | ex-ray looks again with the first new connection after half the answer's TTL.                                                         | ex-ray did not start.                                                                                                                 |
| The resolver's negative answer carries no SOA record | ex-ray cannot tell how long the answer holds, so it looks again with every new connection and logs a warning that names the resolver. | ex-ray did not start.                                                                                                                 |
| The server rejects ECH and sends no new configs      | The connection fails, as it does when the server is down. A reconnect recovers once the resolver returns the domain's current record. | The connection fails, as it does when the server is down. A reconnect recovers once the resolver returns the domain's current record. |

In December 2026, Cloudflare's and Google's resolvers sent the SOA record with a negative answer.

An answer that holds an HTTPS record in alias form (priority 0) reads as publishing no ECH config: ex-ray ignores the
other HTTPS records beside it, as RFC 9460 requires, and does not follow the alias to its target
([#1460](https://github.com/bindreams/hole/issues/1460)).

```{dropdown} Where in the code
The server lookup: {src}`crates/bridge/src/dns/bootstrap.rs`. The ECH resolver choice:
{src}`crates/bridge/src/dns/ech.rs`. The ECH modes: {src}`crates/ex-ray/echmode.go`.
```
