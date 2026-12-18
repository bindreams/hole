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
server's domain, not the sites you browse. It applies only when the plugin's options turn TLS on. The `ech` option has
three values:

| `ech=`               | Behaviour                                                                                                                                  |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `auto` (the default) | Use ECH when the server's ECH config can be fetched. When it cannot, connect anyway, with the name in the clear.                           |
| `always`             | Never send the name in the clear. If the config cannot be fetched, refuse to connect. If `host` is an IP address, ex-ray refuses to start. |
| `never`              | Do not use ECH.                                                                                                                            |

Choose `always` when exposing the name is worse than failing to connect. ECH also needs a server whose domain actually
publishes an ECH config; against one that does not, `auto` connects without it.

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
   plugin's `host` option (default `cloudfront.com`), and its lookup supports only DoH. With no domain there to look up
   (`host` is an IP address), ECH is not applied: under `ech=auto` the connection goes ahead without it, and under
   `ech=always` ex-ray refuses to start.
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
avoids. The resolver is the one that answered the server lookup. When none did (the server is an IP address, or no resolver
completed an exchange), it is the first IPv4 resolver in the settings, or the first one at all. ex-ray accepts one
URL and does not fail over to another.

```{dropdown} When the config also sets ech-doh
A plugin's options may carry an `ech-doh` of their own. Hole replaces it only when its own resolver answered the lookup,
or when the option names a host rather than an IP address, since that would cost a system DNS lookup. Otherwise the
option in the config stands. The logic is `hole_ech_doh_outranks` in {src}`crates/bridge/src/proxy/plugin.rs`.
```

## How long ex-ray keeps an ECH config

ex-ray looks up the ECH config of the server's domain when it starts, before it reports ready. Hole routes traffic into
the tunnel only after the plugin reports ready, so this first lookup goes to the resolver directly; a kill-switch block
already in force has no rule for that resolver and can stop it ([#753](https://github.com/bindreams/hole/issues/753)).
ex-ray keeps the answer for its {term}`TTL`: the shortest TTL among the records the answer is made of, which are the
domain's HTTPS record and any CNAME in front of it. When the domain has no HTTPS record at all, it is the negative TTL
that the resolver sends with the answer ([RFC 2308](https://www.rfc-editor.org/rfc/rfc2308#section-5)).

Once half of that time has passed, the next connection ex-ray opens to the server starts a new lookup in the
background. While Hole routes traffic through the tunnel, that lookup goes through it too, and the connection that
carries it uses the config ex-ray already holds, so no connection waits for a lookup. While new lookups fail, ex-ray
keeps using the last answer, past its TTL if need be, and tries again with each new connection.

| Situation                                                                              | What happens                                                                                                                                        |
| -------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| The lookup at start fails, under `ech=always`                                          | ex-ray does not start, and the connection fails.                                                                                                    |
| The domain publishes no ECH config, under `ech=always`                                 | ex-ray does not start, and the connection fails.                                                                                                    |
| The domain stops publishing its ECH config while you are connected, under `ech=always` | Once a lookup returns no config, new connections fail. Reconnecting fails too, until the resolver returns an ECH config for the domain again.       |
| The lookup at start fails, under `ech=auto`                                            | ex-ray connects with the name in the clear, and looks the config up again with each new connection until a lookup succeeds.                         |
| The domain publishes no ECH config, under `ech=auto`                                   | ex-ray connects with the name in the clear, and looks again with the first new connection after half the answer's TTL.                              |
| The domain stops publishing its ECH config while you are connected, under `ech=auto`   | Once a lookup returns no config, ex-ray connects with the name in the clear.                                                                        |
| The resolver's negative answer carries no SOA record, under `ech=auto`                 | ex-ray cannot tell how long the answer holds, so it looks the config up again with every new connection and logs a warning that names the resolver. |
| The server rejects ECH and sends new configs                                           | ex-ray retries the connection once with them.                                                                                                       |
| The server rejects ECH and sends no new configs                                        | The connection fails, as it does when the server is down. A reconnect recovers once the resolver returns the domain's current record.               |

In December 2026, Cloudflare's and Google's resolvers sent the SOA record with a negative answer.

An answer that holds an HTTPS record in alias form (priority 0) reads as publishing no ECH config: ex-ray ignores the
other HTTPS records beside it, as RFC 9460 requires, and does not follow the alias to its target
([#1460](https://github.com/bindreams/hole/issues/1460)).

```{dropdown} Where in the code
The server lookup: {src}`crates/bridge/src/dns/bootstrap.rs`. The ECH resolver choice:
{src}`crates/bridge/src/dns/ech.rs`. ex-ray's options: {src}`crates/ex-ray/config.go`.
```
