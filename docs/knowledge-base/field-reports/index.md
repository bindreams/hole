# Field reports

A field report records one failure seen on a real network: the setup, when it happened, what was measured, and what the
measurements suggest. Reports name networks and hosting providers. They do not name a person, a server or an address.

| Date          | Report                                                                                              | Client network               |
| ------------- | --------------------------------------------------------------------------------------------------- | ---------------------------- |
| June 2026     | [Network interference blocking TLS handshakes](2026-06-tls-handshake-block.md)                      | {term}`MGTS`, Moscow, Russia |
| August 2026   | [ECH config lookup failure with `ech=always`](2026-08-ech-lookup-failure.md)                        | Mobile network, Russia       |
| August 2026   | [Unanswered connections to a server behind Cloudflare](2026-08-cdn-fronted-server.md)               | Russia                       |
| November 2026 | [Tunnels through Cloudflare compared with direct tunnels](2026-11-cloudflare-and-direct-tunnels.md) | {term}`MGTS`, Moscow, Russia |

```{toctree}
---
hidden:
---
June 2026: TLS handshakes blocked <2026-06-tls-handshake-block.md>
August 2026: ECH config lookup failure <2026-08-ech-lookup-failure.md>
August 2026: server behind Cloudflare <2026-08-cdn-fronted-server.md>
November 2026: Cloudflare and direct tunnels <2026-11-cloudflare-and-direct-tunnels.md>
```
