# Exit DNS Shield

PQVPN carries one canonical DNS policy across CLI, TUI and GUI: `off`, `custom`, `privacy`, `security`, `family`, or `maximum`. The wire-level `dnscrypt` value remains a compatibility alias for unfiltered DNS.

`custom` is intentionally different from every preset: the exit receives signed `off`, while the client loads up to eight local regular files (16 MiB combined, 500,000 normalized domains) and optional domain rules. Matching DNS questions are answered locally with NXDOMAIN before they enter the tunnel. The files, rules, and matching decisions never reach Pi-hole. Plain domain lists, hosts-file rows, and common `||domain^` adblock rows are accepted; URLs and remote downloads are not.

- Every authenticated peer identity maps deterministically to one address in `100.64.0.0/10`.
- The requested policy is covered by the hybrid-signed HELLO. The exit recomputes the internal address from the authenticated Peer ID; it never accepts a client-selected IP.
- Filtered profiles use the virtual resolver at `100.64.0.1:53`. The exit checks the packet source against the authenticated peer and forwards DNS over TCP or UDP to Pi-hole at `127.0.0.1:1053`. Pi-hole can select the peer's group using the authenticated tunnel address.
- `off` and the legacy `dnscrypt` alias use no Pi-hole blocklists.
- Pi-hole uses only the local verified DNSCrypt listener on `127.0.0.1:53`; it fails closed when DNSCrypt is missing. The exit template uses cryptostorm's Minisign-verified DeepDNS resolver and relay lists, dynamic `p2` resolver selection, and a dynamically selected anonymizing relay on a distinct network.

Run `pqvpn-exit-shield provision` on the exit to create the groups and
download the lists. Enable `pqvpn-shield.socket` after verifying that Pi-hole
answers on loopback and that the configured upstream and profiles pass DNS
queries. The PQVPN service connects to this socket as the `pqvpn` user with
`NoNewPrivileges=yes`. Each assignment runs separately as the Pi-hole user,
with only the network administration capability needed to configure a source
address on loopback. Assignments require enabled, populated lists and refuse
to replace a mapping owned by another authenticated peer. The `off` and
`dnscrypt` groups have no blocklists. If the exit firewall blocks loopback traffic
from the `pqvpn` account, allow only its TCP and UDP connections to
`127.0.0.1:1053` on `lo` before the private-destination reject rule.

An exit without Pi-hole can set `egress.manage_dns_shield` to `false`.
It accepts the wire profile `off` and rejects requests for other profiles.
Clients in this mode need a separate DNS resolver because the virtual Pi-hole
service address does not provide DNS. The default is `true`, which requires
successful Pi-hole assignment for every accepted HELLO.

`pqvpn-shield-refresh.timer` updates the exit presets once per day. A randomized delay of up to three hours spreads provider and server load, `AccuracySec=15m` avoids unnecessary wake-ups, and `Persistent=true` performs one catch-up after downtime. The low-priority oneshot runs a single Pi-hole gravity refresh; it does not poll continuously.

Pi-hole belongs on an egress node only. A bootstrap must not install it or expose DNS. Pi-hole ports remain loopback/internal; the public firewall needs PQVPN's transport port only. Additional transports such as udp2raw, Shadowsocks, V2Ray and obfs4 require matching client/server components and must remain disabled until their listener, route and firewall health checks pass.

No query history or client IP inventory is returned to the desktop. Aggregate counters can be exposed later through an authenticated, privacy-minimized control event.
