# Fedimint networking

Default ports:

* fedimintd p2p: 8173
* fedimint API: 8174
* ln-gateway API: 8175

To be expanded.

For the guardian P2P delivery and reconnection contract, see
[SPEC-guardian-p2p-delivery](../specs/SPEC-guardian-p2p-delivery.md).

## Guardian relay-only Iroh connections

Set `FM_IROH_P2P_ENABLE=false` (or `0`) before starting `fedimintd` to disable
direct IP transports for guardian P2P, the Iroh 1.x API listeners, and
guardian-origin Iroh 1.x API connections. Leave the variable unset or set it
to `true` or `1` to keep
the default direct-and-relay behavior. This local runtime option does not change
federation configuration, identities, or protocols and does not require another DKG.

In relay-only mode, the 1.x endpoints do not bind UDP sockets, advertise direct
IP addresses, or connect directly to peers. They ignore their configured IP bind
addresses. Direct-only connection overrides such as
`FM_IROH_CONNECT_OVERRIDES_PLAIN` cannot supply a usable path in this mode;
remove those overrides to use normal relay discovery.

Keep relays enabled (`FM_IROH_RELAYS_ENABLE` defaults to enabled), reachable,
and compatible with Iroh 1.x. Guardian P2P honors `FM_IROH_P2P_RELAY` and the
listener of the configured API identity honors `FM_IROH_RELAY`; the
transitional API listener always uses the Fedimint-operated relays. Disabling both IP transports and
relays prevents guardian startup because the endpoints cannot bind. Relay outages
or poor relay connectivity can interrupt P2P, stall consensus or setup/DKG, and prevent API
access; relay-only operation also adds relay bandwidth and latency costs.

This is not a guardian-wide or process-wide IP privacy guarantee. It does not
change TLS/WebSocket listeners or other network traffic. Relays and discovery
services still receive network traffic from the guardian. This option does not affect library clients or gateways.

## Guardian Iroh P2P upgrades

In Iroh-enabled federations, guardian-to-guardian P2P and the client-facing
guardian API both use Iroh 1.x. Iroh 0.35 and 1.x P2P transports cannot connect
to each other. Upgrades
across this boundary must therefore be coordinated. Consensus can continue while
a quorum (the required threshold of guardians) runs mutually compatible
software, so guardians may be upgraded in a staggered sequence. However, the old
transport loses quorum before the new transport gains it. Upgrade the guardians
in close succession to minimize this interval, during which neither group has
quorum and consensus cannot make progress. Rolling back across the incompatible
transport boundary is unsupported.

`FM_IROH_RELAY` configures the Iroh 1.x relays of the configured client API
identity and `FM_IROH_P2P_RELAY` those of guardian P2P; the transitional API
listener ignores both. These relay URLs are public information; do not include
credentials, tokens, or other secrets in any part of a URL. When either is
unset, that endpoint
uses the Fedimint-operated Iroh 1.x relays; an explicit list overrides that
default. `FM_IROH_RELAYS_ENABLE=0` disables relays regardless of the list. Both
must serve the Iroh 1.x relay protocol: a relay set up for the earlier Iroh 0.35
API listener cannot serve Iroh 1.x clients. Guardians that are not upgraded yet
still need such a relay, so do not replace a shared one in place; follow
[Custom API relay during the upgrade](#custom-api-relay-during-the-upgrade)
instead.

Configure relays by their origin, such as `https://relay.example`. From Iroh
1.5 on, guardians dial a configured relay URL differently than before:

- Before 1.5 a guardian dialed the relay at `/relay` and probed it at `/ping`
  whatever path the configured URL had; from 1.5 on it keeps the path and
  appends `relay` and `ping`. So `https://relay.example/relay` now dials
  `/relay/relay`, and a relay configured as `https://example.com/iroh/` is
  reached at `/iroh/relay` and `/iroh/ping` by upgraded guardians but at
  `/relay` and `/ping` by guardians that are not upgraded yet.
- From 1.5 on the URL's query is no longer sent to the relay, so a relay that
  authenticates guardians through a query parameter rejects them.

A relay that is the guardians' only route can stall consensus or setup if it
stops accepting them, so prepare an affected relay **before** upgrading any
guardian:

- **Origin relay configured with a path**, such as `https://relay.example/relay`:
  change the URL to the origin while the guardian still runs its current
  version, restart it, and check that a fresh connection goes through that
  relay.
- **Relay served under a prefix**, such as `https://example.com/iroh/`: keep
  serving `/relay` and `/ping` for guardians that are not upgraded yet, and
  route `/iroh/relay` and `/iroh/ping` to the same relay; the probe needs a
  successful 2xx response. Keep the old routes during the rollout. Upgrade one
  guardian first and, before upgrading the others, check that it advertises
  this relay as its home relay and that another guardian reaches it through
  the relay. An outbound connection from the upgraded guardian alone does not
  prove that.
- **Relay speaking the v3 relay protocol behind a proxy that terminates TLS**,
  with or without a prefix: the relay checks the public URL the guardian
  dialed, so add every public base URL guardians dial, including any prefix
  and non-default port such as `https://relay.example:8443/`, to the relay's
  `relay_urls` before upgrading the first guardian. Keep the old routes and
  protocol working during the rollout, and check the first upgraded guardian
  as above. Relays without v3 need no change for this.
- **Relay authenticating through a query parameter**: put an equivalent access
  restriction in place that does not depend on the query, such as an IP
  allowlist, **before** removing the token requirement. Check both that your
  guardians connect without the query and that other clients are still denied.
  If you cannot check both, postpone the upgrade.

A direct connection, an already open connection or another relay can hide a
broken setting, so check the relay itself, for example in its logs. Guardians
log a warning at startup for every relay URL with a path or a query, naming only
its host.

Guardian P2P and the client API listeners publish only their relay address
through Pkarr when one is available. Without a relay address, they publish their
direct IP addresses instead so guardians and clients can discover them by
endpoint ID. This fallback is required for relay-disabled deployments, but
discloses the guardian's direct P2P and API addresses to the configured Pkarr
service.

## Iroh 1.x client API

The client-facing API serves Iroh 1.x under the API identity from the
federation config, on the API bind address. Clients from 0.12.0 on try Iroh
0.35 and Iroh 1.x against that identity concurrently and keep whichever
connects, so they need no change. Older clients, v0.8 through v0.11, ship a
pre-release Iroh 1.x with an incompatible wire protocol and can no longer
connect over Iroh; Fedimint does not support them against this release. In an
Iroh-only federation they lose the ability to submit transactions as soon as
fewer than a threshold of guardians still run the previous release, and adding
WebSocket endpoints does not help them since they keep the URLs they stored.
Before upgrading the first guardian, ask the operators of the apps and gateways
that use the federation to confirm they run v0.12.0 or later. The listener
registers on the relays from `FM_IROH_RELAY`, see above.

The Iroh 1.x default relay set selects Fedimint-operated home relays rather than
n0's public relays. It is not an egress allowlist: clients and guardians can still
dial peers through other relay URLs advertised in those peers' address records.
The set also lists `eu01.iroh.fedimint.org` and `us01.iroh.fedimint.org`, which
do not resolve yet and are reserved for a later move to Fedimint-owned domains.
Iroh never selects an unreachable relay as home, so they are inert until they
serve an Iroh 1.x relay. Keep them unresolvable until then.

### Custom API relay during the upgrade

Before this release `FM_IROH_RELAY` set the Iroh 0.35 relay of the API identity
from the federation config, while the transitional identity used the upstream
Iroh default relays. Now the configured identity serves Iroh 1.x on
`FM_IROH_RELAY`, so a guardian that keeps a 0.35 relay in it strands the
clients of that identity, and the transitional identity moves to the
Fedimint-operated relays whatever `FM_IROH_RELAY` says. Returning clients find
it there through discovery, so a working custom relay proves nothing about
them. If you set `FM_IROH_RELAY` (which requires `FM_ENABLE_IROH`), upgrade in
this order:

1. Keep the Iroh 0.35 relay running; guardians that are not upgraded yet still
   serve their clients through it.
2. Provision a reachable Iroh 1.x relay on its own origin, such as
   `https://relay1.example`, and check before restarting that the guardian
   reaches the Fedimint-operated relays and the discovery services (Pkarr and
   the Iroh DNS server). The transitional identity depends on them even when
   the configured identity uses your relay, and in a relay-only deployment
   they are its only route. Clients from 0.12.0 through 0.13.0 dial `/relay`
   at the relay's origin whatever its path (see above), so behind a prefix on
   the host whose root `/relay` still serves the Iroh 0.35 relay they cannot
   reach upgraded guardians over the relay.
3. When restarting each guardian on the new release, set `FM_IROH_RELAY` to the
   Iroh 1.x relay, or unset it to use the Fedimint-operated relays.
4. After each restart, check that a client reaches the configured identity of
   that guardian through the intended relay, and the transitional identity
   through the Fedimint-operated relays, as described below.
5. Retire the Iroh 0.35 relay only once every guardian runs the new release.
   If the Iroh 1.x relay is served under a prefix anyway, retiring the Iroh
   0.35 relay does not retire the root `/relay` and `/ping` routes: point them
   at the same Iroh 1.x relay for as long as 0.12.0 through 0.13.0 clients
   connect, and check them with such a client that can reach the guardian only
   through the relay, not just with the current `fedimint-cli`.

Even without a custom relay, check after each restart that a client reaches
both identities over each route your clients need; a guardian can rely on
both. Where direct reachability matters, check a direct connection from outside
your network. With a relay available, the guardian publishes only its relay
address through Pkarr, so a client learns direct addresses through the
connection rather than from Pkarr. Where relay fallback matters, check that a
client rediscovers each identity through its home relay; a returning client of
the transitional identity has to find it on its new home relay. A successful
relay connection does not verify the direct UDP path.

`fedimint-cli dev query-federation-ips --require-direct` checks the configured
identity only: it reads the guardians' endpoints from a freshly downloaded
config and reports which path its connection to each one uses. It does not
reach the transitional identity and does not prove relay rediscovery.

To check the transitional identity of a restarted guardian, keep a
`fedimint-cli` 0.12.0 through 0.13.0 data directory from before the upgrade
that stored that guardian's transitional identity. Run each check with that
same client release from a fresh disposable copy of the directory, and send
the request to that guardian alone:
`fedimint-cli --data-dir <copy> dev api --peer-id <peer id> session_count`.

- **Relay rediscovery:** set no address override and block direct UDP to the
  guardian on the client host.
- **Direct UDP reachability:** set
  `FM_IROH_CONNECT_OVERRIDES_PLAIN=<transitional id>=<ip:port>` to the
  guardian's externally reachable transitional UDP socket, and block the
  relay. This checks the socket, not automatic discovery: with a relay
  available, Pkarr advertises only the relay, so a client learns direct
  addresses over a relayed connection first. To check that a connection is
  promoted to direct automatically, leave the relay open and observe a direct
  path on that same connection.

In each case, confirm that the request succeeded on the target guardian's
transitional listener: the `next` label of the `iroh_api_*` metrics. A
request to the whole federation can be answered by other guardians, and a
client that has learned the cleared advertisement returns to the configured
identity when reopened, so neither shows that the transitional listener works.

### Transitional identity

Releases 0.12.0 through 0.13.0 advertised a separately derived Iroh 1.x
identity in guardian metadata, and clients that learned it use it without
falling back to the original identity. The guardian clears the advertisement on
startup but keeps serving that identity, on the Fedimint-operated relays, so
those clients stay connected. A client that learns the cleared metadata while running returns to
the original identity when reopened. The transitional listener binds to
`FM_BIND_API_NEXT`, which defaults to the API bind port plus 10 (a random port
when the API port is random or too high for that), and only runs for a
federation configured with the Iroh API.

A client that stored the transitional identity for every guardian and stays
offline through the migration sends no requests to it, so a quiet `next` series
of the Iroh API request metrics does not show that such clients are gone. When
the client comes back, the transitional listener is the only way it can reach a
guardian and learn the cleared advertisement, so the listener always runs and
cannot be disabled. A later release will remove it after a grace period.

Earlier releases could turn the listener off with `--enable-iroh-next=false`,
`FM_IROH_NEXT_ENABLE=false` or the NixOS option `api_iroh_next.enable`. These
settings are now ignored with a warning; remove them. While the NixOS option is
set to false, the module keeps the listener's port out of the firewall as
before; to keep it closed once you remove the option, set
`api_iroh_next.openFirewall = false`.

The following UDP checks only matter when direct IP transports are enabled
(the default); a guardian with `FM_IROH_P2P_ENABLE=0` binds no UDP sockets.
If you had turned the listener off, check before upgrading that the UDP port of
`FM_BIND_API_NEXT` is free and, if clients connect directly rather than through
a relay, that your firewall and NAT let it through. Also check that the UDP port
of `FM_BIND_API` is free: the Iroh 0.35 listener fell back to a random port when
that port was taken, while now the guardian fails to start.

Like the 0.35 listener, the configured identity also listens on the other IP
family, without failing if it cannot. For an IPv4 API bind on port N, IPv6
prefers port N+1 and falls back to a random port when N+1 is taken on IPv6; for
an IPv6 API bind, IPv4 always uses a random port. Neither port is guaranteed, so
do not rely on a firewall rule for it alone.
