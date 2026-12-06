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
direct IP transports for guardian P2P, the transitional Iroh 1.x API listener,
and guardian-origin Iroh 1.x API connections. Leave the variable unset or set it
to `true` or `1` to keep
the default direct-and-relay behavior. This local runtime option does not change
federation configuration, identities, or protocols and does not require another DKG.

In relay-only mode, the 1.x endpoints do not bind UDP sockets, advertise direct
IP addresses, or connect directly to peers. They ignore their configured IP bind
addresses. Direct-only connection overrides such as
`FM_IROH_CONNECT_OVERRIDES_PLAIN` cannot supply a usable path in this mode;
remove those overrides to use normal relay discovery.

Keep relays enabled (`FM_IROH_RELAYS_ENABLE` defaults to enabled), reachable,
and compatible with Iroh 1.x. Guardian P2P honors `FM_IROH_P2P_RELAY`; the
transitional API uses Iroh's default 1.x relays. Disabling both IP transports and
relays prevents guardian startup because the endpoints cannot bind. Relay outages
or poor relay connectivity can interrupt P2P, stall consensus or setup/DKG, and prevent API
access; relay-only operation also adds relay bandwidth and latency costs.

This is not a guardian-wide or process-wide IP privacy guarantee. It does not
change inbound or outbound Iroh 0.35 connections, TLS/WebSocket listeners, or
other network traffic. The legacy Iroh 0.35 API remains enabled for compatibility;
both inbound and outbound Iroh 0.35 connections can still use direct IP
transports. Relays and discovery services still receive network traffic from the
guardian. This option does not affect library clients or gateways.

## Guardian Iroh P2P upgrades

In Iroh-enabled federations, guardian-to-guardian P2P uses Iroh 1.x while the
client-facing guardian API continues to use the backwards-compatible Iroh 0.35
endpoint. Iroh 0.35 and 1.x P2P transports cannot connect to each other. Upgrades
across this boundary must therefore be coordinated. Consensus can continue while
a quorum (the required threshold of guardians) runs mutually compatible
software, so guardians may be upgraded in a staggered sequence. However, the old
transport loses quorum before the new transport gains it. Upgrade the guardians
in close succession to minimize this interval, during which neither group has
quorum and consensus cannot make progress. Rolling back across the incompatible
transport boundary is unsupported.

`FM_IROH_RELAY` remains the Iroh 0.35 API relay setting. These relay URLs are
public information; do not include credentials, tokens, or other secrets in any
part of a URL.
`FM_IROH_P2P_RELAY` configures Iroh 1.x relays for guardian P2P. If the latter is
unset, guardian P2P uses the Fedimint-operated Iroh 1.x relays; an explicit list
overrides that default. `FM_IROH_RELAYS_ENABLE=0` disables relays regardless of
the list. Do not configure a 0.35-only relay as an Iroh 1.x P2P relay.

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

Guardian P2P publishes only its relay address through Pkarr when one is
available. Without a relay address, it publishes its direct IP addresses instead
so other guardians can discover it by endpoint ID. This fallback is required for
relay-disabled deployments, but discloses the guardian's direct P2P addresses to
the configured Pkarr service.

## Transitional Iroh 1.0 client API

The client-facing API keeps its original identity and Iroh 0.35 listener for
deployed clients. It also starts an Iroh 1.0 listener with a separately derived
identity by default. Set `FM_IROH_NEXT_ENABLE=false` to disable it before it is
advertised. Its bind address is configured by `FM_BIND_API_NEXT` and defaults
to the original API bind port plus 10. The Iroh 1.0 listener and capable clients
use the Fedimint-operated Iroh 1.x relay set. `FM_IROH_RELAYS_ENABLE=0` disables
relays for the listener; `FM_IROH_RELAY` remains exclusive to the Iroh 0.35 API
and `FM_IROH_P2P_RELAY` only overrides guardian P2P relays. This
migration endpoint is only supported for a federation configured with the
legacy Iroh API. Its runtime default is independent of the DKG-only
`FM_ENABLE_IROH` option. Existing federations configured without the legacy
Iroh API continue without either Iroh listener and log a warning.

The Iroh 1.x default relay set selects Fedimint-operated home relays rather than
n0's public relays. It is not an egress allowlist: clients and guardians can still
dial peers through other relay URLs advertised in those peers' address records.
The set also lists `eu01.iroh.fedimint.org` and `us01.iroh.fedimint.org`, which
do not resolve yet and are reserved for a later move to Fedimint-owned domains.
Iroh never selects an unreachable relay as home, so they are inert until they
serve an Iroh 1.x relay. Keep them unresolvable until then.

Guardian metadata advertises the new identity in an optional field ignored by
older clients. Capable clients use the advertised identity without falling back
to the original identity. A client that learns the metadata while already
running applies it when reopened.

This rollout is forward-only. Once a guardian advertises its Iroh 1.0 API
identity, that listener must remain enabled and reachable. Disabling it or
downgrading to a binary without the listener is unsupported. After
advertisement, setting `FM_IROH_NEXT_ENABLE=false` makes startup fail while the
persisted advertisement exists. Omitting the setting keeps the listener enabled.
