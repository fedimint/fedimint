# Setting up Federations

The preferred way to run Fedimint is with multiple **guardian servers** working together in a federation. Fedimint is
built to be **Byzantine Fault Tolerant**, meaning it can continue functioning even if some guardians act maliciously.
Specifically, a federation with `3m + 1` guardians can tolerate up to m malicious guardians. For example:
	•	A federation with 4 guardians can handle 1 malicious guardian.
	•	A federation with 7 guardians can handle 2 malicious guardians.

You can also run Fedimint in **solo mode** with just one guardian. While this is useful for testing or development, it
is not recommended for real-world use since it lacks the resilience of a federation with multiple guardians.

To support **Lightning payments**, Fedimint requires a **Lightning Gateway**. This is a participant in the federation
that swaps ecash for sending and receiving Lightning payments. Note that the Lightning Gateway is not a guardian—it's an
untrusted economic actor that interacts with the federation.

## Target audience

Using an existing Fedimint federation as an user is easy and comes
down to downloading a client application on a device like a phone.

Setting up and maintaining Federation is more challenging as it
requires better understanding of its architecture and handling of its
server side components.

Guardians maintaining an existing federation should also read the
[networking upgrade requirements](networking.md#guardian-iroh-p2p-upgrades).

In near future we expect many hosted Fedimint solutions, which should
make setting up federations relatively easy.

Self-hosting your own federation is preferable. It is very similar
to self-hosting any other software and requires some technical
understanding in this area.

## Overview

### Setting Up a Federation
You can create a Fedimint in two ways:
- Single Guardian Federation — A single guardian operating their own mint.
- Group Federation — Multiple guardians running the mint together (minimum of 4 guardians).

### Step By Step Ceremony
1. **Install & Launch `fedimintd`:**
    Each participating guardian runs their own instance of fedimintd.
	See [self-hosted solutions](#self-hosted-solutions) below for installation options.
2. **Set Passwords:**
	Each guardian sets two environment variables before starting fedimintd: `FM_PASSWORD_UI` (gates the admin UI login form) and `FM_PASSWORD_API` (gates admin RPCs on the public WS/iroh API). They can be the same value. Either is optional: unset `FM_PASSWORD_UI` serves the UI without a login form (only safe when `FM_BIND_UI` stays on a trusted interface — the default `127.0.0.1`), and unset `FM_PASSWORD_API` makes admin RPCs return 401 unconditionally. `FM_PASSWORD_UI` falls back to a `password.private` file in the data dir for backwards compatibility; `FM_PASSWORD_API` never does, since the public API is always network-reachable and must be enabled explicitly.
3. **Generate Setup Code:**
	Prefer `--password-ui-file /path/to/ui-secret` and `--password-api-file /path/to/api-secret`
	to supplying passwords in process arguments. Unset the corresponding `FM_PASSWORD_UI`
	or `FM_PASSWORD_API` when using a file: supplying both sources is an error.
	`--force-api-secrets-file` accepts the same comma-separated list as
	`FM_FORCE_API_SECRETS`, and `--bitcoind-password-file` is an alias for the existing
	`--bitcoind-url-password-file`. Direct secret flags remain supported but are discouraged.
	Secret files must be UTF-8, at most 1 MiB, and readable only by the operator.
	One trailing LF or CRLF is removed; other whitespace is preserved, except that
	the existing bitcoind password-file option continues trimming surrounding whitespace.
	Daemon secret files do not accept `-` (stdin). Explicit file read errors stop startup;
	they do not fall back to another password source.

	After logging in with the password, a unique setup code is generated for each guardian.
4. **Exchange Setup Codes:**
	All guardians must share their setup codes with each other (every guardian needs every other guardian’s code).
5. **Distributed Key Generation (DKG):**
	Once all setup codes are entered, the DKG process begins. This is where the federation’s cryptographic keys are jointly created.
	This step may take some time while all guardians connect. The UI will be unavailable until DKG has finished. Please be patient.
6. **Federation Complete!:**
	Once DKG finishes, your federation is live. Your guardian dashboard will be available for monitoring. You now have a functioning Fedimint!

In addition, a practical federation requires a Lightning Gateway
to join the federation, and someone needs to set it up and
run, though one gateway can join and server multiple
federations. It is currently recommend to use an existing Lightning Gateway, but you can run your own. [Reach out on Discord for more information](https://chat.fedimint.org).

See [here](../docs/gateway.md) for more information about the Lightning Gateway.

## Upgrading guardians

From v0.14 on, guardians slow down while the federation has nothing to order,
so an idle session takes about half an hour instead of a few minutes, and a
scheduled shutdown or a signed session outcome can take as long. The pace is set
by the federation as a whole, so it applies to guardians that are not upgraded
yet as soon as enough guardians are.

`fedimintd` exits when a session takes longer than `--session-timeout-secs`
(`FM_SESSION_TIMEOUT_SECS`), which defaults to one hour. If any guardian set a
shorter timeout, raise it to at least an hour, or remove the setting, on
**every** guardian before upgrading the first one. Otherwise the guardians with
a short timeout restart during healthy idle sessions once the federation slows
down.

## Self-hosted solutions

Due to diverse nature of server-side software, it is impossible to come up with a single
guide that would cover all scenarios. We are trying to create and maintain guides
and solutions for variety of cases.


* [`./docker` directory](../docker/README.md) - for information regarding Docker support.
* [Fedimint NixOS Deployment Repo](https://github.com/fedimint/nixos-deployment) - an example template for setting up Fedimint using NixOS server.


## Help and support

For help please try [Fedimint Github Discussions](https://github.com/fedimint/fedimint/discussions)
or `#mint-ops` channel on [Fedimint's Discord server](https://chat.fedimint.org/).
