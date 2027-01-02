# Closure statement tool

`fedimint-closure-statement-tool` lets the guardians of a federation that has shut down sign a
[closure statement](../docs/closure_statement.md): a Nostr event recording when the federation closed, where its
members moved and which leftover funds were donated. Clients that have the federation's client config can verify it.

**Sign before deleting the guardian keys.** The tool reads the guardian's broadcast secret key; it never prints it.

## Usage

1. Agree on the statement and share it as one file, e.g. `statement.json` (see the
   [format](../docs/closure_statement.md#statement)). Every guardian must sign the exact same bytes.

2. Each guardian signs it with the server config from its data directory, or from an extracted config backup:

   ```sh
   fedimint-closure-statement-tool sign --cfg <data-dir> --statement statement.json > sig-<peer>.json
   ```

3. One person collects the signatures and builds the event, checking each signature against the federation's client
   config (`client.json` in a guardian's data directory, or the output of `fedimint-cli config`):

   ```sh
   fedimint-closure-statement-tool event --client-config client.json --statement statement.json \
     --signature sig-0.json --signature sig-1.json --signature sig-2.json > event.json
   ```

   The output is an unsigned Nostr event. Sign and publish it with any Nostr signer and client. Use a Nostr key of its
   own, never a guardian key.

4. Anyone can check the guardian signatures of an event, against a client config they already trust (not one supplied
   by the publisher):

   ```sh
   fedimint-closure-statement-tool verify --client-config client.json --event event.json
   ```

   It prints the guardians whose signatures are valid, the dropped `guardian` tags and whether the federation's
   threshold is met, and fails if no signature is valid. It checks one event and also accepts the unsigned draft, so it
   does not check the Nostr event signature; check that separately for an event fetched from relays. Clients showing
   statements follow the full [verification steps](../docs/closure_statement.md#verification).
