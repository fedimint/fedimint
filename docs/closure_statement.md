# Federation closure statement (Nostr kind 38174)

A closure statement is a Nostr event in which the guardians of a federation that has shut down record, after the fact,
when it closed, which federation its members moved to (if any), and any donation of funds left in the federation. Each
guardian signs the statement with its existing broadcast key, so anyone who has the federation's client config can check
the statement without trusting whoever posted it to relays.

Meta fields can't serve this purpose: once a federation has shut down nobody can update them. The
[`federation_expiry_timestamp`](meta_fields/federation_expiry_timestamp.md) and
[`federation_successor`](meta_fields/federation_successor.md) meta fields remain the way to announce a shutdown
*before* it happens; this event is the record *after*.

What the statement proves: that the guardians who signed it made these claims. A donation's `txid` lets anyone see
where the bitcoin went; its receipt link is evidence the reader has to judge. By convention, funds that were not donated
stay with the guardians, so the statement does not mention them.

## Event

Kind `38174` is addressable, next to [NIP-87](https://github.com/nostr-protocol/nips/blob/master/87.md)'s `38173`
federation announcement. Any Nostr key may publish it.

```json
{
  "kind": 38174,
  "pubkey": "<any publisher key>",
  "created_at": 1767312000,
  "tags": [
    ["d", "<federation id, hex>"],
    ["guardian", "0", "<64-byte BIP-340 signature, hex>"],
    ["guardian", "2", "<signature, hex>"],
    ["alt", "Fedimint federation closure statement"]
  ],
  "content": "<statement JSON, see below>"
}
```

- `d`: the federation ID (the same value as NIP-87's `d`), so clients query `{"kinds":[38174],"#d":["<id>"]}`.
- `guardian`: one tag per signing guardian: its peer ID (decimal, as in the client config) and its signature over the
  statement. A guardian appears at most once.
- `content`: the statement, a UTF-8 JSON string. The guardians sign these exact bytes; it is never re-serialized.
- `alt` ([NIP-31](https://github.com/nostr-protocol/nips/blob/master/31.md)): human-readable fallback.

## Statement

```json
{
  "version": 1,
  "closed_at": 1767225600,
  "issued_at": 1767312000,
  "successor": "fed11...",
  "donations": [
    {
      "recipient": "Example Foundation",
      "recipient_url": "https://example.org",
      "amount_sat": 1250000,
      "txid": "<bitcoin txid>",
      "receipt_url": "https://example.org/receipt"
    }
  ],
  "message": "Free text for members."
}
```

| Field                       | Required | Meaning                                                                                                                          |
|-----------------------------|----------|----------------------------------------------------------------------------------------------------------------------------------|
| `version`                   | yes      | `1`. Clients ignore statements with versions they don't know.                                                                    |
| `closed_at`                 | yes      | Unix seconds when the federation stopped serving members.                                                                        |
| `issued_at`                 | yes      | Unix seconds when this statement was written. A newer statement supersedes an older one.                                         |
| `successor`                 | no       | Invite code of the federation members were moved to, in the same format as the `federation_successor` meta field.                |
| `donations`                 | no       | Donations of funds left in the federation. Absent or `[]` means no donation.                                                     |
| `donations[].recipient`     | yes      | Name of the organization that received the donation.                                                                           |
| `donations[].recipient_url` | no       | Website of the recipient.                                                                                                        |
| `donations[].amount_sat`    | yes      | Amount donated, in satoshis.                                                                                                     |
| `donations[].txid`          | yes      | Bitcoin transaction that paid the donation.                                                                                      |
| `donations[].receipt_url`   | no       | Link to the recipient's receipt. If it arrives after signing, publish a corrected statement with a later `issued_at`.            |
| `message`                   | no       | Free text, shown as the guardians wrote it (plain text, not HTML).                                                               |

Unknown fields are ignored, so later versions can add fields.

## Guardian signature

Each guardian signs with its broadcast secret key, whose public key is `broadcast_public_keys[peer_id]` in the
federation's client config. This is the same key and scheme as signed API announcements and guardian metadata:

```text
msg = SHA256( "fedimint-closure-statement" || federation_id (32 bytes) || content (UTF-8 bytes) )
sig = BIP-340 Schnorr signature of msg with the broadcast secret key
```

The ASCII prefix keeps these signatures apart from every other use of the key. Binding the federation ID stops a
statement for one federation from being reused for another.

## Verification

1. Get the federation's client config from a source you already trust, such as a wallet that joined the federation,
   never from the event's publisher. The federation ID commits to the guardians' API endpoints, not to their broadcast
   keys, so a config with the right ID can still carry the wrong keys. Without a trusted config the statement can't be
   checked; show nothing.
2. Check the Nostr event signature as usual ([NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md)), then
   ignore the event's author.
3. Parse `d` as the federation ID; it must match the client config's.
4. For each `guardian` tag, look up `broadcast_public_keys[peer_id]` and verify the signature over `msg` with its x-only
   key. Drop invalid tags and duplicates.
5. Group events by identical `content`; a statement's signers are the union of valid guardian signatures across its
   events, since guardians may each publish their own copy.
6. Show the statement with the newest `issued_at` among those signed by at least the federation's threshold
   (`n - floor((n-1)/3)`: 3 of 4, 1 of 1). If none reaches the threshold, show the newest statement with at least one
   valid signature, marked as signed by k of n guardians, below the federation's threshold.
7. Ignore a statement with no valid guardian signature.

## Publishing

1. The guardians agree on the statement and share it as one file.
2. Each guardian signs that file with `fedimint-closure-statement-tool sign`, which reads the broadcast secret key from
   the guardian's data directory or extracted config backup and prints its peer ID and signature.
3. One person collects the signatures with `fedimint-closure-statement-tool event`, which checks them and prints an
   unsigned event, then signs it with any Nostr key (never a guardian key) and posts it to a few public relays. Guardians can also publish
   their own copies.
4. Anyone can check the guardian signatures of an event with `fedimint-closure-statement-tool verify` (steps 3 and 4
   above, for one event). It does not check the Nostr event signature or combine several events, so clients showing
   statements still follow all the steps.

Guardians must sign before they delete their keys. Corrections are new statements with a later `issued_at`.

## Alternatives

- **A Nostr key named in a meta field while the federation runs:** needs foresight before shutdown and puts trust in
  one key holder instead of the guardians.
- **Guardians publish with the broadcast key as their Nostr key:** exposes the consensus key to general Nostr signing
  tools, and its signatures would not be domain-separated.
- **Extra tags on NIP-87's `38173`:** that event is published by any key without guardian authentication, and mixing a
  live announcement with a closure record confuses clients.
- **Statement fields as tags instead of JSON `content`:** tags have no canonical byte form for guardians to sign.
