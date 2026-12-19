# Proposal: Guardian profiles via API

For [#3124], this proposal lets each guardian maintain optional public profile
metadata without consensus or changes to the client config.

Expose a separate public read endpoint for each guardian's profile. Provide
create, read, update, and delete operations for each guardian’s own profile
through both the authenticated guardian API and the authenticated admin UI.
Each guardian maintains their profile locally, separate from federation-wide
metadata. This proposal does not prescribe a fixed set of fields.

Profile metadata is separate from signed guardian metadata and is not published
via pkarr. Clients should treat it as untrusted, self-asserted display data, not
as input to routing or trust decisions. Clients should not automatically resolve
or fetch profile values.

This is a proposal only; it does not implement the API or admin UI.

[#3124]: https://github.com/fedimint/fedimint/issues/3124
