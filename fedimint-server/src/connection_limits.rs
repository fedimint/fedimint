/// Configuration for connection and request limits
///
/// The fields are crate-private so `new` is the only way to build one: a zero
/// limit wedges the iroh API rather than rejecting anything, so the invariant
/// has to hold for every caller, not just the ones that go through the CLI.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionLimits {
    /// Maximum number of concurrent connections
    pub(crate) max_connections: usize,
    /// Maximum number of parallel requests per connection
    pub(crate) max_requests_per_connection: usize,
}

impl ConnectionLimits {
    /// Create new connection limits
    pub fn new(max_connections: usize, max_requests_per_connection: usize) -> Self {
        assert!(
            0 < max_connections,
            "iroh API connection limit must allow at least one connection"
        );
        assert!(
            0 < max_requests_per_connection,
            "iroh API request limit must allow at least one request per connection"
        );
        Self {
            max_connections,
            max_requests_per_connection,
        }
    }
}

#[cfg(test)]
mod tests;
