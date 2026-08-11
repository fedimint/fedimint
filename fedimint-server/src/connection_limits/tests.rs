use super::ConnectionLimits;

#[test]
#[should_panic(expected = "iroh API connection limit must allow at least one connection")]
fn rejects_zero_max_connections() {
    ConnectionLimits::new(0, 50);
}

#[test]
#[should_panic(expected = "iroh API request limit must allow at least one request per connection")]
fn rejects_zero_max_requests_per_connection() {
    ConnectionLimits::new(1000, 0);
}
