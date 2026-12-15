use std::net::SocketAddr;

use super::resolve_iroh_next_api_bind;
use crate::IrohNextApiSettings;

fn addr(addr: &str) -> SocketAddr {
    addr.parse().expect("valid socket address")
}

#[test]
fn default_iroh_next_api_bind_follows_the_api_bind() {
    let default = IrohNextApiSettings::default();

    assert_eq!(
        resolve_iroh_next_api_bind(addr("127.0.0.1:8174"), &default),
        addr("127.0.0.1:8184"),
    );
    assert_eq!(
        resolve_iroh_next_api_bind(addr("[::]:65525"), &default),
        addr("[::]:65535"),
    );
}

#[test]
fn default_iroh_next_api_bind_is_random_when_it_cannot_follow_the_api_bind() {
    let default = IrohNextApiSettings::default();

    assert_eq!(
        resolve_iroh_next_api_bind(addr("0.0.0.0:0"), &default),
        addr("0.0.0.0:0"),
    );
    assert_eq!(
        resolve_iroh_next_api_bind(addr("0.0.0.0:65526"), &default),
        addr("0.0.0.0:0"),
    );
    assert_eq!(
        resolve_iroh_next_api_bind(addr("0.0.0.0:65535"), &default),
        addr("0.0.0.0:0"),
    );
}

#[test]
fn explicit_iroh_next_api_bind_is_honored() {
    let explicit = IrohNextApiSettings::new(Some(addr("10.0.0.1:9000")));

    for api_bind in ["0.0.0.0:0", "0.0.0.0:8174", "0.0.0.0:65535"] {
        assert_eq!(
            resolve_iroh_next_api_bind(addr(api_bind), &explicit),
            addr("10.0.0.1:9000"),
        );
    }
}
