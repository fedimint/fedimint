use super::resolve_iroh_next_api_bind;
use crate::IrohNextApiSettings;

#[test]
fn default_iroh_next_api_bind_follows_the_api_bind() {
    let api_bind = "127.0.0.1:8174".parse().expect("valid socket address");

    assert_eq!(
        resolve_iroh_next_api_bind(api_bind, &IrohNextApiSettings::default())
            .expect("port does not overflow"),
        "127.0.0.1:8184".parse().expect("valid socket address"),
    );
}
