use axum::Router;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use fedimint_ui_common::assets::WithStaticRoutesExt as _;

pub(crate) const GATEWAY_CSS_ROUTE: &str = "/assets/gateway/app.css";
pub(crate) const GATEWAY_JS_ROUTE: &str = "/assets/gateway/app.js";
pub(crate) const GATEWAY_ICON_ROUTE: &str = "/assets/gateway/icon.png";

fn static_asset(content_type: &'static str, body: &'static [u8]) -> Response {
    (
        [(CONTENT_TYPE, content_type)],
        [(CACHE_CONTROL, "public, max-age=3600")],
        body,
    )
        .into_response()
}

pub(crate) trait WithGatewayAssetsExt {
    fn with_gateway_assets(self) -> Self;
}

impl<S> WithGatewayAssetsExt for Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn with_gateway_assets(self) -> Self {
        self.with_static_routes()
            .route(
                GATEWAY_CSS_ROUTE,
                get(|| async {
                    static_asset(
                        "text/css; charset=utf-8",
                        include_bytes!("../assets/app.css"),
                    )
                }),
            )
            .route(
                GATEWAY_JS_ROUTE,
                get(|| async {
                    static_asset(
                        "application/javascript; charset=utf-8",
                        include_bytes!("../assets/app.js"),
                    )
                }),
            )
            .route(
                GATEWAY_ICON_ROUTE,
                get(|| async {
                    static_asset("image/png", include_bytes!("../assets/gateway_icon.png"))
                }),
            )
    }
}
