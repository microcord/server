//! Every role on one port: requests under `/api`, `/admin` and `/.well-known` go to the API, WebSocket
//! upgrades to the gateway or the voice server, everything else to the CDN.
//!
//! Gateway and voice both connect to `/`; the path or query tells them apart. A path
//! under `/voice` is always voice. Gateway URLs carry `encoding=` or `compress=`. Voice
//! URLs carry only `v=`: `v=4` to `v=8` from older clients and `v=9` or `v=10` from the
//! current web client, so a bare `?v=N` goes to voice when this process runs it.
//! `/remote-auth` (QR login) always goes to the gateway.

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Router;
use tower::ServiceExt;

pub fn router(api: Router, gateway: Option<Router>, cdn: Option<Router>, voice: Option<Router>) -> Router {
    Router::new().fallback(move |req: Request<Body>| {
        let target = pick(&req, &api, gateway.as_ref(), cdn.as_ref(), voice.as_ref());
        async move {
            match target {
                Some(r) => r.oneshot(req).await.into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
    })
}

fn pick(req: &Request<Body>, api: &Router, gateway: Option<&Router>, cdn: Option<&Router>, voice: Option<&Router>) -> Option<Router> {
    let path = req.uri().path();
    if path == "/api" || path.starts_with("/api/") || path == "/admin" || path.starts_with("/admin/") || path.starts_with("/.well-known/") {
        return Some(api.clone());
    }
    let upgrade = req.headers().get("upgrade").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if upgrade {
        if path == "/voice" || path.starts_with("/voice/") {
            return voice.cloned();
        }
        // The QR login socket lives on the gateway and connects with `?v=2`.
        if path == "/remote-auth" || path.starts_with("/remote-auth/") {
            return gateway.cloned();
        }
        return if is_gateway(req.uri().query().unwrap_or(""), voice.is_some()) { gateway.cloned() } else { voice.cloned() };
    }
    cdn.cloned().or_else(|| Some(api.clone()))
}

fn is_gateway(query: &str, has_voice: bool) -> bool {
    let mut v = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, val) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "encoding" | "compress" => return true,
            "v" => v = val.parse::<u32>().ok(),
            _ => {}
        }
    }
    match v {
        Some(4..=8) => false,
        // The web client opens voice with `?v=9` or `?v=10` and nothing else.
        Some(_) => !has_voice,
        None => true,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tells_gateway_from_voice() {
        assert!(super::is_gateway("encoding=json&v=9&compress=zlib-stream", true));
        assert!(super::is_gateway("v=10&encoding=json", true));
        assert!(super::is_gateway("", true));
        assert!(!super::is_gateway("v=8", true));
        assert!(!super::is_gateway("v=4", true));
        // The web client's voice socket: `wss://endpoint/?v=9`.
        assert!(!super::is_gateway("v=9", true));
        assert!(!super::is_gateway("v=10", true));
        // Without a voice role a bare version can only mean the gateway.
        assert!(super::is_gateway("v=10", false));
    }

    #[tokio::test]
    async fn well_known_goes_to_the_api_not_the_cdn() {
        use axum::body::Body;
        use axum::extract::Request;
        use axum::routing::get;
        use axum::Router;
        use tower::ServiceExt;

        let api = Router::new().fallback(get(|| async { "api" }));
        let cdn = Router::new().fallback(get(|| async { "cdn" }));
        let app = super::router(api, None, Some(cdn), None);
        for (path, want) in [("/.well-known/spacebar", "api"), ("/api/v9/gateway", "api"), ("/admin", "api"), ("/admin/api/stats", "api"), ("/avatars/1/a.png", "cdn")] {
            let res = app.clone().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
            let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
            assert_eq!(body, want, "{path}");
        }
    }

    #[tokio::test]
    async fn qr_login_socket_goes_to_the_gateway_not_voice() {
        use axum::body::Body;
        use axum::extract::Request;
        use axum::routing::get;
        use axum::Router;
        use tower::ServiceExt;

        let named = |n: &'static str| Router::new().fallback(get(move || async move { n }));
        let app = super::router(named("api"), Some(named("gateway")), Some(named("cdn")), Some(named("voice")));
        for (uri, want) in [("/remote-auth/?v=2", "gateway"), ("/remote-auth?v=2", "gateway"), ("/?v=9", "voice"), ("/?encoding=json&v=9", "gateway")] {
            let req = Request::get(uri).header("upgrade", "websocket").body(Body::empty()).unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
            assert_eq!(body, want, "{uri}");
        }
    }
}
