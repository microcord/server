//! Every role on one port: requests under `/api` and `/.well-known` go to the API, WebSocket
//! upgrades to the gateway or the voice server, everything else to the CDN.
//!
//! Gateway and voice both connect to `/`; the query tells them apart. Gateway
//! URLs carry `encoding=`/`compress=` or `v=9` and up, voice URLs `v=4` to `v=8`.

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
    if path == "/api" || path.starts_with("/api/") || path.starts_with("/.well-known/") {
        return Some(api.clone());
    }
    let upgrade = req.headers().get("upgrade").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if upgrade {
        return if is_gateway(req.uri().query().unwrap_or("")) { gateway.cloned() } else { voice.cloned() };
    }
    cdn.cloned().or_else(|| Some(api.clone()))
}

fn is_gateway(query: &str) -> bool {
    let mut v = None;
    for pair in query.split('&') {
        let (k, val) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "encoding" | "compress" => return true,
            "v" => v = val.parse::<u32>().ok(),
            _ => {}
        }
    }
    !matches!(v, Some(4..=8))
}

#[cfg(test)]
mod tests {
    #[test]
    fn tells_gateway_from_voice() {
        assert!(super::is_gateway("encoding=json&v=9&compress=zlib-stream"));
        assert!(super::is_gateway("v=10"));
        assert!(super::is_gateway(""));
        assert!(!super::is_gateway("v=8"));
        assert!(!super::is_gateway("v=4"));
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
        for (path, want) in [("/.well-known/spacebar", "api"), ("/api/v9/gateway", "api"), ("/avatars/1/a.png", "cdn")] {
            let res = app.clone().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
            let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
            assert_eq!(body, want, "{path}");
        }
    }
}
