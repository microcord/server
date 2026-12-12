//! API errors in Discord's JSON format.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

#[derive(Debug)]
pub enum ApiError {
    Unauthorized,
    NotFound,
    MethodNotAllowed,
    /// A known JSON error code with its message and status.
    Coded { status: StatusCode, code: u32, message: String },
    /// Invalid Form Body (50035) with field errors.
    Form(FormErrors),
    RateLimited { retry_after: f64, global: bool },
    /// 60003: the action needs a fresh two-factor check (see `/mfa/finish`).
    MfaRequired { ticket: String, methods: serde_json::Value },
    Internal(String),
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn coded(status: StatusCode, code: u32, message: impl Into<String>) -> Self {
        ApiError::Coded { status, code, message: message.into() }
    }
    pub fn unknown_guild() -> Self { Self::coded(StatusCode::NOT_FOUND, 10004, "Unknown Guild") }
    pub fn unknown_channel() -> Self { Self::coded(StatusCode::NOT_FOUND, 10003, "Unknown Channel") }
    pub fn unknown_message() -> Self { Self::coded(StatusCode::NOT_FOUND, 10008, "Unknown Message") }
    pub fn unknown_user() -> Self { Self::coded(StatusCode::NOT_FOUND, 10013, "Unknown User") }
    pub fn unknown_member() -> Self { Self::coded(StatusCode::NOT_FOUND, 10007, "Unknown Member") }
    pub fn unknown_role() -> Self { Self::coded(StatusCode::NOT_FOUND, 10011, "Unknown Role") }
    pub fn unknown_invite() -> Self { Self::coded(StatusCode::NOT_FOUND, 10006, "Unknown Invite") }
    pub fn missing_access() -> Self { Self::coded(StatusCode::FORBIDDEN, 50001, "Missing Access") }
    pub fn missing_permissions() -> Self { Self::coded(StatusCode::FORBIDDEN, 50013, "Missing Permissions") }
    pub fn cannot_send_empty() -> Self { Self::coded(StatusCode::BAD_REQUEST, 50006, "Cannot send an empty message") }
    pub fn max_guilds(n: i64) -> Self {
        Self::coded(StatusCode::BAD_REQUEST, 30001, format!("Maximum number of guilds reached ({n})"))
    }
    pub fn max_channels(n: i64) -> Self {
        Self::coded(StatusCode::BAD_REQUEST, 30013, format!("Maximum number of guild channels reached ({n})"))
    }
    pub fn max_roles(n: i64) -> Self {
        Self::coded(StatusCode::BAD_REQUEST, 30005, format!("Maximum number of guild roles reached ({n})"))
    }
    /// Shortcut for a single invalid field.
    pub fn field(path: &str, code: &str, message: impl Into<String>) -> Self {
        let mut f = FormErrors::default();
        f.add(path, code, message);
        ApiError::Form(f)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        // The database being out of reach is temporary: 503 tells clients to retry,
        // where a 500 reads as a bug in the request.
        if matches!(e, sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_)) {
            tracing::warn!("database unavailable: {e}");
            return ApiError::coded(StatusCode::SERVICE_UNAVAILABLE, 0, "503: Service Unavailable");
        }
        ApiError::Internal(e.to_string())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::Internal(e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(json!({"message": "401: Unauthorized", "code": 0})),
            )
                .into_response(),
            ApiError::NotFound => {
                (StatusCode::NOT_FOUND, Json(json!({"message": "404: Not Found", "code": 0}))).into_response()
            }
            ApiError::MethodNotAllowed => (
                StatusCode::METHOD_NOT_ALLOWED,
                Json(json!({"message": "405: Method Not Allowed", "code": 0})),
            )
                .into_response(),
            ApiError::Coded { status, code, message } => {
                (status, Json(json!({"message": message, "code": code}))).into_response()
            }
            ApiError::Form(f) => (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": "Invalid Form Body", "code": 50035, "errors": f.to_value()})),
            )
                .into_response(),
            ApiError::RateLimited { retry_after, global } => {
                let mut res = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "message": "You are being rate limited.",
                        "retry_after": retry_after,
                        "global": global,
                        "code": if global { 0 } else { 20028 },
                    })),
                )
                    .into_response();
                let h = res.headers_mut();
                h.insert("retry-after", format!("{}", retry_after.ceil() as u64).parse().unwrap());
                if global {
                    h.insert("x-ratelimit-global", "true".parse().unwrap());
                    h.insert("x-ratelimit-scope", "global".parse().unwrap());
                } else {
                    h.insert("x-ratelimit-scope", "user".parse().unwrap());
                }
                res
            }
            ApiError::MfaRequired { ticket, methods } => (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "message": "Two factor is required for this operation",
                    "code": 60003,
                    "mfa": {"ticket": ticket, "methods": methods},
                })),
            )
                .into_response(),
            ApiError::Internal(e) => {
                tracing::error!("internal error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"message": "500: Internal Server Error", "code": 0})),
                )
                    .into_response()
            }
        }
    }
}

/// Collects field errors and renders them in Discord's nested `_errors` format.
#[derive(Debug, Default)]
pub struct FormErrors {
    entries: Vec<(String, String, String)>,
}

impl FormErrors {
    /// `path` is dot separated, e.g. `"embeds.0.title"`. An empty path is a request-level error.
    pub fn add(&mut self, path: &str, code: &str, message: impl Into<String>) {
        self.entries.push((path.to_string(), code.to_string(), message.into()));
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn into_result(self) -> ApiResult<()> {
        if self.is_empty() { Ok(()) } else { Err(ApiError::Form(self)) }
    }

    pub fn to_value(&self) -> Value {
        let mut root = Value::Object(Map::new());
        for (path, code, message) in &self.entries {
            let mut node = &mut root;
            if !path.is_empty() {
                for part in path.split('.') {
                    node = node
                        .as_object_mut()
                        .unwrap()
                        .entry(part.to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                }
            }
            let errs = node
                .as_object_mut()
                .unwrap()
                .entry("_errors")
                .or_insert_with(|| Value::Array(vec![]));
            errs.as_array_mut().unwrap().push(json!({"code": code, "message": message}));
        }
        root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_errors() {
        let mut f = FormErrors::default();
        f.add("activities.0.platform", "BASE_TYPE_CHOICES", "bad");
        f.add("name", "BASE_TYPE_REQUIRED", "This field is required");
        let v = f.to_value();
        assert_eq!(v["activities"]["0"]["platform"]["_errors"][0]["code"], "BASE_TYPE_CHOICES");
        assert_eq!(v["name"]["_errors"][0]["message"], "This field is required");
    }
}
