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

    /// 50109 for a body that isn't JSON at all.
    pub fn invalid_json() -> Self {
        Self::coded(StatusCode::BAD_REQUEST, 50109, "The request body contains invalid JSON.")
    }

    /// A body that failed to parse: 50109 when it isn't JSON, otherwise 50035 with the
    /// field that was wrong (`path` is where the value sat, dot separated, "" for the root).
    pub fn json(e: &serde_json::Error, path: &str) -> Self {
        use serde_json::error::Category;
        match e.classify() {
            Category::Syntax | Category::Eof | Category::Io => Self::invalid_json(),
            Category::Data => {
                let (path, code, message) = describe_data_error(path, &e.to_string());
                Self::field(&path, code, message)
            }
        }
    }

    /// A multipart body that could not be read.
    pub fn multipart(e: impl std::fmt::Display) -> Self {
        Self::field("", "BASE_TYPE_INVALID", format!("Invalid multipart body: {e}"))
    }
}

/// Parses a JSON value into `T`, reporting the failing field the way Discord does.
pub fn from_value<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> ApiResult<T> {
    serde_path_to_error::deserialize(v).map_err(path_error)
}

/// Parses JSON bytes into `T`, reporting the failing field the way Discord does.
pub fn from_slice<T: serde::de::DeserializeOwned>(b: &[u8]) -> ApiResult<T> {
    let mut de = serde_json::Deserializer::from_slice(b);
    let v = serde_path_to_error::deserialize(&mut de).map_err(path_error)?;
    // Trailing characters after the value are a syntax error too.
    de.end().map_err(|e| ApiError::json(&e, ""))?;
    Ok(v)
}

fn path_error(e: serde_path_to_error::Error<serde_json::Error>) -> ApiError {
    let path = dotted_path(&e.path().to_string());
    ApiError::json(e.inner(), &path)
}

/// `embeds[0].title` (serde_path_to_error) to `embeds.0.title` (Discord). `.` alone is the root.
pub fn dotted_path(p: &str) -> String {
    if p == "." || p == "?" {
        return String::new();
    }
    p.replace('[', ".").replace(']', "").replace("..", ".").trim_matches('.').to_string()
}

/// Turns serde's data-error text into Discord's field error (path, code, message).
pub fn describe_data_error(path: &str, msg: &str) -> (String, &'static str, String) {
    // serde_json appends " at line L column C"; Discord's messages don't carry it.
    let msg = match msg.rfind(" at line ") {
        Some(i) if msg[i..].contains(" column ") => &msg[..i],
        _ => msg,
    };
    let join = |field: &str| if path.is_empty() { field.to_string() } else { format!("{path}.{field}") };
    if let Some(rest) = msg.strip_prefix("missing field `") {
        let field = rest.split('`').next().unwrap_or("");
        return (join(field), "BASE_TYPE_REQUIRED", "This field is required".into());
    }
    if let Some(rest) = msg.strip_prefix("unknown variant `") {
        let value = rest.split('`').next().unwrap_or("");
        let choices = rest.split_once("expected one of ").map(|(_, c)| c.replace('`', "")).or_else(|| rest.split_once("expected ").map(|(_, c)| c.replace('`', "")));
        let message = match choices {
            Some(c) => format!("Value must be one of ({c})."),
            None => format!("Value \"{value}\" is not a valid choice."),
        };
        return (path.to_string(), "BASE_TYPE_CHOICES", message);
    }
    let field = path.rsplit('.').next().unwrap_or("");
    let snowflake = field == "id" || field.ends_with("_id") || path.contains("_ids.");
    if let Some(rest) = msg.strip_prefix("invalid type: ").or_else(|| msg.strip_prefix("invalid value: ")) {
        let (got, expected) = rest.split_once(", expected ").unwrap_or((rest, ""));
        let value = got
            .split_once('`')
            .map(|(_, v)| v.trim_end_matches('`').to_string())
            .or_else(|| got.split_once('"').map(|(_, v)| v.trim_end_matches('"').to_string()))
            .unwrap_or_else(|| got.to_string());
        let e = expected.to_ascii_lowercase();
        if ["u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "integer", "usize", "isize"].iter().any(|t| e.contains(t)) {
            let what = if snowflake { "snowflake" } else { "int" };
            return (path.to_string(), "NUMBER_TYPE_COERCE", format!("Value \"{value}\" is not {what}."));
        }
        if e.contains("f32") || e.contains("f64") || e.contains("float") || e.contains("number") {
            return (path.to_string(), "NUMBER_TYPE_COERCE", format!("Value \"{value}\" is not a number."));
        }
        if e.contains("bool") {
            return (path.to_string(), "BOOLEAN_TYPE_COERCE", format!("Value \"{value}\" is not a valid boolean."));
        }
        if e.contains("sequence") || e.contains("array") || e.contains("vec") || e.contains("tuple") {
            return (path.to_string(), "LIST_TYPE_CONVERT", "Only iterables may be used in a ListType.".into());
        }
        if e.contains("map") || e.contains("struct") {
            return (path.to_string(), "DICT_TYPE_CONVERT", "Only dictionaries may be used in a DictType.".into());
        }
        if e.contains("string") || e.contains("char") {
            if snowflake {
                return (path.to_string(), "NUMBER_TYPE_COERCE", format!("Value \"{value}\" is not snowflake."));
            }
            return (path.to_string(), "STRING_TYPE_CONVERT", format!("Could not interpret \"{value}\" as string."));
        }
    }
    if msg.starts_with("invalid digit") || msg.starts_with("number too large") || msg.starts_with("number too small") || msg.starts_with("cannot parse integer") {
        let what = if snowflake { "snowflake" } else { "int" };
        return (path.to_string(), "NUMBER_TYPE_COERCE", format!("Value is not {what}."));
    }
    if msg.starts_with("invalid length") {
        return (path.to_string(), "BASE_TYPE_BAD_LENGTH", "Invalid length.".into());
    }
    (path.to_string(), "BASE_TYPE_INVALID", msg.to_string())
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

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        ApiError::json(&e, "")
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
            // Discord's 50035 always comes as "Invalid Form Body" with an `errors` object;
            // a bare reason goes in its request-level `_errors`.
            ApiError::Coded { status, code: 50035, message } if message != "Invalid Form Body" => {
                let mut f = FormErrors::default();
                f.add("", "BASE_TYPE_INVALID", message);
                let mut res = ApiError::Form(f).into_response();
                *res.status_mut() = status;
                res
            }
            ApiError::Coded { status, code: 50109, .. } => {
                (status, Json(json!({"message": "The request body contains invalid JSON.", "code": 50109}))).into_response()
            }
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

    #[derive(serde::Deserialize, Debug)]
    #[allow(dead_code)]
    struct Body {
        name: String,
        channel_id: Option<i64>,
        roles: Option<Vec<Inner>>,
    }

    #[derive(serde::Deserialize, Debug)]
    #[allow(dead_code)]
    struct Inner {
        position: i32,
    }

    fn form(e: ApiError) -> Value {
        match e {
            ApiError::Form(f) => f.to_value(),
            other => panic!("expected a form error, got {other:?}"),
        }
    }

    #[test]
    fn json_errors_name_the_field() {
        let v = form(from_value::<Body>(json!({})).unwrap_err());
        assert_eq!(v["name"]["_errors"][0]["code"], "BASE_TYPE_REQUIRED");
        let v = form(from_value::<Body>(json!({"name": "x", "channel_id": "abc"})).unwrap_err());
        assert_eq!(v["channel_id"]["_errors"][0]["code"], "NUMBER_TYPE_COERCE");
        let v = form(from_value::<Body>(json!({"name": "x", "roles": [{"position": true}]})).unwrap_err());
        assert_eq!(v["roles"]["0"]["position"]["_errors"][0]["code"], "NUMBER_TYPE_COERCE", "{v}");
        let v = form(from_value::<Body>(json!({"name": 5})).unwrap_err());
        assert_eq!(v["name"]["_errors"][0]["code"], "STRING_TYPE_CONVERT", "{v}");
        match from_slice::<Body>(b"{nope") {
            Err(ApiError::Coded { code, .. }) => assert_eq!(code, 50109),
            other => panic!("{other:?}"),
        }
        assert_eq!(dotted_path("roles[0].position"), "roles.0.position");
    }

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
