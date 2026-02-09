use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};

use super::AppState;

/// API key authentication middleware.
///
/// If no API keys are configured, all requests are allowed (backward compatible).
/// Otherwise, checks `Authorization: Bearer <key>` header or `?api_key=<key>` query param.
pub async fn api_key_auth(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    // No keys configured = auth disabled
    if state.api_keys.is_empty() {
        return next.run(request).await;
    }

    // Check Authorization: Bearer <key>
    if let Some(auth_header) = request.headers().get("authorization") {
        if let Ok(value) = auth_header.to_str() {
            if let Some(key) = value.strip_prefix("Bearer ") {
                if state.api_keys.contains(key.trim()) {
                    return next.run(request).await;
                }
            }
        }
    }

    // Check ?api_key=<key> query parameter
    if let Some(query) = request.uri().query() {
        for pair in query.split('&') {
            if let Some(key) = pair.strip_prefix("api_key=") {
                if state.api_keys.contains(key) {
                    return next.run(request).await;
                }
            }
        }
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error": "invalid or missing API key"})),
    )
        .into_response()
}
