//! The web interface, built into the control plane.
//!
//! A handful of static files compiled into the binary. The interface is a client of
//! the same API everything else uses; it has no access of its own.

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use sha2::{Digest, Sha256};

use crate::api::AppState;

const INDEX: &str = include_str!("../ui/index.html");
const APP: &str = include_str!("../ui/app.js");
const STYLE: &str = include_str!("../ui/style.css");
/// Applies the chosen theme before the page is drawn.
const THEME: &str = include_str!("../ui/theme.js");
/// Edits a spec's text in place, for changes made on the map.
const SPEC_EDIT: &str = include_str!("../ui/specedit.js");

/// The terminal the console draws with: xterm.js, fetched by `dev/vendor-xterm.sh`.
/// Loaded only when someone opens a terminal.
const TERMINAL: &str = include_str!("../ui/vendor/xterm.js");
const TERMINAL_FIT: &str = include_str!("../ui/vendor/addon-fit.js");
const TERMINAL_STYLE: &str = include_str!("../ui/vendor/xterm.css");

/// The page may load only its own files and talk only to its own origin.
const POLICY: &str = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; \
                      connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// The page's own policy. Styles may come from its files, and from style
/// elements carrying this response's nonce, which only the page's scripts can
/// read: the terminal sizes its character grid that way. Styles written into
/// markup stay forbidden.
fn page_policy(nonce: &str) -> String {
    POLICY.replace("style-src 'self'", &format!("style-src 'self' 'nonce-{nonce}'"))
}

const FAVICON: &str = include_str!("../ui/favicon.svg");
/// The picture shown when a link to the console is shared.
const PREVIEW: &[u8] = include_bytes!("../ui/og.png");
const TOUCH_ICON: &[u8] = include_bytes!("../ui/touch-icon.png");

fn etag_for(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    format!(
        "\"{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\"",
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7]
    )
}

fn matches_etag(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| raw.split(',').any(|t| t.trim().trim_start_matches("W/") == etag))
}

fn image(headers: HeaderMap, body: &'static [u8]) -> Response {
    let etag = etag_for(body);
    if matches_etag(&headers, &etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, "public, max-age=86400".to_string()),
            ],
        )
            .into_response();
    }
    (
        [
            (header::CONTENT_TYPE, "image/png".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::CACHE_CONTROL, "public, max-age=86400".to_string()),
            (header::ETAG, etag),
        ],
        body,
    )
        .into_response()
}

/// The page, with the address of its preview picture filled in. Sites that
/// show link previews want a full address there, which is known only when the
/// console has a hostname; otherwise the path alone has to do.
async fn index(State(state): State<AppState>) -> impl IntoResponse {
    let origin = state.console_hostname.as_deref().map(|h| format!("https://{h}")).unwrap_or_default();
    // Random and new for every response, so nothing injected can know it in advance.
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (header::CONTENT_SECURITY_POLICY, page_policy(&nonce)),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::REFERRER_POLICY, "no-referrer".to_string()),
            // The nonce must not be served twice.
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        INDEX.replace("{{origin}}", &origin).replace("{{nonce}}", &nonce),
    )
}

fn file(headers: HeaderMap, content_type: &'static str, body: &'static str) -> Response {
    let etag = etag_for(body.as_bytes());
    if matches_etag(&headers, &etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, "no-cache".to_string()),
            ],
        )
            .into_response();
    }
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::CONTENT_SECURITY_POLICY, POLICY.to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::REFERRER_POLICY, "no-referrer".to_string()),
            (header::CACHE_CONTROL, "no-cache".to_string()),
            (header::ETAG, etag),
        ],
        body,
    )
        .into_response()
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(index))
        .route("/favicon.svg", get(|h| async move { file(h, "image/svg+xml", FAVICON) }))
        // Browsers ask for this name whatever the page says.
        .route("/favicon.ico", get(|h| async move { file(h, "image/svg+xml", FAVICON) }))
        .route("/og.png", get(|h| async move { image(h, PREVIEW) }))
        .route("/touch-icon.png", get(|h| async move { image(h, TOUCH_ICON) }))
        .route("/app.js", get(|h| async move { file(h, "text/javascript; charset=utf-8", APP) }))
        .route("/style.css", get(|h| async move { file(h, "text/css; charset=utf-8", STYLE) }))
        .route("/theme.js", get(|h| async move { file(h, "text/javascript; charset=utf-8", THEME) }))
        .route("/specedit.js", get(|h| async move { file(h, "text/javascript; charset=utf-8", SPEC_EDIT) }))
        .route("/vendor/xterm.js", get(|h| async move { file(h, "text/javascript; charset=utf-8", TERMINAL) }))
        .route("/vendor/addon-fit.js", get(|h| async move { file(h, "text/javascript; charset=utf-8", TERMINAL_FIT) }))
        .route("/vendor/xterm.css", get(|h| async move { file(h, "text/css; charset=utf-8", TERMINAL_STYLE) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_allows_styles_by_nonce_and_nothing_looser() {
        let policy = page_policy("abc123");
        assert!(policy.contains("style-src 'self' 'nonce-abc123';"));
        assert!(!policy.contains("unsafe"));
        assert!(INDEX.contains(r#"nonce="{{nonce}}""#), "the page must carry the nonce for the terminal to find");
    }

    #[test]
    fn the_terminal_writes_no_styles_the_policy_forbids() {
        // dev/vendor-xterm.sh changes the two places; an upgrade done by hand would lose them.
        assert!(!TERMINAL.contains(r#"setAttribute("style""#));
        assert!(!TERMINAL.contains(r#"this._document.createElement("style"),this"#));
        assert!(TERMINAL.contains("nonce"));
    }

    #[test]
    fn the_app_writes_no_inline_style_attributes() {
        assert!(
            !APP.contains("style: '") && !APP.contains("style: \""),
            "inline style attributes are blocked by style-src 'self'; use CSS classes instead"
        );
    }

    #[test]
    fn static_assets_return_304_when_etag_matches() {
        let etag = etag_for(APP.as_bytes());
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_NONE_MATCH, etag.parse().unwrap());
        let resp = file(headers, "text/javascript; charset=utf-8", APP);
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    }

    #[test]
    fn console_routes_and_cli_snippets_match_real_endpoints_and_commands() {
        assert!(!APP.contains("#/projects/new"), "new project route is #/new, not #/projects/new");
        assert!(!APP.contains("fyrtal apply"), "CLI subcommand is `fyrtal deploy --file`, not `fyrtal apply`");
        assert!(!APP.contains("Not built for SQLite yet"), "SQLite S3 backups are supported");
    }
}
