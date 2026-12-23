use super::*;
use axum::http::HeaderValue;
use sha2::{Digest, Sha256};
pub(crate) struct MediaCache(HeaderValue);
impl MediaCache {
    pub fn object(id: Uuid) -> Self {
        Self(format!("\"{id}\"").parse().unwrap())
    }
    pub fn bytes(data: &[u8]) -> Self {
        Self(format!("\"{:x}\"", Sha256::digest(data)).parse().unwrap())
    }
    pub fn revalidate(&self, headers: &HeaderMap) -> Option<Response> {
        let matches = headers
            .get_all(header::IF_NONE_MATCH)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .any(|v| v == "*" || self.0 == v.strip_prefix("W/").unwrap_or(v));
        matches.then(|| self.apply(StatusCode::NOT_MODIFIED.into_response()))
    }
    pub fn range<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        if headers.get(header::IF_RANGE).is_some_and(|v| v != self.0) {
            return None;
        }
        headers.get(header::RANGE)?.to_str().ok()
    }
    pub fn apply(&self, mut response: Response) -> Response {
        if matches!(
            response.status(),
            StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        ) {
            let headers = response.headers_mut();
            headers.insert(header::ETAG, self.0.clone());
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-cache, must-revalidate"),
            );
            headers.append(header::VARY, HeaderValue::from_static("Cookie"));
        }
        response
    }
}
