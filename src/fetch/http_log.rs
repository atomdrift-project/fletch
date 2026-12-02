//! One `info` line per HTTP exchange under the `http` target, which an
//! embedding tool enables to show its network traffic (scan's
//! `DEBUG_HTTP=1`): method and URL, bytes each way, total and time-to-headers
//! latency, and status. Each redirect hop is its own exchange.
//!
//! An answered exchange is logged when its response, and every handle to it,
//! is dropped — after its body was read, or unread — so the line carries the
//! bytes that were actually received; a failed one at once. With the target
//! off a request is sent exactly as it would be without this module.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// No body bytes counted yet.
const UNCOUNTED: u64 = u64::MAX;

/// Send `request`, logging the exchange when it is finished with.
pub(crate) fn send(
    request: reqwest::blocking::RequestBuilder,
) -> reqwest::Result<reqwest::blocking::Response> {
    if !tracing::enabled!(target: "http", tracing::Level::INFO) {
        return request.send();
    }
    let (client, request) = request.build_split();
    let request = request?;
    // A password in a URL is never written down, nor the name with it.
    let mut url = request.url().clone();
    if url.password().is_some() || !url.username().is_empty() {
        let _ = url.set_password(None);
        let _ = url.set_username("");
    }
    let started = Started {
        method: request.method().clone(),
        url: url.into(),
        sent: request
            .body()
            .and_then(|body| body.as_bytes())
            .map(<[u8]>::len),
        at: Instant::now(),
    };
    match client.execute(request) {
        Ok(mut response) => {
            let record = Record {
                headers_ms: millis(started.at.elapsed()),
                status: response.status().as_u16(),
                declared: response.content_length(),
                received: AtomicU64::new(UNCOUNTED),
                started,
            };
            response.extensions_mut().insert(Exchange(Arc::new(record)));
            Ok(response)
        }
        Err(error) => {
            let mut chain = error.to_string();
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                chain.push_str(&format!(": {cause}"));
                source = cause.source();
            }
            tracing::info!(
                target: "http",
                method = %started.method,
                url = %started.url,
                sent = started.sent,
                ms = millis(started.at.elapsed()),
                error = %chain,
                "HTTP request failed"
            );
            Err(error)
        }
    }
}

/// The exchange `response` belongs to, when it is being logged: hold it
/// across a read that consumes the response, and [`Exchange::received`] the
/// bytes read.
pub(crate) fn of(response: &reqwest::blocking::Response) -> Option<Exchange> {
    response.extensions().get::<Exchange>().cloned()
}

fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// A request on its way: what the log line will name.
struct Started {
    method: reqwest::Method,
    url: String,
    sent: Option<usize>,
    at: Instant,
}

/// One answered exchange, logged when its last handle is dropped.
#[derive(Clone)]
pub(crate) struct Exchange(Arc<Record>);

impl Exchange {
    /// Count `bytes` of the body as read.
    pub(crate) fn received(&self, bytes: u64) {
        self.0
            .received
            .store(bytes.min(UNCOUNTED - 1), Ordering::Relaxed);
    }
}

struct Record {
    started: Started,
    status: u16,
    headers_ms: u64,
    /// The body's length as the server declared it.
    declared: Option<u64>,
    /// The body bytes a reader counted, or [`UNCOUNTED`].
    received: AtomicU64,
}

impl Drop for Record {
    fn drop(&mut self) {
        let counted = self.received.load(Ordering::Relaxed);
        let received = (counted != UNCOUNTED).then_some(counted).or(self.declared);
        tracing::info!(
            target: "http",
            method = %self.started.method,
            url = %self.started.url,
            status = self.status,
            sent = self.started.sent,
            received,
            ms = millis(self.started.at.elapsed()),
            headers_ms = self.headers_ms,
            "HTTP"
        );
    }
}
