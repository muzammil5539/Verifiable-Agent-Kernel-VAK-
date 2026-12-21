//! Serves a [`RegistryStore`] over HTTP, as
//! [`MarketplaceClient`](super::marketplace::MarketplaceClient) expects it
//! (docs/adr/0026). Needs the `registry-server` feature.
//!
//! The API is read-only. Publishing and yanking are local operator actions
//! on the registry directory (`vak registry publish`), so the server holds no
//! keys or passwords and a compromised server can't publish. Clients don't
//! need to trust it either: `install` checks every module against the
//! publisher's signed manifest.
//!
//! | Request | Answer |
//! |---|---|
//! | `GET /health` | `{"status":"ok"}` |
//! | `GET /skills/{name}` | the skill (`MarketplaceSkill`) |
//! | `POST /skills/search` | a `SkillQuery` body (up to 64 KiB) → `SearchResults` |
//! | `GET /skills/{name}/versions/{version}` | the version (`SkillVersion`) |
//! | `GET /skills/{name}/versions/{version}/download` | the module |
//! | `GET /skills/{name}/versions/{version}/manifest` | the signed manifest, as published |
//! | `GET /skills/{name}/reviews` | `[]`: the registry keeps no reviews |
//! | `POST /skills/{name}/reviews` | 501 |
//!
//! Paths may start with `/v1`, so `registry_url` can be the server's address
//! with or without it.
//!
//! The server speaks plain HTTP. Put it behind a TLS proxy before serving
//! anyone beyond the machine: signatures protect what is installed, not
//! which versions a client is told about.
//!
//! ```rust,no_run
//! use vak::sandbox::marketplace_registry::RegistryStore;
//! use vak::sandbox::marketplace_server::{serve, RegistryServerConfig};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let store = RegistryStore::open("/srv/vak-registry")?;
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:7878").await?;
//! serve(listener, store, RegistryServerConfig::default(), async {
//!     let _ = tokio::signal::ctrl_c().await;
//! })
//! .await?;
//! # Ok(())
//! # }
//! ```

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use super::marketplace::SkillQuery;
use super::marketplace_registry::{RegistryStore, RegistryStoreError};

/// The largest search body the server reads.
pub const MAX_SEARCH_BODY_BYTES: usize = 64 * 1024;

/// Limits for [`serve`].
#[derive(Debug, Clone)]
pub struct RegistryServerConfig {
    /// Connections served at once. Further ones wait to be accepted.
    pub max_connections: usize,
    /// How long a client may take to send a request's headers, and then
    /// its body.
    pub request_timeout: Duration,
}

impl Default for RegistryServerConfig {
    fn default() -> Self {
        Self {
            max_connections: 256,
            request_timeout: Duration::from_secs(10),
        }
    }
}

/// Serves `store` on `listener` until `shutdown` completes. Connections
/// already open finish on their own.
///
/// # Errors
///
/// Only if accepting connections fails for good; a failed connection is
/// logged and dropped.
pub async fn serve(
    listener: TcpListener,
    store: RegistryStore,
    config: RegistryServerConfig,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let state = Arc::new(State {
        store,
        request_timeout: config.request_timeout,
    });
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            () = &mut shutdown => return Ok(()),
            permit = Arc::clone(&slots).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => return Ok(()),
            },
        };
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => return Ok(()),
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    // Running out of file descriptors passes; wait a little.
                    tracing::warn!(error = %e, "registry server: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let state = Arc::clone(&state);
        let timeout = state.request_timeout;
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |request| {
                let state = Arc::clone(&state);
                async move { Ok::<_, Infallible>(state.handle(request).await) }
            });
            let result = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Some(timeout))
                .serve_connection(TokioIo::new(stream), service)
                .await;
            if let Err(e) = result {
                tracing::debug!(%peer, error = %e, "registry server: connection ended");
            }
        });
    }
}

struct State {
    store: RegistryStore,
    request_timeout: Duration,
}

fn json<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(value) {
        Ok(body) => bytes(status, "application/json", body),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

fn bytes(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn error(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    #[derive(Serialize)]
    struct Body<'a> {
        error: &'a str,
    }
    match serde_json::to_vec(&Body { error: message }) {
        Ok(body) => bytes(status, "application/json", body),
        Err(_) => bytes(status, "text/plain", message.as_bytes().to_vec()),
    }
}

fn store_error(e: &RegistryStoreError) -> Response<Full<Bytes>> {
    match e {
        RegistryStoreError::NotFound(_) => error(StatusCode::NOT_FOUND, &e.to_string()),
        RegistryStoreError::Invalid(_) => error(StatusCode::BAD_REQUEST, &e.to_string()),
        _ => {
            // Paths and causes stay in the operator's log.
            tracing::error!(error = %e, "registry server: store error");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the registry couldn't read this",
            )
        }
    }
}

fn not_found() -> Response<Full<Bytes>> {
    error(StatusCode::NOT_FOUND, "not found")
}

impl State {
    /// Runs a store call off the async threads.
    async fn blocking<T, F>(&self, f: F) -> Result<T, Response<Full<Bytes>>>
    where
        T: Send + 'static,
        F: FnOnce(RegistryStore) -> Result<T, RegistryStoreError> + Send + 'static,
    {
        let store = self.store.clone();
        match tokio::task::spawn_blocking(move || f(store)).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(e)) => Err(store_error(&e)),
            Err(e) => {
                tracing::error!(error = %e, "registry server: store task failed");
                Err(error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
            }
        }
    }

    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let path = request.uri().path().to_string();
        let mut segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.first() == Some(&"v1") {
            segments.remove(0);
        }
        let method = request.method().clone();
        let response = match (&method, segments.as_slice()) {
            (&Method::GET, ["health"]) => {
                json(StatusCode::OK, &serde_json::json!({"status": "ok"}))
            }
            (&Method::POST, ["skills", "search"]) => self.search(request).await,
            (&Method::GET, ["skills", name]) => self.skill(name).await,
            (&Method::GET, ["skills", _name, "reviews"]) => {
                json(StatusCode::OK, &Vec::<serde_json::Value>::new())
            }
            (&Method::POST, ["skills", _name, "reviews"]) => error(
                StatusCode::NOT_IMPLEMENTED,
                "this registry doesn't take reviews",
            ),
            (&Method::GET, ["skills", name, "versions", version]) => {
                self.version(name, version).await
            }
            (&Method::GET, ["skills", name, "versions", version, "download"]) => {
                self.download(name, version).await
            }
            (&Method::GET, ["skills", name, "versions", version, "manifest"]) => {
                self.manifest(name, version).await
            }
            (_, ["health"] | ["skills", ..]) => {
                error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
            }
            _ => not_found(),
        };
        tracing::debug!(%method, %path, status = %response.status(), "registry server");
        response
    }

    async fn skill(&self, name: &str) -> Response<Full<Bytes>> {
        let name = name.to_string();
        match self.blocking(move |store| store.listing(&name)).await {
            Ok(Some(skill)) => json(StatusCode::OK, &skill),
            Ok(None) => not_found(),
            Err(response) => response,
        }
    }

    async fn version(&self, name: &str, version: &str) -> Response<Full<Bytes>> {
        let (name, version) = (name.to_string(), version.to_string());
        match self
            .blocking(move |store| store.version(&name, &version))
            .await
        {
            Ok(Some(version)) => json(StatusCode::OK, &version),
            Ok(None) => not_found(),
            Err(response) => response,
        }
    }

    async fn download(&self, name: &str, version: &str) -> Response<Full<Bytes>> {
        let (name, version) = (name.to_string(), version.to_string());
        let result = self
            .blocking(move |store| {
                let module = store.module(&name, &version)?;
                if module.is_some() {
                    // A count that fails to save shouldn't fail the download.
                    if let Err(e) = store.record_download(&name) {
                        tracing::warn!(error = %e, "registry server: download not counted");
                    }
                }
                Ok(module)
            })
            .await;
        match result {
            Ok(Some(module)) => bytes(StatusCode::OK, "application/wasm", module),
            Ok(None) => not_found(),
            Err(response) => response,
        }
    }

    async fn manifest(&self, name: &str, version: &str) -> Response<Full<Bytes>> {
        let (name, version) = (name.to_string(), version.to_string());
        match self
            .blocking(move |store| store.manifest(&name, &version))
            .await
        {
            Ok(Some(manifest)) => bytes(StatusCode::OK, "application/yaml", manifest),
            Ok(None) => not_found(),
            Err(response) => response,
        }
    }

    async fn search(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let body = Limited::new(request.into_body(), MAX_SEARCH_BODY_BYTES);
        let collected = match tokio::time::timeout(self.request_timeout, body.collect()).await {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(_)) => {
                return error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "the search must be at most 64 KiB",
                )
            }
            Err(_) => {
                return error(
                    StatusCode::REQUEST_TIMEOUT,
                    "the search body came too slowly",
                )
            }
        };
        let query: SkillQuery = match serde_json::from_slice(&collected) {
            Ok(query) => query,
            Err(e) => return error(StatusCode::BAD_REQUEST, &format!("not a skill query: {e}")),
        };
        match self.blocking(move |store| store.search(&query)).await {
            Ok(results) => json(StatusCode::OK, &results),
            Err(response) => response,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn start() -> (String, tokio::sync::oneshot::Sender<()>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = RegistryStore::init(dir.path()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        tokio::spawn(serve(
            listener,
            store,
            RegistryServerConfig::default(),
            async {
                let _ = stopped.await;
            },
        ));
        (url, stop, dir)
    }

    #[tokio::test]
    async fn answers_with_status_codes_the_client_understands() {
        let (url, stop, _dir) = start().await;
        let client = reqwest::Client::new();
        let get = |path: &str| client.get(format!("{url}{path}")).send();

        let health = get("/health").await.unwrap();
        assert_eq!(health.status(), 200);
        assert_eq!(get("/v1/health").await.unwrap().status(), 200);
        assert_eq!(get("/skills/nothing").await.unwrap().status(), 404);
        assert_eq!(
            get("/skills/nothing/versions/1.0.0")
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            get("/skills/nothing/versions/1.0.0/download")
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(get("/skills/..%2Fx").await.unwrap().status(), 400);
        assert_eq!(get("/elsewhere").await.unwrap().status(), 404);
        assert_eq!(
            client
                .delete(format!("{url}/skills/x"))
                .send()
                .await
                .unwrap()
                .status(),
            405
        );
        let reviews = get("/skills/x/reviews?page=0&page_size=5").await.unwrap();
        assert_eq!(reviews.text().await.unwrap(), "[]");
        assert_eq!(
            client
                .post(format!("{url}/skills/x/reviews"))
                .send()
                .await
                .unwrap()
                .status(),
            501
        );
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn search_reads_bounded_json() {
        let (url, stop, _dir) = start().await;
        let client = reqwest::Client::new();
        let search = |body: Vec<u8>| {
            client
                .post(format!("{url}/v1/skills/search"))
                .header("content-type", "application/json")
                .body(body)
                .send()
        };
        let ok = search(serde_json::to_vec(&SkillQuery::new("calc")).unwrap())
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        let results: crate::sandbox::marketplace::SearchResults = ok.json().await.unwrap();
        assert_eq!(results.total, 0);
        assert_eq!(search(b"not json".to_vec()).await.unwrap().status(), 400);
        let mut big = b"{\"query\":\"".to_vec();
        big.resize(MAX_SEARCH_BODY_BYTES + 10, b'a');
        assert_eq!(search(big).await.unwrap().status(), 413);
        let _ = stop.send(());
    }
}
