//! AWS Signature Version 4 for the S3 archive backends (finding K12).
//!
//! Just what [`S3AuditBackend`](super::s3_backend::S3AuditBackend) and
//! [`MultiRegionS3Backend`](super::multi_region::MultiRegionS3Backend) need
//! to store and read back objects: credentials, the signature for a request
//! with its payload hashed (`x-amz-content-sha256`), and signed
//! `PutObject`, `GetObject` and `ListObjectsV2` requests.
//! HMAC-SHA256 is built on `sha2`, which the crate already uses.
//!
//! Credentials come from the backend's configuration, or else from
//! `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`.
//! Instance roles and credential files aren't read: without credentials an
//! upload fails, and the backend keeps its buffer.

use sha2::{Digest, Sha256};

use super::AuditError;

const SERVICE: &str = "s3";
const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// Keys to sign S3 requests with.
#[derive(Clone)]
pub(crate) struct Credentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// Credentials from configuration, or else from the environment.
    ///
    /// # Errors
    ///
    /// [`AuditError::BackendNotAvailable`] if configuration sets only one
    /// of the two keys, or neither it nor the environment has both.
    pub(crate) fn resolve(
        access_key_id: Option<&str>,
        secret_access_key: Option<&str>,
        session_token: Option<&str>,
    ) -> Result<Self, AuditError> {
        match (access_key_id, secret_access_key) {
            (Some(id), Some(secret)) => Ok(Self::new(id, secret, session_token)),
            (None, None) => {
                let env = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
                match (env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY")) {
                    (Some(id), Some(secret)) => {
                        Ok(Self::new(&id, &secret, env("AWS_SESSION_TOKEN").as_deref()))
                    }
                    _ => Err(AuditError::BackendNotAvailable(
                        "no S3 credentials: configure an access key and secret, or set \
                         AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (instance roles aren't read)"
                            .to_string(),
                    )),
                }
            }
            _ => Err(AuditError::BackendNotAvailable(
                "S3 credentials need both an access key ID and a secret access key".to_string(),
            )),
        }
    }

    pub(crate) fn new(
        access_key_id: &str,
        secret_access_key: &str,
        session_token: Option<&str>,
    ) -> Self {
        Self {
            access_key_id: access_key_id.to_string(),
            secret_access_key: secret_access_key.to_string(),
            session_token: session_token.map(str::to_string),
        }
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// The lowercase hex SHA-256 of `data`, as `x-amz-content-sha256` takes it.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// `path` URI-encoded as S3 expects in a canonical request and a URL: every
/// byte but unreserved characters and `/` as `%XX`.
pub(crate) fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The `Authorization` header for a request.
///
/// `canonical_uri` is already encoded ([`encode_path`]) and
/// `canonical_query` already canonical. `headers` are every header signed,
/// names in any case; `amz_date` is `x-amz-date` (`YYYYMMDDTHHMMSSZ`) and
/// must be among them.
// One argument per input of AWS's signing steps.
#[allow(clippy::too_many_arguments)]
pub(crate) fn authorization(
    credentials: &Credentials,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    region: &str,
    amz_date: &str,
) -> String {
    let mut headers: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
            (name.to_ascii_lowercase(), value)
        })
        .collect();
    headers.sort();
    let canonical_headers: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let signed_headers = headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    let date = &amz_date[..8.min(amz_date.len())];
    let scope = format!("{date}/{region}/{SERVICE}/aws4_request");
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let key = format!("AWS4{}", credentials.secret_access_key);
    let key = hmac_sha256(key.as_bytes(), date.as_bytes());
    let key = hmac_sha256(&key, region.as_bytes());
    let key = hmac_sha256(&key, SERVICE.as_bytes());
    let key = hmac_sha256(&key, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&key, string_to_sign.as_bytes()));

    format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id
    )
}

/// Where an object goes.
#[derive(Debug, Clone)]
pub(crate) struct ObjectTarget<'a> {
    /// An S3-compatible endpoint, addressed path-style (`endpoint/bucket/key`).
    /// Without one, AWS virtual-hosted style.
    pub endpoint: Option<&'a str>,
    pub bucket: &'a str,
    pub region: &'a str,
    pub key: &'a str,
}

impl ObjectTarget<'_> {
    /// The bucket's URL, for a listing.
    fn bucket_url(&self) -> Result<reqwest::Url, AuditError> {
        let raw = match self.endpoint {
            Some(endpoint) => format!(
                "{}/{}",
                endpoint.trim_end_matches('/'),
                encode_path(self.bucket)
            ),
            None => format!("https://{}.s3.{}.amazonaws.com/", self.bucket, self.region),
        };
        reqwest::Url::parse(&raw)
            .map_err(|e| AuditError::BackendNotAvailable(format!("bad S3 URL {raw}: {e}")))
    }

    /// The object's URL, with its path already encoded.
    fn url(&self) -> Result<reqwest::Url, AuditError> {
        let raw = match self.endpoint {
            Some(endpoint) => format!(
                "{}/{}/{}",
                endpoint.trim_end_matches('/'),
                encode_path(self.bucket),
                encode_path(self.key)
            ),
            None => format!(
                "https://{}.s3.{}.amazonaws.com/{}",
                self.bucket,
                self.region,
                encode_path(self.key)
            ),
        };
        reqwest::Url::parse(&raw)
            .map_err(|e| AuditError::BackendNotAvailable(format!("bad S3 URL {raw}: {e}")))
    }
}

/// `value` URI-encoded for a canonical query string: every byte but
/// unreserved characters as `%XX`, `/` included.
pub(crate) fn encode_query_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A canonical query string: `params` encoded and sorted by name.
fn canonical_query(params: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (encode_query_component(k), encode_query_component(v)))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Sends a signed request and returns the response if S3 answered with
/// success. `url`'s query must already be canonical ([`canonical_query`]).
async fn send_signed(
    client: &reqwest::Client,
    credentials: &Credentials,
    method: reqwest::Method,
    url: reqwest::Url,
    region: &str,
    body: Vec<u8>,
    headers: &[(&str, &str)],
) -> Result<reqwest::Response, AuditError> {
    let host = match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        (None, _) => {
            return Err(AuditError::BackendNotAvailable(format!(
                "the S3 URL {url} has no host"
            )))
        }
    };
    let payload_hash = sha256_hex(&body);
    let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();

    let mut signed: Vec<(String, String)> = vec![
        ("host".to_string(), host),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    if let Some(token) = &credentials.session_token {
        signed.push(("x-amz-security-token".to_string(), token.clone()));
    }
    signed.extend(
        headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), (*value).to_string())),
    );
    let authorization = authorization(
        credentials,
        method.as_str(),
        url.path(),
        url.query().unwrap_or(""),
        &signed,
        &payload_hash,
        region,
        &amz_date,
    );

    let mut request = client.request(method.clone(), url.clone());
    if !body.is_empty() || method == reqwest::Method::PUT {
        request = request.body(body);
    }
    for (name, value) in signed.iter().filter(|(name, _)| name != "host") {
        request = request.header(name.as_str(), value.as_str());
    }
    let response = request
        .header("authorization", authorization)
        .send()
        .await
        .map_err(|e| AuditError::BackendNotAvailable(format!("S3 {method} {url} failed: {e}")))?;

    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let detail: String = response
        .text()
        .await
        .unwrap_or_default()
        .chars()
        .take(300)
        .collect();
    Err(AuditError::BackendNotAvailable(format!(
        "S3 refused {method} {url}: {status} {detail}"
    )))
}

/// Stores `body` at `target` with a signed `PutObject`. `headers` are the
/// request's other headers (content type, storage class, encryption); all
/// are signed.
///
/// # Errors
///
/// [`AuditError::BackendNotAvailable`] if the request can't be sent or S3
/// answers anything but success. Then nothing is known to be stored.
pub(crate) async fn put_object(
    client: &reqwest::Client,
    credentials: &Credentials,
    target: &ObjectTarget<'_>,
    body: Vec<u8>,
    headers: &[(&str, &str)],
) -> Result<(), AuditError> {
    send_signed(
        client,
        credentials,
        reqwest::Method::PUT,
        target.url()?,
        target.region,
        body,
        headers,
    )
    .await
    .map(drop)
}

/// Creates `target`'s bucket, for tests against a real server.
#[cfg(test)]
pub(crate) async fn create_bucket(
    client: &reqwest::Client,
    credentials: &Credentials,
    target: &ObjectTarget<'_>,
) -> Result<(), AuditError> {
    send_signed(
        client,
        credentials,
        reqwest::Method::PUT,
        target.bucket_url()?,
        target.region,
        Vec::new(),
        &[],
    )
    .await
    .map(drop)
}

/// The response body, refused if it is longer than `limit` bytes.
async fn capped_body(
    mut response: reqwest::Response,
    limit: usize,
    what: &str,
) -> Result<Vec<u8>, AuditError> {
    let too_big =
        || AuditError::BackendNotAvailable(format!("{what} is larger than {limit} bytes"));
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(too_big());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| AuditError::BackendNotAvailable(format!("reading {what}: {e}")))?
    {
        if body.len() + chunk.len() > limit {
            return Err(too_big());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Reads the object at `target` with a signed `GetObject`.
///
/// # Errors
///
/// [`AuditError::BackendNotAvailable`] if the request fails, S3 refuses
/// it, or the object is larger than `limit` bytes.
pub(crate) async fn get_object(
    client: &reqwest::Client,
    credentials: &Credentials,
    target: &ObjectTarget<'_>,
    limit: usize,
) -> Result<Vec<u8>, AuditError> {
    let response = send_signed(
        client,
        credentials,
        reqwest::Method::GET,
        target.url()?,
        target.region,
        Vec::new(),
        &[],
    )
    .await?;
    capped_body(response, limit, &format!("object {}", target.key)).await
}

/// The most keys [`list_objects`] returns.
pub(crate) const MAX_LISTED_KEYS: usize = 1_000_000;

/// The largest page of a listing read, in bytes.
const MAX_LISTING_PAGE_BYTES: usize = 16 * 1024 * 1024;

/// The keys of every object in `target`'s bucket whose key starts with
/// `prefix`, with signed `ListObjectsV2` requests, following continuation
/// tokens. `target.key` is ignored.
///
/// # Errors
///
/// [`AuditError::BackendNotAvailable`] if a request fails or is refused, a
/// page can't be read, or there are more than [`MAX_LISTED_KEYS`] keys.
pub(crate) async fn list_objects(
    client: &reqwest::Client,
    credentials: &Credentials,
    target: &ObjectTarget<'_>,
    prefix: &str,
) -> Result<Vec<String>, AuditError> {
    let mut keys = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let mut params = vec![("list-type", "2"), ("prefix", prefix)];
        if let Some(token) = &token {
            params.push(("continuation-token", token));
        }
        let mut url = target.bucket_url()?;
        url.set_query(Some(&canonical_query(&params)));
        let response = send_signed(
            client,
            credentials,
            reqwest::Method::GET,
            url,
            target.region,
            Vec::new(),
            &[],
        )
        .await?;
        let page = capped_body(response, MAX_LISTING_PAGE_BYTES, "a listing page").await?;
        let page = String::from_utf8(page).map_err(|_| {
            AuditError::BackendNotAvailable("a listing page isn't UTF-8".to_string())
        })?;
        keys.extend(xml_values(&page, "Key")?);
        if keys.len() > MAX_LISTED_KEYS {
            return Err(AuditError::BackendNotAvailable(format!(
                "more than {MAX_LISTED_KEYS} objects start with '{prefix}'"
            )));
        }
        let truncated = xml_values(&page, "IsTruncated")?
            .first()
            .map(String::as_str)
            == Some("true");
        if !truncated {
            return Ok(keys);
        }
        let next = xml_values(&page, "NextContinuationToken")?
            .into_iter()
            .next();
        match next {
            Some(next) if Some(&next) != token.as_ref() => token = Some(next),
            _ => {
                return Err(AuditError::BackendNotAvailable(
                    "a truncated listing gave no new continuation token".to_string(),
                ))
            }
        }
    }
}

/// The text of every `<tag>` element in `xml`, unescaped. Enough for S3's
/// listing, whose elements of interest hold text only.
fn xml_values(xml: &str, tag: &str) -> Result<Vec<String>, AuditError> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut values = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let end = after.find(&close).ok_or_else(|| {
            AuditError::BackendNotAvailable(format!("a listing has an unclosed <{tag}>"))
        })?;
        values.push(xml_unescape(&after[..end])?);
        rest = &after[end + close.len()..];
    }
    Ok(values)
}

/// `text` with XML's five named entities and numeric references replaced.
fn xml_unescape(text: &str) -> Result<String, AuditError> {
    let bad = |what: &str| {
        AuditError::BackendNotAvailable(format!("a listing has a bad character reference {what}"))
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').ok_or_else(|| bad(after))?;
        let name = &after[..semi];
        let c = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = name.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = name.strip_prefix('#') {
                    dec.parse().ok()
                } else {
                    None
                };
                code.and_then(char::from_u32).ok_or_else(|| bad(name))?
            }
        };
        out.push(c);
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// A stand-in for S3 in tests: an in-memory store that serves signed
/// `PutObject`, `GetObject` and `ListObjectsV2` path-style, checking each
/// signature against the key pair `AKIDTEST` / `s3cr3t`.
#[cfg(test)]
pub(crate) mod fake_s3 {
    use super::{authorization, sha256_hex, Credentials};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type Store = Arc<Mutex<BTreeMap<(String, String), Vec<u8>>>>;

    /// A running stand-in.
    pub(crate) struct FakeS3 {
        /// `http://127.0.0.1:port`.
        pub endpoint: String,
        store: Store,
    }

    impl FakeS3 {
        /// Starts a stand-in whose listings hold at most `page_size` keys.
        pub(crate) async fn start(page_size: usize) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let store: Store = Arc::default();
            let served = Arc::clone(&store);
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let store = Arc::clone(&served);
                    tokio::spawn(async move {
                        let (status, body) = match read_request(&mut socket).await {
                            Some(request) => handle(&store, page_size, request),
                            None => ("400 Bad Request", Vec::new()),
                        };
                        let head = format!(
                            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = socket.write_all(head.as_bytes()).await;
                        let _ = socket.write_all(&body).await;
                        let _ = socket.shutdown().await;
                    });
                }
            });
            Self { endpoint, store }
        }

        /// The keys stored in `bucket`.
        pub(crate) fn keys(&self, bucket: &str) -> Vec<String> {
            self.store
                .lock()
                .unwrap()
                .keys()
                .filter(|(b, _)| b == bucket)
                .map(|(_, k)| k.clone())
                .collect()
        }

        /// The object at `bucket`/`key`.
        pub(crate) fn get(&self, bucket: &str, key: &str) -> Option<Vec<u8>> {
            self.store
                .lock()
                .unwrap()
                .get(&(bucket.to_string(), key.to_string()))
                .cloned()
        }

        /// Stores `body` at `bucket`/`key`, as if another writer had.
        pub(crate) fn put(&self, bucket: &str, key: &str, body: Vec<u8>) {
            self.store
                .lock()
                .unwrap()
                .insert((bucket.to_string(), key.to_string()), body);
        }

        /// Removes the object at `bucket`/`key`.
        pub(crate) fn remove(&self, bucket: &str, key: &str) {
            self.store
                .lock()
                .unwrap()
                .remove(&(bucket.to_string(), key.to_string()));
        }
    }

    struct Request {
        method: String,
        path: String,
        query: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Request {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        }
    }

    async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<Request> {
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        let head_end = loop {
            if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8(raw[..head_end].to_vec()).ok()?;
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next()?.split(' ');
        let method = request_line.next()?.to_string();
        let target = request_line.next()?;
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        let length: usize = headers
            .iter()
            .find(|(n, _)| n == "content-length")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let mut body = raw[head_end + 4..].to_vec();
        while body.len() < length {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        Some(Request {
            method,
            path: path.to_string(),
            query: query.to_string(),
            headers,
            body,
        })
    }

    fn decode(component: &str) -> String {
        let bytes = component.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(b) = u8::from_str_radix(&component[i + 1..i + 3], 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8(out).unwrap()
    }

    fn signature_holds(request: &Request) -> bool {
        let Some(auth) = request.header("authorization") else {
            return false;
        };
        let field = |name: &str| {
            auth.split(", ")
                .find_map(|part| part.split_once(&format!("{name}=")).map(|(_, v)| v))
                .unwrap_or("")
                .to_string()
        };
        let region = field("Credential")
            .split('/')
            .nth(2)
            .unwrap_or("")
            .to_string();
        let signed: Vec<(String, String)> = field("SignedHeaders")
            .split(';')
            .map(|name| {
                (
                    name.to_string(),
                    request.header(name).unwrap_or("").to_string(),
                )
            })
            .collect();
        let payload_hash = request.header("x-amz-content-sha256").unwrap_or("");
        if payload_hash != sha256_hex(&request.body) {
            return false;
        }
        let expected = authorization(
            &Credentials::new("AKIDTEST", "s3cr3t", None),
            &request.method,
            &request.path,
            &request.query,
            &signed,
            payload_hash,
            &region,
            request.header("x-amz-date").unwrap_or(""),
        );
        expected == auth
    }

    fn escape(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    fn handle(store: &Store, page_size: usize, request: Request) -> (&'static str, Vec<u8>) {
        if !signature_holds(&request) {
            return (
                "403 Forbidden",
                b"<Error><Code>SignatureDoesNotMatch</Code></Error>".to_vec(),
            );
        }
        let path = request.path.trim_start_matches('/');
        let (bucket, key) = path.split_once('/').unwrap_or((path, ""));
        let (bucket, key) = (decode(bucket), decode(key));
        let mut store = store.lock().unwrap();
        match (request.method.as_str(), key.is_empty()) {
            ("PUT", false) => {
                store.insert((bucket, key), request.body);
                ("200 OK", Vec::new())
            }
            ("GET", false) => match store.get(&(bucket, key)) {
                Some(body) => ("200 OK", body.clone()),
                None => (
                    "404 Not Found",
                    b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                ),
            },
            ("GET", true) => {
                let params: BTreeMap<String, String> = request
                    .query
                    .split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .map(|(k, v)| (decode(k), decode(v)))
                    .collect();
                if params.get("list-type").map(String::as_str) != Some("2") {
                    return ("400 Bad Request", Vec::new());
                }
                let prefix = params.get("prefix").cloned().unwrap_or_default();
                let after = params
                    .get("continuation-token")
                    .cloned()
                    .unwrap_or_default();
                let keys: Vec<&String> = store
                    .keys()
                    .filter(|(b, k)| {
                        *b == bucket && k.starts_with(&prefix) && k.as_str() > after.as_str()
                    })
                    .map(|(_, k)| k)
                    .collect();
                let page = &keys[..keys.len().min(page_size)];
                let truncated = keys.len() > page.len();
                let mut xml = String::from("<ListBucketResult>");
                for key in page {
                    xml.push_str(&format!("<Contents><Key>{}</Key></Contents>", escape(key)));
                }
                xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
                if truncated {
                    xml.push_str(&format!(
                        "<NextContinuationToken>{}</NextContinuationToken>",
                        escape(page.last().unwrap())
                    ));
                }
                xml.push_str("</ListBucketResult>");
                ("200 OK", xml.into_bytes())
            }
            _ => ("405 Method Not Allowed", Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231, test cases 1, 2 and 6 (a key longer than a block).
    #[test]
    fn hmac_matches_rfc_4231() {
        assert_eq!(
            hex::encode(hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex::encode(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    fn example_credentials() -> Credentials {
        Credentials::new(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
        )
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect()
    }

    /// The `PutObject` example in the S3 API reference ("Signature
    /// Calculations for the Authorization Header").
    #[test]
    fn signs_the_documented_put_object_example() {
        let body = b"Welcome to Amazon S3.";
        let hash = sha256_hex(body);
        assert_eq!(
            hash,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let auth = authorization(
            &example_credentials(),
            "PUT",
            &encode_path("/test$file.text"),
            "",
            &headers(&[
                ("Host", "examplebucket.s3.amazonaws.com"),
                ("Date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("x-amz-date", "20130524T000000Z"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ("x-amz-content-sha256", &hash),
            ]),
            &hash,
            "us-east-1",
            "20130524T000000Z",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, \
             Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );
    }

    /// The `GetObject` example from the same page.
    #[test]
    fn signs_the_documented_get_object_example() {
        let empty = sha256_hex(b"");
        let auth = authorization(
            &example_credentials(),
            "GET",
            "/test.txt",
            "",
            &headers(&[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", &empty),
                ("x-amz-date", "20130524T000000Z"),
            ]),
            &empty,
            "us-east-1",
            "20130524T000000Z",
        );
        assert!(
            auth.ends_with(
                "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
                 Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            ),
            "{auth}"
        );
    }

    #[test]
    fn paths_encode_all_but_unreserved_characters() {
        assert_eq!(
            encode_path("audit-logs/2026/12/12/a_1.jsonl.gz"),
            "audit-logs/2026/12/12/a_1.jsonl.gz"
        );
        assert_eq!(encode_path("a b+c$é"), "a%20b%2Bc%24%C3%A9");
    }

    #[test]
    fn credentials_need_both_keys_and_never_print_the_secret() {
        assert!(Credentials::resolve(Some("id"), None, None).is_err());
        assert!(Credentials::resolve(None, Some("secret"), None).is_err());
        let creds = Credentials::resolve(Some("id"), Some("s3cr3t"), None).unwrap();
        assert!(!format!("{creds:?}").contains("s3cr3t"));
    }

    #[test]
    fn urls_are_path_style_for_an_endpoint() {
        let target = ObjectTarget {
            endpoint: Some("http://localhost:9000/"),
            bucket: "audit",
            region: "us-east-1",
            key: "logs/a b.jsonl",
        };
        assert_eq!(
            target.url().unwrap().as_str(),
            "http://localhost:9000/audit/logs/a%20b.jsonl"
        );
        let aws = ObjectTarget {
            endpoint: None,
            ..target
        };
        assert_eq!(
            aws.url().unwrap().as_str(),
            "https://audit.s3.us-east-1.amazonaws.com/logs/a%20b.jsonl"
        );
    }

    #[test]
    fn query_components_encode_everything_but_unreserved_characters() {
        assert_eq!(encode_query_component("a-b_c.d~e"), "a-b_c.d~e");
        assert_eq!(
            encode_query_component("logs/2026 x+y"),
            "logs%2F2026%20x%2By"
        );
        assert_eq!(
            canonical_query(&[
                ("prefix", "a/"),
                ("list-type", "2"),
                ("continuation-token", "t=1")
            ]),
            "continuation-token=t%3D1&list-type=2&prefix=a%2F"
        );
    }

    #[test]
    fn listing_text_is_unescaped_and_bad_references_are_refused() {
        let xml = "<Key>a&amp;b&lt;&#62;&#x41;&apos;&quot;</Key><Key>c</Key>";
        assert_eq!(xml_values(xml, "Key").unwrap(), vec!["a&b<>A'\"", "c"]);
        assert!(xml_values("<Key>a&nbsp;</Key>", "Key").is_err());
        assert!(xml_values("<Key>a&#xD800;</Key>", "Key").is_err());
        assert!(xml_values("<Key>open", "Key").is_err());
        assert!(xml_values("<IsTruncated>false</IsTruncated>", "Key")
            .unwrap()
            .is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn objects_are_listed_across_pages_and_read_back() {
        let s3 = fake_s3::FakeS3::start(2).await;
        let client = reqwest::Client::new();
        let credentials = Credentials::new("AKIDTEST", "s3cr3t", None);
        let at = |key| ObjectTarget {
            endpoint: Some(&s3.endpoint),
            bucket: "archive",
            region: "us-east-1",
            key,
        };
        for key in ["logs/a 1", "logs/b+2", "logs/c&3", "logs/d", "other/e"] {
            put_object(
                &client,
                &credentials,
                &at(key),
                key.as_bytes().to_vec(),
                &[],
            )
            .await
            .unwrap();
        }
        let keys = list_objects(&client, &credentials, &at(""), "logs/")
            .await
            .unwrap();
        assert_eq!(keys, ["logs/a 1", "logs/b+2", "logs/c&3", "logs/d"]);
        assert_eq!(
            get_object(&client, &credentials, &at("logs/c&3"), 100)
                .await
                .unwrap(),
            b"logs/c&3"
        );
        let err = get_object(&client, &credentials, &at("logs/c&3"), 4)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("larger than 4 bytes"), "{err}");
        let err = get_object(&client, &credentials, &at("logs/none"), 100)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");

        let wrong = Credentials::new("AKIDTEST", "wrong", None);
        let err = list_objects(&client, &wrong, &at(""), "logs/")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("403"), "{err}");
    }
}
