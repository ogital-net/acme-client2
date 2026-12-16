#[cfg(not(feature = "default-transport"))]
use std::convert::Infallible as DefaultTransport;
use std::{
    collections::HashSet,
    fmt,
    net::IpAddr,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64_simd::URL_SAFE_NO_PAD;
use bytes::{Bytes, BytesMut};
use certutils::{
    Certificate, CertificateSigningRequest, DnsName, PrivateKey, SignatureAlgorithm, SubjectAltName,
};
use http::{HeaderMap, Method, Request, StatusCode, Uri, header};
use http_body_util::BodyExt as _;
#[cfg(feature = "default-transport")]
use http_body_util::Full;
#[cfg(feature = "default-transport")]
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use jose4rs::{
    jwk::{JsonWebKey, OutputControlLevel, oct::OctetSequenceJsonWebKey},
    jws::{AlgorithmIdentifier, JsonWebSignature},
    jwx::JsonWebStructure,
};
use simd_json::{BorrowedValue, OwnedValue, StaticNode, json, prelude::*};
#[cfg(feature = "default-transport")]
use tokio_aws_lc::{ClientConfig, TlsConnector, hyper::HttpsConnector};

use crate::{
    Account, AccountCredentials, AccountKey, AccountOptions, AcmeProblem,
    Challenge as PresentedChallenge, ChallengeHandler, ChallengeType, Dns01Challenge, Error,
    ExternalAccountBinding, Http01Challenge, HttpResponseBody, HttpTransport, IssuedCertificate,
    KeyAlgorithm, json_value::parse_json_value, sha2::Sha256,
};

/// The built-in Hyper client with TLS backed by AWS-LC.
#[cfg(feature = "default-transport")]
pub type DefaultTransport = Client<HttpsConnector, Full<Bytes>>;

#[derive(Clone, Debug)]
struct ClientOptions {
    #[cfg(feature = "default-transport")]
    accept_invalid_certs: bool,
    allow_cross_origin_urls: bool,
    certificate_key_algorithm: KeyAlgorithm,
    request_timeout: Duration,
    issuance_timeout: Duration,
    poll_interval: Duration,
}

/// Configures transport, key, and polling limits, then fetches the ACME directory.
///
/// Created by [`AcmeClient::builder`]. Defaults: 30 second requests, 10 minute
/// issuance, 2 second minimum poll interval, [`KeyAlgorithm::EcdsaP384`]
/// certificate keys, and TLS verification enabled.
#[derive(Clone, Debug)]
#[must_use]
pub struct AcmeClientBuilder {
    directory_url: String,
    options: ClientOptions,
}

impl AcmeClientBuilder {
    /// Timeout for each HTTP request, including reading its response body.
    /// Also bounds each challenge cleanup call. Must be positive.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.options.request_timeout = timeout;
        self
    }

    /// Overall issuance timeout, excluding challenge cleanup. Authorization and
    /// order polling continue until this deadline. Must be positive.
    pub fn issuance_timeout(mut self, timeout: Duration) -> Self {
        self.options.issuance_timeout = timeout;
        self
    }

    /// Minimum delay between authorization and order polls. A longer
    /// `Retry-After` from the CA takes precedence. Zero is permitted.
    pub fn poll_interval(mut self, interval: Duration) -> Self {
        self.options.poll_interval = interval;
        self
    }

    /// Algorithm used to generate per-order certificate keys.
    /// Defaults to [`KeyAlgorithm::EcdsaP384`].
    pub fn certificate_key_algorithm(mut self, algorithm: KeyAlgorithm) -> Self {
        self.options.certificate_key_algorithm = algorithm;
        self
    }

    /// Disable server certificate verification for the built-in transport only.
    /// Use only with a local test CA; this permits interception of account and
    /// certificate traffic.
    #[cfg(feature = "default-transport")]
    pub fn danger_accept_invalid_certs(mut self) -> Self {
        self.options.accept_invalid_certs = true;
        self
    }

    /// Permit signed requests to URLs on a different scheme, host, or port than
    /// the directory URL. Use only for a CA known to split its ACME endpoints
    /// across hosts; the transport still controls TLS verification.
    pub fn allow_cross_origin_urls(mut self) -> Self {
        self.options.allow_cross_origin_urls = true;
        self
    }

    /// Fetch the ACME directory using the built-in Hyper transport.
    ///
    /// # Errors
    ///
    /// Returns an error if a timeout is zero, or if TLS setup, URL parsing, the
    /// HTTP request, or directory decoding fails. Unless
    /// [`Self::allow_cross_origin_urls`] is set, directory endpoints must share
    /// the directory URL's origin. HTTP responses are limited to 1 MiB.
    ///
    /// # Panics
    ///
    /// May panic when polled outside a Tokio runtime with I/O and time enabled.
    #[cfg(feature = "default-transport")]
    pub async fn build(self) -> Result<AcmeClient, Error> {
        self.build_inner(|options| {
            let mut config = ClientConfig::builder()
                .alpn_protocols(&[b"http/1.1"])
                .disable_ktls();
            if options.accept_invalid_certs {
                config = config.dangerous_disable_verification();
            } else {
                config = config.with_system_root_certs();
            }
            let tls = TlsConnector::new(Arc::new(config.build()?));
            let mut http = HttpConnector::new();
            http.set_nodelay(true);
            http.enforce_http(false);
            http.set_connect_timeout(Some(options.request_timeout));
            let connector = HttpsConnector::with_http_connector(http, tls);
            Ok(Client::builder(TokioExecutor::new()).build(connector))
        })
        .await
    }

    /// Fetch the ACME directory using an existing HTTP transport.
    ///
    /// The transport owns TLS configuration and connection pooling. It is
    /// stored directly and cloned when the ACME client is cloned.
    ///
    /// # Errors
    ///
    /// Returns an error if a timeout is zero, the directory URL or response is
    /// invalid, or the request fails. The same origin checks, timeout and 1 MiB
    /// response limit apply as with the built-in transport.
    ///
    /// # Panics
    ///
    /// May panic when polled outside a Tokio runtime with time enabled. The
    /// transport may require additional runtime features.
    pub async fn build_with_transport<T: HttpTransport>(
        self,
        transport: T,
    ) -> Result<AcmeClient<T>, Error> {
        self.build_inner(|_| Ok(transport)).await
    }

    async fn build_inner<T: HttpTransport>(
        self,
        make_transport: impl FnOnce(&ClientOptions) -> Result<T, Error>,
    ) -> Result<AcmeClient<T>, Error> {
        let Self {
            directory_url,
            options,
        } = self;
        if options.request_timeout.is_zero() || options.issuance_timeout.is_zero() {
            return Err(invalid_data("ACME timeouts must be positive"));
        }
        let directory_origin = Origin::parse(&directory_url)?;
        let origin = (!options.allow_cross_origin_urls).then_some(directory_origin);
        let transport = make_transport(&options)?;
        let directory: Directory = request(
            &transport,
            &options,
            Method::GET,
            &directory_url,
            Bytes::new(),
        )
        .await?
        .checked()?
        .json()?;
        for url in [
            &directory.new_nonce,
            &directory.new_account,
            &directory.new_order,
        ] {
            check_origin(origin.as_ref(), url)?;
        }
        Ok(AcmeClient {
            transport,
            directory_url,
            origin,
            directory,
            options,
            nonce: Arc::default(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

impl Origin {
    fn parse(url: &str) -> Result<Self, Error> {
        let uri: Uri = url.parse()?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| invalid_data("ACME URL must be absolute"))?
            .to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => return Err(invalid_data("ACME URL must use http or https")),
        };
        let authority = uri
            .authority()
            .ok_or_else(|| invalid_data("ACME URL must have a host"))?;
        if authority.as_str().contains('@') {
            return Err(invalid_data("ACME URL must not contain userinfo"));
        }
        let raw_host = authority.host();
        if raw_host.is_empty() {
            return Err(invalid_data("ACME URL must have a host"));
        }
        let port = match authority
            .as_str()
            .strip_prefix(raw_host)
            .ok_or_else(|| invalid_data("ACME URL has an invalid authority"))?
        {
            "" => default_port,
            rest => rest
                .strip_prefix(':')
                .filter(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|port| port.parse::<u16>().ok())
                .ok_or_else(|| invalid_data("ACME URL has an invalid port"))?,
        };
        let host = raw_host.to_ascii_lowercase();
        Ok(Self { scheme, host, port })
    }
}

/// Validates an ACME URL and keeps signed account requests on the CA that
/// served the directory unless cross-origin URLs are explicitly allowed.
fn check_origin(origin: Option<&Origin>, url: &str) -> Result<(), Error> {
    let parsed = Origin::parse(url)?;
    if let Some(origin) = origin
        && parsed != *origin
    {
        return Err(invalid_data(format!(
            "ACME URL {url} is on a different origin than the directory"
        )));
    }
    Ok(())
}

/// An ACME directory and a reusable HTTP transport.
///
/// With `default-transport` enabled, `AcmeClient` without a type argument uses
/// the built-in Hyper client. Otherwise, supply a transport with
/// [`AcmeClientBuilder::build_with_transport`].
#[derive(Clone)]
pub struct AcmeClient<T = DefaultTransport> {
    transport: T,
    directory_url: String,
    origin: Option<Origin>,
    directory: Directory,
    options: ClientOptions,
    nonce: Arc<Mutex<Option<String>>>,
}

impl<T> fmt::Debug for AcmeClient<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AcmeClient")
            .field("directory_url", &self.directory_url)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

struct AcmeResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl AcmeResponse {
    fn json<T: FromJson>(&self) -> Result<T, Error> {
        let mut bytes = self.body.to_vec();
        let value = parse_json_value(&mut bytes)?;
        T::from_json(&value)
    }

    fn checked(self) -> Result<Self, Error> {
        if self.status.is_success() {
            return Ok(self);
        }
        let mut bytes = self.body.to_vec();
        let problem = parse_json_value(&mut bytes).ok();
        Err(AcmeProblem {
            status: self.status.as_u16(),
            problem_type: problem
                .as_ref()
                .and_then(|value| value.get("type"))
                .and_then(ValueAsScalar::as_str)
                .map(str::to_owned),
            detail: problem
                .as_ref()
                .and_then(|value| value.get("detail"))
                .and_then(ValueAsScalar::as_str)
                .map(str::to_owned),
            body: String::from_utf8_lossy(&self.body).into_owned(),
        }
        .into())
    }

    fn location(&self) -> Result<String, Error> {
        Ok(self
            .headers
            .get(header::LOCATION)
            .ok_or_else(|| invalid_data("ACME response has no Location header"))?
            .to_str()?
            .to_owned())
    }
}

trait FromJson: Sized {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error>;
}

fn require_object<'a>(
    value: &'a BorrowedValue<'_>,
    context: &str,
) -> Result<&'a BorrowedValue<'a>, Error> {
    if value.is_object() {
        Ok(value)
    } else {
        Err(invalid_data(format!(
            "ACME {context} must be a JSON object"
        )))
    }
}

fn require_str(object: &BorrowedValue<'_>, field: &str) -> Result<String, Error> {
    object
        .get(field)
        .and_then(ValueAsScalar::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid_data(format!("ACME JSON missing string field '{field}'")))
}

fn optional_str(object: &BorrowedValue<'_>, field: &str) -> Result<Option<String>, Error> {
    match object.get(field) {
        None | Some(BorrowedValue::Static(StaticNode::Null)) => Ok(None),
        Some(BorrowedValue::String(text)) => Ok(Some(text.as_ref().to_owned())),
        Some(_) => Err(invalid_data(format!(
            "ACME JSON field '{field}' must be a string"
        ))),
    }
}

fn optional_bool(object: &BorrowedValue<'_>, field: &str) -> Result<bool, Error> {
    match object.get(field) {
        None | Some(BorrowedValue::Static(StaticNode::Null)) => Ok(false),
        Some(BorrowedValue::Static(StaticNode::Bool(flag))) => Ok(*flag),
        Some(_) => Err(invalid_data(format!(
            "ACME JSON field '{field}' must be a boolean"
        ))),
    }
}

fn optional_string_vec(object: &BorrowedValue<'_>, field: &str) -> Result<Vec<String>, Error> {
    match object.get(field) {
        None | Some(BorrowedValue::Static(StaticNode::Null)) => Ok(Vec::new()),
        Some(BorrowedValue::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_owned).ok_or_else(|| {
                    invalid_data(format!("ACME JSON field '{field}' must contain strings"))
                })
            })
            .collect(),
        Some(_) => Err(invalid_data(format!(
            "ACME JSON field '{field}' must be an array"
        ))),
    }
}

fn optional_problem(object: &BorrowedValue<'_>, field: &str) -> Result<Option<Problem>, Error> {
    match object.get(field) {
        None | Some(BorrowedValue::Static(StaticNode::Null)) => Ok(None),
        Some(value) => Problem::from_json(value).map(Some),
    }
}

#[derive(Clone)]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
    meta: DirectoryMeta,
}

impl FromJson for Directory {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error> {
        let object = require_object(value, "directory")?;
        let meta = match object.get("meta") {
            None | Some(BorrowedValue::Static(StaticNode::Null)) => DirectoryMeta::default(),
            Some(meta) => DirectoryMeta::from_json(meta)?,
        };
        Ok(Self {
            new_nonce: require_str(object, "newNonce")?,
            new_account: require_str(object, "newAccount")?,
            new_order: require_str(object, "newOrder")?,
            meta,
        })
    }
}

#[derive(Clone, Default)]
struct DirectoryMeta {
    terms_of_service: Option<String>,
    external_account_required: bool,
}

impl FromJson for DirectoryMeta {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error> {
        let object = require_object(value, "directory meta")?;
        Ok(Self {
            terms_of_service: optional_str(object, "termsOfService")?,
            external_account_required: optional_bool(object, "externalAccountRequired")?,
        })
    }
}

struct Order {
    status: String,
    identifiers: Vec<Identifier>,
    authorizations: Vec<String>,
    finalize: Option<String>,
    certificate: Option<String>,
    error: Option<Problem>,
}

impl Order {
    fn validate_identifiers(&self, requested: &HashSet<String>) -> Result<(), Error> {
        let names: Option<HashSet<_>> = self
            .identifiers
            .iter()
            .map(|identifier| {
                (identifier.kind == "dns").then(|| identifier.value.to_ascii_lowercase())
            })
            .collect();
        if names.as_ref() != Some(requested) {
            return Err(invalid_data(
                "ACME order identifiers do not match the requested DNS names",
            ));
        }
        Ok(())
    }
}

impl FromJson for Order {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error> {
        let object = require_object(value, "order")?;
        let identifiers = match object.get("identifiers") {
            None => Vec::new(),
            Some(BorrowedValue::Array(items)) => items
                .iter()
                .map(Identifier::from_json)
                .collect::<Result<_, _>>()?,
            Some(_) => {
                return Err(invalid_data(
                    "ACME order field 'identifiers' must be an array",
                ));
            }
        };
        Ok(Self {
            status: require_str(object, "status")?,
            identifiers,
            authorizations: optional_string_vec(object, "authorizations")?,
            finalize: optional_str(object, "finalize")?,
            certificate: optional_str(object, "certificate")?,
            error: optional_problem(object, "error")?,
        })
    }
}

struct Identifier {
    kind: String,
    value: String,
}

impl FromJson for Identifier {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error> {
        let object = require_object(value, "identifier")?;
        Ok(Self {
            kind: require_str(object, "type")?,
            value: require_str(object, "value")?,
        })
    }
}

struct Authorization {
    status: String,
    identifier: Identifier,
    wildcard: bool,
    challenges: Vec<Challenge>,
}

impl FromJson for Authorization {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error> {
        let object = require_object(value, "authorization")?;
        let identifier = object
            .get("identifier")
            .ok_or_else(|| invalid_data("ACME authorization missing 'identifier'"))
            .and_then(Identifier::from_json)?;
        let challenges = match object.get("challenges") {
            None | Some(BorrowedValue::Static(StaticNode::Null)) => Vec::new(),
            Some(BorrowedValue::Array(items)) => items
                .iter()
                .map(Challenge::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => {
                return Err(invalid_data(
                    "ACME JSON field 'challenges' must be an array",
                ));
            }
        };
        Ok(Self {
            status: require_str(object, "status")?,
            identifier,
            wildcard: optional_bool(object, "wildcard")?,
            challenges,
        })
    }
}

struct Challenge {
    kind: String,
    url: String,
    status: Option<String>,
    token: Option<String>,
    error: Option<Problem>,
}

impl FromJson for Challenge {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error> {
        let object = require_object(value, "challenge")?;
        Ok(Self {
            kind: require_str(object, "type")?,
            url: require_str(object, "url")?,
            status: optional_str(object, "status")?,
            token: optional_str(object, "token")?,
            error: optional_problem(object, "error")?,
        })
    }
}

struct Problem {
    kind: Option<String>,
    detail: Option<String>,
}

impl FromJson for Problem {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error> {
        let object = require_object(value, "problem")?;
        Ok(Self {
            kind: optional_str(object, "type")?,
            detail: optional_str(object, "detail")?,
        })
    }
}

struct AccountResource {
    status: String,
}

impl FromJson for AccountResource {
    fn from_json(value: &BorrowedValue<'_>) -> Result<Self, Error> {
        let object = require_object(value, "account")?;
        Ok(Self {
            status: require_str(object, "status")?,
        })
    }
}

impl AcmeClient<DefaultTransport> {
    /// Fetch an ACME directory using secure default transport settings.
    ///
    /// Use [`Self::builder`] to change timeouts or polling. See the
    /// [issuance example](crate#issue-or-renew).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`AcmeClientBuilder::build`].
    ///
    /// # Panics
    ///
    /// May panic when polled outside a Tokio runtime with I/O and time enabled.
    #[cfg(feature = "default-transport")]
    pub async fn new(directory_url: impl Into<String>) -> Result<Self, Error> {
        Self::builder(directory_url).build().await
    }

    /// Configure a client for the given ACME directory URL.
    pub fn builder(directory_url: impl Into<String>) -> AcmeClientBuilder {
        AcmeClientBuilder {
            directory_url: directory_url.into(),
            options: ClientOptions {
                #[cfg(feature = "default-transport")]
                accept_invalid_certs: false,
                allow_cross_origin_urls: false,
                certificate_key_algorithm: KeyAlgorithm::EcdsaP384,
                request_timeout: Duration::from_secs(30),
                issuance_timeout: Duration::from_secs(10 * 60),
                poll_interval: Duration::from_secs(2),
            },
        }
    }
}

impl<T: HttpTransport> AcmeClient<T> {
    /// The CA's terms URL, when advertised by the directory.
    #[must_use]
    pub fn terms_of_service_url(&self) -> Option<&str> {
        self.directory.meta.terms_of_service.as_deref()
    }

    /// Whether the CA advertises `externalAccountRequired: true` in its
    /// directory metadata. When true, supply credentials via
    /// [`AccountOptions::external_account_binding`] when registering a new
    /// account.
    #[must_use]
    pub fn external_account_required(&self) -> bool {
        self.directory.meta.external_account_required
    }

    /// Register an account, or recover an existing account using the same key.
    /// Persist the key before calling, then persist [`Account::credentials`].
    /// See the [registration example](crate#register-and-persist-an-account).
    ///
    /// # Errors
    ///
    /// Returns an error if signing, serialization, or transport fails, the CA
    /// rejects registration, the account is not `valid`, or the response has no
    /// usable account Location.
    /// Retry with the previously persisted key after an ambiguous failure.
    ///
    /// # Panics
    ///
    /// May panic when polled outside a Tokio runtime with I/O and time enabled.
    pub async fn create_account(
        &self,
        key: AccountKey,
        options: AccountOptions,
    ) -> Result<Account, Error> {
        let eab_jws = options
            .external_account_binding
            .as_ref()
            .map(|eab| {
                signed_external_account_binding(&key.inner, eab, &self.directory.new_account)
            })
            .transpose()?;
        let response = self
            .signed_post(
                &key.inner,
                None,
                &self.directory.new_account,
                &options.to_json_bytes(eab_jws),
            )
            .await?;
        let url = response.location()?;
        check_origin(self.origin.as_ref(), &url)?;
        let resource: AccountResource = response.json()?;
        if resource.status != "valid" {
            return Err(invalid_data(format!("ACME account is {}", resource.status)));
        }
        Ok(Account {
            key,
            url,
            directory_url: self.directory_url.clone(),
        })
    }

    /// Restore persisted credentials without making a network request.
    /// The credentials must belong to this exact directory URL.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory URL differs, the account URL is
    /// invalid or on a different origin (unless
    /// [`AcmeClientBuilder::allow_cross_origin_urls`] is set), or the private
    /// key cannot be decoded. The account's existence is checked by the CA on
    /// later requests.
    pub fn restore_account(&self, credentials: AccountCredentials) -> Result<Account, Error> {
        if credentials.directory_url != self.directory_url {
            return Err(invalid_data(
                "ACME account belongs to a different directory",
            ));
        }
        check_origin(self.origin.as_ref(), &credentials.account_url)?;
        Ok(Account {
            key: AccountKey::from_pkcs8_pem(&credentials.private_key_pem)?,
            url: credentials.account_url,
            directory_url: credentials.directory_url,
        })
    }

    /// Issue a certificate for one or more DNS names using a supported
    /// challenge method.
    ///
    /// Pass any iterable of DNS names, such as `["example.com"]` or
    /// `["example.com", "*.example.com"]`. Names are normalized to ASCII
    /// lowercase and deduplicated while preserving order.
    ///
    /// Supports HTTP-01 and DNS-01. The handler advertises supported methods
    /// through [`ChallengeHandler::supports`]; wrap [`crate::Http01Handler`] or
    /// [`crate::Dns01Handler`] implementations in [`crate::Http01`] or
    /// [`crate::Dns01`], or implement [`ChallengeHandler`] directly.
    ///
    /// Wildcard DNS names (such as `*.example.com`) require a handler that
    /// supports [`ChallengeType::Dns01`]. IP addresses are not supported.
    ///
    /// The returned leaf is checked for every requested DNS name, its public
    /// key, and expiry, and each certificate in the chain must be signed by the
    /// next one. `notBefore` is not checked, so modest clock skew does not
    /// discard a fresh certificate. A fresh certificate key is generated for
    /// every order. Account keys are never reused as certificate keys.
    ///
    /// Polling continues until the issuance timeout, using the larger of the
    /// configured poll interval and the CA's `Retry-After` header (delay-seconds
    /// or HTTP-date), capped at the issuance timeout. If issuance fails after
    /// the order is finalized, the CA may have issued a certificate whose
    /// private key is discarded; size the issuance timeout generously.
    ///
    /// Cleanup is attempted for every presented challenge, including after
    /// timeout or a partially failed `present`. An issuance error takes
    /// precedence over a cleanup error; otherwise a cleanup error is returned.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty domain list, invalid or IP address names,
    /// wildcard names without DNS-01 support, accounts from another directory,
    /// unsupported challenges, failed authorization or finalization, CA URLs on
    /// a different origin than the directory, invalid certificates,
    /// cryptographic or HTTP failures, and timeouts. Handler publication and
    /// cleanup errors are also returned.
    ///
    /// # Panics
    ///
    /// May panic when polled outside a Tokio runtime with I/O and time enabled.
    /// Panics in caller-provided handlers are not caught and can prevent cleanup.
    pub async fn issue_certificate<I, S>(
        &self,
        account: &Account,
        domains: I,
        handler: &(impl ChallengeHandler + ?Sized),
    ) -> Result<IssuedCertificate, Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        if account.directory_url != self.directory_url {
            return Err(invalid_data(
                "ACME account belongs to a different directory",
            ));
        }
        let domains = parse_requested_domains(domains)?;
        let mut presented = Vec::new();
        let expires_at = SystemTime::now()
            .checked_add(self.options.issuance_timeout)
            .ok_or_else(|| invalid_data("ACME issuance timeout is too large"))?;
        let result = tokio::time::timeout(
            self.options.issuance_timeout,
            self.issue_inner(account, &domains, handler, expires_at, &mut presented),
        )
        .await
        .map_err(|_| invalid_data("ACME certificate issuance timed out"))
        .and_then(|result| result);
        let mut cleanup_error = None;
        for challenge in &presented {
            let cleanup =
                tokio::time::timeout(self.options.request_timeout, handler.cleanup(challenge))
                    .await
                    .map_err(|_| invalid_data("ACME challenge cleanup timed out"))
                    .and_then(|result| result);
            if let Err(error) = cleanup {
                cleanup_error.get_or_insert(error);
            }
        }
        let certificate = result?;
        if let Some(error) = cleanup_error {
            return Err(error);
        }
        Ok(certificate)
    }

    async fn issue_inner(
        &self,
        account: &Account,
        domains: &[DnsName],
        handler: &(impl ChallengeHandler + ?Sized),
        expires_at: SystemTime,
        presented: &mut Vec<PresentedChallenge>,
    ) -> Result<IssuedCertificate, Error> {
        let identifiers: Vec<OwnedValue> = domains
            .iter()
            .map(|domain| json!({ "type": "dns", "value": domain.as_str() }))
            .collect();
        let response = self
            .account_post(
                account,
                &self.directory.new_order,
                json!({ "identifiers": identifiers }).encode().as_bytes(),
            )
            .await?;
        let order_url = response.location()?;
        check_origin(self.origin.as_ref(), &order_url)?;
        let order: Order = response.json()?;
        if !matches!(order.status.as_str(), "pending" | "ready") {
            return Err(order_error(&order));
        }
        let requested: HashSet<_> = domains
            .iter()
            .map(|domain| domain.as_str().to_owned())
            .collect();
        order.validate_identifiers(&requested)?;
        if let Some(finalize_url) = &order.finalize {
            check_origin(self.origin.as_ref(), finalize_url)?;
        }
        for authorization_url in &order.authorizations {
            check_origin(self.origin.as_ref(), authorization_url)?;
        }
        for authorization_url in &order.authorizations {
            self.complete_authorization(
                account,
                &requested,
                authorization_url,
                handler,
                expires_at,
                presented,
            )
            .await?;
        }
        let ready = if order.status == "ready" {
            order
        } else {
            self.wait_for_order(account, &order_url, "ready", &requested)
                .await?
        };
        let finalize_url = ready
            .finalize
            .as_deref()
            .ok_or_else(|| invalid_data("ACME order has no finalize URL"))?;
        let certificate_key = self.options.certificate_key_algorithm.generate()?;
        let mut csr_builder = CertificateSigningRequest::builder();
        for domain in domains {
            csr_builder = csr_builder.dns_name(domain.clone());
        }
        let csr = csr_builder.build(&certificate_key)?;
        let response = self
            .account_post(
                account,
                finalize_url,
                json!({
                    "csr": URL_SAFE_NO_PAD.encode_to_string(csr.as_der())
                })
                .encode()
                .as_bytes(),
            )
            .await?;
        let finalized: Order = response.json()?;
        if matches!(finalized.status.as_str(), "valid" | "ready" | "processing") {
            finalized.validate_identifiers(&requested)?;
        }
        let order = match finalized.status.as_str() {
            "valid" => finalized,
            "ready" | "processing" => {
                tokio::time::sleep(self.poll_delay(&response)).await;
                self.wait_for_order(account, &order_url, "valid", &requested)
                    .await?
            }
            _ => return Err(order_error(&finalized)),
        };
        let certificate_url = order
            .certificate
            .ok_or_else(|| invalid_data("valid ACME order has no certificate URL"))?;
        let response = self.account_post(account, &certificate_url, b"").await?;
        let certificate_pem = String::from_utf8(response.body.to_vec())?;
        validate_certificate_chain(certificate_pem, domains, &certificate_key)
    }

    async fn complete_authorization(
        &self,
        account: &Account,
        requested: &HashSet<String>,
        authorization_url: &str,
        handler: &(impl ChallengeHandler + ?Sized),
        expires_at: SystemTime,
        presented: &mut Vec<PresentedChallenge>,
    ) -> Result<(), Error> {
        let authorization: Authorization = self
            .account_post(account, authorization_url, b"")
            .await?
            .json()?;
        // Some CAs (including AWS ACM ACME) return a literal `*.` prefix in
        // `identifier.value` and omit `"wildcard": true` on wildcard
        // authorizations instead of the RFC 8555 Section 7.1.4 form.
        let mut name = authorization.identifier.value.to_ascii_lowercase();
        if authorization.wildcard && !name.starts_with("*.") {
            name.insert_str(0, "*.");
        }
        if authorization.identifier.kind != "dns" || !requested.contains(&name) {
            return Err(invalid_data(
                "ACME authorization does not match the requested DNS names",
            ));
        }
        let wildcard_base = name.strip_prefix("*.");
        let is_wildcard = wildcard_base.is_some();
        let base_domain = wildcard_base.unwrap_or(&name).to_owned();
        match authorization.status.as_str() {
            "valid" => return Ok(()),
            "pending" => {}
            _ => return Err(authorization_error(&authorization, None)),
        }
        let (challenge, challenge_type) = authorization
            .challenges
            .into_iter()
            .find_map(|challenge| {
                if challenge.status.as_deref() == Some("invalid") {
                    return None;
                }
                let challenge_type = ChallengeType::from_acme(&challenge.kind)?;
                if is_wildcard && challenge_type != ChallengeType::Dns01 {
                    return None;
                }
                handler
                    .supports(challenge_type)
                    .then_some((challenge, challenge_type))
            })
            .ok_or_else(|| invalid_data("ACME authorization has no supported challenge"))?;
        check_origin(self.origin.as_ref(), &challenge.url)?;
        let token = challenge
            .token
            .ok_or_else(|| invalid_data("ACME challenge has no token"))?;
        if !valid_token(&token) {
            return Err(invalid_data(
                "ACME challenge token contains invalid characters",
            ));
        }
        let thumbprint = account.key.inner.to_jose_jwk()?.thumbprint()?;
        let key_authorization = format!("{token}.{thumbprint}");
        let publication = match challenge_type {
            ChallengeType::Http01 => PresentedChallenge::Http01(Http01Challenge {
                domain: base_domain,
                key_authorization,
                token,
                expires_at,
            }),
            ChallengeType::Dns01 => PresentedChallenge::Dns01(Dns01Challenge {
                domain: base_domain,
                wildcard: is_wildcard,
                token,
                txt_value: URL_SAFE_NO_PAD
                    .encode_to_string(Sha256::digest(key_authorization.as_bytes())),
                expires_at,
            }),
        };
        presented.push(publication.clone());
        handler.present(&publication).await?;
        let response = self.account_post(account, &challenge.url, b"{}").await?;
        let mut delay = self.poll_delay(&response);
        loop {
            tokio::time::sleep(delay).await;
            let response = self.account_post(account, authorization_url, b"").await?;
            delay = self.poll_delay(&response);
            let authorization: Authorization = response.json()?;
            match authorization.status.as_str() {
                "valid" => return Ok(()),
                "pending" => {}
                _ => return Err(authorization_error(&authorization, Some(&challenge.url))),
            }
        }
    }

    async fn wait_for_order(
        &self,
        account: &Account,
        order_url: &str,
        desired_status: &str,
        requested: &HashSet<String>,
    ) -> Result<Order, Error> {
        loop {
            let response = self.account_post(account, order_url, b"").await?;
            let order: Order = response.json()?;
            if order.status == desired_status {
                order.validate_identifiers(requested)?;
                return Ok(order);
            }
            let waiting = match desired_status {
                "ready" => order.status == "pending",
                "valid" => matches!(order.status.as_str(), "ready" | "processing"),
                _ => false,
            };
            if !waiting {
                return Err(order_error(&order));
            }
            order.validate_identifiers(requested)?;
            tokio::time::sleep(self.poll_delay(&response)).await;
        }
    }

    fn poll_delay(&self, response: &AcmeResponse) -> Duration {
        let retry_after = response
            .headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| parse_retry_after(value, SystemTime::now()))
            .unwrap_or_default();
        retry_after
            .max(self.options.poll_interval)
            .min(self.options.issuance_timeout)
    }

    async fn account_post(
        &self,
        account: &Account,
        url: &str,
        payload: &[u8],
    ) -> Result<AcmeResponse, Error> {
        self.signed_post(&account.key.inner, Some(&account.url), url, payload)
            .await
    }

    async fn signed_post(
        &self,
        key: &PrivateKey,
        account_url: Option<&str>,
        url: &str,
        payload: &[u8],
    ) -> Result<AcmeResponse, Error> {
        check_origin(self.origin.as_ref(), url)?;
        let mut retry_nonce = None;
        for attempt in 0..3 {
            let cached = if attempt == 0 {
                self.nonce
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
            } else {
                retry_nonce.take()
            };
            let nonce = if let Some(nonce) = cached {
                nonce
            } else {
                let response = request(
                    &self.transport,
                    &self.options,
                    Method::HEAD,
                    &self.directory.new_nonce,
                    Bytes::new(),
                )
                .await?
                .checked()?;
                extract_nonce(&response.headers)
                    .ok_or_else(|| invalid_data("ACME nonce response has no Replay-Nonce header"))?
            };
            let body = signed_request(key, account_url, &nonce, url, payload)?;
            let response = request(
                &self.transport,
                &self.options,
                Method::POST,
                url,
                body.into(),
            )
            .await?;
            let response_nonce = extract_nonce(&response.headers);
            if response.status.is_success() {
                if let Some(nonce) = response_nonce {
                    *self.nonce.lock().unwrap_or_else(PoisonError::into_inner) = Some(nonce);
                }
                return Ok(response);
            }
            let mut body_bytes = response.body.to_vec();
            let is_bad_nonce = parse_json_value(&mut body_bytes).is_ok_and(|problem| {
                problem.get("type").and_then(ValueAsScalar::as_str)
                    == Some("urn:ietf:params:acme:error:badNonce")
            });
            if is_bad_nonce && attempt < 2 {
                retry_nonce = response_nonce;
                continue;
            }
            if let Some(nonce) = response_nonce {
                *self.nonce.lock().unwrap_or_else(PoisonError::into_inner) = Some(nonce);
            }
            return response.checked();
        }
        unreachable!("ACME nonce retries either return or fail")
    }
}

fn parse_requested_domains<I, S>(domains: I) -> Result<Vec<DnsName>, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = Vec::new();
    let mut seen = HashSet::new();
    for domain in domains {
        let domain = domain.as_ref();
        if domain.parse::<IpAddr>().is_ok() {
            return Err(invalid_data("IP address identifiers are not supported"));
        }
        let normalized = domain.to_ascii_lowercase();
        let base_domain = match normalized.strip_prefix("*.") {
            Some(base) if !base.is_empty() => base,
            Some(_) => return Err(invalid_data("wildcard DNS name must have a base domain")),
            None => &normalized,
        };
        if base_domain.parse::<IpAddr>().is_ok() {
            return Err(invalid_data("IP address identifiers are not supported"));
        }
        if base_domain.split('.').any(|label| label == "*") {
            return Err(invalid_data(
                "wildcard DNS names must have a single leading '*' label",
            ));
        }
        let dns_name = DnsName::new(normalized)?;
        if seen.insert(dns_name.as_str().to_owned()) {
            parsed.push(dns_name);
        }
    }
    if parsed.is_empty() {
        return Err(invalid_data("at least one DNS name is required"));
    }
    Ok(parsed)
}

fn validate_certificate_chain(
    certificate_pem: String,
    domains: &[DnsName],
    certificate_key: &PrivateKey,
) -> Result<IssuedCertificate, Error> {
    let chain = Certificate::from_pem_chain(&certificate_pem)?;
    let leaf = chain
        .first()
        .ok_or_else(|| invalid_data("ACME server returned an empty certificate chain"))?;
    let cert_sans = leaf.subject_alt_names()?;
    for domain in domains {
        if !cert_sans.iter().any(|name| {
            matches!(name, SubjectAltName::Dns(name) if name.as_str().eq_ignore_ascii_case(domain.as_str()))
        }) {
            return Err(invalid_data(
                "issued certificate does not contain all requested DNS names",
            ));
        }
    }
    if leaf.public_key()? != certificate_key.public_key()? {
        return Err(invalid_data(
            "issued certificate does not match the private key",
        ));
    }
    for pair in chain.windows(2) {
        if pair[0].issuer()? != pair[1].subject()?
            || pair[0].verify_signature(&pair[1].public_key()?).is_err()
        {
            return Err(invalid_data(
                "ACME certificate chain is not correctly ordered or signed",
            ));
        }
    }
    let validity = leaf.validity()?;
    if validity.not_after() <= SystemTime::now() {
        return Err(invalid_data("issued certificate has expired"));
    }
    Ok(IssuedCertificate {
        certificate_pem,
        private_key_pem: certificate_key.to_pkcs8_pem()?,
        not_after: validity.not_after(),
    })
}

fn format_problem(problem: &Problem) -> Option<String> {
    match (&problem.kind, &problem.detail) {
        (Some(kind), Some(detail)) => Some(format!(": {kind}: {detail}")),
        (Some(text), None) | (None, Some(text)) => Some(format!(": {text}")),
        (None, None) => None,
    }
}

fn order_error(order: &Order) -> Error {
    let reason = order
        .error
        .as_ref()
        .and_then(format_problem)
        .unwrap_or_default();
    invalid_data(format!("ACME order is {}{reason}", order.status))
}

fn authorization_error(authorization: &Authorization, selected_url: Option<&str>) -> Error {
    let selected = selected_url.and_then(|url| {
        authorization
            .challenges
            .iter()
            .find(|challenge| challenge.url == url)
            .and_then(|challenge| challenge.error.as_ref())
    });
    let reason = selected
        .or_else(|| {
            authorization
                .challenges
                .iter()
                .find_map(|challenge| challenge.error.as_ref())
        })
        .and_then(format_problem)
        .unwrap_or_default();
    invalid_data(format!(
        "ACME authorization is {}{reason}",
        authorization.status
    ))
}

fn extract_nonce(headers: &HeaderMap) -> Option<String> {
    headers
        .get("replay-nonce")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|nonce| !nonce.is_empty())
        .map(str::to_owned)
}

fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let target = parse_http_date(value)?;
    Some(target.duration_since(now).unwrap_or(Duration::ZERO))
}

fn parse_http_date(value: &str) -> Option<SystemTime> {
    let parts: Vec<&str> = value.split_ascii_whitespace().collect();
    let (year, month, day, time) = match parts.as_slice() {
        // IMF-fixdate: Sun, 06 Nov 1994 08:49:37 GMT
        [day_name, day, month, year, time, "GMT"] if day_name.ends_with(',') => {
            let year: i64 = year.parse().ok()?;
            let month = parse_month(month)?;
            let day: u8 = day.parse().ok()?;
            (year, month, day, *time)
        }
        // RFC 850: Sunday, 06-Nov-94 08:49:37 GMT
        [day_name, date, time, "GMT"] if day_name.ends_with(',') => {
            let mut date_parts = date.split('-');
            let day: u8 = date_parts.next()?.parse().ok()?;
            let month = parse_month(date_parts.next()?)?;
            let year_str = date_parts.next()?;
            if date_parts.next().is_some() || year_str.len() != 2 {
                return None;
            }
            let short_year: i64 = year_str.parse().ok()?;
            let year = if short_year < 70 {
                2000 + short_year
            } else {
                1900 + short_year
            };
            (year, month, day, *time)
        }
        // asctime: Sun Nov  6 08:49:37 1994
        [_, month, day, time, year] => {
            let year: i64 = year.parse().ok()?;
            let month = parse_month(month)?;
            let day: u8 = day.parse().ok()?;
            (year, month, day, *time)
        }
        _ => return None,
    };
    if !(1970..=9999).contains(&year) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let (hour, minute, second) = parse_hms(time)?;
    let days = u64::try_from(days_from_civil(year, month, day)).ok()?;
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second))?;
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
}

fn parse_month(month: &str) -> Option<u8> {
    match month {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_hms(value: &str) -> Option<(u8, u8, u8)> {
    let mut parts = value.split(':');
    let hour: u8 = parts.next()?.parse().ok()?;
    let minute: u8 = parts.next()?.parse().ok()?;
    let second: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some((hour, minute, second))
}

fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let month = i64::from(month);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

async fn request(
    transport: &impl HttpTransport,
    options: &ClientOptions,
    method: Method,
    url: &str,
    body: Bytes,
) -> Result<AcmeResponse, Error> {
    let is_post = method == Method::POST;
    let mut request = Request::builder().method(method).uri(url).header(
        header::USER_AGENT,
        concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION")),
    );
    if is_post {
        request = request.header(header::CONTENT_TYPE, "application/jose+json");
    }
    let request = request.body(body)?;
    tokio::time::timeout(options.request_timeout, async move {
        let response = transport.send(request).await?;
        let (parts, body) = response.into_parts();
        let body = read_body(body, 1024 * 1024).await?;
        Ok::<AcmeResponse, Error>(AcmeResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    })
    .await
    .map_err(|_| invalid_data("ACME HTTP request timed out"))?
}

async fn read_body(mut body: HttpResponseBody, limit: usize) -> Result<Bytes, Error> {
    let mut buffer = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Some(data) = frame.data_ref() {
            if data.len() > limit.saturating_sub(buffer.len()) {
                return Err(invalid_data("ACME HTTP response exceeded 1 MiB limit"));
            }
            buffer.extend_from_slice(data);
        }
    }
    Ok(buffer.freeze())
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn invalid_data(message: impl Into<String>) -> Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into()).into()
}

fn signed_request(
    key: &PrivateKey,
    account_url: Option<&str>,
    nonce: &str,
    url: &str,
    payload: &[u8],
) -> Result<String, Error> {
    let algorithm = match key.algorithm() {
        SignatureAlgorithm::EcdsaP256Sha256 => AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256,
        SignatureAlgorithm::EcdsaP384Sha384 => AlgorithmIdentifier::EcdsaUsingP384CurveAndSha384,
        _ => {
            return Err(invalid_data(
                "ACME account keys must use ECDSA P-256 or P-384",
            ));
        }
    };
    let jwk = key.to_jose_jwk()?;
    let mut jws = JsonWebSignature::new();
    jws.set_algorithm(algorithm);
    jws.set_header_name("nonce", nonce);
    jws.set_header_name("url", url);
    match account_url {
        Some(account_url) => jws.set_key_id_header_value(account_url),
        None => jws.set_jwk_header(&jwk),
    }
    jws.set_payload(payload);
    Ok(jws.flattened_json_serialization(&jwk)?)
}

fn signed_external_account_binding(
    account_key: &PrivateKey,
    binding: &ExternalAccountBinding,
    new_account_url: &str,
) -> Result<OwnedValue, Error> {
    let public_jwk = account_key
        .to_jose_jwk()?
        .to_json(OutputControlLevel::PublicOnly);
    let hmac_jwk = JsonWebKey::from(OctetSequenceJsonWebKey::from_bytes(&binding.hmac_key));
    let mut jws = JsonWebSignature::new();
    jws.set_algorithm(binding.algorithm.to_jose());
    jws.set_key_id_header_value(&binding.kid);
    jws.set_header_name("url", new_account_url);
    jws.set_payload(public_jwk.as_bytes());
    let mut serialized = jws.flattened_json_serialization(&hmac_jwk)?.into_bytes();
    Ok(simd_json::to_owned_value(&mut serialized)?)
}

#[cfg(test)]
mod tests {
    use base64_simd::URL_SAFE_NO_PAD;
    use http::Response;
    use http_body_util::Full;
    use simd_json::OwnedValue as Value;

    use super::*;

    fn parse_json(bytes: &[u8]) -> Value {
        let mut buf = bytes.to_vec();
        simd_json::to_owned_value(&mut buf).unwrap()
    }

    #[test]
    fn directory_json_keeps_last_duplicate_key() {
        let response = AcmeResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from_static(
                br#"{
                    "newNonce": null,
                    "newNonce": "https://ca.example/nonce",
                    "newAccount": "https://ca.example/account",
                    "newOrder": "https://ca.example/order"
                }"#,
            ),
        };

        assert!(response.json::<Directory>().is_ok());
    }

    #[derive(Clone)]
    struct DirectoryTransport(Bytes);

    impl HttpTransport for DirectoryTransport {
        fn send(
            &self,
            request: Request<Bytes>,
        ) -> impl Future<Output = Result<Response<HttpResponseBody>, Error>> + Send {
            assert_eq!(request.method(), Method::GET);
            assert_eq!(request.uri(), "https://ca.example/directory");
            assert!(request.body().is_empty());
            let body = Full::new(self.0.clone())
                .map_err(Error::from)
                .boxed_unsync();
            std::future::ready(Ok(Response::new(body)))
        }
    }

    #[tokio::test]
    async fn custom_transport_preserves_response_limit() {
        let builder = AcmeClient::builder("https://ca.example/directory");
        let directory = Bytes::from_static(
            br#"{"newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account","newOrder":"https://ca.example/order"}"#,
        );
        builder
            .clone()
            .build_with_transport(DirectoryTransport(directory))
            .await
            .unwrap();

        let error = builder
            .build_with_transport(DirectoryTransport(Bytes::from(vec![b' '; 1024 * 1024 + 1])))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("1 MiB limit"), "{error}");
    }

    fn decode_part(request: &Value, name: &str) -> Value {
        let encoded = request[name].as_str().unwrap();
        let decoded = URL_SAFE_NO_PAD.decode_to_vec(encoded.as_bytes()).unwrap();
        parse_json(&decoded)
    }

    #[test]
    fn new_account_request_embeds_public_jwk() {
        let key = PrivateKey::generate_p256().unwrap();
        let request = parse_json(
            signed_request(
                &key,
                None,
                "nonce-value",
                "https://ca.example/new-account",
                br#"{"termsOfServiceAgreed":true}"#,
            )
            .unwrap()
            .as_bytes(),
        );

        let protected = decode_part(&request, "protected");
        assert_eq!(protected["alg"], "ES256");
        assert_eq!(protected["nonce"], "nonce-value");
        assert_eq!(protected["url"], "https://ca.example/new-account");
        assert_eq!(protected["jwk"]["kty"], "EC");
        assert!(protected.get("kid").is_none());
        assert!(protected["jwk"].get("d").is_none());
        assert_eq!(
            decode_part(&request, "payload")["termsOfServiceAgreed"],
            true
        );
    }

    #[test]
    fn account_request_uses_kid_and_supports_post_as_get() {
        let key = PrivateKey::generate_p256().unwrap();
        let request = parse_json(
            signed_request(
                &key,
                Some("https://ca.example/account/1"),
                "next-nonce",
                "https://ca.example/order/1",
                b"",
            )
            .unwrap()
            .as_bytes(),
        );

        let protected = decode_part(&request, "protected");
        assert_eq!(protected["kid"], "https://ca.example/account/1");
        assert!(protected.get("jwk").is_none());
        assert_eq!(request["payload"], "");
    }

    #[test]
    fn origin_validation_rejects_bad_schemes_userinfo_and_ports() {
        assert_eq!(
            Origin::parse("https://CA.EXAMPLE:443/dir").unwrap(),
            Origin::parse("https://ca.example/other").unwrap()
        );
        assert_eq!(
            Origin::parse("https://[::1]:443/dir").unwrap(),
            Origin::parse("https://[::1]/other").unwrap()
        );
        for url in [
            "/relative/path",
            "ftp://ca.example/dir",
            "https://user@ca.example/dir",
            "https://user:pass@ca.example/dir",
            "https://ca.example:99999/dir",
            "https://ca.example:abc/dir",
            "https://ca.example:/dir",
            "https://ca.example:+443/dir",
            "https://[::1]:99999/dir",
            "https://[::1]junk/dir",
        ] {
            assert!(Origin::parse(url).is_err(), "expected error for {url}");
        }
    }

    #[test]
    fn retry_after_parses_seconds_and_http_dates() {
        let base = UNIX_EPOCH + Duration::from_secs(784_111_770);
        assert_eq!(
            parse_retry_after(" 15 ", base),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", base),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            parse_retry_after("Sunday, 06-Nov-94 08:49:37 GMT", base),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            parse_retry_after("Sun Nov  6 08:49:37 1994", base),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            parse_retry_after(
                "Sun, 06 Nov 1994 08:49:37 GMT",
                base + Duration::from_secs(30)
            ),
            Some(Duration::ZERO)
        );
        assert_eq!(
            parse_retry_after("Tue, 29 Feb 2023 00:00:00 GMT", base),
            None
        );
        assert_eq!(
            parse_retry_after("Thu, 29 Feb 2024 00:00:00 GMT", UNIX_EPOCH),
            Some(Duration::from_secs(1_709_164_800))
        );
        assert_eq!(parse_retry_after("not-a-date", base), None);
    }

    #[test]
    fn extract_nonce_ignores_blank_values() {
        let mut headers = HeaderMap::new();
        assert_eq!(extract_nonce(&headers), None);
        headers.insert("replay-nonce", "   ".parse().unwrap());
        assert_eq!(extract_nonce(&headers), None);
        headers.insert("replay-nonce", " nonce-abc ".parse().unwrap());
        assert_eq!(extract_nonce(&headers), Some("nonce-abc".to_owned()));
    }

    #[test]
    fn account_key_supports_p256_and_p384_and_rejects_other_keys() {
        for algorithm in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384] {
            let key = AccountKey::generate_with(algorithm).unwrap();
            assert_eq!(key.algorithm(), algorithm);
            let pem = key.to_pkcs8_pem().unwrap();
            let restored = AccountKey::from_pkcs8_pem(&pem).unwrap();
            assert_eq!(restored.algorithm(), algorithm);
            assert_eq!(restored.to_pkcs8_pem().unwrap(), pem);
        }

        let p521 = PrivateKey::generate_p521().unwrap().to_pkcs8_pem().unwrap();
        let error = AccountKey::from_pkcs8_pem(&p521).unwrap_err();
        assert!(error.to_string().contains("P-256 or P-384"), "{error}");

        let rsa = PrivateKey::generate_rsa(certutils::RsaKeySize::Bits2048)
            .unwrap()
            .to_pkcs8_pem()
            .unwrap();
        let error = AccountKey::from_pkcs8_pem(&rsa).unwrap_err();
        assert!(error.to_string().contains("P-256 or P-384"), "{error}");
    }

    #[test]
    fn p384_account_request_uses_es384_and_verifies() {
        let key = PrivateKey::generate_p384().unwrap();
        let serialized = signed_request(
            &key,
            None,
            "nonce-p384",
            "https://ca.example/new-account",
            br#"{"termsOfServiceAgreed":true}"#,
        )
        .unwrap();
        let request = parse_json(serialized.as_bytes());
        let protected = decode_part(&request, "protected");
        assert_eq!(protected["alg"], "ES384");
        assert_eq!(protected["jwk"]["kty"], "EC");
        assert_eq!(protected["jwk"]["crv"], "P-384");
        assert!(protected["jwk"].get("d").is_none());

        let signature =
            JsonWebSignature::from_flattened_json_serialization(serialized.as_bytes()).unwrap();
        let public_jwk = key.public_key().unwrap().to_jose_jwk().unwrap();
        assert!(signature.verify_signature(&public_jwk).unwrap());
    }

    #[test]
    fn account_options_json_omits_empty_contacts() {
        let bare = parse_json(&AccountOptions::new().to_json_bytes(None));
        assert_eq!(bare["termsOfServiceAgreed"], false);
        assert!(bare.get("contact").is_none());
        assert!(bare.get("externalAccountBinding").is_none());

        let full = parse_json(
            &AccountOptions::new()
                .contact("mailto:a@example.com")
                .contact("mailto:b@example.com")
                .agree_to_terms_of_service()
                .to_json_bytes(None),
        );
        assert_eq!(full["termsOfServiceAgreed"], true);
        assert_eq!(
            full["contact"],
            json!(["mailto:a@example.com", "mailto:b@example.com"])
        );
    }

    #[test]
    fn external_account_binding_builds_rfc8555_jws_and_enforces_key_size() {
        use crate::HmacAlgorithm;

        let account_key = PrivateKey::generate_p256().unwrap();
        for (algorithm, key_len) in [
            (HmacAlgorithm::Hs256, 32),
            (HmacAlgorithm::Hs384, 48),
            (HmacAlgorithm::Hs512, 64),
        ] {
            let raw_key = vec![0xab; key_len];
            let padded = base64_simd::URL_SAFE.encode_to_string(&raw_key);
            let unpadded = URL_SAFE_NO_PAD.encode_to_string(&raw_key);
            for encoded in [padded.as_str(), unpadded.as_str()] {
                let binding = ExternalAccountBinding::from_base64url("eab-kid-1", encoded)
                    .unwrap()
                    .with_algorithm(algorithm);
                assert_eq!(binding.key_id(), "eab-kid-1");
                assert_eq!(binding.algorithm(), algorithm);
                let debug = format!("{binding:?}");
                assert!(debug.contains("[redacted]"));
                assert!(!debug.contains(encoded));

                let eab = signed_external_account_binding(
                    &account_key,
                    &binding,
                    "https://ca.example/new-account",
                )
                .unwrap();
                let protected = decode_part(&eab, "protected");
                assert_eq!(protected["alg"], algorithm.as_str());
                assert_eq!(protected["kid"], "eab-kid-1");
                assert_eq!(protected["url"], "https://ca.example/new-account");
                assert!(protected.get("nonce").is_none());
                assert!(protected.get("jwk").is_none());

                let payload = decode_part(&eab, "payload");
                assert_eq!(payload["kty"], "EC");
                assert_eq!(payload["crv"], "P-256");
                assert!(payload.get("d").is_none());

                let jws =
                    JsonWebSignature::from_flattened_json_serialization(&eab.encode()).unwrap();
                let hmac_jwk = JsonWebKey::from(OctetSequenceJsonWebKey::from_bytes(&raw_key));
                assert!(jws.verify_signature(&hmac_jwk).unwrap());
            }

            let short = ExternalAccountBinding::from_bytes("eab-kid", vec![0xcd; key_len - 1])
                .unwrap()
                .with_algorithm(algorithm);
            assert!(
                signed_external_account_binding(
                    &account_key,
                    &short,
                    "https://ca.example/new-account",
                )
                .is_err()
            );
        }

        assert!(ExternalAccountBinding::from_bytes("", vec![1; 32]).is_err());
        assert!(ExternalAccountBinding::from_bytes("kid", vec![]).is_err());
        assert!(ExternalAccountBinding::from_base64url("kid", "not!base64").is_err());
    }

    #[test]
    fn account_credentials_from_json_rejects_invalid_inputs() {
        for bad in [
            "not json",
            "[]",
            r#"{"directory_url":"https://ca.example/dir"}"#,
            r#"{"directory_url":123,"account_url":"a","private_key_pem":"b"}"#,
        ] {
            assert!(
                AccountCredentials::from_json(bad).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn parse_requested_domains_normalizes_deduplicates_and_rejects_empty() {
        let empty: [&str; 0] = [];
        assert!(parse_requested_domains(empty).is_err());

        let domains = parse_requested_domains([
            "Example.COM",
            "*.EXAMPLE.com",
            "example.com",
            "*.example.com",
        ])
        .unwrap();
        let names: Vec<_> = domains.iter().map(DnsName::as_str).collect();
        assert_eq!(names, ["example.com", "*.example.com"]);
    }

    #[allow(dead_code)]
    fn assert_send<F: std::future::Future + Send>(_: F) {}

    #[allow(dead_code)]
    fn check_futures<T: HttpTransport, H: ChallengeHandler>(
        builder: AcmeClientBuilder,
        transport: T,
        client: &AcmeClient<T>,
        key: AccountKey,
        account: &Account,
        handler: &H,
    ) {
        assert_send(builder.build_with_transport(transport));
        assert_send(client.create_account(key, AccountOptions::new()));
        assert_send(client.issue_certificate(account, ["example.com", "*.example.com"], handler));
        assert_send(client.issue_certificate(account, &["example.com"][..], handler));
        assert_send(client.issue_certificate(account, vec!["example.com".to_owned()], handler));
    }
}
