use std::{
    collections::HashSet,
    convert::Infallible,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use acme_client2::{
    Account, AccountCredentials, AccountKey, AccountOptions, AcmeClient, AcmeClientBuilder,
    AcmeProblem, Challenge, ChallengeHandler, ChallengeType, Dns01, Dns01Challenge, Dns01Handler,
    Error, ExternalAccountBinding, HmacAlgorithm, Http01, Http01Challenge, Http01Handler,
    HttpTransport, KeyAlgorithm, PreApproved,
};
use base64_simd::URL_SAFE_NO_PAD;
use bytes::Bytes;
use certutils::{
    Certificate, CertificateProfile, CertificateSigningRequest, DistinguishedName, DnsName,
    PrivateKey, SignatureAlgorithm, SubjectAltName, Validity,
};
use http_body_util::{BodyExt as _, Full};
use hyper::{Method, Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use jose4rs::{
    jwk::{JsonWebKey, oct::OctetSequenceJsonWebKey},
    jws::JsonWebSignature,
};
use simd_json::{OwnedValue as Value, json, prelude::*};
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_aws_lc::{ClientConfig, ServerConfig, TlsAcceptor, TlsConnector, hyper::HttpsConnector};

const DOMAIN: &str = "test.example";

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Success,
    BadNonceOnce,
    BadNonceNoHeader,
    BadNonceAlways,
    InvalidAuthorization,
    UnsafeToken,
    WrongAuthorization,
    AlreadyAuthorized,
    ImmediateReadyOrder,
    PendingForever,
    HugeRetryAfter,
    SynchronousFinalize,
    InvalidFinalizeOrder,
    WrongDomain,
    WrongKey,
    Expired,
    FutureNotBefore,
    UnrelatedChain,
    MissingCertificate,
    MissingLocation,
    CrossOriginAccountLocation,
    CrossOriginOrderLocation,
    CrossOriginChallenge,
    InvalidThenPendingChallenge,
    DeactivatedAccount,
    CrossOriginAuthorization,
}

struct State {
    base: String,
    scenario: Scenario,
    challenge_types: Vec<&'static str>,
    issuer_key: PrivateKey,
    issuer: Certificate,
    account_alg: Option<&'static str>,
    account_jwk: Option<JsonWebKey>,
    nonces: HashSet<String>,
    nonce_count: usize,
    response_nonces: usize,
    registrations: usize,
    order_polls: usize,
    ready: bool,
    acknowledged: HashSet<usize>,
    ordered_domains: Vec<String>,
    auth_wildcard_override: Option<bool>,
    literal_wildcard_identifier: bool,
    reverse_authorizations: bool,
    omit_last_authorization: bool,
    duplicate_authorization: bool,
    fail_second_authorization: bool,
    drop_second_san: bool,
    expected_eab: Option<(String, Vec<u8>)>,
    eab_verified: bool,
    certificate_pem: Option<String>,
    publications: Vec<Http01Challenge>,
    dns_publications: Vec<Dns01Challenge>,
    events: Vec<&'static str>,
}

impl State {
    /// The same test server, reached through a different origin.
    fn alternate_base(&self) -> String {
        self.base.replace("127.0.0.1", "localhost")
    }

    fn order(&self, status: &str) -> Value {
        let authorization_base = if self.scenario == Scenario::CrossOriginAuthorization {
            self.alternate_base()
        } else {
            self.base.clone()
        };
        let count = self.ordered_domains.len().max(1);
        let mut indices: Vec<usize> = (1..=count).collect();
        if self.reverse_authorizations {
            indices.reverse();
        }
        if self.omit_last_authorization && indices.len() > 1 {
            indices.pop();
        }
        let authorizations: Vec<Value> = indices
            .into_iter()
            .map(|id| Value::from(format!("{authorization_base}/auth/{id}")))
            .collect();
        json!({
            "status": status,
            "authorizations": authorizations,
            "finalize": format!("{}/finalize/1", self.base),
            "certificate": if self.scenario == Scenario::MissingCertificate {
                None
            } else {
                Some(format!("{}/certificate/1", self.base))
            }
        })
    }

    fn dispatch(&mut self, request: Request<Bytes>) -> Response<Full<Bytes>> {
        let is_post = request.method() == Method::POST;
        let omit_nonce = self.scenario == Scenario::BadNonceNoHeader
            && request.uri().path() == "/account"
            && self.registrations == 0;
        let mut response = self.route(request);
        if is_post && !omit_nonce && !response.headers().contains_key("replay-nonce") {
            self.response_nonces += 1;
            let nonce = format!("response-{}", self.response_nonces);
            self.nonces.insert(nonce.clone());
            response
                .headers_mut()
                .insert("replay-nonce", nonce.parse().unwrap());
        }
        response
    }

    fn route(&mut self, request: Request<Bytes>) -> Response<Full<Bytes>> {
        let path = request.uri().path();
        if path == "/directory" {
            assert_eq!(request.method(), Method::GET);
            return json_response(
                200,
                json!({
                    "newNonce": format!("{}/nonce", self.base),
                    "newAccount": format!("{}/account", self.base),
                    "newOrder": format!("{}/order", self.base),
                    "meta": {
                        "termsOfService": "https://ca.example/terms",
                        "externalAccountRequired": self.expected_eab.is_some()
                    }
                }),
            );
        }
        if path == "/nonce" {
            assert_eq!(request.method(), Method::HEAD);
            self.nonce_count += 1;
            let nonce = format!("nonce-{}", self.nonce_count);
            self.nonces.insert(nonce.clone());
            return Response::builder()
                .status(200)
                .header("replay-nonce", nonce)
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.headers()["content-type"], "application/jose+json");
        assert!(
            request.headers()["user-agent"]
                .to_str()
                .unwrap()
                .starts_with("acme-client2/")
        );
        let envelope = parse_json(request.body());
        let protected = parse_json(&decode(&envelope, "protected"));
        assert!(
            [&self.base, &self.alternate_base()]
                .iter()
                .any(|base| protected["url"] == format!("{base}{path}"))
        );
        assert!(self.nonces.remove(protected["nonce"].as_str().unwrap()));
        if path == "/account" {
            assert!(protected.get("kid").is_none());
            assert!(protected["jwk"].get("d").is_none());
            let expected_alg = match protected["jwk"]["crv"].as_str() {
                Some("P-256") => "ES256",
                Some("P-384") => "ES384",
                other => panic!("unexpected JWK curve: {other:?}"),
            };
            assert_eq!(protected["alg"], expected_alg);
            self.account_alg = Some(expected_alg);
            self.account_jwk =
                Some(JsonWebKey::from_json(protected["jwk"].encode().into_bytes()).unwrap());
        } else {
            assert_eq!(protected["alg"], self.account_alg.unwrap());
            assert_eq!(protected["kid"], format!("{}/account/1", self.base));
            assert!(protected.get("jwk").is_none());
        }
        let signature =
            JsonWebSignature::from_flattened_json_serialization(request.body()).unwrap();
        assert!(
            signature
                .verify_signature(self.account_jwk.as_ref().unwrap())
                .unwrap()
        );
        let payload = decode(&envelope, "payload");
        match path {
            "/account" => {
                self.registrations += 1;
                if self.scenario == Scenario::BadNonceNoHeader && self.registrations == 1 {
                    return json_response(
                        400,
                        json!({
                            "type": "urn:ietf:params:acme:error:badNonce",
                            "detail": "fetch fresh nonce"
                        }),
                    );
                }
                if self.scenario == Scenario::BadNonceAlways
                    || (self.scenario == Scenario::BadNonceOnce && self.registrations == 1)
                {
                    let nonce = format!("retry-{}", self.registrations);
                    self.nonces.insert(nonce.clone());
                    let mut response = json_response(
                        400,
                        json!({
                            "type": "urn:ietf:params:acme:error:badNonce", "detail": "retry this nonce"
                        }),
                    );
                    response
                        .headers_mut()
                        .insert("replay-nonce", nonce.parse().unwrap());
                    return response;
                }
                let payload = parse_json(&payload);
                assert_eq!(payload["termsOfServiceAgreed"], true);
                assert_eq!(payload["contact"], json!(["mailto:admin@test.example"]));
                if let Some((expected_kid, expected_key)) = &self.expected_eab {
                    let Some(eab) = payload.get("externalAccountBinding") else {
                        return json_response(
                            400,
                            json!({
                                "type": "urn:ietf:params:acme:error:externalAccountRequired",
                                "detail": "externalAccountBinding is required"
                            }),
                        );
                    };
                    let eab_protected = parse_json(&decode(eab, "protected"));
                    assert_eq!(eab_protected["kid"], expected_kid.as_str());
                    assert_eq!(eab_protected["url"], format!("{}/account", self.base));
                    assert!(eab_protected.get("nonce").is_none());
                    assert!(eab_protected.get("jwk").is_none());
                    let eab_payload = parse_json(&decode(eab, "payload"));
                    assert_eq!(eab_payload, protected["jwk"]);
                    let eab_jws =
                        JsonWebSignature::from_flattened_json_serialization(&eab.encode()).unwrap();
                    let hmac_jwk =
                        JsonWebKey::from(OctetSequenceJsonWebKey::from_bytes(expected_key));
                    assert!(eab_jws.verify_signature(&hmac_jwk).unwrap());
                    self.eab_verified = true;
                } else {
                    assert!(payload.get("externalAccountBinding").is_none());
                }
                let account_status = if self.scenario == Scenario::DeactivatedAccount {
                    "deactivated"
                } else {
                    "valid"
                };
                let mut response = json_response(201, json!({ "status": account_status }));
                if self.scenario != Scenario::MissingLocation {
                    let location_base = if self.scenario == Scenario::CrossOriginAccountLocation {
                        self.alternate_base()
                    } else {
                        self.base.clone()
                    };
                    response.headers_mut().insert(
                        "location",
                        format!("{location_base}/account/1").parse().unwrap(),
                    );
                }
                response
            }
            "/order" => {
                let payload = parse_json(&payload);
                let identifiers = payload["identifiers"].as_array().unwrap();
                assert!(!identifiers.is_empty());
                self.ordered_domains = identifiers
                    .iter()
                    .map(|identifier| {
                        assert_eq!(identifier["type"], "dns");
                        identifier["value"].as_str().unwrap().to_owned()
                    })
                    .collect();
                let initial_status = if self.scenario == Scenario::ImmediateReadyOrder {
                    self.ready = true;
                    "ready"
                } else {
                    "pending"
                };
                let mut response = json_response(201, self.order(initial_status));
                let location_base = if self.scenario == Scenario::CrossOriginOrderLocation {
                    self.alternate_base()
                } else {
                    self.base.clone()
                };
                response.headers_mut().insert(
                    "location",
                    format!("{location_base}/order/1").parse().unwrap(),
                );
                response
            }
            path if path.starts_with("/auth/") => {
                assert!(payload.is_empty());
                let id: usize = path.strip_prefix("/auth/").unwrap().parse().unwrap();
                let auth_index = if self.duplicate_authorization && id > 1 {
                    0
                } else {
                    id - 1
                };
                let ordered = self.ordered_domains[auth_index].clone();
                let (is_wildcard, base_domain) = match ordered.strip_prefix("*.") {
                    Some(base) => (true, base.to_owned()),
                    None => (false, ordered),
                };
                let status = if matches!(
                    self.scenario,
                    Scenario::AlreadyAuthorized | Scenario::ImmediateReadyOrder
                ) {
                    "valid"
                } else if !self.acknowledged.contains(&id)
                    || matches!(
                        self.scenario,
                        Scenario::PendingForever | Scenario::HugeRetryAfter
                    )
                {
                    "pending"
                } else if self.scenario == Scenario::InvalidAuthorization
                    || (self.fail_second_authorization && id == 2)
                {
                    "invalid"
                } else {
                    "valid"
                };
                let failed = status == "invalid";
                let auth_wildcard = self.auth_wildcard_override.unwrap_or(is_wildcard);
                let token = if self.scenario == Scenario::UnsafeToken {
                    "../unsafe".to_owned()
                } else if id == 1 {
                    "token-123_ABC".to_owned()
                } else {
                    format!("token-123_ABC-{id}")
                };
                let mut challenges: Vec<_> = self
                    .challenge_types
                    .iter()
                    .map(|kind| {
                        let challenge_path = match *kind {
                            "http-01" => format!("http/{id}"),
                            "dns-01" => format!("dns/{id}"),
                            _ => "unsupported".to_owned(),
                        };
                        let challenge_base = if self.scenario == Scenario::CrossOriginChallenge
                            && matches!(*kind, "http-01" | "dns-01")
                        {
                            self.alternate_base()
                        } else {
                            self.base.clone()
                        };
                        json!({
                            "type": *kind,
                            "url": format!("{challenge_base}/challenge/{challenge_path}"),
                            "token": token.as_str(),
                            "error": if failed && matches!(*kind, "http-01" | "dns-01") {
                                json!({ "type": "urn:ietf:params:acme:error:connection", "detail": "connection refused" })
                            } else {
                                json!(null)
                            }
                        })
                    })
                    .collect();
                if self.scenario == Scenario::InvalidThenPendingChallenge {
                    challenges.insert(
                        0,
                        json!({
                            "type": "http-01",
                            "status": "invalid",
                            "url": format!("{}/challenge/invalid", self.base),
                            "token": "stale-token"
                        }),
                    );
                }
                let literal_wildcard = format!("*.{base_domain}");
                let identifier_value = if self.scenario == Scenario::WrongAuthorization {
                    "other.example"
                } else if self.literal_wildcard_identifier && is_wildcard {
                    literal_wildcard.as_str()
                } else {
                    base_domain.as_str()
                };
                if self.literal_wildcard_identifier {
                    json_response(
                        200,
                        json!({
                            "status": status,
                            "identifier": { "type": "dns", "value": identifier_value },
                            "challenges": challenges
                        }),
                    )
                } else {
                    json_response(
                        200,
                        json!({
                            "status": status,
                            "identifier": { "type": "dns", "value": identifier_value },
                            "wildcard": auth_wildcard,
                            "challenges": challenges
                        }),
                    )
                }
            }
            path if path.starts_with("/challenge/http/") => {
                assert_eq!(parse_json(&payload), json!({}));
                let id: usize = path
                    .strip_prefix("/challenge/http/")
                    .unwrap()
                    .parse()
                    .unwrap();
                let expected_token = if id == 1 {
                    "token-123_ABC".to_owned()
                } else {
                    format!("token-123_ABC-{id}")
                };
                let expected_domain = &self.ordered_domains[id - 1];
                let challenge = self
                    .publications
                    .iter()
                    .find(|c| c.token == expected_token)
                    .expect("challenge must be published before acknowledgement");
                assert_eq!(
                    challenge.path(),
                    format!("/.well-known/acme-challenge/{expected_token}")
                );
                assert_eq!(&challenge.domain, expected_domain);
                assert_eq!(
                    challenge.key_authorization,
                    format!(
                        "{expected_token}.{}",
                        self.account_jwk.as_ref().unwrap().thumbprint().unwrap()
                    )
                );
                assert!(challenge.expires_at > SystemTime::now());
                self.acknowledged.insert(id);
                self.events.push("acknowledge");
                let mut response = json_response(200, json!({ "status": "processing" }));
                if self.scenario == Scenario::HugeRetryAfter {
                    response
                        .headers_mut()
                        .insert("retry-after", u64::MAX.to_string().parse().unwrap());
                }
                response
            }
            path if path.starts_with("/challenge/dns/") => {
                assert_eq!(parse_json(&payload), json!({}));
                let id: usize = path
                    .strip_prefix("/challenge/dns/")
                    .unwrap()
                    .parse()
                    .unwrap();
                let expected_token = if id == 1 {
                    "token-123_ABC".to_owned()
                } else {
                    format!("token-123_ABC-{id}")
                };
                let ordered = &self.ordered_domains[id - 1];
                let (expected_wildcard, expected_base) = match ordered.strip_prefix("*.") {
                    Some(base) => (true, base),
                    None => (false, ordered.as_str()),
                };
                let challenge = self
                    .dns_publications
                    .iter()
                    .find(|c| c.token == expected_token)
                    .expect("DNS-01 challenge must be published before acknowledgement");
                assert_eq!(challenge.domain, expected_base);
                assert_eq!(challenge.wildcard, expected_wildcard);
                assert_eq!(challenge.token, expected_token);
                assert_eq!(
                    challenge.record_name(),
                    format!("_acme-challenge.{expected_base}")
                );
                let key_auth = format!(
                    "{expected_token}.{}",
                    self.account_jwk.as_ref().unwrap().thumbprint().unwrap()
                );
                let mut expected_digest = [0u8; 32];
                // SAFETY: `key_auth` is readable for `key_auth.len()` bytes and
                // `expected_digest` is a distinct 32-byte writable buffer.
                unsafe {
                    aws_lc_sys::SHA256(
                        key_auth.as_ptr(),
                        key_auth.len(),
                        expected_digest.as_mut_ptr(),
                    );
                }
                assert_eq!(
                    challenge.txt_value,
                    URL_SAFE_NO_PAD.encode_to_string(expected_digest)
                );
                assert!(challenge.expires_at > SystemTime::now());
                self.acknowledged.insert(id);
                self.events.push("acknowledge");
                json_response(200, json!({ "status": "processing" }))
            }
            "/order/1" => {
                assert!(payload.is_empty());
                self.order_polls += 1;
                let status = if self.certificate_pem.is_some() {
                    "valid"
                } else if self.order_polls == 1 {
                    "pending"
                } else {
                    self.ready = true;
                    "ready"
                };
                json_response(200, self.order(status))
            }
            "/finalize/1" => {
                assert!(self.ready, "client must wait for ready before finalizing");
                self.events.push("finalize");
                if self.scenario == Scenario::InvalidFinalizeOrder {
                    return json_response(
                        200,
                        json!({
                            "status": "invalid",
                            "error": {
                                "type": "urn:ietf:params:acme:error:caa",
                                "detail": "CAA forbids issuance"
                            }
                        }),
                    );
                }
                let payload = parse_json(&payload);
                let csr = CertificateSigningRequest::from_der(
                    &URL_SAFE_NO_PAD
                        .decode_to_vec(payload["csr"].as_str().unwrap().as_bytes())
                        .unwrap(),
                )
                .unwrap();
                let expected_sans: Vec<_> = self
                    .ordered_domains
                    .iter()
                    .map(|domain| SubjectAltName::Dns(DnsName::new(domain.clone()).unwrap()))
                    .collect();
                assert_eq!(csr.subject_alt_names().unwrap(), expected_sans);
                let cert_domains = if self.scenario == Scenario::WrongDomain {
                    vec!["wrong.example".to_owned()]
                } else if self.drop_second_san && self.ordered_domains.len() > 1 {
                    vec![self.ordered_domains[0].clone()]
                } else {
                    self.ordered_domains.clone()
                };
                let now = SystemTime::now();
                let hour = Duration::from_secs(3600);
                let (start, end) = match self.scenario {
                    Scenario::Expired => (now - 2 * hour, now - hour),
                    Scenario::FutureNotBefore => (now + Duration::from_secs(60), now + hour),
                    _ => (now - hour, now + hour),
                };
                let key = if self.scenario == Scenario::WrongKey {
                    PrivateKey::generate_p256().unwrap().public_key().unwrap()
                } else {
                    csr.public_key().unwrap()
                };
                let mut leaf_builder = Certificate::builder(
                    name(&cert_domains[0]),
                    Validity::new(start, end).unwrap(),
                    CertificateProfile::Server,
                );
                for domain in cert_domains {
                    leaf_builder = leaf_builder.dns_name(DnsName::new(domain).unwrap());
                }
                let leaf = leaf_builder
                    .signed_by(&key, &self.issuer, &self.issuer_key)
                    .unwrap();
                let intermediate = if self.scenario == Scenario::UnrelatedChain {
                    let other_key = PrivateKey::generate_p256().unwrap();
                    Certificate::builder(
                        name("Test CA"),
                        self.issuer.validity().unwrap(),
                        CertificateProfile::CertificateAuthority { path_length: None },
                    )
                    .self_signed(&other_key)
                    .unwrap()
                } else {
                    self.issuer.clone()
                };
                self.certificate_pem = Some(format!(
                    "{}{}",
                    leaf.to_pem().unwrap(),
                    intermediate.to_pem().unwrap()
                ));
                let status = if self.scenario == Scenario::SynchronousFinalize {
                    "valid"
                } else {
                    "processing"
                };
                json_response(200, self.order(status))
            }
            "/certificate/1" => {
                assert!(payload.is_empty());
                Response::builder()
                    .header("content-type", "application/pem-certificate-chain")
                    .body(Full::new(Bytes::from(
                        self.certificate_pem.clone().unwrap(),
                    )))
                    .unwrap()
            }
            _ => panic!("unexpected request: {path}"),
        }
    }
}

fn name(common_name: &str) -> DistinguishedName {
    DistinguishedName::builder()
        .common_name(common_name)
        .build()
        .unwrap()
}

fn parse_json(bytes: &[u8]) -> Value {
    let mut buf = bytes.to_vec();
    simd_json::to_owned_value(&mut buf).unwrap()
}

fn decode(envelope: &Value, field: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode_to_vec(envelope[field].as_str().unwrap().as_bytes())
        .unwrap()
}

fn json_response(status: u16, body: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.encode().into_bytes())))
        .unwrap()
}

struct TestCa {
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

impl TestCa {
    async fn start(scenario: Scenario) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}", listener.local_addr().unwrap());
        let issuer_key = PrivateKey::generate_p256().unwrap();
        let now = SystemTime::now();
        let issuer = Certificate::builder(
            name("Test CA"),
            Validity::new(
                now - Duration::from_secs(86400),
                now + Duration::from_secs(86400),
            )
            .unwrap(),
            CertificateProfile::CertificateAuthority { path_length: None },
        )
        .self_signed(&issuer_key)
        .unwrap();
        let tls_certificate = Certificate::builder(
            name("localhost"),
            issuer.validity().unwrap(),
            CertificateProfile::Server,
        )
        .ip_address("127.0.0.1".parse().unwrap())
        .self_signed(&issuer_key)
        .unwrap();
        let tls = TlsAcceptor::new(Arc::new(
            ServerConfig::builder()
                .with_pem_bytes(
                    tls_certificate.to_pem().unwrap().as_bytes(),
                    issuer_key.to_pkcs8_pem().unwrap().as_bytes(),
                )
                .unwrap(),
        ));
        let state = Arc::new(Mutex::new(State {
            base,
            scenario,
            challenge_types: vec!["http-01"],
            issuer_key,
            issuer,
            account_jwk: None,
            account_alg: None,
            nonces: HashSet::new(),
            nonce_count: 0,
            response_nonces: 0,
            registrations: 0,
            order_polls: 0,
            ready: false,
            acknowledged: HashSet::new(),
            ordered_domains: vec![DOMAIN.to_owned()],
            auth_wildcard_override: None,
            literal_wildcard_identifier: false,
            reverse_authorizations: false,
            omit_last_authorization: false,
            duplicate_authorization: false,
            fail_second_authorization: false,
            drop_second_san: false,
            expected_eab: None,
            eab_verified: false,
            certificate_pem: None,
            publications: Vec::new(),
            dns_publications: Vec::new(),
            events: Vec::new(),
        }));
        let server_state = state.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let state = server_state.clone();
                let tls = tls.clone();
                connections.spawn(async move {
                    let stream = tls.accept(stream).await.unwrap();
                    let service = service_fn(move |request: Request<Incoming>| {
                        let state = state.clone();
                        async move {
                            let (parts, body) = request.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            let response = state
                                .lock()
                                .unwrap()
                                .dispatch(Request::from_parts(parts, body));
                            Ok::<_, Infallible>(response)
                        }
                    });
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                        .unwrap();
                });
            }
        });
        Self { state, task }
    }

    fn builder(&self) -> AcmeClientBuilder {
        let url = format!("{}/directory", self.state.lock().unwrap().base);
        AcmeClient::builder(url)
            .danger_accept_invalid_certs()
            .request_timeout(Duration::from_secs(2))
            .issuance_timeout(Duration::from_secs(2))
            .poll_interval(Duration::from_millis(1))
    }

    async fn client(&self) -> AcmeClient {
        self.builder().build().await.unwrap()
    }

    fn raw_handler(&self, behavior: Behavior) -> Handler {
        Handler {
            state: self.state.clone(),
            behavior,
        }
    }

    fn handler(&self, behavior: Behavior) -> Http01<Handler> {
        Http01::new(self.raw_handler(behavior))
    }

    fn dns_handler(&self, behavior: Behavior) -> Dns01<Handler> {
        Dns01::new(self.raw_handler(behavior))
    }
}

impl Drop for TestCa {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Copy)]
enum Behavior {
    Normal,
    FailPresent,
    HangPresent,
    FailCleanup,
    HangCleanup,
}

struct Handler {
    state: Arc<Mutex<State>>,
    behavior: Behavior,
}

impl Http01Handler for Handler {
    async fn present(&self, challenge: &Http01Challenge) -> Result<(), Error> {
        {
            let mut state = self.state.lock().unwrap();
            state.events.push("present");
            state.publications.push(challenge.clone());
        }
        match self.behavior {
            Behavior::FailPresent => Err(std::io::Error::other("publication failed").into()),
            Behavior::HangPresent => std::future::pending().await,
            _ => Ok(()),
        }
    }

    async fn cleanup(&self, challenge: &Http01Challenge) -> Result<(), Error> {
        {
            let mut state = self.state.lock().unwrap();
            let pos = state
                .publications
                .iter()
                .position(|item| item.token == challenge.token)
                .expect("HTTP-01 cleanup must match a published challenge");
            state.publications.remove(pos);
            state.events.push("cleanup");
        }
        match self.behavior {
            Behavior::FailCleanup => Err(std::io::Error::other("cleanup failed").into()),
            Behavior::HangCleanup => std::future::pending().await,
            _ => Ok(()),
        }
    }
}

impl Dns01Handler for Handler {
    async fn present(&self, challenge: &Dns01Challenge) -> Result<(), Error> {
        {
            let mut state = self.state.lock().unwrap();
            state.events.push("present-dns");
            state.dns_publications.push(challenge.clone());
        }
        match self.behavior {
            Behavior::FailPresent => Err(std::io::Error::other("dns publication failed").into()),
            Behavior::HangPresent => std::future::pending().await,
            _ => Ok(()),
        }
    }

    async fn cleanup(&self, challenge: &Dns01Challenge) -> Result<(), Error> {
        {
            let mut state = self.state.lock().unwrap();
            let pos = state
                .dns_publications
                .iter()
                .position(|item| {
                    item.token == challenge.token && item.txt_value == challenge.txt_value
                })
                .expect("DNS-01 cleanup must match a published challenge");
            state.dns_publications.remove(pos);
            state.events.push("cleanup-dns");
        }
        match self.behavior {
            Behavior::FailCleanup => Err(std::io::Error::other("dns cleanup failed").into()),
            Behavior::HangCleanup => std::future::pending().await,
            _ => Ok(()),
        }
    }
}

struct MethodAwareHandler {
    http: Http01<Handler>,
    accept_http01: bool,
}

impl ChallengeHandler for MethodAwareHandler {
    fn supports(&self, challenge_type: ChallengeType) -> bool {
        self.accept_http01 && matches!(challenge_type, ChallengeType::Http01)
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Error> {
        assert_eq!(challenge.challenge_type().as_str(), "http-01");
        match challenge {
            Challenge::Http01(challenge) => {
                Http01Handler::present(self.http.inner(), challenge).await
            }
            _ => Err(std::io::Error::other("unsupported challenge method").into()),
        }
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Error> {
        match challenge {
            Challenge::Http01(challenge) => {
                Http01Handler::cleanup(self.http.inner(), challenge).await
            }
            _ => Err(std::io::Error::other("unsupported challenge method").into()),
        }
    }
}

#[tokio::test]
async fn issues_certificate_using_a_shared_hyper_client() {
    let ca = TestCa::start(Scenario::Success).await;
    let url = format!("{}/directory", ca.state.lock().unwrap().base);
    let config = ClientConfig::builder()
        .dangerous_disable_verification()
        .disable_ktls()
        .build()
        .unwrap();
    let tls = TlsConnector::new(Arc::new(config));
    let mut connector = HttpConnector::new();
    connector.enforce_http(false);
    let connector = HttpsConnector::with_http_connector(connector, tls);
    let shared_client = Client::builder(TokioExecutor::new()).build::<_, Full<Bytes>>(connector);

    let client = AcmeClient::builder(url)
        .request_timeout(Duration::from_secs(2))
        .issuance_timeout(Duration::from_secs(2))
        .poll_interval(Duration::from_millis(1))
        .build_with_transport(shared_client.clone())
        .await
        .unwrap();
    let account = register(&client).await.unwrap();
    let cloned_client = client.clone();
    cloned_client
        .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
        .await
        .unwrap();
    assert_eq!(ca.state.lock().unwrap().events.last(), Some(&"cleanup"));
}

#[tokio::test]
async fn method_aware_handler_selects_supported_challenges_and_cleans_up() {
    for (scenario, behavior, error_message) in [
        (Scenario::Success, Behavior::Normal, None),
        (
            Scenario::InvalidAuthorization,
            Behavior::Normal,
            Some("authorization is invalid"),
        ),
        (
            Scenario::Success,
            Behavior::HangPresent,
            Some("issuance timed out"),
        ),
    ] {
        let ca = TestCa::start(scenario).await;
        ca.state.lock().unwrap().challenge_types =
            vec!["dns-01", "tls-alpn-01", "future-01", "http-01"];
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let handler = MethodAwareHandler {
            http: ca.handler(behavior),
            accept_http01: true,
        };
        let result = client.issue_certificate(&account, [DOMAIN], &handler).await;
        match error_message {
            Some(message) => assert!(result.err().unwrap().to_string().contains(message)),
            None => {
                result.unwrap();
            }
        }
        let state = ca.state.lock().unwrap();
        assert_eq!(state.events.first(), Some(&"present"));
        assert_eq!(state.events.last(), Some(&"cleanup"));
        assert!(state.publications.is_empty());
    }
}

#[tokio::test]
async fn unsupported_challenges_fail_before_publication_or_acknowledgement() {
    for (challenge_types, accept_http01) in [
        (vec!["http-01"], false),
        (vec!["dns-01", "tls-alpn-01", "future-01"], true),
        (vec![], true),
    ] {
        let ca = TestCa::start(Scenario::Success).await;
        ca.state.lock().unwrap().challenge_types = challenge_types;
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let handler = MethodAwareHandler {
            http: ca.handler(Behavior::Normal),
            accept_http01,
        };
        let error = client
            .issue_certificate(&account, [DOMAIN], &handler)
            .await
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("no supported challenge"),
            "{error}"
        );
        let state = ca.state.lock().unwrap();
        assert!(state.events.is_empty());
        assert!(state.acknowledged.is_empty());
        assert!(state.publications.is_empty());
    }
}

async fn register(client: &AcmeClient<impl HttpTransport>) -> Result<Account, Error> {
    let key = AccountKey::generate()?;
    let saved_key = key.to_pkcs8_pem()?;
    client
        .create_account(
            AccountKey::from_pkcs8_pem(&saved_key)?,
            AccountOptions::new()
                .contact("mailto:admin@test.example")
                .agree_to_terms_of_service(),
        )
        .await
}

#[tokio::test]
async fn issues_certificate_with_restored_credentials_and_cleans_up() {
    let ca = TestCa::start(Scenario::Success).await;
    let client = ca.client().await;
    assert!(format!("{client:?}").contains("AcmeClient"));
    assert_eq!(
        client.terms_of_service_url(),
        Some("https://ca.example/terms")
    );
    let account = register(&client).await.unwrap();
    let credentials = account.credentials().unwrap();
    let restored_key = AccountKey::from_pkcs8_pem(&credentials.private_key_pem).unwrap();
    for debug in [
        format!("{credentials:?}"),
        format!("{account:?}"),
        format!("{restored_key:?}"),
    ] {
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("BEGIN PRIVATE KEY"));
        assert!(!debug.contains(&credentials.private_key_pem));
    }
    let serialized = credentials.to_json();
    let restored = client
        .restore_account(AccountCredentials::from_json(&serialized).unwrap())
        .unwrap();
    assert_eq!(restored.url(), account.url());
    let certificate = client
        .issue_certificate(&restored, [DOMAIN], &ca.handler(Behavior::Normal))
        .await
        .unwrap();
    let chain = Certificate::from_pem_chain(&certificate.certificate_pem).unwrap();
    let debug = format!("{certificate:?}");
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains(&certificate.private_key_pem));
    assert!(!debug.contains(&certificate.certificate_pem));
    assert_eq!(chain.len(), 2);
    let key = PrivateKey::from_pkcs8_pem(&certificate.private_key_pem).unwrap();
    assert_eq!(chain[0].public_key().unwrap(), key.public_key().unwrap());
    let account_key = PrivateKey::from_pkcs8_pem(&credentials.private_key_pem).unwrap();
    assert_ne!(key.public_key().unwrap(), account_key.public_key().unwrap());
    assert_eq!(
        certificate.not_after,
        chain[0].validity().unwrap().not_after()
    );
    let state = ca.state.lock().unwrap();
    assert_eq!(
        state.events,
        ["present", "acknowledge", "finalize", "cleanup"]
    );
    assert!(state.publications.is_empty());
    assert_eq!(state.nonce_count, 1, "response nonces should be reused");
}

#[tokio::test]
async fn accepts_certificates_with_slightly_future_not_before() {
    let ca = TestCa::start(Scenario::FutureNotBefore).await;
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    client
        .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
        .await
        .unwrap();
}

#[tokio::test]
async fn builder_rejects_zero_timeouts() {
    let ca = TestCa::start(Scenario::Success).await;
    for builder in [
        ca.builder().request_timeout(Duration::ZERO),
        ca.builder().issuance_timeout(Duration::ZERO),
    ] {
        let error = builder.build().await.err().unwrap();
        assert!(error.to_string().contains("must be positive"), "{error}");
    }
}

#[tokio::test]
async fn bad_nonce_retries_use_response_nonce_and_are_bounded() {
    for (scenario, attempts) in [(Scenario::BadNonceOnce, 2), (Scenario::BadNonceAlways, 3)] {
        let ca = TestCa::start(scenario).await;
        let result = register(&ca.client().await).await;
        if scenario == Scenario::BadNonceOnce {
            assert!(result.is_ok());
        } else {
            let error = result.err().unwrap();
            let problem = error.downcast_ref::<AcmeProblem>().unwrap();
            assert_eq!(problem.status, 400);
            assert_eq!(
                problem.problem_type.as_deref(),
                Some("urn:ietf:params:acme:error:badNonce")
            );
            assert_eq!(
                problem.to_string(),
                "ACME server returned 400: urn:ietf:params:acme:error:badNonce: retry this nonce"
            );
        }
        let state = ca.state.lock().unwrap();
        assert_eq!(state.registrations, attempts);
        assert_eq!(state.nonce_count, 1);
    }
}

#[tokio::test]
async fn invalid_server_results_fail_and_remove_challenges() {
    for (scenario, message) in [
        (
            Scenario::InvalidAuthorization,
            "authorization is invalid: urn:ietf:params:acme:error:connection: connection refused",
        ),
        (
            Scenario::InvalidFinalizeOrder,
            "order is invalid: urn:ietf:params:acme:error:caa: CAA forbids issuance",
        ),
        (Scenario::PendingForever, "issuance timed out"),
        (Scenario::WrongDomain, "requested DNS name"),
        (Scenario::WrongKey, "does not match the private key"),
        (Scenario::Expired, "has expired"),
        (Scenario::UnrelatedChain, "chain is not correctly ordered"),
        (Scenario::MissingCertificate, "no certificate URL"),
    ] {
        let ca = TestCa::start(scenario).await;
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let error = client
            .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains(message), "{error}");
        let state = ca.state.lock().unwrap();
        assert_eq!(state.events.last(), Some(&"cleanup"));
        assert!(state.publications.is_empty());
    }
}

#[tokio::test]
async fn unsafe_or_unrelated_challenges_are_never_published() {
    for (scenario, message) in [
        (Scenario::UnsafeToken, "invalid characters"),
        (Scenario::WrongAuthorization, "does not match"),
        (Scenario::CrossOriginAuthorization, "different origin"),
        (Scenario::CrossOriginOrderLocation, "different origin"),
        (Scenario::CrossOriginChallenge, "different origin"),
    ] {
        let ca = TestCa::start(scenario).await;
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let error = client
            .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains(message), "{error}");
        assert!(ca.state.lock().unwrap().events.is_empty());
    }
}

#[tokio::test]
async fn cross_origin_urls_can_be_explicitly_allowed() {
    let ca = TestCa::start(Scenario::CrossOriginAuthorization).await;
    let client = ca
        .builder()
        .allow_cross_origin_urls()
        .build()
        .await
        .unwrap();
    let account = register(&client).await.unwrap();
    client
        .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
        .await
        .unwrap();
}

#[tokio::test]
async fn already_valid_authorizations_need_no_publication() {
    let ca = TestCa::start(Scenario::AlreadyAuthorized).await;
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    client
        .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
        .await
        .unwrap();
    assert_eq!(ca.state.lock().unwrap().events, ["finalize"]);
}

#[tokio::test]
async fn partial_publication_and_issuance_timeout_both_clean_up() {
    for (behavior, message) in [
        (Behavior::FailPresent, "publication failed"),
        (Behavior::HangPresent, "issuance timed out"),
    ] {
        let ca = TestCa::start(Scenario::Success).await;
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let error = client
            .issue_certificate(&account, [DOMAIN], &ca.handler(behavior))
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains(message), "{error}");
        assert_eq!(ca.state.lock().unwrap().events, ["present", "cleanup"]);
    }
}

#[tokio::test]
async fn cleanup_errors_are_bounded_and_do_not_mask_issuance_errors() {
    for (scenario, behavior, message) in [
        (Scenario::Success, Behavior::FailCleanup, "cleanup failed"),
        (
            Scenario::Success,
            Behavior::HangCleanup,
            "cleanup timed out",
        ),
        (
            Scenario::InvalidAuthorization,
            Behavior::FailCleanup,
            "authorization is invalid",
        ),
    ] {
        let ca = TestCa::start(scenario).await;
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let error = client
            .issue_certificate(&account, [DOMAIN], &ca.handler(behavior))
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains(message), "{error}");
    }
}

#[tokio::test]
async fn rejects_cross_directory_accounts_and_wildcards_before_ordering() {
    let ca = TestCa::start(Scenario::Success).await;
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let mut credentials = account.credentials().unwrap();
    credentials.directory_url = "https://other.example/directory".into();
    assert!(client.restore_account(credentials).is_err());
    let other = TestCa::start(Scenario::Success).await;
    assert!(
        other
            .client()
            .await
            .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
            .await
            .is_err()
    );
    let empty: [&str; 0] = [];
    assert!(
        client
            .issue_certificate(&account, empty, &ca.handler(Behavior::Normal))
            .await
            .is_err()
    );
    for name in ["*.test.example", "*", "127.0.0.1", "::1"] {
        assert!(
            client
                .issue_certificate(&account, [name], &ca.handler(Behavior::Normal))
                .await
                .is_err()
        );
    }
    assert!(ca.state.lock().unwrap().events.is_empty());
}

#[tokio::test]
async fn registration_requires_valid_account() {
    let ca = TestCa::start(Scenario::DeactivatedAccount).await;
    let error = register(&ca.client().await).await.err().unwrap();
    assert!(error.to_string().contains("account is deactivated"));
}

#[tokio::test]
async fn registration_requires_location_header() {
    let ca = TestCa::start(Scenario::MissingLocation).await;
    let error = register(&ca.client().await).await.err().unwrap();
    assert!(error.to_string().contains("no Location header"));
}

#[tokio::test]
async fn registration_and_restore_reject_cross_origin_account_url() {
    let ca = TestCa::start(Scenario::CrossOriginAccountLocation).await;
    let error = register(&ca.client().await).await.err().unwrap();
    assert!(error.to_string().contains("different origin"), "{error}");

    let ca = TestCa::start(Scenario::Success).await;
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let mut credentials = account.credentials().unwrap();
    credentials.account_url = "https://other.example/account/1".into();
    let error = client.restore_account(credentials).err().unwrap();
    assert!(error.to_string().contains("different origin"), "{error}");
}

#[tokio::test]
async fn bad_nonce_without_response_nonce_fetches_fresh_nonce() {
    let ca = TestCa::start(Scenario::BadNonceNoHeader).await;
    register(&ca.client().await).await.unwrap();
    let state = ca.state.lock().unwrap();
    assert_eq!(state.registrations, 2);
    assert_eq!(state.nonce_count, 2);
}

#[tokio::test]
async fn synchronous_finalize_and_immediate_ready_order_skip_extra_polls() {
    let ca = TestCa::start(Scenario::SynchronousFinalize).await;
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    client
        .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
        .await
        .unwrap();
    // 2 polls to transition from pending -> ready, and 0 polls after finalize.
    assert_eq!(ca.state.lock().unwrap().order_polls, 2);

    let ca = TestCa::start(Scenario::ImmediateReadyOrder).await;
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    client
        .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
        .await
        .unwrap();
    // 0 polls before finalize, 1 poll after finalize.
    assert_eq!(ca.state.lock().unwrap().order_polls, 1);
}

#[tokio::test]
async fn huge_retry_after_times_out_cleanly_and_runs_cleanup() {
    let ca = TestCa::start(Scenario::HugeRetryAfter).await;
    let client = ca
        .builder()
        .issuance_timeout(Duration::from_millis(200))
        .build()
        .await
        .unwrap();
    let account = register(&client).await.unwrap();
    let error = client
        .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("issuance timed out"), "{error}");
    let state = ca.state.lock().unwrap();
    assert_eq!(state.events.last(), Some(&"cleanup"));
    assert!(state.publications.is_empty());
}

#[tokio::test]
async fn normalizes_mixed_case_domain_and_skips_invalid_challenges() {
    let ca = TestCa::start(Scenario::InvalidThenPendingChallenge).await;
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let handler = ca.handler(Behavior::Normal);
    tokio::spawn(async move {
        client
            .issue_certificate(&account, ["Test.EXAMPLE"], &handler)
            .await
    })
    .await
    .unwrap()
    .unwrap();
    let state = ca.state.lock().unwrap();
    assert_eq!(
        state.events,
        ["present", "acknowledge", "finalize", "cleanup"]
    );
    assert!(state.publications.is_empty());
}

#[tokio::test]
async fn supports_p384_account_and_certificate_keys_independently() {
    for (account_alg, cert_alg, expected_jws_alg, expected_cert_sig) in [
        (
            KeyAlgorithm::EcdsaP384,
            KeyAlgorithm::EcdsaP384,
            "ES384",
            SignatureAlgorithm::EcdsaP384Sha384,
        ),
        (
            KeyAlgorithm::EcdsaP256,
            KeyAlgorithm::EcdsaP384,
            "ES256",
            SignatureAlgorithm::EcdsaP384Sha384,
        ),
        (
            KeyAlgorithm::EcdsaP384,
            KeyAlgorithm::EcdsaP256,
            "ES384",
            SignatureAlgorithm::EcdsaP256Sha256,
        ),
    ] {
        let ca = TestCa::start(Scenario::Success).await;
        let client = ca
            .builder()
            .certificate_key_algorithm(cert_alg)
            .build()
            .await
            .unwrap();
        let key = AccountKey::generate_with(account_alg).unwrap();
        assert_eq!(key.algorithm(), account_alg);
        let account = client
            .create_account(
                key,
                AccountOptions::new()
                    .contact("mailto:admin@test.example")
                    .agree_to_terms_of_service(),
            )
            .await
            .unwrap();
        let restored = client
            .restore_account(account.credentials().unwrap())
            .unwrap();
        let issued = client
            .issue_certificate(&restored, [DOMAIN], &ca.handler(Behavior::Normal))
            .await
            .unwrap();
        let cert_key = PrivateKey::from_pkcs8_pem(&issued.private_key_pem).unwrap();
        assert_eq!(cert_key.algorithm(), expected_cert_sig);
        let chain = Certificate::from_pem_chain(&issued.certificate_pem).unwrap();
        assert_eq!(
            chain[0].public_key().unwrap(),
            cert_key.public_key().unwrap()
        );
        assert_eq!(ca.state.lock().unwrap().account_alg, Some(expected_jws_alg));
    }
}

#[tokio::test]
async fn dns01_handler_issues_standard_and_wildcard_certificates() {
    for requested in [DOMAIN, "*.test.example", "*.Test.EXAMPLE"] {
        let ca = TestCa::start(Scenario::Success).await;
        ca.state.lock().unwrap().challenge_types = vec!["http-01", "dns-01"];
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let raw = ca.raw_handler(Behavior::Normal);
        let issued = client
            .issue_certificate(&account, [requested], &Dns01(&raw))
            .await
            .unwrap();
        let chain = Certificate::from_pem_chain(&issued.certificate_pem).unwrap();
        assert_eq!(
            chain[0].subject_alt_names().unwrap(),
            vec![SubjectAltName::Dns(
                DnsName::new(requested.to_ascii_lowercase()).unwrap()
            )]
        );
        let state = ca.state.lock().unwrap();
        assert_eq!(
            state.events,
            ["present-dns", "acknowledge", "finalize", "cleanup-dns"]
        );
        assert!(state.publications.is_empty());
        assert!(state.dns_publications.is_empty());
    }
}

#[tokio::test]
async fn dns01_cleans_up_on_failure_and_timeout() {
    for (scenario, behavior, message) in [
        (
            Scenario::InvalidAuthorization,
            Behavior::Normal,
            "authorization is invalid",
        ),
        (
            Scenario::Success,
            Behavior::FailPresent,
            "dns publication failed",
        ),
        (
            Scenario::Success,
            Behavior::HangPresent,
            "issuance timed out",
        ),
    ] {
        let ca = TestCa::start(scenario).await;
        ca.state.lock().unwrap().challenge_types = vec!["dns-01"];
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let error = client
            .issue_certificate(&account, ["*.test.example"], &ca.dns_handler(behavior))
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains(message), "{error}");
        let state = ca.state.lock().unwrap();
        assert_eq!(state.events.first(), Some(&"present-dns"));
        assert_eq!(state.events.last(), Some(&"cleanup-dns"));
        assert!(state.dns_publications.is_empty());
    }
}

#[tokio::test]
async fn wildcard_validation_rejects_malformed_names_and_mismatched_authorizations() {
    let ca = TestCa::start(Scenario::Success).await;
    ca.state.lock().unwrap().challenge_types = vec!["http-01", "dns-01"];
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    for bad in [
        "*",
        "*.",
        "*.*.test.example",
        "foo.*.test.example",
        "*.127.0.0.1",
    ] {
        assert!(
            client
                .issue_certificate(&account, [bad], &ca.dns_handler(Behavior::Normal))
                .await
                .is_err(),
            "expected error for {bad}"
        );
    }
    assert!(ca.state.lock().unwrap().events.is_empty());

    // Wildcard order with a CA authorization that omits wildcard=true must fail before publication.
    let ca = TestCa::start(Scenario::Success).await;
    {
        let mut state = ca.state.lock().unwrap();
        state.challenge_types = vec!["dns-01"];
        state.auth_wildcard_override = Some(false);
    }
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let error = client
        .issue_certificate(
            &account,
            ["*.test.example"],
            &ca.dns_handler(Behavior::Normal),
        )
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("does not match"), "{error}");
    assert!(ca.state.lock().unwrap().events.is_empty());

    // Wildcard authorization that only offers http-01 must not fall back to HTTP-01.
    struct BothHandler(Handler);
    impl ChallengeHandler for BothHandler {
        fn supports(&self, _: ChallengeType) -> bool {
            true
        }
        async fn present(&self, challenge: &Challenge) -> Result<(), Error> {
            match challenge {
                Challenge::Http01(c) => Http01Handler::present(&self.0, c).await,
                Challenge::Dns01(c) => Dns01Handler::present(&self.0, c).await,
                _ => unreachable!(),
            }
        }
        async fn cleanup(&self, challenge: &Challenge) -> Result<(), Error> {
            match challenge {
                Challenge::Http01(c) => Http01Handler::cleanup(&self.0, c).await,
                Challenge::Dns01(c) => Dns01Handler::cleanup(&self.0, c).await,
                _ => unreachable!(),
            }
        }
    }
    let ca = TestCa::start(Scenario::Success).await;
    ca.state.lock().unwrap().challenge_types = vec!["http-01"];
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let error = client
        .issue_certificate(
            &account,
            ["*.test.example"],
            &BothHandler(ca.raw_handler(Behavior::Normal)),
        )
        .await
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("no supported challenge"),
        "{error}"
    );
    assert!(ca.state.lock().unwrap().events.is_empty());
}

#[tokio::test]
async fn same_handler_type_can_implement_both_http01_and_dns01() {
    let ca = TestCa::start(Scenario::Success).await;
    ca.state.lock().unwrap().challenge_types = vec!["http-01", "dns-01"];
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let shared = Arc::new(ca.raw_handler(Behavior::Normal));

    client
        .issue_certificate(&account, [DOMAIN], &Http01(shared.clone()))
        .await
        .unwrap();
    assert_eq!(
        ca.state.lock().unwrap().events,
        ["present", "acknowledge", "finalize", "cleanup"]
    );

    let ca_dns = TestCa::start(Scenario::Success).await;
    ca_dns.state.lock().unwrap().challenge_types = vec!["http-01", "dns-01"];
    let client = ca_dns.client().await;
    let account = register(&client).await.unwrap();
    let shared = Arc::new(ca_dns.raw_handler(Behavior::Normal));
    tokio::spawn(async move {
        client
            .issue_certificate(&account, ["*.test.example"], &Dns01(shared))
            .await
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        ca_dns.state.lock().unwrap().events,
        ["present-dns", "acknowledge", "finalize", "cleanup-dns"]
    );
}

#[tokio::test]
async fn multi_san_order_supports_apex_and_wildcard_and_out_of_order_authorizations() {
    for reverse_authorizations in [false, true] {
        let ca = TestCa::start(Scenario::Success).await;
        {
            let mut state = ca.state.lock().unwrap();
            state.challenge_types = vec!["http-01", "dns-01"];
            state.reverse_authorizations = reverse_authorizations;
        }
        let client = ca.client().await;
        let account = register(&client).await.unwrap();
        let issued = client
            .issue_certificate(
                &account,
                [DOMAIN, "*.test.example", "TEST.EXAMPLE"],
                &ca.dns_handler(Behavior::Normal),
            )
            .await
            .unwrap();
        let chain = Certificate::from_pem_chain(&issued.certificate_pem).unwrap();
        assert_eq!(
            chain[0].subject_alt_names().unwrap(),
            vec![
                SubjectAltName::Dns(DnsName::new(DOMAIN).unwrap()),
                SubjectAltName::Dns(DnsName::new("*.test.example").unwrap()),
            ]
        );
        let state = ca.state.lock().unwrap();
        assert_eq!(
            state.events,
            [
                "present-dns",
                "acknowledge",
                "present-dns",
                "acknowledge",
                "finalize",
                "cleanup-dns",
                "cleanup-dns",
            ]
        );
        assert!(state.dns_publications.is_empty());
    }
}

#[tokio::test]
async fn multi_san_order_validates_authorizations_sans_and_cleans_up_all_challenges() {
    // Missing authorization from CA fails before presenting any challenge.
    let ca = TestCa::start(Scenario::Success).await;
    {
        let mut state = ca.state.lock().unwrap();
        state.challenge_types = vec!["dns-01"];
        state.omit_last_authorization = true;
    }
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let error = client
        .issue_certificate(
            &account,
            [DOMAIN, "*.test.example"],
            &ca.dns_handler(Behavior::Normal),
        )
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("authorization count"), "{error}");
    assert!(ca.state.lock().unwrap().events.is_empty());

    // Duplicate authorization from CA fails and cleans up the already-presented first challenge.
    let ca = TestCa::start(Scenario::Success).await;
    {
        let mut state = ca.state.lock().unwrap();
        state.challenge_types = vec!["dns-01"];
        state.duplicate_authorization = true;
    }
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let error = client
        .issue_certificate(
            &account,
            [DOMAIN, "*.test.example"],
            &ca.dns_handler(Behavior::Normal),
        )
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("does not match"), "{error}");
    {
        let state = ca.state.lock().unwrap();
        assert_eq!(state.events, ["present-dns", "acknowledge", "cleanup-dns"]);
        assert!(state.dns_publications.is_empty());
    }

    // Failure on second authorization cleans up both presented challenges.
    let ca = TestCa::start(Scenario::Success).await;
    {
        let mut state = ca.state.lock().unwrap();
        state.challenge_types = vec!["dns-01"];
        state.fail_second_authorization = true;
    }
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let error = client
        .issue_certificate(
            &account,
            [DOMAIN, "*.test.example"],
            &ca.dns_handler(Behavior::Normal),
        )
        .await
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("authorization is invalid"),
        "{error}"
    );
    {
        let state = ca.state.lock().unwrap();
        assert_eq!(
            state.events,
            [
                "present-dns",
                "acknowledge",
                "present-dns",
                "acknowledge",
                "cleanup-dns",
                "cleanup-dns",
            ]
        );
        assert!(state.dns_publications.is_empty());
    }

    // Issued certificate missing one of the requested SANs is rejected and cleaned up.
    let ca = TestCa::start(Scenario::Success).await;
    {
        let mut state = ca.state.lock().unwrap();
        state.challenge_types = vec!["dns-01"];
        state.drop_second_san = true;
    }
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let error = client
        .issue_certificate(
            &account,
            [DOMAIN, "*.test.example"],
            &ca.dns_handler(Behavior::Normal),
        )
        .await
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("all requested DNS names"),
        "{error}"
    );
    assert!(ca.state.lock().unwrap().dns_publications.is_empty());
}

#[tokio::test]
async fn external_account_binding_registers_with_eab_required_ca() {
    let ca = TestCa::start(Scenario::Success).await;
    assert!(!ca.client().await.external_account_required());

    for (algorithm, key_len) in [
        (HmacAlgorithm::Hs256, 32),
        (HmacAlgorithm::Hs384, 48),
        (HmacAlgorithm::Hs512, 64),
    ] {
        let ca = TestCa::start(Scenario::Success).await;
        let hmac_key = vec![0x42; key_len];
        ca.state.lock().unwrap().expected_eab = Some(("eab-kid-42".into(), hmac_key.clone()));
        let client = ca.client().await;
        assert!(client.external_account_required());

        // Without EAB, the CA rejects registration.
        let error = client
            .create_account(
                AccountKey::generate().unwrap(),
                AccountOptions::new()
                    .contact("mailto:admin@test.example")
                    .agree_to_terms_of_service(),
            )
            .await
            .err()
            .unwrap();
        let problem = error.downcast_ref::<AcmeProblem>().unwrap();
        assert_eq!(
            problem.problem_type.as_deref(),
            Some("urn:ietf:params:acme:error:externalAccountRequired")
        );

        // With EAB, registration and subsequent issuance succeed.
        let encoded_key = URL_SAFE_NO_PAD.encode_to_string(&hmac_key);
        let binding = ExternalAccountBinding::from_base64url("eab-kid-42", &encoded_key)
            .unwrap()
            .with_algorithm(algorithm);
        let account = client
            .create_account(
                AccountKey::generate_with(KeyAlgorithm::EcdsaP384).unwrap(),
                AccountOptions::new()
                    .contact("mailto:admin@test.example")
                    .agree_to_terms_of_service()
                    .external_account_binding(binding),
            )
            .await
            .unwrap();
        assert!(ca.state.lock().unwrap().eab_verified);
        client
            .issue_certificate(&account, [DOMAIN], &ca.handler(Behavior::Normal))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn wildcard_authorization_with_literal_prefix_and_omitted_wildcard_flag_succeeds() {
    // Matches AWS ACM ACME pre-approved wildcard authorizations:
    // {"status": "valid", "identifier": {"type": "dns", "value": "*.test.example"}, "challenges": []}.
    let ca = TestCa::start(Scenario::ImmediateReadyOrder).await;
    {
        let mut state = ca.state.lock().unwrap();
        state.challenge_types = Vec::new();
        state.literal_wildcard_identifier = true;
    }
    let client = ca.client().await;
    let account = register(&client).await.unwrap();
    let issued = client
        .issue_certificate(&account, ["*.test.example"], &PreApproved)
        .await
        .unwrap();
    assert!(issued.certificate_pem.contains("BEGIN CERTIFICATE"));
    assert_eq!(
        PrivateKey::from_pkcs8_pem(&issued.private_key_pem)
            .unwrap()
            .algorithm(),
        SignatureAlgorithm::EcdsaP384Sha384
    );
    assert_eq!(ca.state.lock().unwrap().events, ["finalize"]);

    // PreApproved fails cleanly before publication if the CA returns a pending challenge.
    let ca_pending_pre = TestCa::start(Scenario::Success).await;
    ca_pending_pre.state.lock().unwrap().challenge_types = vec!["dns-01"];
    let client_pre = ca_pending_pre.client().await;
    let account_pre = register(&client_pre).await.unwrap();
    let err = client_pre
        .issue_certificate(&account_pre, ["*.test.example"], &PreApproved)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("no supported challenge"), "{err}");
    assert!(ca_pending_pre.state.lock().unwrap().events.is_empty());

    // Also works when the authorization is pending and requires DNS-01 publication.
    let ca_pending = TestCa::start(Scenario::Success).await;
    {
        let mut state = ca_pending.state.lock().unwrap();
        state.challenge_types = vec!["dns-01"];
        state.literal_wildcard_identifier = true;
    }
    let client_pending = ca_pending.client().await;
    let account_pending = register(&client_pending).await.unwrap();
    client_pending
        .issue_certificate(
            &account_pending,
            ["*.test.example"],
            &ca_pending.dns_handler(Behavior::Normal),
        )
        .await
        .unwrap();
    let state = ca_pending.state.lock().unwrap();
    assert_eq!(
        state.events,
        ["present-dns", "acknowledge", "finalize", "cleanup-dns"]
    );
    assert!(state.dns_publications.is_empty());
}

#[test]
fn public_types_implement_debug_send_and_sync() {
    fn assert_traits<PublicType: std::fmt::Debug + Send + Sync>() {}
    assert_traits::<AcmeClient>();
    assert_traits::<AccountKey>();
    assert_traits::<KeyAlgorithm>();
    assert_traits::<HmacAlgorithm>();
    assert_traits::<ExternalAccountBinding>();
    assert_traits::<Account>();
    assert_traits::<acme_client2::AccountCredentials>();
    assert_traits::<AcmeClientBuilder>();
    assert_traits::<AccountOptions>();
    assert_traits::<ChallengeType>();
    assert_traits::<Challenge>();
    assert_traits::<Http01Challenge>();
    assert_traits::<Dns01Challenge>();
    assert_traits::<Http01<()>>();
    assert_traits::<Dns01<()>>();
    assert_traits::<PreApproved>();
    assert_traits::<acme_client2::IssuedCertificate>();
    assert_traits::<AcmeProblem>();
    assert_traits::<Error>();
}

#[test]
fn rust_sources_are_ascii() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut pending = vec![root.join("src"), root.join("tests")];
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(
                std::fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let contents = std::fs::read(&path).unwrap();
            assert!(contents.is_ascii(), "non-ASCII source: {}", path.display());
        }
    }
}

#[test]
fn challenge_types_support_standard_conversions_and_collections() {
    let kinds = HashSet::from([ChallengeType::Http01, ChallengeType::Dns01]);
    assert!(kinds.contains(&ChallengeType::Http01));
    assert!(kinds.contains(&ChallengeType::Dns01));
    assert_eq!(ChallengeType::Http01.as_ref(), "http-01");
    assert_eq!(ChallengeType::Http01.to_string(), "http-01");
    assert_eq!(ChallengeType::Dns01.as_ref(), "dns-01");
    assert_eq!(ChallengeType::Dns01.to_string(), "dns-01");
    let http = Http01Challenge {
        domain: DOMAIN.into(),
        token: "token".into(),
        key_authorization: "token.thumbprint".into(),
        expires_at: SystemTime::now(),
    };
    let challenge: Challenge = http.into();
    assert_eq!(challenge.challenge_type(), ChallengeType::Http01);
    let dns = Dns01Challenge {
        domain: DOMAIN.into(),
        wildcard: true,
        token: "token".into(),
        txt_value: "digest".into(),
        expires_at: SystemTime::now(),
    };
    assert_eq!(dns.record_name(), format!("_acme-challenge.{DOMAIN}"));
    let challenge: Challenge = dns.into();
    assert_eq!(challenge.challenge_type(), ChallengeType::Dns01);
}
