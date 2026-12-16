use std::{
    convert::Infallible,
    fs,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use acme_client2::{
    AccountCredentials, AccountKey, AccountOptions, AcmeClient, AcmeProblem, Dns01, Dns01Challenge,
    Dns01Handler, Error, ExternalAccountBinding, Http01, Http01Challenge, Http01Handler,
    KeyAlgorithm,
};
use bytes::Bytes;
use certutils::{
    Certificate, CertificateVerifier, DnsName, PrivateKey, SignatureAlgorithm, SubjectAltName,
    VerificationOptions, VerificationPurpose,
};
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode, body::Incoming, server::conn::http1};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use simd_json::{OwnedValue, json, prelude::*};
use tokio::{net::TcpListener, task::JoinHandle};

const DOMAIN: &str = "host.docker.internal";

#[derive(Default)]
struct State {
    publication: Option<Http01Challenge>,
    path: Option<String>,
    presentations: usize,
    cleanups: usize,
    served: usize,
}

struct Handler {
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

impl Handler {
    async fn start() -> Self {
        let listener = TcpListener::bind("0.0.0.0:5002").await.unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let server_state = state.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let state = server_state.clone();
                connections.spawn(async move {
                    let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                        let mut state = state.lock().unwrap();
                        let body = state
                            .publication
                            .as_ref()
                            .filter(|challenge| {
                                request.method() == Method::GET
                                    && request.uri().path() == challenge.path()
                                    && request
                                        .headers()
                                        .get("host")
                                        .and_then(|host| host.to_str().ok())
                                        == Some("host.docker.internal:5002")
                                    && challenge.expires_at > SystemTime::now()
                            })
                            .map(|challenge| challenge.key_authorization.clone());
                        let response = match body {
                            Some(body) => {
                                state.served += 1;
                                Response::builder()
                                    .header("content-type", "text/plain")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap()
                            }
                            None => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        async { Ok::<_, Infallible>(response) }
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
}

impl Drop for Handler {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Http01Handler for Handler {
    fn present(
        &self,
        challenge: &Http01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        assert_eq!(challenge.domain, DOMAIN);
        let mut state = self.state.lock().unwrap();
        assert!(state.publication.is_none());
        state.path = Some(challenge.path());
        state.publication = Some(challenge.clone());
        state.presentations += 1;
        std::future::ready(Ok(()))
    }

    fn cleanup(
        &self,
        challenge: &Http01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        let mut state = self.state.lock().unwrap();
        if let Some(publication) = &state.publication {
            assert_eq!(publication.token, challenge.token);
        }
        state.publication = None;
        state.cleanups += 1;
        std::future::ready(Ok(()))
    }
}

#[tokio::test]
#[ignore = "requires pinned Pebble and real HTTP-01; run sh scripts/test-pebble.sh"]
async fn pebble_http01_issuance() {
    let directory = std::env::var("PEBBLE_DIRECTORY_URL")
        .expect("run this test through sh scripts/test-pebble.sh");
    let test_dir = std::env::var("PEBBLE_TEST_DIR").unwrap();
    let builder = AcmeClient::builder(&directory)
        .danger_accept_invalid_certs()
        .request_timeout(Duration::from_secs(5))
        .issuance_timeout(Duration::from_secs(60))
        .poll_interval(Duration::from_millis(200));
    let handler = Handler::start().await;
    let client = builder.clone().build().await.unwrap();
    let key_path = std::path::Path::new(&test_dir).join("account-key.pem");
    fs::write(
        &key_path,
        AccountKey::generate().unwrap().to_pkcs8_pem().unwrap(),
    )
    .unwrap();
    let account = client
        .create_account(
            AccountKey::from_pkcs8_pem(&fs::read_to_string(&key_path).unwrap()).unwrap(),
            AccountOptions::new()
                .contact("mailto:admin@example.com")
                .agree_to_terms_of_service(),
        )
        .await
        .unwrap();
    let account_url = account.url().to_owned();
    let credentials_path = std::path::Path::new(&test_dir).join("account.json");
    fs::write(&credentials_path, account.credentials().unwrap().to_json()).unwrap();
    drop(account);
    drop(client);

    let client = builder.build().await.unwrap();
    let credentials =
        AccountCredentials::from_json(&fs::read_to_string(credentials_path).unwrap()).unwrap();
    let account = client.restore_account(credentials).unwrap();
    assert_eq!(account.url(), account_url);
    let issued = client
        .issue_certificate(&account, [DOMAIN], &Http01(&handler))
        .await
        .unwrap();

    let path = {
        let state = handler.state.lock().unwrap();
        assert_eq!(state.presentations, 1);
        assert_eq!(state.cleanups, 1);
        assert!(
            state.served > 0,
            "Pebble must fetch the real HTTP-01 response"
        );
        assert!(state.publication.is_none());
        state.path.clone().unwrap()
    };
    let http = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        http.request(
            Request::builder()
                .uri(format!("http://127.0.0.1:5002{path}"))
                .header("host", "host.docker.internal:5002")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let chain = Certificate::from_pem_chain(&issued.certificate_pem).unwrap();
    assert!(
        chain.len() >= 2,
        "expected leaf and intermediate certificates"
    );
    let leaf = &chain[0];
    let subject = SubjectAltName::Dns(DnsName::new(DOMAIN).unwrap());
    assert_eq!(leaf.subject_alt_names().unwrap(), vec![subject.clone()]);
    let key = PrivateKey::from_pkcs8_pem(&issued.private_key_pem).unwrap();
    assert_eq!(leaf.public_key().unwrap(), key.public_key().unwrap());
    let now = SystemTime::now();
    let validity = leaf.validity().unwrap();
    assert!(validity.not_before() <= now);
    assert!(validity.not_after() > now);
    assert_eq!(issued.not_after, validity.not_after());
    let root = Certificate::from_pem(
        &fs::read_to_string(std::path::Path::new(&test_dir).join("root.pem")).unwrap(),
    )
    .unwrap();
    let verification = VerificationOptions::new(VerificationPurpose::TlsServer)
        .subject(subject)
        .at_time(now);
    let verifier = CertificateVerifier::new([root]);
    verifier.verify(leaf, &chain[1..], &verification).unwrap();
    assert!(verifier.verify(leaf, &[], &verification).is_err());
    assert!(
        CertificateVerifier::new([])
            .verify(leaf, &chain[1..], &verification)
            .is_err()
    );
}

#[derive(Default)]
struct DnsState {
    presentations: usize,
    cleanups: usize,
    wildcards: Vec<bool>,
}

struct DelegatedDnsHandler {
    http: Client<HttpConnector, Full<Bytes>>,
    management_url: String,
    delegated_target: String,
    state: Mutex<DnsState>,
}

impl DelegatedDnsHandler {
    async fn post_json(&self, path: &str, body: OwnedValue) -> Result<(), Error> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{path}", self.management_url))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.encode().into_bytes())))?;
        let response = tokio::time::timeout(Duration::from_secs(5), self.http.request(request))
            .await
            .map_err(|_| std::io::Error::other("challtestsrv request timed out"))??;
        if !response.status().is_success() {
            return Err(std::io::Error::other(format!(
                "challtestsrv {path} returned {}",
                response.status()
            ))
            .into());
        }
        Ok(())
    }
}

impl Dns01Handler for DelegatedDnsHandler {
    async fn present(&self, challenge: &Dns01Challenge) -> Result<(), Error> {
        assert_eq!(challenge.domain, "example.test");
        assert_eq!(challenge.record_name(), "_acme-challenge.example.test");
        self.post_json(
            "/set-txt",
            json!({
                "host": format!("{}.", self.delegated_target),
                "value": challenge.txt_value.as_str(),
            }),
        )
        .await?;
        let mut state = self.state.lock().unwrap();
        state.presentations += 1;
        state.wildcards.push(challenge.wildcard);
        Ok(())
    }

    async fn cleanup(&self, challenge: &Dns01Challenge) -> Result<(), Error> {
        assert_eq!(challenge.domain, "example.test");
        self.post_json(
            "/clear-txt",
            json!({
                "host": format!("{}.", self.delegated_target),
            }),
        )
        .await?;
        self.state.lock().unwrap().cleanups += 1;
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires pinned Pebble and challtestsrv; run sh scripts/test-pebble.sh"]
async fn pebble_dns01_issuance() {
    let directory = std::env::var("PEBBLE_DNS_DIRECTORY_URL")
        .expect("run this test through sh scripts/test-pebble.sh");
    let management_url = std::env::var("PEBBLE_CHALLTESTSRV_URL")
        .expect("run this test through sh scripts/test-pebble.sh");
    let test_dir = std::env::var("PEBBLE_TEST_DIR").unwrap();

    let handler = DelegatedDnsHandler {
        http: Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>(),
        management_url,
        delegated_target: "_acme-challenge.acme.example.test".to_owned(),
        state: Mutex::new(DnsState::default()),
    };
    handler
        .post_json(
            "/set-cname",
            json!({
                "host": "_acme-challenge.example.test.",
                "target": "_acme-challenge.acme.example.test.",
            }),
        )
        .await
        .unwrap();

    let client = AcmeClient::builder(&directory)
        .danger_accept_invalid_certs()
        .certificate_key_algorithm(KeyAlgorithm::EcdsaP384)
        .request_timeout(Duration::from_secs(5))
        .issuance_timeout(Duration::from_secs(60))
        .poll_interval(Duration::from_millis(200))
        .build()
        .await
        .unwrap();
    assert!(client.external_account_required());

    let missing_eab = client
        .create_account(
            AccountKey::generate_with(KeyAlgorithm::EcdsaP384).unwrap(),
            AccountOptions::new()
                .contact("mailto:admin@example.test")
                .agree_to_terms_of_service(),
        )
        .await
        .err()
        .unwrap();
    let problem = missing_eab.downcast_ref::<AcmeProblem>().unwrap();
    assert_eq!(
        problem.problem_type.as_deref(),
        Some("urn:ietf:params:acme:error:externalAccountRequired")
    );

    let eab = ExternalAccountBinding::from_base64url(
        "pebble-eab-kid",
        "cGViYmxlLWVhYi10ZXN0LWhtYWMta2V5LTAxMjM0NTY=",
    )
    .unwrap();
    let account = client
        .create_account(
            AccountKey::generate_with(KeyAlgorithm::EcdsaP384).unwrap(),
            AccountOptions::new()
                .contact("mailto:admin@example.test")
                .agree_to_terms_of_service()
                .external_account_binding(eab),
        )
        .await
        .unwrap();

    let root = Certificate::from_pem(
        &fs::read_to_string(std::path::Path::new(&test_dir).join("dns-root.pem")).unwrap(),
    )
    .unwrap();
    let verifier = CertificateVerifier::new([root]);

    let issued = client
        .issue_certificate(
            &account,
            ["example.test", "*.example.test"],
            &Dns01(&handler),
        )
        .await
        .unwrap();
    let chain = Certificate::from_pem_chain(&issued.certificate_pem).unwrap();
    assert!(chain.len() >= 2);
    let leaf = &chain[0];
    let sans = leaf.subject_alt_names().unwrap();
    assert_eq!(sans.len(), 2);
    for expected in ["example.test", "*.example.test"] {
        assert!(sans.contains(&SubjectAltName::Dns(DnsName::new(expected).unwrap())));
    }
    let key = PrivateKey::from_pkcs8_pem(&issued.private_key_pem).unwrap();
    assert_eq!(key.algorithm(), SignatureAlgorithm::EcdsaP384Sha384);
    assert_eq!(leaf.public_key().unwrap(), key.public_key().unwrap());
    let now = SystemTime::now();
    for verify_host in ["example.test", "app.example.test"] {
        let verification = VerificationOptions::new(VerificationPurpose::TlsServer)
            .subject(SubjectAltName::Dns(DnsName::new(verify_host).unwrap()))
            .at_time(now);
        verifier.verify(leaf, &chain[1..], &verification).unwrap();
    }

    let state = handler.state.lock().unwrap();
    assert_eq!(state.presentations, 2);
    assert_eq!(state.cleanups, 2);
    assert!(state.wildcards.contains(&false));
    assert!(state.wildcards.contains(&true));
}
