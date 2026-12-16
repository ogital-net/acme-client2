# acme-client2

An asynchronous Rust library for issuing ACME certificates. The client handles
account registration, orders, validation, and certificate retrieval. Your
application publishes HTTP-01 or DNS-01 challenge responses and installs the
certificates.

Each order covers one or more DNS names (SANs), such as `["example.com"]` or
`["example.com", "*.example.com"]`. Both HTTP-01 and DNS-01 are supported;
wildcard names (`*.example.com`) require DNS-01. IP addresses are not supported.

## Setup

Requires Rust 1.88 or later and a Tokio runtime with I/O and time enabled.

```toml
[dependencies]
acme-client2 = "0.3"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "net", "time"] }
```

Start with your CA's staging directory while testing. Staging certificates are
not trusted by browsers. For Let's Encrypt, the directory URLs are:

| Environment | Directory URL |
| --- | --- |
| Staging | `https://acme-staging-v02.api.letsencrypt.org/directory` |
| Production | `https://acme-v02.api.letsencrypt.org/directory` |

## Share an HTTP client

The default feature, `default-transport`, provides the built-in Hyper client
used by `AcmeClient::new()` and `AcmeClientBuilder::build()`. To reuse your own
`hyper_util::client::legacy::Client`, keep the defaults or enable just the
Hyper adapter:

```toml
acme-client2 = { version = "0.3", default-features = false, features = ["hyper"] }
```

Pass a clone to `build_with_transport()`. The returned `AcmeClient<T>` stores
the transport directly and clones it when the ACME client is cloned. Cloning
a Hyper legacy client shares its connection pool without an extra `Arc`.
The adapter supports request bodies that implement `From<bytes::Bytes>`, such
as `http_body_util::Full<bytes::Bytes>`.

```rust,no_run
use acme_client2::{AcmeClient, Error, HttpTransport};

async fn connect<T: HttpTransport>(
    directory_url: &str,
    shared_client: &T,
) -> Result<AcmeClient<T>, Error> {
    AcmeClient::builder(directory_url)
        .build_with_transport(shared_client.clone())
        .await
}
```

For a different backend, use `default-features = false` and implement
`HttpTransport` on a wrapper around your client. Make it cheap to clone by
sharing the underlying pool, not creating a new one. You can implement `send`
as an `async fn` taking an `http::Request<bytes::Bytes>` and returning an
`http::Response` with a streaming body. For Reqwest, configure
`reqwest::redirect::Policy::none()`, return
non-success responses without calling `error_for_status()`, and stream the
response body rather than buffering it. Reqwest is not a dependency of this
crate. The custom transport controls TLS and pooling; the ACME client still
enforces its own timeout, response size limit, and origin checks.

## Register and persist an account

Generate an `AccountKey` and save its `to_pkcs8_pem()` output in private storage
before registration. If registration is interrupted, retry with that same key.

The example below registers using an already saved key. Review the CA's terms
before calling `agree_to_terms_of_service()`; the client exposes the terms
URL through `terms_of_service_url()`. For CAs that require External Account
Binding (`client.external_account_required()`), pass credentials via
`AccountOptions::external_account_binding(ExternalAccountBinding::from_base64url(kid, hmac_key)?)`
(defaulting to `HmacAlgorithm::Hs256`; use `.with_algorithm(...)` for `Hs384`
or `Hs512`).

```rust,no_run
use acme_client2::{
    AccountCredentials, AccountKey, AccountOptions, AcmeClient, Error, HttpTransport,
};

async fn register(
    client: &AcmeClient<impl HttpTransport>,
    saved_key_pem: &str,
) -> Result<AccountCredentials, Error> {
    let key = AccountKey::from_pkcs8_pem(saved_key_pem)?;
    let account = client
        .create_account(
            key,
            AccountOptions::new()
                .contact("mailto:admin@example.com")
                .agree_to_terms_of_service(),
        )
        .await?;

    account.credentials()
}
```

Save the returned `AccountCredentials` for later runs using its `to_json()` /
`from_json()` methods or by storing its fields directly. It contains the
account's private key, so treat the entire value as a secret.
`restore_account()` loads it without a network request and requires the exact
directory URL used at registration. Staging and production accounts are
separate.

## Publish challenges

Your application owns challenge publication and cleanup. Choose the method you
need — HTTP-01 and DNS-01 are independent, so a DNS-01 consumer never has to
implement HTTP-01 (or vice versa):

- **HTTP-01**: implement `Http01Handler` and wrap it in `Http01(...)`.
- **DNS-01**: implement `Dns01Handler` and wrap it in `Dns01(...)`.
- **Method-aware dispatch**: implement `ChallengeHandler` directly when one
  handler should accept multiple methods (`supports()` controls which challenges
  are accepted).

All three traits use static dispatch and require a concrete handler rather than
a trait object.

### HTTP-01

Implement `Http01Handler` with two asynchronous methods:

- `present(&self, challenge: &Http01Challenge) -> Result<(), Error>` publishes
  the response. Return only when it is reachable by the CA.
- `cleanup(&self, challenge: &Http01Challenge) -> Result<(), Error>` removes
  the response. Removing an already absent response should succeed.

For each challenge, serve an HTTP `GET` on port 80 of `challenge.domain` at
`challenge.path()`. Return `challenge.key_authorization` as the exact response
body with a `text/plain` content type. Match the domain and path, and stop serving
the response at `challenge.expires_at`.

### DNS-01

Implement `Dns01Handler` with two asynchronous methods:

- `present(&self, challenge: &Dns01Challenge) -> Result<(), Error>` adds a TXT
  record containing `challenge.txt_value` and returns only after authoritative
  nameservers serve it.
- `cleanup(&self, challenge: &Dns01Challenge) -> Result<(), Error>` removes
  that specific `challenge.txt_value`, succeeding if it is already absent.

The CA queries `challenge.record_name()` (`_acme-challenge.<domain>`, with `*.`
stripped for wildcard orders) and automatically follows any `CNAME` records in
DNS. To avoid granting automated credentials access to your primary zone, add a
static CNAME such as:

```text
_acme-challenge.example.com.  CNAME  _acme-challenge.acme.example.com.
```

Your `Dns01Handler` then maps `challenge.domain` (or `challenge.record_name()`)
to `_acme-challenge.acme.example.com` and publishes `challenge.txt_value` there.
Add `txt_value` to the TXT record set rather than replacing it, and remove only
the matching value in `cleanup`, so concurrent authorizations sharing a record
do not overwrite each other.

```rust,no_run
use acme_client2::{Dns01Challenge, Dns01Handler, Error};

struct DelegatedDns {
    // Your DNS API client and domain -> delegated record mapping.
}

impl Dns01Handler for DelegatedDns {
    async fn present(&self, challenge: &Dns01Challenge) -> Result<(), Error> {
        let target = format!("_acme-challenge.acme.{}", challenge.domain);
        let _value = &challenge.txt_value;
        let _ = target;
        // Add TXT record at `target` and wait for authoritative propagation.
        Ok(())
    }

    async fn cleanup(&self, challenge: &Dns01Challenge) -> Result<(), Error> {
        let target = format!("_acme-challenge.acme.{}", challenge.domain);
        let _value = &challenge.txt_value;
        let _ = target;
        // Remove only `_value` from `target`, succeeding if already absent.
        Ok(())
    }
}
```

### Cleanup guarantees

The library calls cleanup after success, failure, or its own issuance timeout,
including when publication only partially succeeds. Dropping the issuance future
or terminating the process prevents asynchronous cleanup, so challenge stores
should also enforce `challenge.expires_at`.

See [the Pebble integration test](https://github.com/ogital-net/acme-client2/blob/main/tests/pebble.rs)
for real HTTP-01 and DNS-01 handlers used against Pebble.

## Issue or renew

Restore the account and pass a wrapped handler (`Http01(&handler)` or
`Dns01(&handler)`) or a `ChallengeHandler` to `issue_certificate()`:

```rust,no_run
use acme_client2::{
    AccountCredentials, AcmeClient, Dns01, Dns01Handler, Error, Http01, Http01Handler,
    IssuedCertificate,
};

# #[cfg(feature = "default-transport")]
async fn issue_http(
    credentials: AccountCredentials,
    handler: &impl Http01Handler,
) -> Result<IssuedCertificate, Error> {
    let client = AcmeClient::new(
        "https://acme-staging-v02.api.letsencrypt.org/directory",
    )
    .await?;
    let account = client.restore_account(credentials)?;

    client
        .issue_certificate(&account, ["example.com"], &Http01(handler))
        .await
}

# #[cfg(feature = "default-transport")]
async fn issue_wildcard_dns(
    credentials: AccountCredentials,
    handler: &impl Dns01Handler,
) -> Result<IssuedCertificate, Error> {
    let client = AcmeClient::new(
        "https://acme-staging-v02.api.letsencrypt.org/directory",
    )
    .await?;
    let account = client.restore_account(credentials)?;

    client
        .issue_certificate(
            &account,
            ["example.com", "*.example.com"],
            &Dns01(handler),
        )
        .await
}
```

The result contains:

- `certificate_pem`: the PEM certificate chain, leaf first.
- `private_key_pem`: the matching private key in PKCS#8 PEM format.
- `not_after`: the leaf certificate's expiry time.

Every order generates a fresh certificate key, separate from the account key.
Account keys default to `KeyAlgorithm::EcdsaP256` (`AccountKey::generate_with`
selects `KeyAlgorithm::EcdsaP384`), and certificate keys default to
`KeyAlgorithm::EcdsaP384` (`AcmeClientBuilder::certificate_key_algorithm`
selects `KeyAlgorithm::EcdsaP256`). For CAs with pre-approved domain
authorizations (such as AWS ACM ACME), pass `&acme_client2::PreApproved` as the
challenge handler.
Your application is responsible for securely storing the result, updating its
TLS configuration, and scheduling renewal before `not_after`. Renewal uses the
same issuance call.

## Limits and errors

Use `AcmeClient::builder(directory_url)` to configure these defaults:

| Setting | Default |
| --- | --- |
| `request_timeout` | 30 seconds, also applied to each cleanup call |
| `issuance_timeout` | 10 minutes, excluding cleanup |
| `poll_interval` | 2 seconds |
| `certificate_key_algorithm` | `KeyAlgorithm::EcdsaP384` |

Request and issuance timeouts must be positive. Polling uses the larger of the
configured interval and the CA's `Retry-After` header (delay-seconds or
HTTP-date), capped at the issuance timeout. Responses are limited to 1 MiB.

The built-in transport verifies TLS with system root certificates. Use its
`danger_accept_invalid_certs()` option only with a local test CA. ACME URLs
must share the directory's origin unless you explicitly enable
`allow_cross_origin_urls()`.

Before returning a certificate, the client checks the leaf's DNS name, public
key, and expiry, and verifies each certificate's signature against the next
certificate in the chain. It does not check `notBefore` or establish trust in a
root certificate.

Errors retain their concrete types inside the boxed `Error` type. Non-success
HTTP responses can be inspected as `AcmeProblem`:

```rust
use acme_client2::{AcmeProblem, Error};

fn report(error: &Error) {
    if let Some(problem) = error.downcast_ref::<AcmeProblem>() {
        eprintln!("ACME HTTP {}: {}", problem.status, problem);
    } else {
        eprintln!("Certificate issuance failed: {error}");
    }
}
```

An issuance error takes precedence if cleanup also fails. Otherwise, a cleanup
failure is returned as the error. If issuance fails after finalization, the CA
may have issued a certificate whose private key the client discards; allow enough
time for the CA to finish.

## Tests

Run the local tests and documentation examples:

```sh
cargo test --locked
```

The Pebble tests perform issuance against a pinned local CA for both HTTP-01
and DNS-01 (including CNAME delegation and wildcard certificates). They require
Docker, curl, and an available port 5002:

```sh
sh scripts/test-pebble.sh
```

The script starts Pebble and `pebble-challtestsrv`, runs the integration tests,
and removes its containers, network, and temporary files when it exits.
