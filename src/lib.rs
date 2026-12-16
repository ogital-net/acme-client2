#![doc = include_str!("../README.md")]
#![warn(missing_docs, missing_debug_implementations)]
#![deny(non_ascii_idents)]

mod challenge;
mod client;
mod json_value;
mod sha2;
mod transport;

use std::{fmt, time::SystemTime};

use base64_simd::{URL_SAFE, URL_SAFE_NO_PAD};
use certutils::{PrivateKey, SignatureAlgorithm};
use jose4rs::jws::AlgorithmIdentifier;
use simd_json::{BorrowedValue, OwnedValue, json, prelude::*};

use crate::json_value::parse_json_value;

pub use challenge::{
    Challenge, ChallengeHandler, ChallengeType, Dns01, Dns01Challenge, Dns01Handler, Http01,
    Http01Challenge, Http01Handler, PreApproved,
};
#[cfg(feature = "default-transport")]
pub use client::DefaultTransport;
pub use client::{AcmeClient, AcmeClientBuilder};
pub use transport::{HttpResponseBody, HttpTransport};

/// An error from the ACME server, transport, cryptography, or challenge handler.
///
/// Non-success HTTP responses can be inspected by downcasting to [`AcmeProblem`].
/// Other errors retain their original concrete types. See the [error-handling
/// example](crate#limits-and-errors).
pub type Error = Box<dyn std::error::Error + Send + Sync + 'static>;

/// A cryptographic key algorithm supported for account and certificate keys.
///
/// Account keys default to [`Self::EcdsaP256`] ([`AccountKey::generate`]) for
/// broad ACME interoperability, while per-order certificate keys default to
/// [`Self::EcdsaP384`] ([`AcmeClientBuilder::certificate_key_algorithm`]).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// ECDSA over NIST P-256 (`ES256` for ACME JWS).
    #[default]
    EcdsaP256,
    /// ECDSA over NIST P-384 (`ES384` for ACME JWS).
    EcdsaP384,
}

impl KeyAlgorithm {
    pub(crate) fn generate(self) -> Result<PrivateKey, Error> {
        let key = match self {
            Self::EcdsaP256 => PrivateKey::generate_p256()?,
            Self::EcdsaP384 => PrivateKey::generate_p384()?,
        };
        Ok(key)
    }

    pub(crate) fn from_signature_algorithm(algorithm: SignatureAlgorithm) -> Option<Self> {
        match algorithm {
            SignatureAlgorithm::EcdsaP256Sha256 => Some(Self::EcdsaP256),
            SignatureAlgorithm::EcdsaP384Sha384 => Some(Self::EcdsaP384),
            _ => None,
        }
    }
}

/// An ECDSA account signing key (P-256 or P-384). Persist it before
/// registering the account so a failed or interrupted registration can be
/// retried with the same identity.
///
/// Debug output redacts the key; PEM export must be treated as a secret.
///
/// # Examples
///
/// ```
/// use acme_client2::{AccountKey, Error, KeyAlgorithm};
///
/// let key = AccountKey::generate()?;
/// assert_eq!(key.algorithm(), KeyAlgorithm::EcdsaP256);
/// let pem = key.to_pkcs8_pem()?;
/// let restored = AccountKey::from_pkcs8_pem(&pem)?;
/// assert_eq!(restored.to_pkcs8_pem()?, pem);
/// # Ok::<(), Error>(())
/// ```
pub struct AccountKey {
    pub(crate) inner: PrivateKey,
    algorithm: KeyAlgorithm,
}

impl AccountKey {
    /// Generate a new account signing key using the default algorithm
    /// ([`KeyAlgorithm::EcdsaP256`]).
    ///
    /// Use [`Self::generate_with`] to select a different algorithm such as
    /// [`KeyAlgorithm::EcdsaP384`].
    ///
    /// # Errors
    ///
    /// Returns an error if cryptographic key generation fails.
    pub fn generate() -> Result<Self, Error> {
        Self::generate_with(KeyAlgorithm::default())
    }

    /// Generate a new account signing key with the specified algorithm.
    ///
    /// # Errors
    ///
    /// Returns an error if cryptographic key generation fails.
    pub fn generate_with(algorithm: KeyAlgorithm) -> Result<Self, Error> {
        Ok(Self {
            inner: algorithm.generate()?,
            algorithm,
        })
    }

    /// The algorithm used by this account signing key.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// Restore a P-256 or P-384 account signing key from PKCS#8 PEM.
    ///
    /// # Errors
    ///
    /// Returns an error if the PEM cannot be decoded or the key is unsupported.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        let inner = PrivateKey::from_pkcs8_pem(pem)?;
        let algorithm =
            KeyAlgorithm::from_signature_algorithm(inner.algorithm()).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "ACME account keys must use ECDSA P-256 or P-384",
                )
            })?;
        Ok(Self { inner, algorithm })
    }

    /// Export the private key. Store this securely; it controls the CA account.
    ///
    /// # Errors
    ///
    /// Returns an error if the cryptographic backend cannot encode the key.
    pub fn to_pkcs8_pem(&self) -> Result<String, Error> {
        Ok(self.inner.to_pkcs8_pem()?)
    }
}

impl fmt::Debug for AccountKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountKey")
            .field("algorithm", &self.algorithm)
            .field("private_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// An HMAC JWS algorithm used for External Account Binding
/// (RFC 8555 Section 7.3.4).
///
/// Defaults to [`Self::Hs256`]. Per RFC 7518 Section 3.2, the HMAC key must be
/// at least as long as the hash output (32 bytes for `HS256`, 48 bytes for
/// `HS384`, 64 bytes for `HS512`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum HmacAlgorithm {
    /// HMAC using SHA-256 (`HS256`).
    #[default]
    Hs256,
    /// HMAC using SHA-384 (`HS384`).
    Hs384,
    /// HMAC using SHA-512 (`HS512`).
    Hs512,
}

impl HmacAlgorithm {
    /// The JOSE algorithm identifier (`HS256`, `HS384`, or `HS512`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
        }
    }

    pub(crate) fn to_jose(self) -> AlgorithmIdentifier {
        match self {
            Self::Hs256 => AlgorithmIdentifier::HmacSha256,
            Self::Hs384 => AlgorithmIdentifier::HmacSha384,
            Self::Hs512 => AlgorithmIdentifier::HmacSha512,
        }
    }
}

impl fmt::Display for HmacAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl AsRef<str> for HmacAlgorithm {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// External Account Binding (EAB) credentials supplied by a CA to associate a
/// new ACME account with an existing external account (RFC 8555 Section 7.3.4).
///
/// Debug output redacts the HMAC key.
///
/// # Examples
///
/// ```
/// use acme_client2::{Error, ExternalAccountBinding, HmacAlgorithm};
///
/// let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 zero bytes, base64url
/// let eab = ExternalAccountBinding::from_base64url("kid-1", key)?;
/// assert_eq!(eab.key_id(), "kid-1");
/// assert_eq!(eab.algorithm(), HmacAlgorithm::Hs256);
/// # Ok::<(), Error>(())
/// ```
#[derive(Clone)]
pub struct ExternalAccountBinding {
    pub(crate) kid: String,
    pub(crate) hmac_key: Vec<u8>,
    pub(crate) algorithm: HmacAlgorithm,
}

impl ExternalAccountBinding {
    /// Create EAB credentials from a CA-assigned key identifier and raw HMAC
    /// key bytes, defaulting to [`HmacAlgorithm::Hs256`].
    ///
    /// # Errors
    ///
    /// Returns an error if `kid` or `hmac_key` is empty.
    pub fn from_bytes(kid: impl Into<String>, hmac_key: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let kid = kid.into();
        let hmac_key = hmac_key.into();
        if kid.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ACME EAB key identifier must not be empty",
            )
            .into());
        }
        if hmac_key.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ACME EAB HMAC key must not be empty",
            )
            .into());
        }
        Ok(Self {
            kid,
            hmac_key,
            algorithm: HmacAlgorithm::default(),
        })
    }

    /// Create EAB credentials from a CA-assigned key identifier and a
    /// base64url-encoded HMAC key (with or without `=` padding), defaulting to
    /// [`HmacAlgorithm::Hs256`].
    ///
    /// # Errors
    ///
    /// Returns an error if `kid` is empty, `hmac_key` is not valid base64url,
    /// or the decoded key is empty.
    pub fn from_base64url(kid: impl Into<String>, hmac_key: &str) -> Result<Self, Error> {
        let decoded = if hmac_key.contains('=') {
            URL_SAFE.decode_to_vec(hmac_key.as_bytes())
        } else {
            URL_SAFE_NO_PAD.decode_to_vec(hmac_key.as_bytes())
        }?;
        Self::from_bytes(kid, decoded)
    }

    /// Select the HMAC algorithm used to sign the EAB JWS.
    /// Defaults to [`HmacAlgorithm::Hs256`].
    #[must_use]
    pub fn with_algorithm(mut self, algorithm: HmacAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// The CA-assigned EAB key identifier (`kid`).
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.kid
    }

    /// The HMAC algorithm used to sign the EAB JWS.
    #[must_use]
    pub fn algorithm(&self) -> HmacAlgorithm {
        self.algorithm
    }
}

impl Drop for ExternalAccountBinding {
    fn drop(&mut self) {
        if !self.hmac_key.is_empty() {
            // SAFETY: `self.hmac_key` is a valid mutable allocation of length
            // `self.hmac_key.len()` owned exclusively by `self`.
            unsafe {
                aws_lc_sys::OPENSSL_cleanse(self.hmac_key.as_mut_ptr().cast(), self.hmac_key.len());
            }
        }
    }
}

impl fmt::Debug for ExternalAccountBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalAccountBinding")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("hmac_key", &"[redacted]")
            .finish()
    }
}

/// Options sent to the CA when registering an account.
///
/// # Examples
///
/// ```
/// use acme_client2::AccountOptions;
///
/// let options = AccountOptions::new()
///     .contact("mailto:admin@example.com")
///     .agree_to_terms_of_service();
/// assert_eq!(options.contacts(), ["mailto:admin@example.com"]);
/// assert!(options.terms_of_service_agreed());
/// ```
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct AccountOptions {
    contact: Vec<String>,
    terms_of_service_agreed: bool,
    pub(crate) external_account_binding: Option<ExternalAccountBinding>,
}

impl AccountOptions {
    /// Options with no contacts and without agreement to the CA's terms.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a contact URI, for example `mailto:admin@example.com`.
    pub fn contact(mut self, uri: impl Into<String>) -> Self {
        self.contact.push(uri.into());
        self
    }

    /// Explicitly agree to the CA's terms of service. Review the terms from
    /// [`AcmeClient::terms_of_service_url`] first.
    pub fn agree_to_terms_of_service(mut self) -> Self {
        self.terms_of_service_agreed = true;
        self
    }

    /// Attach External Account Binding (EAB) credentials for CAs that require
    /// linking the new ACME account to an external account.
    pub fn external_account_binding(mut self, binding: ExternalAccountBinding) -> Self {
        self.external_account_binding = Some(binding);
        self
    }

    /// The contact URIs, in the order they were added.
    #[must_use]
    pub fn contacts(&self) -> &[String] {
        &self.contact
    }

    /// Whether the CA's terms of service are agreed to; defaults to false.
    #[must_use]
    pub fn terms_of_service_agreed(&self) -> bool {
        self.terms_of_service_agreed
    }

    pub(crate) fn to_json_bytes(&self, eab_jws: Option<OwnedValue>) -> Vec<u8> {
        let mut object = json!({
            "termsOfServiceAgreed": self.terms_of_service_agreed,
        });
        if !self.contact.is_empty() {
            let contacts: Vec<OwnedValue> = self
                .contact
                .iter()
                .map(|uri| OwnedValue::from(uri.as_str()))
                .collect();
            let _ = object.insert("contact", OwnedValue::from(contacts));
        }
        if let Some(eab_jws) = eab_jws {
            let _ = object.insert("externalAccountBinding", eab_jws);
        }
        object.encode().into_bytes()
    }
}

/// Serializable account state. Treat the entire value as a secret.
///
/// The directory URL binds the account to its CA environment, preventing
/// accidental reuse of staging credentials with a production directory.
/// Persist as JSON with [`Self::to_json`] / [`Self::from_json`], or store the
/// public fields directly in your own secret store.
///
/// # Examples
///
/// ```
/// use acme_client2::{AccountCredentials, Error};
///
/// let credentials = AccountCredentials {
///     directory_url: "https://ca.example/directory".into(),
///     account_url: "https://ca.example/account/1".into(),
///     private_key_pem: "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n".into(),
/// };
/// let encoded = credentials.to_json();
/// let decoded = AccountCredentials::from_json(&encoded)?;
/// assert_eq!(decoded.directory_url, credentials.directory_url);
/// assert_eq!(decoded.account_url, credentials.account_url);
/// assert_eq!(decoded.private_key_pem, credentials.private_key_pem);
/// # Ok::<(), Error>(())
/// ```
#[derive(Clone)]
pub struct AccountCredentials {
    /// The exact directory URL used to create this account.
    pub directory_url: String,
    /// The account resource URL assigned by the CA.
    pub account_url: String,
    /// The secret account signing key, encoded as PKCS#8 PEM.
    pub private_key_pem: String,
}

impl AccountCredentials {
    /// Serialize these credentials as a JSON object. Store the output securely;
    /// it contains the account private key.
    #[must_use]
    pub fn to_json(&self) -> String {
        json!({
            "directory_url": self.directory_url.as_str(),
            "account_url": self.account_url.as_str(),
            "private_key_pem": self.private_key_pem.as_str(),
        })
        .encode()
    }

    /// Deserialize credentials previously produced by [`Self::to_json`].
    ///
    /// # Errors
    ///
    /// Returns an error if `json` is not a valid JSON object containing string
    /// `directory_url`, `account_url`, and `private_key_pem` fields.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let mut bytes = json.as_bytes().to_vec();
        let value = parse_json_value(&mut bytes)?;
        let required = |field: &str| -> Result<String, Error> {
            match value.get(field) {
                Some(BorrowedValue::String(text)) => Ok(text.as_ref().to_owned()),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("ACME account credentials missing string field '{field}'"),
                )
                .into()),
            }
        };
        if !value.is_object() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ACME account credentials must be a JSON object",
            )
            .into());
        }
        Ok(Self {
            directory_url: required("directory_url")?,
            account_url: required("account_url")?,
            private_key_pem: required("private_key_pem")?,
        })
    }
}

impl fmt::Debug for AccountCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountCredentials")
            .field("directory_url", &self.directory_url)
            .field("account_url", &self.account_url)
            .field("private_key_pem", &"[redacted]")
            .finish()
    }
}

/// A registered account, restored or created through an [`AcmeClient`].
#[derive(Debug)]
pub struct Account {
    pub(crate) key: AccountKey,
    pub(crate) url: String,
    pub(crate) directory_url: String,
}

impl Account {
    /// The account resource URL assigned by the CA.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Export the state needed by [`AcmeClient::restore_account`].
    ///
    /// # Errors
    ///
    /// Returns an error if the account private key cannot be encoded as PEM.
    pub fn credentials(&self) -> Result<AccountCredentials, Error> {
        Ok(AccountCredentials {
            directory_url: self.directory_url.clone(),
            account_url: self.url.clone(),
            private_key_pem: self.key.to_pkcs8_pem()?,
        })
    }
}

/// A validated PEM certificate chain and its matching PKCS#8 private key.
///
/// No files are written and no TLS listener is reconfigured by the library.
/// Debug output redacts the private key and omits the potentially large chain.
pub struct IssuedCertificate {
    /// The PEM certificate chain, with the leaf first.
    pub certificate_pem: String,
    /// The matching secret private key, encoded as PKCS#8 PEM.
    pub private_key_pem: String,
    /// The leaf certificate's expiry time, for renewal scheduling.
    pub not_after: SystemTime,
}

impl fmt::Debug for IssuedCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IssuedCertificate")
            .field("private_key_pem", &"[redacted]")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// A non-success HTTP response from an ACME endpoint.
///
/// Available by downcasting [`Error`]. `problem_type` and `detail` are populated
/// when the response contains an ACME problem document.
#[derive(Debug)]
pub struct AcmeProblem {
    /// The HTTP response status code.
    pub status: u16,
    /// The problem type URI, if a problem document was returned.
    pub problem_type: Option<String>,
    /// The server's explanation, if provided in the problem document.
    pub detail: Option<String>,
    /// The complete response body, decoded with replacement for invalid UTF-8.
    pub body: String,
}

impl fmt::Display for AcmeProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MAX_CHARS: usize = 512;
        let message = match (&self.problem_type, &self.detail) {
            (Some(kind), Some(detail)) => format!("{kind}: {detail}"),
            (Some(text), None) | (None, Some(text)) => text.clone(),
            (None, None) => self.body.clone(),
        };
        match message.char_indices().nth(MAX_CHARS) {
            Some((end, _)) => write!(
                formatter,
                "ACME server returned {}: {}...",
                self.status,
                &message[..end]
            ),
            None => write!(formatter, "ACME server returned {}: {message}", self.status),
        }
    }
}

impl std::error::Error for AcmeProblem {}
