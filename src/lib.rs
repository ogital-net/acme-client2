#![doc = include_str!("../README.md")]
#![warn(missing_docs, missing_debug_implementations)]
#![deny(non_ascii_idents)]

mod challenge;
mod client;
mod sha2;
mod transport;

use std::{fmt, time::SystemTime};

use certutils::{PrivateKey, SignatureAlgorithm};
use serde::{Deserialize, Serialize};

pub use challenge::{
    Challenge, ChallengeHandler, ChallengeType, Dns01, Dns01Challenge, Dns01Handler, Http01,
    Http01Challenge, Http01Handler,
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
/// Defaults to [`Self::EcdsaP256`] for broad ACME and TLS interoperability.
/// Use [`Self::EcdsaP384`] with [`AccountKey::generate_with`] or
/// [`AcmeClientBuilder::certificate_key_algorithm`] when P-384 keys are desired.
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
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
#[must_use]
pub struct AccountOptions {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    contact: Vec<String>,
    terms_of_service_agreed: bool,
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
}

/// Serializable account state. Treat the entire value as a secret.
///
/// The directory URL binds the account to its CA environment, preventing
/// accidental reuse of staging credentials with a production directory.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountCredentials {
    /// The exact directory URL used to create this account.
    pub directory_url: String,
    /// The account resource URL assigned by the CA.
    pub account_url: String,
    /// The secret account signing key, encoded as PKCS#8 PEM.
    pub private_key_pem: String,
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
