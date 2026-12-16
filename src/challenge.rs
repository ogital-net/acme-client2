use std::{fmt, future::Future, sync::Arc, time::SystemTime};

use crate::Error;

/// A challenge method implemented by this version of the client.
///
/// Additional methods can be added in future versions. Handlers should reject
/// methods they do not recognize in [`ChallengeHandler::supports`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ChallengeType {
    /// Serve a key authorization over HTTP on the identifier's port 80.
    Http01,
    /// Publish a SHA-256 key-authorization digest in a DNS TXT record.
    Dns01,
}

impl ChallengeType {
    /// The challenge type used by the ACME protocol.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
        }
    }

    pub(crate) fn from_acme(value: &str) -> Option<Self> {
        match value {
            "http-01" => Some(Self::Http01),
            "dns-01" => Some(Self::Dns01),
            _ => None,
        }
    }
}

impl fmt::Display for ChallengeType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl AsRef<str> for ChallengeType {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Method-specific material to publish before the CA validates a challenge.
///
/// Future methods will have their own variants and payloads, without changing
/// the [`ChallengeHandler`] lifecycle or the certificate issuance API.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Challenge {
    /// The response to serve for an HTTP-01 challenge.
    Http01(Http01Challenge),
    /// The TXT record material to publish for a DNS-01 challenge.
    Dns01(Dns01Challenge),
}

impl Challenge {
    /// The method needed to publish this challenge.
    #[must_use]
    pub fn challenge_type(&self) -> ChallengeType {
        match self {
            Self::Http01(_) => ChallengeType::Http01,
            Self::Dns01(_) => ChallengeType::Dns01,
        }
    }
}

impl From<Http01Challenge> for Challenge {
    fn from(challenge: Http01Challenge) -> Self {
        Self::Http01(challenge)
    }
}

impl From<Dns01Challenge> for Challenge {
    fn from(challenge: Dns01Challenge) -> Self {
        Self::Dns01(challenge)
    }
}

/// Application-owned publication and removal for supported challenge methods.
///
/// The client selects the first CA-offered challenge implemented by both the
/// library and the handler. Unknown or unsupported methods are skipped; if none
/// remain, issuance fails before publication or acknowledgement.
///
/// `present` must return only after the challenge is available to the CA.
/// `cleanup` must be idempotent: it is also called when `present` fails or times
/// out after partially publishing a challenge. The same challenge data is used
/// for publication and cleanup.
///
/// Issuance attempts cleanup on success, error, and its own timeout. Dropping
/// the issuance future or terminating the process cannot run async cleanup,
/// so handlers should also expire stored challenges.
///
/// Implement this trait directly for method-aware dispatch across multiple
/// challenge types, or implement [`Http01Handler`] / [`Dns01Handler`] and wrap
/// the handler in [`Http01`] / [`Dns01`].
///
/// This trait uses static dispatch and is not dyn-compatible. Use a concrete
/// handler (which may dispatch to multiple backends internally), not a trait
/// object. See the [challenge integration examples](crate#publish-challenges).
pub trait ChallengeHandler: Sync {
    /// Whether this handler can publish and clean up the given method.
    /// Return false for unrecognized methods.
    fn supports(&self, challenge_type: ChallengeType) -> bool;

    /// Publish the supplied material and wait until it is available to the CA.
    ///
    /// # Errors
    ///
    /// Return an error if publication fails or the method is unsupported. Cleanup
    /// will still be attempted, so partial publication must be removable.
    fn present(&self, challenge: &Challenge) -> impl Future<Output = Result<(), Error>> + Send;

    /// Remove previously published material; repeated removal should succeed.
    ///
    /// # Errors
    ///
    /// Return an error if the published material cannot be removed. An issuance
    /// error takes precedence over this error when both operations fail.
    fn cleanup(&self, challenge: &Challenge) -> impl Future<Output = Result<(), Error>> + Send;
}

impl<H: ChallengeHandler + ?Sized> ChallengeHandler for &H {
    fn supports(&self, challenge_type: ChallengeType) -> bool {
        (**self).supports(challenge_type)
    }

    fn present(&self, challenge: &Challenge) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).present(challenge)
    }

    fn cleanup(&self, challenge: &Challenge) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).cleanup(challenge)
    }
}

impl<H: ChallengeHandler + Send + ?Sized> ChallengeHandler for Arc<H> {
    fn supports(&self, challenge_type: ChallengeType) -> bool {
        (**self).supports(challenge_type)
    }

    fn present(&self, challenge: &Challenge) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).present(challenge)
    }

    fn cleanup(&self, challenge: &Challenge) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).cleanup(challenge)
    }
}

/// An HTTP-01 response to publish before the CA is asked to validate it.
#[derive(Clone, Debug)]
pub struct Http01Challenge {
    /// The DNS identifier being validated.
    pub domain: String,
    /// The exact URL-safe token supplied by the CA.
    pub token: String,
    /// Exact response body, without JSON encoding or additional quoting.
    pub key_authorization: String,
    /// Suggested storage expiry, matching the issuance deadline.
    pub expires_at: SystemTime,
}

impl Http01Challenge {
    /// The HTTP path the CA will request on port 80 of [`Self::domain`].
    #[must_use]
    pub fn path(&self) -> String {
        format!("/.well-known/acme-challenge/{}", self.token)
    }
}

/// HTTP-01-only interface for challenge publication and removal.
///
/// Wrap an implementor in [`Http01`] to pass it to
/// [`crate::AcmeClient::issue_certificate`]. A type may implement both
/// `Http01Handler` and [`Dns01Handler`], selecting the method per order with
/// [`Http01`] or [`Dns01`].
///
/// `present` must return only after the response is publicly available. Serve
/// the exact path from [`Http01Challenge::path`] with the key authorization as
/// a `text/plain` body. `cleanup` should be idempotent: it is also called when
/// `present` fails or times out after partially publishing a challenge.
///
/// Issuance always attempts cleanup on success, error, and its own timeout.
/// Dropping the issuance future or terminating the process cannot run async
/// cleanup, so handlers should also expire stored challenges.
///
/// Like [`ChallengeHandler`], this trait uses static dispatch and is not
/// dyn-compatible. See the [HTTP-01 example](crate#publish-challenges).
pub trait Http01Handler: Sync {
    /// Make the HTTP-01 response available on the challenge's exact path.
    ///
    /// # Errors
    ///
    /// Return an error if publication fails. Cleanup is attempted even when
    /// publication only partially succeeds.
    fn present(
        &self,
        challenge: &Http01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// Remove the HTTP-01 response, succeeding if it is already absent.
    ///
    /// # Errors
    ///
    /// Return an error if removal fails. An issuance error takes precedence over
    /// a cleanup error when both operations fail.
    fn cleanup(
        &self,
        challenge: &Http01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

impl<H: Http01Handler + ?Sized> Http01Handler for &H {
    fn present(
        &self,
        challenge: &Http01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).present(challenge)
    }

    fn cleanup(
        &self,
        challenge: &Http01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).cleanup(challenge)
    }
}

impl<H: Http01Handler + Send + ?Sized> Http01Handler for Arc<H> {
    fn present(
        &self,
        challenge: &Http01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).present(challenge)
    }

    fn cleanup(
        &self,
        challenge: &Http01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).cleanup(challenge)
    }
}

/// Adapts an [`Http01Handler`] into a [`ChallengeHandler`] that accepts only
/// [`ChallengeType::Http01`].
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
pub struct Http01<H: ?Sized>(pub H);

impl<H> Http01<H> {
    /// Wrap an HTTP-01 handler.
    pub fn new(handler: H) -> Self {
        Self(handler)
    }

    /// Unwrap the underlying handler.
    pub fn into_inner(self) -> H {
        self.0
    }
}

impl<H: ?Sized> Http01<H> {
    /// Borrow the underlying handler.
    pub fn inner(&self) -> &H {
        &self.0
    }
}

impl<H: Http01Handler + ?Sized> ChallengeHandler for Http01<H> {
    fn supports(&self, challenge_type: ChallengeType) -> bool {
        matches!(challenge_type, ChallengeType::Http01)
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Error> {
        match challenge {
            Challenge::Http01(challenge) => self.0.present(challenge).await,
            other => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "HTTP-01 handler does not support {} challenges",
                    other.challenge_type()
                ),
            )
            .into()),
        }
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Error> {
        match challenge {
            Challenge::Http01(challenge) => self.0.cleanup(challenge).await,
            other => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "HTTP-01 handler does not support {} challenges",
                    other.challenge_type()
                ),
            )
            .into()),
        }
    }
}

/// A DNS-01 TXT record to publish before the CA is asked to validate it.
///
/// The CA queries [`Self::record_name`] (`_acme-challenge.<domain>`) for a TXT
/// record containing [`Self::txt_value`], following any `CNAME` records in DNS.
/// Applications using CNAME delegation (for example pointing
/// `_acme-challenge.example.com` to `_acme-challenge.acme.example.com`) can map
/// [`Self::domain`] or [`Self::record_name`] to the delegated target record in
/// their [`Dns01Handler`] without touching the primary zone.
#[derive(Clone, Debug)]
pub struct Dns01Challenge {
    /// The DNS identifier being validated (for wildcard orders such as
    /// `*.example.com`, this is the base domain `example.com`).
    pub domain: String,
    /// Whether this authorization is for a wildcard identifier (`*.<domain>`).
    pub wildcard: bool,
    /// The exact URL-safe token supplied by the CA.
    pub token: String,
    /// Exact TXT record value (`base64url(SHA-256(key_authorization))` without
    /// padding).
    pub txt_value: String,
    /// Suggested record expiry, matching the issuance deadline.
    pub expires_at: SystemTime,
}

impl Dns01Challenge {
    /// The DNS record name the CA will query (`_acme-challenge.<domain>`).
    #[must_use]
    pub fn record_name(&self) -> String {
        format!("_acme-challenge.{}", self.domain)
    }
}

/// DNS-01-only interface for challenge publication and removal.
///
/// Wrap an implementor in [`Dns01`] to pass it to
/// [`crate::AcmeClient::issue_certificate`]. A type may implement both
/// `Dns01Handler` and [`Http01Handler`], selecting the method per order with
/// [`Dns01`] or [`Http01`].
///
/// `present` should add a TXT record containing [`Dns01Challenge::txt_value`]
/// without removing unrelated TXT values at the same name, and return only
/// after authoritative nameservers serve the record. `cleanup` should remove
/// only that specific [`Dns01Challenge::txt_value`] and succeed if it is
/// already absent; it is also called when `present` fails or times out after
/// partially publishing a record.
///
/// Applications using CNAME delegation can publish [`Dns01Challenge::txt_value`]
/// at the delegated target record corresponding to [`Dns01Challenge::domain`]
/// or [`Dns01Challenge::record_name`]; the CA follows the CNAME automatically.
///
/// Like [`ChallengeHandler`], this trait uses static dispatch and is not
/// dyn-compatible. See the [DNS-01 example](crate#publish-challenges).
pub trait Dns01Handler: Sync {
    /// Publish the TXT record and wait until it is visible to the CA.
    ///
    /// # Errors
    ///
    /// Return an error if publication fails. Cleanup is attempted even when
    /// publication only partially succeeds.
    fn present(&self, challenge: &Dns01Challenge)
    -> impl Future<Output = Result<(), Error>> + Send;

    /// Remove the published TXT value, succeeding if it is already absent.
    ///
    /// # Errors
    ///
    /// Return an error if removal fails. An issuance error takes precedence over
    /// a cleanup error when both operations fail.
    fn cleanup(&self, challenge: &Dns01Challenge)
    -> impl Future<Output = Result<(), Error>> + Send;
}

impl<H: Dns01Handler + ?Sized> Dns01Handler for &H {
    fn present(
        &self,
        challenge: &Dns01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).present(challenge)
    }

    fn cleanup(
        &self,
        challenge: &Dns01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).cleanup(challenge)
    }
}

impl<H: Dns01Handler + Send + ?Sized> Dns01Handler for Arc<H> {
    fn present(
        &self,
        challenge: &Dns01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).present(challenge)
    }

    fn cleanup(
        &self,
        challenge: &Dns01Challenge,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        (**self).cleanup(challenge)
    }
}

/// Adapts a [`Dns01Handler`] into a [`ChallengeHandler`] that accepts only
/// [`ChallengeType::Dns01`].
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
pub struct Dns01<H: ?Sized>(pub H);

impl<H> Dns01<H> {
    /// Wrap a DNS-01 handler.
    pub fn new(handler: H) -> Self {
        Self(handler)
    }

    /// Unwrap the underlying handler.
    pub fn into_inner(self) -> H {
        self.0
    }
}

impl<H: ?Sized> Dns01<H> {
    /// Borrow the underlying handler.
    pub fn inner(&self) -> &H {
        &self.0
    }
}

impl<H: Dns01Handler + ?Sized> ChallengeHandler for Dns01<H> {
    fn supports(&self, challenge_type: ChallengeType) -> bool {
        matches!(challenge_type, ChallengeType::Dns01)
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Error> {
        match challenge {
            Challenge::Dns01(challenge) => self.0.present(challenge).await,
            other => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "DNS-01 handler does not support {} challenges",
                    other.challenge_type()
                ),
            )
            .into()),
        }
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Error> {
        match challenge {
            Challenge::Dns01(challenge) => self.0.cleanup(challenge).await,
            other => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "DNS-01 handler does not support {} challenges",
                    other.challenge_type()
                ),
            )
            .into()),
        }
    }
}

/// A [`ChallengeHandler`] for CAs with pre-approved domain authorizations (such
/// as AWS ACM ACME) that never require live challenge publication.
///
/// Advertises no supported challenge methods. Authorizations that are already
/// `valid` succeed without challenge publication; any `pending` authorization
/// fails with an unsupported-challenge error before anything is acknowledged.
#[derive(Clone, Copy, Debug, Default)]
pub struct PreApproved;

impl ChallengeHandler for PreApproved {
    fn supports(&self, _challenge_type: ChallengeType) -> bool {
        false
    }

    fn present(&self, challenge: &Challenge) -> impl Future<Output = Result<(), Error>> + Send {
        std::future::ready(Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "pre-approved handler cannot publish {} challenges",
                challenge.challenge_type()
            ),
        )
        .into()))
    }

    fn cleanup(&self, _challenge: &Challenge) -> impl Future<Output = Result<(), Error>> + Send {
        std::future::ready(Ok(()))
    }
}
