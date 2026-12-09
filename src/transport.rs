use std::{future::Future, sync::Arc};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::combinators::UnsyncBoxBody;

use crate::Error;

/// A streaming HTTP response body. Use `http_body_util::BodyExt::boxed_unsync`
/// after mapping the body's error into [`Error`].
pub type HttpResponseBody = UnsyncBoxBody<Bytes, Error>;

/// Sends HTTP requests on behalf of the ACME client.
///
/// Send each request as supplied and return the original response, including
/// redirects and non-success statuses. Do not follow redirects or resend a
/// signed request once sent. The transport is responsible for TLS verification.
/// Return a streaming body so the ACME client can enforce its byte limit and
/// timeout without first buffering the response in the transport.
///
/// Cloning should be cheap and should share the underlying connection pool
/// where applicable, rather than opening new connections or creating a new pool.
///
/// With the `hyper` feature, `hyper_util::client::legacy::Client` implements
/// this trait when its request body can be constructed from [`Bytes`].
pub trait HttpTransport: Clone + Send + Sync {
    /// Send one request and return its response headers and streaming body.
    fn send(
        &self,
        request: Request<Bytes>,
    ) -> impl Future<Output = Result<Response<HttpResponseBody>, Error>> + Send;
}

impl<T: HttpTransport> HttpTransport for Arc<T> {
    async fn send(&self, request: Request<Bytes>) -> Result<Response<HttpResponseBody>, Error> {
        (**self).send(request).await
    }
}

#[cfg(feature = "hyper")]
impl<C, B> HttpTransport for hyper_util::client::legacy::Client<C, B>
where
    C: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
    B: http_body::Body + From<Bytes> + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Error>,
{
    async fn send(&self, request: Request<Bytes>) -> Result<Response<HttpResponseBody>, Error> {
        use http_body_util::BodyExt as _;

        let response = self.request(request.map(B::from)).await?;
        Ok(response.map(|body| body.map_err(Error::from).boxed_unsync()))
    }
}
