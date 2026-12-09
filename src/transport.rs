use std::{future::Future, pin::Pin, sync::Arc};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::combinators::UnsyncBoxBody;

use crate::Error;

/// A streaming HTTP response body. Use `http_body_util::BodyExt::boxed_unsync`
/// after mapping the body's error into [`Error`].
pub type HttpResponseBody = UnsyncBoxBody<Bytes, Error>;

/// The future returned by an [`HttpTransport`].
pub type HttpTransportFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Response<HttpResponseBody>, Error>> + Send + 'a>>;

/// Sends HTTP requests on behalf of the ACME client.
///
/// Send each request as supplied and return the original response, including
/// redirects and non-success statuses. Do not follow redirects or resend a
/// signed request once sent. The transport is responsible for TLS verification.
/// Return a streaming body so the ACME client can enforce its byte limit and
/// timeout without first buffering the response in the transport.
///
/// With the `hyper` feature, `hyper_util::client::legacy::Client` implements
/// this trait when its request body can be constructed from [`Bytes`].
pub trait HttpTransport: Send + Sync {
    /// Send one request and return its response headers and streaming body.
    fn send(&self, request: Request<Bytes>) -> HttpTransportFuture<'_>;
}

impl<T: HttpTransport + ?Sized> HttpTransport for Arc<T> {
    fn send(&self, request: Request<Bytes>) -> HttpTransportFuture<'_> {
        (**self).send(request)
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
    fn send(&self, request: Request<Bytes>) -> HttpTransportFuture<'_> {
        use http_body_util::BodyExt as _;

        let response = self.request(request.map(B::from));
        Box::pin(async move {
            let response = response.await?;
            Ok(response.map(|body| body.map_err(Error::from).boxed_unsync()))
        })
    }
}
