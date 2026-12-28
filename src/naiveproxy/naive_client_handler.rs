use std::io;

use async_trait::async_trait;
use base64::engine::{Engine as _, general_purpose::STANDARD as BASE64};
use http::{Method, Request, Version};
use log::debug;
use rand::RngExt;
use tokio::io::AsyncWriteExt;

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::http2::route_cache::RouteCache;
use crate::http2::stream::H2MultiStream;
use crate::socks_handler::write_location_to_vec;
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler, TcpClientSetupResult};
use crate::uot::{UOT_V2_MAGIC_ADDRESS, UotV2Stream};

use super::naive_padding_stream::{
    NaivePaddingStream, PaddingDirection, PaddingType, generate_padding_header,
};

/// Opens padded HTTP/2 CONNECT tunnels on shared connections.
pub struct NaiveProxyTcpClientHandler {
    /// Base64-encoded credentials for Basic Auth
    auth_header: String,
    /// Enable padding
    padding_enabled: bool,
    /// Enable UDP-over-TCP (UoT)
    udp_enabled: bool,
    sessions: RouteCache,
}

impl std::fmt::Debug for NaiveProxyTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveProxyTcpClientHandler")
            .field("padding_enabled", &self.padding_enabled)
            .field("udp_enabled", &self.udp_enabled)
            .finish()
    }
}

impl NaiveProxyTcpClientHandler {
    pub fn new(username: &str, password: &str, padding_enabled: bool) -> Self {
        let credentials = format!("{}:{}", username, password);
        let auth_header = format!("Basic {}", BASE64.encode(&credentials));

        Self {
            auth_header,
            padding_enabled,
            udp_enabled: true,
            sessions: RouteCache::new(None, true),
        }
    }

    pub fn with_udp(mut self, udp_enabled: bool) -> Self {
        self.udp_enabled = udp_enabled;
        self
    }

    fn check_udp_enabled(&self) -> io::Result<()> {
        if !self.udp_enabled {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP-over-TCP not enabled for NaiveProxy client",
            ));
        }
        Ok(())
    }

    fn request(&self, target: &NetLocation) -> io::Result<Request<()>> {
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(target.authority())
            .version(Version::HTTP_2)
            .header("proxy-authorization", &self.auth_header);
        if self.padding_enabled {
            let padding_len = rand::rng().random_range(16..=32);
            request = request
                .header("padding", generate_padding_header(padding_len))
                .header("padding-type-request", "1, 0");
        }
        request
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }

    fn result(
        &self,
        response: http::response::Parts,
        stream: H2MultiStream,
    ) -> io::Result<TcpClientSetupResult> {
        debug!(
            "NaiveProxy CONNECT response: status={}, headers={:?}",
            response.status, response.headers
        );
        if response.status != http::StatusCode::OK {
            return Err(io::Error::other(format!(
                "CONNECT failed with status: {}",
                response.status
            )));
        }

        let padding_type = if !self.padding_enabled {
            PaddingType::None
        } else if let Some(reply) = response.headers.get("padding-type-reply") {
            reply
                .to_str()
                .ok()
                .and_then(|reply| reply.trim().parse().ok())
                .and_then(PaddingType::from_u8)
                .unwrap_or(PaddingType::Variant1)
        } else if response.headers.contains_key("padding") {
            PaddingType::Variant1
        } else {
            PaddingType::None
        };
        let client_stream: Box<dyn AsyncStream> = if padding_type == PaddingType::None {
            Box::new(stream)
        } else {
            Box::new(NaivePaddingStream::new(
                stream,
                PaddingDirection::Client,
                padding_type,
            ))
        };
        Ok(TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }
}

fn build_uot_v2_request(target: &NetLocation) -> io::Result<Vec<u8>> {
    let addr = write_location_to_vec(target)?;
    let mut header = Vec::with_capacity(1 + addr.len());
    header.push(1);
    header.extend_from_slice(&addr);
    Ok(header)
}

#[async_trait]
impl TcpClientHandler for NaiveProxyTcpClientHandler {
    fn has_session_pool(&self) -> bool {
        true
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let (response, stream) = self
            .sessions
            .connect(transport, self.request(target.location())?)
            .await?;
        self.result(response, stream)
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        self.check_udp_enabled()?;
        let header = build_uot_v2_request(target.location())?;
        let destination = NetLocation::new(Address::Hostname(UOT_V2_MAGIC_ADDRESS.to_string()), 0);
        let (response, stream) = self
            .sessions
            .connect(transport, self.request(&destination)?)
            .await?;
        let mut client_stream = self.result(response, stream)?.client_stream;
        client_stream.write_all(&header).await?;
        client_stream.flush().await?;
        Ok(Box::new(UotV2Stream::new(client_stream)))
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let (response, stream) = self
            .sessions
            .connect_uncached(client_stream, self.request(remote_location.location())?)
            .await?;
        self.result(response, stream)
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_enabled
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        self.check_udp_enabled()?;
        let header = build_uot_v2_request(target.location())?;
        let destination = NetLocation::new(Address::Hostname(UOT_V2_MAGIC_ADDRESS.to_string()), 0);
        let (response, stream) = self
            .sessions
            .connect_uncached(client_stream, self.request(&destination)?)
            .await?;
        let mut client_stream = self.result(response, stream)?.client_stream;
        client_stream.write_all(&header).await?;
        client_stream.flush().await?;
        Ok(Box::new(UotV2Stream::new(client_stream)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, ReadBuf};

    use crate::async_stream::{
        AsyncFlushMessage, AsyncReadMessage, AsyncShutdownMessageExt, AsyncWriteMessage,
    };
    use crate::tcp::carrier_dialer::{CarrierDialer, RouteKey};

    #[derive(Debug)]
    struct Route(RouteKey);
    #[async_trait]
    impl CarrierDialer for Route {
        fn route_key(&self) -> &RouteKey {
            &self.0
        }

        async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
            panic!("unexpected dial on a test route")
        }
    }

    fn transport(key: u8, stream: Option<tokio::io::DuplexStream>) -> ClientTransport<'static> {
        ClientTransport {
            route: Arc::new(Route(RouteKey(vec![usize::from(key)]))),
            open: Box::pin(async move {
                Ok(
                    Box::new(stream.expect("test expected cached session reuse"))
                        as Box<dyn AsyncStream>,
                )
            }),
        }
    }

    fn target() -> ResolvedLocation {
        NetLocation::from_str("example.com:443", None)
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn udp_over_tcp_v2_round_trips_padded_and_rejects_when_disabled() {
        async fn send_msg<S: AsyncWriteMessage + AsyncFlushMessage + Unpin + ?Sized>(
            stream: &mut S,
            payload: &[u8],
        ) {
            std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, payload))
                .await
                .unwrap();
            std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx))
                .await
                .unwrap();
        }

        async fn recv_msg<S: AsyncReadMessage + Unpin + ?Sized>(stream: &mut S) -> Vec<u8> {
            let mut buf = [0u8; 64];
            let mut read_buf = ReadBuf::new(&mut buf);
            std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut read_buf))
                .await
                .unwrap();
            read_buf.filled().to_vec()
        }

        let disabled = NaiveProxyTcpClientHandler::new("user", "pass", true).with_udp(false);
        assert!(!disabled.supports_udp_over_tcp());
        let unopened = ClientTransport {
            route: Arc::new(Route(RouteKey(vec![9]))),
            open: Box::pin(async { panic!("disabled UoT must fail before dialing") }),
        };
        assert_eq!(
            disabled
                .connect_client_udp(unopened, target())
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Unsupported
        );
        let (unused, _peer) = tokio::io::duplex(64);
        assert_eq!(
            disabled
                .setup_client_udp_bidirectional(Box::new(unused), target())
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Unsupported
        );

        let handler = NaiveProxyTcpClientHandler::new("user", "pass", true);
        assert!(handler.supports_udp_over_tcp());

        let (client, peer) = tokio::io::duplex(16384);
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let server = tokio::spawn(async move {
            let mut h2 = h2::server::handshake(peer).await.unwrap();
            let mut tasks = tokio::task::JoinSet::new();
            while let Some(incoming) = h2.accept().await {
                let (request, mut respond) = incoming.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                assert_eq!(
                    request.uri().authority().unwrap().as_str(),
                    format!("{UOT_V2_MAGIC_ADDRESS}:0")
                );
                assert!(request.headers().contains_key("padding"));
                let send = respond
                    .send_response(
                        http::Response::builder()
                            .header("padding", generate_padding_header(32))
                            .header("padding-type-reply", "1")
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                tasks.spawn(async move {
                    let mut stream = NaivePaddingStream::new(
                        H2MultiStream::new(send, request.into_body()),
                        PaddingDirection::Server,
                        PaddingType::Variant1,
                    );
                    let is_connect = stream.read_u8().await.unwrap();
                    assert_eq!(is_connect, 1);
                    let mut reader = crate::stream_reader::StreamReader::new_with_buffer_size(64);
                    let dest = crate::socks_handler::read_location(&mut stream, &mut reader)
                        .await
                        .unwrap();
                    assert_eq!(dest.to_string(), "example.com:443");
                    let mut msg = UotV2Stream::new(stream);
                    let unparsed = reader.unparsed_data();
                    if !unparsed.is_empty() {
                        msg.feed_initial_read_data(unparsed).unwrap();
                    }
                    assert_eq!(recv_msg(&mut msg).await, b"ping-uot");
                    send_msg(&mut msg, b"pong-uot").await;
                    msg.shutdown_message().await.unwrap();
                });
            }
        });

        let mut msg = handler
            .connect_client_udp(transport(7, Some(client)), target())
            .await
            .unwrap();
        send_msg(&mut *msg, b"ping-uot").await;
        assert_eq!(recv_msg(&mut *msg).await, b"pong-uot");

        // Second UDP association on same route reuses the pooled H2 session without re-dialing.
        let mut second = handler
            .connect_client_udp(transport(7, None), target())
            .await
            .unwrap();
        send_msg(&mut *second, b"ping-uot").await;
        assert_eq!(recv_msg(&mut *second).await, b"pong-uot");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);

        drop(msg);
        drop(second);
        drop(handler);
        server.abort();
        let _ = server.await;
    }
}
