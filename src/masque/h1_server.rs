use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, Version, header};
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::address::NetLocation;
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::resources::{self, BudgetPermit};
use crate::routing::udp_relay::UdpRelay;

use super::connect::{self, ConnectH1Prep};
use super::connect_ip::{self, ConnectIpPrep, MasqueIpEngine, MasqueIpSessionLease};
use super::connect_udp::{self, ConnectUdpPrep};
use super::{CAPSULE_PROTOCOL_HEADER, MasqueConnCtx, MasqueServer, status_response};

struct H1UpgradedStream {
    io: Mutex<TokioIo<hyper::upgrade::Upgraded>>,
    peer: Option<SocketAddr>,
}

impl H1UpgradedStream {
    fn new(io: TokioIo<hyper::upgrade::Upgraded>, peer: SocketAddr) -> Self {
        Self {
            io: Mutex::new(io),
            peer: Some(peer),
        }
    }
}

impl AsyncRead for H1UpgradedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.io.get_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for H1UpgradedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.io.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.io.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.io.get_mut()).poll_shutdown(cx)
    }
}

impl AsyncPing for H1UpgradedStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for H1UpgradedStream {
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }
}

enum H1UpgradeAction {
    Connect {
        ctx: MasqueConnCtx,
        prep: ConnectH1Prep,
    },
    ConnectUdp {
        target: NetLocation,
        relay: UdpRelay,
    },
    ConnectIp {
        engine: Arc<MasqueIpEngine>,
        lease: MasqueIpSessionLease,
    },
}

struct PendingH1Upgrade {
    on_upgrade: hyper::upgrade::OnUpgrade,
    action: H1UpgradeAction,
    _permits: (BudgetPermit, BudgetPermit),
}

fn empty_status_response(resp: Response<()>) -> Response<Empty<Bytes>> {
    resp.map(|()| Empty::new())
}

fn status_empty(status: StatusCode) -> Response<Empty<Bytes>> {
    empty_status_response(status_response(status))
}

fn upgrade_ok_response(protocol: &'static str) -> Response<Empty<Bytes>> {
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, protocol)
        .header(CAPSULE_PROTOCOL_HEADER, "?1")
        .body(Empty::new())
        .expect("valid MASQUE upgrade response")
}

fn has_connection_upgrade(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONNECTION).iter().any(|value| {
        value.to_str().ok().is_some_and(|text| {
            text.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
}

fn extract_upgrade_protocol(headers: &HeaderMap) -> Option<String> {
    let mut tokens = headers.get_all(header::UPGRADE).iter().flat_map(|value| {
        value
            .to_str()
            .into_iter()
            .flat_map(|text| text.split(','))
            .map(str::trim)
            .filter(|token| !token.is_empty())
    });
    let first = tokens.next()?.to_ascii_lowercase();
    if tokens.next().is_some() {
        return None;
    }
    Some(first)
}

fn has_unexpected_body_headers(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return true;
    }
    headers
        .get_all(header::CONTENT_LENGTH)
        .iter()
        .any(|val| val.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) != Some(0))
}

fn request_head(req: &Request<Incoming>) -> Request<()> {
    Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version())
        .body(())
        .expect("valid request head")
}

async fn handle_h1_request(
    ctx: MasqueConnCtx,
    budget: Arc<resources::Budget>,
    pending_upgrade: Arc<Mutex<Option<PendingH1Upgrade>>>,
    mut req: Request<Incoming>,
) -> Result<Response<Empty<Bytes>>, Infallible> {
    if pending_upgrade.lock().is_some() {
        return Ok(status_empty(StatusCode::CONFLICT));
    }

    let Some(local_permit) = budget.acquire(1) else {
        return Ok(status_empty(StatusCode::SERVICE_UNAVAILABLE));
    };
    let Some(global_permit) = resources::try_stream() else {
        return Ok(status_empty(StatusCode::SERVICE_UNAVAILABLE));
    };
    let permits = (local_permit, global_permit);

    if *req.method() == Method::CONNECT {
        if has_unexpected_body_headers(req.headers()) {
            return Ok(status_empty(StatusCode::BAD_REQUEST));
        }
        if let Err(rejection) = ctx
            .auth
            .verify_headers(req.headers(), false, ctx.peer_authenticated_by_mtls)
            .await
        {
            return Ok(empty_status_response(rejection.into_response()));
        }
        let head = request_head(&req);
        let prep = connect::prepare_connect_h1(&ctx, &head).await;
        if let ConnectH1Prep::Reject(status) = prep {
            return Ok(status_empty(status));
        }
        let on_upgrade = hyper::upgrade::on(&mut req);
        *pending_upgrade.lock() = Some(PendingH1Upgrade {
            on_upgrade,
            action: H1UpgradeAction::Connect { ctx, prep },
            _permits: permits,
        });
        return Ok(status_empty(StatusCode::OK));
    }

    if *req.method() != Method::GET || !has_connection_upgrade(req.headers()) {
        return Ok(status_empty(StatusCode::NOT_FOUND));
    }

    let Some(protocol) = extract_upgrade_protocol(req.headers()) else {
        return Ok(status_empty(StatusCode::NOT_FOUND));
    };
    if !matches!(protocol.as_str(), "connect-udp" | "connect-ip") {
        return Ok(status_empty(StatusCode::NOT_FOUND));
    }

    if req.version() != Version::HTTP_11 || has_unexpected_body_headers(req.headers()) {
        return Ok(status_empty(StatusCode::BAD_REQUEST));
    }

    let allow_authorization = protocol == "connect-ip";
    let user = match ctx
        .auth
        .verify_headers(
            req.headers(),
            allow_authorization,
            ctx.peer_authenticated_by_mtls,
        )
        .await
    {
        Ok(user) => user,
        Err(rejection) => return Ok(empty_status_response(rejection.into_response())),
    };

    let head = request_head(&req);
    match protocol.as_str() {
        "connect-udp" => match connect_udp::prepare_connect_udp(&ctx, &head) {
            ConnectUdpPrep::Ready { target, relay } => {
                let on_upgrade = hyper::upgrade::on(&mut req);
                *pending_upgrade.lock() = Some(PendingH1Upgrade {
                    on_upgrade,
                    action: H1UpgradeAction::ConnectUdp { target, relay },
                    _permits: permits,
                });
                Ok(upgrade_ok_response("connect-udp"))
            }
            ConnectUdpPrep::Reject(status) => Ok(status_empty(status)),
        },
        "connect-ip" => {
            let owner = user.unwrap_or_else(|| ctx.peer.ip().to_string());
            match connect_ip::prepare_connect_ip(&ctx, &head, &owner).await {
                ConnectIpPrep::Ready { engine, lease } => {
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    *pending_upgrade.lock() = Some(PendingH1Upgrade {
                        on_upgrade,
                        action: H1UpgradeAction::ConnectIp { engine, lease },
                        _permits: permits,
                    });
                    Ok(upgrade_ok_response("connect-ip"))
                }
                ConnectIpPrep::Reject(resp) => Ok(empty_status_response(resp)),
            }
        }
        _ => Ok(status_empty(StatusCode::NOT_FOUND)),
    }
}

pub(crate) async fn serve_h1_stream<IO: AsyncStream + 'static>(
    server: &MasqueServer,
    stream: IO,
    peer: SocketAddr,
    peer_authenticated_by_mtls: bool,
) -> io::Result<()> {
    let ctx = server.conn_ctx(peer, peer_authenticated_by_mtls);
    let budget = server.connection_budget();
    let pending_upgrade: Arc<Mutex<Option<PendingH1Upgrade>>> = Arc::new(Mutex::new(None));

    let service = hyper::service::service_fn({
        let ctx = ctx.clone();
        let budget = budget.clone();
        let pending_upgrade = pending_upgrade.clone();
        move |req| handle_h1_request(ctx.clone(), budget.clone(), pending_upgrade.clone(), req)
    });

    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .max_buf_size(super::MAX_HEADER_BYTES as usize)
        .auto_date_header(false)
        .timer(TokioTimer::new())
        .header_read_timeout(super::IDLE_CONNECTION_TIMEOUT);

    builder
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await
        .map_err(io::Error::other)?;

    let Some(pending) = pending_upgrade.lock().take() else {
        return Ok(());
    };
    let _permits = pending._permits;
    let upgraded = pending.on_upgrade.await.map_err(io::Error::other)?;
    let io = TokioIo::new(upgraded);

    match pending.action {
        H1UpgradeAction::Connect { ctx, prep } => {
            let stream: Box<dyn AsyncStream> = Box::new(H1UpgradedStream::new(io, peer));
            connect::run_connect_h1(ctx, stream, prep).await
        }
        H1UpgradeAction::ConnectUdp { target, relay } => {
            connect_udp::run_connect_udp_h1(io, target, relay).await
        }
        H1UpgradeAction::ConnectIp { engine, lease } => {
            connect_ip::run_connect_ip_h1(io, engine, lease).await
        }
    }
}
