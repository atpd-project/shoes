//! SagerNet UDP-over-TCP (UoT) protocol implementation
//!
//! This module implements the sing-box UoT protocol for tunneling UDP over TCP.
//! It supports both V1 (legacy) and V2 formats.
//!
//! ## Protocol Versions
//!
//! ### UoT V1 (Legacy)
//! - Magic address: `sp.udp-over-tcp.arpa`
//! - Mode: Multi-destination (each packet includes its target address)
//! - Packet format: `[AddrParser address][length:u16be][data]`
//!
//! ### UoT V2
//! - Magic address: `sp.v2.udp-over-tcp.arpa`
//! - Request header: `[isConnect:u8][SOCKS5 address]`
//! - Two modes based on `isConnect` byte:
//!
//! #### V2 Connect Mode (isConnect=1)
//! - Single destination specified in request header
//! - Subsequent packets: `[length:u16be][data]` (no address per packet)
//! - Uses VlessMessageStream format
//!
//! #### V2 Non-Connect Mode (isConnect=0)
//! - Multi-destination mode (same as V1)
//! - Subsequent packets: `[AddrParser address][length:u16be][data]`
//!
//! ## Address Formats (IMPORTANT!)
//!
//! Two different address formats are used:
//!
//! ### SOCKS5 Format (used in V2 request header)
//! - 0x01: IPv4 (4 bytes)
//! - 0x03: Domain (1 byte length + domain)
//! - 0x04: IPv6 (16 bytes)
//!
//! ### AddrParser Format (used in V1/V2 packet payloads)
//! - 0x00: IPv4 (4 bytes)
//! - 0x01: IPv6 (16 bytes)
//! - 0x02: Domain (1 byte length + domain)

mod packet_address;
pub(crate) mod socks_addr;
pub mod uot_common;
mod uot_v1_server_stream;

pub(crate) use packet_address::PacketAddress;
pub use uot_v1_server_stream::{SocksPacketAddrStream, UotV1ServerStream};

/// UoT V2 connect mode stream - identical format to VlessMessageStream (length-prefixed u16be + data)
pub type UotV2Stream<S> = crate::vless::VlessMessageStream<S>;

/// Magic address used to signal UoT V1 mode (multi-destination)
pub const UOT_V1_MAGIC_ADDRESS: &str = "sp.udp-over-tcp.arpa";

/// Magic address used to signal UoT V2 mode (optional connect mode)
pub const UOT_V2_MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";

#[cfg(test)]
mod wire_vectors;

/// Returns whether `host` is a UoT V1 or V2 magic destination.
pub fn is_uot_magic_host(host: &str) -> bool {
    host == UOT_V1_MAGIC_ADDRESS || host == UOT_V2_MAGIC_ADDRESS
}

/// Wraps an established stream targeting a UoT magic destination into a
/// `MultiDirectionalUdp` (V1 or V2 non-connect) or `BidirectionalUdp` (V2 connect) result.
pub async fn setup_uot_server_stream<S: crate::async_stream::AsyncStream + 'static>(
    host: &str,
    mut stream: S,
    mut stream_reader: crate::stream_reader::StreamReader,
    udp_enabled: bool,
    need_initial_flush: bool,
    proxy_selector: std::sync::Arc<crate::client_proxy_selector::ClientProxySelector>,
) -> std::io::Result<crate::tcp::tcp_handler::TcpServerSetupResult> {
    if !udp_enabled {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "UDP-over-TCP is disabled",
        ));
    }
    if host == UOT_V1_MAGIC_ADDRESS {
        let mut uot_stream = UotV1ServerStream::new_uot(stream);
        let unparsed_data = stream_reader.unparsed_data();
        if !unparsed_data.is_empty() {
            uot_stream.feed_initial_data(unparsed_data);
        }
        return Ok(
            crate::tcp::tcp_handler::TcpServerSetupResult::MultiDirectionalUdp {
                stream: Box::new(uot_stream),
                need_initial_flush,
                proxy_selector,
            },
        );
    }
    if host == UOT_V2_MAGIC_ADDRESS {
        let is_connect = match stream_reader.read_u8(&mut stream).await? {
            0 => false,
            1 => true,
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid UoT v2 is_connect flag: {other}"),
                ));
            }
        };
        let destination =
            crate::socks_handler::read_location(&mut stream, &mut stream_reader).await?;
        let unparsed_data = stream_reader.unparsed_data();
        if is_connect {
            let mut uot_v2_stream = UotV2Stream::new(stream);
            if !unparsed_data.is_empty() {
                uot_v2_stream.feed_initial_read_data(unparsed_data)?;
            }
            return Ok(
                crate::tcp::tcp_handler::TcpServerSetupResult::BidirectionalUdp {
                    remote_location: destination,
                    stream: Box::new(uot_v2_stream),
                    need_initial_flush,
                    proxy_selector,
                },
            );
        }
        let mut uot_stream = UotV1ServerStream::new_uot(stream);
        if !unparsed_data.is_empty() {
            uot_stream.feed_initial_data(unparsed_data);
        }
        return Ok(
            crate::tcp::tcp_handler::TcpServerSetupResult::MultiDirectionalUdp {
                stream: Box::new(uot_stream),
                need_initial_flush,
                proxy_selector,
            },
        );
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("not a UoT magic address: {host}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    use crate::client_proxy_selector::ClientProxySelector;
    use crate::stream_reader::StreamReader;
    use crate::tcp::tcp_handler::TcpServerSetupResult;

    #[tokio::test]
    async fn setup_uot_server_stream_routes_v1_v2_connect_and_non_connect() {
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));

        let (s, _c) = tokio::io::duplex(256);
        let setup = setup_uot_server_stream(
            UOT_V1_MAGIC_ADDRESS,
            s,
            StreamReader::new_with_buffer_size(64),
            true,
            false,
            selector.clone(),
        )
        .await
        .unwrap();
        assert!(matches!(
            setup,
            TcpServerSetupResult::MultiDirectionalUdp { .. }
        ));

        for (is_connect, expect_bidi) in [(0u8, false), (1u8, true)] {
            let (s, mut c) = tokio::io::duplex(256);
            c.write_all(&[is_connect, 1, 8, 8, 8, 8, 0, 53])
                .await
                .unwrap();
            let setup = setup_uot_server_stream(
                UOT_V2_MAGIC_ADDRESS,
                s,
                StreamReader::new_with_buffer_size(64),
                true,
                false,
                selector.clone(),
            )
            .await
            .unwrap();
            match (expect_bidi, setup) {
                (
                    true,
                    TcpServerSetupResult::BidirectionalUdp {
                        remote_location, ..
                    },
                ) => {
                    assert_eq!(remote_location.to_string(), "8.8.8.8:53");
                }
                (false, TcpServerSetupResult::MultiDirectionalUdp { .. }) => {}
                _ => panic!("unexpected UoT setup result for is_connect={is_connect}"),
            }
        }

        for invalid_flag in [2u8, 255u8] {
            let (s, mut c) = tokio::io::duplex(256);
            c.write_all(&[invalid_flag, 1, 8, 8, 8, 8, 0, 53])
                .await
                .unwrap();
            let err = setup_uot_server_stream(
                UOT_V2_MAGIC_ADDRESS,
                s,
                StreamReader::new_with_buffer_size(64),
                true,
                false,
                selector.clone(),
            )
            .await
            .err()
            .expect("invalid is_connect flag must fail");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        }
    }
}
