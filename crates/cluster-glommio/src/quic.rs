//! Zero-Tokio, `#![forbid(unsafe_code)]` single-port QUIC v1 encrypted priority
//! mux (`GlommioTransportKind::QuicMux`) built directly on
//! [`cluster_core::QuicMuxEngine`] and [`glommio::net::UdpSocket`].
//!
//! Uses **two independent unidirectional QUIC streams per peer** (priority
//! control stream for `SWIM`/`Raft` vs bulk stream for `Handoff`/`AppData`)
//! with pre-handshake CIDR/IP-family filtering and bounded connection limits.

use std::{
    net::SocketAddr,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub use cluster_core::ClusterQuicConfig as GlommioQuicConfig;
use cluster_core::{ControlEnvelope, InboundControl, PeerAddrFilter, QuicMuxEngine};
use futures_lite::future;
use glommio::{
    channels::local_channel::{LocalReceiver, LocalSender},
    net::UdpSocket,
    timer::sleep,
};

const MAX_UDP_PACKET_BYTES: usize = 65_535;

enum QuicWakeEvent {
    Udp(Option<(usize, SocketAddr)>),
    Outbound(Option<ControlEnvelope>),
    Timeout,
    Stop,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_glommio_quic_mux_driver(
    socket: Rc<UdpSocket>,
    quic_cfg: GlommioQuicConfig,
    outbound_rx: LocalReceiver<ControlEnvelope>,
    inbound_tx: LocalSender<InboundControl>,
    stop_rx: LocalReceiver<()>,
    shutdown: Arc<AtomicBool>,
    filter: PeerAddrFilter,
    max_frame_bytes: usize,
    priority_reserved_pct: u8,
    with_crc: bool,
) {
    let mut engine = QuicMuxEngine::new(
        quic_cfg,
        filter,
        max_frame_bytes,
        priority_reserved_pct,
        with_crc,
    );
    let mut rx_buf = vec![0u8; MAX_UDP_PACKET_BYTES];

    while !shutdown.load(Ordering::Acquire) {
        engine.drive(Instant::now(), |msg| {
            let _ = inbound_tx.try_send(msg);
        });
        while let Some((dest, bytes)) = engine.pop_tx_datagram() {
            let _ = socket.send_to(&bytes, dest).await;
        }

        let wait_dur = engine
            .next_timeout()
            .map_or(Duration::from_millis(25), |dl| {
                dl.saturating_duration_since(Instant::now())
                    .clamp(Duration::from_millis(1), Duration::from_millis(25))
            });

        let ev = future::or(
            future::or(
                async { QuicWakeEvent::Udp(socket.recv_from(&mut rx_buf).await.ok()) },
                async { QuicWakeEvent::Outbound(outbound_rx.recv().await) },
            ),
            future::or(
                async {
                    let _ = stop_rx.recv().await;
                    QuicWakeEvent::Stop
                },
                async {
                    sleep(wait_dur).await;
                    QuicWakeEvent::Timeout
                },
            ),
        )
        .await;

        match ev {
            QuicWakeEvent::Stop | QuicWakeEvent::Outbound(None) => break,
            QuicWakeEvent::Udp(Some((n, from))) => {
                engine.handle_inbound_datagram(Instant::now(), from, &rx_buf[..n]);
            }
            QuicWakeEvent::Udp(None) => {}
            QuicWakeEvent::Outbound(Some(env)) => {
                let now = Instant::now();
                engine.enqueue_outbound(now, env);
                while let Ok(more) = outbound_rx.try_recv() {
                    engine.enqueue_outbound(now, more);
                }
            }
            QuicWakeEvent::Timeout => {
                engine.handle_timeouts(Instant::now());
            }
        }
    }

    engine.close_all(Instant::now());
    while let Some((dest, bytes)) = engine.pop_tx_datagram() {
        let _ = socket.send_to(&bytes, dest).await;
    }
}
