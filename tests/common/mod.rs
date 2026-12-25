#![allow(dead_code)]

use std::cell::Cell;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Once;
use std::time::{Duration, Instant};

use bytes::Bytes;
use sctp_proto::Association;
use sctp_proto::AssociationHandle;
use sctp_proto::ClientConfig;
use sctp_proto::DatagramEvent;
use sctp_proto::Endpoint;
use sctp_proto::EndpointConfig;
use sctp_proto::Event;
use sctp_proto::Payload;
use sctp_proto::PayloadProtocolIdentifier;
use sctp_proto::ServerConfig;
use sctp_proto::StreamEvent;
use sctp_proto::TransportConfig;
use sctp_proto::generate_snap_token;
use sctp_proto::set_fill;

thread_local! {
    static TEST_RNG_STATE: Cell<u64> = const { Cell::new(0x9e37_79b9_7f4a_7c15) };
}
static INSTALL_TEST_FILL: Once = Once::new();

fn thread_local_fill(buf: &mut [u8]) {
    TEST_RNG_STATE.with(|cell| {
        let mut s = cell.get();
        if s == 0 {
            s = 0x9e37_79b9_7f4a_7c15;
        }
        for chunk in buf.chunks_mut(8) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let bytes = s.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        cell.set(s);
    });
}

/// Seed both the library's RNG (for the calling thread) and return a deterministic `Rng`.
pub fn seed_test_rng(seed: u64) -> Rng {
    INSTALL_TEST_FILL.call_once(|| {
        let _ = set_fill(thread_local_fill);
    });
    let s = if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    };
    TEST_RNG_STATE.with(|cell| cell.set(s));
    Rng::new(s ^ 0xA5A5_5A5A_1234_5678)
}

// Standard SCTP chunk type constants (RFC 9260 / RFC 3758 / RFC 6525).
pub const CT_DATA: u8 = 0;
pub const CT_INIT: u8 = 1;
pub const CT_INIT_ACK: u8 = 2;
pub const CT_SACK: u8 = 3;
pub const CT_HEARTBEAT: u8 = 4;
pub const CT_HEARTBEAT_ACK: u8 = 5;
pub const CT_ABORT: u8 = 6;
pub const CT_SHUTDOWN: u8 = 7;
pub const CT_SHUTDOWN_ACK: u8 = 8;
pub const CT_ERROR: u8 = 9;
pub const CT_COOKIE_ECHO: u8 = 10;
pub const CT_COOKIE_ACK: u8 = 11;
pub const CT_SHUTDOWN_COMPLETE: u8 = 14;
pub const CT_RECONFIG: u8 = 130;
pub const CT_FORWARD_TSN: u8 = 192;

/// Pure-Rust Castagnoli CRC32C (RFC 9260 Appendix B), self-contained so test
/// helpers never depend on which CRC crate `sctp-proto` uses internally.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

/// Build a valid raw SCTP packet with the given common header and pre-encoded chunks.
pub fn build_sctp_packet(src_port: u16, dst_port: u16, vtag: u32, chunks: &[&[u8]]) -> Bytes {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf.extend_from_slice(&vtag.to_be_bytes());
    buf.extend_from_slice(&[0u8; 4]); // checksum placeholder
    for chunk in chunks {
        buf.extend_from_slice(chunk);
        let pad = (4 - (buf.len() % 4)) % 4;
        buf.extend(std::iter::repeat_n(0u8, pad));
    }
    let csum = crc32c(&buf);
    buf[8..12].copy_from_slice(&csum.to_le_bytes());
    Bytes::from(buf)
}

/// Patch a raw packet's SCTP CRC32C checksum field in place.
pub fn patch_checksum(raw: &mut [u8]) {
    if raw.len() < 12 {
        return;
    }
    raw[8..12].copy_from_slice(&[0u8; 4]);
    let csum = crc32c(raw);
    raw[8..12].copy_from_slice(&csum.to_le_bytes());
}

/// Build a single SCTP chunk TLV (type, flags, length = 4 + value.len(), value).
pub fn build_chunk(typ: u8, flags: u8, value: &[u8]) -> Vec<u8> {
    let len = (4 + value.len()) as u16;
    let mut out = Vec::with_capacity(4 + value.len());
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    out
}

/// Build a DATA chunk with explicit flags, TSN, stream, SSN, PPI, and user data.
pub fn build_data_chunk(
    flags: u8,
    tsn: u32,
    stream_id: u16,
    ssn: u16,
    ppi: u32,
    user_data: &[u8],
) -> Vec<u8> {
    let mut val = Vec::with_capacity(12 + user_data.len());
    val.extend_from_slice(&tsn.to_be_bytes());
    val.extend_from_slice(&stream_id.to_be_bytes());
    val.extend_from_slice(&ssn.to_be_bytes());
    val.extend_from_slice(&ppi.to_be_bytes());
    val.extend_from_slice(user_data);
    build_chunk(CT_DATA, flags, &val)
}

/// Build a SACK chunk with cumulative TSN, a_rwnd, gap ACK blocks, and duplicate TSNs.
pub fn build_sack_chunk(cum_tsn: u32, a_rwnd: u32, gaps: &[(u16, u16)], dups: &[u32]) -> Vec<u8> {
    let mut val = Vec::with_capacity(12 + 4 * gaps.len() + 4 * dups.len());
    val.extend_from_slice(&cum_tsn.to_be_bytes());
    val.extend_from_slice(&a_rwnd.to_be_bytes());
    val.extend_from_slice(&(gaps.len() as u16).to_be_bytes());
    val.extend_from_slice(&(dups.len() as u16).to_be_bytes());
    for &(start, end) in gaps {
        val.extend_from_slice(&start.to_be_bytes());
        val.extend_from_slice(&end.to_be_bytes());
    }
    for &dup in dups {
        val.extend_from_slice(&dup.to_be_bytes());
    }
    build_chunk(CT_SACK, 0, &val)
}

/// Build a HEARTBEAT chunk with a Heartbeat Info parameter (type 1).
pub fn build_heartbeat_chunk(info: &[u8]) -> Vec<u8> {
    let mut param = Vec::with_capacity(4 + info.len());
    param.extend_from_slice(&1u16.to_be_bytes()); // ParamType::HeartbeatInfo
    param.extend_from_slice(&((4 + info.len()) as u16).to_be_bytes());
    param.extend_from_slice(info);
    build_chunk(CT_HEARTBEAT, 0, &param)
}

/// Build an ABORT chunk with optional (cause_code, cause_data) entries.
pub fn build_abort_chunk(causes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut val = Vec::new();
    for &(code, data) in causes {
        val.extend_from_slice(&code.to_be_bytes());
        val.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
        val.extend_from_slice(data);
        let pad = (4 - (val.len() % 4)) % 4;
        val.extend(std::iter::repeat_n(0u8, pad));
    }
    build_chunk(CT_ABORT, 0, &val)
}

/// Build a FORWARD-TSN chunk.
pub fn build_forward_tsn_chunk(new_cum_tsn: u32, streams: &[(u16, u16)]) -> Vec<u8> {
    let mut val = Vec::with_capacity(4 + 4 * streams.len());
    val.extend_from_slice(&new_cum_tsn.to_be_bytes());
    for &(si, ssn) in streams {
        val.extend_from_slice(&si.to_be_bytes());
        val.extend_from_slice(&ssn.to_be_bytes());
    }
    build_chunk(CT_FORWARD_TSN, 0, &val)
}

#[derive(Debug, Clone)]
pub struct WireChunk {
    pub typ: u8,
    pub flags: u8,
    pub value: Vec<u8>,
}

/// Parse common header `(src_port, dst_port, vtag, checksum_le)` from a raw packet.
pub fn parse_common_header(pkt: &[u8]) -> (u16, u16, u32, u32) {
    assert!(pkt.len() >= 12, "packet shorter than 12B common header");
    (
        u16::from_be_bytes([pkt[0], pkt[1]]),
        u16::from_be_bytes([pkt[2], pkt[3]]),
        u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]),
        u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]),
    )
}

/// Independently verify an emitted SCTP packet's CRC32C checksum, complete TLV chunk
/// framing, and RFC 9260 §3.2 zero-filled chunk padding.
pub fn verify_emitted_packet(pkt: &[u8]) {
    assert!(
        pkt.len() >= 12,
        "emitted SCTP packet shorter than 12B header: {}",
        pkt.len()
    );
    let (_, _, _, wire_crc) = parse_common_header(pkt);
    let mut zeroed = pkt.to_vec();
    zeroed[8..12].fill(0);
    assert_eq!(
        wire_crc,
        crc32c(&zeroed),
        "emitted SCTP packet has invalid CRC32C (len={})",
        pkt.len()
    );
    let mut pos = 12;
    let mut chunk_count = 0usize;
    while pos < pkt.len() {
        assert!(
            pos + 4 <= pkt.len(),
            "trailing truncated chunk header at offset {pos} of {}",
            pkt.len()
        );
        let len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        assert!(len >= 4, "chunk length {len} < 4 at offset {pos}");
        assert!(
            pos + len <= pkt.len(),
            "chunk overruns packet: pos={pos} len={len} pkt={}",
            pkt.len()
        );
        let padded = (len + 3) & !3;
        let pad_end = (pos + padded).min(pkt.len());
        // RFC 9260 §3.2: sender MUST zero-fill all padding bytes.
        for (i, &b) in pkt[pos + len..pad_end].iter().enumerate() {
            assert_eq!(
                b,
                0,
                "non-zero outbound padding byte {b:#x} at offset {}",
                pos + len + i
            );
        }
        // Any non-final chunk must be padded to a 4-byte boundary inside the packet.
        if pos + len < pkt.len() {
            assert!(
                pos + padded <= pkt.len(),
                "non-final chunk missing padding before next chunk"
            );
        }
        pos += padded;
        chunk_count += 1;
    }
    assert!(chunk_count > 0, "emitted packet contains zero chunks");
}

/// Parse all chunk TLVs from a valid SCTP packet, asserting exact framing with no trailing junk.
pub fn parse_wire_chunks(pkt: &[u8]) -> Vec<WireChunk> {
    assert!(pkt.len() >= 12, "packet shorter than 12B common header");
    let mut out = Vec::new();
    let mut pos = 12;
    while pos < pkt.len() {
        assert!(
            pos + 4 <= pkt.len(),
            "trailing bytes at offset {pos} of {}",
            pkt.len()
        );
        let typ = pkt[pos];
        let flags = pkt[pos + 1];
        let len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        assert!(len >= 4, "invalid chunk length {len} at offset {pos}");
        assert!(
            pos + len <= pkt.len(),
            "chunk length {len} exceeds packet length {} at offset {pos}",
            pkt.len()
        );
        out.push(WireChunk {
            typ,
            flags,
            value: pkt[pos + 4..pos + len].to_vec(),
        });
        let padded = (len + 3) & !3;
        if pos + padded >= pkt.len() {
            pos = pkt.len();
        } else {
            pos += padded;
        }
    }
    out
}

/// Decode RFC 6525 RECONFIG parameters as `(param_type, request_or_response_seq_num)`.
/// Param types: 13 = Outgoing SSN Reset Request, 14 = Incoming SSN Reset Request,
/// 16 = Re-configuration Response.
pub fn parse_reconfig_params(val: &[u8]) -> Vec<(u16, u32)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < val.len() {
        assert!(pos + 8 <= val.len(), "truncated RECONFIG param at {pos}");
        let ptype = u16::from_be_bytes([val[pos], val[pos + 1]]);
        let plen = u16::from_be_bytes([val[pos + 2], val[pos + 3]]) as usize;
        assert!(plen >= 8 && pos + plen <= val.len());
        let seq = u32::from_be_bytes([val[pos + 4], val[pos + 5], val[pos + 6], val[pos + 7]]);
        out.push((ptype, seq));
        let padded = (plen + 3) & !3;
        if pos + padded >= val.len() {
            pos = val.len();
        } else {
            pos += padded;
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSack {
    pub cum_tsn: u32,
    pub a_rwnd: u32,
    pub gaps: Vec<(u16, u16)>,
    pub dups: Vec<u32>,
}

pub fn parse_sack_value(val: &[u8]) -> ParsedSack {
    assert!(val.len() >= 12);
    let cum_tsn = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
    let a_rwnd = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
    let n_gaps = u16::from_be_bytes([val[8], val[9]]) as usize;
    let n_dups = u16::from_be_bytes([val[10], val[11]]) as usize;
    assert_eq!(
        val.len(),
        12 + 4 * (n_gaps + n_dups),
        "SACK value length mismatch: len={}, n_gaps={n_gaps}, n_dups={n_dups}",
        val.len()
    );
    let mut pos = 12;
    let mut gaps = Vec::with_capacity(n_gaps);
    for _ in 0..n_gaps {
        let s = u16::from_be_bytes([val[pos], val[pos + 1]]);
        let e = u16::from_be_bytes([val[pos + 2], val[pos + 3]]);
        gaps.push((s, e));
        pos += 4;
    }
    let mut dups = Vec::with_capacity(n_dups);
    for _ in 0..n_dups {
        let d = u32::from_be_bytes([val[pos], val[pos + 1], val[pos + 2], val[pos + 3]]);
        dups.push(d);
        pos += 4;
    }
    ParsedSack {
        cum_tsn,
        a_rwnd,
        gaps,
        dups,
    }
}

pub fn data_tsn(val: &[u8]) -> u32 {
    u32::from_be_bytes([val[0], val[1], val[2], val[3]])
}

pub fn data_stream_ssn(val: &[u8]) -> (u16, u16) {
    (
        u16::from_be_bytes([val[4], val[5]]),
        u16::from_be_bytes([val[6], val[7]]),
    )
}

pub fn has_chunk_type(pkt: &[u8], typ: u8) -> bool {
    parse_wire_chunks(pkt).iter().any(|c| c.typ == typ)
}

/// Deterministic xorshift64 PRNG (zero external dependencies, 100% reproducible).
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    pub fn chance(&mut self, pct: u32) -> bool {
        ((self.next_u64() % 100) as u32) < pct
    }
}

pub struct SimPeer {
    pub ep: Endpoint,
    pub assoc: Option<Association>,
    pub handle: Option<AssociationHandle>,
    pub addr: SocketAddr,
    pub events: Vec<Event>,
}

impl SimPeer {
    pub fn new_client(ep_cfg: EndpointConfig, addr: SocketAddr) -> Self {
        Self {
            ep: Endpoint::new(Arc::new(ep_cfg), None),
            assoc: None,
            handle: None,
            addr,
            events: Vec::new(),
        }
    }

    pub fn new_server(ep_cfg: EndpointConfig, server_cfg: ServerConfig, addr: SocketAddr) -> Self {
        Self {
            ep: Endpoint::new(Arc::new(ep_cfg), Some(Arc::new(server_cfg))),
            assoc: None,
            handle: None,
            addr,
            events: Vec::new(),
        }
    }

    pub fn assoc(&self) -> &Association {
        self.assoc.as_ref().expect("association must exist")
    }

    pub fn assoc_mut(&mut self) -> &mut Association {
        self.assoc.as_mut().expect("association must exist")
    }

    pub fn receive(&mut self, now: Instant, from: SocketAddr, raw: Bytes) {
        if let Some((ch, ev)) = self.ep.handle(now, from, None, None, raw) {
            match ev {
                DatagramEvent::NewAssociation(a) => {
                    self.handle = Some(ch);
                    self.assoc = Some(a);
                }
                DatagramEvent::AssociationEvent(ae) => {
                    if let Some(a) = self.assoc.as_mut() {
                        a.handle_event(ae);
                    }
                }
            }
        }
    }

    pub fn drain_events(&mut self) {
        if let (Some(ch), Some(a)) = (self.handle, self.assoc.as_mut()) {
            // Note: `shutdown()` emits `EndpointEvent::Drained` eagerly on main;
            // keep routing active in `Endpoint` until the association finishes closing.
            if a.is_closed() {
                while let Some(ee) = a.poll_endpoint_event() {
                    if let Some(ae) = self.ep.handle_event(ch, ee) {
                        a.handle_event(ae);
                    }
                }
            }
            while let Some(ev) = a.poll() {
                self.events.push(ev);
            }
        }
    }

    pub fn poll_transmits(&mut self, now: Instant) -> Vec<Bytes> {
        self.drain_events();
        let mut out = Vec::new();
        loop {
            let transmit = self
                .assoc
                .as_mut()
                .and_then(|a| a.poll_transmit(now))
                .or_else(|| self.ep.poll_transmit());
            let Some(t) = transmit else {
                break;
            };
            if let Payload::RawEncode(pkts) = t.payload {
                for pkt in pkts {
                    verify_emitted_packet(&pkt);
                    out.push(pkt);
                }
            }
        }
        self.drain_events();
        out
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if let Some(a) = self.assoc.as_mut() {
            a.handle_timeout(now);
        }
        self.drain_events();
    }

    pub fn poll_timeout(&self) -> Option<Instant> {
        self.assoc.as_ref().and_then(|a| a.poll_timeout())
    }

    pub fn read_all_messages(
        &mut self,
        stream_id: u16,
    ) -> Vec<(Vec<u8>, PayloadProtocolIdentifier)> {
        let mut out = Vec::new();
        if let Some(a) = self.assoc.as_mut() {
            if let Ok(mut s) = a.stream(stream_id) {
                while let Ok(Some(chunks)) = s.read_sctp() {
                    let ppi = chunks.ppi;
                    let mut buf = vec![0u8; chunks.len()];
                    chunks.read(&mut buf).unwrap();
                    out.push((buf, ppi));
                }
            }
        }
        self.drain_events();
        out
    }

    pub fn has_connected(&self) -> bool {
        self.events.iter().any(|e| matches!(e, Event::Connected))
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    pub fn has_stream_event(&self, pred: impl Fn(&StreamEvent) -> bool) -> bool {
        self.events.iter().any(|e| match e {
            Event::Stream(se) => pred(se),
            _ => false,
        })
    }
}

/// Deterministic two-peer Sans-IO network simulator with virtual clock.
pub struct SimNet {
    pub a: SimPeer,
    pub b: SimPeer,
    pub now: Instant,
    pub a_to_b: VecDeque<Bytes>,
    pub b_to_a: VecDeque<Bytes>,
}

impl SimNet {
    pub fn handshake_with_configs(
        ep_a: EndpointConfig,
        ep_b: EndpointConfig,
        tc_a: TransportConfig,
        tc_b: TransportConfig,
    ) -> Self {
        let now = Instant::now();
        let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();

        let mut peer_a = SimPeer::new_client(ep_a, addr_a);
        let mut sc = ServerConfig::new();
        sc.transport = Arc::new(tc_b);
        let peer_b = SimPeer::new_server(ep_b, sc, addr_b);

        let mut cc = ClientConfig::new();
        cc.transport = Arc::new(tc_a);
        let (ch_a, assoc_a) = peer_a.ep.connect(now, cc, addr_b).unwrap();
        peer_a.handle = Some(ch_a);
        peer_a.assoc = Some(assoc_a);

        let mut net = Self {
            a: peer_a,
            b: peer_b,
            now,
            a_to_b: VecDeque::new(),
            b_to_a: VecDeque::new(),
        };
        net.drive_until_idle(32);
        assert!(net.a.has_connected(), "client failed to connect");
        assert!(net.b.has_connected(), "server failed to connect");
        net
    }

    pub fn established() -> Self {
        Self::handshake_with_configs(
            EndpointConfig::new(),
            EndpointConfig::new(),
            TransportConfig::default(),
            TransportConfig::default(),
        )
    }

    pub fn established_snap(tc_a: TransportConfig, tc_b: TransportConfig) -> Self {
        let now = Instant::now();
        let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let tc_a = Arc::new(tc_a);
        let tc_b = Arc::new(tc_b);
        let ta = generate_snap_token(&tc_a).unwrap();
        let tb = generate_snap_token(&tc_b).unwrap();

        let mut peer_a = SimPeer::new_client(EndpointConfig::new(), addr_a);
        let mut peer_b = SimPeer::new_client(EndpointConfig::new(), addr_b);

        let mut cc_a = ClientConfig::new().with_snap(ta.clone(), tb.clone());
        cc_a.transport = tc_a;
        let mut cc_b = ClientConfig::new().with_snap(tb, ta);
        cc_b.transport = tc_b;

        let (ha, a) = peer_a.ep.connect(now, cc_a, addr_b).unwrap();
        let (hb, b) = peer_b.ep.connect(now, cc_b, addr_a).unwrap();
        peer_a.handle = Some(ha);
        peer_a.assoc = Some(a);
        peer_b.handle = Some(hb);
        peer_b.assoc = Some(b);
        peer_a.drain_events();
        peer_b.drain_events();

        Self {
            a: peer_a,
            b: peer_b,
            now,
            a_to_b: VecDeque::new(),
            b_to_a: VecDeque::new(),
        }
    }

    /// Poll outbound packets from both sides into the flight queues without delivering.
    pub fn gather(&mut self) -> (usize, usize) {
        let pa = self.a.poll_transmits(self.now);
        let pb = self.b.poll_transmits(self.now);
        let na = pa.len();
        let nb = pb.len();
        self.a_to_b.extend(pa);
        self.b_to_a.extend(pb);
        (na, nb)
    }

    /// Deliver all currently queued packets in both directions.
    pub fn deliver_queued(&mut self) -> usize {
        let mut count = 0;
        while let Some(pkt) = self.a_to_b.pop_front() {
            self.b.receive(self.now, self.a.addr, pkt);
            self.b.drain_events();
            count += 1;
        }
        while let Some(pkt) = self.b_to_a.pop_front() {
            self.a.receive(self.now, self.b.addr, pkt);
            self.a.drain_events();
            count += 1;
        }
        count
    }

    /// One round of gather + deliver. Returns total packets delivered.
    pub fn step(&mut self) -> usize {
        self.gather();
        self.deliver_queued()
    }

    /// Advance virtual clock to the earliest pending timer (if any) and fire timeouts.
    pub fn advance_to_next_timeout(&mut self) -> Option<Instant> {
        let next = match (self.a.poll_timeout(), self.b.poll_timeout()) {
            (Some(ta), Some(tb)) => Some(ta.min(tb)),
            (x, y) => x.or(y),
        }?;
        if next > self.now {
            self.now = next;
        }
        self.a.handle_timeout(self.now);
        self.b.handle_timeout(self.now);
        Some(self.now)
    }

    /// Advance virtual clock by `dur` and fire timeouts on both sides.
    pub fn advance_by(&mut self, dur: Duration) {
        self.now += dur;
        self.a.handle_timeout(self.now);
        self.b.handle_timeout(self.now);
    }

    /// Drive packets and timers until quiescent, returning `true` if quiescent or `false` if
    /// `max_rounds` expired first.
    pub fn drive_bounded(&mut self, max_rounds: usize) -> bool {
        for _ in 0..max_rounds {
            if self.step() > 0 {
                continue;
            }
            if self.advance_to_next_timeout().is_some() {
                continue;
            }
            return true;
        }
        false
    }

    /// Drive packets and timers until quiescent, panicking if `max_rounds` is exhausted.
    pub fn drive_until_idle(&mut self, max_rounds: usize) {
        assert!(
            self.drive_bounded(max_rounds),
            "SimNet::drive_until_idle exceeded {max_rounds} rounds without reaching quiescence"
        );
    }
}
