mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use common::*;
use sctp_proto::AssociationError;
use sctp_proto::ClientConfig;
use sctp_proto::DatagramEvent;
use sctp_proto::Endpoint;
use sctp_proto::EndpointConfig;
use sctp_proto::EndpointEvent;
use sctp_proto::Error;
use sctp_proto::Event;
use sctp_proto::Payload;
use sctp_proto::PayloadProtocolIdentifier;
use sctp_proto::ReliabilityType;
use sctp_proto::ServerConfig;
use sctp_proto::TransportConfig;

/// Build a valid SNAP INIT chunk with caller-chosen `initiate_tag`, `initial_tsn`,
/// stream limits, and `a_rwnd` (including Forward-TSN supported extension).
fn build_snap_init(
    initiate_tag: u32,
    initial_tsn: u32,
    out_streams: u16,
    in_streams: u16,
    a_rwnd: u32,
) -> Bytes {
    let mut val = Vec::with_capacity(32);
    val.extend_from_slice(&initiate_tag.to_be_bytes());
    val.extend_from_slice(&a_rwnd.to_be_bytes());
    val.extend_from_slice(&out_streams.to_be_bytes());
    val.extend_from_slice(&in_streams.to_be_bytes());
    val.extend_from_slice(&initial_tsn.to_be_bytes());
    // Supported Extensions param (0x8008): CT_FORWARD_TSN (0xC0), CT_RECONFIG (0x82)
    val.extend_from_slice(&0x8008u16.to_be_bytes());
    val.extend_from_slice(&6u16.to_be_bytes());
    val.push(CT_FORWARD_TSN);
    val.push(CT_RECONFIG);
    val.extend_from_slice(&[0u8; 2]); // pad to 4B
    // Forward-TSN-Supported param (0xC000), length 4
    val.extend_from_slice(&0xC000u16.to_be_bytes());
    val.extend_from_slice(&4u16.to_be_bytes());
    Bytes::from(build_chunk(CT_INIT, 0, &val))
}

fn snap_pair_at_tsn(tsn_a: u32, tsn_b: u32) -> SimNet {
    let now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();
    let ta = build_snap_init(0x1111_2222, tsn_a, 16, 16, 1024 * 1024);
    let tb = build_snap_init(0x3333_4444, tsn_b, 16, 16, 1024 * 1024);

    let mut a = SimPeer::new_client(EndpointConfig::new(), addr_a);
    let mut b = SimPeer::new_client(EndpointConfig::new(), addr_b);
    let tc = Arc::new(
        TransportConfig::default()
            .with_rto_initial_ms(50)
            .with_rto_min_ms(50)
            .with_rto_max_ms(200),
    );
    let mut cc_a = ClientConfig::new().with_snap(ta.clone(), tb.clone());
    cc_a.transport = tc.clone();
    let mut cc_b = ClientConfig::new().with_snap(tb, ta);
    cc_b.transport = tc;

    let (ha, assoc_a) = a.ep.connect(now, cc_a, addr_b).unwrap();
    let (hb, assoc_b) = b.ep.connect(now, cc_b, addr_a).unwrap();
    a.handle = Some(ha);
    a.assoc = Some(assoc_a);
    b.handle = Some(hb);
    b.assoc = Some(assoc_b);
    a.drain_events();
    b.drain_events();

    SimNet {
        a,
        b,
        now,
        a_to_b: Default::default(),
        b_to_a: Default::default(),
    }
}

#[test]
fn end_to_end_tsn_wraparound_ordered_fragmented_gap_ack_and_fast_retransmit() {
    // Start A's initial TSN at u32::MAX - 3 so messages wrap right across u32::MAX -> 0 -> 1 -> 2!
    let mut net = snap_pair_at_tsn(u32::MAX - 3, u32::MAX - 2);
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Send 8 messages (TSNs: MAX-3, MAX-2, MAX-1, MAX, 0, 1, 2, 3)
    let mut pkts = Vec::new();
    for i in 0..8u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 300])
            .unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
    }
    assert_eq!(pkts.len(), 8);
    assert_eq!(data_tsn(&parse_wire_chunks(&pkts[3])[0].value), u32::MAX);
    assert_eq!(data_tsn(&parse_wire_chunks(&pkts[4])[0].value), 0);

    // Deliver MAX-3, MAX-2, DROP MAX-1, deliver MAX, 0, 1 (gap spans u32::MAX -> 0 -> 1 -> fast rtx!)
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    net.b.receive(net.now, net.a.addr, pkts[1].clone());
    for s in net.b.poll_transmits(net.now) {
        net.a.receive(net.now, net.b.addr, s);
    }

    // Drop pkts[2] (TSN = u32::MAX - 1), deliver pkts[3..=6]
    for p in &pkts[3..=6] {
        net.b.receive(net.now, net.a.addr, p.clone());
        for s in net.b.poll_transmits(net.now) {
            net.a.receive(net.now, net.b.addr, s);
        }
    }

    // A must fast-retransmit TSN = u32::MAX - 1
    let fast_rtx = net.a.poll_transmits(net.now);
    assert_eq!(fast_rtx.len(), 1);
    assert_eq!(
        data_tsn(&parse_wire_chunks(&fast_rtx[0])[0].value),
        u32::MAX - 1
    );

    // Deliver fast_rtx and pkts[7]
    net.b.receive(net.now, net.a.addr, fast_rtx[0].clone());
    net.b.receive(net.now, net.a.addr, pkts[7].clone());
    net.drive_until_idle(16);

    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 8);
    for (i, (m, _)) in msgs.iter().enumerate() {
        assert_eq!(m.as_slice(), &[i as u8; 300]);
    }
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        0
    );
}

#[test]
fn end_to_end_tsn_wraparound_with_forward_tsn_abandonment() {
    let mut net = snap_pair_at_tsn(u32::MAX - 1, 100);
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)
        .unwrap();

    // TSN MAX-1 (delivered), TSN MAX (dropped -> abandoned), TSN 0 (dropped -> abandoned), TSN 1 (delivered)
    let mut pkts = Vec::new();
    for i in 0..4u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 64])
            .unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
    }
    assert_eq!(data_tsn(&parse_wire_chunks(&pkts[1])[0].value), u32::MAX);
    assert_eq!(data_tsn(&parse_wire_chunks(&pkts[2])[0].value), 0);
    assert_eq!(data_tsn(&parse_wire_chunks(&pkts[3])[0].value), 1);

    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    net.b.receive(net.now, net.a.addr, pkts[3].clone());
    // Drive timers so TSN MAX and 0 abandon and FORWARD-TSN wraps past 0 -> delivers msg 3!
    net.drive_until_idle(32);

    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].0, vec![0u8; 64]);
    assert_eq!(msgs[1].0, vec![3u8; 64]);
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        0
    );
}

#[test]
fn atomic_packet_decode_rejects_malformed_second_chunk_without_applying_first() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"seed")
        .unwrap();
    let seed_pkt = net.a.poll_transmits(net.now).pop().unwrap();
    let (sp, dp, b_vtag, _) = parse_common_header(&seed_pkt);
    let seed_tsn = data_tsn(&parse_wire_chunks(&seed_pkt)[0].value);
    net.b.receive(net.now, net.a.addr, seed_pkt);
    net.drive_until_idle(8);
    assert_eq!(net.b.read_all_messages(0).len(), 1);

    // Construct a packet containing a valid DATA chunk (#1) followed by a truncated/invalid chunk (#2)
    let valid_data = build_data_chunk(0x03, seed_tsn.wrapping_add(1), 0, 1, 53, b"must-not-apply");
    let bad_second = [CT_SACK, 0, 0, 2]; // chunk length < 4 (invalid!)
    let bad_pkt = build_sctp_packet(sp, dp, b_vtag, &[&valid_data, &bad_second]);

    net.b.receive(net.now, net.a.addr, bad_pkt);
    assert!(
        net.b.read_all_messages(0).is_empty(),
        "valid chunk #1 must NOT be applied when chunk #2 fails parsing"
    );
    assert!(!net.b.assoc().is_closed());

    // Subsequent legitimate packet from A still arrives cleanly
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"legit")
        .unwrap();
    net.drive_until_idle(16);
    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, b"legit");
}

#[test]
fn crc32c_known_answer_vector_and_outbound_odd_payload_zero_padding() {
    // Standard RFC 9260 / Castagnoli CRC32C known-answer vector.
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    // Emit packets across odd lengths (including >= 512 B) to guard CRC and padding refactors;
    // SimPeer::poll_transmits independently verifies CRC32C and zero padding on every packet.
    let mut net = SimNet::established_snap(
        TransportConfig::default().with_max_send_message_size(65_536),
        TransportConfig::default().with_max_receive_message_size(65_536),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    for &sz in &[1usize, 2, 3, 511, 512, 513, 1025] {
        let payload: Vec<u8> = (0..sz).map(|i| ((i * 37 + 5) & 0xff) as u8).collect();
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&payload)
            .unwrap();
        let pkts = net.a.poll_transmits(net.now);
        assert!(!pkts.is_empty());
        for p in pkts {
            verify_emitted_packet(&p);
            net.b.receive(net.now, net.a.addr, p);
        }
        let got = net.b.read_all_messages(0);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, payload);
        for s in net.b.poll_transmits(net.now) {
            net.a.receive(net.now, net.b.addr, s);
        }
    }
}

#[test]
fn current_behavior_non_zero_chunk_padding_is_rejected_without_corrupting_association() {
    // Deviation note: RFC 9260 §3.2 requires receivers to ignore chunk padding bytes,
    // while sctp-proto currently rejects chunks with non-zero padding without closing.
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"abc") // 3 bytes -> 1 byte of trailing padding
        .unwrap();
    let mut raw = net.a.poll_transmits(net.now).pop().unwrap().to_vec();
    // Corrupt the trailing zero padding byte and recompute valid CRC32C
    let last = raw.len() - 1;
    assert_eq!(raw[last], 0);
    raw[last] = 0xFF;
    patch_checksum(&mut raw);

    net.b.receive(net.now, net.a.addr, Bytes::from(raw));
    assert!(
        net.b.read_all_messages(0).is_empty(),
        "chunk with non-zero padding is rejected by current decoder"
    );
    assert!(!net.b.assoc().is_closed());
}

#[test]
fn zero_user_data_chunk_aborts_with_no_user_data_error_cause() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"init")
        .unwrap();
    let p0 = net.a.poll_transmits(net.now).pop().unwrap();
    let (sp, dp, b_vtag, _) = parse_common_header(&p0);
    let tsn0 = data_tsn(&parse_wire_chunks(&p0)[0].value);
    net.b.receive(net.now, net.a.addr, p0);
    net.drive_until_idle(8);

    // Send empty DATA chunk (0 user data bytes) at tsn0 + 1
    let bad_tsn = tsn0.wrapping_add(1);
    let empty_data = build_data_chunk(0x03, bad_tsn, 0, 1, 53, &[]);
    let pkt = build_sctp_packet(sp, dp, b_vtag, &[&empty_data]);

    net.b.receive(net.now, net.a.addr, pkt);
    let replies = net.b.poll_transmits(net.now);
    assert!(net.b.assoc().is_closed());
    assert_eq!(replies.len(), 1);
    let chunks = parse_wire_chunks(&replies[0]);
    assert_eq!(chunks[0].typ, CT_ABORT);
    // Error cause: code = 9 (NO_USER_DATA), len = 8, value = bad_tsn.to_be_bytes()
    assert_eq!(
        u16::from_be_bytes([chunks[0].value[0], chunks[0].value[1]]),
        9
    );
    assert_eq!(
        u16::from_be_bytes([chunks[0].value[2], chunks[0].value[3]]),
        8
    );
    assert_eq!(
        u32::from_be_bytes(chunks[0].value[4..8].try_into().unwrap()),
        bad_tsn
    );
}

#[test]
fn data_on_out_of_range_stream_emits_invalid_stream_error_and_advances_tsn() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default().with_max_num_outbound_streams(16),
        TransportConfig::default().with_max_num_inbound_streams(4), // valid inbound streams: 0..4
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"ok")
        .unwrap();
    let p0 = net.a.poll_transmits(net.now).pop().unwrap();
    let (sp, dp, b_vtag, _) = parse_common_header(&p0);
    let tsn0 = data_tsn(&parse_wire_chunks(&p0)[0].value);
    net.b.receive(net.now, net.a.addr, p0);
    net.drive_until_idle(8);
    assert_eq!(net.b.read_all_messages(0).len(), 1);

    // Inject DATA on stream 10 (>= negotiated inbound limit 4) at tsn0 + 1
    let bad_stream = build_data_chunk(0x03, tsn0.wrapping_add(1), 10, 0, 53, b"bad");
    let pkt = build_sctp_packet(sp, dp, b_vtag, &[&bad_stream]);
    net.b.receive(net.now, net.a.addr, pkt);
    let replies = net.b.poll_transmits(net.now);
    let err_chunk = replies
        .iter()
        .flat_map(|p| parse_wire_chunks(p))
        .find(|c| c.typ == CT_ERROR)
        .expect("invalid stream must produce ERROR chunk");
    // Cause 1 = Invalid Stream Identifier, length 8, stream ID = 10
    assert_eq!(
        u16::from_be_bytes([err_chunk.value[0], err_chunk.value[1]]),
        1
    );
    assert_eq!(
        u16::from_be_bytes([err_chunk.value[4], err_chunk.value[5]]),
        10
    );
    assert!(
        !net.b.assoc().stream_ids().contains(&10),
        "invalid stream ID must not be created"
    );
    // Fire delayed-ACK timer (or inspect SACK bundled with ERROR) and verify TSN advanced!
    let mut sack = replies
        .iter()
        .flat_map(|p| parse_wire_chunks(p))
        .find(|c| c.typ == CT_SACK)
        .map(|c| parse_sack_value(&c.value));
    if sack.is_none() {
        net.advance_by(std::time::Duration::from_millis(210));
        sack = net
            .b
            .poll_transmits(net.now)
            .iter()
            .flat_map(|p| parse_wire_chunks(p))
            .find(|c| c.typ == CT_SACK)
            .map(|c| parse_sack_value(&c.value));
    }
    assert_eq!(
        sack.expect("expected SACK after invalid-stream DATA")
            .cum_tsn,
        tsn0.wrapping_add(1),
        "cumulative TSN must advance past invalid-stream DATA chunk"
    );
}

#[test]
fn max_receive_message_size_rejects_oversized_fragmented_message() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default().with_max_send_message_size(16_384),
        TransportConfig::default().with_max_receive_message_size(2048),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(&vec![0x55; 3000]) // 3 fragments: 1200 + 1200 + 600 = 3000 > B's 2048 limit!
        .unwrap();

    // B closes silently without sending ABORT so A keeps T3 running; drive bounded rounds.
    let _ = net.drive_bounded(16);
    assert!(
        net.b.assoc().is_closed(),
        "exceeding max_receive_message_size must close receiving association"
    );
    assert!(net.b.read_all_messages(0).is_empty());
}

#[test]
fn receive_buffer_exhausted_aborts_with_out_of_resource() {
    // 2048B receive buffer; send an uncompletable 3000B fragmented message.
    // B's INIT-ACK advertises a_rwnd=2048, so A initially sends only fragment 1 (1200B).
    // Once fragment 1 is SACKed (flight == 0, a_rwnd == 848), RFC 4960 §6.1 still allows A
    // one DATA chunk in flight, so fragment 2 (1200B) pushes B past 2048B -> Out Of Resource ABORT.
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default().with_max_send_message_size(16_384),
        TransportConfig::default()
            .with_max_receive_buffer_size(2048)
            .with_max_receive_message_size(16_384),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(&vec![0xAA; 3000])
        .unwrap();

    let first_flight = net.a.poll_transmits(net.now);
    assert_eq!(
        first_flight.len(),
        1,
        "a_rwnd=2048 must gate A to a single 1200B fragment initially"
    );
    for p in first_flight {
        net.b.receive(net.now, net.a.addr, p);
    }
    net.b.drain_events();
    // Advance past delayed-ACK so B SACKs fragment 1 and A sends fragment 2.
    net.advance_by(std::time::Duration::from_millis(250));
    let mut saw_out_of_resource_abort = false;
    for _ in 0..8 {
        for p in net.b.poll_transmits(net.now) {
            for ch in parse_wire_chunks(&p) {
                if ch.typ == CT_ABORT && ch.value.len() >= 4 {
                    let cause_code = u16::from_be_bytes([ch.value[0], ch.value[1]]);
                    assert_eq!(cause_code, 4, "ABORT cause must be Out Of Resource (4)");
                    saw_out_of_resource_abort = true;
                }
            }
            net.a.receive(net.now, net.b.addr, p);
        }
        net.a.drain_events();
        for p in net.a.poll_transmits(net.now) {
            net.b.receive(net.now, net.a.addr, p);
        }
        net.b.drain_events();
        if saw_out_of_resource_abort {
            break;
        }
        net.advance_by(std::time::Duration::from_millis(250));
    }

    assert!(saw_out_of_resource_abort, "expected Out Of Resource ABORT");
    assert!(net.b.assoc().is_closed());
    assert!(net.b.events.iter().any(|e| matches!(
        e,
        Event::AssociationLost {
            reason: AssociationError::ReceiveBufferExhausted
        }
    )));
}

#[test]
fn dynamic_max_message_size_update_after_handshake() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default(),
        TransportConfig::default().with_max_receive_message_size(1024),
    );
    net.a.assoc_mut().set_max_send_message_size(1024);

    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    assert_eq!(
        net.a.assoc_mut().stream(0).unwrap().write(&[0u8; 1025]),
        Err(Error::ErrOutboundPacketTooLarge)
    );
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[7u8; 1024])
            .unwrap(),
        1024
    );

    net.drive_until_idle(16);
    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0.len(), 1024);
}

#[test]
fn server_endpoint_multiplexes_16_concurrent_associations_cleanly() {
    let now = Instant::now();
    let server_addr: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::new()),
        Some(Arc::new(ServerConfig::new())),
    );
    let mut server_assocs = std::collections::HashMap::new();

    struct ClientNode {
        ep: Endpoint,
        assoc: sctp_proto::Association,
        addr: SocketAddr,
    }

    let mut clients = Vec::new();
    for i in 0..16u16 {
        let addr: SocketAddr = format!("127.0.0.1:{}", 10000 + i).parse().unwrap();
        let mut ep = Endpoint::new(Arc::new(EndpointConfig::new()), None);
        let (_, assoc) = ep.connect(now, ClientConfig::new(), server_addr).unwrap();
        clients.push(ClientNode { ep, assoc, addr });
    }

    // Complete all 16 handshakes in lockstep through the single shared Server Endpoint
    for _ in 0..8 {
        for c in &mut clients {
            while let Some(t) = c.assoc.poll_transmit(now) {
                if let Payload::RawEncode(pkts) = t.payload {
                    for pkt in pkts {
                        if let Some((ch, ev)) = server_ep.handle(now, c.addr, None, None, pkt) {
                            match ev {
                                DatagramEvent::NewAssociation(a) => {
                                    server_assocs.insert(ch, (c.addr, a));
                                }
                                DatagramEvent::AssociationEvent(ae) => {
                                    server_assocs.get_mut(&ch).unwrap().1.handle_event(ae);
                                }
                            }
                        }
                    }
                }
            }
        }
        for (c_addr, s_assoc) in server_assocs.values_mut() {
            while let Some(t) = s_assoc.poll_transmit(now) {
                if let Payload::RawEncode(pkts) = t.payload {
                    for pkt in pkts {
                        let client = clients.iter_mut().find(|c| c.addr == *c_addr).unwrap();
                        if let Some((_, DatagramEvent::AssociationEvent(ae))) =
                            client.ep.handle(now, server_addr, None, None, pkt)
                        {
                            client.assoc.handle_event(ae);
                        }
                    }
                }
            }
        }
    }

    assert_eq!(server_assocs.len(), 16);
    for (idx, c) in clients.iter_mut().enumerate() {
        assert!(!c.assoc.is_handshaking(), "client {idx} still handshaking");
        let msg = format!("from-client-{idx}");
        c.assoc
            .open_stream(0, PayloadProtocolIdentifier::String)
            .unwrap()
            .write(msg.as_bytes())
            .unwrap();
        while let Some(t) = c.assoc.poll_transmit(now) {
            if let Payload::RawEncode(pkts) = t.payload {
                for pkt in pkts {
                    let (ch, DatagramEvent::AssociationEvent(ae)) =
                        server_ep.handle(now, c.addr, None, None, pkt).unwrap()
                    else {
                        panic!("expected existing server association");
                    };
                    server_assocs.get_mut(&ch).unwrap().1.handle_event(ae);
                }
            }
        }
    }

    // Verify every single server association got ONLY its own client's message!
    for (ch, (c_addr, mut s_assoc)) in server_assocs {
        let idx = (c_addr.port() - 10000) as usize;
        let chunks = s_assoc.stream(0).unwrap().read_sctp().unwrap().unwrap();
        let mut buf = vec![0u8; chunks.len()];
        chunks.read(&mut buf).unwrap();
        assert_eq!(buf, format!("from-client-{idx}").as_bytes());
        assert!(
            server_ep
                .handle_event(ch, EndpointEvent::drained())
                .is_none()
        );
    }
}

#[test]
fn ssn_u16_wraparound_end_to_end_delivers_all_65540_ordered_messages() {
    // Send 65,540 small ordered messages (spanning SSN 0..=65535 -> 0..=3) in tight bursts.
    // Bundling packs ~48 messages per MTU packet (~1,365 packets total), completing under 1s.
    let mut net = SimNet::established_snap(
        TransportConfig::default().with_max_receive_buffer_size(2 * 1024 * 1024),
        TransportConfig::default().with_max_receive_buffer_size(2 * 1024 * 1024),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    const TOTAL: u32 = 65_540;
    const BURST: u32 = 64;
    let mut sent = 0u32;
    let mut expected_next = 0u32;

    while sent < TOTAL {
        let batch = BURST.min(TOTAL - sent);
        {
            let mut s = net.a.assoc_mut().stream(0).unwrap();
            for _ in 0..batch {
                s.write(&sent.to_be_bytes()).unwrap();
                sent += 1;
            }
        }
        loop {
            let moved = net.step();
            for (data, _) in net.b.read_all_messages(0) {
                assert_eq!(
                    data.as_slice(),
                    &expected_next.to_be_bytes(),
                    "SSN wraparound ordering error at msg {expected_next}"
                );
                expected_next += 1;
            }
            if moved == 0 {
                break;
            }
        }
    }

    // Drain tail
    for _ in 0..64 {
        let moved = net.step();
        for (data, _) in net.b.read_all_messages(0) {
            assert_eq!(data.as_slice(), &expected_next.to_be_bytes());
            expected_next += 1;
        }
        if moved == 0 && net.advance_to_next_timeout().is_none() {
            break;
        }
    }

    assert_eq!(expected_next, TOTAL);
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .stats()
            .unwrap()
            .messages_sent,
        u64::from(TOTAL)
    );
    assert_eq!(
        net.b
            .assoc_mut()
            .stream(0)
            .unwrap()
            .stats()
            .unwrap()
            .messages_received,
        u64::from(TOTAL)
    );
}

#[test]
fn sack_stays_within_mtu_even_with_hundreds_of_disjoint_gaps() {
    let mut ep_a = EndpointConfig::new();
    ep_a.max_payload_size(300); // MTU = 328
    let mut ep_b = EndpointConfig::new();
    ep_b.max_payload_size(300);
    let mut net = SimNet::handshake_with_configs(
        ep_a,
        ep_b,
        TransportConfig::default(),
        TransportConfig::default(),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    net.a.assoc_mut().stream(0).unwrap().write(b"0").unwrap();
    let p0 = net.a.poll_transmits(net.now).pop().unwrap();
    let (sp, dp, b_vtag, _) = parse_common_header(&p0);
    let base_tsn = data_tsn(&parse_wire_chunks(&p0)[0].value);
    net.b.receive(net.now, net.a.addr, p0);
    let _ = net.b.poll_transmits(net.now);

    // Inject 200 alternating even-offset TSNs (creating 200 disjoint gap blocks, 800B > 328B MTU).
    // MTU 328 - 12B common hdr - 16B SACK hdr = 300B => exact capacity is 300 / 4 = 75 gap blocks.
    for i in 1..=200u32 {
        let tsn = base_tsn.wrapping_add(i * 2);
        let chunk = build_data_chunk(0x07, tsn, 0, 0, 53, b"x"); // unordered single chunk
        let pkt = build_sctp_packet(sp, dp, b_vtag, &[&chunk]);
        net.b.receive(net.now, net.a.addr, pkt);
        let replies = net.b.poll_transmits(net.now);
        assert_eq!(
            replies.len(),
            1,
            "every out-of-order DATA must emit a fresh immediate SACK at gap #{i}"
        );
        assert!(
            replies[0].len() <= 328,
            "SACK length {} exceeded MTU 328 at gap #{i}",
            replies[0].len()
        );
        let sack = parse_sack_value(&parse_wire_chunks(&replies[0])[0].value);
        assert_eq!(sack.cum_tsn, base_tsn);
        let expected_gaps: Vec<(u16, u16)> = (1..=i.min(75))
            .map(|k| ((k * 2) as u16, (k * 2) as u16))
            .collect();
        assert_eq!(
            sack.gaps, expected_gaps,
            "SACK gap list mismatch at injection #{i}"
        );
    }
}

#[test]
#[ignore = "known bug: unknown chunk 0x8F/0xCF stops parsing bundled DATA (RFC 9260 §3.2)"]
fn known_bug_unknown_chunk_skip_and_continue_delivers_bundled_data() {
    for unknown_type in [0x8Fu8, 0xCFu8] {
        let mut net = SimNet::established();
        net.a
            .assoc_mut()
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap()
            .write(b"seed")
            .unwrap();
        let p0 = net.a.poll_transmits(net.now).pop().unwrap();
        let (sp, dp, b_vtag, _) = parse_common_header(&p0);
        let tsn0 = data_tsn(&parse_wire_chunks(&p0)[0].value);
        net.b.receive(net.now, net.a.addr, p0);
        net.drive_until_idle(8);
        let _ = net.b.read_all_messages(0);

        // RFC 9260 §3.2: upper bits 10 (0x8F) and 11 (0xCF) mean skip unknown chunk and
        // continue processing subsequent chunks in the packet!
        let unk = build_chunk(unknown_type, 0, b"ext");
        let data = build_data_chunk(0x03, tsn0.wrapping_add(1), 0, 1, 53, b"after-unknown");
        let pkt = build_sctp_packet(sp, dp, b_vtag, &[&unk, &data]);
        net.b.receive(net.now, net.a.addr, pkt);
        let msgs = net.b.read_all_messages(0);
        assert_eq!(
            msgs.len(),
            1,
            "DATA bundled after unknown chunk {unknown_type:#x} must still be delivered"
        );
        assert_eq!(msgs[0].0, b"after-unknown");
    }
}
