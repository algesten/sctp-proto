mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use sctp_proto::AssociationError;
use sctp_proto::ClientConfig;
use sctp_proto::ConnectError;
use sctp_proto::DatagramEvent;
use sctp_proto::Endpoint;
use sctp_proto::EndpointConfig;
use sctp_proto::EndpointEvent;
use sctp_proto::Error;
use sctp_proto::Event;
use sctp_proto::Payload;
use sctp_proto::PayloadProtocolIdentifier;
use sctp_proto::ServerConfig;
use sctp_proto::TransportConfig;

#[test]
fn four_way_handshake_exchanges_init_init_ack_cookie_echo_cookie_ack() {
    let now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();

    let mut a = SimPeer::new_client(EndpointConfig::new(), addr_a);
    let mut b = SimPeer::new_server(EndpointConfig::new(), ServerConfig::new(), addr_b);
    let (ha, assoc_a) = a.ep.connect(now, ClientConfig::new(), addr_b).unwrap();
    a.handle = Some(ha);
    a.assoc = Some(assoc_a);

    // Step 1: Client emits INIT with verification_tag == 0
    let p1 = a.poll_transmits(now);
    assert_eq!(p1.len(), 1);
    let (sp, dp, vtag, _) = parse_common_header(&p1[0]);
    assert_eq!((sp, dp, vtag), (5000, 5000, 0));
    let c1 = parse_wire_chunks(&p1[0]);
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].typ, CT_INIT);
    let client_init_tag = u32::from_be_bytes(c1[0].value[0..4].try_into().unwrap());
    assert_ne!(client_init_tag, 0);

    // Step 2: Server receives INIT, emits INIT-ACK with vtag == client_init_tag
    b.receive(now, addr_a, p1[0].clone());
    let p2 = b.poll_transmits(now);
    assert_eq!(p2.len(), 1);
    let (_, _, vtag2, _) = parse_common_header(&p2[0]);
    assert_eq!(vtag2, client_init_tag);
    let c2 = parse_wire_chunks(&p2[0]);
    assert_eq!(c2.len(), 1);
    assert_eq!(c2[0].typ, CT_INIT_ACK);
    let server_init_tag = u32::from_be_bytes(c2[0].value[0..4].try_into().unwrap());
    assert_ne!(server_init_tag, 0);

    // Step 3: Client receives INIT-ACK, emits COOKIE-ECHO with vtag == server_init_tag
    a.receive(now, addr_b, p2[0].clone());
    let p3 = a.poll_transmits(now);
    assert_eq!(p3.len(), 1);
    let (_, _, vtag3, _) = parse_common_header(&p3[0]);
    assert_eq!(vtag3, server_init_tag);
    assert!(has_chunk_type(&p3[0], CT_COOKIE_ECHO));

    // Step 4: Server receives COOKIE-ECHO, emits Connected + COOKIE-ACK
    b.receive(now, addr_a, p3[0].clone());
    let p4 = b.poll_transmits(now);
    assert!(b.has_connected());
    assert_eq!(p4.len(), 1);
    assert!(has_chunk_type(&p4[0], CT_COOKIE_ACK));

    // Step 5: Client receives COOKIE-ACK, emits Connected
    a.receive(now, addr_b, p4[0].clone());
    a.drain_events();
    assert!(a.has_connected());
    assert!(!a.assoc().is_handshaking());
    assert!(!b.assoc().is_handshaking());
}

#[test]
fn handshake_recovers_from_lost_init_init_ack_cookie_echo_and_cookie_ack() {
    // Drop each of the 4 handshake flights once by exact chunk type and verify T1 recovery.
    for drop_chunk in [CT_INIT, CT_INIT_ACK, CT_COOKIE_ECHO, CT_COOKIE_ACK] {
        let now = Instant::now();
        let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();

        let tc = TransportConfig::default()
            .with_rto_initial_ms(100)
            .with_rto_min_ms(100)
            .with_rto_max_ms(400);
        let mut a = SimPeer::new_client(EndpointConfig::new(), addr_a);
        let mut sc = ServerConfig::new();
        sc.transport = Arc::new(tc);
        let b = SimPeer::new_server(EndpointConfig::new(), sc, addr_b);

        let mut cc = ClientConfig::new();
        cc.transport = Arc::new(
            TransportConfig::default()
                .with_rto_initial_ms(100)
                .with_rto_min_ms(100)
                .with_rto_max_ms(400),
        );
        let (ha, assoc_a) = a.ep.connect(now, cc, addr_b).unwrap();
        a.handle = Some(ha);
        a.assoc = Some(assoc_a);

        let mut net = SimNet {
            a,
            b,
            now,
            a_to_b: Default::default(),
            b_to_a: Default::default(),
        };

        let mut target_seen = 0usize;
        let mut dropped = false;
        for _ in 0..64 {
            let mut moved = false;
            loop {
                net.gather();
                let mut progress = false;
                while let Some(pkt) = net.a_to_b.pop_front() {
                    progress = true;
                    if has_chunk_type(&pkt, drop_chunk) {
                        target_seen += 1;
                        if !dropped {
                            dropped = true;
                            continue;
                        }
                    }
                    net.b.receive(net.now, net.a.addr, pkt);
                    net.b.drain_events();
                }
                while let Some(pkt) = net.b_to_a.pop_front() {
                    progress = true;
                    if has_chunk_type(&pkt, drop_chunk) {
                        target_seen += 1;
                        if !dropped {
                            dropped = true;
                            continue;
                        }
                    }
                    net.a.receive(net.now, net.b.addr, pkt);
                    net.a.drain_events();
                }
                if !progress {
                    break;
                }
                moved = true;
            }
            if net.a.has_connected() && net.b.has_connected() {
                break;
            }
            if !moved && net.advance_to_next_timeout().is_none() {
                break;
            }
        }
        assert!(dropped, "expected to drop handshake chunk {drop_chunk}");
        assert!(
            target_seen >= 2,
            "expected chunk {drop_chunk} to be retransmitted after loss, saw {target_seen}"
        );
        assert!(
            net.a.has_connected() && net.b.has_connected(),
            "handshake must recover when chunk {drop_chunk} is dropped"
        );

        // Verify data flows cleanly after recovery
        net.a
            .assoc_mut()
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap()
            .write(b"post-recovery")
            .unwrap();
        net.drive_until_idle(16);
        let msgs = net.b.read_all_messages(0);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0, b"post-recovery");
    }
}

#[test]
fn t1_init_exponential_backoff_and_exhaustion() {
    let mut now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();

    let mut a = SimPeer::new_client(EndpointConfig::new(), addr_a);
    let mut cc = ClientConfig::new();
    cc.transport = Arc::new(
        TransportConfig::default()
            .with_rto_initial_ms(100)
            .with_rto_min_ms(100)
            .with_rto_max_ms(300)
            .with_max_init_retransmits(Some(3)),
    );
    let (ha, assoc_a) = a.ep.connect(now, cc, addr_b).unwrap();
    a.handle = Some(ha);
    a.assoc = Some(assoc_a);

    // Initial INIT
    let initial = a.poll_transmits(now);
    assert_eq!(initial.len(), 1);
    assert!(has_chunk_type(&initial[0], CT_INIT));

    // Verify exponential backoff intervals: 100ms, 200ms, 300ms (clamped at rto_max_ms)
    let expected_delays_ms = [100u64, 200, 300];
    for (idx, &expected_ms) in expected_delays_ms.iter().enumerate() {
        let deadline = a.poll_timeout().expect("T1-init timer active");
        assert_eq!(
            deadline.duration_since(now),
            Duration::from_millis(expected_ms),
            "backoff mismatch at retry {idx}"
        );
        // 1ms before deadline: no retransmit yet
        a.handle_timeout(deadline - Duration::from_millis(1));
        assert!(
            a.poll_transmits(deadline - Duration::from_millis(1))
                .is_empty()
        );

        now = deadline;
        a.handle_timeout(now);
        let pkts = a.poll_transmits(now);
        assert_eq!(pkts.len(), 1, "expected INIT retry {idx}");
        assert!(has_chunk_type(&pkts[0], CT_INIT));
        assert_eq!(
            parse_common_header(&pkts[0]).2,
            0,
            "INIT retry vtag must be 0"
        );
    }

    // One more expiry exhausts max_init_retransmits(Some(3)) -> HandshakeFailed
    let final_deadline = a.poll_timeout().expect("final T1-init timer");
    now = final_deadline;
    a.handle_timeout(now);
    assert!(a.poll_transmits(now).is_empty());
    let failed = a
        .events
        .iter()
        .any(|e| matches!(e, Event::HandshakeFailed { .. }));
    assert!(failed, "expected HandshakeFailed after T1-init exhaustion");
}

#[test]
fn t1_cookie_backoff_and_exhaustion() {
    let mut now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();

    let mut a = SimPeer::new_client(EndpointConfig::new(), addr_a);
    let mut b = SimPeer::new_server(EndpointConfig::new(), ServerConfig::new(), addr_b);
    let mut cc = ClientConfig::new();
    cc.transport = Arc::new(
        TransportConfig::default()
            .with_rto_initial_ms(100)
            .with_rto_max_ms(250)
            .with_max_init_retransmits(Some(2)),
    );
    let (ha, assoc_a) = a.ep.connect(now, cc, addr_b).unwrap();
    a.handle = Some(ha);
    a.assoc = Some(assoc_a);

    // Exchange INIT -> INIT-ACK
    let init = a.poll_transmits(now);
    b.receive(now, addr_a, init[0].clone());
    let init_ack = b.poll_transmits(now);
    a.receive(now, addr_b, init_ack[0].clone());

    // Initial COOKIE-ECHO (dropped)
    let ce = a.poll_transmits(now);
    assert_eq!(ce.len(), 1);
    assert!(has_chunk_type(&ce[0], CT_COOKIE_ECHO));

    // Retries 1 & 2, then exhaustion
    for expected_ms in [100u64, 200] {
        let deadline = a.poll_timeout().unwrap();
        assert_eq!(
            deadline.duration_since(now),
            Duration::from_millis(expected_ms)
        );
        now = deadline;
        a.handle_timeout(now);
        let retry = a.poll_transmits(now);
        assert_eq!(retry.len(), 1);
        assert!(has_chunk_type(&retry[0], CT_COOKIE_ECHO));
    }

    let final_deadline = a.poll_timeout().unwrap();
    assert_eq!(
        final_deadline.duration_since(now),
        Duration::from_millis(250)
    );
    now = final_deadline;
    a.handle_timeout(now);
    assert!(a.poll_transmits(now).is_empty());
    assert!(
        a.events
            .iter()
            .any(|e| matches!(e, Event::HandshakeFailed { .. }))
    );
}

#[test]
fn server_rejects_malformed_and_invalid_handshake_packets() {
    let now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let mut ep = Endpoint::new(
        Arc::new(EndpointConfig::new()),
        Some(Arc::new(ServerConfig::new())),
    );

    // 1. Packet too small (<12 bytes)
    assert!(
        ep.handle(now, addr_a, None, None, Bytes::from_static(&[1, 2, 3]))
            .is_none()
    );

    // 2. Corrupted CRC32C on valid INIT
    let mut client = Endpoint::new(Arc::new(EndpointConfig::new()), None);
    let (_, mut c_assoc) = client
        .connect(now, ClientConfig::new(), "127.0.0.1:5001".parse().unwrap())
        .unwrap();
    let Payload::RawEncode(init_pkts) = c_assoc.poll_transmit(now).unwrap().payload else {
        panic!("expected raw encode");
    };
    let mut bad_crc = init_pkts[0].to_vec();
    bad_crc[8] ^= 0xff;
    assert!(
        ep.handle(now, addr_a, None, None, Bytes::from(bad_crc))
            .is_none()
    );

    // 3. INIT with non-zero verification tag in common header must not produce INIT-ACK
    let init_chunks = parse_wire_chunks(&init_pkts[0]);
    let init_chunk_raw = build_chunk(CT_INIT, 0, &init_chunks[0].value);
    let bad_vtag_init = build_sctp_packet(5000, 5000, 0x1234_5678, &[&init_chunk_raw]);
    if let Some((ch, DatagramEvent::NewAssociation(mut a))) =
        ep.handle(now, addr_a, None, None, bad_vtag_init)
    {
        assert!(
            a.poll_transmit(now).is_none(),
            "INIT with non-zero verification tag must not produce INIT-ACK"
        );
        let _ = ep.handle_event(ch, EndpointEvent::drained());
    }

    // 4. INIT bundled with SHUTDOWN-ACK (RFC 9260 §5.1 forbids bundled INIT)
    let shutdown_ack = build_chunk(CT_SHUTDOWN_ACK, 0, &[]);
    let bundled_init = build_sctp_packet(5000, 5000, 0, &[&init_chunk_raw, &shutdown_ack]);
    // Endpoint may hand it to a new association, which MUST reject it during packet check
    // and emit no INIT-ACK.
    if let Some((ch, DatagramEvent::NewAssociation(mut a))) =
        ep.handle(now, addr_a, None, None, bundled_init)
    {
        assert!(
            a.poll_transmit(now).is_none(),
            "bundled INIT must not produce INIT-ACK"
        );
        let _ = ep.handle_event(ch, EndpointEvent::drained());
    }

    // 5. INIT with zero initiate_tag (RFC 9260 §3.3.2) -> must not produce INIT-ACK
    let mut zero_tag_val = init_chunks[0].value.clone();
    zero_tag_val[0..4].copy_from_slice(&0u32.to_be_bytes());
    let zero_tag_chunk = build_chunk(CT_INIT, 0, &zero_tag_val);
    let zero_tag_pkt = build_sctp_packet(5000, 5000, 0, &[&zero_tag_chunk]);
    if let Some((ch, DatagramEvent::NewAssociation(mut a))) =
        ep.handle(now, addr_a, None, None, zero_tag_pkt)
    {
        assert!(
            a.poll_transmit(now).is_none(),
            "INIT with zero initiate_tag must not produce INIT-ACK"
        );
        let _ = ep.handle_event(ch, EndpointEvent::drained());
    }

    // 6. Non-INIT first packet (e.g., DATA or SACK with vtag=0)
    let sack = build_sack_chunk(0, 65536, &[], &[]);
    let non_init = build_sctp_packet(5000, 5000, 0, &[&sack]);
    assert!(ep.handle(now, addr_a, None, None, non_init).is_none());

    // 7. Zero-length chunk header (length = 0)
    let zero_len_pkt = build_sctp_packet(5000, 5000, 0, &[&[CT_INIT, 0, 0, 0]]);
    assert!(ep.handle(now, addr_a, None, None, zero_len_pkt).is_none());

    // 8. Reject new associations toggle
    ep.reject_new_associations();
    assert!(
        ep.handle(now, addr_a, None, None, init_pkts[0].clone())
            .is_none(),
        "endpoint with reject_new_associations must refuse valid INIT"
    );
}

#[test]
fn corrupted_cookie_echo_does_not_establish_association() {
    let now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();

    let mut a = SimPeer::new_client(EndpointConfig::new(), addr_a);
    let mut b = SimPeer::new_server(EndpointConfig::new(), ServerConfig::new(), addr_b);
    let (ha, assoc_a) = a.ep.connect(now, ClientConfig::new(), addr_b).unwrap();
    a.handle = Some(ha);
    a.assoc = Some(assoc_a);

    let init = a.poll_transmits(now);
    b.receive(now, addr_a, init[0].clone());
    let init_ack = b.poll_transmits(now);
    a.receive(now, addr_b, init_ack[0].clone());
    let ce = a.poll_transmits(now);

    // Corrupt a byte inside the cookie payload and recompute valid SCTP CRC32C
    let (_, _, vtag, _) = parse_common_header(&ce[0]);
    let mut ce_chunks = parse_wire_chunks(&ce[0]);
    assert_eq!(ce_chunks[0].typ, CT_COOKIE_ECHO);
    ce_chunks[0].value[0] ^= 0x55;
    let bad_ce_chunk = build_chunk(CT_COOKIE_ECHO, 0, &ce_chunks[0].value);
    let bad_ce_pkt = build_sctp_packet(5000, 5000, vtag, &[&bad_ce_chunk]);

    b.receive(now, addr_a, bad_ce_pkt);
    assert!(b.poll_transmits(now).is_empty());
    assert!(
        !b.has_connected(),
        "corrupted COOKIE-ECHO must not establish"
    );

    // Genuine COOKIE-ECHO still succeeds afterwards
    b.receive(now, addr_a, ce[0].clone());
    let ca = b.poll_transmits(now);
    assert!(b.has_connected());
    assert_eq!(ca.len(), 1);
    assert!(has_chunk_type(&ca[0], CT_COOKIE_ACK));
}

#[test]
fn endpoint_connect_validation_and_drained_cleanup() {
    let now = Instant::now();
    let mut ep = Endpoint::new(Arc::new(EndpointConfig::new()), None);

    // Remote UDP port 0 rejected
    let zero_udp: SocketAddr = "127.0.0.1:0".parse().unwrap();
    assert!(matches!(
        ep.connect(now, ClientConfig::new(), zero_udp),
        Err(ConnectError::InvalidRemoteAddress(_))
    ));

    // Local/remote SCTP port 0 rejected
    let valid_addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let mut cc = ClientConfig::new();
    cc.transport = Arc::new(TransportConfig::default().with_local_port(0));
    assert!(matches!(
        ep.connect(now, cc, valid_addr),
        Err(ConnectError::InvalidSctpPort)
    ));

    // Drain removes association from endpoint routing: a HEARTBEAT routes before drain, not after.
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"probe")
        .unwrap();
    net.gather();
    let (sp, dp, b_vtag, _) = parse_common_header(net.a_to_b.front().unwrap());
    net.drive_until_idle(16);

    let hb_chunk = build_heartbeat_chunk(b"alive");
    let hb_pkt = build_sctp_packet(sp, dp, b_vtag, &[&hb_chunk]);
    assert!(
        net.b
            .ep
            .handle(net.now, net.a.addr, None, None, hb_pkt.clone())
            .is_some(),
        "endpoint must route packet before EndpointEvent::drained()"
    );
    let b_handle = net.b.handle.unwrap();
    assert!(
        net.b
            .ep
            .handle_event(b_handle, EndpointEvent::drained())
            .is_none()
    );
    assert!(
        net.b
            .ep
            .handle(net.now, net.a.addr, None, None, hb_pkt)
            .is_none(),
        "endpoint must drop packets for drained association"
    );
}

#[test]
fn heartbeat_echoes_exact_opaque_payload() {
    let mut net = SimNet::established();

    // Learn B's verification tag (what A puts on packets to B) by sending 1 message
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"probe")
        .unwrap();
    net.gather();
    let first_pkt = net.a_to_b.front().unwrap().clone();
    let (sp, dp, b_vtag, _) = parse_common_header(&first_pkt);
    net.drive_until_idle(16);

    for info in [
        &b"ping"[..],
        &b"1"[..],
        &b"odd-length-heartbeat-payload!"[..],
        &[0xAB; 128][..],
    ] {
        let hb_chunk = build_heartbeat_chunk(info);
        let hb_pkt = build_sctp_packet(sp, dp, b_vtag, &[&hb_chunk]);
        net.b.receive(net.now, net.a.addr, hb_pkt);
        let replies = net.b.poll_transmits(net.now);
        assert_eq!(
            replies.len(),
            1,
            "expected HEARTBEAT-ACK for len {}",
            info.len()
        );
        let chunks = parse_wire_chunks(&replies[0]);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].typ, CT_HEARTBEAT_ACK);
        // Parameter TLV inside HEARTBEAT-ACK: type=1 (u16), len=4+info.len() (u16), info
        let p_type = u16::from_be_bytes([chunks[0].value[0], chunks[0].value[1]]);
        let p_len = u16::from_be_bytes([chunks[0].value[2], chunks[0].value[3]]) as usize;
        assert_eq!(p_type, 1);
        assert_eq!(&chunks[0].value[4..p_len], info);
    }
}

#[test]
fn user_initiated_abort_closes_association_immediately() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"init")
        .unwrap();
    net.gather();
    let (sp, dp, b_vtag, _) = parse_common_header(net.a_to_b.front().unwrap());
    net.drive_until_idle(16);
    let _ = net.b.read_all_messages(0);
    net.b.take_events();

    let abort = build_abort_chunk(&[(12, b"bye")]);
    let pkt = build_sctp_packet(sp, dp, b_vtag, &[&abort]);
    net.b.receive(net.now, net.a.addr, pkt);
    net.b.drain_events();

    assert!(net.b.assoc().is_closed(), "ABORT must close association");
    assert!(
        net.b
            .events
            .iter()
            .any(|e| matches!(e, Event::AssociationLost { .. })),
        "ABORT must emit AssociationLost"
    );
    assert!(net.b.poll_transmits(net.now).is_empty());
}

#[test]
#[ignore = "known bug: cause-12 ABORT returns Ok so bundled trailing DATA is still processed"]
fn known_bug_abort_stops_processing_subsequent_bundled_data() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"seed")
        .unwrap();
    net.gather();
    let seed = net.a_to_b.front().unwrap().clone();
    let (sp, dp, b_vtag, _) = parse_common_header(&seed);
    let seed_tsn = data_tsn(&parse_wire_chunks(&seed)[0].value);
    net.drive_until_idle(16);
    let _ = net.b.read_all_messages(0);
    net.b.take_events();

    // Bundle ABORT (cause 12) followed by a valid next-TSN DATA chunk (SSN 0 on stream 0).
    // RFC 9260 §3.3.7: receiver MUST stop processing further chunks in the packet after ABORT.
    let abort = build_abort_chunk(&[(12, b"bye")]);
    let data = build_data_chunk(
        0x03,
        seed_tsn.wrapping_add(1),
        0,
        0,
        53,
        b"must-not-be-delivered",
    );
    let pkt = build_sctp_packet(sp, dp, b_vtag, &[&abort, &data]);
    net.b.receive(net.now, net.a.addr, pkt);
    net.b.drain_events();

    assert!(net.b.assoc().is_closed());
    assert!(
        net.b.read_all_messages(0).is_empty(),
        "DATA bundled after ABORT must not be delivered"
    );
}

#[test]
fn non_user_abort_closes_association() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"x")
        .unwrap();
    net.gather();
    let (sp, dp, b_vtag, _) = parse_common_header(net.a_to_b.front().unwrap());
    net.drive_until_idle(16);
    net.b.take_events();

    // Protocol violation cause (13) in ABORT
    let abort = build_abort_chunk(&[(13, b"oops")]);
    let pkt = build_sctp_packet(sp, dp, b_vtag, &[&abort]);
    net.b.receive(net.now, net.a.addr, pkt);
    net.b.drain_events();
    assert!(net.b.assoc().is_closed());
    assert!(net.b.events.iter().any(|e| matches!(
        e,
        Event::AssociationLost {
            reason: AssociationError::AssociationClosed
        }
    )));
}

#[test]
fn current_behavior_error_chunk_closes_association() {
    // Deviation note: RFC 9260 §3.3.10 states an ERROR chunk is not fatal in and of itself,
    // but sctp-proto currently closes the association upon receiving any ERROR chunk.
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"x")
        .unwrap();
    net.gather();
    let (sp, dp, b_vtag, _) = parse_common_header(net.a_to_b.front().unwrap());
    net.drive_until_idle(16);
    net.b.take_events();

    let mut cause = Vec::new();
    cause.extend_from_slice(&13u16.to_be_bytes());
    cause.extend_from_slice(&8u16.to_be_bytes());
    cause.extend_from_slice(b"oops");
    let chunk = build_chunk(CT_ERROR, 0, &cause);
    let pkt = build_sctp_packet(sp, dp, b_vtag, &[&chunk]);

    net.b.receive(net.now, net.a.addr, pkt);
    net.b.drain_events();
    assert!(net.b.assoc().is_closed());
    assert!(net.b.events.iter().any(|e| matches!(
        e,
        Event::AssociationLost {
            reason: AssociationError::AssociationClosed
        }
    )));
}

#[test]
#[ignore = "known bug: client-only Endpoint unwraps server_config on unsolicited INIT vtag=0"]
fn known_bug_client_only_endpoint_ignores_unsolicited_init() {
    let mut net = SimNet::established();
    let mut init_val = Vec::new();
    init_val.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    init_val.extend_from_slice(&65536u32.to_be_bytes());
    init_val.extend_from_slice(&10u16.to_be_bytes());
    init_val.extend_from_slice(&10u16.to_be_bytes());
    init_val.extend_from_slice(&1u32.to_be_bytes());
    let init = build_chunk(CT_INIT, 0, &init_val);
    let pkt = build_sctp_packet(5001, 5000, 0, &[&init]);
    let res = net.a.ep.handle(net.now, net.b.addr, None, None, pkt);
    assert!(res.is_none());
}

#[test]
fn graceful_shutdown_three_way_and_loss_recovery() {
    // Test clean shutdown plus dropping SHUTDOWN, SHUTDOWN-ACK, or SHUTDOWN-COMPLETE once.
    for drop_which in [
        None,
        Some(CT_SHUTDOWN),
        Some(CT_SHUTDOWN_ACK),
        Some(CT_SHUTDOWN_COMPLETE),
    ] {
        let mut net = SimNet::established();
        net.a.assoc_mut().shutdown().unwrap();
        assert!(net.a.assoc().is_closing());

        // Writing during shutdown must fail with ErrStreamClosed
        net.a
            .assoc_mut()
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap();
        assert_eq!(
            net.a.assoc_mut().stream(0).unwrap().write(b"nope"),
            Err(Error::ErrStreamClosed)
        );

        let mut dropped = false;
        let mut shutdown_count = 0usize;
        let mut shutdown_ack_count = 0usize;
        let mut shutdown_complete_count = 0usize;

        for _ in 0..64 {
            let mut moved = false;
            loop {
                net.gather();
                let mut progress = false;
                while let Some(pkt) = net.a_to_b.pop_front() {
                    progress = true;
                    if has_chunk_type(&pkt, CT_SHUTDOWN) {
                        shutdown_count += 1;
                        if !dropped && drop_which == Some(CT_SHUTDOWN) {
                            dropped = true;
                            continue;
                        }
                    }
                    if has_chunk_type(&pkt, CT_SHUTDOWN_COMPLETE) {
                        shutdown_complete_count += 1;
                        if !dropped && drop_which == Some(CT_SHUTDOWN_COMPLETE) {
                            dropped = true;
                            continue;
                        }
                    }
                    net.b.receive(net.now, net.a.addr, pkt);
                    net.b.drain_events();
                }
                while let Some(pkt) = net.b_to_a.pop_front() {
                    progress = true;
                    if has_chunk_type(&pkt, CT_SHUTDOWN_ACK) {
                        shutdown_ack_count += 1;
                        if !dropped && drop_which == Some(CT_SHUTDOWN_ACK) {
                            dropped = true;
                            continue;
                        }
                    }
                    net.a.receive(net.now, net.b.addr, pkt);
                    net.a.drain_events();
                }
                if !progress {
                    break;
                }
                moved = true;
            }
            if net.b.assoc().is_closed() && shutdown_complete_count > 0 {
                break;
            }
            if !moved && net.advance_to_next_timeout().is_none() {
                break;
            }
        }

        if drop_which.is_some() {
            assert!(dropped, "expected to drop {drop_which:?}");
        }
        assert!(shutdown_count > 0, "must emit SHUTDOWN ({drop_which:?})");
        assert!(
            shutdown_ack_count > 0,
            "must emit SHUTDOWN-ACK ({drop_which:?})"
        );
        assert!(
            shutdown_complete_count > 0,
            "must emit SHUTDOWN-COMPLETE ({drop_which:?})"
        );
        if drop_which == Some(CT_SHUTDOWN) {
            assert!(shutdown_count >= 2, "SHUTDOWN must be retransmitted");
        }
        if drop_which == Some(CT_SHUTDOWN_ACK) || drop_which == Some(CT_SHUTDOWN_COMPLETE) {
            assert!(
                shutdown_ack_count >= 2,
                "SHUTDOWN-ACK must be retransmitted on {drop_which:?} loss"
            );
        }
        assert!(net.b.assoc().is_closed());
    }
}

#[test]
#[ignore = "known bug: shutdown() checks unused inflight_queue_length instead of inflight_len()"]
fn known_bug_shutdown_waits_for_inflight_data_before_sending_shutdown() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"final-message")
        .unwrap();

    // Put DATA in flight and initiate shutdown before it is acknowledged.
    net.gather();
    let data_pkt = net.a_to_b.pop_front().unwrap();
    assert!(has_chunk_type(&data_pkt, CT_DATA));

    net.a.assoc_mut().shutdown().unwrap();
    // RFC 9260 §9.2: SHUTDOWN MUST NOT be sent while DATA is still unacknowledged.
    let premature = net.a.poll_transmits(net.now);
    assert!(
        premature.is_empty(),
        "SHUTDOWN sent prematurely while DATA is still in flight"
    );

    // Even if the initial DATA packet was dropped, T3-rtx must deliver it before SHUTDOWN.
    net.drive_until_idle(32);
    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, b"final-message");
    assert!(net.a.assoc().is_closed() && net.b.assoc().is_closed());
}

#[test]
#[ignore = "known bug: one-way shutdown initiator remains closing after SHUTDOWN-COMPLETE"]
fn known_bug_one_way_shutdown_initiator_reaches_closed() {
    let mut net = SimNet::established();
    net.a.assoc_mut().shutdown().unwrap();
    net.drive_until_idle(32);
    assert!(net.b.assoc().is_closed());
    assert!(
        net.a.assoc().is_closed(),
        "initiator must transition to Closed after sending SHUTDOWN-COMPLETE"
    );
}

#[test]
fn simultaneous_shutdown_converges_cleanly() {
    let mut net = SimNet::established();
    net.a.assoc_mut().shutdown().unwrap();
    net.b.assoc_mut().shutdown().unwrap();

    // Both emit SHUTDOWN simultaneously before seeing each other's SHUTDOWN
    let (na, nb) = net.gather();
    assert_eq!(na, 1);
    assert_eq!(nb, 1);
    assert!(has_chunk_type(net.a_to_b.front().unwrap(), CT_SHUTDOWN));
    assert!(has_chunk_type(net.b_to_a.front().unwrap(), CT_SHUTDOWN));

    net.drive_until_idle(32);
    assert!(
        net.a.assoc().is_closed() && net.b.assoc().is_closed(),
        "both peers must reach Closed after simultaneous shutdown"
    );
}

#[test]
fn snap_bidirectional_custom_ports_and_asymmetric_limits() {
    let tc_a = TransportConfig::default()
        .with_local_port(6001)
        .with_remote_port(6002)
        .with_max_num_inbound_streams(4)
        .with_max_send_message_size(8192)
        .with_max_receive_message_size(4096);
    let tc_b = TransportConfig::default()
        .with_local_port(6002)
        .with_remote_port(6001)
        .with_max_num_inbound_streams(8)
        .with_max_send_message_size(4096)
        .with_max_receive_message_size(8192);

    let mut net = SimNet::established_snap(tc_a, tc_b);
    assert!(!net.a.assoc().is_handshaking());
    assert!(!net.b.assoc().is_handshaking());

    net.a
        .assoc_mut()
        .open_stream(3, PayloadProtocolIdentifier::String)
        .unwrap()
        .write(&vec![b'A'; 6000])
        .unwrap();
    net.b
        .assoc_mut()
        .open_stream(3, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(&vec![b'B'; 3000])
        .unwrap();

    // Exceeding B's max_send_message_size (4096) fails immediately
    assert_eq!(
        net.b
            .assoc_mut()
            .stream(3)
            .unwrap()
            .write(&vec![b'X'; 4097]),
        Err(Error::ErrOutboundPacketTooLarge)
    );

    net.drive_until_idle(32);
    let from_a = net.b.read_all_messages(3);
    let from_b = net.a.read_all_messages(3);
    assert_eq!(from_a.len(), 1);
    assert_eq!(from_a[0].0.len(), 6000);
    assert_eq!(from_a[0].1, PayloadProtocolIdentifier::String);
    assert_eq!(from_b.len(), 1);
    assert_eq!(from_b[0].0.len(), 3000);
    assert_eq!(from_b[0].1, PayloadProtocolIdentifier::Binary);
}
