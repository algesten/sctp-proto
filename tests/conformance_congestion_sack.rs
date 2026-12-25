mod common;

use std::time::Duration;

use common::*;
use sctp_proto::{EndpointConfig, PayloadProtocolIdentifier, TransportConfig};

#[test]
fn delayed_ack_fires_at_200ms_on_single_packet_and_immediately_on_second_packet() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Packet 1 -> B MUST NOT emit immediate SACK, MUST arm 200ms delayed-ACK timer
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"pkt-1")
        .unwrap();
    let p1 = net.a.poll_transmits(net.now);
    assert_eq!(p1.len(), 1);
    net.b.receive(net.now, net.a.addr, p1[0].clone());
    assert!(
        net.b.poll_transmits(net.now).is_empty(),
        "first in-order DATA must delay SACK"
    );
    let ack_deadline = net
        .b
        .poll_timeout()
        .expect("delayed ACK timer must be armed");
    assert_eq!(
        ack_deadline.duration_since(net.now),
        Duration::from_millis(200)
    );

    // 1ms before deadline: still no SACK
    net.b
        .handle_timeout(ack_deadline - Duration::from_millis(1));
    assert!(
        net.b
            .poll_transmits(ack_deadline - Duration::from_millis(1))
            .is_empty()
    );

    // At 200ms deadline: SACK emitted!
    net.now = ack_deadline;
    net.b.handle_timeout(net.now);
    let sacks = net.b.poll_transmits(net.now);
    assert_eq!(sacks.len(), 1);
    assert!(has_chunk_type(&sacks[0], CT_SACK));
    net.a.receive(net.now, net.b.addr, sacks[0].clone());

    // Now send 2 packets in a row: 1st delays, 2nd triggers IMMEDIATE SACK (no timer wait)
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"pkt-2")
        .unwrap();
    let p2 = net.a.poll_transmits(net.now).pop().unwrap();
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"pkt-3")
        .unwrap();
    let p3 = net.a.poll_transmits(net.now).pop().unwrap();

    net.b.receive(net.now, net.a.addr, p2);
    assert!(net.b.poll_transmits(net.now).is_empty());

    net.b.receive(net.now, net.a.addr, p3);
    let imm_sacks = net.b.poll_transmits(net.now);
    assert_eq!(
        imm_sacks.len(),
        1,
        "2nd in-order DATA must trigger immediate SACK"
    );
    assert!(has_chunk_type(&imm_sacks[0], CT_SACK));
    assert!(
        net.b.poll_timeout().is_none(),
        "ACK timer must be stopped after immediate SACK"
    );
}

#[test]
fn immediate_sack_bit_forces_immediate_ack_on_first_packet() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    net.a.assoc_mut().stream(0).unwrap().write(b"seed").unwrap();
    let p = net.a.poll_transmits(net.now).pop().unwrap();
    let (sp, dp, b_vtag, _) = parse_common_header(&p);
    let chunks = parse_wire_chunks(&p);
    let tsn = data_tsn(&chunks[0].value);

    // Re-encode with I-bit (0x08) | B (0x02) | E (0x01) = 0x0B
    let data_i = build_data_chunk(0x0B, tsn, 0, 0, 53, b"immediate");
    let pkt = build_sctp_packet(sp, dp, b_vtag, &[&data_i]);

    net.b.receive(net.now, net.a.addr, pkt);
    let sacks = net.b.poll_transmits(net.now);
    assert_eq!(
        sacks.len(),
        1,
        "I-bit must trigger immediate SACK on first packet"
    );
    assert!(has_chunk_type(&sacks[0], CT_SACK));
}

#[test]
fn gap_ack_blocks_report_disjoint_holes_and_merge_on_closure() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Generate 6 sequential single-chunk packets (TSNs t+0 .. t+5)
    let mut pkts = Vec::new();
    let mut tsns = Vec::new();
    for i in 0..6 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(format!("m{i}").as_bytes())
            .unwrap();
        let p = net.a.poll_transmits(net.now).pop().unwrap();
        tsns.push(data_tsn(&parse_wire_chunks(&p)[0].value));
        pkts.push(p);
    }

    // Deliver t+0 (delayed ACK)
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    assert!(net.b.poll_transmits(net.now).is_empty());

    // Skip t+1, deliver t+2 -> immediate SACK: cum=t+0, gap=[(2, 2)]
    net.b.receive(net.now, net.a.addr, pkts[2].clone());
    let s1 = parse_sack_value(&parse_wire_chunks(&net.b.poll_transmits(net.now)[0])[0].value);
    assert_eq!(s1.cum_tsn, tsns[0]);
    assert_eq!(s1.gaps, vec![(2, 2)]);

    // Skip t+3, deliver t+4 and t+5 -> immediate SACK: cum=t+0, gaps=[(2, 2), (4, 5)]
    net.b.receive(net.now, net.a.addr, pkts[4].clone());
    let _ = net.b.poll_transmits(net.now);
    net.b.receive(net.now, net.a.addr, pkts[5].clone());
    let s2 = parse_sack_value(&parse_wire_chunks(&net.b.poll_transmits(net.now)[0])[0].value);
    assert_eq!(s2.cum_tsn, tsns[0]);
    assert_eq!(s2.gaps, vec![(2, 2), (4, 5)]);

    // Fill t+3 -> two gap blocks merge into one: cum=t+0, gaps=[(2, 5)]
    net.b.receive(net.now, net.a.addr, pkts[3].clone());
    let s3 = parse_sack_value(&parse_wire_chunks(&net.b.poll_transmits(net.now)[0])[0].value);
    assert_eq!(s3.cum_tsn, tsns[0]);
    assert_eq!(s3.gaps, vec![(2, 5)]);

    // Fill t+1 -> cumulative TSN leaps to t+5 and gaps become empty!
    net.b.receive(net.now, net.a.addr, pkts[1].clone());
    let s4_pkts = net.b.poll_transmits(net.now);
    let sack = if s4_pkts.is_empty() {
        net.now = net.b.poll_timeout().unwrap();
        net.b.handle_timeout(net.now);
        net.b.poll_transmits(net.now).pop().unwrap()
    } else {
        s4_pkts[0].clone()
    };
    let s4 = parse_sack_value(&parse_wire_chunks(&sack)[0].value);
    assert_eq!(s4.cum_tsn, tsns[5]);
    assert!(s4.gaps.is_empty());
    assert_eq!(net.b.read_all_messages(0).len(), 6);
}

#[test]
fn fast_retransmit_triggers_on_three_new_miss_reports_before_t3_timeout() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default().with_rto_initial_ms(3000),
        TransportConfig::default().with_rto_initial_ms(3000),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Queue 5 messages (~500B each) and transmit; initial cwnd (~4912B) lets all 5 fly.
    let mut pkts = Vec::new();
    for i in 0..5u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 500])
            .unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
    }
    assert_eq!(pkts.len(), 5);
    let lost_tsn = data_tsn(&parse_wire_chunks(&pkts[1])[0].value);

    // Deliver pkt 0 (in order), DROP pkt 1, deliver pkts 2, 3, 4 (3 gap SACKs!)
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    for p in &pkts[2..] {
        net.b.receive(net.now, net.a.addr, p.clone());
        for sack in net.b.poll_transmits(net.now) {
            net.a.receive(net.now, net.b.addr, sack);
        }
    }

    // Without advancing time anywhere near T3 (3000ms), A must immediately fast-retransmit lost_tsn!
    let fast_rtx = net.a.poll_transmits(net.now);
    assert_eq!(fast_rtx.len(), 1, "expected immediate fast retransmit");
    assert_eq!(
        data_tsn(&parse_wire_chunks(&fast_rtx[0])[0].value),
        lost_tsn
    );
    assert_eq!(net.a.assoc().stats().get_num_fast_retrans(), 1);
    assert_eq!(net.a.assoc().stats().get_num_t3timeouts(), 0);

    // Deliver fast-retransmitted packet -> all 5 messages arrive!
    net.b.receive(net.now, net.a.addr, fast_rtx[0].clone());
    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 5);
    for (i, (m, _)) in msgs.iter().enumerate() {
        assert_eq!(m.as_slice(), &[i as u8; 500]);
    }
}

#[test]
fn repeated_identical_gap_sack_does_not_spuriously_fast_retransmit() {
    // Inspired by dcSCTP NacksThreeTimesWithSameTsnDoesntRetransmit (RFC 9260 §7.2.4 HTNA rule).
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default().with_rto_initial_ms(3000),
        TransportConfig::default().with_rto_initial_ms(3000),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    let mut pkts = Vec::new();
    for i in 0..3u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 400])
            .unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
    }
    assert_eq!(pkts.len(), 3);

    // Deliver pkt 0, drop pkt 1, deliver pkt 2 -> B emits 1 gap SACK reporting pkt 2 acked, pkt 1 missing
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    net.b.receive(net.now, net.a.addr, pkts[2].clone());
    let gap_sack = net.b.poll_transmits(net.now).pop().unwrap();

    // Feed the EXACT same SACK 3 times: 1st increments miss to 1 (HTNA = pkt 2),
    // 2nd and 3rd carry NO newly acked TSN so HTNA = cum_tsn -> must NOT fast-retransmit!
    for _ in 0..3 {
        net.a.receive(net.now, net.b.addr, gap_sack.clone());
    }
    assert!(
        net.a.poll_transmits(net.now).is_empty(),
        "repeated identical gap SACK must not trigger fast retransmit"
    );
    assert_eq!(net.a.assoc().stats().get_num_fast_retrans(), 0);
}

#[test]
fn stale_out_of_order_sack_is_ignored_without_regressing_flight() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Send 4 messages -> SACK after 2nd, SACK after 4th
    let mut sacks = Vec::new();
    for i in 0..4u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 200])
            .unwrap();
        for p in net.a.poll_transmits(net.now) {
            net.b.receive(net.now, net.a.addr, p);
        }
        sacks.extend(net.b.poll_transmits(net.now));
    }
    assert_eq!(sacks.len(), 2);

    // Deliver newer SACK first, then older stale SACK
    net.a.receive(net.now, net.b.addr, sacks[1].clone());
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        0
    );

    net.a.receive(net.now, net.b.addr, sacks[0].clone());
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        0
    );
    assert!(!net.a.assoc().is_closed());
}

#[test]
fn t3_rtx_exponential_backoff_and_recovery_after_blackhole() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(100)
            .with_rto_min_ms(100)
            .with_rto_max_ms(400),
        TransportConfig::default()
            .with_rto_initial_ms(100)
            .with_rto_min_ms(100)
            .with_rto_max_ms(400),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"survive-blackhole")
        .unwrap();

    // Drop initial DATA + 3 T3 retransmissions and verify backoff: 100ms -> 200ms -> 400ms -> 400ms
    let p0 = net.a.poll_transmits(net.now);
    assert_eq!(p0.len(), 1);

    let expected_ms = [100u64, 200, 400, 400];
    let mut last_retry = None;
    for (i, &ms) in expected_ms.iter().enumerate() {
        let deadline = net.a.poll_timeout().expect("T3-rtx timer must be running");
        assert_eq!(
            deadline.duration_since(net.now),
            Duration::from_millis(ms),
            "T3 backoff mismatch at attempt {i}"
        );
        net.now = deadline;
        net.a.handle_timeout(net.now);
        let retries = net.a.poll_transmits(net.now);
        assert_eq!(retries.len(), 1);
        assert!(has_chunk_type(&retries[0], CT_DATA));
        last_retry = Some(retries[0].clone());
    }
    assert_eq!(net.a.assoc().stats().get_num_t3timeouts(), 4);

    // Network heals: deliver last retry -> B receives message & SACK stops T3 timer!
    net.b.receive(net.now, net.a.addr, last_retry.unwrap());
    net.drive_until_idle(16);
    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, b"survive-blackhole");
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        0
    );
    assert!(
        net.a.poll_timeout().is_none(),
        "T3 timer must stop once all DATA acked"
    );
}

#[test]
fn zero_window_backpressure_probe_and_reopen_delivers_all_messages() {
    // Small receive window (2048 B) with slow reader -> triggers a_rwnd == 0 + zero-window probe!
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(100)
            .with_rto_min_ms(100),
        TransportConfig::default()
            .with_max_receive_buffer_size(2048)
            .with_rto_initial_ms(100)
            .with_rto_min_ms(100),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Queue 10 x 512B messages (5120 B > 2048 B receive window)
    for i in 0..10u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 512])
            .unwrap();
    }

    // Pump without reading on B until B advertises a_rwnd == 0
    let mut saw_zero_rwnd = false;
    for _ in 0..16 {
        net.gather();
        while let Some(pkt) = net.a_to_b.pop_front() {
            net.b.receive(net.now, net.a.addr, pkt);
        }
        net.gather();
        while let Some(pkt) = net.b_to_a.pop_front() {
            for c in parse_wire_chunks(&pkt) {
                if c.typ == CT_SACK && parse_sack_value(&c.value).a_rwnd == 0 {
                    saw_zero_rwnd = true;
                }
            }
            net.a.receive(net.now, net.b.addr, pkt);
        }
        if saw_zero_rwnd {
            break;
        }
        let _ = net.advance_to_next_timeout();
    }
    assert!(
        saw_zero_rwnd,
        "slow reader must drive advertised a_rwnd to 0"
    );

    // Advance virtual time while reader is paused (zero-window probes must not abort association)
    for _ in 0..3 {
        if net.advance_to_next_timeout().is_some() {
            net.step();
        }
    }
    assert!(!net.a.assoc().is_closed() && !net.b.assoc().is_closed());

    // Now start reading on B -> window reopens and ALL 10 messages arrive intact!
    let mut received = Vec::new();
    for _ in 0..64 {
        received.extend(net.b.read_all_messages(0));
        if received.len() == 10 {
            break;
        }
        if net.step() == 0 && net.advance_to_next_timeout().is_none() {
            break;
        }
    }
    assert_eq!(
        received.len(),
        10,
        "all 10 messages must arrive once window reopens"
    );
    for (i, (m, _)) in received.iter().enumerate() {
        assert_eq!(m.as_slice(), &[i as u8; 512]);
    }
}

#[test]
fn slow_start_and_congestion_avoidance_gate_and_grow_flight() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Queue 40 x 1000B messages (40 KiB >> initial cwnd ~4912 B)
    for i in 0..40u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 1000])
            .unwrap();
    }

    // First flight MUST be bounded by initial cwnd (~4 * 1228 = 4912 => at most 4 packets of 1000B)
    let first_flight = net.a.poll_transmits(net.now);
    assert!(
        first_flight.len() <= 5,
        "initial flight must be gated by initial cwnd, got {}",
        first_flight.len()
    );

    // Feed first flight to B and SACKs back to A; second flight should be larger (slow start growth)
    for p in first_flight {
        net.b.receive(net.now, net.a.addr, p);
    }
    let _ = net.b.read_all_messages(0);
    for s in net.b.poll_transmits(net.now) {
        net.a.receive(net.now, net.b.addr, s);
    }
    let second_flight = net.a.poll_transmits(net.now);
    assert!(
        second_flight.len() > 4,
        "slow start should grow cwnd after SACKs, got {} pkts",
        second_flight.len()
    );

    // Deliver second flight and drain everything cleanly
    for p in second_flight {
        net.b.receive(net.now, net.a.addr, p);
    }
    let mut total_rx = 4 + net.b.read_all_messages(0).len();
    for _ in 0..64 {
        if net.step() == 0 && net.advance_to_next_timeout().is_none() {
            break;
        }
        total_rx += net.b.read_all_messages(0).len();
    }
    assert_eq!(total_rx, 40);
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
fn bundled_small_messages_fit_within_mtu_and_preserve_all_messages() {
    let mut ep_a = EndpointConfig::new();
    ep_a.max_payload_size(500); // MTU = 528
    let mut ep_b = EndpointConfig::new();
    ep_b.max_payload_size(500);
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

    // Queue 30 small odd-length (33B -> padded to 36B + 16B hdr = 52B) messages in one burst
    for i in 0..30u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 33])
            .unwrap();
    }

    let pkts = net.a.poll_transmits(net.now);
    assert!(
        pkts.len() < 30,
        "small messages should bundle into fewer packets, got {}",
        pkts.len()
    );
    for (idx, p) in pkts.iter().enumerate() {
        assert!(
            p.len() <= 528,
            "bundled packet {idx} exceeded MTU 528: {} bytes",
            p.len()
        );
        let chunks = parse_wire_chunks(p);
        assert!(chunks.len() > 1 || idx == pkts.len() - 1);
    }

    for p in pkts {
        net.b.receive(net.now, net.a.addr, p);
    }
    net.drive_until_idle(16);
    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 30);
    for (i, (m, _)) in msgs.iter().enumerate() {
        assert_eq!(m.as_slice(), &[i as u8; 33]);
    }
}

#[test]
fn karns_algorithm_updates_rtt_only_on_unretransmitted_packets() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(1000)
            .with_rto_min_ms(200)
            .with_rto_max_ms(60000),
        TransportConfig::default(),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Send 1 packet, drop original, let T3 fire at 1000ms, deliver retransmission 50ms later
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"rtx-msg")
        .unwrap();
    let _dropped = net.a.poll_transmits(net.now);
    let rto_before = net.a.assoc().rtt();
    assert_eq!(rto_before, Duration::from_millis(1000));

    net.now = net.a.poll_timeout().unwrap();
    net.a.handle_timeout(net.now);
    let retry = net.a.poll_transmits(net.now).pop().unwrap();
    net.now += Duration::from_millis(50);
    net.b.receive(net.now, net.a.addr, retry);
    // Force immediate SACK by advancing to B's ACK timeout
    net.now = net.b.poll_timeout().unwrap();
    net.b.handle_timeout(net.now);
    let sack = net.b.poll_transmits(net.now).pop().unwrap();
    net.a.receive(net.now, net.b.addr, sack);
    // Karn's algorithm: retransmitted chunk MUST NOT update SRTT/RTO!
    assert_eq!(
        net.a.assoc().rtt(),
        Duration::from_millis(1000),
        "Karn's algorithm forbids updating RTT from retransmitted packet"
    );

    // Now send 2 fresh packets (separately so they aren't bundled into 1 packet) with 40ms RTT
    // so the 2nd triggers an immediate SACK.
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"fresh-1")
        .unwrap();
    let mut fresh = net.a.poll_transmits(net.now);
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"fresh-2")
        .unwrap();
    fresh.extend(net.a.poll_transmits(net.now));
    assert_eq!(fresh.len(), 2);
    net.now += Duration::from_millis(40);
    for p in fresh {
        net.b.receive(net.now, net.a.addr, p);
    }
    let sacks2 = net.b.poll_transmits(net.now);
    assert_eq!(sacks2.len(), 1);
    net.a.receive(net.now, net.b.addr, sacks2[0].clone());
    assert!(
        net.a.assoc().rtt() < Duration::from_millis(1000),
        "fresh RTT sample must lower RTO from initial 1000ms, got {:?}",
        net.a.assoc().rtt()
    );
    assert!(
        net.a.assoc().rtt() >= Duration::from_millis(200),
        "RTO must respect rto_min_ms=200"
    );
}
