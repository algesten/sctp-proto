mod common;

use std::time::Duration;

use common::*;
use sctp_proto::{EndpointConfig, PayloadProtocolIdentifier, ReliabilityType, TransportConfig};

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

    // Deliver pkt 0 (in order), DROP pkt 1, deliver pkts 2, 3, 4 one by one and verify
    // A emits [0, 0, 1] retransmissions (no fast RTX after 1 or 2 misses; immediate RTX on 3rd).
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    let mut rtx_counts = Vec::new();
    let mut fast_rtx = Vec::new();
    for p in &pkts[2..] {
        net.b.receive(net.now, net.a.addr, p.clone());
        let sacks = net.b.poll_transmits(net.now);
        assert_eq!(
            sacks.len(),
            1,
            "each out-of-order DATA must emit immediate SACK"
        );
        for sack in sacks {
            net.a.receive(net.now, net.b.addr, sack);
        }
        let tx = net.a.poll_transmits(net.now);
        rtx_counts.push(tx.len());
        fast_rtx.extend(tx);
    }

    assert_eq!(
        rtx_counts,
        vec![0, 0, 1],
        "fast retransmit must wait for 3rd miss report, got {rtx_counts:?}"
    );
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

    // Send 4 messages -> SACK #0 covers T0..T1, SACK #1 covers T0..T3.
    let mut sacks = Vec::new();
    let mut pkts = Vec::new();
    for i in 0..4u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 200])
            .unwrap();
        let tx = net.a.poll_transmits(net.now);
        assert_eq!(tx.len(), 1);
        pkts.push(tx[0].clone());
        net.b.receive(net.now, net.a.addr, tx[0].clone());
        sacks.extend(net.b.poll_transmits(net.now));
    }
    assert_eq!(sacks.len(), 2);
    let (sp, dp, a_vtag, _) = parse_common_header(&sacks[0]);
    let old_cum = parse_sack_value(&parse_wire_chunks(&sacks[0])[0].value).cum_tsn;

    // Deliver newer SACK #1 so cum_tsn_ack_point advances past T3.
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

    // Now put 3 MORE messages (T4, T5, T6) actively in flight!
    for i in 4..7u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 200])
            .unwrap();
        let tx = net.a.poll_transmits(net.now);
        assert_eq!(tx.len(), 1);
    }
    let buffered_before = net
        .a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .buffered_amount()
        .unwrap();
    assert_eq!(buffered_before, 600);

    // Feed a stale SACK (cum_tsn = old_cum < current ack point) carrying a gap block (4, 4)
    // that WOULD falsely acknowledge T5 (old_cum + 4) if the stale-SACK guard were broken!
    let stale_sack = build_sack_chunk(old_cum, 65_536, &[(4, 4)], &[]);
    let stale_pkt = build_sctp_packet(sp, dp, a_vtag, &[&stale_sack]);
    net.a.receive(net.now, net.b.addr, stale_pkt);

    // Stale SACK MUST be dropped completely: buffered_amount stays 600 and no fast-RTX occurs.
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        600,
        "stale SACK must not acknowledge in-flight chunks via its gap blocks"
    );
    assert!(net.a.poll_transmits(net.now).is_empty());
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
fn max_timer_backoff_bounds_the_stall_after_an_outage() {
    // How long after a 35 second outage a message written at its start arrives.
    let stall = |max_backoff_ms: Option<u64>| {
        let mut net = SimNet::handshake_with_configs(
            EndpointConfig::new(),
            EndpointConfig::new(),
            TransportConfig::default()
                .with_rto_initial_ms(1_000)
                .with_max_timer_backoff_ms(max_backoff_ms),
            TransportConfig::default(),
        );
        let healed = net.now + Duration::from_secs(35);
        net.a
            .assoc_mut()
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap()
            .write(b"through the outage")
            .unwrap();

        while net.now < healed {
            assert_eq!(net.a.poll_transmits(net.now).len(), 1);
            net.advance_to_next_timeout().unwrap();
        }
        let stall = net.now - healed;
        net.step();
        let msgs = net.b.read_all_messages(0);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0, b"through the outage");
        stall
    };

    // Retransmissions 1, 3, 7, 15, 31, and 63 seconds after the message.
    assert_eq!(stall(None), Duration::from_secs(28));
    // Retransmissions 1, 3, 6, 9, ..., 33, and 36 seconds after the message.
    assert_eq!(stall(Some(3_000)), Duration::from_secs(1));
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

    // Poll immediately after receiving a_rwnd == 0: RFC 9260 §6.1 allows 1 DATA chunk in flight
    // as a zero-window probe when flight == 0.
    let initial_probes = net.a.poll_transmits(net.now);
    assert_eq!(
        initial_probes.len(),
        1,
        "sender must emit exactly 1 zero-window probe packet when flight drains at a_rwnd=0"
    );
    let probe_chunks = parse_wire_chunks(&initial_probes[0]);
    assert_eq!(probe_chunks.len(), 1);
    assert_eq!(probe_chunks[0].typ, CT_DATA);
    let probe_tsn = data_tsn(&probe_chunks[0].value);

    // Deliver probe while B's receive buffer is STILL full -> B rejects it (cum_tsn does not
    // advance past probe_tsn) and continues advertising a_rwnd == 0; subsequent T3 probes reuse
    // the exact same probe_tsn without aborting the association.
    let mut probe_retransmits = 0usize;
    net.b
        .receive(net.now, net.a.addr, initial_probes[0].clone());
    for sack in net.b.poll_transmits(net.now) {
        for c in parse_wire_chunks(&sack) {
            if c.typ == CT_SACK {
                let s = parse_sack_value(&c.value);
                assert_eq!(s.a_rwnd, 0);
                assert_ne!(s.cum_tsn, probe_tsn);
            }
        }
        net.a.receive(net.now, net.b.addr, sack);
    }
    for _ in 0..3 {
        let deadline = net.a.poll_timeout().expect("T3 timer must drive probes");
        net.now = deadline;
        net.a.handle_timeout(net.now);
        let probes = net.a.poll_transmits(net.now);
        assert_eq!(probes.len(), 1);
        assert_eq!(data_tsn(&parse_wire_chunks(&probes[0])[0].value), probe_tsn);
        probe_retransmits += 1;
        net.b.receive(net.now, net.a.addr, probes[0].clone());
        for sack in net.b.poll_transmits(net.now) {
            net.a.receive(net.now, net.b.addr, sack);
        }
    }
    assert_eq!(probe_retransmits, 3);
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
fn slow_start_initial_cwnd_gating_and_window_growth() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Queue 40 x 1000B messages (40 KiB >> initial cwnd = 4380 B per RFC 9260 §7.2.1).
    for i in 0..40u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 1000])
            .unwrap();
    }

    // Initial cwnd is 4380 B: 4 * 1000 = 4000 <= 4380 < 5000 => exactly 4 packets in flight.
    let first_flight = net.a.poll_transmits(net.now);
    assert_eq!(
        first_flight.len(),
        4,
        "initial flight must be exactly 4 x 1000B packets under cwnd=4380"
    );

    // Feed first flight to B and SACKs back to A; second flight must grow in slow start.
    for p in first_flight {
        net.b.receive(net.now, net.a.addr, p);
    }
    let mut total_rx = net.b.read_all_messages(0).len();
    assert_eq!(total_rx, 4);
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
    total_rx += net.b.read_all_messages(0).len();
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

    // Queue 30 small odd-length (33B -> padded to 36B + 16B hdr = 52B) messages in one burst.
    // Max chunks per 528B packet (516B after 12B common header): floor(516 / 52) = 9 => [9,9,9,3].
    for i in 0..30u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 33])
            .unwrap();
    }

    let pkts = net.a.poll_transmits(net.now);
    let chunks_per_pkt: Vec<usize> = pkts
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            assert!(
                p.len() <= 528,
                "bundled packet {idx} exceeded MTU 528: {} bytes",
                p.len()
            );
            parse_wire_chunks(p).len()
        })
        .collect();
    assert_eq!(
        chunks_per_pkt,
        vec![9, 9, 9, 3],
        "expected tight MTU bundling of 30 x 52B chunks into [9, 9, 9, 3]"
    );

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

#[test]
fn sack_cumulative_and_gap_ack_exact_accounting_across_multi_hole_loss() {
    // Send 10 single-chunk packets (T0..T9) and drop T1, T4, T5, T8.
    // Verify EVERY SACK's exact cum_tsn, gap ACK block list, immediate vs delayed trigger,
    // hole-merging transitions, and final full a_rwnd restoration after reading.
    const RX_BUF: u32 = 65_536;
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default(),
        TransportConfig::default().with_max_receive_buffer_size(RX_BUF),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    let mut pkts = Vec::new();
    for i in 0..10u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 100])
            .unwrap();
        let tx = net.a.poll_transmits(net.now);
        assert_eq!(tx.len(), 1);
        pkts.push(tx[0].clone());
    }
    let t0 = data_tsn(&parse_wire_chunks(&pkts[0])[0].value);

    let deliver_and_sack = |net: &mut SimNet, idx: usize| -> ParsedSack {
        net.b.receive(net.now, net.a.addr, pkts[idx].clone());
        let tx = net.b.poll_transmits(net.now);
        assert_eq!(tx.len(), 1, "expected immediate SACK at packet index {idx}");
        parse_sack_value(&parse_wire_chunks(&tx[0])[0].value)
    };

    // T0 arrives in order -> delayed ACK (no immediate SACK).
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    assert!(net.b.poll_transmits(net.now).is_empty());

    // T2 arrives out of order (T1 missing) -> immediate SACK, gap (2, 2).
    let s = deliver_and_sack(&mut net, 2);
    assert_eq!(s.cum_tsn, t0);
    assert_eq!(s.gaps, vec![(2, 2)]);

    // T3 extends first gap block -> (2, 3).
    let s = deliver_and_sack(&mut net, 3);
    assert_eq!(s.cum_tsn, t0);
    assert_eq!(s.gaps, vec![(2, 3)]);

    // T6 creates second disjoint gap block (T4, T5 missing) -> (2, 3), (6, 6).
    let s = deliver_and_sack(&mut net, 6);
    assert_eq!(s.cum_tsn, t0);
    assert_eq!(s.gaps, vec![(2, 3), (6, 6)]);

    // T7 extends second block -> (2, 3), (6, 7).
    let s = deliver_and_sack(&mut net, 7);
    assert_eq!(s.cum_tsn, t0);
    assert_eq!(s.gaps, vec![(2, 3), (6, 7)]);

    // T9 creates third disjoint block (T8 missing) -> (2, 3), (6, 7), (9, 9).
    let s = deliver_and_sack(&mut net, 9);
    assert_eq!(s.cum_tsn, t0);
    assert_eq!(s.gaps, vec![(2, 3), (6, 7), (9, 9)]);

    // Fill T1 -> cum_tsn jumps across T1..T3! Remaining gaps shift relative to T3: (3,4), (6,6).
    let s = deliver_and_sack(&mut net, 1);
    assert_eq!(s.cum_tsn, t0.wrapping_add(3));
    assert_eq!(s.gaps, vec![(3, 4), (6, 6)]);

    // Fill T5 -> merges into left side of (3, 4) -> (2, 4), (6, 6); cum_tsn still T3.
    let s = deliver_and_sack(&mut net, 5);
    assert_eq!(s.cum_tsn, t0.wrapping_add(3));
    assert_eq!(s.gaps, vec![(2, 4), (6, 6)]);

    // Fill T4 -> cum_tsn jumps across T4..T7! Only T9 remains -> gap (2, 2).
    let s = deliver_and_sack(&mut net, 4);
    assert_eq!(s.cum_tsn, t0.wrapping_add(7));
    assert_eq!(s.gaps, vec![(2, 2)]);

    // Fill T8 -> closes the final gap, still an immediate SACK: cum_tsn = T9, gaps = [],
    // a_rwnd = RX_BUF-1000.
    let s = deliver_and_sack(&mut net, 8);
    assert_eq!(s.cum_tsn, t0.wrapping_add(9));
    assert!(s.gaps.is_empty());
    assert_eq!(s.a_rwnd, RX_BUF - 1000);

    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 10);
    for (i, (m, _)) in msgs.iter().enumerate() {
        assert_eq!(m.as_slice(), &[i as u8; 100]);
    }
}

#[test]
fn sack_loss_triggers_t3_retransmit_and_duplicate_data_resynchronizes_sender() {
    // All DATA packets reach B on the first try, but ALL of B's initial SACKs are lost!
    // Verify A recovers via T3-rtx, B delivers each message EXACTLY ONCE, and A's flight
    // clears to 0 once a subsequent SACK reaches A.
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(150)
            .with_rto_min_ms(150)
            .with_rto_max_ms(600),
        TransportConfig::default(),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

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
    }
    // B received all 4 messages, now DROP every SACK B generated!
    let dropped_sacks = net.b.poll_transmits(net.now);
    assert!(!dropped_sacks.is_empty());
    assert_eq!(net.b.read_all_messages(0).len(), 4);
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        800
    );

    // Advance to A's T3-rtx timeout -> A retransmits, B receives duplicate DATA and SACKs,
    // resynchronizing A without delivering any duplicate messages to B's app!
    let deadline = net.a.poll_timeout().expect("T3-rtx must be armed");
    assert_eq!(deadline.duration_since(net.now), Duration::from_millis(150));
    net.now = deadline;
    net.a.handle_timeout(net.now);
    assert_eq!(net.a.assoc().stats().get_num_t3timeouts(), 1);

    let rtx = net.a.poll_transmits(net.now);
    assert!(!rtx.is_empty(), "T3-rtx must retransmit unacked DATA");
    for p in rtx {
        net.b.receive(net.now, net.a.addr, p);
    }
    // No duplicate application deliveries on B!
    assert!(net.b.read_all_messages(0).is_empty());

    // Deliver B's SACK (firing delayed-ACK if needed) -> A clears its entire flight!
    net.drive_until_idle(16);
    assert!(net.b.read_all_messages(0).is_empty());
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        0,
        "A's flight must clear once post-retransmit SACK arrives"
    );
}

#[test]
fn renegable_gap_acks_retransmit_after_t3_when_peer_reneges() {
    // RFC 9260 §6.2.1: Gap ACK blocks are advisory and may be reneged by the receiver.
    // Send T0..T4, gap-ACK T2..T4, then inject a reneging SACK (cum_tsn=T0, gaps=[]).
    // Verify A restores T2..T4 to outstanding and retransmits T1..T4 on T3-rtx.
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(150)
            .with_rto_min_ms(150),
        TransportConfig::default(),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    let mut pkts = Vec::new();
    for i in 0..5u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 200])
            .unwrap();
        let tx = net.a.poll_transmits(net.now);
        assert_eq!(tx.len(), 1);
        pkts.push(tx[0].clone());
    }
    let t0 = data_tsn(&parse_wire_chunks(&pkts[0])[0].value);

    // Deliver T0, drop T1, deliver T2..T4 -> B gap-ACKs T2..T4.
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    let mut last_sack = None;
    for p in &pkts[2..] {
        net.b.receive(net.now, net.a.addr, p.clone());
        for s in net.b.poll_transmits(net.now) {
            last_sack = Some(s.clone());
            net.a.receive(net.now, net.b.addr, s);
        }
    }
    // Discard the fast retransmit of T1 so T1..T4 remain un-cum-acked on A.
    let _ = net.a.poll_transmits(net.now);
    let (sp, dp, a_vtag, _) = parse_common_header(last_sack.as_ref().unwrap());

    // Inject reneging SACK: cum_tsn=T0, NO gap blocks!
    let renege = build_sack_chunk(t0, 65_536, &[], &[]);
    let renege_pkt = build_sctp_packet(sp, dp, a_vtag, &[&renege]);
    net.a.receive(net.now, net.b.addr, renege_pkt);

    // Advance to T3-rtx timeout -> A must retransmit ALL of T1..T4 (not just T1)!
    let deadline = net.a.poll_timeout().expect("T3-rtx must be armed");
    net.now = deadline;
    net.a.handle_timeout(net.now);
    let mut rtx_tsns = Vec::new();
    for p in net.a.poll_transmits(net.now) {
        for ch in parse_wire_chunks(&p) {
            if ch.typ == CT_DATA {
                rtx_tsns.push(data_tsn(&ch.value));
            }
        }
    }
    assert!(
        rtx_tsns.contains(&t0.wrapping_add(1)),
        "T1 must be retransmitted"
    );
    // At least one previously gap-ACKed TSN must be restored & retransmitted on renege!
    assert!(
        rtx_tsns.contains(&t0.wrapping_add(2))
            || rtx_tsns.contains(&t0.wrapping_add(3))
            || rtx_tsns.contains(&t0.wrapping_add(4)),
        "reneged gap-acked TSNs must be restored and retransmitted, got {rtx_tsns:?}"
    );
}

#[test]
fn lost_fast_retransmit_recovers_via_t3_and_exits_fast_recovery() {
    // Drop T1 -> trigger fast RTX of T1 -> ALSO drop the fast-retransmitted T1!
    // Verify A does not spuriously fast-RTX again, recovers via T3-rtx, exits fast recovery,
    // and delivers all messages including post-recovery traffic.
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(150)
            .with_rto_min_ms(150)
            .with_rto_max_ms(600),
        TransportConfig::default(),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    let mut pkts = Vec::new();
    for i in 0..5u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 400])
            .unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
    }
    assert_eq!(pkts.len(), 5);
    let lost_tsn = data_tsn(&parse_wire_chunks(&pkts[1])[0].value);

    // Deliver T0, drop T1, deliver T2..T4 -> triggers 1 fast RTX of T1.
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    for p in &pkts[2..] {
        net.b.receive(net.now, net.a.addr, p.clone());
        for s in net.b.poll_transmits(net.now) {
            net.a.receive(net.now, net.b.addr, s);
        }
    }
    let fast_rtx = net.a.poll_transmits(net.now);
    assert_eq!(fast_rtx.len(), 1);
    assert_eq!(
        data_tsn(&parse_wire_chunks(&fast_rtx[0])[0].value),
        lost_tsn
    );
    assert_eq!(net.a.assoc().stats().get_num_fast_retrans(), 1);

    // DROP fast_rtx[0]! Now let T3-rtx recover T1 and complete delivery.
    let deadline = net.a.poll_timeout().expect("T3-rtx must remain armed");
    net.now = deadline;
    net.a.handle_timeout(net.now);
    assert_eq!(net.a.assoc().stats().get_num_t3timeouts(), 1);
    net.drive_until_idle(32);

    // Send one more message post-recovery to verify association is healthy and exited FR.
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(&[99u8; 400])
        .unwrap();
    net.drive_until_idle(16);

    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 6);
    for (i, (m, _)) in msgs[..5].iter().enumerate() {
        assert_eq!(m.as_slice(), &[i as u8; 400]);
    }
    assert_eq!(msgs[5].0.as_slice(), &[99u8; 400]);
}

#[test]
fn multi_hole_loss_triggers_partial_ack_fast_recovery_without_t3() {
    // Drop TWO packets (T1 and T3) in a 7-packet flight (T0..T6).
    // 1) T2, T4, T5, T6 trigger fast RTX of T1 (and enter Fast Recovery).
    // 2) Delivering retransmitted T1 yields a partial cum_tsn advance (T0 -> T2) while still
    //    in Fast Recovery; RFC 9260 §7.2.4 rule (b) fast-retransmits T3 without waiting for T3!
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
    for i in 0..7u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 400])
            .unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
    }
    assert_eq!(pkts.len(), 7);
    let t1 = data_tsn(&parse_wire_chunks(&pkts[1])[0].value);
    let t3 = data_tsn(&parse_wire_chunks(&pkts[3])[0].value);

    // Deliver T0, T2, T4, T5, T6 (dropping T1 and T3).
    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    let mut rtx_pkts = Vec::new();
    for &idx in &[2usize, 4, 5, 6] {
        net.b.receive(net.now, net.a.addr, pkts[idx].clone());
        for s in net.b.poll_transmits(net.now) {
            net.a.receive(net.now, net.b.addr, s);
        }
        rtx_pkts.extend(net.a.poll_transmits(net.now));
    }
    assert!(
        !rtx_pkts.is_empty(),
        "expected fast retransmit for dropped T1/T3"
    );

    // Deliver all fast retransmissions and resulting SACKs WITHOUT advancing virtual clock!
    let start_now = net.now;
    let mut seen_rtx_tsns = Vec::new();
    let mut pending = rtx_pkts;
    for _ in 0..8 {
        if pending.is_empty() {
            break;
        }
        for p in pending.drain(..) {
            for ch in parse_wire_chunks(&p) {
                if ch.typ == CT_DATA {
                    seen_rtx_tsns.push(data_tsn(&ch.value));
                }
            }
            net.b.receive(net.now, net.a.addr, p);
        }
        for s in net.b.poll_transmits(net.now) {
            net.a.receive(net.now, net.b.addr, s);
        }
        pending.extend(net.a.poll_transmits(net.now));
    }

    assert_eq!(net.now, start_now, "recovery must happen before T3 timeout");
    assert_eq!(net.a.assoc().stats().get_num_t3timeouts(), 0);
    assert!(seen_rtx_tsns.contains(&t1), "T1 must be fast-retransmitted");
    assert!(seen_rtx_tsns.contains(&t3), "T3 must be fast-retransmitted");

    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 7);
    for (i, (m, _)) in msgs.iter().enumerate() {
        assert_eq!(m.as_slice(), &[i as u8; 400]);
    }
}

#[test]
fn out_of_range_sack_cum_tsn_and_gap_blocks_do_not_panic_or_corrupt_flight() {
    // Regression guard for inflight queue indexing (e.g., VecDeque refactor):
    // 1) cum_tsn beyond highest sent TSN must not panic.
    // 2) gap block beyond highest sent TSN must not panic.
    // 3) inverted gap block (start > end) must not panic or corrupt remaining flight.
    for case in ["cum_past_sent", "gap_past_sent", "inverted_gap"] {
        let mut net = SimNet::established();
        net.a
            .assoc_mut()
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap();

        // Seed 1 message to learn header/vtag and base TSN.
        net.a.assoc_mut().stream(0).unwrap().write(b"seed").unwrap();
        let seed = net.a.poll_transmits(net.now).pop().unwrap();
        let t_seed = data_tsn(&parse_wire_chunks(&seed)[0].value);
        net.b.receive(net.now, net.a.addr, seed);
        net.advance_by(Duration::from_millis(210));
        let seed_sack = net.b.poll_transmits(net.now).pop().unwrap();
        let (sp, dp, a_vtag, _) = parse_common_header(&seed_sack);
        net.a.receive(net.now, net.b.addr, seed_sack);

        // Put 3 DATA chunks (t_seed+1 ..= t_seed+3) actively in flight.
        let mut in_flight = Vec::new();
        for i in 0..3u8 {
            net.a
                .assoc_mut()
                .stream(0)
                .unwrap()
                .write(&[i; 150])
                .unwrap();
            in_flight.extend(net.a.poll_transmits(net.now));
        }
        assert_eq!(in_flight.len(), 3);

        let hostile_sack = match case {
            "cum_past_sent" => build_sack_chunk(t_seed.wrapping_add(500), 65_536, &[], &[]),
            "gap_past_sent" => build_sack_chunk(t_seed, 65_536, &[(100, 110)], &[]),
            _ => build_sack_chunk(t_seed, 65_536, &[(5, 2)], &[]),
        };
        let pkt = build_sctp_packet(sp, dp, a_vtag, &[&hostile_sack]);
        net.a.receive(net.now, net.b.addr, pkt);
        let _ = net.a.poll_transmits(net.now);

        if case == "inverted_gap" {
            // Empty range (5..=2) has zero TSNs: association stays open and flight delivers!
            assert!(!net.a.assoc().is_closed());
            assert_eq!(
                net.a
                    .assoc_mut()
                    .stream(0)
                    .unwrap()
                    .buffered_amount()
                    .unwrap(),
                450
            );
            for p in in_flight {
                net.b.receive(net.now, net.a.addr, p);
            }
            net.drive_until_idle(16);
            assert_eq!(net.b.read_all_messages(0).len(), 4);
            assert_eq!(
                net.a
                    .assoc_mut()
                    .stream(0)
                    .unwrap()
                    .buffered_amount()
                    .unwrap(),
                0
            );
        } else {
            // Out-of-range cum_tsn / gap block returns ErrInflightQueueTsnPop /
            // ErrTsnRequestNotExist and cleanly closes without panicking.
            assert!(
                net.a.assoc().is_closed(),
                "case {case}: out-of-range SACK must close association cleanly"
            );
        }
    }
}

#[test]
fn delayed_ack_timer_fires_consistently_at_200ms_and_cancels_on_second_packet() {
    // Verify 200ms delayed-ACK never backs off across repeated isolated packets, and cancels
    // immediately when a second packet arrives before 200ms.
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    for round in 0..5u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[round; 32])
            .unwrap();
        let pkt = net.a.poll_transmits(net.now).pop().unwrap();
        net.b.receive(net.now, net.a.addr, pkt);
        assert!(
            net.b.poll_transmits(net.now).is_empty(),
            "round {round}: single in-order packet must delay SACK"
        );
        let deadline = net.b.poll_timeout().expect("delayed-ACK timer must arm");
        assert_eq!(
            deadline.duration_since(net.now),
            Duration::from_millis(200),
            "round {round}: delayed-ACK must stay fixed at 200ms (never back off)"
        );
        net.now = deadline;
        net.b.handle_timeout(net.now);
        let sacks = net.b.poll_transmits(net.now);
        assert_eq!(sacks.len(), 1);
        assert!(net.b.poll_timeout().is_none());
        net.a.receive(net.now, net.b.addr, sacks[0].clone());
    }

    // Now send 2 packets 50ms apart: 1st arms 200ms timer, 2nd triggers immediate SACK and
    // cancels the pending ACK timer!
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"pair-1")
        .unwrap();
    let p1 = net.a.poll_transmits(net.now).pop().unwrap();
    net.b.receive(net.now, net.a.addr, p1);
    assert!(net.b.poll_timeout().is_some());

    net.now += Duration::from_millis(50);
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"pair-2")
        .unwrap();
    let p2 = net.a.poll_transmits(net.now).pop().unwrap();
    net.b.receive(net.now, net.a.addr, p2);
    let sacks = net.b.poll_transmits(net.now);
    assert_eq!(sacks.len(), 1);
    assert!(
        net.b.poll_timeout().is_none(),
        "immediate SACK on 2nd packet must cancel pending 200ms delayed-ACK timer"
    );
}

/// The sender waits for this answer with a cwnd of one packet, so it must not be delayed.
#[test]
fn duplicate_data_after_a_lost_sack_is_acknowledged_at_once() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    net.a.assoc_mut().stream(0).unwrap().write(b"msg").unwrap();
    let sent = net.a.poll_transmits(net.now).pop().unwrap();
    let tsn = data_tsn(&parse_wire_chunks(&sent)[0].value);
    net.b.receive(net.now, net.a.addr, sent);

    // The delayed SACK is lost.
    net.now = net.b.poll_timeout().unwrap();
    net.b.handle_timeout(net.now);
    assert_eq!(net.b.poll_transmits(net.now).len(), 1);

    net.now = net.a.poll_timeout().unwrap();
    net.a.handle_timeout(net.now);
    let resent = net.a.poll_transmits(net.now).pop().unwrap();
    assert_eq!(data_tsn(&parse_wire_chunks(&resent)[0].value), tsn);
    net.b.receive(net.now, net.a.addr, resent);

    let sacks = net.b.poll_transmits(net.now);
    assert_eq!(sacks.len(), 1, "the SACK for a duplicate must not wait");
    let sack = parse_sack_value(&parse_wire_chunks(&sacks[0])[0].value);
    assert_eq!((sack.cum_tsn, sack.dups), (tsn, vec![tsn]));
}

/// Until this SACK arrives the sender cannot tell that its retransmission did.
#[test]
fn data_that_closes_a_gap_is_acknowledged_at_once() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    let mut pkts = Vec::new();
    for i in 0..4u8 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[i; 500])
            .unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
    }
    let tsns: Vec<u32> = pkts
        .iter()
        .map(|p| data_tsn(&parse_wire_chunks(p)[0].value))
        .collect();

    // The first packet is lost, the other three trigger its fast retransmit.
    for p in &pkts[1..] {
        net.b.receive(net.now, net.a.addr, p.clone());
        for sack in net.b.poll_transmits(net.now) {
            net.a.receive(net.now, net.b.addr, sack);
        }
    }
    let resent = net.a.poll_transmits(net.now).remove(0);
    assert_eq!(data_tsn(&parse_wire_chunks(&resent)[0].value), tsns[0]);
    net.b.receive(net.now, net.a.addr, resent);

    let sacks = net.b.poll_transmits(net.now);
    assert_eq!(sacks.len(), 1, "the SACK that closes the gap must not wait");
    let sack = parse_sack_value(&parse_wire_chunks(&sacks[0])[0].value);
    assert_eq!((sack.cum_tsn, sack.gaps), (tsns[3], vec![]));
    net.a.receive(net.now, net.b.addr, sacks[0].clone());
    assert_eq!(
        net.a.assoc_mut().stream(0).unwrap().buffered_amount(),
        Ok(0)
    );

    // With no gap left, DATA in order is back to delayed SACKs.
    net.a.assoc_mut().stream(0).unwrap().write(b"msg").unwrap();
    let next = net.a.poll_transmits(net.now).remove(0);
    net.b.receive(net.now, net.a.addr, next);
    assert!(net.b.poll_transmits(net.now).is_empty());
}

/// The TSN of refused DATA is acknowledged too, so it can also be the one that closes a gap.
#[test]
fn data_on_an_invalid_stream_that_closes_a_gap_is_acknowledged_at_once() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default().with_max_num_outbound_streams(16),
        TransportConfig::default().with_max_num_inbound_streams(4),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"msg")
        .unwrap();
    let sent = net.a.poll_transmits(net.now).pop().unwrap();
    let (sp, dp, b_vtag, _) = parse_common_header(&sent);
    let tsn = data_tsn(&parse_wire_chunks(&sent)[0].value);

    let after_gap = build_data_chunk(0x03, tsn.wrapping_add(1), 0, 0, 53, b"msg");
    let after_gap = build_sctp_packet(sp, dp, b_vtag, &[&after_gap]);
    net.b.receive(net.now, net.a.addr, after_gap);
    let sacks = net.b.poll_transmits(net.now);
    let sack = parse_sack_value(&parse_wire_chunks(&sacks[0])[0].value);
    assert_eq!(sack.gaps, vec![(2, 2)]);

    let fills_gap = build_data_chunk(0x03, tsn, 10, 0, 53, b"bad");
    let fills_gap = build_sctp_packet(sp, dp, b_vtag, &[&fills_gap]);
    net.b.receive(net.now, net.a.addr, fills_gap);
    let replies = net.b.poll_transmits(net.now);
    let sack = replies
        .iter()
        .flat_map(|p| parse_wire_chunks(p))
        .find(|c| c.typ == CT_SACK)
        .expect("the SACK that closes the gap must not wait");
    let sack = parse_sack_value(&sack.value);
    assert_eq!((sack.cum_tsn, sack.gaps), (tsn.wrapping_add(1), vec![]));
}

/// A FORWARD-TSN follows the same SACK rules as DATA (RFC 3758 section 3.6).
#[test]
fn forward_tsn_that_closes_a_gap_is_acknowledged_at_once() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)
        .unwrap();
    let mut pkts = Vec::new();
    for msg in [b"lost", b"kept"] {
        net.a.assoc_mut().stream(0).unwrap().write(msg).unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
    }
    let kept_tsn = data_tsn(&parse_wire_chunks(&pkts[1])[0].value);
    net.b.receive(net.now, net.a.addr, pkts[1].clone());
    for sack in net.b.poll_transmits(net.now) {
        net.a.receive(net.now, net.b.addr, sack);
    }

    // The sender gives up on the first message instead of sending it again.
    net.now = net.a.poll_timeout().unwrap();
    net.a.handle_timeout(net.now);
    let skip = net.a.poll_transmits(net.now).pop().unwrap();
    assert!(has_chunk_type(&skip, CT_FORWARD_TSN));
    assert!(!has_chunk_type(&skip, CT_DATA));
    net.b.receive(net.now, net.a.addr, skip);

    let sacks = net.b.poll_transmits(net.now);
    assert_eq!(sacks.len(), 1, "the SACK that closes the gap must not wait");
    let sack = parse_sack_value(&parse_wire_chunks(&sacks[0])[0].value);
    assert_eq!((sack.cum_tsn, sack.gaps), (kept_tsn, vec![]));
}
