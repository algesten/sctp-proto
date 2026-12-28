use super::Association;
use super::AssociationState;
use super::timer::RtoManager;
use super::timer::Timer;
use super::timer::TimerTable;
use crate::ClientConfig;
use crate::DatagramEvent;
use crate::Endpoint;
use crate::EndpointConfig;
use crate::Payload;
use crate::ServerConfig;
use crate::TransportConfig;
use crate::chunk::chunk_payload_data::ChunkPayloadData;
use crate::chunk::chunk_payload_data::PayloadProtocolIdentifier;
use crate::chunk::chunk_selective_ack::ChunkSelectiveAck;
use crate::chunk::chunk_selective_ack::GapAckBlock;
use crate::generate_snap_token;
use crate::queue::pending_queue::PendingQueue;
use crate::queue::reassembly_queue::ReassemblyQueue;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bytes::Bytes;
use core::net::SocketAddr;
use core::time::Duration;
use std::time::Instant;

#[test]
fn rto_manager_rfc4960_estimator_clamping_reset_and_freeze() {
    // RFC 4960 §6.3.1: alpha = 1/8, beta = 1/4
    let mut mgr = RtoManager::new(3000, 1000, 60_000);
    assert_eq!(mgr.get_rto(), 3000);

    // First measurement R = 500: srtt = 500, rttvar = 250, rto = 500 + 4*250 = 1500
    assert_eq!(mgr.set_new_rtt(500), 500);
    assert_eq!(mgr.rttvar, 250.0);
    assert_eq!(mgr.get_rto(), 1500);

    // Second measurement R = 300:
    // rttvar = (6 * 250 + 2 * |500 - 300|) / 8 = (1500 + 400) / 8 = 237.5
    // srtt   = (7 * 500 + 300) / 8 = 475
    // rto    = 475 + floor(4 * 237.5) = 475 + 950 = 1425
    assert_eq!(mgr.set_new_rtt(300), 475);
    assert_eq!(mgr.rttvar, 237.5);
    assert_eq!(mgr.get_rto(), 1425);

    // Very small RTT clamps at rto_min (1000)
    let mut min_mgr = RtoManager::new(3000, 1000, 60_000);
    min_mgr.set_new_rtt(10);
    assert_eq!(min_mgr.get_rto(), 1000);

    // Huge RTT clamps at rto_max (60_000)
    let mut max_mgr = RtoManager::new(3000, 1000, 60_000);
    max_mgr.set_new_rtt(50_000);
    assert_eq!(max_mgr.get_rto(), 60_000);

    // reset() restores initial values
    mgr.reset();
    assert_eq!(mgr.srtt, 0);
    assert_eq!(mgr.rttvar, 0.0);
    assert_eq!(mgr.get_rto(), 3000);

    // set_rto with no_update = true freezes estimator
    mgr.set_rto(1234, true);
    assert_eq!(mgr.set_new_rtt(500), 0);
    assert_eq!(mgr.get_rto(), 1234);
    mgr.reset();
    assert_eq!(mgr.get_rto(), 1234);
}

#[test]
fn timer_table_backoff_overflow_guard_suppress_and_next_timeout() {
    let base = Instant::now();
    let mut tt = TimerTable::new(Some(2), None, 60_000, None);

    // T1Init backoff with max_retrans = Some(2): retries 1, 2 succeed; retry 3 fails
    tt.start(Timer::T1Init, base, 1000);
    assert_eq!(tt.next_timeout(), Some(base + Duration::from_millis(1000)));
    let (exp, fail, n) = tt.is_expired(Timer::T1Init, base + Duration::from_millis(999));
    assert_eq!((exp, fail, n), (false, false, 0));

    let (exp, fail, n) = tt.is_expired(Timer::T1Init, base + Duration::from_millis(1000));
    assert_eq!((exp, fail, n), (true, false, 1));
    tt.start(Timer::T1Init, base + Duration::from_millis(1000), 1000);
    assert_eq!(
        tt.get(Timer::T1Init),
        Some(base + Duration::from_millis(3000))
    );

    let (exp, fail, n) = tt.is_expired(Timer::T1Init, base + Duration::from_millis(3000));
    assert_eq!((exp, fail, n), (true, false, 2));

    // suppress_error_count exempts one expiry from incrementing retrans / triggering failure
    tt.suppress_error_count(Timer::T1Init);
    tt.start(Timer::T1Init, base + Duration::from_millis(3000), 1000);
    let d_sup = tt.get(Timer::T1Init).unwrap();
    let (exp, fail, n) = tt.is_expired(Timer::T1Init, d_sup);
    assert_eq!((exp, fail, n), (true, false, 2));

    // Re-arming and expiring next increments to 3 > max(2) -> failure = true
    tt.start(Timer::T1Init, d_sup, 1000);
    let d_fail = tt.get(Timer::T1Init).unwrap();
    let (exp, fail, n) = tt.is_expired(Timer::T1Init, d_fail);
    assert_eq!((exp, fail, n), (true, true, 3));

    // T3RTX has max_retrans = None (unlimited); test 70 expiries (past u64 shift overflow!)
    // and assert exact doubling capped at rto_max = 60_000ms on every single step.
    let mut t = base;
    for n_rto in 0..70u32 {
        tt.start(Timer::T3RTX, t, 1000);
        let dl = tt.get(Timer::T3RTX).unwrap();
        let expected_ms = core::cmp::min(1000u64 << core::cmp::min(n_rto, 6), 60_000);
        assert_eq!(
            dl.duration_since(t),
            Duration::from_millis(expected_ms),
            "T3RTX backoff mismatch at retry {n_rto}"
        );
        let (exp, fail, n) = tt.is_expired(Timer::T3RTX, dl);
        assert_eq!((exp, fail, n), (true, false, (n_rto + 1) as usize));
        t = dl;
    }

    // Ack timer never exponentially backs off across repeated expiries & restarts
    let mut t_ack = base;
    for round in 0..5 {
        tt.start(Timer::Ack, t_ack, 200);
        let dl = tt.get(Timer::Ack).unwrap();
        assert_eq!(
            dl.duration_since(t_ack),
            Duration::from_millis(200),
            "Ack timer must stay fixed at 200ms on round {round}"
        );
        let (exp, fail, _) = tt.is_expired(Timer::Ack, dl);
        assert!(exp && !fail);
        t_ack = dl;
    }

    // next_timeout returns earliest across all running timers
    tt.stop(Timer::T1Init);
    tt.stop(Timer::T3RTX);
    tt.start(Timer::Ack, base, 200);
    tt.start(Timer::T2Shutdown, base, 500);
    assert_eq!(tt.next_timeout(), Some(base + Duration::from_millis(200)));
}

#[test]
fn max_timer_backoff_bounds_the_doubling_and_never_the_rto() {
    // The seconds between the expiries of a T3-rtx timer nothing acknowledges.
    let intervals = |rto: u64, max_backoff: Option<u64>| {
        let mut timers = TimerTable::new(None, None, 60_000, max_backoff);
        let mut now = Instant::now();
        (0..8)
            .map(|_| {
                timers.start(Timer::T3RTX, now, rto);
                let expiry = timers.get(Timer::T3RTX).unwrap();
                let interval = (expiry - now).as_secs();
                now = expiry;
                assert!(timers.is_expired(Timer::T3RTX, now).0);
                interval
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(intervals(1_000, None), [1, 2, 4, 8, 16, 32, 60, 60]);
    assert_eq!(intervals(1_000, Some(3_000)), [1, 2, 3, 3, 3, 3, 3, 3]);
    assert_eq!(intervals(1_000, Some(1_000)), [1; 8]);
    // A path whose round trips are longer than the bound keeps its RTO.
    assert_eq!(intervals(5_000, Some(3_000)), [5; 8]);
    // The maximum RTO still holds.
    assert_eq!(intervals(1_000, Some(90_000)), [1, 2, 4, 8, 16, 32, 60, 60]);
}

#[test]
fn reassembly_queue_ordered_ssn_wraparound_and_fragment_tsn_wraparound() {
    // 1. Ordered SSN wraparound: next_ssn = u16::MAX, arrive in order [0, 1, u16::MAX]
    let mut rq = ReassemblyQueue::new(0, 65536);
    rq.next_ssn = u16::MAX;

    let make =
        |tsn: u32, ssn: u16, b: bool, e: bool, u: bool, data: &'static [u8]| ChunkPayloadData {
            tsn,
            stream_identifier: 0,
            stream_sequence_number: ssn,
            beginning_fragment: b,
            ending_fragment: e,
            unordered: u,
            payload_type: PayloadProtocolIdentifier::Binary,
            user_data: Bytes::from_static(data),
            ..Default::default()
        };

    assert!(rq.push(make(11, 0, true, true, false, b"ssn-0")).unwrap());
    assert!(rq.push(make(12, 1, true, true, false, b"ssn-1")).unwrap());
    // Neither 0 nor 1 is readable until u16::MAX arrives
    assert!(!rq.is_readable());
    assert!(rq.read().is_none());

    assert!(
        rq.push(make(10, u16::MAX, true, true, false, b"ssn-max"))
            .unwrap()
    );
    assert!(rq.is_readable());

    let mut out = Vec::new();
    while let Some(c) = rq.read() {
        let mut buf = vec![0u8; c.len()];
        c.read(&mut buf).unwrap();
        out.push(buf);
    }
    assert_eq!(
        out,
        vec![b"ssn-max".to_vec(), b"ssn-0".to_vec(), b"ssn-1".to_vec()]
    );
    assert_eq!(rq.next_ssn, 2);
    assert_eq!(rq.get_num_bytes(), 0);

    // 2. Fragmented message straddling TSN u32::MAX -> 0 -> 1 in both ordered and unordered modes
    for unordered in [false, true] {
        let mut rq = ReassemblyQueue::new(0, 65536);
        assert!(!rq.push(make(1, 0, false, true, unordered, b"C")).unwrap());
        assert!(
            !rq.push(make(u32::MAX, 0, true, false, unordered, b"A"))
                .unwrap()
        );
        assert!(rq.push(make(0, 0, false, false, unordered, b"B")).unwrap());
        let msg = rq
            .read()
            .expect("wrapped fragmented message must reassemble");
        let mut buf = vec![0u8; msg.len()];
        msg.read(&mut buf).unwrap();
        assert_eq!(buf, b"ABC");
        assert_eq!(rq.get_num_bytes(), 0);
    }
}

#[test]
fn pending_queue_unordered_priority_respects_selected_ordered_fragments_and_ssn_wrap() {
    let mut pq = PendingQueue::new();
    let frag = |msg_id: u64, ssn: u16, unordered: bool, b: bool, e: bool, data: &'static [u8]| {
        ChunkPayloadData {
            stream_identifier: 1,
            stream_sequence_number: ssn,
            unordered,
            beginning_fragment: b,
            ending_fragment: e,
            message_id: msg_id,
            user_data: Bytes::from_static(data),
            ..Default::default()
        }
    };

    // Push a 2-fragment ordered message (SSN u16::MAX) and a 1-fragment ordered message (SSN 0)
    pq.push(frag(1, u16::MAX, false, true, false, b"ord1-a"));
    pq.push(frag(1, u16::MAX, false, false, true, b"ord1-b"));
    pq.push(frag(2, 0, false, true, true, b"ord2"));

    // Pop first fragment of ordered msg 1 -> ordered queue becomes selected
    let c1 = pq.pop(true, false).unwrap();
    assert_eq!(c1.user_data.as_ref(), b"ord1-a");

    // Push an unordered message while ordered msg 1 is mid-fragment
    pq.push(frag(3, 0, true, true, true, b"unord"));

    // peek/pop MUST finish ord1-b BEFORE preempting with unordered!
    assert_eq!(pq.peek().unwrap().user_data.as_ref(), b"ord1-b");
    let c2 = pq.pop(false, false).unwrap();
    assert_eq!(c2.user_data.as_ref(), b"ord1-b");

    // Now selection cleared -> unordered message preempts ord2!
    assert_eq!(pq.peek().unwrap().user_data.as_ref(), b"unord");
    let c3 = pq.pop(true, true).unwrap();
    assert_eq!(c3.user_data.as_ref(), b"unord");

    // compact_ordered_ssns wraps SSN 0 -> u16::MAX cleanly
    pq.compact_ordered_ssns(1);
    let c4 = pq.pop(true, false).unwrap();
    assert_eq!(c4.stream_sequence_number, u16::MAX);
    assert!(pq.is_empty());
    assert_eq!(pq.get_num_bytes(), 0);
}

#[test]
fn congestion_control_fast_recovery_halving_t3_rto_reset_and_congestion_avoidance() {
    let now = Instant::now();
    let mtu = 1228u32;

    // Part 1: Fast Recovery halves cwnd/ssthresh (20*MTU -> 10*MTU), then T3 RTO halves again
    // (10*MTU -> ssthresh=5*MTU, cwnd=1*MTU).
    let mut a = Association {
        state: AssociationState::Established,
        mtu,
        cwnd: 20 * mtu,
        ssthresh: 1024 * 1024,
        rwnd: 1024 * 1024,
        my_next_tsn: 101,
        cumulative_tsn_ack_point: 100,
        ..Default::default()
    };
    for ssn in 0..5u16 {
        a.outbound_queue.push(vec![ChunkPayloadData {
            stream_identifier: 0,
            stream_sequence_number: ssn,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from(vec![0xAA; 1000]),
            ..Default::default()
        }]);
        a.outbound_queue.send_next(&mut a.my_next_tsn, now).unwrap();
    }
    // Keep one chunk pending so congestion window logic considers the sender non-app-limited.
    a.outbound_queue.push(vec![ChunkPayloadData {
        stream_identifier: 0,
        stream_sequence_number: 5,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from(vec![0xBB; 1000]),
        ..Default::default()
    }]);

    // 3 successive gap SACKs reporting TSN 101 missing as 102, 103, 104 arrive:
    for end in 2..=4u16 {
        let sack = ChunkSelectiveAck {
            cumulative_tsn_ack: 100,
            advertised_receiver_window_credit: 1024 * 1024,
            gap_ack_blocks: vec![GapAckBlock { start: 2, end }],
            duplicate_tsn: vec![],
        };
        a.handle_sack(&sack, now).unwrap();
        if end < 4 {
            assert!(!a.in_fast_recovery, "FR must not trigger before 3rd miss");
            assert_eq!(a.cwnd, 20 * mtu);
        }
    }
    assert!(a.in_fast_recovery, "3rd miss must enter Fast Recovery");
    assert_eq!(a.ssthresh, 10 * mtu);
    assert_eq!(a.cwnd, 10 * mtu);
    assert_eq!(a.partial_bytes_acked, 0);

    // T3-rtx timeout halves ssthresh again (10*MTU -> 5*MTU) and resets cwnd to 1*MTU.
    a.on_retransmission_timeout(Timer::T3RTX, 1);
    assert_eq!(a.ssthresh, 5 * mtu);
    assert_eq!(a.cwnd, mtu);

    // Part 2: Congestion Avoidance (cwnd > ssthresh, pending DATA present).
    // cwnd = 5*MTU = 6140, ssthresh = 4*MTU = 4912.
    let mut ca = Association {
        state: AssociationState::Established,
        mtu,
        cwnd: 5 * mtu,
        ssthresh: 4 * mtu,
        rwnd: 1024 * 1024,
        my_next_tsn: 201,
        cumulative_tsn_ack_point: 200,
        ..Default::default()
    };
    // 7 inflight chunks of 1000B each (TSN 201..=207) + 1 pending chunk.
    for ssn in 0..7u16 {
        ca.outbound_queue.push(vec![ChunkPayloadData {
            stream_identifier: 0,
            stream_sequence_number: ssn,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from(vec![0xCC; 1000]),
            ..Default::default()
        }]);
        ca.outbound_queue
            .send_next(&mut ca.my_next_tsn, now)
            .unwrap();
    }
    ca.outbound_queue.push(vec![ChunkPayloadData {
        stream_identifier: 0,
        stream_sequence_number: 7,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from(vec![0xDD; 1000]),
        ..Default::default()
    }]);

    // SACK acking 6000B (< cwnd = 6140): partial_bytes_acked == 6000, cwnd MUST NOT grow yet!
    let sack1 = ChunkSelectiveAck {
        cumulative_tsn_ack: 206,
        advertised_receiver_window_credit: 1024 * 1024,
        gap_ack_blocks: vec![],
        duplicate_tsn: vec![],
    };
    ca.handle_sack(&sack1, now).unwrap();
    assert_eq!(ca.cwnd, 5 * mtu, "CA must not grow cwnd below 1 full cwnd");
    assert_eq!(ca.partial_bytes_acked, 6000);

    // Next SACK acking 1000B -> total 7000 >= 6140: cwnd grows by EXACTLY 1 MTU,
    // and residual partial_bytes_acked == 7000 - 6140 = 860!
    let sack2 = ChunkSelectiveAck {
        cumulative_tsn_ack: 207,
        advertised_receiver_window_credit: 1024 * 1024,
        gap_ack_blocks: vec![],
        duplicate_tsn: vec![],
    };
    ca.handle_sack(&sack2, now).unwrap();
    assert_eq!(
        ca.cwnd,
        6 * mtu,
        "CA must grow cwnd by exactly 1 MTU at threshold"
    );
    assert_eq!(
        ca.partial_bytes_acked,
        7000 - 5 * mtu,
        "CA must preserve exact residual partial_bytes_acked"
    );
}

#[test]
fn ssn_u16_wraparound_association_wire_reordering_and_duplication() {
    // Fast (<1ms) end-to-end wire SSN wraparound test seeding both endpoints at u16::MAX - 2
    // and sending 8 real wire messages across 65533..=65535 -> 0..=4 with reordering + dups.
    let now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:6100".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:6101".parse().unwrap();
    let tc = Arc::new(TransportConfig::default());
    let tok_a = generate_snap_token(&tc).unwrap();
    let tok_b = generate_snap_token(&tc).unwrap();

    let mut ep_a = Endpoint::new(Arc::new(EndpointConfig::new()), None);
    let mut ep_b = Endpoint::new(
        Arc::new(EndpointConfig::new()),
        Some(Arc::new(ServerConfig::new())),
    );
    let mut cc_a = ClientConfig::new().with_snap(tok_a.clone(), tok_b.clone());
    cc_a.transport = Arc::clone(&tc);
    let mut cc_b = ClientConfig::new().with_snap(tok_b, tok_a);
    cc_b.transport = Arc::clone(&tc);

    let (_, mut assoc_a) = ep_a.connect(now, cc_a, addr_b).unwrap();
    let (_, mut assoc_b) = ep_b.connect(now, cc_b, addr_a).unwrap();

    assoc_a
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    assoc_b
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Seed outgoing sequence_number and receiver next_ssn right before u16::MAX wrap.
    let start_ssn = u16::MAX - 2;
    assoc_a.streams.get_mut(&0).unwrap().sequence_number = start_ssn;
    assoc_b
        .streams
        .get_mut(&0)
        .unwrap()
        .reassembly_queue
        .next_ssn = start_ssn;

    // Emit 8 separate wire packets covering SSNs [65533, 65534, 65535, 0, 1, 2, 3, 4].
    let mut pkts = Vec::new();
    for i in 0..8u16 {
        let msg = [i as u8; 40];
        assoc_a.stream(0).unwrap().write(&msg).unwrap();
        let t = assoc_a.poll_transmit(now).unwrap();
        let Payload::RawEncode(raws) = t.payload else {
            panic!("expected RawEncode");
        };
        assert_eq!(raws.len(), 1);
        // Verify exact encoded SSN on wire (common hdr 12B + chunk hdr 4B + TSN 4B + sid 2B)
        let wire_ssn = u16::from_be_bytes([raws[0][22], raws[0][23]]);
        assert_eq!(wire_ssn, start_ssn.wrapping_add(i));
        pkts.push(raws[0].clone());
    }

    // Deliver reordered + with duplicates across the u16::MAX -> 0 boundary!
    for &idx in &[3usize, 5, 2, 3, 1, 7, 6, 4, 2, 0, 0] {
        let (_, DatagramEvent::AssociationEvent(ae)) = ep_b
            .handle(now, addr_a, None, None, pkts[idx].clone())
            .unwrap()
        else {
            panic!("expected AssociationEvent");
        };
        assoc_b.handle_event(ae);
    }

    let mut received = Vec::new();
    while let Ok(Some(chunks)) = assoc_b.stream(0).unwrap().read_sctp() {
        let mut buf = vec![0u8; chunks.len()];
        chunks.read(&mut buf).unwrap();
        received.push(buf);
    }
    assert_eq!(received.len(), 8);
    for (i, msg) in received.iter().enumerate() {
        assert_eq!(msg.as_slice(), &[i as u8; 40]);
    }
    assert_eq!(
        assoc_b
            .streams
            .get(&0)
            .unwrap()
            .reassembly_queue
            .get_num_bytes(),
        0
    );
    assert_eq!(
        assoc_b.streams.get(&0).unwrap().reassembly_queue.next_ssn,
        start_ssn.wrapping_add(8)
    );
}
