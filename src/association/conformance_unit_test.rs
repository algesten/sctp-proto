use super::timer::{RtoManager, Timer, TimerTable};
use crate::chunk::chunk_payload_data::{ChunkPayloadData, PayloadProtocolIdentifier};
use crate::queue::pending_queue::PendingQueue;
use crate::queue::reassembly_queue::ReassemblyQueue;
use alloc::vec::Vec;
use bytes::Bytes;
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
    let mut tt = TimerTable::new(Some(2), None, 60_000);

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
    let (exp, fail, n) = tt.is_expired(Timer::T1Init, base + Duration::from_millis(3000));
    assert_eq!((exp, fail, n), (true, false, 2));

    // Next expiry increments to 3 > max(2) -> failure = true
    let (exp, fail, n) = tt.is_expired(Timer::T1Init, base + Duration::from_millis(3000));
    assert_eq!((exp, fail, n), (true, true, 3));

    // T3RTX has max_retrans = None (unlimited); test >31 shifts don't overflow
    let mut t = base;
    for _ in 0..40 {
        tt.start(Timer::T3RTX, t, 1000);
        let dl = tt.get(Timer::T3RTX).unwrap();
        assert!(dl.duration_since(t) <= Duration::from_millis(60_000));
        let (exp, fail, _) = tt.is_expired(Timer::T3RTX, dl);
        assert!(exp && !fail);
        t = dl;
    }

    // Ack timer never exponentially backs off
    tt.start(Timer::Ack, base, 200);
    assert_eq!(tt.get(Timer::Ack), Some(base + Duration::from_millis(200)));
    // next_timeout returns earliest across all running timers
    tt.stop(Timer::T1Init);
    tt.stop(Timer::T3RTX);
    tt.start(Timer::T2Shutdown, base, 500);
    assert_eq!(tt.next_timeout(), Some(base + Duration::from_millis(200)));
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
