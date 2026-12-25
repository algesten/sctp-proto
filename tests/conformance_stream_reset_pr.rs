mod common;

use std::time::Duration;

use common::*;
use sctp_proto::EndpointConfig;
use sctp_proto::Error;
use sctp_proto::Event;
use sctp_proto::PayloadProtocolIdentifier;
use sctp_proto::ReliabilityType;
use sctp_proto::StreamEvent;
use sctp_proto::TransportConfig;

#[test]
fn stream_reset_local_close_reuses_id_with_fresh_generation_and_ssn_zero() {
    let mut net = SimNet::established();
    let gen0 = net
        .a
        .assoc_mut()
        .open_stream(5, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .stats()
        .unwrap()
        .generation;

    net.a
        .assoc_mut()
        .stream(5)
        .unwrap()
        .write(b"gen0-a")
        .unwrap();
    net.a
        .assoc_mut()
        .stream(5)
        .unwrap()
        .write(b"gen0-b")
        .unwrap();
    net.drive_until_idle(16);
    assert_eq!(net.b.read_all_messages(5).len(), 2);

    // Close stream 5 locally -> triggers RFC 6525 Outgoing SSN Reset
    net.a.take_events();
    net.b.take_events();
    net.a.assoc_mut().stream(5).unwrap().close().unwrap();

    // Opening stream 5 before ResetComplete must fail
    assert!(
        net.a
            .assoc_mut()
            .open_stream(5, PayloadProtocolIdentifier::Binary)
            .is_err()
    );

    net.drive_until_idle(32);

    assert!(
        net.b
            .has_stream_event(|e| matches!(e, StreamEvent::Finished { id: 5 }))
    );
    assert!(
        net.b
            .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 5 }))
    );
    assert!(
        net.a
            .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 5 }))
    );

    // Reopen stream 5 -> must have a strictly new generation and start at SSN 0
    let gen1 = net
        .a
        .assoc_mut()
        .open_stream(5, PayloadProtocolIdentifier::String)
        .unwrap()
        .stats()
        .unwrap()
        .generation;
    assert_ne!(gen0, gen1);

    net.a
        .assoc_mut()
        .stream(5)
        .unwrap()
        .write(b"gen1-first")
        .unwrap();
    let pkts = net.a.poll_transmits(net.now);
    assert_eq!(pkts.len(), 1);
    let (si, ssn) = data_stream_ssn(&parse_wire_chunks(&pkts[0])[0].value);
    assert_eq!((si, ssn), (5, 0), "reused stream must restart SSN at 0");

    net.b.receive(net.now, net.a.addr, pkts[0].clone());
    net.drive_until_idle(16);
    let msgs = net.b.read_all_messages(5);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, b"gen1-first");
    assert_eq!(msgs[0].1, PayloadProtocolIdentifier::String);
}

#[test]
fn simultaneous_stream_reset_converges_and_allows_reuse() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(1, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"hello")
        .unwrap();
    net.drive_until_idle(16);
    assert_eq!(net.b.read_all_messages(1).len(), 1);

    net.a.take_events();
    net.b.take_events();

    // Both sides close stream 1 at the exact same tick before either RECONFIG arrives
    net.a.assoc_mut().stream(1).unwrap().close().unwrap();
    net.b.assoc_mut().stream(1).unwrap().close().unwrap();
    let (na, nb) = net.gather();
    assert_eq!(na, 1);
    assert_eq!(nb, 1);
    assert!(has_chunk_type(net.a_to_b.front().unwrap(), CT_RECONFIG));
    assert!(has_chunk_type(net.b_to_a.front().unwrap(), CT_RECONFIG));

    net.drive_until_idle(64);
    assert!(
        net.a
            .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 1 }))
    );
    assert!(
        net.b
            .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 1 }))
    );

    // Both sides can cleanly reopen and communicate on stream 1 again
    net.a
        .assoc_mut()
        .open_stream(1, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"after-simul-reset")
        .unwrap();
    net.drive_until_idle(16);
    let msgs = net.b.read_all_messages(1);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, b"after-simul-reset");
}

#[test]
fn multiple_stream_closes_serialize_reconfig_and_all_complete() {
    let mut net = SimNet::established();
    for sid in 0..6u16 {
        net.a
            .assoc_mut()
            .open_stream(sid, PayloadProtocolIdentifier::Binary)
            .unwrap()
            .write(format!("s{sid}").as_bytes())
            .unwrap();
    }
    net.drive_until_idle(32);
    for sid in 0..6u16 {
        assert_eq!(net.b.read_all_messages(sid).len(), 1);
    }

    net.a.take_events();
    net.b.take_events();

    // Close stream 0 first so its RECONFIG request (RSN r0) goes in flight, and HOLD it.
    net.a.assoc_mut().stream(0).unwrap().close().unwrap();
    let first_reconfig = net.a.poll_transmits(net.now);
    assert_eq!(first_reconfig.len(), 1);
    let r0_params: Vec<_> = parse_wire_chunks(&first_reconfig[0])
        .iter()
        .filter(|c| c.typ == CT_RECONFIG)
        .flat_map(|c| parse_reconfig_params(&c.value))
        .collect();
    assert_eq!(r0_params.len(), 1);
    assert_eq!(r0_params[0].0, 13, "expected Outgoing SSN Reset Request");
    let r0 = r0_params[0].1;

    // While RSN r0 is unacknowledged, close streams 1..6: RFC 6525 §5.1 forbids sending a
    // second RECONFIG request with a different RSN until r0 completes!
    for sid in 1..6u16 {
        net.a.assoc_mut().stream(sid).unwrap().close().unwrap();
    }
    let blocked = net.a.poll_transmits(net.now);
    for p in &blocked {
        for ch in parse_wire_chunks(p) {
            if ch.typ == CT_RECONFIG {
                for (ptype, seq) in parse_reconfig_params(&ch.value) {
                    assert!(
                        ptype != 13 || seq == r0,
                        "must not transmit competing RECONFIG RSN {seq} while {r0} is in flight"
                    );
                }
            }
        }
    }

    // Now deliver first_reconfig and drive to completion: all 6 streams must complete reset!
    net.b
        .receive(net.now, net.a.addr, first_reconfig[0].clone());
    net.drive_until_idle(64);

    for sid in 0..6u16 {
        assert!(
            net.a
                .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id } if *id == sid)),
            "stream {sid} failed to complete reset on initiator"
        );
        assert!(
            net.b
                .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id } if *id == sid)),
            "stream {sid} failed to complete reset on peer"
        );
        // Reuse every stream ID
        net.a
            .assoc_mut()
            .open_stream(sid, PayloadProtocolIdentifier::Binary)
            .unwrap()
            .write(format!("reused-{sid}").as_bytes())
            .unwrap();
    }
    net.drive_until_idle(32);
    for sid in 0..6u16 {
        let msgs = net.b.read_all_messages(sid);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0, format!("reused-{sid}").as_bytes());
    }
}

#[test]
fn stream_reset_recovers_when_reconfig_request_or_response_is_dropped() {
    // Drop each distinct RECONFIG message class by decoded RFC 6525 parameter type:
    // 1) A -> B initial Outgoing SSN Reset Request (param type 13)
    // 2) B -> A reciprocal Outgoing SSN Reset Request (param type 13)
    // 3) B -> A final standalone Re-configuration Response (param type 16, no implicit req)
    for drop_case in [
        "a_request_13",
        "b_reciprocal_request_13",
        "b_final_response_16",
    ] {
        let mut net = SimNet::handshake_with_configs(
            EndpointConfig::new(),
            EndpointConfig::new(),
            TransportConfig::default()
                .with_rto_initial_ms(100)
                .with_rto_min_ms(100),
            TransportConfig::default()
                .with_rto_initial_ms(100)
                .with_rto_min_ms(100),
        );
        net.a
            .assoc_mut()
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap()
            .write(b"hi")
            .unwrap();
        net.drive_until_idle(16);
        let _ = net.b.read_all_messages(0);
        net.a.take_events();
        net.b.take_events();

        net.a.assoc_mut().stream(0).unwrap().close().unwrap();

        let reconfig_has_param = |pkt: &[u8], want_type: u16| -> Option<u32> {
            parse_wire_chunks(pkt)
                .iter()
                .filter(|c| c.typ == CT_RECONFIG)
                .flat_map(|c| parse_reconfig_params(&c.value))
                .find(|&(pt, _)| pt == want_type)
                .map(|(_, seq)| seq)
        };

        let mut dropped_seq: Option<u32> = None;
        let mut saw_retry_same_rsn = false;
        let mut b_resp16_seen = 0usize;
        for _ in 0..64 {
            let mut moved = false;
            loop {
                net.gather();
                let mut progress = false;
                while let Some(pkt) = net.a_to_b.pop_front() {
                    progress = true;
                    if drop_case == "a_request_13" {
                        if let Some(seq) = reconfig_has_param(&pkt, 13) {
                            if dropped_seq.is_none() {
                                dropped_seq = Some(seq);
                                continue;
                            } else if dropped_seq == Some(seq) {
                                saw_retry_same_rsn = true;
                            }
                        }
                    } else if drop_case == "b_final_response_16" {
                        if let Some(seq) = reconfig_has_param(&pkt, 13) {
                            if dropped_seq == Some(seq) {
                                saw_retry_same_rsn = true;
                            }
                        }
                    }
                    net.b.receive(net.now, net.a.addr, pkt);
                    net.b.drain_events();
                }
                while let Some(pkt) = net.b_to_a.pop_front() {
                    progress = true;
                    if drop_case == "b_reciprocal_request_13" {
                        if let Some(seq) = reconfig_has_param(&pkt, 13) {
                            if dropped_seq.is_none() {
                                dropped_seq = Some(seq);
                                continue;
                            } else if dropped_seq == Some(seq) {
                                saw_retry_same_rsn = true;
                            }
                        }
                    } else if drop_case == "b_final_response_16" {
                        if let Some(seq) = reconfig_has_param(&pkt, 16) {
                            b_resp16_seen += 1;
                            // 1st B->A param_16 was already implicitly acked by B's req13;
                            // 2nd B->A param_16 is the sole ACK for A's follow-up request!
                            if b_resp16_seen == 2 && dropped_seq.is_none() {
                                dropped_seq = Some(seq);
                                continue;
                            }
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
            if net
                .a
                .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 0 }))
                && net
                    .b
                    .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 0 }))
                && saw_retry_same_rsn
            {
                break;
            }
            if !moved && net.advance_to_next_timeout().is_none() {
                break;
            }
        }
        assert!(dropped_seq.is_some(), "expected to drop {drop_case}");
        assert!(
            saw_retry_same_rsn,
            "expected retransmission with same RSN after dropping {drop_case}"
        );
        assert!(
            net.a
                .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 0 })),
            "A did not finish reset after dropping {drop_case}"
        );
        assert!(
            net.b
                .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 0 })),
            "B did not finish reset after dropping {drop_case}"
        );
    }
}

#[test]
fn deferred_reset_preserves_unread_old_generation_while_unrelated_stream_continues() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(1, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"stream1-before-reset")
        .unwrap();
    net.a
        .assoc_mut()
        .open_stream(2, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"stream2-msg1")
        .unwrap();
    net.drive_until_idle(16);
    net.b.take_events();

    // Leave stream 1 UNREAD on B while A closes stream 1
    net.a.assoc_mut().stream(1).unwrap().close().unwrap();
    net.drive_until_idle(32);

    // Before B reads stream 1's buffered old-generation message, NEITHER Finished NOR
    // ResetComplete may have been emitted for stream 1!
    assert!(
        !net.b
            .has_stream_event(|e| matches!(e, StreamEvent::Finished { id: 1 })),
        "Finished must wait until unread pre-reset messages are drained"
    );
    assert!(
        !net.b
            .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 1 })),
        "ResetComplete must wait until unread pre-reset messages are drained"
    );

    // Stream 2 must remain completely unaffected and readable!
    net.a
        .assoc_mut()
        .stream(2)
        .unwrap()
        .write(b"stream2-msg2")
        .unwrap();
    net.drive_until_idle(16);
    let s2 = net.b.read_all_messages(2);
    assert_eq!(s2.len(), 2);
    assert_eq!(s2[0].0, b"stream2-msg1");
    assert_eq!(s2[1].0, b"stream2-msg2");

    // Stream 1's unread message from BEFORE the reset is still readable on B;
    // draining it triggers Finished followed by ResetComplete in exact order.
    net.b.take_events();
    let s1 = net.b.read_all_messages(1);
    assert_eq!(s1.len(), 1);
    assert_eq!(s1[0].0, b"stream1-before-reset");
    net.drive_until_idle(16);
    let s1_terminal: Vec<u8> = net
        .b
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Stream(StreamEvent::Finished { id: 1 }) => Some(1),
            Event::Stream(StreamEvent::ResetComplete { id: 1 }) => Some(2),
            _ => None,
        })
        .collect();
    assert!(
        !s1_terminal.is_empty()
            && s1_terminal.len() % 2 == 0
            && s1_terminal.chunks_exact(2).all(|pair| pair == [1, 2]),
        "expected paired [Finished, ResetComplete] after reading retiring stream, got {s1_terminal:?}"
    );
}

#[test]
fn half_close_finish_blocks_writes_while_reads_continue() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"from-a")
        .unwrap();
    net.drive_until_idle(16);
    assert_eq!(net.b.read_all_messages(0).len(), 1);

    // A finishes its write half: further writes fail, but B can still send to A!
    {
        let mut s = net.a.assoc_mut().stream(0).unwrap();
        s.finish().unwrap();
        assert!(!s.is_writable());
        assert!(s.is_readable());
        assert_eq!(s.write(b"blocked"), Err(Error::ErrStreamClosed));
    }

    net.b
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"from-b-after-finish")
        .unwrap();
    net.drive_until_idle(16);
    let got = net.a.read_all_messages(0);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, b"from-b-after-finish");
}

#[test]
fn partial_reliability_rexmit_exact_retry_counts_and_forward_tsn_recovery() {
    for max_rtx in 0..=3u32 {
        for unordered in [false, true] {
            let mut net = SimNet::handshake_with_configs(
                EndpointConfig::new(),
                EndpointConfig::new(),
                TransportConfig::default()
                    .with_rto_initial_ms(50)
                    .with_rto_min_ms(50)
                    .with_rto_max_ms(200),
                TransportConfig::default()
                    .with_rto_initial_ms(50)
                    .with_rto_min_ms(50),
            );
            net.a
                .assoc_mut()
                .open_stream(0, PayloadProtocolIdentifier::Binary)
                .unwrap()
                .set_reliability_params(unordered, ReliabilityType::Rexmit, max_rtx)
                .unwrap();

            // Write 2 messages: we will drop EVERY transmission of msg 0 (TSN 0),
            // and deliver msg 1 + FORWARD-TSNs!
            net.a
                .assoc_mut()
                .stream(0)
                .unwrap()
                .write(b"drop-me")
                .unwrap();
            let p0 = net.a.poll_transmits(net.now).pop().unwrap();
            let drop_tsn = data_tsn(&parse_wire_chunks(&p0)[0].value);

            net.a
                .assoc_mut()
                .stream(0)
                .unwrap()
                .write(b"keep-me")
                .unwrap();
            let p1 = net.a.poll_transmits(net.now).pop().unwrap();
            net.b.receive(net.now, net.a.addr, p1);

            let mut drop_tsn_transmissions = 1u32; // original send
            let mut saw_forward_tsn = false;

            for _ in 0..40 {
                net.gather();
                while let Some(pkt) = net.a_to_b.pop_front() {
                    let chunks = parse_wire_chunks(&pkt);
                    if chunks.iter().any(|c| c.typ == CT_FORWARD_TSN) {
                        saw_forward_tsn = true;
                    }
                    if chunks
                        .iter()
                        .any(|c| c.typ == CT_DATA && data_tsn(&c.value) == drop_tsn)
                    {
                        drop_tsn_transmissions += 1;
                        continue; // drop every copy of drop_tsn
                    }
                    net.b.receive(net.now, net.a.addr, pkt);
                }
                while let Some(pkt) = net.b_to_a.pop_front() {
                    net.a.receive(net.now, net.b.addr, pkt);
                }
                if net
                    .a
                    .assoc_mut()
                    .stream(0)
                    .unwrap()
                    .buffered_amount()
                    .unwrap()
                    == 0
                    && saw_forward_tsn
                {
                    break;
                }
                if net.a_to_b.is_empty()
                    && net.b_to_a.is_empty()
                    && net.advance_to_next_timeout().is_none()
                {
                    break;
                }
            }

            assert_eq!(
                drop_tsn_transmissions,
                1 + max_rtx,
                "max_rtx={max_rtx}, unordered={unordered}: expected 1 + {max_rtx} sends"
            );
            assert!(
                saw_forward_tsn,
                "max_rtx={max_rtx}, unordered={unordered}: must emit FORWARD-TSN on abandonment"
            );
            let msgs = net.b.read_all_messages(0);
            assert_eq!(msgs.len(), 1, "keep-me must be delivered after FORWARD-TSN");
            assert_eq!(msgs[0].0, b"keep-me");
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
    }
}

#[test]
fn partial_reliability_timed_pending_expiry_compacts_ordered_ssn() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(500)
            .with_rto_min_ms(500),
        TransportConfig::default(),
    );
    // Stream 0: reliable big messages to fill initial cwnd (~4912 B)
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    // Stream 1: ordered Timed(20ms)
    net.a
        .assoc_mut()
        .open_stream(1, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .set_reliability_params(false, ReliabilityType::Timed, 20)
        .unwrap();

    // Fill cwnd on stream 0 so stream 1's first timed message stays in PendingQueue
    for _ in 0..5 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&[1u8; 1000])
            .unwrap();
    }
    net.a
        .assoc_mut()
        .stream(1)
        .unwrap()
        .write(b"will-expire-pending")
        .unwrap();
    // Poll once to start timed lifetime while stream 1 msg sits blocked behind cwnd
    let flight1 = net.a.poll_transmits(net.now);
    assert!(!flight1.is_empty());

    // Advance 30ms (> 20ms lifetime), then queue a second fresh timed message on stream 1
    net.now += Duration::from_millis(30);
    net.a
        .assoc_mut()
        .stream(1)
        .unwrap()
        .write(b"fresh-after-expiry")
        .unwrap();

    // Deliver flight1 and let SACKs open cwnd -> pending expired message must be dropped
    // without stranding "fresh-after-expiry" (whose SSN is compacted to 0)!
    for p in flight1 {
        net.b.receive(net.now, net.a.addr, p);
    }
    net.drive_until_idle(32);

    let s1 = net.b.read_all_messages(1);
    assert_eq!(s1.len(), 1);
    assert_eq!(s1[0].0, b"fresh-after-expiry");
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(1)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        0
    );
}

#[test]
fn mixed_reliable_and_pr_streams_under_loss_deliver_reliable_100pct() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(50)
            .with_rto_min_ms(50)
            .with_rto_max_ms(200),
        TransportConfig::default()
            .with_rto_initial_ms(50)
            .with_rto_min_ms(50),
    );
    // Stream 0: reliable ordered
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .set_reliability_params(false, ReliabilityType::Reliable, 0)
        .unwrap();
    // Stream 1: unreliable unordered Rexmit(0)
    net.a
        .assoc_mut()
        .open_stream(1, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .set_reliability_params(true, ReliabilityType::Rexmit, 0)
        .unwrap();
    // Stream 2: ordered Timed(40ms)
    net.a
        .assoc_mut()
        .open_stream(2, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .set_reliability_params(false, ReliabilityType::Timed, 40)
        .unwrap();

    let mut rng = Rng::new(0x00C0_FFEE_5C7F);
    let mut rx0 = Vec::new();
    let mut rx1 = 0usize;
    let mut rx2 = 0usize;

    for i in 0..80u32 {
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write(&i.to_be_bytes())
            .unwrap();
        net.a
            .assoc_mut()
            .stream(1)
            .unwrap()
            .write(&i.to_be_bytes())
            .unwrap();
        net.a
            .assoc_mut()
            .stream(2)
            .unwrap()
            .write(&i.to_be_bytes())
            .unwrap();

        net.gather();
        while let Some(pkt) = net.a_to_b.pop_front() {
            if rng.chance(15) {
                continue; // 15% loss on A -> B
            }
            net.b.receive(net.now, net.a.addr, pkt);
        }
        net.gather();
        while let Some(pkt) = net.b_to_a.pop_front() {
            if rng.chance(10) {
                continue; // 10% loss on B -> A
            }
            net.a.receive(net.now, net.b.addr, pkt);
        }

        rx0.extend(net.b.read_all_messages(0).into_iter().map(|(d, _)| d));
        rx1 += net.b.read_all_messages(1).len();
        rx2 += net.b.read_all_messages(2).len();

        net.now += Duration::from_millis(10);
        net.a.handle_timeout(net.now);
        net.b.handle_timeout(net.now);
    }

    // Drain cleanly with lossless tail
    for _ in 0..128 {
        if net.step() == 0 && net.advance_to_next_timeout().is_none() {
            break;
        }
        rx0.extend(net.b.read_all_messages(0).into_iter().map(|(d, _)| d));
        rx1 += net.b.read_all_messages(1).len();
        rx2 += net.b.read_all_messages(2).len();
    }

    // Stream 0 MUST deliver 100% of messages in exact order!
    assert_eq!(rx0.len(), 80, "reliable stream 0 must lose 0 messages");
    for (i, d) in rx0.iter().enumerate() {
        assert_eq!(d.as_slice(), &(i as u32).to_be_bytes());
    }
    // PR streams must deliver most messages (some dropped) and drain all buffered credit
    assert!(
        rx1 > 40 && rx1 < 80,
        "expected partial delivery on stream 1, got {rx1}"
    );
    assert!(rx2 > 40, "expected progress on timed stream 2, got {rx2}");
    for sid in 0..3u16 {
        assert_eq!(
            net.a
                .assoc_mut()
                .stream(sid)
                .unwrap()
                .buffered_amount()
                .unwrap(),
            0,
            "stream {sid} leaked buffered credit"
        );
    }
}

#[test]
fn duplicate_forward_tsn_triggers_immediate_sack_without_skipping_newer_data() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"first")
        .unwrap();
    let p0 = net.a.poll_transmits(net.now).pop().unwrap();
    let (sp, dp, b_vtag, _) = parse_common_header(&p0);
    let tsn0 = data_tsn(&parse_wire_chunks(&p0)[0].value);
    net.b.receive(net.now, net.a.addr, p0);
    net.drive_until_idle(8);
    assert_eq!(net.b.read_all_messages(0).len(), 1);

    // Inject an out-of-date/duplicate FORWARD-TSN at tsn0 (<= peer_last_tsn)
    let dup_fwd = build_forward_tsn_chunk(tsn0, &[(0, 0)]);
    let pkt = build_sctp_packet(sp, dp, b_vtag, &[&dup_fwd]);
    net.b.receive(net.now, net.a.addr, pkt);
    let reply = net.b.poll_transmits(net.now);
    assert_eq!(
        reply.len(),
        1,
        "duplicate FORWARD-TSN must elicit immediate SACK"
    );
    assert!(has_chunk_type(&reply[0], CT_SACK));

    // Subsequent message on stream 0 still delivers cleanly
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"second")
        .unwrap();
    net.drive_until_idle(16);
    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, b"second");
    assert!(
        !net.b
            .events
            .iter()
            .any(|e| matches!(e, Event::AssociationLost { .. }))
    );
}
