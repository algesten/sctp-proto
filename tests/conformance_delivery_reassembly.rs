mod common;

use bytes::Bytes;
use common::*;
use sctp_proto::EndpointConfig;
use sctp_proto::Error;
use sctp_proto::Event;
use sctp_proto::PayloadProtocolIdentifier;
use sctp_proto::ReliabilityType;
use sctp_proto::StreamEvent;
use sctp_proto::TransportConfig;

fn next_permutation(a: &mut [usize]) -> bool {
    if a.len() < 2 {
        return false;
    }
    let mut i = a.len() - 2;
    while a[i] >= a[i + 1] {
        if i == 0 {
            return false;
        }
        i -= 1;
    }
    let mut j = a.len() - 1;
    while a[j] <= a[i] {
        j -= 1;
    }
    a.swap(i, j);
    a[i + 1..].reverse();
    true
}

#[test]
fn ordered_four_messages_all_24_arrival_permutations_deliver_in_strict_ssn_order() {
    let mut perm = [0usize, 1, 2, 3];
    let mut count = 0;
    loop {
        count += 1;
        let mut net = SimNet::established();
        net.a
            .assoc_mut()
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap();

        // Send 4 distinct messages, each in its own packet (flush per message)
        let mut pkts = Vec::new();
        for idx in 0..4usize {
            let body = format!("msg-{idx}-payload");
            net.a
                .assoc_mut()
                .stream(0)
                .unwrap()
                .write(body.as_bytes())
                .unwrap();
            let out = net.a.poll_transmits(net.now);
            assert_eq!(out.len(), 1);
            pkts.push(out.into_iter().next().unwrap());
        }

        // Deliver in permutation order without returning SACKs yet
        let mut received = Vec::new();
        for &p_idx in &perm {
            net.b.receive(net.now, net.a.addr, pkts[p_idx].clone());
            for (data, _) in net.b.read_all_messages(0) {
                received.push(data);
            }
        }
        assert_eq!(
            received.len(),
            4,
            "perm {perm:?} must deliver all 4 messages"
        );
        for (idx, data) in received.iter().enumerate() {
            assert_eq!(
                data.as_slice(),
                format!("msg-{idx}-payload").as_bytes(),
                "perm {perm:?} violated ordered SSN delivery at index {idx}"
            );
        }

        if !next_permutation(&mut perm) {
            break;
        }
    }
    assert_eq!(count, 24);
}

#[test]
fn fragmented_four_chunk_message_all_24_permutations_ordered_and_unordered() {
    for unordered in [false, true] {
        let mut perm = [0usize, 1, 2, 3];
        let mut count = 0;
        loop {
            count += 1;
            let mut ep_a = EndpointConfig::new();
            ep_a.max_payload_size(256);
            let mut ep_b = EndpointConfig::new();
            ep_b.max_payload_size(256);
            let mut net = SimNet::handshake_with_configs(
                ep_a,
                ep_b,
                TransportConfig::default(),
                TransportConfig::default(),
            );
            net.a
                .assoc_mut()
                .open_stream(2, PayloadProtocolIdentifier::String)
                .unwrap()
                .set_reliability_params(unordered, ReliabilityType::Reliable, 0)
                .unwrap();

            // 900 bytes with max_payload_size=256 => 4 fragments (256, 256, 256, 132).
            // Mix the fragment index into every byte so all 4 fragments are distinct!
            let expected: Vec<u8> = (0..900)
                .map(|i| (((i * 73) ^ ((i / 256) * 53 + 11)) & 0xff) as u8)
                .collect();
            assert_ne!(&expected[0..256], &expected[256..512]);
            assert_ne!(&expected[256..512], &expected[512..768]);
            net.a
                .assoc_mut()
                .stream(2)
                .unwrap()
                .write(&expected)
                .unwrap();
            let pkts = net.a.poll_transmits(net.now);
            assert_eq!(pkts.len(), 4, "expected 4 fragment packets");

            // Verify exact B/E/U flags and consecutive TSNs across the 4 fragments.
            let u_bit = if unordered { 0x04 } else { 0x00 };
            let expected_flags = [0x02 | u_bit, u_bit, u_bit, 0x01 | u_bit];
            let mut base_tsn: Option<u32> = None;
            for (i, pkt) in pkts.iter().enumerate() {
                let chs = parse_wire_chunks(pkt);
                assert_eq!(chs.len(), 1);
                assert_eq!(chs[0].typ, CT_DATA);
                assert_eq!(chs[0].flags & 0x07, expected_flags[i]);
                let tsn = data_tsn(&chs[0].value);
                if let Some(t0) = base_tsn {
                    assert_eq!(tsn, t0.wrapping_add(i as u32));
                } else {
                    base_tsn = Some(tsn);
                }
            }

            // Deliver fragments in permutation order: nothing readable until the 4th arrives!
            for (step, &p_idx) in perm.iter().enumerate() {
                net.b.receive(net.now, net.a.addr, pkts[p_idx].clone());
                let msgs = net.b.read_all_messages(2);
                if step < 3 {
                    assert!(
                        msgs.is_empty(),
                        "partial message leaked early (unordered={unordered}, perm={perm:?}, step={step})"
                    );
                } else {
                    assert_eq!(msgs.len(), 1);
                    assert_eq!(msgs[0].0, expected);
                    assert_eq!(msgs[0].1, PayloadProtocolIdentifier::String);
                }
            }

            if !next_permutation(&mut perm) {
                break;
            }
        }
        assert_eq!(count, 24);
    }
}

#[test]
fn interleaved_two_stream_six_fragments_all_720_permutations() {
    // Inspired by WebRTC dcSCTP UnorderedInterleavedMessagesAllPermutations.
    // Two 3-fragment messages on streams 1 and 2 (6 fragments total) delivered in all 6! = 720 orders.
    let mut ep_a = EndpointConfig::new();
    ep_a.max_payload_size(200);
    let mut ep_b = EndpointConfig::new();
    ep_b.max_payload_size(200);

    // Distinct bytes across every 200-byte fragment boundary.
    let msg1: Vec<u8> = (0..410)
        .map(|i| (((i * 19) ^ ((i / 200) * 67 + 3)) & 0xff) as u8)
        .collect();
    let msg2: Vec<u8> = (0..410)
        .map(|i| (((i * 29) ^ ((i / 200) * 89 + 0xA5)) & 0xff) as u8)
        .collect();

    let mut perm = [0usize, 1, 2, 3, 4, 5];
    let mut checked = 0usize;
    loop {
        let mut net = SimNet::handshake_with_configs(
            ep_a.clone(),
            ep_b.clone(),
            TransportConfig::default(),
            TransportConfig::default(),
        );
        for sid in [1u16, 2] {
            net.a
                .assoc_mut()
                .open_stream(sid, PayloadProtocolIdentifier::Binary)
                .unwrap()
                .set_reliability_params(true, ReliabilityType::Reliable, 0)
                .unwrap();
        }
        net.a.assoc_mut().stream(1).unwrap().write(&msg1).unwrap();
        let mut pkts = net.a.poll_transmits(net.now);
        net.a.assoc_mut().stream(2).unwrap().write(&msg2).unwrap();
        pkts.extend(net.a.poll_transmits(net.now));
        assert_eq!(pkts.len(), 6);

        let mut got1 = Vec::new();
        let mut got2 = Vec::new();
        for &idx in &perm {
            net.b.receive(net.now, net.a.addr, pkts[idx].clone());
            got1.extend(net.b.read_all_messages(1).into_iter().map(|(d, _)| d));
            got2.extend(net.b.read_all_messages(2).into_iter().map(|(d, _)| d));
        }
        assert_eq!(got1, vec![msg1.clone()], "stream 1 mismatch perm {perm:?}");
        assert_eq!(got2, vec![msg2.clone()], "stream 2 mismatch perm {perm:?}");
        checked += 1;

        if !next_permutation(&mut perm) {
            break;
        }
    }
    assert_eq!(checked, 720);
}

#[test]
fn fragmentation_padding_and_ppid_boundary_matrix() {
    let mut net = SimNet::established_snap(
        TransportConfig::default()
            .with_max_send_message_size(256 * 1024)
            .with_max_receive_message_size(256 * 1024),
        TransportConfig::default()
            .with_max_send_message_size(256 * 1024)
            .with_max_receive_message_size(256 * 1024),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Default max_payload_size is 1200 (1228 - 28). Test all padding mod-4 residues and fragment edges.
    let sizes = [
        1, 2, 3, 4, 5, 63, 64, 65, 1199, 1200, 1201, 2399, 2400, 2401, 16_384, 65_536, 131_072,
    ];
    let ppis = [
        PayloadProtocolIdentifier::Binary,
        PayloadProtocolIdentifier::String,
        PayloadProtocolIdentifier::Dcep,
        PayloadProtocolIdentifier::BinaryEmpty,
        PayloadProtocolIdentifier::StringEmpty,
        PayloadProtocolIdentifier::Unknown,
    ];

    let mut expected = Vec::new();
    for (i, &sz) in sizes.iter().enumerate() {
        let ppi = ppis[i % ppis.len()];
        let data: Vec<u8> = (0usize..sz)
            .map(|k| ((k.wrapping_mul(31) ^ i.wrapping_mul(17)) & 0xff) as u8)
            .collect();
        let written = net
            .a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write_with_ppi(&data, ppi)
            .unwrap();
        assert_eq!(written, sz);
        expected.push((data, ppi));

        let mut got = Vec::new();
        for _ in 0..512 {
            let moved = net.step();
            got.extend(net.b.read_all_messages(0));
            if got.len() == 1 {
                break;
            }
            if moved == 0 && net.advance_to_next_timeout().is_none() {
                break;
            }
        }
        assert_eq!(got.len(), 1, "failed to deliver size={sz}");
        assert_eq!(
            got[0].0,
            expected.last().unwrap().0,
            "payload mismatch size={sz}"
        );
        assert_eq!(got[0].1, ppi, "ppi mismatch size={sz}");
    }
}

#[test]
fn unordered_message_bypasses_stalled_ordered_and_incomplete_unordered_on_same_stream() {
    let mut ep_a = EndpointConfig::new();
    ep_a.max_payload_size(200);
    let mut ep_b = EndpointConfig::new();
    ep_b.max_payload_size(200);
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

    // 1. Ordered msg 0 (held back / lost)
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .set_reliability_params(false, ReliabilityType::Reliable, 0)
        .unwrap();
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"ord-0")
        .unwrap();
    let ord0_pkt = net.a.poll_transmits(net.now).pop().unwrap();

    // 2. Ordered msg 1 (arrives before ord-0 -> blocked behind SSN 0)
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"ord-1")
        .unwrap();
    let ord1_pkt = net.a.poll_transmits(net.now).pop().unwrap();

    // 3. Fragmented unordered msg (only first fragment delivered -> incomplete)
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .set_reliability_params(true, ReliabilityType::Reliable, 0)
        .unwrap();
    let big_unord = vec![0x77u8; 450];
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(&big_unord)
        .unwrap();
    let unord_frags = net.a.poll_transmits(net.now);
    assert_eq!(unord_frags.len(), 3);

    // 4. Complete single-chunk unordered msg
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"unord-fast")
        .unwrap();
    let unord_fast_pkt = net.a.poll_transmits(net.now).pop().unwrap();

    // Deliver ord1 (blocked), unord_frags[0] (incomplete), and unord_fast (MUST deliver immediately!)
    net.b.receive(net.now, net.a.addr, ord1_pkt);
    assert!(net.b.read_all_messages(0).is_empty());

    net.b.receive(net.now, net.a.addr, unord_frags[0].clone());
    assert!(net.b.read_all_messages(0).is_empty());

    net.b.receive(net.now, net.a.addr, unord_fast_pkt);
    let fast = net.b.read_all_messages(0);
    assert_eq!(fast.len(), 1);
    assert_eq!(fast[0].0, b"unord-fast");

    // Now deliver ord0 -> both ord0 and ord1 arrive in strict SSN order (unordered did NOT advance SSN!)
    net.b.receive(net.now, net.a.addr, ord0_pkt);
    let ordered = net.b.read_all_messages(0);
    assert_eq!(ordered.len(), 2);
    assert_eq!(ordered[0].0, b"ord-0");
    assert_eq!(ordered[1].0, b"ord-1");

    // Finally deliver remaining unordered fragments -> big_unord completes
    net.b.receive(net.now, net.a.addr, unord_frags[2].clone());
    assert!(net.b.read_all_messages(0).is_empty());
    net.b.receive(net.now, net.a.addr, unord_frags[1].clone());
    let big = net.b.read_all_messages(0);
    assert_eq!(big.len(), 1);
    assert_eq!(big[0].0, big_unord);
}

#[test]
fn multi_stream_head_of_line_independence() {
    let mut net = SimNet::established();
    for sid in 0..8u16 {
        net.a
            .assoc_mut()
            .open_stream(sid, PayloadProtocolIdentifier::Binary)
            .unwrap();
    }

    // Stream 0 sends 2 messages; drop the first so stream 0 is HoL-blocked
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"s0-m0")
        .unwrap();
    let s0_m0 = net.a.poll_transmits(net.now).pop().unwrap();
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"s0-m1")
        .unwrap();
    let s0_m1 = net.a.poll_transmits(net.now).pop().unwrap();
    net.b.receive(net.now, net.a.addr, s0_m1);
    assert!(net.b.read_all_messages(0).is_empty());

    // Streams 1..8 must all deliver immediately despite stream 0's gap
    for sid in 1..8u16 {
        let msg = format!("stream-{sid}");
        net.a
            .assoc_mut()
            .stream(sid)
            .unwrap()
            .write(msg.as_bytes())
            .unwrap();
        let pkt = net.a.poll_transmits(net.now).pop().unwrap();
        net.b.receive(net.now, net.a.addr, pkt);
        let got = net.b.read_all_messages(sid);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, msg.as_bytes());
    }

    // Unblock stream 0
    net.b.receive(net.now, net.a.addr, s0_m0);
    let s0 = net.b.read_all_messages(0);
    assert_eq!(s0.len(), 2);
    assert_eq!(s0[0].0, b"s0-m0");
    assert_eq!(s0[1].0, b"s0-m1");
}

#[test]
fn duplicate_packets_before_and_after_cumulative_ack_deliver_exactly_once() {
    let mut ep_a = EndpointConfig::new();
    ep_a.max_payload_size(200);
    let mut ep_b = EndpointConfig::new();
    ep_b.max_payload_size(200);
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

    // Send 1 single-chunk msg + 1 3-fragment msg
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"single")
        .unwrap();
    let p_single = net.a.poll_transmits(net.now).pop().unwrap();

    let frag_payload = vec![0x42u8; 500];
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(&frag_payload)
        .unwrap();
    let p_frags = net.a.poll_transmits(net.now);
    assert_eq!(p_frags.len(), 3);

    // Deliver single 3 times (1 original + 2 duplicates after cumTSN advanced)
    for _ in 0..3 {
        net.b.receive(net.now, net.a.addr, p_single.clone());
    }
    // Deliver fragment 2 twice, fragment 0 twice, fragment 1 twice (duplicates before & after completion)
    net.b.receive(net.now, net.a.addr, p_frags[2].clone());
    net.b.receive(net.now, net.a.addr, p_frags[2].clone());
    net.b.receive(net.now, net.a.addr, p_frags[0].clone());
    net.b.receive(net.now, net.a.addr, p_frags[0].clone());
    net.b.receive(net.now, net.a.addr, p_frags[1].clone());
    net.b.receive(net.now, net.a.addr, p_frags[1].clone());

    let msgs = net.b.read_all_messages(0);
    assert_eq!(
        msgs.len(),
        2,
        "duplicates must never cause duplicate delivery"
    );
    assert_eq!(msgs[0].0, b"single");
    assert_eq!(msgs[1].0, frag_payload);

    let stats = net.b.assoc_mut().stream(0).unwrap().stats().unwrap();
    assert_eq!(stats.messages_received, 2);
    assert_eq!(
        stats.bytes_received,
        (b"single".len() + frag_payload.len()) as u64
    );
}

#[test]
fn stream_write_variants_chunks_next_and_short_buffer_semantics() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Exercise write_sctp, write_chunk, write_chunks (with empty leading chunk)
    let b1 = Bytes::from_static(b"via-write-sctp");
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write_sctp(&b1, PayloadProtocolIdentifier::String)
            .unwrap(),
        b1.len()
    );
    let b2 = Bytes::from_static(b"via-write-chunk");
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write_chunk(&b2)
            .unwrap(),
        b2.len()
    );
    let mut arr = [Bytes::new(), Bytes::from_static(b"via-write-chunks")];
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .write_chunks(&mut arr)
            .unwrap(),
        16
    );
    // Multi-fragment message for Chunks::next partial consumption
    let big: Vec<u8> = (0..3000).map(|i| (i & 0xff) as u8).collect();
    net.a.assoc_mut().stream(0).unwrap().write(&big).unwrap();

    net.drive_until_idle(32);

    // Msg 1: read via Chunks::read short-buffer check, then exact read
    let c1 = net
        .b
        .assoc_mut()
        .stream(0)
        .unwrap()
        .read_sctp()
        .unwrap()
        .unwrap();
    assert_eq!(c1.ppi, PayloadProtocolIdentifier::String);
    assert_eq!(c1.len(), b1.len());
    assert!(!c1.is_empty());
    let mut tiny = [0u8; 4];
    assert_eq!(c1.read(&mut tiny), Err(Error::ErrShortBuffer));
    let mut full = vec![0u8; c1.len()];
    assert_eq!(c1.read(&mut full).unwrap(), b1.len());
    assert_eq!(full, b1.as_ref());

    // Msg 2: read via Chunks::next with oversized max_length
    let mut c2 = net
        .b
        .assoc_mut()
        .stream(0)
        .unwrap()
        .read()
        .unwrap()
        .unwrap();
    let got2 = c2.next(65536).unwrap();
    assert_eq!(got2.bytes, b2);
    assert!(c2.next(65536).is_none());

    // Msg 3: read via Chunks::next in small 5-byte slices
    let mut c3 = net
        .b
        .assoc_mut()
        .stream(0)
        .unwrap()
        .read()
        .unwrap()
        .unwrap();
    let mut reassembled3 = Vec::new();
    while let Some(part) = c3.next(5) {
        assert!(part.bytes.len() <= 5);
        reassembled3.extend_from_slice(&part.bytes);
    }
    assert_eq!(reassembled3, b"via-write-chunks");

    // Msg 4: fragmented 3000-byte message read via Chunks::next(777)
    let mut c4 = net
        .b
        .assoc_mut()
        .stream(0)
        .unwrap()
        .read()
        .unwrap()
        .unwrap();
    assert_eq!(c4.len(), 3000);
    let mut reassembled4 = Vec::new();
    while let Some(part) = c4.next(777) {
        assert!(part.bytes.len() <= 777);
        reassembled4.extend_from_slice(&part.bytes);
    }
    assert_eq!(reassembled4, big);
    assert!(
        net.b
            .assoc_mut()
            .stream(0)
            .unwrap()
            .read()
            .unwrap()
            .is_none()
    );
}

#[test]
fn buffered_amount_low_and_high_thresholds_fire_on_edge_crossings_only() {
    let mut net = SimNet::established();
    {
        let mut s = net
            .a
            .assoc_mut()
            .open_stream(0, PayloadProtocolIdentifier::Binary)
            .unwrap();
        s.set_buffered_amount_low_threshold(500).unwrap();
        s.set_buffered_amount_high_threshold(1000).unwrap();
        assert_eq!(s.buffered_amount_low_threshold().unwrap(), 500);
        assert_eq!(s.buffered_amount_high_threshold().unwrap(), 1000);

        // Write 600B: below high threshold -> no BufferedAmountHigh yet
        s.write(&vec![1u8; 600]).unwrap();
        assert_eq!(s.buffered_amount().unwrap(), 600);
    }
    net.a.drain_events();
    assert!(
        !net.a
            .has_stream_event(|e| matches!(e, StreamEvent::BufferedAmountHigh { id: 0 }))
    );

    // Write another 600B (total 1200 >= 1000): crosses high threshold ONCE
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(&vec![2u8; 600])
        .unwrap();
    net.a.drain_events();
    let high_count = net
        .a
        .take_events()
        .into_iter()
        .filter(|e| matches!(e, Event::Stream(StreamEvent::BufferedAmountHigh { id: 0 })))
        .count();
    assert_eq!(high_count, 1);

    // Writing another 600B while already above high threshold MUST NOT fire again
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(&vec![3u8; 600])
        .unwrap();
    net.a.drain_events();
    assert!(
        !net.a
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Stream(StreamEvent::BufferedAmountHigh { id: 0 })))
    );

    // Deliver all data & SACKs -> buffered_amount drops to 0, crossing <= 500 ONCE
    net.drive_until_idle(32);
    assert_eq!(
        net.a
            .assoc_mut()
            .stream(0)
            .unwrap()
            .buffered_amount()
            .unwrap(),
        0
    );
    let low_count = net
        .a
        .events
        .iter()
        .filter(|e| matches!(e, Event::Stream(StreamEvent::BufferedAmountLow { id: 0 })))
        .count();
    assert_eq!(
        low_count, 1,
        "BufferedAmountLow must fire exactly once on crossing"
    );
}

#[test]
fn data_channel_stats_accuracy_and_final_snapshot_on_association_close() {
    let mut net = SimNet::established();
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Send DCEP (excluded), Binary (100B), String ("héllo" = 6 UTF-8 B),
    // BinaryEmpty (dummy 1B -> 1 msg, 0 B), StringEmpty (dummy 1B -> 1 msg, 0 B), Unknown (excluded)
    let mut s = net.a.assoc_mut().stream(0).unwrap();
    s.write_with_ppi(b"dcep", PayloadProtocolIdentifier::Dcep)
        .unwrap();
    s.write_with_ppi(&[0xAA; 100], PayloadProtocolIdentifier::Binary)
        .unwrap();
    s.write_with_ppi("héllo".as_bytes(), PayloadProtocolIdentifier::String)
        .unwrap();
    s.write_with_ppi(&[0], PayloadProtocolIdentifier::BinaryEmpty)
        .unwrap();
    s.write_with_ppi(&[0], PayloadProtocolIdentifier::StringEmpty)
        .unwrap();
    s.write_with_ppi(b"unk", PayloadProtocolIdentifier::Unknown)
        .unwrap();

    let tx_stats = s.stats().unwrap();
    assert_eq!(tx_stats.messages_sent, 4);
    assert_eq!(tx_stats.bytes_sent, 106);

    net.drive_until_idle(32);
    let msgs = net.b.read_all_messages(0);
    assert_eq!(msgs.len(), 6);
    let rx_stats = net.b.assoc_mut().stream(0).unwrap().stats().unwrap();
    assert_eq!(rx_stats.messages_received, 4);
    assert_eq!(rx_stats.bytes_received, 106);

    // Closing association emits DataChannelStatsFinal exactly once with matching counters
    net.a.take_events();
    net.a.assoc_mut().close().unwrap();
    net.a.drain_events();
    let finals: Vec<_> = net
        .a
        .events
        .iter()
        .filter_map(|e| match e {
            Event::DataChannelStatsFinal(st) => Some(*st),
            _ => None,
        })
        .collect();
    assert_eq!(finals.len(), 1);
    assert_eq!(finals[0], tx_stats);
}

#[test]
fn receive_window_credit_returns_to_full_buffer_after_mixed_reads() {
    // Regression guard against RX receive-buffer credit leaks across in-order single chunks,
    // out-of-order chunks, fragmented messages, and unordered messages.
    const RX_BUF: u32 = 32_768;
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
    net.a
        .assoc_mut()
        .open_stream(1, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .set_reliability_params(true, ReliabilityType::Reliable, 0)
        .unwrap();

    // Mix: in-order small, large fragmented (3600B), unordered small, unordered fragmented (3600B).
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(&[1u8; 500])
        .unwrap();
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(&[2u8; 3600])
        .unwrap();
    net.a
        .assoc_mut()
        .stream(1)
        .unwrap()
        .write(&[3u8; 400])
        .unwrap();
    net.a
        .assoc_mut()
        .stream(1)
        .unwrap()
        .write(&[4u8; 3600])
        .unwrap();

    // Deliver reversed so out-of-order reassembly is also exercised, then read all messages.
    net.gather();
    let mut pkts: Vec<_> = net.a_to_b.drain(..).collect();
    pkts.reverse();
    for p in pkts {
        net.b.receive(net.now, net.a.addr, p);
    }
    net.drive_until_idle(32);

    assert_eq!(net.b.read_all_messages(0).len(), 2);
    assert_eq!(net.b.read_all_messages(1).len(), 2);

    // Send 2 tiny messages (triggers immediate SACK on 2nd) and read them; then send 2 more
    // so B's SACK reflects the post-read a_rwnd, verifying exact full RX_BUF restoration.
    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"probe-a")
        .unwrap();
    let pa = net.a.poll_transmits(net.now);
    assert_eq!(pa.len(), 1);
    net.b.receive(net.now, net.a.addr, pa[0].clone());
    assert_eq!(net.b.read_all_messages(0).len(), 1);

    net.a
        .assoc_mut()
        .stream(0)
        .unwrap()
        .write(b"probe-b")
        .unwrap();
    let pb = net.a.poll_transmits(net.now);
    assert_eq!(pb.len(), 1);
    net.b.receive(net.now, net.a.addr, pb[0].clone());
    let sacks = net.b.poll_transmits(net.now);
    let sack = sacks
        .iter()
        .flat_map(|p| parse_wire_chunks(p))
        .find(|c| c.typ == CT_SACK)
        .map(|c| parse_sack_value(&c.value))
        .expect("expected immediate SACK on 2nd probe");
    // Only the unread 7-byte "probe-b" may occupy the receive buffer!
    assert_eq!(
        sack.a_rwnd,
        RX_BUF - 7,
        "receive window leaked credit: expected {}, got {}",
        RX_BUF - 7,
        sack.a_rwnd
    );
    assert_eq!(net.b.read_all_messages(0).len(), 1);
    // Drain one more delayed-ACK SACK after reading probe-b -> exact RX_BUF!
    net.a.assoc_mut().stream(0).unwrap().write(b"z").unwrap();
    let pz = net.a.poll_transmits(net.now);
    net.b.receive(net.now, net.a.addr, pz[0].clone());
    assert_eq!(net.b.read_all_messages(0).len(), 1);
    net.advance_by(std::time::Duration::from_millis(210));
    let final_sacks = net.b.poll_transmits(net.now);
    let final_sack = final_sacks
        .iter()
        .flat_map(|p| parse_wire_chunks(p))
        .find(|c| c.typ == CT_SACK)
        .map(|c| parse_sack_value(&c.value))
        .expect("expected final SACK after reading all messages");
    assert_eq!(
        final_sack.a_rwnd, RX_BUF,
        "a_rwnd must return to exact full RX_BUF after all reads"
    );
}
