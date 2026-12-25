mod common;

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use sctp_proto::EndpointConfig;
use sctp_proto::PayloadProtocolIdentifier;
use sctp_proto::ReliabilityType;
use sctp_proto::StreamEvent;
use sctp_proto::TransportConfig;

fn make_payload(tag: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len.max(4)];
    out[0..4].copy_from_slice(&tag.to_be_bytes());
    for (i, b) in out.iter_mut().enumerate().skip(4) {
        *b = ((tag as usize).wrapping_mul(31).wrapping_add(i * 17) & 0xff) as u8;
    }
    out
}

#[test]
fn chaos_full_duplex_multistream_loss_reordering_and_duplication() {
    // Full-duplex bidirectional A <-> B over 8 streams (even = ordered, odd = unordered),
    // message sizes 4B..6KiB, under 10% loss + 20% reordering + 10% duplication.
    let mut rng = seed_test_rng(0xDEAD_BEEF_1234_5678);
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(50)
            .with_rto_min_ms(50)
            .with_rto_max_ms(250),
        TransportConfig::default()
            .with_rto_initial_ms(50)
            .with_rto_min_ms(50)
            .with_rto_max_ms(250),
    );

    const NUM_STREAMS: u16 = 8;
    const MSGS_PER_STREAM: u32 = 24;

    for sid in 0..NUM_STREAMS {
        let unordered = sid % 2 == 1;
        for assoc in [net.a.assoc_mut(), net.b.assoc_mut()] {
            assoc
                .open_stream(sid, PayloadProtocolIdentifier::Binary)
                .unwrap()
                .set_reliability_params(unordered, ReliabilityType::Reliable, 0)
                .unwrap();
        }
    }

    let mut expected_a_to_b: Vec<Vec<Vec<u8>>> = vec![Vec::new(); NUM_STREAMS as usize];
    let mut expected_b_to_a: Vec<Vec<Vec<u8>>> = vec![Vec::new(); NUM_STREAMS as usize];
    let mut got_at_b: Vec<Vec<Vec<u8>>> = vec![Vec::new(); NUM_STREAMS as usize];
    let mut got_at_a: Vec<Vec<Vec<u8>>> = vec![Vec::new(); NUM_STREAMS as usize];

    let mut delayed_ab: VecDeque<Bytes> = VecDeque::new();
    let mut delayed_ba: VecDeque<Bytes> = VecDeque::new();

    for round in 0..MSGS_PER_STREAM {
        for sid in 0..NUM_STREAMS {
            let sz_a = match (round + u32::from(sid)) % 5 {
                0 => 4,
                1 => 37,
                2 => 500,
                3 => 1500,
                _ => 4200,
            };
            let p_a = make_payload((u32::from(sid) << 16) | round, sz_a);
            net.a.assoc_mut().stream(sid).unwrap().write(&p_a).unwrap();
            expected_a_to_b[sid as usize].push(p_a);

            let sz_b = match (round + u32::from(sid) * 3) % 4 {
                0 => 8,
                1 => 256,
                2 => 1201,
                _ => 3300,
            };
            let p_b = make_payload(0x8000_0000 | (u32::from(sid) << 16) | round, sz_b);
            net.b.assoc_mut().stream(sid).unwrap().write(&p_b).unwrap();
            expected_b_to_a[sid as usize].push(p_b);
        }

        // Simulate several chaotic ticks per write round
        for _ in 0..4 {
            net.gather();
            for pkt in net.a_to_b.drain(..) {
                if rng.chance(10) {
                    continue; // 10% drop
                }
                if rng.chance(10) {
                    delayed_ab.push_back(pkt.clone()); // 10% dup
                }
                if rng.chance(20) {
                    delayed_ab.push_back(pkt); // 20% reorder delay
                } else {
                    net.b.receive(net.now, net.a.addr, pkt);
                }
            }
            if !delayed_ab.is_empty() && rng.chance(60) {
                let idx = rng.next_usize(delayed_ab.len());
                let pkt = delayed_ab.remove(idx).unwrap();
                net.b.receive(net.now, net.a.addr, pkt);
            }

            for pkt in net.b_to_a.drain(..) {
                if rng.chance(10) {
                    continue;
                }
                if rng.chance(10) {
                    delayed_ba.push_back(pkt.clone());
                }
                if rng.chance(20) {
                    delayed_ba.push_back(pkt);
                } else {
                    net.a.receive(net.now, net.b.addr, pkt);
                }
            }
            if !delayed_ba.is_empty() && rng.chance(60) {
                let idx = rng.next_usize(delayed_ba.len());
                let pkt = delayed_ba.remove(idx).unwrap();
                net.a.receive(net.now, net.b.addr, pkt);
            }

            for sid in 0..NUM_STREAMS {
                got_at_b[sid as usize]
                    .extend(net.b.read_all_messages(sid).into_iter().map(|(d, _)| d));
                got_at_a[sid as usize]
                    .extend(net.a.read_all_messages(sid).into_iter().map(|(d, _)| d));
            }
            net.advance_by(Duration::from_millis(15));
        }
    }

    // Flush delayed queues and run lossless recovery to completion
    while let Some(p) = delayed_ab.pop_front() {
        net.b.receive(net.now, net.a.addr, p);
    }
    while let Some(p) = delayed_ba.pop_front() {
        net.a.receive(net.now, net.b.addr, p);
    }
    for _ in 0..512 {
        if net.step() == 0 && net.advance_to_next_timeout().is_none() {
            break;
        }
        for sid in 0..NUM_STREAMS {
            got_at_b[sid as usize].extend(net.b.read_all_messages(sid).into_iter().map(|(d, _)| d));
            got_at_a[sid as usize].extend(net.a.read_all_messages(sid).into_iter().map(|(d, _)| d));
        }
    }

    // Verify 100% exact delivery in both directions across all 8 streams!
    for sid in 0..NUM_STREAMS as usize {
        let unordered = sid % 2 == 1;
        assert_eq!(
            got_at_b[sid].len(),
            MSGS_PER_STREAM as usize,
            "A->B stream {sid}"
        );
        assert_eq!(
            got_at_a[sid].len(),
            MSGS_PER_STREAM as usize,
            "B->A stream {sid}"
        );
        if unordered {
            let mut ga = got_at_b[sid].clone();
            let mut ea = expected_a_to_b[sid].clone();
            ga.sort();
            ea.sort();
            assert_eq!(ga, ea, "A->B unordered stream {sid} payload mismatch");

            let mut gb = got_at_a[sid].clone();
            let mut eb = expected_b_to_a[sid].clone();
            gb.sort();
            eb.sort();
            assert_eq!(gb, eb, "B->A unordered stream {sid} payload mismatch");
        } else {
            assert_eq!(
                got_at_b[sid], expected_a_to_b[sid],
                "A->B ordered stream {sid}"
            );
            assert_eq!(
                got_at_a[sid], expected_b_to_a[sid],
                "B->A ordered stream {sid}"
            );
        }
        assert_eq!(
            net.a
                .assoc_mut()
                .stream(sid as u16)
                .unwrap()
                .buffered_amount()
                .unwrap(),
            0
        );
        assert_eq!(
            net.b
                .assoc_mut()
                .stream(sid as u16)
                .unwrap()
                .buffered_amount()
                .unwrap(),
            0
        );
    }
}

#[test]
fn chaos_burst_drops_over_large_32k_fragmented_messages() {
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
        .unwrap();

    let mut expected = Vec::new();
    for i in 0..6u32 {
        let msg = make_payload(i, 32 * 1024);
        net.a.assoc_mut().stream(0).unwrap().write(&msg).unwrap();
        expected.push(msg);
    }

    // Gilbert-Elliott burst dropper: drops runs of 4 consecutive packets periodically
    let mut rng = Rng::new(0x1337_B005_7777);
    let mut burst_drop_left = 0usize;
    let mut received = Vec::new();
    let mut total_dropped = 0usize;

    for tick in 0..600 {
        net.gather();
        let allow_loss = tick < 250;
        while let Some(pkt) = net.a_to_b.pop_front() {
            if allow_loss {
                if burst_drop_left > 0 {
                    burst_drop_left -= 1;
                    total_dropped += 1;
                    continue;
                }
                if rng.chance(6) {
                    burst_drop_left = 3; // 4-packet consecutive drop burst
                    total_dropped += 1;
                    continue;
                }
            }
            net.b.receive(net.now, net.a.addr, pkt);
        }
        while let Some(pkt) = net.b_to_a.pop_front() {
            if allow_loss && rng.chance(5) {
                continue;
            }
            net.a.receive(net.now, net.b.addr, pkt);
        }
        received.extend(net.b.read_all_messages(0).into_iter().map(|(d, _)| d));
        if received.len() == expected.len()
            && net
                .a
                .assoc_mut()
                .stream(0)
                .unwrap()
                .buffered_amount()
                .unwrap()
                == 0
        {
            break;
        }
        if net.a_to_b.is_empty() && net.b_to_a.is_empty() && net.advance_to_next_timeout().is_none()
        {
            net.advance_by(Duration::from_millis(10));
        }
    }

    assert!(
        total_dropped > 10,
        "expected substantial burst drops, got {total_dropped}"
    );
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);
}

#[test]
fn chaos_tight_receive_window_under_loss_and_slow_reader_never_deadlocks() {
    let mut net = SimNet::handshake_with_configs(
        EndpointConfig::new(),
        EndpointConfig::new(),
        TransportConfig::default()
            .with_rto_initial_ms(50)
            .with_rto_min_ms(50)
            .with_rto_max_ms(200),
        TransportConfig::default()
            .with_max_receive_buffer_size(8 * 1024)
            .with_rto_initial_ms(50)
            .with_rto_min_ms(50),
    );
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();

    // Send 40 x 1000B = 40 KiB into an 8 KiB receive window with 10% loss + slow periodic reads
    let mut expected = Vec::new();
    for i in 0..40u32 {
        let msg = make_payload(i, 1000);
        net.a.assoc_mut().stream(0).unwrap().write(&msg).unwrap();
        expected.push(msg);
    }

    let mut rng = Rng::new(0x510B_FACE_0001);
    let mut received = Vec::new();
    for tick in 0..800 {
        net.gather();
        let allow_loss = tick < 300;
        while let Some(pkt) = net.a_to_b.pop_front() {
            if allow_loss && rng.chance(10) {
                continue;
            }
            net.b.receive(net.now, net.a.addr, pkt);
        }
        while let Some(pkt) = net.b_to_a.pop_front() {
            net.a.receive(net.now, net.b.addr, pkt);
        }
        // Slow reader: only read 1 message every 4 ticks until tick 300, then drain freely
        if tick >= 300 || tick % 4 == 0 {
            if let Ok(mut s) = net.b.assoc_mut().stream(0) {
                if let Ok(Some(ch)) = s.read_sctp() {
                    let mut buf = vec![0u8; ch.len()];
                    ch.read(&mut buf).unwrap();
                    received.push(buf);
                }
            }
        }
        if received.len() == expected.len()
            && net
                .a
                .assoc_mut()
                .stream(0)
                .unwrap()
                .buffered_amount()
                .unwrap()
                == 0
        {
            break;
        }
        if net.a_to_b.is_empty() && net.b_to_a.is_empty() && net.advance_to_next_timeout().is_none()
        {
            net.advance_by(Duration::from_millis(10));
        }
    }

    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);
    assert!(!net.a.assoc().is_closed() && !net.b.assoc().is_closed());
}

#[test]
fn chaos_stream_lifecycle_resets_and_mixed_reliability_under_loss() {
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

    // Stream 0 stays open and reliable for the entire test; stream 10 cycles through 4
    // open/close/reuse generations.
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap();
    let mut expected_s0 = Vec::new();
    let mut got_s0 = Vec::new();
    let mut rng = Rng::new(0x7E57_9999);

    for generation in 0..4u32 {
        let is_reliable = generation % 2 == 0;
        net.a
            .assoc_mut()
            .open_stream(10, PayloadProtocolIdentifier::Binary)
            .unwrap()
            .set_reliability_params(
                !is_reliable,
                if is_reliable {
                    ReliabilityType::Reliable
                } else {
                    ReliabilityType::Rexmit
                },
                1,
            )
            .unwrap();

        let mut expected_s10 = Vec::new();
        let mut got_s10 = Vec::new();
        for k in 0..6u32 {
            let m0 = make_payload(generation * 100 + k, 200);
            net.a.assoc_mut().stream(0).unwrap().write(&m0).unwrap();
            expected_s0.push(m0);

            let m10 = make_payload(0x5000 + generation * 100 + k, 150);
            net.a.assoc_mut().stream(10).unwrap().write(&m10).unwrap();
            expected_s10.push(m10);
        }

        // Pump under 12% loss
        for _ in 0..10 {
            net.gather();
            for p in net.a_to_b.drain(..) {
                if !rng.chance(12) {
                    net.b.receive(net.now, net.a.addr, p);
                }
            }
            for p in net.b_to_a.drain(..) {
                if !rng.chance(10) {
                    net.a.receive(net.now, net.b.addr, p);
                }
            }
            got_s0.extend(net.b.read_all_messages(0).into_iter().map(|(d, _)| d));
            got_s10.extend(net.b.read_all_messages(10).into_iter().map(|(d, _)| d));
            net.advance_by(Duration::from_millis(20));
        }

        // Close stream 10 and wait for ResetComplete on both sides before reusing ID 10
        net.a.take_events();
        net.b.take_events();
        net.a.assoc_mut().stream(10).unwrap().close().unwrap();

        let mut a_done = false;
        let mut b_done = false;
        for _ in 0..200 {
            if net.step() == 0 {
                let _ = net.advance_to_next_timeout();
            }
            got_s0.extend(net.b.read_all_messages(0).into_iter().map(|(d, _)| d));
            got_s10.extend(net.b.read_all_messages(10).into_iter().map(|(d, _)| d));
            a_done |= net
                .a
                .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 10 }));
            b_done |= net
                .b
                .has_stream_event(|e| matches!(e, StreamEvent::ResetComplete { id: 10 }));
            if a_done && b_done {
                break;
            }
        }
        assert!(
            a_done && b_done,
            "generation {generation} stream 10 reset failed"
        );
        if is_reliable {
            assert_eq!(
                got_s10, expected_s10,
                "reliable generation {generation} on stream 10 must deliver all 6 messages in order"
            );
        } else {
            for msg in &got_s10 {
                let tag = u32::from_be_bytes([msg[0], msg[1], msg[2], msg[3]]);
                let gen_lo = 0x5000 + generation * 100;
                assert!(
                    (gen_lo..gen_lo + 6).contains(&tag),
                    "stream 10 leaked cross-generation tag {tag:#x} in gen {generation}"
                );
            }
        }
    }

    // Drain remaining stream 0 messages
    for _ in 0..100 {
        if net.step() == 0 && net.advance_to_next_timeout().is_none() {
            break;
        }
        got_s0.extend(net.b.read_all_messages(0).into_iter().map(|(d, _)| d));
    }
    assert_eq!(
        got_s0, expected_s0,
        "reliable stream 0 must be 100% intact across resets"
    );
}

fn spawn_fuzz_receiver() -> (SimNet, u16, u16, u32, u32, Vec<u8>) {
    let mut net = SimNet::established_snap(TransportConfig::default(), TransportConfig::default());
    net.a
        .assoc_mut()
        .open_stream(0, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .write(b"corpus-data-payload-0123456789")
        .unwrap();
    let sample_data = net.a.poll_transmits(net.now).pop().unwrap();
    let (sp, dp, b_vtag, _) = parse_common_header(&sample_data);
    let base_tsn = data_tsn(&parse_wire_chunks(&sample_data)[0].value);
    net.b.receive(net.now, net.a.addr, sample_data.clone());
    net.drive_until_idle(16);
    let _ = net.b.read_all_messages(0);
    (net, sp, dp, b_vtag, base_tsn, sample_data.to_vec())
}

fn build_fuzz_corpus(
    sp: u16,
    dp: u16,
    b_vtag: u32,
    base_tsn: u32,
    sample_data: &[u8],
) -> Vec<Vec<u8>> {
    vec![
        sample_data.to_vec(),
        build_sctp_packet(
            sp,
            dp,
            b_vtag,
            &[&build_sack_chunk(
                base_tsn,
                65536,
                &[(2, 3), (5, 7)],
                &[base_tsn],
            )],
        )
        .to_vec(),
        build_sctp_packet(sp, dp, b_vtag, &[&build_heartbeat_chunk(b"hb-fuzz")]).to_vec(),
        build_sctp_packet(
            sp,
            dp,
            b_vtag,
            &[&build_forward_tsn_chunk(
                base_tsn.wrapping_add(4),
                &[(0, 5), (1, 2)],
            )],
        )
        .to_vec(),
        // Unknown chunk types covering all 4 RFC 9260 §3.2 top-2-bit action classes
        build_sctp_packet(sp, dp, b_vtag, &[&build_chunk(0x0F, 0, b"unknown0")]).to_vec(),
        build_sctp_packet(sp, dp, b_vtag, &[&build_chunk(0x4F, 0, b"unknown1")]).to_vec(),
        build_sctp_packet(sp, dp, b_vtag, &[&build_chunk(0x8F, 0, b"unknown2")]).to_vec(),
        build_sctp_packet(sp, dp, b_vtag, &[&build_chunk(0xCF, 0, b"unknown3")]).to_vec(),
        // Inverted gap ACK block in SACK (end < start)
        build_sctp_packet(
            sp,
            dp,
            b_vtag,
            &[&build_sack_chunk(base_tsn, 65536, &[(5, 2)], &[])],
        )
        .to_vec(),
        // SACK declaring more gap blocks than present in buffer
        build_sctp_packet(
            sp,
            dp,
            b_vtag,
            &[&build_chunk(
                CT_SACK,
                0,
                &[0, 0, 0, 1, 0, 1, 0, 0, 0, 50, 0, 0],
            )],
        )
        .to_vec(),
        // Truncated DATA header
        build_sctp_packet(
            sp,
            dp,
            b_vtag,
            &[&build_chunk(CT_DATA, 0x03, &[0, 0, 0, 1])],
        )
        .to_vec(),
        build_sctp_packet(
            sp,
            dp,
            b_vtag,
            &[&build_chunk(CT_RECONFIG, 0, &[0, 13, 0, 4])],
        )
        .to_vec(),
    ]
}

#[test]
fn wire_fuzz_1200_mutated_packets_with_valid_crc_never_panic() {
    // Capture a live corpus across chunk types, then apply 1,200 deterministic mutations
    // covering ALL 12 x 6 = 72 (corpus, mutation) pairs with valid CRC32C checksums,
    // re-establishing B whenever a terminal mutation closes it so every packet hits live state.
    let mut rng = seed_test_rng(0xF022_5C7F_CAFE);
    let (mut net, mut sp, mut dp, mut b_vtag, mut base_tsn, mut sample_data) =
        spawn_fuzz_receiver();
    let mut corpus = build_fuzz_corpus(sp, dp, b_vtag, base_tsn, &sample_data);
    let mut pairs_covered = [[false; 6]; 12];
    let mut reopens = 0usize;

    for iter in 0..1200usize {
        if net.b.assoc().is_closed() {
            (net, sp, dp, b_vtag, base_tsn, sample_data) = spawn_fuzz_receiver();
            corpus = build_fuzz_corpus(sp, dp, b_vtag, base_tsn, &sample_data);
            reopens += 1;
        }
        let corpus_idx = iter % corpus.len();
        let kind = (iter / corpus.len()) % 6;
        pairs_covered[corpus_idx][kind] = true;
        let mut raw = corpus[corpus_idx].clone();

        match kind {
            0 => {
                // Truncate to random length
                let new_len = rng.next_usize(raw.len().max(1));
                raw.truncate(new_len);
            }
            1 => {
                // Flip 1–3 random bytes in chunk body (past common header)
                if raw.len() > 12 {
                    for _ in 0..=rng.next_usize(3) {
                        let idx = 12 + rng.next_usize(raw.len() - 12);
                        raw[idx] ^= (rng.next_u64() & 0xff) as u8;
                    }
                }
            }
            2 => {
                // Corrupt chunk length field (bytes 14..16)
                if raw.len() >= 16 {
                    let bad_len = [0u16, 1, 3, 4, 15, 16, 1000, u16::MAX][rng.next_usize(8)];
                    raw[14..16].copy_from_slice(&bad_len.to_be_bytes());
                }
            }
            3 => {
                // Append random trailing bytes / non-zero padding
                let extra = 1 + rng.next_usize(16);
                for _ in 0..extra {
                    raw.push((rng.next_u64() & 0xff) as u8);
                }
            }
            4 => {
                // Mutate chunk type byte (byte 12)
                if raw.len() > 12 {
                    raw[12] = (rng.next_u64() & 0xff) as u8;
                }
            }
            _ => {
                // Pure random payload with valid header + vtag
                let len = 12 + rng.next_usize(96);
                raw.resize(len, 0);
                raw[0..2].copy_from_slice(&sp.to_be_bytes());
                raw[2..4].copy_from_slice(&dp.to_be_bytes());
                raw[4..8].copy_from_slice(&b_vtag.to_be_bytes());
                for b in &mut raw[12..] {
                    *b = (rng.next_u64() & 0xff) as u8;
                }
            }
        }

        // Recompute valid CRC32C on 90% of mutations so we reach deep parser & state logic
        if raw.len() >= 12 && iter % 10 != 0 {
            patch_checksum(&mut raw);
        }

        // Feed into active established receiver; MUST NEVER PANIC.
        net.b.receive(net.now, net.a.addr, Bytes::from(raw));
        let _ = net.b.poll_transmits(net.now);
    }

    let covered: usize = pairs_covered.iter().flatten().filter(|&&seen| seen).count();
    assert_eq!(covered, 72, "all 12 x 6 corpus/mutation pairs must execute");
    assert!(
        reopens > 0,
        "expected terminal mutations to close & re-establish receiver"
    );
}
