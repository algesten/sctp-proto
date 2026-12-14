use crate::error::{Error, Result};

use alloc::vec::Vec;
use bytes::{Bytes, BytesMut};

///////////////////////////////////////////////////////////////////
//payload_queue_test
///////////////////////////////////////////////////////////////////
use super::payload_queue::*;
use crate::chunk::chunk_payload_data::{ChunkPayloadData, PayloadProtocolIdentifier};
use crate::chunk::chunk_selective_ack::GapAckBlock;

fn make_payload(tsn: u32, n_bytes: usize) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        user_data: {
            let mut b = BytesMut::new();
            b.resize(n_bytes, 0);
            b.freeze()
        },
        ..Default::default()
    }
}

#[test]
fn test_payload_queue_push_no_check() -> Result<()> {
    let mut pq = PayloadQueue::new();

    pq.push_no_check(make_payload(0, 10));
    assert_eq!(10, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(1, pq.len(), "item count mismatch");
    pq.push_no_check(make_payload(1, 11));
    assert_eq!(21, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(2, pq.len(), "item count mismatch");
    pq.push_no_check(make_payload(2, 12));
    assert_eq!(33, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(3, pq.len(), "item count mismatch");

    for i in 0..3 {
        assert!(!pq.sorted.is_empty(), "should not be empty");
        let c = pq.pop(i);
        assert!(c.is_some(), "pop should succeed");
        if let Some(c) = c {
            assert_eq!(i, c.tsn, "TSN should match");
        }
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(0, pq.len(), "item count mismatch");

    assert!(pq.sorted.is_empty(), "should be empty");
    pq.push_no_check(make_payload(3, 13));
    assert_eq!(13, pq.get_num_bytes(), "total bytes mismatch");
    pq.push_no_check(make_payload(4, 14));
    assert_eq!(27, pq.get_num_bytes(), "total bytes mismatch");

    for i in 3..5 {
        assert!(!pq.sorted.is_empty(), "should not be empty");
        let c = pq.pop(i);
        assert!(c.is_some(), "pop should succeed");
        if let Some(c) = c {
            assert_eq!(i, c.tsn, "TSN should match");
        }
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(0, pq.len(), "item count mismatch");

    Ok(())
}

#[test]
fn test_payload_queue_get_gap_ack_block() -> Result<()> {
    let mut pq = PayloadQueue::new();

    pq.push(make_payload(1, 0), 0);
    pq.push(make_payload(2, 0), 0);
    pq.push(make_payload(3, 0), 0);
    pq.push(make_payload(4, 0), 0);
    pq.push(make_payload(5, 0), 0);
    pq.push(make_payload(6, 0), 0);

    let gab1 = [GapAckBlock { start: 1, end: 6 }];
    let gab2 = pq.get_gap_ack_blocks(0);
    assert!(!gab2.is_empty());
    assert_eq!(gab2.len(), 1);

    assert_eq!(gab1[0].start, gab2[0].start);
    assert_eq!(gab1[0].end, gab2[0].end);

    pq.push(make_payload(8, 0), 0);
    pq.push(make_payload(9, 0), 0);

    let gab1 = [
        GapAckBlock { start: 1, end: 6 },
        GapAckBlock { start: 8, end: 9 },
    ];
    let gab2 = pq.get_gap_ack_blocks(0);
    assert!(!gab2.is_empty());
    assert_eq!(gab2.len(), 2);

    assert_eq!(gab1[0].start, gab2[0].start);
    assert_eq!(gab1[0].end, gab2[0].end);
    assert_eq!(gab1[1].start, gab2[1].start);
    assert_eq!(gab1[1].end, gab2[1].end);

    Ok(())
}

#[test]
fn test_payload_queue_gap_ack_blocks_wraparound() {
    for cumulative_tsn in [0, u32::MAX - 2, u32::MAX] {
        let mut pq = PayloadQueue::new();
        for offset in [6, 4, 2, 3] {
            assert!(pq.push(
                make_payload(cumulative_tsn.wrapping_add(offset), 1),
                cumulative_tsn
            ));
        }

        let gaps: Vec<_> = pq
            .get_gap_ack_blocks(cumulative_tsn)
            .iter()
            .map(|gap| (gap.start, gap.end))
            .collect();
        assert_eq!(gaps, [(2, 4), (6, 6)], "cumulative TSN {cumulative_tsn}");
    }
}

#[test]
fn test_payload_queue_gap_ack_blocks_at_u16_limit() {
    for cumulative_tsn in [0, u32::MAX - 1] {
        let mut pq = PayloadQueue::new();
        for offset in [2, 65_534, 65_535, 65_536, 65_537] {
            assert!(pq.push(
                make_payload(cumulative_tsn.wrapping_add(offset), 1),
                cumulative_tsn
            ));
        }

        let gaps: Vec<_> = pq
            .get_gap_ack_blocks(cumulative_tsn)
            .iter()
            .map(|gap| (gap.start, gap.end))
            .collect();
        assert_eq!(
            gaps,
            [(2, 2), (65_534, 65_535)],
            "cumulative TSN {cumulative_tsn}"
        );
        assert_eq!(pq.len(), 5);
        assert_eq!(pq.get_num_bytes(), 5);
    }
}

#[test]
fn test_payload_queue_gap_ack_blocks_retain_unrepresentable_offsets() {
    for cumulative_tsn in [0, u32::MAX - 1] {
        for offset in [65_536, 65_537, (1 << 31) - 1] {
            let mut pq = PayloadQueue::new();
            let tsn = cumulative_tsn.wrapping_add(offset);
            assert!(pq.push(make_payload(tsn, 1), cumulative_tsn));
            assert!(pq.get_gap_ack_blocks(cumulative_tsn).is_empty());
            assert_eq!(pq.len(), 1);
            assert_eq!(pq.get_num_bytes(), 1);
            assert!(pq.get(tsn).is_some());

            let advanced_tsn = cumulative_tsn.wrapping_add(offset - 2);
            let gaps: Vec<_> = pq
                .get_gap_ack_blocks(advanced_tsn)
                .iter()
                .map(|gap| (gap.start, gap.end))
                .collect();
            assert_eq!(gaps, [(2, 2)]);
        }
    }
}

#[test]
fn test_payload_queue_get_last_tsn_received() -> Result<()> {
    let mut pq = PayloadQueue::new();

    // empty queie should return false
    let ok = pq.get_last_tsn_received();
    assert!(ok.is_none(), "should be none");

    let ok = pq.push(make_payload(20, 0), 0);
    assert!(ok, "should be true");
    let tsn = pq.get_last_tsn_received();
    assert!(tsn.is_some(), "should be false");
    assert_eq!(Some(&20), tsn, "should match");

    // append should work
    let ok = pq.push(make_payload(21, 0), 0);
    assert!(ok, "should be true");
    let tsn = pq.get_last_tsn_received();
    assert!(tsn.is_some(), "should be false");
    assert_eq!(Some(&21), tsn, "should match");

    // check if sorting applied
    let ok = pq.push(make_payload(19, 0), 0);
    assert!(ok, "should be true");
    let tsn = pq.get_last_tsn_received();
    assert!(tsn.is_some(), "should be false");
    assert_eq!(Some(&21), tsn, "should match");

    Ok(())
}

#[test]
fn test_payload_queue_mark_all_to_retransmit() -> Result<()> {
    let mut pq = PayloadQueue::new();

    for i in 0..3 {
        pq.push(make_payload(i + 1, 10), 0);
    }
    pq.mark_as_acked(2);
    pq.mark_all_to_retransmit();

    let c = pq.get(1);
    assert!(c.is_some(), "should be true");
    assert!(c.unwrap().retransmit, "should be marked as retransmit");
    let c = pq.get(2);
    assert!(c.is_some(), "should be true");
    assert!(!c.unwrap().retransmit, "should NOT be marked as retransmit");
    let c = pq.get(3);
    assert!(c.is_some(), "should be true");
    assert!(c.unwrap().retransmit, "should be marked as retransmit");

    Ok(())
}

#[test]
fn test_payload_queue_reset_retransmit_flag_on_ack() -> Result<()> {
    let mut pq = PayloadQueue::new();

    for i in 0..4 {
        pq.push(make_payload(i + 1, 10), 0);
    }

    pq.mark_all_to_retransmit();
    pq.mark_as_acked(2); // should cancel retransmission for TSN 2
    pq.mark_as_acked(4); // should cancel retransmission for TSN 4

    let c = pq.get(1);
    assert!(c.is_some(), "should be true");
    assert!(c.unwrap().retransmit, "should be marked as retransmit");
    let c = pq.get(2);
    assert!(c.is_some(), "should be true");
    assert!(!c.unwrap().retransmit, "should NOT be marked as retransmit");
    let c = pq.get(3);
    assert!(c.is_some(), "should be true");
    assert!(c.unwrap().retransmit, "should be marked as retransmit");
    let c = pq.get(4);
    assert!(c.is_some(), "should be true");
    assert!(!c.unwrap().retransmit, "should NOT be marked as retransmit");

    Ok(())
}

///////////////////////////////////////////////////////////////////
//pending_queue_test
///////////////////////////////////////////////////////////////////
use super::pending_queue::*;

const NO_FRAGMENT: usize = 0;
const FRAG_BEGIN: usize = 1;
const FRAG_MIDDLE: usize = 2;
const FRAG_END: usize = 3;

fn make_data_chunk(tsn: u32, unordered: bool, frag: usize) -> ChunkPayloadData {
    let mut b = false;
    let mut e = false;

    match frag {
        NO_FRAGMENT => {
            b = true;
            e = true;
        }
        FRAG_BEGIN => {
            b = true;
        }
        FRAG_END => e = true,
        _ => {}
    };

    ChunkPayloadData {
        tsn,
        unordered,
        beginning_fragment: b,
        ending_fragment: e,
        user_data: {
            let mut b = BytesMut::new();
            b.resize(10, 0); // always 10 bytes
            b.freeze()
        },
        ..Default::default()
    }
}

#[test]
fn test_pending_base_queue_push_and_pop() -> Result<()> {
    let mut pq = PendingBaseQueue::new();
    pq.push_back(make_data_chunk(0, false, NO_FRAGMENT));
    pq.push_back(make_data_chunk(1, false, NO_FRAGMENT));
    pq.push_back(make_data_chunk(2, false, NO_FRAGMENT));

    for i in 0..3 {
        let c = pq.get(i);
        assert!(c.is_some(), "should not be none");
        assert_eq!(i as u32, c.unwrap().tsn, "TSN should match");
    }

    for i in 0..3 {
        let c = pq.pop_front();
        assert!(c.is_some(), "should not be none");
        assert_eq!(i, c.unwrap().tsn, "TSN should match");
    }

    pq.push_back(make_data_chunk(3, false, NO_FRAGMENT));
    pq.push_back(make_data_chunk(4, false, NO_FRAGMENT));

    for i in 3..5 {
        let c = pq.pop_front();
        assert!(c.is_some(), "should not be none");
        assert_eq!(i, c.unwrap().tsn, "TSN should match");
    }
    Ok(())
}

#[test]
fn test_pending_base_queue_out_of_bounce() -> Result<()> {
    let mut pq = PendingBaseQueue::new();
    assert!(pq.pop_front().is_none(), "should be none");
    assert!(pq.front().is_none(), "should be none");

    pq.push_back(make_data_chunk(0, false, NO_FRAGMENT));
    assert!(pq.get(1).is_none(), "should be none");

    Ok(())
}

// NOTE: TSN is not used in pendingQueue in the actual usage.
//       Following tests use TSN field as a chunk ID.
#[test]
fn test_pending_queue_push_and_pop() -> Result<()> {
    let mut pq = PendingQueue::new();
    pq.push(make_data_chunk(0, false, NO_FRAGMENT));
    assert_eq!(10, pq.get_num_bytes(), "total bytes mismatch");
    pq.push(make_data_chunk(1, false, NO_FRAGMENT));
    assert_eq!(20, pq.get_num_bytes(), "total bytes mismatch");
    pq.push(make_data_chunk(2, false, NO_FRAGMENT));
    assert_eq!(30, pq.get_num_bytes(), "total bytes mismatch");

    for i in 0..3 {
        let c = pq.peek();
        assert!(c.is_some(), "peek error");
        let c = c.unwrap();
        assert_eq!(i, c.tsn, "TSN should match");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);

        let result = pq.pop(beginning_fragment, unordered);
        assert!(result.is_some(), "should not error: {}", i);
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");

    pq.push(make_data_chunk(3, false, NO_FRAGMENT));
    assert_eq!(10, pq.get_num_bytes(), "total bytes mismatch");
    pq.push(make_data_chunk(4, false, NO_FRAGMENT));
    assert_eq!(20, pq.get_num_bytes(), "total bytes mismatch");

    for i in 3..5 {
        let c = pq.peek();
        assert!(c.is_some(), "peek error");
        let c = c.unwrap();
        assert_eq!(i, c.tsn, "TSN should match");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);

        let result = pq.pop(beginning_fragment, unordered);
        assert!(result.is_some(), "should not error: {}", i);
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");

    Ok(())
}

#[test]
fn test_pending_queue_unordered_wins() -> Result<()> {
    let mut pq = PendingQueue::new();

    pq.push(make_data_chunk(0, false, NO_FRAGMENT));
    assert_eq!(10, pq.get_num_bytes(), "total bytes mismatch");
    pq.push(make_data_chunk(1, true, NO_FRAGMENT));
    assert_eq!(20, pq.get_num_bytes(), "total bytes mismatch");
    pq.push(make_data_chunk(2, false, NO_FRAGMENT));
    assert_eq!(30, pq.get_num_bytes(), "total bytes mismatch");
    pq.push(make_data_chunk(3, true, NO_FRAGMENT));
    assert_eq!(40, pq.get_num_bytes(), "total bytes mismatch");

    let c = pq.peek();
    assert!(c.is_some(), "peek error");
    let c = c.unwrap();
    assert_eq!(1, c.tsn, "TSN should match");
    let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
    let result = pq.pop(beginning_fragment, unordered);
    assert!(result.is_some(), "should not error");

    let c = pq.peek();
    assert!(c.is_some(), "peek error");
    let c = c.unwrap();
    assert_eq!(3, c.tsn, "TSN should match");
    let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
    let result = pq.pop(beginning_fragment, unordered);
    assert!(result.is_some(), "should not error");

    let c = pq.peek();
    assert!(c.is_some(), "peek error");
    let c = c.unwrap();
    assert_eq!(0, c.tsn, "TSN should match");
    let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
    let result = pq.pop(beginning_fragment, unordered);
    assert!(result.is_some(), "should not error");

    let c = pq.peek();
    assert!(c.is_some(), "peek error");
    let c = c.unwrap();
    assert_eq!(2, c.tsn, "TSN should match");
    let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
    let result = pq.pop(beginning_fragment, unordered);
    assert!(result.is_some(), "should not error");

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");

    Ok(())
}

#[test]
fn test_pending_queue_fragments() -> Result<()> {
    let mut pq = PendingQueue::new();
    pq.push(make_data_chunk(0, false, FRAG_BEGIN));
    pq.push(make_data_chunk(1, false, FRAG_MIDDLE));
    pq.push(make_data_chunk(2, false, FRAG_END));
    pq.push(make_data_chunk(3, true, FRAG_BEGIN));
    pq.push(make_data_chunk(4, true, FRAG_MIDDLE));
    pq.push(make_data_chunk(5, true, FRAG_END));

    let expects = vec![3, 4, 5, 0, 1, 2];

    for exp in expects {
        let c = pq.peek();
        assert!(c.is_some(), "peek error");
        let c = c.unwrap();
        assert_eq!(exp, c.tsn, "TSN should match");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
        let result = pq.pop(beginning_fragment, unordered);
        assert!(result.is_some(), "should not error: {}", exp);
    }

    Ok(())
}

// Once decided ordered or unordered, the decision should persist until
// it pops a chunk with ending_fragment flags set to true.
#[test]
fn test_pending_queue_selection_persistence() -> Result<()> {
    let mut pq = PendingQueue::new();
    pq.push(make_data_chunk(0, false, FRAG_BEGIN));

    let c = pq.peek();
    assert!(c.is_some(), "peek error");
    let c = c.unwrap();
    assert_eq!(0, c.tsn, "TSN should match");
    let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
    let result = pq.pop(beginning_fragment, unordered);
    assert!(result.is_some(), "should not error: {}", 0);

    pq.push(make_data_chunk(1, true, NO_FRAGMENT));
    pq.push(make_data_chunk(2, false, FRAG_MIDDLE));
    pq.push(make_data_chunk(3, false, FRAG_END));

    let expects = vec![2, 3, 1];

    for exp in expects {
        let c = pq.peek();
        assert!(c.is_some(), "peek error");
        let c = c.unwrap();
        assert_eq!(exp, c.tsn, "TSN should match");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
        let result = pq.pop(beginning_fragment, unordered);
        assert!(result.is_some(), "should not error: {}", exp);
    }

    Ok(())
}

///////////////////////////////////////////////////////////////////
//reassembly_queue_test
///////////////////////////////////////////////////////////////////
use super::reassembly_queue::*;

#[test]
fn test_reassembly_queue_ordered_fragments() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        tsn: 1,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        ending_fragment: true,
        tsn: 2,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"DEFG"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(complete, "chunk set should be complete");
    assert_eq!(7, rq.get_num_bytes(), "num bytes mismatch");

    let mut buf = vec![0u8; 16];

    if let Some(chunks) = rq.read() {
        let n = chunks.read(&mut buf)?;
        assert_eq!(7, n, "should received 7 bytes");
        assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
        assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
        assert_eq!(&buf[..n], b"ABCDEFG", "data should match");
    } else {
        panic!();
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_unordered_fragments() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        tsn: 1,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        tsn: 2,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"DEFG"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(7, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        ending_fragment: true,
        tsn: 3,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"H"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(complete, "chunk set should be complete");
    assert_eq!(8, rq.get_num_bytes(), "num bytes mismatch");

    let mut buf = vec![0u8; 16];

    if let Some(chunks) = rq.read() {
        let n = chunks.read(&mut buf)?;
        assert_eq!(8, n, "should received 8 bytes");
        assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
        assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
        assert_eq!(&buf[..n], b"ABCDEFGH", "data should match");
    } else {
        panic!();
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_ordered_and_unordered_fragments() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);
    let org_ppi = PayloadProtocolIdentifier::Binary;
    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 1,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(complete, "chunk set should be complete");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 2,
        stream_sequence_number: 1,
        user_data: Bytes::from_static(b"DEF"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(complete, "chunk set should be complete");
    assert_eq!(6, rq.get_num_bytes(), "num bytes mismatch");

    //
    // Now we have two complete chunks ready to read in the reassemblyQueue.
    //

    let mut buf = vec![0u8; 16];

    // Should read unordered chunks first
    if let Some(chunks) = rq.read() {
        let n = chunks.read(&mut buf)?;
        assert_eq!(3, n, "should received 3 bytes");
        assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");
        assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
        assert_eq!(&buf[..n], b"DEF", "data should match");
    } else {
        panic!();
    }

    // Next should read ordered chunks
    if let Some(chunks) = rq.read() {
        let n = chunks.read(&mut buf)?;
        assert_eq!(3, n, "should received 3 bytes");
        assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
        assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
        assert_eq!(&buf[..n], b"ABC", "data should match");
    } else {
        panic!();
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_unordered_complete_skips_incomplete() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        tsn: 10,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        ending_fragment: true,
        tsn: 12, // <- incongiguous
        stream_sequence_number: 1,
        user_data: Bytes::from_static(b"COMPLETE"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(10, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 13,
        stream_sequence_number: 1,
        user_data: Bytes::from_static(b"GOOD"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(complete, "chunk set should be complete");
    assert_eq!(14, rq.get_num_bytes(), "num bytes mismatch");

    //
    // Now we have two complete chunks ready to read in the reassemblyQueue.
    //

    let mut buf = vec![0u8; 16];

    // Should pick the one that has "GOOD"
    if let Some(chunks) = rq.read() {
        let n = chunks.read(&mut buf)?;
        assert_eq!(4, n, "should receive 4 bytes");
        assert_eq!(10, rq.get_num_bytes(), "num bytes mismatch");
        assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
        assert_eq!(&buf[..n], b"GOOD", "data should match");
    } else {
        panic!();
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_ignores_chunk_with_wrong_si() -> Result<()> {
    let mut rq = ReassemblyQueue::new(123, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        stream_identifier: 124,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 10,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk should be ignored");
    assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
    Ok(())
}

#[test]
fn test_reassembly_queue_ignores_chunk_with_stale_ssn() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);
    rq.next_ssn = 7; // forcibly set expected SSN to 7

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 10,
        stream_sequence_number: 6, // <-- stale
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk should not be ignored");
    assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_should_fail_to_read_incomplete_chunk() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        tsn: 123,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "the set should not be complete");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    let result = rq.read();
    assert!(result.is_none(), "read() should not succeed");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_should_fail_to_read_if_the_nex_ssn_is_not_ready() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 123,
        stream_sequence_number: 1,
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(complete, "the set should be complete");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    let result = rq.read();
    assert!(result.is_none(), "read() should not succeed");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_detect_buffer_too_short() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 123,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"0123456789"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(complete, "the set should be complete");
    assert_eq!(10, rq.get_num_bytes(), "num bytes mismatch");

    let mut buf = vec![0u8; 8]; // <- passing buffer too short
    if let Some(chunks) = rq.read() {
        let result = chunks.read(&mut buf);
        assert!(result.is_err(), "read() should not succeed");
        if let Err(err) = result {
            assert_eq!(Error::ErrShortBuffer, err, "read() should not succeed");
        }
        assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
    } else {
        panic!();
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_forward_tsn_for_ordered_framents() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let ssn_complete = 5u16;
    let ssn_dropped = 6u16;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 10,
        stream_sequence_number: ssn_complete,
        user_data: Bytes::from_static(b"123"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(complete, "chunk set should be complete");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        tsn: 11,
        stream_sequence_number: ssn_dropped,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(6, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        tsn: 12,
        stream_sequence_number: ssn_dropped,
        user_data: Bytes::from_static(b"DEF"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(9, rq.get_num_bytes(), "num bytes mismatch");

    rq.forward_tsn_for_ordered(ssn_dropped);

    assert_eq!(1, rq.ordered.len(), "there should be one chunk left");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_forward_tsn_for_unordered_framents() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let ssn_dropped = 6u16;
    let ssn_kept = 7u16;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        tsn: 11,
        stream_sequence_number: ssn_dropped,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        tsn: 12,
        stream_sequence_number: ssn_dropped,
        user_data: Bytes::from_static(b"DEF"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(6, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        tsn: 14,
        beginning_fragment: true,
        stream_sequence_number: ssn_kept,
        user_data: Bytes::from_static(b"SOS"),
        ..Default::default()
    };

    let complete = rq.push(chunk).expect("chunk to be queued");
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(9, rq.get_num_bytes(), "num bytes mismatch");

    // At this point, there are 3 chunks in the rq.unorderedChunks.
    // This call should remove chunks with tsn equals to 13 or older.
    rq.forward_tsn_for_unordered(13);

    // As a result, there should be one chunk (tsn=14)
    assert_eq!(
        1,
        rq.unordered_chunks.len(),
        "there should be one chunk kept"
    );
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_chunk_set_empty_chunk_set() -> Result<()> {
    let cset = Chunks::new(0, PayloadProtocolIdentifier::default(), vec![]);
    assert!(!cset.is_complete(), "empty chunkSet cannot be complete");
    Ok(())
}

#[test]
fn test_chunk_set_push_dup_chunks_to_chunk_set() -> Result<()> {
    let mut cset = Chunks::new(0, PayloadProtocolIdentifier::default(), vec![]);
    cset.push(ChunkPayloadData {
        tsn: 100,
        beginning_fragment: true,
        ..Default::default()
    });
    let complete = cset.push(ChunkPayloadData {
        tsn: 100,
        ending_fragment: true,
        ..Default::default()
    });
    assert!(!complete, "chunk with dup TSN is not complete");
    assert_eq!(1, cset.chunks.len(), "chunk with dup TSN should be ignored");
    Ok(())
}

#[test]
fn test_chunk_set_incomplete_chunk_set_no_beginning() -> Result<()> {
    let cset = Chunks::new(0, PayloadProtocolIdentifier::default(), vec![]);
    assert!(
        !cset.is_complete(),
        "chunkSet not starting with B=1 cannot be complete"
    );
    Ok(())
}

#[test]
fn test_chunk_set_incomplete_chunk_set_no_contiguous_tsn() -> Result<()> {
    let cset = Chunks::new(
        0,
        PayloadProtocolIdentifier::default(),
        vec![
            ChunkPayloadData {
                tsn: 100,
                beginning_fragment: true,
                ..Default::default()
            },
            ChunkPayloadData {
                tsn: 101,
                ..Default::default()
            },
            ChunkPayloadData {
                tsn: 103,
                ending_fragment: true,
                ..Default::default()
            },
        ],
    );
    assert!(
        !cset.is_complete(),
        "chunkSet not starting with incontiguous tsn cannot be complete"
    );
    Ok(())
}

#[test]
fn test_reassembly_queue_ssn_overflow() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);
    let org_ppi = PayloadProtocolIdentifier::Binary;

    for stream_sequence_number in 0..=u16::MAX {
        let chunk = ChunkPayloadData {
            payload_type: org_ppi,
            beginning_fragment: true,
            ending_fragment: true,
            tsn: 10,
            stream_sequence_number,
            user_data: Bytes::from_static(b"123"),
            ..Default::default()
        };
        assert!(rq.push(chunk).expect("chunk to be queued"));
        assert!(rq.read().is_some());
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_ssn_overflow_in_forward_tsn_for_ordered() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);
    let org_ppi = PayloadProtocolIdentifier::Binary;

    for stream_sequence_number in 0..u16::MAX {
        let chunk = ChunkPayloadData {
            payload_type: org_ppi,
            beginning_fragment: true,
            ending_fragment: true,
            tsn: 10,
            stream_sequence_number,
            user_data: Bytes::from_static(b"123"),
            ..Default::default()
        };
        assert!(rq.push(chunk).expect("chunk to be queued"));
        assert!(rq.read().is_some());
    }
    rq.forward_tsn_for_ordered(u16::MAX);

    Ok(())
}

#[test]
fn test_chunk_set_wrap() {
    let cset = Chunks::new(
        0,
        PayloadProtocolIdentifier::default(),
        vec![
            ChunkPayloadData {
                tsn: u32::MAX - 1,
                beginning_fragment: true,
                ..Default::default()
            },
            ChunkPayloadData {
                tsn: u32::MAX,
                ..Default::default()
            },
            ChunkPayloadData {
                tsn: 0,
                ending_fragment: true,
                ..Default::default()
            },
        ],
    );

    assert!(
        cset.is_complete(),
        "chunkSet with wrapping TSNs is not complete"
    );
}

#[test]
fn test_reassembly_queue_wrap_find_complete() {
    let mut rq = ReassemblyQueue::new(0, 65535);

    assert!(
        rq.push(ChunkPayloadData {
            tsn: u32::MAX - 1,
            unordered: true,
            beginning_fragment: true,
            ..Default::default()
        })
        .is_ok()
    );
    assert!(
        rq.push(ChunkPayloadData {
            tsn: u32::MAX,
            unordered: true,
            ..Default::default()
        })
        .is_ok()
    );
    assert!(
        rq.push(ChunkPayloadData {
            tsn: 0,
            unordered: true,
            ending_fragment: true,
            ..Default::default()
        })
        .is_ok()
    );

    assert_eq!(
        rq.unordered.len(),
        1,
        "chunkSet with wrapping TSNs is not complete"
    );
}

#[test]
fn test_reassembly_queue_max_message_size() {
    let mut rq = ReassemblyQueue::new(0, 65536);
    rq.max_message_size = 15;

    assert_eq!(
        rq.push(ChunkPayloadData {
            tsn: 100,
            beginning_fragment: true,
            unordered: true,
            user_data: Bytes::from_owner([0; 5]),
            ..Default::default()
        }),
        Ok(false)
    );
    assert_eq!(
        rq.push(ChunkPayloadData {
            tsn: 102,
            ending_fragment: true,
            unordered: true,
            user_data: Bytes::from_owner([0; 5]),
            ..Default::default()
        }),
        Ok(false)
    );
    assert_eq!(
        rq.push(ChunkPayloadData {
            tsn: 103,
            beginning_fragment: true,
            unordered: true,
            user_data: Bytes::from_owner([0; 5]),
            ..Default::default()
        }),
        Ok(false)
    );
    assert_eq!(
        rq.push(ChunkPayloadData {
            tsn: 104,
            unordered: true,
            user_data: Bytes::from_owner([0; 5]),
            ..Default::default()
        }),
        Ok(false)
    );
    assert_eq!(
        rq.push(ChunkPayloadData {
            tsn: 101,
            unordered: true,
            user_data: Bytes::from_owner([0; 5]),
            ..Default::default()
        }),
        Ok(true)
    );
}

// Run with --release --ignored --nocapture --test-threads=1.
#[test]
#[ignore = "manual queue drain measurement"]
fn measure_queue_drain() {
    use core::hint::black_box;
    use std::time::Instant;

    for n in [128u32, 1024, 4096] {
        for kind in ["payload", "ordered", "unordered"] {
            let mut samples = Vec::new();
            for _ in 0..21 {
                let mut pq = PayloadQueue::new();
                let mut rq = ReassemblyQueue::new(0, 65536);
                for i in 0..n {
                    let p = ChunkPayloadData {
                        stream_sequence_number: i as u16,
                        beginning_fragment: true,
                        ending_fragment: true,
                        unordered: kind == "unordered",
                        ..make_payload(i, 16)
                    };
                    if kind == "payload" {
                        pq.push_no_check(p);
                    } else {
                        rq.push(p).unwrap();
                    }
                }
                let start = Instant::now();
                for i in 0..n {
                    if kind == "payload" {
                        black_box(pq.pop(i).unwrap());
                    } else {
                        black_box(rq.read().unwrap());
                    }
                }
                samples.push(start.elapsed().as_nanos());
                assert_eq!(pq.get_num_bytes(), 0);
                assert_eq!(rq.get_num_bytes(), 0);
            }
            samples.sort_unstable();
            std::println!(
                "{kind} n={n}: median={} ns min={} max={}",
                samples[10],
                samples[0],
                samples[20]
            );
        }
    }
}

#[test]
fn test_queue_front_pop_then_reorder_across_wrap() -> Result<()> {
    let mut pq = PayloadQueue::new();
    let mut rq = ReassemblyQueue::new(0, 65536);
    rq.next_ssn = u16::MAX - 1;
    for tsn in [u32::MAX - 1, u32::MAX] {
        pq.push_no_check(make_payload(tsn, 16));
        rq.push(ChunkPayloadData {
            stream_sequence_number: tsn as u16,
            beginning_fragment: true,
            ending_fragment: true,
            ..make_payload(tsn, 16)
        })?;
    }
    assert_eq!(pq.pop(u32::MAX - 1).unwrap().tsn, u32::MAX - 1);
    assert_eq!(rq.read().unwrap().ssn, u16::MAX - 1);
    for tsn in [1, 0] {
        pq.push_no_check(make_payload(tsn, 16));
        rq.push(ChunkPayloadData {
            stream_sequence_number: tsn as u16,
            beginning_fragment: true,
            ending_fragment: true,
            ..make_payload(tsn, 16)
        })?;
    }
    assert_eq!(pq.get_last_tsn_received(), Some(&1));
    let gaps = pq.get_gap_ack_blocks(u32::MAX - 1);
    assert_eq!(gaps.len(), 1);
    assert_eq!((gaps[0].start, gaps[0].end), (1, 3));
    for tsn in [u32::MAX, 0, 1] {
        assert_eq!(pq.pop(tsn).unwrap().tsn, tsn);
        assert_eq!(rq.read().unwrap().ssn, tsn as u16);
    }
    assert!(pq.pop(2).is_none());
    assert!(rq.read().is_none());
    assert_eq!(pq.get_num_bytes(), 0);
    assert_eq!(rq.get_num_bytes(), 0);
    Ok(())
}

#[test]
fn test_payload_queue_keeps_tsn_order_whatever_the_arrival_order() {
    // Late, early and wrapping TSNs through both ways in: the receiver's push
    // and the sender's push_no_check.
    let first = u32::MAX - 3;
    let expected: Vec<u32> = (0..8).map(|i| first.wrapping_add(i)).collect();

    let mut received = PayloadQueue::new();
    let mut sent = PayloadQueue::new();
    for offset in [3, 0, 6, 1, 7, 5, 2, 4] {
        let tsn = first.wrapping_add(offset);
        assert!(received.push(make_payload(tsn, 1), first.wrapping_sub(1)));
        sent.push_no_check(make_payload(tsn, 1));
    }
    assert_eq!(
        received.sorted.iter().copied().collect::<Vec<_>>(),
        expected
    );
    assert_eq!(sent.sorted.iter().copied().collect::<Vec<_>>(), expected);

    // A duplicate is refused before it reaches the order.
    assert!(!received.push(make_payload(first, 1), first.wrapping_sub(1)));
    assert_eq!(received.sorted.len(), 8);
}

///////////////////////////////////////////////////////////////////
// ordering against sequence numbers the peer chooses
///////////////////////////////////////////////////////////////////

/// One chunk of a packet aimed at the ordered reassembly queue of one stream.
#[derive(Clone, Copy, Debug)]
pub(crate) enum OrderedOp {
    /// Ordered DATA chunk with the B bit set; `complete` sets the E bit too.
    Data { ssn: u16, complete: bool },
    /// FORWARD-TSN stream entry that skips every SSN up to `last_ssn`.
    Forward { last_ssn: u16 },
}

/// The 22 DATA and 7 FORWARD-TSN chunks, in packet order, that made
/// `slice::sort_by` panic in `ReassemblyQueue::push`. The SSNs lie more than
/// half the 16-bit space apart, so RFC 1982 comparison orders them in a cycle.
pub(crate) const CYCLIC_SSN_PACKET: [OrderedOp; 29] = {
    use OrderedOp::{Data, Forward};
    const fn whole(ssn: u16) -> OrderedOp {
        Data {
            ssn,
            complete: true,
        }
    }
    const fn partial(ssn: u16) -> OrderedOp {
        Data {
            ssn,
            complete: false,
        }
    }
    [
        whole(4098),
        whole(4099),
        whole(16385),
        whole(8193),
        whole(8194),
        Forward { last_ssn: 20345 },
        Forward { last_ssn: 48830 },
        whole(4),
        whole(5),
        whole(49154),
        whole(6),
        whole(49155),
        whole(53250),
        whole(4100),
        Forward { last_ssn: 12345 },
        whole(20483),
        whole(24578),
        Forward { last_ssn: 34543 },
        whole(49156),
        Forward { last_ssn: 54690 },
        partial(12292),
        Forward { last_ssn: 10684 },
        whole(20485),
        whole(24579),
        partial(40964),
        whole(24580),
        whole(36869),
        Forward { last_ssn: 35491 },
        partial(11),
    ]
};

#[test]
fn test_reassembly_queue_cyclic_ssns_do_not_panic() -> Result<()> {
    // Empty chunks as in the reported packet, and one byte each to show that
    // the payload plays no part.
    for user_data in [Bytes::new(), Bytes::from_static(b"x")] {
        let mut rq = ReassemblyQueue::new(0, 65536);
        for (tsn, op) in (1000..).zip(CYCLIC_SSN_PACKET) {
            match op {
                OrderedOp::Data { ssn, complete } => {
                    rq.push(ordered_message(tsn, ssn, complete, user_data.clone()))?;
                }
                OrderedOp::Forward { last_ssn } => rq.forward_tsn_for_ordered(last_ssn),
            }
        }

        while let Some(chunks) = rq.read() {
            assert!(chunks.is_complete());
        }
    }
    Ok(())
}

fn ordered_message(tsn: u32, ssn: u16, complete: bool, user_data: Bytes) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        stream_sequence_number: ssn,
        beginning_fragment: true,
        ending_fragment: complete,
        user_data,
        ..Default::default()
    }
}

#[test]
fn test_reassembly_queue_delivers_in_ssn_order_across_the_wrap() -> Result<()> {
    // RFC 9260 section 6.5: after SSN 65535 "the next Stream Sequence Number
    // MUST be set to 0". Section 6.6: delivery follows the SSN order.
    let in_order = [65533, 65534, 65535, 0, 1, 2];
    for arrival in [
        [65533, 65534, 65535, 0, 1, 2],
        [2, 1, 0, 65535, 65534, 65533],
        [1, 65535, 2, 65533, 0, 65534],
        [0, 65534, 1, 65535, 2, 65533],
    ] {
        let mut rq = ReassemblyQueue::new(0, 65536);
        rq.next_ssn = 65533;
        for (tsn, ssn) in (10..).zip(arrival) {
            rq.push(ordered_message(tsn, ssn, true, Bytes::from_static(b"x")))?;
        }

        let mut delivered = Vec::new();
        while let Some(chunks) = rq.read() {
            delivered.push(chunks.ssn);
        }
        assert_eq!(delivered, in_order, "arrival order {arrival:?}");
        assert_eq!(rq.next_ssn, 3);
        assert_eq!(rq.get_num_bytes(), 0);
    }
    Ok(())
}

/// xorshift64: repeatable input for the randomised test.
struct TestRng(u64);

impl TestRng {
    fn new(seed: u64) -> Self {
        TestRng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    /// SSNs bunched in 16 groups spread around the 16-bit space, SSNs just
    /// ahead of `next_ssn`, and SSNs from anywhere.
    fn ssn(&mut self, next_ssn: u16) -> u16 {
        match self.below(10) {
            0..=5 => ((self.below(16) as u16) << 12) + self.below(24) as u16,
            6..=7 => next_ssn.wrapping_add(self.below(8) as u16),
            _ => self.below(1 << 16) as u16,
        }
    }
}

#[test]
fn test_reassembly_queue_random_ssns_and_forward_tsn_do_not_panic() -> Result<()> {
    // Both Forward-TSN variants, mixed with chunks whose SSNs come from all
    // around the 16-bit space. Whatever order the queue ends up in, it must
    // keep its byte count and hand out only whole messages, each once.
    for seed in 0..400 {
        let mut rng = TestRng::new(seed);
        let mut rq = ReassemblyQueue::new(0, 65536);
        let mut tsn = 0;
        let mut open_messages = Vec::new();
        let mut delivered = alloc::collections::BTreeSet::new();

        for step in 0..300 {
            match rng.below(20) {
                0..=11 => {
                    let chunk =
                        random_ordered_chunk(&mut rng, rq.next_ssn, &mut tsn, &mut open_messages);
                    rq.push(chunk)?;
                }
                12..=13 => rq.forward_tsn_for_ordered(rng.ssn(rq.next_ssn)),
                14..=17 => {
                    let last_ssn = rng.ssn(rq.next_ssn);
                    let new_cumulative_tsn = (tsn + 4).saturating_sub(rng.below(64) as u32);
                    let _ = rq.applicable_forward_tsn_for_ordered_bounded(
                        last_ssn,
                        new_cumulative_tsn,
                        new_cumulative_tsn,
                    );
                    rq.forward_tsn_for_ordered_bounded(last_ssn, new_cumulative_tsn);
                }
                _ => {
                    for _ in 0..=rng.below(4) {
                        let Some(chunks) = rq.read() else { break };
                        assert!(chunks.is_complete(), "seed {seed} step {step}");
                        assert!(
                            delivered.insert(chunks.chunks[0].tsn),
                            "seed {seed} step {step}: delivered twice"
                        );
                    }
                }
            }

            assert_eq!(
                rq.get_num_bytes(),
                rq.ordered.iter().map(Chunks::len).sum::<usize>(),
                "seed {seed} step {step}"
            );
        }
    }
    Ok(())
}

fn random_ordered_chunk(
    rng: &mut TestRng,
    next_ssn: u16,
    tsn: &mut u32,
    open_messages: &mut Vec<(u16, u32)>,
) -> ChunkPayloadData {
    let user_data = Bytes::from(vec![0; 1 + rng.below(3) as usize]);
    // Now and then, the second and last fragment of an earlier message.
    if !open_messages.is_empty() && rng.below(5) == 0 {
        let (ssn, first_tsn) =
            open_messages.swap_remove(rng.below(open_messages.len() as u64) as usize);
        return ChunkPayloadData {
            tsn: first_tsn + 1,
            stream_sequence_number: ssn,
            ending_fragment: true,
            user_data,
            ..Default::default()
        };
    }
    // Every other chunk starts a message and leaves the next TSN free.
    *tsn += 2;
    let ssn = rng.ssn(next_ssn);
    let complete = rng.below(4) != 0;
    if !complete {
        open_messages.push((ssn, *tsn));
    }
    ordered_message(*tsn, ssn, complete, user_data)
}

#[test]
fn test_fragments_reassemble_across_the_tsn_wrap_in_any_arrival_order() -> Result<()> {
    // Six fragments with TSN 2^32 - 3 to 2, RFC 9260 section 6.9 step 2: "The
    // transmitter MUST then assign, in sequence, a separate TSN to each".
    let first_tsn = u32::MAX - 2;
    let message = b"abcdef";
    let fragment = |i: usize, unordered: bool| ChunkPayloadData {
        tsn: first_tsn.wrapping_add(i as u32),
        unordered,
        beginning_fragment: i == 0,
        ending_fragment: i == message.len() - 1,
        user_data: Bytes::copy_from_slice(&message[i..=i]),
        ..Default::default()
    };
    for arrival in [
        [0, 1, 2, 3, 4, 5],
        [5, 4, 3, 2, 1, 0],
        [3, 0, 5, 2, 4, 1],
        [2, 5, 1, 4, 0, 3],
        [4, 3, 5, 0, 2, 1],
    ] {
        for unordered in [false, true] {
            let mut rq = ReassemblyQueue::new(0, 65536);
            for (received, i) in arrival.into_iter().enumerate() {
                let complete = rq.push(fragment(i, unordered))?;
                assert_eq!(complete, received == message.len() - 1);
            }
            let mut buf = [0; 6];
            let chunks = rq.read().expect("a complete message");
            assert_eq!(chunks.read(&mut buf)?, message.len());
            assert_eq!(&buf, message, "arrival {arrival:?} unordered {unordered}");
        }
    }
    Ok(())
}

///////////////////////////////////////////////////////////////////
// reassembly against models that look at every chunk held
///////////////////////////////////////////////////////////////////
use alloc::collections::{BTreeMap, VecDeque};

fn n_bytes<'a>(chunks: impl IntoIterator<Item = &'a ChunkPayloadData>) -> usize {
    chunks.into_iter().map(|c| c.user_data.len()).sum()
}

fn user_data(chunks: impl IntoIterator<Item = ChunkPayloadData>) -> Vec<u8> {
    chunks.into_iter().flat_map(|c| c.user_data).collect()
}

fn read_message(rq: &mut ReassemblyQueue) -> Option<Vec<u8>> {
    let chunks = rq.read()?;
    assert!(chunks.is_complete());
    let mut buf = vec![0; chunks.len()];
    assert_eq!(chunks.read(&mut buf), Ok(buf.len()));
    Some(buf)
}

/// Chunks with consecutive TSNs from 100, cut into messages of one to five
/// fragments. One B or E bit in twelve is wrong, the arrival order is random
/// and the last few chunks never arrive. `ssn_of` names the SSN of a message.
fn random_fragments(
    rng: &mut TestRng,
    unordered: bool,
    ssn_of: impl Fn(u16) -> u16,
) -> Vec<ChunkPayloadData> {
    let mut chunks = Vec::new();
    for message in 0.. {
        if chunks.len() >= 40 {
            break;
        }
        let fragments = 1 + rng.below(5);
        for i in 0..fragments {
            let tsn = 100 + chunks.len() as u32;
            chunks.push(ChunkPayloadData {
                tsn,
                unordered,
                stream_sequence_number: ssn_of(message),
                beginning_fragment: (i == 0) != (rng.below(12) == 0),
                ending_fragment: (i == fragments - 1) != (rng.below(12) == 0),
                user_data: Bytes::from(vec![tsn as u8; 1 + rng.below(3) as usize]),
                ..Default::default()
            });
        }
    }
    for i in (1..chunks.len()).rev() {
        chunks.swap(i, rng.below(i as u64 + 1) as usize);
    }
    chunks.truncate(chunks.len() - rng.below(4) as usize);
    chunks
}

/// Unordered reassembly worked out from the chunks held: a message is the
/// stretch of consecutive TSNs around a chunk that no B or E bit cuts.
#[derive(Default)]
struct UnorderedModel {
    held: BTreeMap<u32, ChunkPayloadData>,
    whole: VecDeque<Vec<u8>>,
}

impl UnorderedModel {
    fn push(&mut self, chunk: ChunkPayloadData, max_message_size: usize) -> Result<bool> {
        let (mut first, mut last) = (chunk.tsn, chunk.tsn);
        let (mut begins, mut ends) = (chunk.beginning_fragment, chunk.ending_fragment);
        while !begins {
            match self.held.get(&(first - 1)) {
                Some(before) if !before.ending_fragment => {
                    first -= 1;
                    begins = before.beginning_fragment;
                }
                _ => break,
            }
        }
        while !ends {
            match self.held.get(&(last + 1)) {
                Some(after) if !after.beginning_fragment => {
                    last += 1;
                    ends = after.ending_fragment;
                }
                _ => break,
            }
        }

        let held = n_bytes(self.held.range(first..=last).map(|(_, c)| c));
        if held + chunk.user_data.len() > max_message_size {
            return Err(Error::ErrInboundPacketTooLarge);
        }
        self.held.insert(chunk.tsn, chunk);
        if begins && ends {
            let message = (first..=last).map(|tsn| self.held.remove(&tsn).unwrap());
            self.whole.push_back(user_data(message));
        }
        Ok(begins && ends)
    }

    fn forward_tsn(&mut self, new_cumulative_tsn: u32) {
        self.held.retain(|tsn, _| *tsn > new_cumulative_tsn);
    }

    fn n_bytes(&self) -> usize {
        n_bytes(self.held.values()) + self.whole.iter().map(Vec::len).sum::<usize>()
    }
}

/// The runs hold what the model holds, in TSN order, and none of them could
/// have been joined to its neighbour or handed out.
fn assert_runs_match(rq: &ReassemblyQueue, model: &UnorderedModel, context: &str) {
    let tsns = |run: &Chunks| run.chunks.iter().map(|c| c.tsn).collect::<Vec<_>>();
    let held: Vec<u32> = rq.unordered_chunks.iter().flat_map(tsns).collect();
    assert_eq!(
        held,
        model.held.keys().copied().collect::<Vec<_>>(),
        "{context}"
    );
    for run in &rq.unordered_chunks {
        let (first, last) = (&run.chunks[0], run.chunks.last().unwrap());
        assert_eq!(
            (last.tsn - first.tsn) as usize,
            run.chunks.len() - 1,
            "{context}"
        );
        assert_eq!(run.n_bytes, run.len(), "{context}");
        assert!(!run.is_complete(), "{context}");
    }
    for (run, next) in rq
        .unordered_chunks
        .iter()
        .zip(rq.unordered_chunks.iter().skip(1))
    {
        let (last, first) = (run.chunks.last().unwrap(), &next.chunks[0]);
        assert!(
            last.tsn + 1 != first.tsn || last.ending_fragment || first.beginning_fragment,
            "{context}"
        );
    }
}

#[test]
fn test_unordered_reassembly_matches_the_model_in_any_arrival_order() {
    for seed in 0..500 {
        let mut rng = TestRng::new(seed);
        let max_message_size = 5 + rng.below(8) as u32;
        let mut rq = ReassemblyQueue::new(0, max_message_size);
        let mut model = UnorderedModel::default();

        for (step, chunk) in random_fragments(&mut rng, true, |_| 0)
            .into_iter()
            .enumerate()
        {
            let context = format!("seed {seed} step {step}");
            if rng.below(15) == 0 {
                let new_cumulative_tsn = 100 + rng.below(40) as u32;
                rq.forward_tsn_for_unordered(new_cumulative_tsn);
                model.forward_tsn(new_cumulative_tsn);
            }

            let expected = model.push(chunk.clone(), max_message_size as usize);
            assert_eq!(rq.push(chunk), expected, "{context}");
            assert_eq!(rq.get_num_bytes(), model.n_bytes(), "{context}");
            assert_runs_match(&rq, &model, &context);

            if rng.below(3) == 0 {
                while let Some(message) = read_message(&mut rq) {
                    assert_eq!(Some(message), model.whole.pop_front(), "{context}");
                }
                assert!(model.whole.is_empty(), "{context}");
            }
        }
    }
}

/// Ordered reassembly worked out from the chunks held, with the check that
/// walks every TSN of a message.
#[derive(Default)]
struct OrderedModel {
    next_ssn: u16,
    sets: BTreeMap<u16, BTreeMap<u32, ChunkPayloadData>>,
}

impl OrderedModel {
    fn is_whole(set: &BTreeMap<u32, ChunkPayloadData>) -> bool {
        let tsns: Vec<u32> = set.keys().copied().collect();
        set.values().next().unwrap().beginning_fragment
            && set.values().next_back().unwrap().ending_fragment
            && tsns.windows(2).all(|pair| pair[0] + 1 == pair[1])
    }

    fn push(&mut self, chunk: ChunkPayloadData, max_message_size: usize) -> Result<bool> {
        let ssn = chunk.stream_sequence_number;
        let held = self.sets.get(&ssn).map_or(0, |set| n_bytes(set.values()));
        if held + chunk.user_data.len() > max_message_size {
            return Err(Error::ErrInboundPacketTooLarge);
        }
        if ssn < self.next_ssn {
            return Ok(false);
        }
        let set = self.sets.entry(ssn).or_default();
        set.insert(chunk.tsn, chunk);
        Ok(Self::is_whole(set))
    }

    fn read(&mut self) -> Option<Vec<u8>> {
        let (&ssn, set) = self.sets.first_key_value()?;
        if !Self::is_whole(set) || ssn > self.next_ssn {
            return None;
        }
        if ssn == self.next_ssn {
            self.next_ssn += 1;
        }
        self.sets
            .remove(&ssn)
            .map(|set| user_data(set.into_values()))
    }

    fn forward_tsn(&mut self, last_ssn: u16) {
        self.sets
            .retain(|ssn, set| *ssn > last_ssn || Self::is_whole(set));
        self.next_ssn = self.next_ssn.max(last_ssn + 1);
    }

    fn n_bytes(&self) -> usize {
        self.sets.values().map(|set| n_bytes(set.values())).sum()
    }
}

#[test]
fn test_ordered_reassembly_matches_the_model_in_any_arrival_order() {
    for seed in 0..500 {
        let mut rng = TestRng::new(seed);
        let max_message_size = 5 + rng.below(8) as u32;
        let mut rq = ReassemblyQueue::new(0, max_message_size);
        let mut model = OrderedModel::default();

        // Now and then two messages share an SSN, so that a set has a gap.
        let shared = rng.below(12) as u16;
        let ssn_of = |message: u16| {
            if message == shared {
                message + 1
            } else {
                message
            }
        };
        for (step, chunk) in random_fragments(&mut rng, false, ssn_of)
            .into_iter()
            .enumerate()
        {
            let context = format!("seed {seed} step {step}");
            if rng.below(15) == 0 {
                let last_ssn = rng.below(12) as u16;
                rq.forward_tsn_for_ordered(last_ssn);
                model.forward_tsn(last_ssn);
            }

            let expected = model.push(chunk.clone(), max_message_size as usize);
            assert_eq!(rq.push(chunk), expected, "{context}");
            assert_eq!(rq.get_num_bytes(), model.n_bytes(), "{context}");
            for set in &rq.ordered {
                assert_eq!(set.n_bytes, set.len(), "{context}");
            }

            if rng.below(3) == 0 {
                loop {
                    let message = read_message(&mut rq);
                    assert_eq!(message, model.read(), "{context}");
                    if message.is_none() {
                        break;
                    }
                }
                assert_eq!(rq.next_ssn, model.next_ssn, "{context}");
            }
        }
    }
}

///////////////////////////////////////////////////////////////////
// sequence numbers from anywhere
///////////////////////////////////////////////////////////////////
use crate::util::{sna16gt, sna16lt, sna16lte, sna32lt};

/// The ordered half of the queue the slow way: it looks at every set for an
/// SSN, at every chunk of a set for a duplicate, and walks a set to see
/// whether it is whole. The fast paths must end up with the same sets in the
/// same places, whatever SSNs and TSNs the peer picks.
#[derive(Default)]
struct WalkingOrderedQueue {
    next_ssn: u16,
    sets: VecDeque<(u16, Vec<ChunkPayloadData>)>,
}

impl WalkingOrderedQueue {
    fn is_whole(chunks: &[ChunkPayloadData]) -> bool {
        let follows = |pair: &[ChunkPayloadData]| pair[0].tsn.wrapping_add(1) == pair[1].tsn;
        chunks.first().is_some_and(|c| c.beginning_fragment)
            && chunks.last().is_some_and(|c| c.ending_fragment)
            && chunks.windows(2).all(follows)
    }

    fn push(&mut self, chunk: ChunkPayloadData, max_message_size: usize) -> Result<bool> {
        let ssn = chunk.stream_sequence_number;
        let found = self.sets.iter().position(|(set_ssn, _)| *set_ssn == ssn);
        let held = found.map_or(0, |at| n_bytes(&self.sets[at].1));
        if held + chunk.user_data.len() > max_message_size {
            return Err(Error::ErrInboundPacketTooLarge);
        }
        if sna16lt(ssn, self.next_ssn) {
            return Ok(false);
        }
        let at = found.unwrap_or_else(|| {
            let at = self
                .sets
                .partition_point(|(set_ssn, _)| sna16lt(*set_ssn, ssn));
            self.sets.insert(at, (ssn, vec![]));
            at
        });
        let chunks = &mut self.sets[at].1;
        assert!(chunks.iter().all(|c| c.tsn != chunk.tsn), "TSN sent twice");
        let at = chunks.partition_point(|c| sna32lt(c.tsn, chunk.tsn));
        chunks.insert(at, chunk);
        Ok(Self::is_whole(chunks))
    }

    fn read(&mut self) -> Option<Vec<u32>> {
        let (ssn, chunks) = self.sets.front()?;
        if !Self::is_whole(chunks) || sna16gt(*ssn, self.next_ssn) {
            return None;
        }
        if *ssn == self.next_ssn {
            self.next_ssn = self.next_ssn.wrapping_add(1);
        }
        let (_, chunks) = self.sets.pop_front()?;
        Some(chunks.iter().map(|c| c.tsn).collect())
    }

    fn forward_tsn(&mut self, last_ssn: u16) {
        self.sets
            .retain(|(ssn, chunks)| !sna16lte(*ssn, last_ssn) || Self::is_whole(chunks));
        if sna16lte(self.next_ssn, last_ssn) {
            self.next_ssn = last_ssn.wrapping_add(1);
        }
    }

    fn held(&self) -> Vec<(u16, Vec<u32>)> {
        let tsns = |chunks: &Vec<ChunkPayloadData>| chunks.iter().map(|c| c.tsn).collect();
        self.sets.iter().map(|(ssn, c)| (*ssn, tsns(c))).collect()
    }
}

/// Fragments of ordered messages, shuffled. The SSNs come from all around the
/// 16-bit space, some exactly half of it apart, and several messages share
/// one. Some messages have a TSN missing, and some lie half the TSN space
/// away from the others.
fn fragments_with_ssns_from_anywhere(rng: &mut TestRng) -> Vec<ChunkPayloadData> {
    let mut chunks = Vec::new();
    let mut ssns: Vec<u16> = Vec::new();
    for message in 0..40u32 {
        let ssn = match rng.below(8) {
            0 if !ssns.is_empty() => {
                ssns[rng.below(ssns.len() as u64) as usize].wrapping_add(1 << 15)
            }
            1 if !ssns.is_empty() => ssns[rng.below(ssns.len() as u64) as usize],
            _ => rng.ssn(0),
        };
        ssns.push(ssn);

        let far = if rng.below(6) == 0 { 1 << 31 } else { 0 };
        let first_tsn = 1000 + 8 * message + far;
        let fragments = 1 + rng.below(4) as u32;
        let missing = rng.below(8) as u32;
        for i in (0..fragments).filter(|i| *i != missing) {
            chunks.push(ChunkPayloadData {
                tsn: first_tsn + i,
                stream_sequence_number: ssn,
                beginning_fragment: i == 0,
                ending_fragment: i == fragments - 1,
                user_data: Bytes::from(vec![0; 1 + rng.below(3) as usize]),
                ..Default::default()
            });
        }
    }
    for i in (1..chunks.len()).rev() {
        chunks.swap(i, rng.below(i as u64 + 1) as usize);
    }
    chunks
}

#[test]
fn test_ordered_sets_match_the_slow_queue_for_ssns_from_anywhere() {
    for seed in 0..500 {
        let mut rng = TestRng::new(seed);
        let max_message_size = 6 + rng.below(6) as u32;
        let mut rq = ReassemblyQueue::new(0, max_message_size);
        let mut slow = WalkingOrderedQueue::default();

        for (step, chunk) in fragments_with_ssns_from_anywhere(&mut rng)
            .into_iter()
            .enumerate()
        {
            let context = format!("seed {seed} step {step}");
            match rng.below(8) {
                0 => {
                    let last_ssn = rng.ssn(rq.next_ssn);
                    rq.forward_tsn_for_ordered(last_ssn);
                    slow.forward_tsn(last_ssn);
                }
                1..=2 => {
                    for _ in 0..=rng.below(3) {
                        let tsns = |chunks: Chunks| chunks.chunks.iter().map(|c| c.tsn).collect();
                        assert_eq!(rq.read().map(tsns), slow.read(), "{context}");
                    }
                }
                _ => {}
            }

            let expected = slow.push(chunk.clone(), max_message_size as usize);
            assert_eq!(rq.push(chunk), expected, "{context}");

            let tsns = |set: &Chunks| set.chunks.iter().map(|c| c.tsn).collect::<Vec<_>>();
            let held: Vec<_> = rq.ordered.iter().map(|set| (set.ssn, tsns(set))).collect();
            assert_eq!(held, slow.held(), "{context}");
            assert_eq!(rq.next_ssn, slow.next_ssn, "{context}");
            for (set, (_, chunks)) in rq.ordered.iter().zip(&slow.sets) {
                assert_eq!(
                    set.is_complete(),
                    WalkingOrderedQueue::is_whole(chunks),
                    "{context}"
                );
                assert_eq!(set.n_bytes, set.len(), "{context}");
            }
            let bytes: usize = rq.ordered.iter().map(Chunks::len).sum();
            assert_eq!(rq.get_num_bytes(), bytes, "{context}");
        }
    }
}

#[test]
fn test_ordered_set_is_found_half_the_ssn_space_away() -> Result<()> {
    let fragment = |tsn, ssn, bits: &str| ChunkPayloadData {
        tsn,
        stream_sequence_number: ssn,
        beginning_fragment: bits.contains('B'),
        ending_fragment: bits.contains('E'),
        user_data: Bytes::from_static(b"x"),
        ..Default::default()
    };

    // SSN 0 and SSN 32768 are neither before nor after each other.
    let mut rq = ReassemblyQueue::new(0, 65536);
    assert!(!rq.push(fragment(1, 0, "B"))?);
    assert!(!rq.push(fragment(3, 32768, "B"))?);
    assert!(rq.push(fragment(2, 0, "E"))?);
    assert!(rq.push(fragment(4, 32768, "E"))?);
    assert_eq!(rq.ordered.len(), 2);
    assert_eq!(rq.get_num_bytes(), 4);
    Ok(())
}

/// The work for an ordered fragment must not grow with the messages held.
#[test]
fn test_ordered_fragments_of_many_messages_are_bounded() -> Result<()> {
    use core::time::Duration;
    use std::time::Instant;

    let fragment = |tsn, ssn, bits: &str| ChunkPayloadData {
        tsn,
        stream_sequence_number: ssn,
        beginning_fragment: bits.contains('B'),
        ending_fragment: bits.contains('E'),
        user_data: Bytes::from_static(b"x"),
        ..Default::default()
    };
    let mut rq = ReassemblyQueue::new(0, 65536);

    // Two sets half the SSN space apart leave the sets unsorted. That must
    // not outlast them.
    assert!(!rq.push(fragment(1, 0, "B"))?);
    assert!(!rq.push(fragment(2, 32768, "B"))?);
    rq.forward_tsn_for_ordered(32768);
    rq.forward_tsn_for_ordered(0);
    assert!(rq.ordered.is_empty());

    // The first fragments arrive from the middle SSN outwards, so that new
    // sets go before the first one and after the last one in turn.
    let n = 32768u16;
    let outwards = (0..n / 2).flat_map(|i| [n / 2 + i, n / 2 - 1 - i]);
    let start = Instant::now();
    for i in outwards {
        assert!(!rq.push(fragment(10 + 2 * i as u32, 1 + i, "B"))?);
    }
    for i in (0..n).rev() {
        assert!(rq.push(fragment(11 + 2 * i as u32, 1 + i, "E"))?);
    }
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "{n} messages took {elapsed:?}"
    );
    for i in 0..n {
        assert_eq!(rq.read().map(|message| message.ssn), Some(1 + i));
    }
    assert_eq!(rq.get_num_bytes(), 0);
    Ok(())
}

/// Unordered fragments with TSNs half the TSN space apart, where TSN
/// comparison stops being an order. Messages may then stay incomplete, but
/// the queue must keep its runs and its byte count right.
#[test]
fn test_unordered_runs_hold_for_tsns_from_anywhere() -> Result<()> {
    for seed in 0..300 {
        let mut rng = TestRng::new(seed);
        let mut rq = ReassemblyQueue::new(0, 16);
        let mut sent = alloc::collections::BTreeSet::new();
        let mut read = 0;

        for step in 0..120 {
            let context = format!("seed {seed} step {step}");
            let tsn = (rng.below(4) as u32) << 30 | rng.below(24) as u32;
            if rng.below(10) == 0 {
                rq.forward_tsn_for_unordered(tsn);
            } else if sent.insert(tsn) {
                let _ = rq.push(ChunkPayloadData {
                    tsn,
                    unordered: true,
                    beginning_fragment: rng.below(3) == 0,
                    ending_fragment: rng.below(3) == 0,
                    user_data: Bytes::from(vec![0; 1 + rng.below(3) as usize]),
                    ..Default::default()
                });
            }
            if rng.below(4) == 0 {
                while let Some(message) = rq.read() {
                    assert!(WalkingOrderedQueue::is_whole(&message.chunks), "{context}");
                    read += message.len();
                }
            }

            for run in &rq.unordered_chunks {
                let follows = |pair: &[ChunkPayloadData]| {
                    pair[0].tsn.wrapping_add(1) == pair[1].tsn
                        && !pair[0].ending_fragment
                        && !pair[1].beginning_fragment
                };
                assert!(!run.chunks.is_empty(), "{context}");
                assert!(run.chunks.windows(2).all(follows), "{context}");
                assert!(!run.is_complete(), "{context}");
                assert_eq!(run.n_bytes, run.len(), "{context}");
                assert!(run.n_bytes <= 16, "{context}");
            }
            let runs: usize = rq.unordered_chunks.iter().map(Chunks::len).sum();
            let whole: usize = rq.unordered.iter().map(Chunks::len).sum();
            assert_eq!(rq.get_num_bytes(), runs + whole, "{context}");
        }
        let _ = read;
    }
    Ok(())
}

///////////////////////////////////////////////////////////////////
// runs of unordered fragments
///////////////////////////////////////////////////////////////////

/// An unordered chunk with the bits named in `bits`, "B", "E", "BE" or "".
fn unordered_fragment(tsn: u32, bits: &str, user_data: &'static [u8]) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        unordered: true,
        beginning_fragment: bits.contains('B'),
        ending_fragment: bits.contains('E'),
        user_data: Bytes::from_static(user_data),
        ..Default::default()
    }
}

fn run_tsns(rq: &ReassemblyQueue) -> Vec<Vec<u32>> {
    let tsns = |run: &Chunks| run.chunks.iter().map(|c| c.tsn).collect();
    rq.unordered_chunks.iter().map(tsns).collect()
}

#[test]
fn test_unordered_fragments_join_the_runs_next_to_them() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    assert!(!rq.push(unordered_fragment(12, "", b"ef"))?);
    assert!(!rq.push(unordered_fragment(10, "B", b"ab"))?);
    assert_eq!(run_tsns(&rq), [vec![10], vec![12]]);
    // A fragment on its own takes room for one chunk.
    assert!(
        rq.unordered_chunks
            .iter()
            .all(|run| run.chunks.capacity() == 1)
    );

    // Between two runs: one run is left.
    assert!(!rq.push(unordered_fragment(11, "", b"cd"))?);
    assert_eq!(run_tsns(&rq), [vec![10, 11, 12]]);
    assert_eq!(rq.unordered_chunks[0].n_bytes, 6);

    // After a run, and before one.
    assert!(!rq.push(unordered_fragment(21, "", b"yz"))?);
    assert!(!rq.push(unordered_fragment(20, "B", b"wx"))?);
    assert_eq!(run_tsns(&rq), [vec![10, 11, 12], vec![20, 21]]);

    assert!(rq.push(unordered_fragment(13, "E", b"gh"))?);
    assert_eq!(run_tsns(&rq), [vec![20, 21]]);
    assert_eq!(read_message(&mut rq).as_deref(), Some(&b"abcdefgh"[..]));
    assert_eq!(rq.get_num_bytes(), 4);
    Ok(())
}

#[test]
fn test_unordered_runs_end_at_an_e_bit_and_start_at_a_b_bit() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);

    // TSN 10 ends a message whose beginning is missing; 11 begins the next.
    assert!(!rq.push(unordered_fragment(10, "E", b"ab"))?);
    assert!(!rq.push(unordered_fragment(11, "B", b"cd"))?);
    assert!(!rq.push(unordered_fragment(13, "B", b"gh"))?);
    assert_eq!(run_tsns(&rq), [vec![10], vec![11], vec![13]]);

    // TSN 12 ends the message of 11 and stays out of the one that 13 begins.
    assert!(rq.push(unordered_fragment(12, "E", b"ef"))?);
    assert_eq!(run_tsns(&rq), [vec![10], vec![13]]);
    assert_eq!(read_message(&mut rq).as_deref(), Some(&b"cdef"[..]));
    Ok(())
}

#[test]
fn test_unordered_message_in_one_chunk_skips_the_runs() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 4);

    assert!(!rq.push(unordered_fragment(10, "B", b"ab"))?);
    assert!(!rq.push(unordered_fragment(12, "", b"ef"))?);
    assert!(rq.push(unordered_fragment(11, "BE", b"cd"))?);
    assert_eq!(run_tsns(&rq), [vec![10], vec![12]]);
    assert_eq!(read_message(&mut rq).as_deref(), Some(&b"cd"[..]));

    assert_eq!(
        rq.push(unordered_fragment(20, "BE", b"12345")),
        Err(Error::ErrInboundPacketTooLarge)
    );
    assert_eq!(rq.get_num_bytes(), 4);
    Ok(())
}

#[test]
fn test_unordered_size_limit_counts_both_runs_a_chunk_joins() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 5);

    assert!(!rq.push(unordered_fragment(10, "B", b"ab"))?);
    assert!(!rq.push(unordered_fragment(12, "", b"ef"))?);
    assert_eq!(
        rq.push(unordered_fragment(11, "", b"cd")),
        Err(Error::ErrInboundPacketTooLarge)
    );
    assert_eq!(run_tsns(&rq), [vec![10], vec![12]]);
    assert_eq!(rq.get_num_bytes(), 4);

    // One byte fits, and the message is whole with its last fragment.
    assert!(!rq.push(unordered_fragment(11, "", b"c"))?);
    assert_eq!(
        rq.push(unordered_fragment(13, "E", b"g")),
        Err(Error::ErrInboundPacketTooLarge)
    );
    assert_eq!(run_tsns(&rq), [vec![10, 11, 12]]);
    assert_eq!(rq.get_num_bytes(), 5);
    Ok(())
}

#[test]
fn test_forward_tsn_for_unordered_cuts_the_front_of_a_run() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0, 65536);
    for (tsn, bits) in [(10, "B"), (11, ""), (12, ""), (20, "B"), (21, "")] {
        assert!(!rq.push(unordered_fragment(tsn, bits, b"ab"))?);
    }

    rq.forward_tsn_for_unordered(9);
    assert_eq!(run_tsns(&rq), [vec![10, 11, 12], vec![20, 21]]);

    rq.forward_tsn_for_unordered(11);
    assert_eq!(run_tsns(&rq), [vec![12], vec![20, 21]]);
    assert_eq!(rq.unordered_chunks[0].n_bytes, 2);
    assert_eq!(rq.get_num_bytes(), 6);

    // What is left of the first message cannot become whole any more.
    assert!(!rq.push(unordered_fragment(13, "E", b"cd"))?);
    assert_eq!(run_tsns(&rq), [vec![12, 13], vec![20, 21]]);

    rq.forward_tsn_for_unordered(20);
    assert_eq!(run_tsns(&rq), [vec![21]]);
    assert_eq!(rq.get_num_bytes(), 2);
    Ok(())
}

#[test]
fn test_chunk_set_counts_its_bytes() {
    let fragment = |tsn, n_bytes| make_payload(tsn, n_bytes);
    let mut cset = Chunks::new(
        0,
        PayloadProtocolIdentifier::default(),
        vec![fragment(5, 3)],
    );
    assert_eq!(cset.n_bytes, 3);

    for (tsn, held) in [(7, 7), (4, 8), (6, 11), (5, 11), (7, 11), (8, 16)] {
        cset.push(fragment(tsn, (tsn - 3) as usize));
        assert_eq!(cset.n_bytes, held, "after TSN {tsn}");
        assert_eq!(cset.n_bytes, cset.len());
    }
    let tsns: Vec<u32> = cset.chunks.iter().map(|c| c.tsn).collect();
    assert_eq!(tsns, [4, 5, 6, 7, 8]);
}

///////////////////////////////////////////////////////////////////
// cost per fragment
///////////////////////////////////////////////////////////////////

/// Fragment `i` of one message cut into `n` one-byte fragments.
fn one_byte_fragment(i: u32, n: u32, unordered: bool) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn: 1000 + i,
        unordered,
        beginning_fragment: i == 0,
        ending_fragment: i == n - 1,
        user_data: Bytes::from_static(b"x"),
        ..Default::default()
    }
}

/// The work for one fragment must not grow with the fragments already held.
/// When it did, this took minutes in a debug build.
#[test]
fn test_one_byte_fragments_in_tsn_order_are_bounded() {
    use core::time::Duration;
    use std::time::Instant;

    let n = 65536;
    for unordered in [false, true] {
        let mut rq = ReassemblyQueue::new(0, n);
        let start = Instant::now();
        for i in 0..n {
            let complete = rq.push(one_byte_fragment(i, n, unordered)).unwrap();
            assert_eq!(complete, i == n - 1);
            assert_eq!(rq.is_readable(), complete);
        }
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "unordered {unordered}: {n} fragments took {elapsed:?}"
        );
        assert_eq!(rq.read().unwrap().len(), n as usize);
        assert_eq!(rq.get_num_bytes(), 0);
    }
}

// Run with --release --ignored --nocapture --test-threads=1.
#[test]
#[ignore = "manual reassembly measurement"]
fn measure_one_byte_fragments() {
    use std::time::Instant;

    for n in [16384u32, 32768, 65536] {
        for kind in ["ordered", "unordered"] {
            for arrival in ["in order", "reversed"] {
                let mut rq = ReassemblyQueue::new(0, 65536);
                let start = Instant::now();
                for k in 0..n {
                    let i = if arrival == "reversed" { n - 1 - k } else { k };
                    rq.push(one_byte_fragment(i, n, kind == "unordered"))
                        .unwrap();
                }
                let elapsed = start.elapsed();
                assert_eq!(rq.read().unwrap().len(), n as usize);
                std::println!("{kind} {arrival} n={n}: {elapsed:?}");
            }
        }
    }
}

// Run with --release --ignored --nocapture --test-threads=1.
#[test]
#[ignore = "manual reassembly measurement"]
fn measure_one_byte_first_fragments() {
    use std::time::Instant;

    // Each chunk is the first fragment of its own message, so the queue
    // holds one set or one run per chunk.
    for (kind, n) in [
        ("ordered", 32768u32),
        ("unordered", 32768),
        ("unordered", 262144),
    ] {
        for arrival in ["in order", "towards the middle"] {
            let mut rq = ReassemblyQueue::new(0, 65536);
            let start = Instant::now();
            for k in 0..n {
                let i = match arrival {
                    "in order" => k,
                    _ if k % 2 == 0 => k / 2,
                    _ => n - 1 - k / 2,
                };
                rq.push(ChunkPayloadData {
                    tsn: 1000 + 2 * i,
                    unordered: kind == "unordered",
                    stream_sequence_number: i as u16,
                    beginning_fragment: true,
                    user_data: Bytes::from_static(b"x"),
                    ..Default::default()
                })
                .unwrap();
            }
            let elapsed = start.elapsed();
            assert_eq!(rq.get_num_bytes(), n as usize);
            std::println!("{kind} {arrival} n={n}: {elapsed:?}");
        }
    }
}
