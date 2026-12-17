use crate::StreamId;
use crate::chunk::chunk_payload_data::{ChunkPayloadData, PayloadProtocolIdentifier};
use crate::error::{Error, Result};
use crate::util::*;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bytes::{Bytes, BytesMut};
use core::sync::atomic::{AtomicUsize, Ordering};

/// A chunk of data from the stream
#[derive(Debug, PartialEq)]
pub struct Chunk {
    /// The contents of the chunk
    pub bytes: Bytes,
}

/// Chunks is a set of chunks that share the same SSN
#[derive(Default, Debug, Clone)]
pub struct Chunks {
    /// used only with the ordered chunks
    pub(crate) ssn: u16,
    pub ppi: PayloadProtocolIdentifier,
    pub chunks: Vec<ChunkPayloadData>,
    offset: usize,
    index: usize,
    /// User data held, counted as chunks are pushed.
    pub(crate) n_bytes: usize,
    /// Places where a chunk does not carry the TSN after the chunk before it.
    n_gaps: usize,
}

impl Chunks {
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        let mut l = 0;
        for c in &self.chunks {
            l += c.user_data.len();
        }
        l
    }

    // Concat all fragments into the buffer
    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        let mut n_written = 0;
        for c in &self.chunks {
            let to_copy = c.user_data.len();
            let n = core::cmp::min(to_copy, buf.len() - n_written);
            buf[n_written..n_written + n].copy_from_slice(&c.user_data[..n]);
            n_written += n;
            if n < to_copy {
                return Err(Error::ErrShortBuffer);
            }
        }
        Ok(n_written)
    }

    pub fn next(&mut self, max_length: usize) -> Option<Chunk> {
        if self.index >= self.chunks.len() {
            return None;
        }

        let mut buf = BytesMut::with_capacity(max_length);

        let mut n_written = 0;
        while self.index < self.chunks.len() {
            let to_copy = self.chunks[self.index].user_data[self.offset..].len();
            let n = core::cmp::min(to_copy, max_length - n_written);
            buf.extend_from_slice(&self.chunks[self.index].user_data[self.offset..self.offset + n]);
            n_written += n;
            if n < to_copy {
                self.offset += n;
                return Some(Chunk {
                    bytes: buf.freeze(),
                });
            }
            self.index += 1;
            self.offset = 0;
        }

        Some(Chunk {
            bytes: buf.freeze(),
        })
    }

    pub(crate) fn new(
        ssn: u16,
        ppi: PayloadProtocolIdentifier,
        chunks: Vec<ChunkPayloadData>,
    ) -> Self {
        let n_bytes = chunks.iter().map(|c| c.user_data.len()).sum();
        let n_gaps = chunks
            .windows(2)
            .filter(|pair| pair[0].tsn.wrapping_add(1) != pair[1].tsn)
            .count();
        Chunks {
            ssn,
            ppi,
            chunks,
            offset: 0,
            index: 0,
            n_bytes,
            n_gaps,
        }
    }

    pub(crate) fn push(&mut self, chunk: ChunkPayloadData) -> bool {
        // insert in TSN order, unless the TSN is already there
        let at = self.chunks.partition_point(|c| sna32lt(c.tsn, chunk.tsn));
        if self.chunks.get(at).is_some_and(|c| c.tsn == chunk.tsn) {
            return false;
        }

        // The gap between the two neighbours goes, and the chunk may leave
        // one on either side.
        let gap = |before: Option<u32>, after: Option<u32>| match (before, after) {
            (Some(before), Some(after)) => usize::from(before.wrapping_add(1) != after),
            _ => 0,
        };
        let before = at.checked_sub(1).map(|i| self.chunks[i].tsn);
        let after = self.chunks.get(at).map(|c| c.tsn);
        let tsn = Some(chunk.tsn);
        self.n_gaps = self.n_gaps + gap(before, tsn) + gap(tsn, after) - gap(before, after);

        self.n_bytes += chunk.user_data.len();
        self.chunks.insert(at, chunk);

        // Check if we now have a complete set
        self.is_complete()
    }

    pub(crate) fn is_complete(&self) -> bool {
        // A complete set begins with a B fragment, ends with an E fragment
        // and each chunk in between carries the TSN after the one before it
        // (RFC 9260 section 3.3.1).
        self.n_gaps == 0
            && self.chunks.first().is_some_and(|c| c.beginning_fragment)
            && self.chunks.last().is_some_and(|c| c.ending_fragment)
    }

    /// Takes the chunk with the highest TSN out again, if that TSN is `tsn`.
    fn take_last(&mut self, tsn: u32) -> Option<ChunkPayloadData> {
        if self.chunks.last()?.tsn != tsn {
            return None;
        }
        let chunk = self.chunks.pop()?;
        if let Some(before) = self.chunks.last() {
            self.n_gaps -= usize::from(before.tsn.wrapping_add(1) != tsn);
        }
        self.n_bytes -= chunk.user_data.len();
        Some(chunk)
    }

    fn is_missing_tsn_at_or_before(&self, cumulative_tsn: u32) -> bool {
        let Some(first) = self.chunks.first() else {
            return false;
        };
        if !first.beginning_fragment && sna32lte(first.tsn.wrapping_sub(1), cumulative_tsn) {
            return true;
        }
        if self.chunks.windows(2).any(|pair| {
            let missing_tsn = pair[0].tsn.wrapping_add(1);
            missing_tsn != pair[1].tsn && sna32lte(missing_tsn, cumulative_tsn)
        }) {
            return true;
        }

        let last = self.chunks.last().expect("a first chunk exists");
        !last.ending_fragment && sna32lte(last.tsn.wrapping_add(1), cumulative_tsn)
    }
}

#[derive(Default, Debug)]
pub(crate) struct ReassemblyQueue {
    pub(crate) si: StreamId,
    pub(crate) next_ssn: u16,
    /// expected SSN for next ordered chunk
    pub(crate) ordered: VecDeque<Chunks>,
    /// Whether `ordered` is sorted by SSN. It is while all its sets lie within
    /// half the SSN space of each other. Past that distance SSN comparison
    /// puts them in a cycle and a binary search can miss a set.
    ordered_is_sorted: bool,
    pub(crate) unordered: VecDeque<Chunks>,
    /// Unordered fragments of messages that are not whole yet, as runs of
    /// consecutive TSNs in TSN order. A run ends at an E fragment and the
    /// next one starts at a B fragment, so a run holds one message at most.
    pub(crate) unordered_chunks: VecDeque<Chunks>,
    pub(crate) n_bytes: usize,
    /// `n_bytes` of this queue and of every queue that shares the counter.
    total_bytes: Option<Arc<AtomicUsize>>,
    /// Number of chunks held.
    pub(crate) n_chunks: usize,
    /// `n_chunks` of this queue and of every queue that shares the counter.
    total_chunks: Option<Arc<AtomicUsize>>,
    pub(crate) max_message_size: u32,
}

impl Drop for ReassemblyQueue {
    fn drop(&mut self) {
        if let Some(total) = &self.total_bytes {
            total.fetch_sub(self.n_bytes, Ordering::Relaxed);
        }
        if let Some(total) = &self.total_chunks {
            total.fetch_sub(self.n_chunks, Ordering::Relaxed);
        }
    }
}

impl ReassemblyQueue {
    /// From RFC 4960 Sec 6.5:
    ///   The Stream Sequence Number in all the streams MUST start from 0 when
    ///   the association is Established.  Also, when the Stream Sequence
    ///   Number reaches the value 65535 the next Stream Sequence Number MUST
    ///   be set to 0.
    pub(crate) fn new(si: StreamId, max_message_size: u32) -> Self {
        ReassemblyQueue {
            si,
            next_ssn: 0, // From RFC 4960 Sec 6.5:
            ordered: VecDeque::new(),
            ordered_is_sorted: true,
            unordered: VecDeque::new(),
            unordered_chunks: VecDeque::new(),
            n_bytes: 0,
            total_bytes: None,
            n_chunks: 0,
            total_chunks: None,
            max_message_size,
        }
    }

    /// Counts the bytes and the chunks of this queue in the totals as well,
    /// so that the owner of several queues knows what they hold together
    /// without asking each.
    pub(crate) fn counted_in(
        mut self,
        total_bytes: Arc<AtomicUsize>,
        total_chunks: Arc<AtomicUsize>,
    ) -> Self {
        debug_assert!(self.n_bytes == 0 && self.total_bytes.is_none());
        self.total_bytes = Some(total_bytes);
        self.total_chunks = Some(total_chunks);
        self
    }

    pub(crate) fn push(&mut self, chunk: ChunkPayloadData) -> Result<bool> {
        if chunk.stream_identifier != self.si {
            return Ok(false);
        }

        let size = chunk.user_data.len();
        let max_size = self.max_message_size as usize;

        if chunk.unordered {
            // A message in one chunk needs no reassembly.
            if chunk.beginning_fragment && chunk.ending_fragment {
                if size > max_size {
                    return Err(Error::ErrInboundPacketTooLarge);
                }
                self.add_num_bytes(size);
                self.add_num_chunks(1);
                self.unordered
                    .push_back(Chunks::new(0, chunk.payload_type, vec![chunk]));
                return Ok(true);
            }

            // The run that ends right before this chunk and the run that
            // starts right after it. The chunk joins them, unless a B or E
            // bit says that a message begins or ends in between.
            let runs = &self.unordered_chunks;
            let at = runs.partition_point(|run| sna32lt(run.chunks[0].tsn, chunk.tsn));
            let joins_previous = !chunk.beginning_fragment
                && at.checked_sub(1).is_some_and(|previous| {
                    let last = runs[previous].chunks.last().expect("a run holds a chunk");
                    !last.ending_fragment && last.tsn.wrapping_add(1) == chunk.tsn
                });
            let joins_next = !chunk.ending_fragment
                && runs.get(at).is_some_and(|next| {
                    let first = &next.chunks[0];
                    !first.beginning_fragment && chunk.tsn.wrapping_add(1) == first.tsn
                });

            // Check if adding this chunk would exceed limit for unordered
            let mut message_size = size;
            if joins_previous {
                message_size += runs[at - 1].n_bytes;
            }
            if joins_next {
                message_size += runs[at].n_bytes;
            }
            if message_size > max_size {
                return Err(Error::ErrInboundPacketTooLarge);
            }
            self.add_num_bytes(size);
            self.add_num_chunks(1);

            // From here on `at` is the run that takes the chunk.
            let runs = &mut self.unordered_chunks;
            let at = if joins_previous { at - 1 } else { at };
            if joins_previous || joins_next {
                runs[at].push(chunk);
            } else {
                runs.insert(at, Chunks::new(0, chunk.payload_type, vec![chunk]));
            }
            if joins_previous && joins_next {
                let next = runs.remove(at + 1).expect("the run after the chunk");
                runs[at].n_bytes += next.n_bytes;
                runs[at].chunks.extend(next.chunks);
            }

            // A run from a B fragment to an E fragment is a whole message.
            if !runs[at].is_complete() {
                return Ok(false);
            }
            let mut message = runs.remove(at).expect("the run of the chunk");
            message.ppi = message.chunks[0].payload_type;
            self.unordered.push_back(message);

            Ok(true)
        } else {
            // The chunk set of this SSN, or the place for a new one. A
            // binary search finds the set while the sets are sorted. When
            // they are not, every set is looked at.
            let ssn = chunk.stream_sequence_number;
            if self.ordered.is_empty() {
                self.ordered_is_sorted = true;
            }
            let at = self.ordered.partition_point(|s| sna16lt(s.ssn, ssn));
            let found = if self.ordered_is_sorted {
                Some(at).filter(|&at| self.ordered.get(at).is_some_and(|s| s.ssn == ssn))
            } else {
                self.ordered.iter().position(|s| s.ssn == ssn)
            };

            // Check if adding this chunk would exceed limit for ordered
            let held = found.map_or(0, |at| self.ordered[at].n_bytes);
            if held + size > max_size {
                return Err(Error::ErrInboundPacketTooLarge);
            }

            // This is an ordered chunk
            if sna16lt(ssn, self.next_ssn) {
                return Ok(false);
            }

            self.add_num_bytes(size);
            self.add_num_chunks(1);

            let at = found.unwrap_or_else(|| {
                // The sets stay sorted when the new SSN is less than half
                // the SSN space after the first one or before the last one.
                let near = |from: u16, to: u16| to.wrapping_sub(from) < 1 << 15;
                if let (Some(first), Some(last)) = (self.ordered.front(), self.ordered.back()) {
                    self.ordered_is_sorted &= near(first.ssn, ssn) || near(ssn, last.ssn);
                }
                self.ordered
                    .insert(at, Chunks::new(ssn, chunk.payload_type, vec![]));
                at
            });

            Ok(self.ordered[at].push(chunk))
        }
    }

    pub(crate) fn is_readable(&self) -> bool {
        // Check unordered first
        if !self.unordered.is_empty() {
            // The chunk sets in r.unordered should all be complete.
            return true;
        }

        // Check ordered sets
        if !self.ordered.is_empty() {
            let cset = &self.ordered[0];
            if cset.is_complete() && sna16lte(cset.ssn, self.next_ssn) {
                return true;
            }
        }
        false
    }

    pub(crate) fn read(&mut self) -> Option<Chunks> {
        // Check unordered first
        let chunks = if !self.unordered.is_empty() {
            self.unordered.pop_front()?
        } else if !self.ordered.is_empty() {
            // Now, check ordered
            let chunks = &self.ordered[0];
            if !chunks.is_complete() {
                return None;
            }
            if sna16gt(chunks.ssn, self.next_ssn) {
                return None;
            }
            if chunks.ssn == self.next_ssn {
                self.next_ssn = self.next_ssn.wrapping_add(1);
            }
            self.ordered.pop_front()?
        } else {
            return None;
        };

        self.subtract_num_bytes(chunks.len());
        self.subtract_num_chunks(chunks.chunks.len());

        Some(chunks)
    }

    /// Use last_ssn to locate a chunkSet then remove it if the set has
    /// not been complete
    pub(crate) fn forward_tsn_for_ordered(&mut self, last_ssn: u16) {
        let num_bytes = self
            .ordered
            .iter()
            .filter(|s| sna16lte(s.ssn, last_ssn) && !s.is_complete())
            .fold(0, |n, s| {
                n + s.chunks.iter().fold(0, |acc, c| acc + c.user_data.len())
            });
        self.subtract_num_bytes(num_bytes);
        let num_chunks = self
            .ordered
            .iter()
            .filter(|s| sna16lte(s.ssn, last_ssn) && !s.is_complete())
            .map(|s| s.chunks.len())
            .sum();
        self.subtract_num_chunks(num_chunks);

        self.ordered
            .retain(|s| !sna16lte(s.ssn, last_ssn) || s.is_complete());

        // Finally, forward next_ssn
        if sna16lte(self.next_ssn, last_ssn) {
            self.next_ssn = last_ssn.wrapping_add(1);
        }
    }

    /// Apply an ordered Forward-TSN retained across a stream reset without
    /// crossing into messages whose TSNs are newer than its cumulative point.
    /// Returns the TSNs of the chunks it removed.
    pub(crate) fn forward_tsn_for_ordered_bounded(
        &mut self,
        last_ssn: u16,
        new_cumulative_tsn: u32,
    ) -> Vec<u32> {
        let first_unaffected_ssn = self
            .ordered
            .iter()
            .filter(|chunks| {
                sna16lte(chunks.ssn, last_ssn)
                    && if chunks.is_complete() {
                        chunks
                            .chunks
                            .iter()
                            .any(|chunk| sna32gt(chunk.tsn, new_cumulative_tsn))
                    } else {
                        !chunks.is_missing_tsn_at_or_before(new_cumulative_tsn)
                    }
            })
            .map(|chunks| chunks.ssn)
            .reduce(|first, candidate| {
                if sna16lt(candidate, first) {
                    candidate
                } else {
                    first
                }
            });

        let is_abandoned_partial = |chunks: &&Chunks| {
            sna16lte(chunks.ssn, last_ssn)
                && !chunks.is_complete()
                && chunks.is_missing_tsn_at_or_before(new_cumulative_tsn)
        };
        let mut removed_tsns = vec![];
        let num_bytes = self
            .ordered
            .iter()
            .filter(is_abandoned_partial)
            .flat_map(|chunks| chunks.chunks.iter())
            .inspect(|chunk| removed_tsns.push(chunk.tsn))
            .map(|chunk| chunk.user_data.len())
            .sum();
        self.subtract_num_bytes(num_bytes);
        let num_chunks = self
            .ordered
            .iter()
            .filter(is_abandoned_partial)
            .map(|chunks| chunks.chunks.len())
            .sum();
        self.subtract_num_chunks(num_chunks);
        self.ordered.retain(|chunks| {
            !sna16lte(chunks.ssn, last_ssn)
                || chunks.is_complete()
                || !chunks.is_missing_tsn_at_or_before(new_cumulative_tsn)
        });

        let next_ssn = first_unaffected_ssn.unwrap_or_else(|| last_ssn.wrapping_add(1));
        if sna16lt(self.next_ssn, next_ssn) {
            self.next_ssn = next_ssn;
        }
        removed_tsns
    }

    /// The highest prefix of an ambiguous deferred ordered skip that has
    /// enough TSN context to advance without overtaking a missing successor.
    pub(crate) fn applicable_forward_tsn_for_ordered_bounded(
        &self,
        last_ssn: u16,
        new_cumulative_tsn: u32,
        peer_last_tsn: u32,
    ) -> Option<u16> {
        if sna16gt(self.next_ssn, last_ssn) {
            return Some(last_ssn);
        }

        let is_covered = |chunks: &Chunks| {
            if chunks.is_complete() {
                chunks
                    .chunks
                    .iter()
                    .all(|chunk| sna32lte(chunk.tsn, new_cumulative_tsn))
            } else {
                chunks.is_missing_tsn_at_or_before(new_cumulative_tsn)
            }
        };
        if self.ordered.iter().any(|chunks| {
            chunks.ssn == last_ssn && (chunks.ssn == self.next_ssn || is_covered(chunks))
        }) {
            return Some(last_ssn);
        }

        let has_resolved_later_tsn = self
            .ordered
            .iter()
            .filter(|chunks| chunks.ssn == last_ssn || sna16gt(chunks.ssn, last_ssn))
            .flat_map(|chunks| chunks.chunks.iter())
            .map(|chunk| chunk.tsn)
            .reduce(|first, candidate| {
                if sna32lt(candidate, first) {
                    candidate
                } else {
                    first
                }
            })
            .is_some_and(|first_tsn| sna32lte(first_tsn, peer_last_tsn));
        if has_resolved_later_tsn {
            return Some(last_ssn);
        }

        self.ordered
            .iter()
            .filter(|chunks| {
                (chunks.ssn == self.next_ssn || sna16gt(chunks.ssn, self.next_ssn))
                    && sna16lt(chunks.ssn, last_ssn)
                    && (is_covered(chunks)
                        || chunks
                            .chunks
                            .first()
                            .is_some_and(|chunk| sna32lte(chunk.tsn, peer_last_tsn)))
            })
            .map(|chunks| chunks.ssn)
            .reduce(|last, candidate| {
                if sna16gt(candidate, last) {
                    candidate
                } else {
                    last
                }
            })
    }

    /// Remove all fragments in the unordered sets that contains chunks
    /// equal to or older than `new_cumulative_tsn`.
    /// We know all sets in the r.unordered are complete ones.
    /// Just remove chunks that are equal to or older than new_cumulative_tsn
    /// from the unordered_chunks. Returns the TSNs of the chunks it removed.
    pub(crate) fn forward_tsn_for_unordered(&mut self, new_cumulative_tsn: u32) -> Vec<u32> {
        let mut removed_tsns = vec![];
        // The runs are in TSN order, so these chunks are at the front.
        while let Some(run) = self.unordered_chunks.front_mut() {
            let n_chunks = run
                .chunks
                .partition_point(|c| sna32lte(c.tsn, new_cumulative_tsn));
            let n_bytes = run
                .chunks
                .drain(..n_chunks)
                .inspect(|c| removed_tsns.push(c.tsn))
                .map(|c| c.user_data.len())
                .sum();
            run.n_bytes -= n_bytes;
            let emptied = run.chunks.is_empty();
            self.subtract_num_bytes(n_bytes);
            self.subtract_num_chunks(n_chunks);
            if !emptied {
                break;
            }
            self.unordered_chunks.pop_front();
        }
        removed_tsns
    }

    fn add_num_bytes(&mut self, n_bytes: usize) {
        self.n_bytes += n_bytes;
        if let Some(total) = &self.total_bytes {
            total.fetch_add(n_bytes, Ordering::Relaxed);
        }
    }

    /// Gives up one unread chunk and returns the size of its user data. The
    /// chunk has to carry the highest TSN held of its message, which it does
    /// when chunks are given up from the highest TSN down. `None` if it is
    /// not held that way. Complete unordered messages are left alone, they
    /// are ready to read.
    pub(crate) fn evict(&mut self, tsn: u32, ssn: u16, unordered: bool) -> Option<usize> {
        let (sets, at) = if unordered {
            // The last run that starts at or before this TSN.
            let runs = &mut self.unordered_chunks;
            let after = runs.partition_point(|run| sna32lte(run.chunks[0].tsn, tsn));
            (runs, after.checked_sub(1)?)
        } else {
            // As in `push`, every set is looked at when they are not sorted.
            let at = if self.ordered_is_sorted {
                self.ordered.partition_point(|s| sna16lt(s.ssn, ssn))
            } else {
                self.ordered.iter().position(|s| s.ssn == ssn)?
            };
            (&mut self.ordered, at)
        };
        let set = sets.get_mut(at).filter(|s| unordered || s.ssn == ssn)?;
        let size = set.take_last(tsn)?.user_data.len();
        if set.chunks.is_empty() {
            sets.remove(at);
        }
        self.subtract_num_bytes(size);
        self.subtract_num_chunks(1);
        Some(size)
    }

    pub(crate) fn subtract_num_bytes(&mut self, n_bytes: usize) {
        let n_bytes = n_bytes.min(self.n_bytes);
        self.n_bytes -= n_bytes;
        if let Some(total) = &self.total_bytes {
            total.fetch_sub(n_bytes, Ordering::Relaxed);
        }
    }

    pub(crate) fn get_num_bytes(&self) -> usize {
        self.n_bytes
    }

    fn add_num_chunks(&mut self, n_chunks: usize) {
        self.n_chunks += n_chunks;
        if let Some(total) = &self.total_chunks {
            total.fetch_add(n_chunks, Ordering::Relaxed);
        }
    }

    fn subtract_num_chunks(&mut self, n_chunks: usize) {
        let n_chunks = n_chunks.min(self.n_chunks);
        self.n_chunks -= n_chunks;
        if let Some(total) = &self.total_chunks {
            total.fetch_sub(n_chunks, Ordering::Relaxed);
        }
    }
}
