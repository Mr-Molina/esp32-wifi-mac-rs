//! 802.11n BlockAck RX reorder buffer and 64-PN sliding CCMP replay window.

/// Maximum Ethernet frame length buffered in an RX BlockAck reorder slot.
pub const BA_MAX_ETH_FRAME: usize = 1536;

/// Default maximum age (in milliseconds) before a stalled BA gap is flushed.
pub const BA_STALL_TIMEOUT_MS: u64 = 100;

/// Sliding 64-PN CCMP replay detection window for QoS / BlockAck RX.
///
/// Tracks the highest accepted 48-bit packet number (`max_pn`) and a 64-bit
/// bitmap of recently accepted PNs `[max_pn - 63 ..= max_pn]` where bit `0`
/// corresponds to `max_pn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CcmpReplayWindow64 {
    max_pn: u64,
    bitmap: u64,
}

impl Default for CcmpReplayWindow64 {
    fn default() -> Self {
        Self::new()
    }
}

impl CcmpReplayWindow64 {
    /// Creates an empty replay window (no PNs accepted yet).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_pn: 0,
            bitmap: 0,
        }
    }

    /// Resets the replay window (for example, on key install or disconnect).
    pub fn reset(&mut self) {
        self.max_pn = 0;
        self.bitmap = 0;
    }

    /// Returns the highest accepted packet number, or `0` if none accepted.
    #[must_use]
    pub const fn max_pn(&self) -> u64 {
        self.max_pn
    }

    /// Checks whether `pn` is acceptable (not a replay and not older than
    /// `max_pn - 63`), and if so records it in the sliding window.
    pub fn check_and_accept(&mut self, pn: u64) -> bool {
        if pn == 0 {
            return false;
        }
        if self.bitmap == 0 && self.max_pn == 0 {
            self.max_pn = pn;
            self.bitmap = 1;
            return true;
        }
        if pn > self.max_pn {
            let shift = pn - self.max_pn;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_pn = pn;
            return true;
        }
        let diff = self.max_pn - pn;
        if diff >= 64 {
            return false;
        }
        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }
}

/// Decapsulated Ethernet frame held in an [`RxBaSession`] reorder slot.
#[derive(Clone, Copy, Debug)]
pub struct BaBufferedFrame {
    pub seq: u16,
    pub len: u16,
    pub rx_ms: u64,
    pub data: [u8; BA_MAX_ETH_FRAME],
}

/// Outcome of inserting an in-order or out-of-order frame into [`RxBaSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaInsertResult {
    /// Frame is `win_start` (or session is inactive): caller should deliver immediately.
    DeliverNow,
    /// Frame was buffered in the reorder window; caller must not deliver yet.
    Buffered,
    /// Frame was a duplicate or behind `win_start`; caller should drop it.
    DropDuplicate,
}

/// Per-TID 802.11n BlockAck RX reorder buffer.
pub struct RxBaSession<const WIN: usize = 8> {
    active: bool,
    tid: u8,
    win_start: u16,
    win_size: u8,
    flush_until: Option<u16>,
    slots: [Option<BaBufferedFrame>; WIN],
}

impl<const WIN: usize> Default for RxBaSession<WIN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WIN: usize> RxBaSession<WIN> {
    /// Creates an inactive [`RxBaSession`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: false,
            tid: 0,
            win_start: 0,
            win_size: WIN as u8,
            flush_until: None,
            slots: [const { None }; WIN],
        }
    }

    /// Returns `true` if a BlockAck RX session is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the negotiated TID.
    #[must_use]
    pub const fn tid(&self) -> u8 {
        self.tid
    }

    /// Returns the current window start sequence number (`0..4096`).
    #[must_use]
    pub const fn win_start(&self) -> u16 {
        self.win_start
    }

    /// Returns the negotiated window size.
    #[must_use]
    pub const fn win_size(&self) -> u8 {
        self.win_size
    }

    /// Starts or resets an RX BlockAck session from an `ADDBA Request`.
    pub fn start(&mut self, tid: u8, ssn: u16, win_size: u8) {
        self.clear_slots();
        self.active = true;
        self.tid = tid & 0x0F;
        self.win_start = ssn & 0x0FFF;
        let clamped = if win_size == 0 {
            WIN
        } else {
            usize::from(win_size).min(WIN)
        };
        self.win_size = clamped as u8;
        self.flush_until = None;
    }

    /// Tears down the RX BlockAck session (e.g. on `DELBA` or disconnect),
    /// scheduling any buffered frames to flush in sequence order.
    pub fn stop(&mut self) {
        if !self.active {
            return;
        }
        self.schedule_flush_all();
        self.active = false;
    }

    /// Immediately resets the session and discards all buffered frames.
    pub fn reset(&mut self) {
        self.clear_slots();
        self.active = false;
        self.tid = 0;
        self.win_start = 0;
        self.win_size = WIN as u8;
        self.flush_until = None;
    }

    fn clear_slots(&mut self) {
        self.slots.fill(None);
    }

    fn schedule_flush_all(&mut self) {
        let mut furthest: Option<u16> = None;
        for slot in self.slots.iter().flatten() {
            let diff = slot.seq.wrapping_sub(self.win_start) & 0x0FFF;
            if diff < 2048 {
                let end = (slot.seq.wrapping_add(1)) & 0x0FFF;
                let replace = match furthest {
                    None => true,
                    Some(prev) => {
                        let prev_diff = prev.wrapping_sub(self.win_start) & 0x0FFF;
                        diff >= prev_diff
                    }
                };
                if replace {
                    furthest = Some(end);
                }
            }
        }
        if let Some(end) = furthest {
            self.flush_until = Some(end);
        }
    }

    /// Processes an incoming decrypted Ethernet frame for `(tid, seq)` at `now_ms`.
    pub fn insert_or_deliver(
        &mut self,
        tid: u8,
        seq: u16,
        eth_frame: &[u8],
        now_ms: u64,
    ) -> BaInsertResult {
        if !self.active || (tid & 0x0F) != self.tid {
            return BaInsertResult::DeliverNow;
        }
        let seq = seq & 0x0FFF;
        let diff = seq.wrapping_sub(self.win_start) & 0x0FFF;

        // Behind window start in 12-bit modular arithmetic.
        if diff >= 2048 {
            return BaInsertResult::DropDuplicate;
        }

        if diff == 0 {
            let idx = usize::from(self.win_start) % WIN;
            self.slots[idx] = None;
            self.win_start = (self.win_start + 1) & 0x0FFF;
            return BaInsertResult::DeliverNow;
        }

        let win = u16::from(self.win_size.max(1));
        if diff < win {
            if eth_frame.len() > BA_MAX_ETH_FRAME {
                return BaInsertResult::DeliverNow;
            }
            let idx = usize::from(seq) % WIN;
            if let Some(existing) = &self.slots[idx] {
                if existing.seq == seq {
                    return BaInsertResult::DropDuplicate;
                }
            }
            let mut data = [0u8; BA_MAX_ETH_FRAME];
            data[..eth_frame.len()].copy_from_slice(eth_frame);
            self.slots[idx] = Some(BaBufferedFrame {
                seq,
                len: eth_frame.len() as u16,
                rx_ms: now_ms,
                data,
            });
            return BaInsertResult::Buffered;
        }

        // Beyond window: advance window start so `seq` becomes the new upper edge
        // and flush any buffered frames that fall before the new `win_start`.
        let new_start = seq.wrapping_sub(win - 1) & 0x0FFF;
        self.flush_until = Some(new_start);
        if eth_frame.len() <= BA_MAX_ETH_FRAME {
            let idx = usize::from(seq) % WIN;
            let mut data = [0u8; BA_MAX_ETH_FRAME];
            data[..eth_frame.len()].copy_from_slice(eth_frame);
            self.slots[idx] = Some(BaBufferedFrame {
                seq,
                len: eth_frame.len() as u16,
                rx_ms: now_ms,
                data,
            });
            BaInsertResult::Buffered
        } else {
            BaInsertResult::DeliverNow
        }
    }

    /// Advances `win_start` in response to a BlockAckReq (`BAR`) with `ssn`,
    /// scheduling any buffered frames behind `ssn` to be flushed in order.
    pub fn on_bar(&mut self, tid: u8, ssn: u16) {
        if !self.active || (tid & 0x0F) != self.tid {
            return;
        }
        let ssn = ssn & 0x0FFF;
        let diff = ssn.wrapping_sub(self.win_start) & 0x0FFF;
        if diff > 0 && diff < 2048 {
            self.flush_until = Some(ssn);
        }
    }

    /// Checks for buffered frames aged at least `max_age_ms` and schedules
    /// flushing past the aged gap(s) in exact sequence order.
    pub fn flush_aged(&mut self, now_ms: u64, max_age_ms: u64) {
        if !self.active {
            return;
        }
        let win = usize::from(self.win_size.max(1));
        let mut furthest_aged: Option<u16> = None;
        for offset in 0..win {
            let seq = (self.win_start + offset as u16) & 0x0FFF;
            let idx = usize::from(seq) % WIN;
            if let Some(frame) = &self.slots[idx] {
                if frame.seq == seq && now_ms.saturating_sub(frame.rx_ms) >= max_age_ms {
                    furthest_aged = Some((seq + 1) & 0x0FFF);
                }
            }
        }
        if let Some(end) = furthest_aged {
            self.flush_until = Some(end);
        }
    }

    /// Pops the next ready Ethernet frame in exact sequence order into `eth_out`.
    pub fn pop_ready(&mut self, eth_out: &mut [u8]) -> Option<usize> {
        while let Some(target) = self.flush_until {
            if self.win_start == target {
                self.flush_until = None;
                break;
            }
            let idx = usize::from(self.win_start) % WIN;
            let taken = self.slots[idx].take();
            self.win_start = (self.win_start + 1) & 0x0FFF;
            if let Some(frame) = taken {
                let len = usize::from(frame.len);
                if eth_out.len() >= len {
                    eth_out[..len].copy_from_slice(&frame.data[..len]);
                    return Some(len);
                }
            }
        }

        let idx = usize::from(self.win_start) % WIN;
        if let Some(frame) = &self.slots[idx] {
            if frame.seq == self.win_start {
                let len = usize::from(frame.len);
                if eth_out.len() >= len {
                    eth_out[..len].copy_from_slice(&frame.data[..len]);
                    self.slots[idx] = None;
                    self.win_start = (self.win_start + 1) & 0x0FFF;
                    return Some(len);
                }
                return None;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ba_reorder_and_ccmp_window64_review_focus_1() {
        let mut replay = CcmpReplayWindow64::new();
        let mut ba: RxBaSession<8> = RxBaSession::new();
        ba.start(0, 100, 8);

        let mut delivered = [0u16; 8];
        let mut d_cnt = 0usize;
        let mut out = [0u8; 64];

        // 1. Seq 100 (PN 10) -> passes replay, delivers immediately.
        assert!(replay.check_and_accept(10));
        let f100 = [0x64u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 100, &f100, 10),
            BaInsertResult::DeliverNow
        );
        delivered[d_cnt] = 100;
        d_cnt += 1;

        // 2. Seq 102 (PN 12) -> passes replay, buffers (gap at 101).
        assert!(replay.check_and_accept(12));
        let f102 = [0x66u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 102, &f102, 12),
            BaInsertResult::Buffered
        );
        assert_eq!(ba.pop_ready(&mut out), None);

        // 3. Retransmitted Seq 101 (PN 11) -> passes CcmpReplayWindow64; duplicate PN 11 fails!
        assert!(replay.check_and_accept(11));
        assert!(!replay.check_and_accept(11));
        let f101 = [0x65u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 101, &f101, 14),
            BaInsertResult::DeliverNow
        );
        delivered[d_cnt] = 101;
        d_cnt += 1;
        while let Some(len) = ba.pop_ready(&mut out) {
            assert_eq!(len, 32);
            assert_eq!(out[0], 0x66);
            delivered[d_cnt] = 102;
            d_cnt += 1;
        }
        assert_eq!(&delivered[..d_cnt], &[100, 101, 102]);
        assert_eq!(ba.win_start(), 103);

        // 4. BAR(ssn = 104) advances window past gap 103 and flushes 104 if buffered;
        //    then 100 ms stall flushes aged gap 105 cleanly.
        let f105 = [0x69u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 105, &f105, 50),
            BaInsertResult::Buffered
        );
        ba.on_bar(0, 104);
        assert_eq!(ba.pop_ready(&mut out), None);
        assert_eq!(ba.win_start(), 104);

        ba.flush_aged(150, BA_STALL_TIMEOUT_MS);
        let len = ba.pop_ready(&mut out).expect("100 ms stall flushes 105");
        assert_eq!(len, 32);
        assert_eq!(out[0], 0x69);
        assert_eq!(ba.win_start(), 106);

        ba.stop();
        assert!(!ba.is_active());
    }
}
