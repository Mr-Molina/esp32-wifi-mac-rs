//! 802.11n TX A-MPDU subframe aggregation, ADDBA initiator, and BlockAck retry engine.

/// A-MPDU delimiter signature byte (IEEE 802.11-2020 Clause 9.7.3).
pub const AMPDU_DELIMITER_SIGNATURE: u8 = 0x4E;

/// Maximum MPDU size supported in a TX BlockAck window slot.
pub const TX_BA_MAX_MPDU: usize = 1600;

/// Errors returned by [`TxBaSession`] and A-MPDU aggregation helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmpduTxError {
    SessionInactive,
    WindowFull,
    MpduTooLarge,
    BufferTooSmall,
    InvalidSequence,
}

/// Computes the IEEE 802.11-2020 Clause 9.7.3 CRC-8 over the first 2 delimiter bytes.
///
/// Uses generator polynomial `D^8 + D^2 + D + 1` (`0xE0` reflected, LSB-first),
/// initial value `0xFF`, and final one's complement (`^ 0xFF`).
#[must_use]
pub const fn ampdu_delimiter_crc8(header: [u8; 2]) -> u8 {
    let mut crc = 0xFFu8;
    let mut byte_idx = 0usize;
    while byte_idx < 2 {
        let mut b = header[byte_idx];
        let mut bit = 0u8;
        while bit < 8 {
            if ((crc ^ b) & 1) != 0 {
                crc = (crc >> 1) ^ 0xE0;
            } else {
                crc >>= 1;
            }
            b >>= 1;
            bit += 1;
        }
        byte_idx += 1;
    }
    crc ^ 0xFF
}

/// Builds a 4-byte IEEE 802.11-2020 Clause 9.7.3 A-MPDU subframe delimiter.
///
/// Format:
/// - Bytes `[0..2]`: EOF/Reserved `[3:0] = 0` | MPDU Length `[15:4]` (little-endian)
/// - Byte `2`: CRC-8 over bytes `[0..2]`
/// - Byte `3`: Delimiter signature `0x4E`
#[must_use]
pub const fn build_ampdu_delimiter(mpdu_len: usize) -> [u8; 4] {
    let len_field = ((mpdu_len as u16) & 0x0FFF) << 4;
    let header = len_field.to_le_bytes();
    let crc = ampdu_delimiter_crc8(header);
    [header[0], header[1], crc, AMPDU_DELIMITER_SIGNATURE]
}

/// Returns the 4-byte-aligned A-MPDU subframe length for an MPDU of `mpdu_len` bytes.
#[must_use]
pub const fn ampdu_subframe_padded_len(mpdu_len: usize) -> usize {
    (4 + mpdu_len + 3) & !3
}

/// Pending MPDU held in a [`TxBaSession`] slot for aggregation or selective retry.
#[derive(Clone, Copy, Debug)]
struct TxBaPendingFrame {
    seq: u16,
    len: u16,
    retries: u8,
    data: [u8; TX_BA_MAX_MPDU],
}

/// Per-TID 802.11n TX BlockAck session and selective retry window.
pub struct TxBaSession<const WIN: usize = 8> {
    active: bool,
    pending_addba: bool,
    tid: u8,
    dialog_token: u8,
    win_start: u16,
    win_size: u8,
    slots: [Option<TxBaPendingFrame>; WIN],
}

impl<const WIN: usize> Default for TxBaSession<WIN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WIN: usize> TxBaSession<WIN> {
    /// Creates an inactive [`TxBaSession`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: false,
            pending_addba: false,
            tid: 0,
            dialog_token: 0,
            win_start: 0,
            win_size: WIN as u8,
            slots: [None; WIN],
        }
    }

    /// Initializes a [`TxBaSession`] directly in-place without stack temporaries.
    ///
    /// # Safety
    /// `ptr` must be non-null, properly aligned, and point to writable memory for `Self`.
    pub unsafe fn init_in_place(ptr: *mut Self) {
        // SAFETY: Caller guarantees `ptr` is valid for writes of `Self`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).active).write(false);
            core::ptr::addr_of_mut!((*ptr).pending_addba).write(false);
            core::ptr::addr_of_mut!((*ptr).tid).write(0);
            core::ptr::addr_of_mut!((*ptr).dialog_token).write(0);
            core::ptr::addr_of_mut!((*ptr).win_start).write(0);
            core::ptr::addr_of_mut!((*ptr).win_size).write(WIN as u8);
            let slots_ptr =
                core::ptr::addr_of_mut!((*ptr).slots).cast::<Option<TxBaPendingFrame>>();
            let mut i = 0;
            while i < WIN {
                slots_ptr.add(i).write(None);
                i += 1;
            }
        }
    }

    /// Starts an `ADDBA Request` negotiation for `tid`.
    pub fn start_negotiation(&mut self, tid: u8, dialog_token: u8, start_seq: u16) {
        self.active = false;
        self.pending_addba = true;
        self.tid = tid & 0x0F;
        self.dialog_token = dialog_token;
        self.win_start = start_seq & 0x0FFF;
        self.win_size = WIN as u8;
        self.slots = [None; WIN];
    }

    /// Processes an incoming `ADDBA Response` for the pending negotiation.
    ///
    /// Returns `true` if the session transitioned to active (`status == 0`).
    pub fn on_addba_resp(&mut self, dialog_token: u8, status: u16, ba_param_set: u16) -> bool {
        if !self.pending_addba || dialog_token != self.dialog_token {
            return false;
        }
        self.pending_addba = false;
        if status != 0 {
            self.active = false;
            return false;
        }
        let resp_tid = ((ba_param_set >> 2) & 0x0F) as u8;
        if resp_tid != self.tid {
            self.active = false;
            return false;
        }
        let peer_win = ((ba_param_set >> 6) & 0x03FF).clamp(1, WIN as u16) as u8;
        self.win_size = peer_win;
        self.active = true;
        true
    }

    /// Activates the TX BA session directly with `tid`, `start_seq`, and `win_size`.
    pub fn activate(&mut self, tid: u8, start_seq: u16, win_size: u8) {
        self.active = true;
        self.pending_addba = false;
        self.tid = tid & 0x0F;
        self.win_start = start_seq & 0x0FFF;
        self.win_size = win_size.clamp(1, WIN as u8);
        self.slots = [None; WIN];
    }

    /// Tears down the TX BA session (e.g. on `DELBA` or disconnect).
    pub fn stop(&mut self) {
        self.active = false;
        self.pending_addba = false;
        self.slots = [None; WIN];
    }

    /// Returns whether the TX BA session is active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns whether an `ADDBA Request` is awaiting response.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        self.pending_addba
    }

    /// Returns the TID associated with this TX BA session.
    #[must_use]
    pub const fn tid(&self) -> u8 {
        self.tid
    }

    /// Returns the current window start sequence number (`SSN`).
    #[must_use]
    pub const fn win_start(&self) -> u16 {
        self.win_start
    }

    /// Returns the negotiated window size.
    #[must_use]
    pub const fn win_size(&self) -> u8 {
        self.win_size
    }

    /// Queues an MPDU with 12-bit sequence number `seq` into the TX BA window.
    pub fn queue_frame(&mut self, seq: u16, mpdu: &[u8]) -> Result<(), AmpduTxError> {
        if !self.active {
            return Err(AmpduTxError::SessionInactive);
        }
        if mpdu.len() > TX_BA_MAX_MPDU || mpdu.len() < 2 {
            return Err(AmpduTxError::MpduTooLarge);
        }
        let seq12 = seq & 0x0FFF;
        let offset = (seq12.wrapping_sub(self.win_start)) & 0x0FFF;
        if offset >= u16::from(self.win_size) {
            return Err(AmpduTxError::WindowFull);
        }
        let slot_idx = (seq12 as usize) % WIN;
        if self.slots[slot_idx].is_some() {
            return Err(AmpduTxError::WindowFull);
        }
        let mut frame = TxBaPendingFrame {
            seq: seq12,
            len: mpdu.len() as u16,
            retries: 0,
            data: [0u8; TX_BA_MAX_MPDU],
        };
        frame.data[..mpdu.len()].copy_from_slice(mpdu);
        self.slots[slot_idx] = Some(frame);
        Ok(())
    }

    /// Assembles all currently queued MPDUs into an A-MPDU in `out`.
    ///
    /// Returns `(total_bytes, subframe_count)`.
    pub fn build_ampdu(&self, out: &mut [u8]) -> Result<(usize, usize), AmpduTxError> {
        if !self.active {
            return Err(AmpduTxError::SessionInactive);
        }
        let mut pos = 0usize;
        let mut count = 0usize;
        for step in 0..u16::from(self.win_size) {
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let slot_idx = (seq as usize) % WIN;
            if let Some(frame) = &self.slots[slot_idx] {
                if frame.seq != seq {
                    continue;
                }
                let mpdu_len = frame.len as usize;
                let subframe_len = ampdu_subframe_padded_len(mpdu_len);
                if pos + subframe_len > out.len() {
                    return Err(AmpduTxError::BufferTooSmall);
                }
                let delim = build_ampdu_delimiter(mpdu_len);
                out[pos..pos + 4].copy_from_slice(&delim);
                out[pos + 4..pos + 4 + mpdu_len].copy_from_slice(&frame.data[..mpdu_len]);
                for pad in &mut out[pos + 4 + mpdu_len..pos + subframe_len] {
                    *pad = 0;
                }
                pos += subframe_len;
                count += 1;
            }
        }
        Ok((pos, count))
    }

    /// Processes a received compressed `BlockAck` bitmap starting at `start_seq`.
    ///
    /// Acknowledged frames are cleared from the window; unacknowledged frames
    /// have their IEEE 802.11 `FC Retry` bit (`0x08` in byte 1) set for
    /// selective retransmission. Returns the number of newly acknowledged frames.
    pub fn process_block_ack(&mut self, start_seq: u16, bitmap: u64) -> usize {
        if !self.active {
            return 0;
        }
        let start12 = start_seq & 0x0FFF;
        let mut acked = 0usize;
        for slot in &mut self.slots {
            if let Some(frame) = slot {
                let diff = (frame.seq.wrapping_sub(start12)) & 0x0FFF;
                if diff < 64 && ((bitmap >> diff) & 1) != 0 {
                    *slot = None;
                    acked += 1;
                } else {
                    frame.data[1] |= 0x08;
                    frame.retries = frame.retries.saturating_add(1);
                }
            }
        }
        // Advance win_start past any cleared leading slots.
        for _ in 0..WIN {
            let slot_idx = (self.win_start as usize) % WIN;
            if self.slots[slot_idx].is_none() {
                self.win_start = (self.win_start + 1) & 0x0FFF;
            } else {
                break;
            }
        }
        acked
    }

    /// Copies the `index`-th unacknowledged MPDU (with `FC Retry = 1`) into `out`.
    ///
    /// Returns `Some((seq, len))` if an unacknowledged frame exists at `index`.
    pub fn next_retry_frame(&self, index: usize, out: &mut [u8]) -> Option<(u16, usize)> {
        if !self.active {
            return None;
        }
        let mut seen = 0usize;
        for step in 0..u16::from(self.win_size) {
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let slot_idx = (seq as usize) % WIN;
            if let Some(frame) = &self.slots[slot_idx] {
                if frame.seq != seq {
                    continue;
                }
                if seen == index {
                    let len = frame.len as usize;
                    if out.len() < len {
                        return None;
                    }
                    out[..len].copy_from_slice(&frame.data[..len]);
                    return Some((frame.seq, len));
                }
                seen += 1;
            }
        }
        None
    }

    /// Returns the number of unacknowledged frames remaining in the window.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_qos_data_mpdu(seq: u16, payload_byte: u8) -> [u8; 32] {
        let mut mpdu = [0u8; 32];
        // Frame Control: Data (type 2), QoS Data (subtype 8) -> 0x88, flags 0x01 (ToDS)
        mpdu[0] = 0x88;
        mpdu[1] = 0x01;
        // Sequence Control: (seq << 4)
        mpdu[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
        mpdu[24..].fill(payload_byte);
        mpdu
    }

    #[test]
    fn test_ampdu_delimiter_crc8_and_signature() {
        let delim = build_ampdu_delimiter(32);
        assert_eq!(delim[3], 0x4E);
        let len_decoded = (u16::from_le_bytes([delim[0], delim[1]]) >> 4) & 0x0FFF;
        assert_eq!(len_decoded, 32);
        assert_eq!(delim[2], ampdu_delimiter_crc8([delim[0], delim[1]]));
        // Zero-length delimiter CRC-8 (IEEE 802.11-2020 Clause 9.7.3: init 0xFF, poly 0xE0, xorout 0xFF)
        let zero_delim = build_ampdu_delimiter(0);
        assert_eq!(zero_delim[0], 0);
        assert_eq!(zero_delim[1], 0);
        assert_ne!(zero_delim[2], 0);
        assert_eq!(zero_delim[3], 0x4E);
    }

    #[test]
    fn test_ampdu_subframe_4byte_padding() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 10, 8);
        let mpdu = [0x88u8; 33];
        session.queue_frame(10, &mpdu).expect("queue");
        let mut out = [0xAAu8; 64];
        let (total_len, count) = session.build_ampdu(&mut out).expect("build");
        assert_eq!(count, 1);
        // 4 (delimiter) + 33 (mpdu) + 3 (pad) = 40
        assert_eq!(total_len, 40);
        assert_eq!(out[3], 0x4E);
        assert_eq!(&out[37..40], &[0, 0, 0]);
    }

    #[test]
    fn test_tx_ampdu_aggregation_and_partial_ba_selective_retry() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 20, 8);

        for seq in 20u16..=23 {
            let mpdu = make_qos_data_mpdu(seq, seq as u8);
            session.queue_frame(seq, &mpdu).expect("queue seq");
        }
        assert_eq!(session.pending_count(), 4);

        let mut ampdu = [0u8; 512];
        let (total_len, count) = session.build_ampdu(&mut ampdu).expect("build ampdu");
        assert_eq!(count, 4);
        // Each subframe: 4-byte delimiter + 32-byte MPDU = 36 bytes (already 4-byte aligned)
        assert_eq!(total_len, 4 * 36);
        for i in 0..4 {
            let off = i * 36;
            assert_eq!(ampdu[off + 3], 0x4E);
            assert_eq!(
                ampdu[off + 2],
                ampdu_delimiter_crc8([ampdu[off], ampdu[off + 1]])
            );
        }

        // Compressed BlockAck bitmap for Seq 20, 21, 23 (bit 0, 1, 3 -> 0b1011)
        let acked = session.process_block_ack(20, 0b1011);
        assert_eq!(acked, 3);
        assert_eq!(session.pending_count(), 1);

        let mut retry_buf = [0u8; 64];
        let (retry_seq, retry_len) = session
            .next_retry_frame(0, &mut retry_buf)
            .expect("Seq 22 must remain for retry");
        assert_eq!(retry_seq, 22);
        assert_eq!(retry_len, 32);
        // FC Retry bit (bit 3 of FC byte 1 = 0x08) must be set.
        assert_ne!(retry_buf[1] & 0x08, 0);
        assert!(session.next_retry_frame(1, &mut retry_buf).is_none());
    }

    #[test]
    fn test_addba_negotiation_lifecycle() {
        let mut session = TxBaSession::<8>::new();
        session.start_negotiation(0, 0x15, 42);
        assert!(session.is_pending());
        assert!(!session.is_active());
        // Wrong dialog token is ignored.
        assert!(!session.on_addba_resp(0x14, 0, 0x0202));
        // Status 0 activates with peer window size.
        assert!(session.on_addba_resp(0x15, 0, (4 << 6) | 0x0002));
        assert!(session.is_active());
        assert_eq!(session.win_size(), 4);
        assert_eq!(session.win_start(), 42);
    }
}
