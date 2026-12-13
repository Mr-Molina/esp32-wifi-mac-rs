//! Full bidirectional ESP-NOW V1/V2 protocol support (`esp-now` feature).
//!
//! Provides peer table management, PMK/LMK key derivation (`AES-128-ECB(pmk, lmk)`),
//! CCMP-128 encryption and per-peer PN replay protection, unicast `wait_ack` retry
//! handling with [`EspNowSendCallback`], V1 (`<= 250 B`) / V2 (`<= 1470 B`) Action
//! frame parsing/building (`OUI 18:FE:34`, type `4`), [`EspNowRecvCallback`] +
//! bounded RX ring dispatch, and wake-window duty cycling.

use esp32_wpa2::crypto::aes::Aes128Key;
use esp32_wpa2::crypto::ccm::{aes_ccm_ae, ccmp_aad_nonce, ccmp_decrypt_frame};

use crate::ba_reorder::CcmpReplayWindow64;
use crate::lmac_mmio::VifId;
use crate::regs::WifiPhyRate;

/// Default maximum number of ESP-NOW peers supported by [`EspNowManager`].
pub const ESPNOW_MAX_PEERS: usize = 20;

/// Maximum ESP-NOW V1 payload length in bytes.
pub const ESPNOW_MAX_DATA_LEN_V1: usize = 250;

/// Maximum ESP-NOW V2 payload length in bytes.
pub const ESPNOW_MAX_DATA_LEN_V2: usize = 1470;

/// Maximum retry count for unicast ESP-NOW frames awaiting hardware ACK.
pub const ESPNOW_DEFAULT_MAX_RETRIES: u8 = 3;

/// Espressif OUI used in ESP-NOW Vendor-Specific Action frames.
pub const ESPNOW_OUI: [u8; 3] = [0x18, 0xFE, 0x34];

/// 802.11 Management Action category for Vendor-Specific frames.
pub const ESPNOW_ACTION_CATEGORY: u8 = 127;

/// Espressif Vendor-Specific Action type byte for ESP-NOW.
pub const ESPNOW_TYPE: u8 = 4;

/// Bounded RX queue capacity in [`EspNowManager`].
pub const ESPNOW_RX_RING_CAP: usize = 4;

/// Maximum serialized ESP-NOW MPDU size (24 MAC + 8 CCMP IV + 6 Action hdr + 1470 V2 + 8 MIC).
pub const ESPNOW_MAX_MPDU_LEN: usize = 24 + 8 + 6 + ESPNOW_MAX_DATA_LEN_V2 + 8;

const CCMP_HDR_LEN: usize = 8;
const CCMP_MIC_LEN: usize = 8;
const MAC_HDR_LEN: usize = 24;
const ACTION_BODY_HDR_LEN: usize = 6; // cat(1) + oui(3) + type(1) + version(1)

/// ESP-NOW protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EspNowVersion {
    /// ESP-NOW V1 (`<= 250` bytes payload).
    V1 = 1,
    /// ESP-NOW V2 (`<= 1470` bytes payload).
    V2 = 2,
}

/// Transmission status reported to [`EspNowSendCallback`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EspNowSendStatus {
    /// Frame was acknowledged (unicast ACK received or broadcast transmitted).
    Success = 0,
    /// Frame transmission failed after exhausting retries.
    Fail = 1,
}

/// Callback invoked when an ESP-NOW frame is received.
pub type EspNowRecvCallback = fn(src_mac: [u8; 6], data: &[u8], rssi: i8);

/// Callback invoked when an ESP-NOW frame transmission completes.
pub type EspNowSendCallback = fn(dst_mac: [u8; 6], status: EspNowSendStatus);

/// Peer configuration entry stored in [`EspNowManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EspNowPeer {
    /// Peer 6-byte MAC address.
    pub mac: [u8; 6],
    /// Operating Wi-Fi channel (`0` = current channel).
    pub channel: u8,
    /// Local interface used to communicate with this peer.
    pub ifidx: VifId,
    /// Optional 16-byte Local Master Key (LMK) for CCMP-128 encryption.
    pub lmk: Option<[u8; 16]>,
    /// PHY transmission rate for frames sent to this peer.
    pub rate: WifiPhyRate,
}

/// Errors returned by [`EspNowManager`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspNowError {
    /// Peer table is full (`MAX_PEERS` reached).
    PeerTableFull,
    /// Peer with the same MAC address already exists.
    PeerAlreadyExists,
    /// Peer MAC address was not found in the peer table.
    PeerNotFound,
    /// Payload length is zero or exceeds [`ESPNOW_MAX_DATA_LEN_V2`].
    InvalidPayloadLength,
    /// Invalid MAC address (e.g. all-zero).
    InvalidMac,
    /// CCMP encryption or decryption/authentication failed.
    CryptoError,
    /// Encrypted frame failed the per-peer 64-PN replay window check.
    ReplayDetected,
    /// Encrypted frame received from an unknown or unencrypted peer.
    NotEncryptedPeer,
    /// Unencrypted frame received from a peer configured with an LMK.
    UnencryptedFromEncryptedPeer,
    /// Frame is not a valid ESP-NOW Vendor-Specific Action frame.
    MalformedFrame,
    /// Output buffer is too small for the serialized frame.
    BufferTooSmall,
}

/// Decoded ESP-NOW packet stored in the bounded RX ring.
#[derive(Clone, Copy, Debug)]
pub struct EspNowRxPacket {
    /// Source peer MAC address.
    pub src_mac: [u8; 6],
    /// Received signal strength in dBm.
    pub rssi: i8,
    /// ESP-NOW protocol version (`V1` or `V2`).
    pub version: EspNowVersion,
    /// Valid payload byte count (`<= ESPNOW_MAX_DATA_LEN_V2`).
    pub len: u16,
    /// Payload bytes (`&data[..len as usize]`).
    pub data: [u8; ESPNOW_MAX_DATA_LEN_V2],
}

impl EspNowRxPacket {
    /// Returns the valid payload slice.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        let len = usize::from(self.len).min(ESPNOW_MAX_DATA_LEN_V2);
        &self.data[..len]
    }
}

/// Action returned by [`EspNowManager::on_tx_complete`] for pending unicast retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspNowTxCompleteAction {
    /// No pending ESP-NOW frame or transmission finished (callback already invoked).
    Done,
    /// Unicast ACK was not received and retries remain; caller should retransmit.
    Retry {
        /// Destination MAC address.
        dst_mac: [u8; 6],
        /// PHY rate to use for the retry.
        rate: WifiPhyRate,
        /// Valid MPDU length in the pending TX buffer.
        len: usize,
    },
}

/// Wake-window duty-cycling configuration for power-constrained ESP-NOW nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EspNowWakeWindow {
    /// Duty cycle period in milliseconds (`0` = always awake).
    pub interval_ms: u32,
    /// Active RX window duration within each period in milliseconds.
    pub window_ms: u32,
    /// Timestamp of the last window start in milliseconds.
    pub last_wake_ms: u64,
    /// Whether the radio RX window is currently active.
    pub active: bool,
}

impl Default for EspNowWakeWindow {
    fn default() -> Self {
        Self {
            interval_ms: 0,
            window_ms: 0,
            last_wake_ms: 0,
            active: true,
        }
    }
}

impl EspNowWakeWindow {
    /// Updates wake-window duty cycling parameters.
    ///
    /// Setting `interval_ms == 0` or `window_ms >= interval_ms` keeps the node
    /// continuously awake.
    pub fn configure(&mut self, interval_ms: u32, window_ms: u32) {
        self.interval_ms = interval_ms;
        self.window_ms = window_ms;
        if interval_ms == 0 || window_ms >= interval_ms {
            self.active = true;
        }
    }

    /// Evaluates whether the ESP-NOW RX window is active at `now_ms`.
    pub fn poll(&mut self, now_ms: u64) -> bool {
        if self.interval_ms == 0 || self.window_ms >= self.interval_ms {
            self.active = true;
            return true;
        }
        if self.window_ms == 0 {
            self.active = false;
            return false;
        }
        let interval = u64::from(self.interval_ms);
        let window = u64::from(self.window_ms);
        let elapsed = now_ms.saturating_sub(self.last_wake_ms);
        if elapsed >= interval {
            let periods = elapsed / interval;
            self.last_wake_ms = self.last_wake_ms.saturating_add(periods * interval);
        }
        let in_window = now_ms.saturating_sub(self.last_wake_ms) < window;
        self.active = in_window;
        in_window
    }
}

#[derive(Clone, Copy, Debug)]
struct PeerEntry {
    peer: EspNowPeer,
    effective_key: Option<[u8; 16]>,
    tx_pn: u64,
    rx_replay: CcmpReplayWindow64,
}

#[derive(Clone, Copy, Debug)]
struct PendingEspNowTx {
    dst_mac: [u8; 6],
    rate: WifiPhyRate,
    wait_ack: bool,
    retries_left: u8,
    len: usize,
    frame: [u8; ESPNOW_MAX_MPDU_LEN],
}

/// Manages ESP-NOW peers, PMK/LMK CCMP-128 encryption, unicast ACK/retry,
/// RX/TX callbacks, and wake-window duty cycling.
pub struct EspNowManager<const MAX_PEERS: usize = ESPNOW_MAX_PEERS> {
    pmk: [u8; 16],
    peers: [Option<PeerEntry>; MAX_PEERS],
    tx_seq: u16,
    recv_cb: Option<EspNowRecvCallback>,
    send_cb: Option<EspNowSendCallback>,
    rx_ring: [Option<EspNowRxPacket>; ESPNOW_RX_RING_CAP],
    rx_head: usize,
    rx_tail: usize,
    rx_count: usize,
    pending_tx: Option<PendingEspNowTx>,
    wake_window: EspNowWakeWindow,
}

impl<const MAX_PEERS: usize> Default for EspNowManager<MAX_PEERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PEERS: usize> EspNowManager<MAX_PEERS> {
    /// Creates a new [`EspNowManager`] with an empty peer table and zeroed PMK.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pmk: [0u8; 16],
            peers: [None; MAX_PEERS],
            tx_seq: 0,
            recv_cb: None,
            send_cb: None,
            rx_ring: [None; ESPNOW_RX_RING_CAP],
            rx_head: 0,
            rx_tail: 0,
            rx_count: 0,
            pending_tx: None,
            wake_window: EspNowWakeWindow {
                interval_ms: 0,
                window_ms: 0,
                last_wake_ms: 0,
                active: true,
            },
        }
    }

    /// Sets the 16-byte Primary Master Key (PMK) and refreshes all peer LMK keys.
    pub fn set_pmk(&mut self, pmk: [u8; 16]) {
        self.pmk = pmk;
        for entry in self.peers.iter_mut().flatten() {
            entry.effective_key = entry.peer.lmk.map(|lmk| derive_lmk_key(&self.pmk, &lmk));
        }
    }

    /// Returns the configured Primary Master Key (PMK).
    #[must_use]
    pub const fn pmk(&self) -> &[u8; 16] {
        &self.pmk
    }

    /// Registers a new ESP-NOW peer.
    ///
    /// # Errors
    ///
    /// Returns [`EspNowError::InvalidMac`] for an all-zero MAC,
    /// [`EspNowError::PeerAlreadyExists`] if already registered, or
    /// [`EspNowError::PeerTableFull`] when `MAX_PEERS` is reached.
    pub fn add_peer(&mut self, peer: EspNowPeer) -> Result<(), EspNowError> {
        if peer.mac == [0u8; 6] {
            return Err(EspNowError::InvalidMac);
        }
        if self.find_peer_index(&peer.mac).is_some() {
            return Err(EspNowError::PeerAlreadyExists);
        }
        let slot = self
            .peers
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(EspNowError::PeerTableFull)?;
        let effective_key = peer.lmk.map(|lmk| derive_lmk_key(&self.pmk, &lmk));
        *slot = Some(PeerEntry {
            peer,
            effective_key,
            tx_pn: 1,
            rx_replay: CcmpReplayWindow64::new(),
        });
        Ok(())
    }

    /// Updates an existing ESP-NOW peer's channel, interface, rate, or LMK.
    ///
    /// Resets the peer's TX/RX CCMP PN state if its LMK changes.
    ///
    /// # Errors
    ///
    /// Returns [`EspNowError::PeerNotFound`] if the peer MAC is not registered.
    pub fn mod_peer(&mut self, peer: EspNowPeer) -> Result<(), EspNowError> {
        let idx = self
            .find_peer_index(&peer.mac)
            .ok_or(EspNowError::PeerNotFound)?;
        let pmk = self.pmk;
        if let Some(entry) = self.peers[idx].as_mut() {
            let lmk_changed = entry.peer.lmk != peer.lmk;
            entry.peer = peer;
            if lmk_changed {
                entry.effective_key = peer.lmk.map(|lmk| derive_lmk_key(&pmk, &lmk));
                entry.tx_pn = 1;
                entry.rx_replay.reset();
            }
        }
        Ok(())
    }

    /// Removes an ESP-NOW peer by MAC address.
    ///
    /// # Errors
    ///
    /// Returns [`EspNowError::PeerNotFound`] if the MAC is not registered.
    pub fn del_peer(&mut self, mac: [u8; 6]) -> Result<(), EspNowError> {
        let idx = self
            .find_peer_index(&mac)
            .ok_or(EspNowError::PeerNotFound)?;
        self.peers[idx] = None;
        Ok(())
    }

    /// Looks up a registered peer by MAC address.
    #[must_use]
    pub fn get_peer(&self, mac: [u8; 6]) -> Option<&EspNowPeer> {
        self.find_peer_index(&mac)
            .and_then(|idx| self.peers[idx].as_ref().map(|e| &e.peer))
    }

    /// Returns the number of registered peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.iter().filter(|e| e.is_some()).count()
    }

    /// Registers or clears the RX callback invoked on valid ESP-NOW frame arrival.
    pub fn register_recv_cb(&mut self, cb: Option<EspNowRecvCallback>) {
        self.recv_cb = cb;
    }

    /// Registers or clears the TX status callback invoked when a frame finishes.
    pub fn register_send_cb(&mut self, cb: Option<EspNowSendCallback>) {
        self.send_cb = cb;
    }

    /// Sets wake-window duty cycling parameters (`interval_ms`, `window_ms`).
    pub fn set_wake_window(&mut self, interval_ms: u32, window_ms: u32) {
        self.wake_window.configure(interval_ms, window_ms);
    }

    /// Polls and returns whether the ESP-NOW wake window is active at `now_ms`.
    pub fn is_wake_window_active(&mut self, now_ms: u64) -> bool {
        self.wake_window.poll(now_ms)
    }

    /// Builds an outbound ESP-NOW V1/V2 Action frame into `out`, encrypting with
    /// CCMP-128 when sending unicast to a peer with an LMK.
    ///
    /// Returns `(mpdu_len, tx_rate, wait_ack)`.
    ///
    /// # Errors
    ///
    /// Returns [`EspNowError`] on invalid payload length, missing unicast peer,
    /// undersized `out` buffer, or CCMP encryption failure.
    pub fn build_tx_frame(
        &mut self,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, WifiPhyRate, bool), EspNowError> {
        if payload.is_empty() || payload.len() > ESPNOW_MAX_DATA_LEN_V2 {
            return Err(EspNowError::InvalidPayloadLength);
        }
        let version = if payload.len() <= ESPNOW_MAX_DATA_LEN_V1 {
            EspNowVersion::V1
        } else {
            EspNowVersion::V2
        };
        let is_multicast = (dst_mac[0] & 0x01) != 0;
        let wait_ack = !is_multicast;

        let (rate, crypto_params) = if is_multicast {
            let rate = self
                .find_peer_index(&dst_mac)
                .and_then(|i| self.peers[i].as_ref().map(|e| e.peer.rate))
                .unwrap_or(WifiPhyRate::Rate6m);
            (rate, None)
        } else {
            let idx = self
                .find_peer_index(&dst_mac)
                .ok_or(EspNowError::PeerNotFound)?;
            let entry = self.peers[idx].as_mut().ok_or(EspNowError::PeerNotFound)?;
            let rate = entry.peer.rate;
            let crypto = if let Some(key) = entry.effective_key {
                let pn = entry.tx_pn;
                entry.tx_pn = entry.tx_pn.saturating_add(1);
                Some((key, pn))
            } else {
                None
            };
            (rate, crypto)
        };

        let seq = self.tx_seq & 0x0FFF;
        self.tx_seq = self.tx_seq.wrapping_add(1) & 0x0FFF;

        let mpdu_len = if let Some((key, pn)) = crypto_params {
            let total_len =
                MAC_HDR_LEN + CCMP_HDR_LEN + ACTION_BODY_HDR_LEN + payload.len() + CCMP_MIC_LEN;
            if out.len() < total_len {
                return Err(EspNowError::BufferTooSmall);
            }
            write_80211_action_hdr(&mut out[..MAC_HDR_LEN], dst_mac, src_mac, seq, true);
            let iv = encode_ccmp_iv(pn);
            out[MAC_HDR_LEN..MAC_HDR_LEN + CCMP_HDR_LEN].copy_from_slice(&iv);

            let mut plain_buf = [0u8; ACTION_BODY_HDR_LEN + ESPNOW_MAX_DATA_LEN_V2];
            let body_len = ACTION_BODY_HDR_LEN + payload.len();
            write_espnow_action_body(&mut plain_buf[..body_len], version, payload);

            let (aad, aad_len, mut nonce) =
                ccmp_aad_nonce(&out[..MAC_HDR_LEN], &iv).map_err(|_| EspNowError::CryptoError)?;
            // ESP-NOW sets CCMP nonce flags byte to 0.
            nonce[0] = 0;

            let ct_start = MAC_HDR_LEN + CCMP_HDR_LEN;
            let mic_start = ct_start + body_len;
            let (ct_out, rest) = out[ct_start..total_len].split_at_mut(body_len);
            let _ = mic_start;
            aes_ccm_ae(
                &key,
                &nonce,
                CCMP_MIC_LEN,
                &plain_buf[..body_len],
                &aad[..aad_len],
                ct_out,
                rest,
            )
            .map_err(|_| EspNowError::CryptoError)?;
            total_len
        } else {
            let total_len = MAC_HDR_LEN + ACTION_BODY_HDR_LEN + payload.len();
            if out.len() < total_len {
                return Err(EspNowError::BufferTooSmall);
            }
            write_80211_action_hdr(&mut out[..MAC_HDR_LEN], dst_mac, src_mac, seq, false);
            write_espnow_action_body(&mut out[MAC_HDR_LEN..total_len], version, payload);
            total_len
        };

        Ok((mpdu_len, rate, wait_ack))
    }

    /// Records an outbound ESP-NOW frame for ACK/retry tracking.
    pub fn stage_pending_tx(
        &mut self,
        dst_mac: [u8; 6],
        rate: WifiPhyRate,
        wait_ack: bool,
        frame: &[u8],
    ) {
        let len = frame.len().min(ESPNOW_MAX_MPDU_LEN);
        let mut buf = [0u8; ESPNOW_MAX_MPDU_LEN];
        buf[..len].copy_from_slice(&frame[..len]);
        self.pending_tx = Some(PendingEspNowTx {
            dst_mac,
            rate,
            wait_ack,
            retries_left: if wait_ack {
                ESPNOW_DEFAULT_MAX_RETRIES
            } else {
                0
            },
            len,
            frame: buf,
        });
    }

    /// Returns whether an outbound ESP-NOW frame is currently awaiting completion/ACK.
    #[must_use]
    pub const fn has_pending_tx(&self) -> bool {
        self.pending_tx.is_some()
    }

    /// Returns the buffered frame slice for a pending retry transmission.
    #[must_use]
    pub fn pending_tx_frame(&self) -> Option<&[u8]> {
        self.pending_tx.as_ref().map(|p| &p.frame[..p.len])
    }

    /// Handles TX completion for the staged ESP-NOW frame, returning whether
    /// to retry or invoking [`EspNowSendCallback`] with [`EspNowSendStatus`].
    pub fn on_tx_complete(&mut self, ack_ok: bool) -> EspNowTxCompleteAction {
        let Some(mut pending) = self.pending_tx.take() else {
            return EspNowTxCompleteAction::Done;
        };

        if ack_ok || !pending.wait_ack {
            if let Some(cb) = self.send_cb {
                cb(pending.dst_mac, EspNowSendStatus::Success);
            }
            return EspNowTxCompleteAction::Done;
        }

        if pending.retries_left > 0 {
            pending.retries_left -= 1;
            let dst_mac = pending.dst_mac;
            let rate = pending.rate;
            let len = pending.len;
            self.pending_tx = Some(pending);
            return EspNowTxCompleteAction::Retry { dst_mac, rate, len };
        }

        if let Some(cb) = self.send_cb {
            cb(pending.dst_mac, EspNowSendStatus::Fail);
        }
        EspNowTxCompleteAction::Done
    }

    /// Processes an incoming 802.11 MPDU, decrypting if Protected and dispatching
    /// valid ESP-NOW Action frames (`OUI 18:FE:34`, type `4`) to [`EspNowRecvCallback`]
    /// and the bounded RX ring.
    ///
    /// Returns `Ok(true)` if the frame was an ESP-NOW frame and accepted,
    /// `Ok(false)` if the frame is not an ESP-NOW Management Action frame.
    ///
    /// # Errors
    ///
    /// Returns [`EspNowError`] if an ESP-NOW frame fails decryption, replay
    /// protection, peer encryption policy, or payload bounds.
    pub fn on_rx_frame(&mut self, mpdu: &[u8], rssi: i8) -> Result<bool, EspNowError> {
        if mpdu.len() < MAC_HDR_LEN {
            return Ok(false);
        }
        // Must be Management Action frame (FC[0] & 0xFC == 0xD0).
        if (mpdu[0] & 0xFC) != 0xD0 {
            return Ok(false);
        }

        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&mpdu[10..16]);
        let protected = (mpdu[1] & 0x40) != 0;

        if protected {
            let data = &mpdu[MAC_HDR_LEN..];
            if data.len() < CCMP_HDR_LEN + ACTION_BODY_HDR_LEN + CCMP_MIC_LEN {
                return Err(EspNowError::MalformedFrame);
            }
            let idx = self
                .find_peer_index(&src_mac)
                .ok_or(EspNowError::NotEncryptedPeer)?;
            let key = self.peers[idx]
                .as_ref()
                .and_then(|e| e.effective_key)
                .ok_or(EspNowError::NotEncryptedPeer)?;

            let mut plain = [0u8; ACTION_BODY_HDR_LEN + ESPNOW_MAX_DATA_LEN_V2];
            let plain_len = ccmp_decrypt_frame(&key, &mpdu[..MAC_HDR_LEN], data, &mut plain, true)
                .map_err(|_| EspNowError::CryptoError)?;

            let pn = decode_ccmp_pn(data);
            let entry = self.peers[idx].as_mut().ok_or(EspNowError::PeerNotFound)?;
            if !entry.rx_replay.check_and_accept(pn) {
                return Err(EspNowError::ReplayDetected);
            }

            let (version, payload) = parse_espnow_action_body(&plain[..plain_len])?;
            self.deliver_rx(src_mac, rssi, version, payload);
            Ok(true)
        } else {
            let body = &mpdu[MAC_HDR_LEN..];
            // Check Category + OUI first so non-ESP-NOW Action frames (e.g. BA/CSA/FT) pass through.
            if body.len() < 4 || body[0] != ESPNOW_ACTION_CATEGORY || body[1..4] != ESPNOW_OUI {
                return Ok(false);
            }
            if let Some(idx) = self.find_peer_index(&src_mac) {
                if self.peers[idx]
                    .as_ref()
                    .is_some_and(|e| e.effective_key.is_some())
                {
                    return Err(EspNowError::UnencryptedFromEncryptedPeer);
                }
            }
            let (version, payload) = parse_espnow_action_body(body)?;
            self.deliver_rx(src_mac, rssi, version, payload);
            Ok(true)
        }
    }

    /// Pops the oldest received ESP-NOW packet from the bounded RX ring.
    pub fn pop_rx(&mut self) -> Option<EspNowRxPacket> {
        if self.rx_count == 0 {
            return None;
        }
        let pkt = self.rx_ring[self.rx_head].take();
        self.rx_head = (self.rx_head + 1) % ESPNOW_RX_RING_CAP;
        self.rx_count -= 1;
        pkt
    }

    /// Returns the number of queued RX packets waiting in the bounded ring.
    #[must_use]
    pub const fn rx_queued(&self) -> usize {
        self.rx_count
    }

    fn deliver_rx(&mut self, src_mac: [u8; 6], rssi: i8, version: EspNowVersion, payload: &[u8]) {
        if let Some(cb) = self.recv_cb {
            cb(src_mac, payload, rssi);
        }
        if self.rx_count < ESPNOW_RX_RING_CAP {
            let mut pkt = EspNowRxPacket {
                src_mac,
                rssi,
                version,
                len: payload.len() as u16,
                data: [0u8; ESPNOW_MAX_DATA_LEN_V2],
            };
            pkt.data[..payload.len()].copy_from_slice(payload);
            self.rx_ring[self.rx_tail] = Some(pkt);
            self.rx_tail = (self.rx_tail + 1) % ESPNOW_RX_RING_CAP;
            self.rx_count += 1;
        }
    }

    fn find_peer_index(&self, mac: &[u8; 6]) -> Option<usize> {
        self.peers
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|e| &e.peer.mac == mac))
    }
}

/// Derives the effective 128-bit CCMP key from `pmk` and `lmk` using `AES-128-ECB(pmk, lmk)`,
/// matching Espressif `libespnow.a`.
#[must_use]
pub fn derive_lmk_key(pmk: &[u8; 16], lmk: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    Aes128Key::new(pmk).encrypt_block(lmk, &mut out);
    out
}

fn write_80211_action_hdr(
    hdr: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    seq: u16,
    protected: bool,
) {
    hdr[0] = 0xD0;
    hdr[1] = if protected { 0x40 } else { 0x00 };
    hdr[2] = 0x00;
    hdr[3] = 0x00;
    hdr[4..10].copy_from_slice(&dst_mac);
    hdr[10..16].copy_from_slice(&src_mac);
    hdr[16..22].copy_from_slice(&[0xFF; 6]);
    hdr[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
}

fn write_espnow_action_body(out: &mut [u8], version: EspNowVersion, payload: &[u8]) {
    out[0] = ESPNOW_ACTION_CATEGORY;
    out[1..4].copy_from_slice(&ESPNOW_OUI);
    out[4] = ESPNOW_TYPE;
    out[5] = version as u8;
    out[ACTION_BODY_HDR_LEN..ACTION_BODY_HDR_LEN + payload.len()].copy_from_slice(payload);
}

fn parse_espnow_action_body(body: &[u8]) -> Result<(EspNowVersion, &[u8]), EspNowError> {
    if body.len() < ACTION_BODY_HDR_LEN + 1 {
        return Err(EspNowError::MalformedFrame);
    }
    if body[0] != ESPNOW_ACTION_CATEGORY || body[1..4] != ESPNOW_OUI || body[4] != ESPNOW_TYPE {
        return Err(EspNowError::MalformedFrame);
    }
    let payload = &body[ACTION_BODY_HDR_LEN..];
    match body[5] {
        1 if payload.len() <= ESPNOW_MAX_DATA_LEN_V1 => Ok((EspNowVersion::V1, payload)),
        2 if payload.len() <= ESPNOW_MAX_DATA_LEN_V2 => Ok((EspNowVersion::V2, payload)),
        _ => Err(EspNowError::InvalidPayloadLength),
    }
}

fn encode_ccmp_iv(pn: u64) -> [u8; CCMP_HDR_LEN] {
    let bytes = pn.to_be_bytes();
    [
        bytes[7], // PN0
        bytes[6], // PN1
        0x00, 0x20,     // ExtIV = 1, KeyID = 0
        bytes[5], // PN2
        bytes[4], // PN3
        bytes[3], // PN4
        bytes[2], // PN5
    ]
}

fn decode_ccmp_pn(iv: &[u8]) -> u64 {
    ((u64::from(iv[7])) << 40)
        | ((u64::from(iv[6])) << 32)
        | ((u64::from(iv[5])) << 24)
        | ((u64::from(iv[4])) << 16)
        | ((u64::from(iv[1])) << 8)
        | u64::from(iv[0])
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static RECV_COUNT: AtomicUsize = AtomicUsize::new(0);
    static SEND_OK_COUNT: AtomicUsize = AtomicUsize::new(0);
    static SEND_FAIL_COUNT: AtomicUsize = AtomicUsize::new(0);

    fn test_recv_cb(_src: [u8; 6], _data: &[u8], _rssi: i8) {
        RECV_COUNT.fetch_add(1, Ordering::Relaxed);
    }

    fn test_send_cb(_dst: [u8; 6], status: EspNowSendStatus) {
        match status {
            EspNowSendStatus::Success => {
                SEND_OK_COUNT.fetch_add(1, Ordering::Relaxed);
            }
            EspNowSendStatus::Fail => {
                SEND_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[test]
    fn test_espnow_encrypted_p2p_roundtrip_v1_and_v2() {
        let pmk = *b"0123456789abcdef";
        let lmk = *b"fedcba9876543210";
        let mac_a = [0x24, 0x0A, 0xC4, 0x11, 0x22, 0x33];
        let mac_b = [0x24, 0x0A, 0xC4, 0x44, 0x55, 0x66];

        let mut node_a: EspNowManager<20> = EspNowManager::new();
        let mut node_b: EspNowManager<20> = EspNowManager::new();
        node_a.set_pmk(pmk);
        node_b.set_pmk(pmk);
        node_b.register_recv_cb(Some(test_recv_cb));

        node_a
            .add_peer(EspNowPeer {
                mac: mac_b,
                channel: 1,
                ifidx: VifId::Sta,
                lmk: Some(lmk),
                rate: WifiPhyRate::Rate11mL,
            })
            .expect("add peer B");
        node_b
            .add_peer(EspNowPeer {
                mac: mac_a,
                channel: 1,
                ifidx: VifId::Sta,
                lmk: Some(lmk),
                rate: WifiPhyRate::Rate11mL,
            })
            .expect("add peer A");

        // V1 roundtrip (<= 250 B)
        let v1_payload = b"hello-encrypted-espnow-v1";
        let mut tx_buf = [0u8; ESPNOW_MAX_MPDU_LEN];
        let (len_v1, rate, wait_ack) = node_a
            .build_tx_frame(mac_b, mac_a, v1_payload, &mut tx_buf)
            .expect("build V1 encrypted frame");
        assert_eq!(rate, WifiPhyRate::Rate11mL);
        assert!(wait_ack);
        assert_ne!(tx_buf[1] & 0x40, 0);

        let before_cb = RECV_COUNT.load(Ordering::Relaxed);
        assert_eq!(node_b.on_rx_frame(&tx_buf[..len_v1], -42), Ok(true));
        assert!(RECV_COUNT.load(Ordering::Relaxed) > before_cb);
        let pkt_v1 = node_b.pop_rx().expect("V1 rx packet");
        assert_eq!(pkt_v1.src_mac, mac_a);
        assert_eq!(pkt_v1.rssi, -42);
        assert_eq!(pkt_v1.version, EspNowVersion::V1);
        assert_eq!(pkt_v1.payload(), v1_payload);

        // V2 roundtrip (1470 B)
        let mut v2_payload = [0u8; ESPNOW_MAX_DATA_LEN_V2];
        for (i, b) in v2_payload.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        let (len_v2, _, _) = node_a
            .build_tx_frame(mac_b, mac_a, &v2_payload, &mut tx_buf)
            .expect("build V2 encrypted frame");
        assert_eq!(node_b.on_rx_frame(&tx_buf[..len_v2], -50), Ok(true));
        let pkt_v2 = node_b.pop_rx().expect("V2 rx packet");
        assert_eq!(pkt_v2.version, EspNowVersion::V2);
        assert_eq!(pkt_v2.payload(), &v2_payload[..]);
    }

    #[test]
    fn test_espnow_replay_and_policy_rejection() {
        let pmk = [0x11u8; 16];
        let lmk = [0x22u8; 16];
        let mac_a = [0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03];
        let mac_b = [0xAA, 0xBB, 0xCC, 0x04, 0x05, 0x06];

        let mut node_a: EspNowManager<20> = EspNowManager::new();
        let mut node_b: EspNowManager<20> = EspNowManager::new();
        node_a.set_pmk(pmk);
        node_b.set_pmk(pmk);

        let peer_b = EspNowPeer {
            mac: mac_b,
            channel: 6,
            ifidx: VifId::Sta,
            lmk: Some(lmk),
            rate: WifiPhyRate::Rate6m,
        };
        let peer_a = EspNowPeer {
            mac: mac_a,
            channel: 6,
            ifidx: VifId::Sta,
            lmk: Some(lmk),
            rate: WifiPhyRate::Rate6m,
        };
        node_a.add_peer(peer_b).expect("add peer B");
        node_b.add_peer(peer_a).expect("add peer A");

        let mut tx_buf = [0u8; ESPNOW_MAX_MPDU_LEN];
        let (len, _, _) = node_a
            .build_tx_frame(mac_b, mac_a, b"secret-msg", &mut tx_buf)
            .expect("build encrypted");
        assert_eq!(node_b.on_rx_frame(&tx_buf[..len], -40), Ok(true));
        // Replaying the exact same frame must be rejected!
        assert_eq!(
            node_b.on_rx_frame(&tx_buf[..len], -40),
            Err(EspNowError::ReplayDetected)
        );

        // Unencrypted frame from an encrypted peer must be rejected.
        let mut unenc_buf = [0u8; 128];
        write_80211_action_hdr(&mut unenc_buf[..24], mac_b, mac_a, 1, false);
        write_espnow_action_body(&mut unenc_buf[24..34], EspNowVersion::V1, b"test");
        assert_eq!(
            node_b.on_rx_frame(&unenc_buf[..34], -40),
            Err(EspNowError::UnencryptedFromEncryptedPeer)
        );
    }

    #[test]
    fn test_espnow_tx_ack_retry_and_send_callback() {
        let mac_b = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let mut mgr: EspNowManager<20> = EspNowManager::new();
        mgr.register_send_cb(Some(test_send_cb));
        mgr.add_peer(EspNowPeer {
            mac: mac_b,
            channel: 1,
            ifidx: VifId::Sta,
            lmk: None,
            rate: WifiPhyRate::Rate6m,
        })
        .expect("add peer");

        let mut buf = [0u8; 128];
        let (len, rate, wait_ack) = mgr
            .build_tx_frame(mac_b, [0x02; 6], b"ack-test", &mut buf)
            .expect("build tx");
        assert!(wait_ack);

        let ok_before = SEND_OK_COUNT.load(Ordering::Relaxed);
        let fail_before = SEND_FAIL_COUNT.load(Ordering::Relaxed);

        // 1st attempt fails ACK -> retry, then ACK succeeds.
        mgr.stage_pending_tx(mac_b, rate, wait_ack, &buf[..len]);
        assert!(matches!(
            mgr.on_tx_complete(false),
            EspNowTxCompleteAction::Retry { .. }
        ));
        assert_eq!(mgr.on_tx_complete(true), EspNowTxCompleteAction::Done);
        assert_eq!(SEND_OK_COUNT.load(Ordering::Relaxed), ok_before + 1);

        // Exhaust all retries -> Fail callback.
        mgr.stage_pending_tx(mac_b, rate, wait_ack, &buf[..len]);
        for _ in 0..ESPNOW_DEFAULT_MAX_RETRIES {
            assert!(matches!(
                mgr.on_tx_complete(false),
                EspNowTxCompleteAction::Retry { .. }
            ));
        }
        assert_eq!(mgr.on_tx_complete(false), EspNowTxCompleteAction::Done);
        assert_eq!(SEND_FAIL_COUNT.load(Ordering::Relaxed), fail_before + 1);
    }

    #[test]
    fn test_espnow_peer_table_and_wake_window() {
        let mut mgr: EspNowManager<2> = EspNowManager::new();
        let p1 = EspNowPeer {
            mac: [1, 2, 3, 4, 5, 6],
            channel: 1,
            ifidx: VifId::Sta,
            lmk: None,
            rate: WifiPhyRate::Rate6m,
        };
        let p2 = EspNowPeer {
            mac: [1, 2, 3, 4, 5, 7],
            channel: 1,
            ifidx: VifId::Ap,
            lmk: Some([0xAA; 16]),
            rate: WifiPhyRate::Rate11mL,
        };
        let p3 = EspNowPeer {
            mac: [1, 2, 3, 4, 5, 8],
            channel: 1,
            ifidx: VifId::Sta,
            lmk: None,
            rate: WifiPhyRate::Rate6m,
        };

        assert_eq!(mgr.add_peer(p1), Ok(()));
        assert_eq!(mgr.add_peer(p1), Err(EspNowError::PeerAlreadyExists));
        assert_eq!(mgr.add_peer(p2), Ok(()));
        assert_eq!(mgr.add_peer(p3), Err(EspNowError::PeerTableFull));
        assert_eq!(mgr.peer_count(), 2);

        let mut p2_mod = p2;
        p2_mod.channel = 11;
        assert_eq!(mgr.mod_peer(p2_mod), Ok(()));
        assert_eq!(mgr.get_peer(p2.mac).map(|p| p.channel), Some(11));

        assert_eq!(mgr.del_peer(p1.mac), Ok(()));
        assert_eq!(mgr.peer_count(), 1);
        assert_eq!(mgr.add_peer(p3), Ok(()));

        mgr.set_wake_window(100, 20);
        assert!(mgr.is_wake_window_active(0));
        assert!(mgr.is_wake_window_active(19));
        assert!(!mgr.is_wake_window_active(20));
        assert!(!mgr.is_wake_window_active(99));
        assert!(mgr.is_wake_window_active(100));
    }
}
