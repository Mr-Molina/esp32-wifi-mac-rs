# esp32-wifi-mac-rs — performance review

Reviewed: `main` at `294b1f8`, all four crates (about 28,000 lines). Read-only: no code was changed.

**How to read this.** Nothing was built for the target or measured: the repo has no benchmark or timing harness (finding P1). Every time, cycle and size figure is an estimate from reading the code and from 802.11 airtime arithmetic. Findings marked **✔** I re-read in the code myself; the rest come from one reviewer pass and should be confirmed before acting. Paths are relative to `crates/`.

## Summary

Throughput is limited by airtime and blocking, not by small inefficiencies:

1. Station data frames are always sent at 11 Mbps; the rate controller is updated but never read.
2. Transmit is synchronous: the CPU busy-waits for every frame's airtime, and receive is not serviced meanwhile.
3. Every transmitted frame is encrypted in software with a byte-at-a-time AES (an estimated 1.5–4 ms per 1,500-byte frame).
4. Each received frame is copied five times and its DMA buffer is zeroed byte by byte.
5. Every connect and reconnect scans all 13 channels for 90 ms each (1.17 s minimum), and a silently vanished AP is never detected.

There is no way to measure any of this today, so the first step is a measurement harness.

## Suggested order of work

| Step | What | Why first |
|---|---|---|
| 1 | Benchmarks and an on-target timing harness (P1) | Everything else is unverifiable without it |
| 2 | Use the rate controller for data frames (T1) | Small change, largest throughput gain; needs on-air validation |
| 3 | PBKDF2 cached HMAC state (C3), AES word/T-table (C1), cached key schedule (C5) | Self-contained, covered by existing test vectors |
| 4 | Remove RX copies 2–5 and the TX staging buffer (R1, T4) | Mechanical; also frees about 3–8 KB of RAM and stack |
| 5 | Connect time: early scan exit, last-channel-first, immediate first reconnect, link-loss detection (N1–N3) | Changes behaviour; needs testing against real APs |
| 6 | Asynchronous TX (T2) | Largest refactor; changes the TX sink contract |
| 7 | Hardware decisions: MAC TX encryption, AES peripheral, RF calibration restore (H1–H3, B1) | Need hardware validation |

---

## T. Transmit path

### T1 ✔ Station data rate is fixed at 11 Mbps; the rate controller is never consulted — High
- **Where:** `esp32-wifi-mac/src/sta_fsm.rs:727` (then `Rate6m` at 735, `Rate1mL` at 739); `rate_ctrl.rs:315-326, 361`.
- **Now:** `sink.send_mpdu(&self.tx_buf[..len], WifiPhyRate::Rate11mS, true, now_ms)`. `RateController::current_data_rate()` has no callers. Its own default is documented as 24 Mbps. `on_tx_failure` fires only after all three attempts fail, so its statistics are not meaningful.
- **Cost:** a 1,500-byte frame is about 1.2 ms on air at 11 Mbps, against about 0.54 ms at 24 Mbps and 0.25 ms at 54 Mbps. Uplink is capped near 6–7 Mbps. Because of T2 this airtime is also CPU time.
- **Fix:** send the first attempt at the controller's rate, limited to rates the associated AP advertises, then fall back down the ladder and feed first-attempt results to the controller. The station parses neither the Supported Rates nor the Extended Supported Rates element, and `RateController` takes no peer input, so both are required first: otherwise a 24 Mbps first attempt to an 802.11b-only AP always fails before the fallback. Consider adding 36/48/54 Mbps to the ladder.
- **Risk:** the pin may be deliberate bring-up caution; needs on-air validation.

### T2 ✔ TX is a synchronous busy-wait — High
- **Where:** `esp32-wifi-mac/src/lmac_mmio.rs:1526-1566` (`poll_tx_completion`); callers `smoltcp_phy.rs:198, 267, 905` with `max_polls = 50_000`; retry chains `sta_fsm.rs:727-742`, `ap_fsm.rs:360-366`.
- **Now:** a loop of register reads and `delay_us(1)` until done, error, or 50,000 iterations. One TX slot, no queue, no interrupt. `TxToken::consume` returns only when the frame is ACKed or every attempt has failed.
- **Cost:** the CPU spins for each frame's airtime (about 1.5–2 ms at 11 Mbps, about 13 ms at 1 Mbps). If the hardware never completes, each attempt waits at least 50 ms, so the three station attempts can block about 165–180 ms. The 8-entry RX ring is not drained during any of it. `delay_us` assumes 240 MHz (`lmac_mmio.rs:223`), so the bound stretches at lower CPU clocks.
- **Fix:** split into `submit_tx()` and `poll_tx_done()`, checked from `poll()` or a TX-done interrupt; return `None` from `Device::transmit` while the slot is busy. Interim: bound the wait by the frame's computed airtime plus an ACK margin instead of a flat 50,000.
- **Risk:** rate fallback and management exchanges rely on the synchronous result; moderate refactor.

### T3 ✔ Software AES-CCM on every transmitted frame — High (see C1, C5, H1)
- **Where:** `sta_fsm.rs:720-725` → `frames_80211.rs:835` → `esp32-wpa2/src/crypto/ccm.rs:83`. The MAC is told to skip TX encryption (`lmac_mmio.rs:1454-1462`) although the key is already installed in hardware for RX.
- **Cost:** about 193 AES blocks per 1,500-byte frame; estimated 1.5–4 ms with the current AES, comparable to the airtime.

### T4 ✔ TX staging: 1,536-byte zeroed stack buffer, two copies and a byte-wise wipe per frame — Medium
- **Where:** `frames_80211.rs:823-837`; second copy in `dma_ring.rs:1140-1144`.
- **Now:** `let mut plain = [0u8; 1536];` → copy payload in → encrypt into `tx_buf` → `volatile_zeroize(&mut plain[..])` → copy `tx_buf` into the DMA buffer.
- **Cost:** about four extra passes over the payload (estimated 40–60 µs) and 1.5 KB of stack. The wipe protects little: the same plaintext remains in `smol_tx_buf`.
- **Fix:** encrypt in place in the DMA TX buffer (needs an in-place or split-input CCM API).

### T5 Soft-AP rates are fixed: unicast 6 Mbps, group 1 Mbps; beacons and probe responses block inside `poll()` — Medium (AP mode only)
- **Where:** `ap_fsm.rs:356-366`, `252-285`, `431-442`; `smoltcp_phy.rs:709-714`.
- **Cost:** downlink capped near 4–5 Mbps; a 1,500-byte broadcast blocks about 12.5 ms; each probe request heard triggers a blocking 1 Mbps reply, up to 16 per poll.
- **Fix:** higher unicast rate or a per-client controller; rate-limit probe responses. Probably a deliberate choice for a setup-only AP.

### T6 Minor
- Per-frame register writes that could be done once at init (`lmac_mmio.rs:1443-1447, 1471-1473`).
- `Device::transmit` always returns a token, even when not connected or when the slot is stuck (`smoltcp_phy.rs:1188-1190` ✔), so smoltcp serialises frames that are then discarded.
- `max_burst_size = Some(4)` (`smoltcp_phy.rs:1196` ✔) caps the advertised TCP receive window near 5.8 KB while the RX queue holds 8 frames; limits bulk download speed.

---

## R. Receive path

### R1 ✔ Five full-frame copies per received data frame, plus a 1,536-byte zero-fill — Medium
- **Where and what:**
  1. DMA buffer → `rx_mpdu_scratch` (`smoltcp_phy.rs:630-631`)
  2. → `scratch_plain`, a plain memcpy on the hardware-decrypted path (`frames_80211.rs:1003-1006`)
  3. → `out_eth` (`frames_80211.rs:1089`)
  4. → `rx_eth_queue` via a closure (`smoltcp_phy.rs:693`)
  5. → a zero-filled `[0u8; 1536]` returned by value in the RX token (`smoltcp_phy.rs:1177-1183`)
- **Cost:** about 7.5 KB of copying per 1,500-byte frame (estimated 40–60 µs) and 1.5 KB of stack per `receive()`.
- **Fix, cheapest first:** borrow `pt_src` instead of copy 2; make the RX token borrow the queue slot (removes copy 5 and the zero-fill); decapsulate straight into the queue slot as the AP path already does (removes 3 and 4); finally process in place in the DMA buffer. With T4 this frees two 1,536-byte stack buffers (T4's `plain` and the RX token's array) and, with the last step, can remove `rx_mpdu_scratch` and `scratch_buf` (1,600 bytes each). `scratch_buf` goes only if software CCMP decryption (`frames_80211.rs:1016`) also gets an in-place API, since that path still decrypts into it; borrowing `pt_src` removes the copy only on the hardware-decrypted path. `eth_buf` (1,600 bytes) also carries EAPOL frames (`sta_fsm.rs:1228`), so it may have to stay. That is about 3–8 KB in total. `rx_eth_queue` (8 × 1,536 = 12,288 bytes) stays: these steps change how it is filled and read, not whether it exists.

### R2 ✔ Every received frame's DMA buffer is zeroed byte by byte, before any filtering — Medium (High in AP or scan mode on a busy channel)
- **Where:** `dma_ring.rs:1005-1009` (`write_volatile` per byte); copy-before-filter at `smoltcp_phy.rs:629-634`.
- **Cost:** estimated 25–40 µs per full-size frame, paid even for frames that are then dropped. AP mode is promiscuous, so all traffic on the channel pays it.
- **Fix:** drop the payload scrub (lengths are already bounded by `peek_received`) or make it word-wise; check frame type and addresses on the in-place frame before copying.
- **Risk:** removes a deliberate defence-in-depth measure.

### R3 RX queue (8) is smaller than the per-poll budget (16); excess frames are fully processed, then dropped — Medium under load
- **Where:** `smoltcp_phy.rs:149` ✔, `691-700` ✔.
- **Cost:** dropped frames have already been copied, decapsulated and had their replay counter advanced; TCP then retransmits.
- **Fix:** stop popping data frames when the queue is full and leave them in the hardware ring.

### R4 Per-frame `reload_rx_dma` takes an interrupt-masked global spinlock and spins for a self-clearing bit — Low–Medium
- **Where:** `lmac_mmio.rs:1342-1357`; lock at `phy_bridge.rs:136-208`.
- **Fix:** one reload per poll batch, if the hardware tolerates it (not verified).

### R5 Minor
- Frame control is decoded four times and the BSSID checked three times per data frame across layers (`smoltcp_phy.rs:588-598`, `sta_fsm.rs:675-690, 1132-1148`, `frames_80211.rs:904-956`).
- `selected_candidate` (about 156 bytes, `Copy`) is bound by value per frame (`sta_fsm.rs:686, 1128`).
- `handle_rx_mpdu_ext` is generic over a closure, duplicating the RX and handshake path per call site (code size).

---

## C. Crypto (`esp32-wpa2`)

### C1 ✔ AES is byte-at-a-time — High
- **Where:** `src/crypto/aes.rs:108-156`.
- **Now:** per round: 16 S-box byte lookups, a 16-byte shuffle, 16 `gmul` calls, and a byte-wise round-key XOR that converts `u32` keys back to bytes.
- **Cost:** estimated 4,000–5,000 cycles per block, against about 1,000 for a 32-bit T-table version (3–5× on all CCMP work).
- **Fix:** state as four `u32` columns with a `Te0` table (1 KB) kept in RAM. The existing FIPS-197 vectors cover it.
- **Risk:** 1–4 KB of table. The current code already does secret-indexed S-box lookups, so no new side-channel class.

### C2 ✔ Per-block copies and volatile wipes inside `encrypt_block` — Low now, Medium after C1
- **Where:** `aes.rs:109-110, 153-155`; callers in `ccm.rs`.
- **Fix:** an in-place or word-state API; wipe once per CCM operation.

### C3 ✔ PBKDF2 rebuilds and re-hashes the HMAC pads on all 8,192 iterations — High for connect time
- **Where:** `src/kdf.rs:35-40` → `src/crypto/hash.rs:347-375`.
- **Now:** each `hmac_sha1_vector` call runs `hmac_pad`, then 4 SHA-1 compressions. Two of the four are identical on every call.
- **Cost:** 32,768 compressions where about 16,400 suffice; with C4, an estimated 0.45 s down to 0.15–0.2 s on first connect. (The station code caches the PMK, so this is paid once per SSID and passphrase.)
- **Fix:** compute the inner and outer SHA-1 states once; the loop then does two compressions on a pre-padded block. Zeroize the cached states. The IEEE vector test exists; add RFC 6070 vectors.

### C4 ✔ Hash plumbing overhead — Medium (mostly inside PBKDF2)
- **Where:** `hash.rs:93-99` (64-byte `block` zeroed and volatile-wiped on every `update`, even when unused), `hash.rs:130` (80-word SHA-1 schedule zeroed and wiped per compression), `hash.rs:328-344`.
- **Fix:** compress directly from the input slice; rolling 16-word schedule; wipe once per top-level operation.

### C5 ✔ AES key schedule is recomputed for every packet — Low–Medium
- **Where:** `ccm.rs:83, 207, 513` (`Aes128Key::new(key)` per call).
- **Fix:** expand once when the key is installed and store it beside the temporal key. Matters most for small frames once C1 lands.

### C6 CCM makes two byte-wise passes over the payload — Low–Medium after C1
- **Where:** `ccm.rs:123-164` (encrypt), `216-282` (decrypt).
- **Fix:** one fused, word-wise loop over 16-byte chunks.

### C7 Minor
- SHA-1 selects its round function with a `match` inside an 80-iteration loop (`hash.rs:138-156`).
- Inverse AES uses 16 `gmul` per column (`aes.rs:159-207`); connect-time only.
- CMAC feeds one byte at a time (`aes.rs:287-301`).
- `HashBuf::update`/`finish` are monomorphised for about 30 closures (code size).
- The MPDU header is parsed twice per packet (`ccm.rs:787, 824`).
- `gf128_mul` is bit-serial and the FFI CCMP shims over-allocate; both are FFI-only.

---

## N. Connect and reconnect time (`sta_fsm.rs`)

Timeline as implemented ✔: scan 13 × 90 ms = 1,170 ms → PBKDF2 if not cached → auth (2 s timeout) → assoc (2 s) → 4-way handshake (5 s). Backoff 500 → 1,000 → 2,000 → 4,000 ms.

### N1 ✔ The scan always sweeps all 13 channels at 90 ms — High for latency
- **Where:** `sta_fsm.rs:282`, `582-604`.
- **Cost:** at least 1.17 s before authentication on every connect and reconnect, even when the target answered on the first channel. The 90 ms dwell is shorter than a typical 102.4 ms beacon interval, and only one probe is sent per channel, so a lost probe can miss the AP and cost another full sweep.
- **Fix:** stop when the target is found; try the last channel first on reconnect; send two probes or lengthen the maximum dwell; respect the regulatory channel limit.
- **Risk:** early exit can pick a weaker AP in multi-AP networks.

### N2 ✔ No link-loss detection; a failed keepalive is re-sent on every poll — High
- **Where:** `sta_fsm.rs:621-641`, `899-904`.
- **Now:** beacons are ignored unless scanning. In the keepalive branch, `send_mpdu(...)?` returns before `last_tx_or_rx_ms` is updated, so after 30 s idle with the AP gone, every `poll()` sends a blocking 1 Mbps frame.
- **Cost:** an AP that disappears without a deauth is never detected, so reconnect time is unbounded; each poll can block for a TX timeout.
- **Fix:** track beacons from the associated BSSID and disconnect after N misses or M failed keepalives; always advance the keepalive timer.

### N3 ✔ Fixed dead time in reconnect; auth and assoc are never retransmitted — Medium–High
- **Where:** `sta_fsm.rs:283-288`, `606-620`.
- **Cost:** reconnect after a deauth takes about 1.7–1.8 s (500 ms backoff plus the sweep). One lost auth or assoc reply costs the 2 s timeout, the backoff and another sweep: about 4.8 s.
- **Fix:** immediate first reconnect; retransmit auth and assoc within the state; shorter timeouts.

### N4 PBKDF2 runs inline in `poll_tick` between scan and auth — Medium, first connect only
- **Where:** `sta_fsm.rs:828 → 1531`. `precompute_pmk` exists; call it before the scan or document it as required.

### N5 Channel switches run libphy with all interrupts masked under a cross-core spinlock — Medium for interrupt latency
- **Where:** `phy_bridge.rs:130-175, 559-573`; 14 switches per connect. Duration not determined.
- **Fix:** a separate non-masking lock for libphy calls, if the documented DPORT errata allows.

### N6 Minor
- `ScanCandidate` carries a 128-byte IE buffer ×16 (about 2.4 KB) though only the best is used.
- The RSN IE is parsed twice per beacon while scanning.
- 32 random bytes are fetched for every EAPOL frame.

---

## B. Boot, PHY and logging (`esp32-rf-clock`, seam, `phy_bridge.rs`)

### B1 ✔ Every cold boot runs a full RF calibration — Medium–High for boot time
- **Where:** `esp32-wifi-mac/src/phy_bridge.rs:409-410`. Nothing in the repo restores or saves calibration data.
- **Cost:** commonly quoted at around 100 ms extra; not verified here.
- **Fix:** expose a hook to restore the calibration blob before PHY init and save it after.

### B2 ✔ Every libphy log line is fully formatted, then discarded by default — Low–Medium
- **Where:** `esp32-rf-clock/src/printf_compat.rs:27-53`; `esp-wifi-sys-esp32-seam/src/printf_shim.rs:42-46`.
- **Fix:** return immediately when `sys-logs` is off.

### B3 Temperature sensor read busy-waits about 102 µs with all interrupts masked — Low–Medium
- **Where:** `esp32-rf-clock/src/rtc_rf.rs:160-180, 269`. Call frequency at runtime not determined.

### B4 Minor (code size)
- Integer formatting does 64-bit divide per digit (`printf_fmt.rs:336-354`).
- Float formatting is always linked but libphy never uses it (`printf_fmt.rs:436-494`).
- Nine printf entry points and three tables are pinned into the image though libphy does not import them (`printf_compat.rs:403-466`, `nvs_misc.rs:159-164`).

---

## P. Build, process and memory

### P1 ✔ No benchmarks or timing instrumentation exist — High (process)
- No `benches/`, no criterion, no on-target timing; CI runs only host fmt, clippy, tests and deny.
- **Fix:** host micro-benchmarks (PBKDF2, CCMP per frame, AES block, MIC, printf); an on-target cycle-counter harness for RX, TX, handshake and PHY init; a size report in CI.

### P2 ✔ The workspace release profile and rustflags do not reach consumers — High, potentially
- **Where:** `Cargo.toml:26-36`, `.cargo/config.toml`. The README tells consumers only about `[patch.crates-io]`.
- **Cost:** Cargo takes profiles from the consumer's root. A consumer on defaults gets no LTO, and in `dev` gets opt-level 0 for AES and SHA-1.
- **Fix:** document the required profile, including a per-package `opt-level = 3` for the crypto and MAC crates in `dev`; add an example firmware crate that CI builds.

### P3 ✔ No RAM placement of hot code; no `#[cold]` — Medium–High, potentially
- Zero uses of `#[ram]`, `.iram`, `.rwtext`, `#[cold]` or `#[inline(always)]`. The whole packet path and crypto run from flash through the cache.
- **Fix:** after measuring, place the RX/TX service routines, the CCMP path and the AES block function (and its table) in RAM. IRAM is scarce; section names depend on the consumer's linker script.

### P4 The driver struct is about 39 KB and `new()` returns it by value — Medium for RAM and stack
- **Where:** `smoltcp_phy.rs:287-359`. Three of its 1,600-byte buffers (`rx_mpdu_scratch`, `scratch_buf`, `eth_buf`) mainly carry the copies in R1; R1 and T4 can remove some of them (see R1). In-place initialisation would avoid a 39 KB stack temporary.

### P5 `esp32-wpa2` enables `c-supplicant-ffi` by default — Low–Medium
- **Where:** `esp32-wpa2/Cargo.toml:12-13`. The MAC crate turns it off, but `--workspace` builds turn it back on, so CI never tests the configuration that ships. The FFI path also recomputes PBKDF2 on every connect (`ffi.rs:702-713`) and runs EAPOL handling with interrupts masked (`ffi.rs:219-233, 788-791`).
- **Fix:** `default = []` and a CI job for the feature-off build.

### P6 Minor
- One opt-level for hot and cold code.
- Panic formatting is kept alive by slice bounds checks (immediate-abort build option not documented).
- smoltcp socket features are enabled though only `phy` and `time` are used.
- Handshake message 3 uses about 1.5–2.5 KB of stack (`handshake.rs:607, 709, 851, 877`); `verify_mic` copies the frame into a 384-byte buffer to blank 16 bytes.

---

## H. Hardware options (change the "pure Rust" design; all need hardware validation)

- **H1 Let the MAC encrypt TX frames.** Keys are already installed and used for RX; the driver sets the software-bypass bits (`lmac_mmio.rs:1454-1462`). Would remove software CCMP from TX entirely. Whether this works on this TX path is unknown.
- **H2 AES peripheral** for the CCM block cipher: estimated 100–250 cycles per block against about 1,000 for T-tables. Needs clock enable and cross-core locking; the host build still needs the software path.
- **H3 SHA peripheral** for PBKDF2. Possibly unnecessary once C3 lands, since the PMK is cached.

---

## Checked and already fine

- No floating point and no 64-bit division on the packet path; ring index maths is power-of-two.
- MMIO allow-list checks are `const` and should fold away for constant addresses.
- smoltcp writes TX frames directly into the driver buffer; the AP RX path decapsulates straight into its queue slot.
- Beacons while associated cost only a header parse; frames for other stations are dropped right after it.
- The station path caches the PMK across reconnects.
- Linear scans are tiny (4 AP clients, 4 group-key slots, 16 scan entries).
- `panic = "abort"` is the target default; release has overflow checks and debug assertions off.
- No explicit `panic!`, `unwrap` or `expect` in non-test library code.

## Not determined

- Real cycle counts and code sizes (no build, no hardware).
- How many times the MAC retries before reporting an ACK failure.
- Duration of libphy channel switches under the interrupt mask.
- Whether RX DMA reload can be batched; whether OFDM rates above 24 Mbps are validated.
- How consumers instantiate the driver and how often they call `poll()` (this sets RX latency, since nothing is interrupt-driven).
- Whether libphy's logging and temperature calls run in steady state or only at init.
