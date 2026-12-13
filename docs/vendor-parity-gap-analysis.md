# `esp32-wifi-mac-rs` vs Espressif Vendor Wi-Fi Stack: Parity Gap Analysis

- **Audited Pure-Rust Baseline**: `esp32-wifi-mac-rs` at commit `666eb62` (`2026-12-13`, `31,889` LOC across 4 crates)
- **Vendor Reference Baseline**: Espressif closed-source Wi-Fi stack (`libnet80211`, `libpp`, `libwpa_supplicant`, `libcoexist`, `libphy`) behind patched `esp-radio 1.0.0-beta.1` + `esp-rtos 0.4.0` as measured live on ESP32 (`Louder-ESP32-RS`, `Test-Bed`, `282 KiB` C blobs + `24.5 KiB` Rust OSI shim)
- **Purpose**: Document every verified gap where `esp32-wifi-mac-rs` does not yet equal or exceed the vendor stack, with exact file/line citations, failure mechanics, and measurable parity criteria.

> [!NOTE]
> `docs/performance-review.md` covers older commit `294b1f8`. Commit `666eb62` already resolved several findings from that earlier review. Every gap below reflects verified `HEAD` (`666eb62`) source code.

---

## Baseline Verified as Fixed in Commit `666eb62`

Do not spend time on these items; commit `666eb62` already landed them:

| Earlier Issue (`294b1f8`) | Current Status at `666eb62` | Evidence |
|---|---|---|
| 5-copy RX path and `1,536 B` stack RX token | Resolved: `StaRxToken<'a>(&'a [u8])` borrows straight from `rx_queue`, `handle_rx_mpdu_into` decapsulates in place, and fast-path `addr1` filter rejects unmatched frames early | `crates/esp32-wifi-mac/src/smoltcp_phy.rs:103-109, 2013-2016`; `sta_fsm.rs:864-883` |
| RX queue (`8`) vs poll budget (`16`) / burst (`4`) mismatch | Resolved: `MAX_RX_PER_POLL = RX_ETH_QUEUE_CAP = max_burst_size = 8`, with batched `reload_rx_dma()` every 4 recycled slots | `crates/esp32-wifi-mac/src/smoltcp_phy.rs:153-160, 2037` |
| Byte-by-byte volatile RX DMA scrub | Improved: switched to 32-bit word-wise `write_volatile(..., 0u32)` | `crates/esp32-wifi-mac/src/dma_ring.rs:1051-1075` |
| `~39 KiB` driver constructed by value on stack | Resolved: `Esp32StaWifiDriver::init_in_place` initializes `~32 KiB` driver directly inside `MaybeUninit` | `crates/esp32-wifi-mac/src/smoltcp_phy.rs:1113-1143` |
| Synchronous busy-wait STA TX (`50,000` polls) | Resolved for STA Ethernet TX: `submit_tx_async_with_crypto` + `PendingStaTx` + `advance_pending_tx` run asynchronously across `poll()` ticks; `Device::transmit` returns `None` while busy | `crates/esp32-wifi-mac/src/lmac_mmio.rs:1550-1630`; `smoltcp_phy.rs:888-942, 2019-2031` |
| `1,536 B` plaintext staging copy in TX CCMP | Resolved: fused single-pass split-input `aes_ccm_ae_split` reads split headers/payload once | `crates/esp32-wpa2/src/crypto/ccm.rs:106-165` |
| Mandatory software CCMP on TX | Partially resolved: opt-in hardware CCMP TX (`set_hw_ccmp_tx(bool)`, `TxCrypto::Hardware { key_slot }`) now exists, though disabled by default | `crates/esp32-wifi-mac/src/smoltcp_phy.rs:1860-1867`; `sta_fsm.rs:493, 542` |

---

## Executive Summary of Active Parity Gaps

Severity scale:
- **P0 (Parity Blocker)**: Prevents `esp32-wifi-mac-rs` from matching vendor throughput, reliability, security, or core hardware support in production workloads.
- **P1 (Major Deficit)**: Measurably trails vendor latency, security coverage, boot speed, or power consumption.
- **P2 (Feature / Ecosystem Gap)**: Limits drop-in replacement across ESP32 apps and tooling.

| ID | Sev | Area | Summary of Deficit vs Vendor | Primary Location |
|---|---|---|---|---|
| `GAP-01` | **P0** | PHY / 802.11n | No 802.11n HT20/HT40 association, QoS Data, MCS rates, or A-MPDU / Block Ack | `frames_80211.rs:662-733`, `rate_ctrl.rs:340-353`, `lmac_mmio.rs:1584` |
| `GAP-02` | **P0** | Rate Control | `RateController` is unused on STA TX; data frames always start at `11 Mbps` CCK | `smoltcp_phy.rs:1027`, `sta_fsm.rs:1008-1023`, `rate_ctrl.rs:319-356` |
| `GAP-03` | **P1** | TX Hardware | Single hardware TX slot (`slot 0`); no multi-descriptor or WMM EDCA queues | `lmac_mmio.rs:1570-1630`, `smoltcp_phy.rs:1038-1050` |
| `GAP-04` | **P1** | `smoltcp` PHY | `Device::receive` returns `None` whenever any TX frame is in flight (RX starvation) | `smoltcp_phy.rs:2000-2016` |
| `GAP-05` | **P1** | SoftAP TX | SoftAP hardcodes `6 Mbps` unicast / `1 Mbps` broadcast with synchronous TX | `ap_fsm.rs:324, 415-420`, `smoltcp_phy.rs:724` |
| `GAP-06` | **P0** | Concurrency | Pure polling only; zero Wi-Fi hardware IRQs and zero `embassy-net-driver` / async wakers | `smoltcp_phy.rs:1418`, repo-wide |
| `GAP-07` | **P0** | RX Buffers | Shallow 8-slot internal-DRAM RX ring; zero PSRAM spill; unconditional DMA scrub | `smoltcp_phy.rs:153-157, 1102`, `dma_ring.rs:1051-1075` |
| `GAP-08` | **P1** | IRAM / Dual-Core | Zero `#[ram]` hot paths; interrupt-masked cross-core lock without dual-core `dport_stall` | `phy_bridge.rs:130-208`, `rtc_rf.rs:160-180` |
| `GAP-09` | **P0** | SoftAP Security | SoftAP is Open (unencrypted) only and mutually exclusive with STA (no `AP+STA`) | `ap_fsm.rs:1-6`, `smoltcp_phy.rs:1042-1050` |
| `GAP-10` | **P1** | Auth / Standards | No WPA3-SAE, no 802.11w PMF in STA FSM, no 802.1X EAP; `c-supplicant-ffi` enabled by default | `esp32-wpa2/Cargo.toml:12`, `sta_fsm.rs`, `handshake.rs` |
| `GAP-11` | **P1** | Crypto Speed | HW CCMP TX defaults to `false`; byte-wise SW AES, per-packet key schedule, uncached PBKDF2 | `sta_fsm.rs:493`, `aes.rs:108-156`, `ccm.rs:129`, `kdf.rs:35-40` |
| `GAP-12` | **P0** | Link Reliability | No beacon-miss link-loss detection; failed keepalive loops every `poll_tick` without disconnect | `sta_fsm.rs:788-812, 897-900` |
| `GAP-13` | **P1** | Scan / Reconnect | Hardcoded 13-channel × `90 ms` (`1.17 s`) sweep; ignores country limits; no fast reconnect | `sta_fsm.rs:302-308, 750-787` |
| `GAP-14` | **P1** | Power Save | No 802.11 Modem Sleep, TIM/DTIM parsing, PS-Poll, or TSF beacon wake schedule | `frames_80211.rs:1291`, repo-wide |
| `GAP-15` | **P2** | Radio Control | Hardcoded `19.5 dBm` TX power at `init()`; no runtime TX power, bandwidth, passive scan, or roam API | `smoltcp_phy.rs:1219`, `phy_bridge.rs:600` |
| `GAP-16` | **P0** | BT Coexistence | Zero runtime Bluetooth / BLE coexistence arbiter (`libcoexist` stripped) | `esp-wifi-sys-esp32-seam/build.rs:36-39`, `rtc_rf.rs:154, 413` |
| `GAP-17` | **P1** | Silicon Support | Classic ESP32 LMAC only; zero ESP32-S2 / S3 / C3 / C6 support | `esp32-wifi-mac/Cargo.toml:14-15`, `regs.rs` |
| `GAP-18` | **P1** | RF Cal & Logs | Full RF calibration every cold boot (no NVS cal hook); `libphy` printf formats even when off | `phy_bridge.rs:409-410`, `printf_compat.rs:27-53`, `printf_shim.rs:42-46` |
| `GAP-19` | **P2** | Ecosystem | Pinned to `smoltcp 0.12.0` with unused socket features; consumer profile flags undocumented | `esp32-wifi-mac/Cargo.toml:11`, `Cargo.toml:26-36`, `README.md` |
| `GAP-20` | **P2** | Aux Features | No public Sniffer/Promiscuous API, raw 802.11 TX, ESP-NOW, CSI, FTM, or multicast HW filter | `lmac_mmio.rs:1181-1198` |
| `GAP-21` | **P2** | Verification | Zero on-target benchmarks (iperf, latency, drops, connect time) or hardware CI gates | `docs/performance-review.md`, `.github/workflows/rust.yml` |

---

## 1. Radio, 802.11n PHY & Throughput Deficits

### `GAP-01` (P0): No 802.11n HT20/HT40, QoS Data, MCS Rates, or A-MPDU / Block Ack
- **Where**: `crates/esp32-wifi-mac/src/frames_80211.rs:662-733`, `crates/esp32-wifi-mac/src/rate_ctrl.rs:340-353`, `crates/esp32-wifi-mac/src/lmac_mmio.rs:1583-1623`
- **Root Cause**:
  1. `build_assoc_req` emits SSID, Supported Rates, Extended Supported Rates, RSN IE, and `WMM_INFO_IE`, but **omits HT Capabilities (Tag 45)**. As a result, every AP downgrades the station to legacy 802.11b/g.
  2. Outbound STA frames use non-QoS 802.11 Data headers (`rate_ctrl.rs:342-344`).
  3. `lmac_mmio.rs:1584-1586` explicitly rejects all Short Guard Interval HT rates (`Mcs0Sgi..Mcs7Sgi`) with `LmacError::UnsupportedRate`.
  4. Zero ADDBA / DELBA / Block Ack session state or A-MPDU aggregation exists for RX or TX.
- **Impact vs Vendor**: Vendor `libnet80211` negotiates HT20/HT40 MCS0–7 (`65–72.2 Mbps` PHY on HT20) with A-MPDU Block Ack (`rx_ba_win(4..16)`), amortizing inter-frame space and ACK airtime across bursts. Without 802.11n and A-MPDU, real TCP throughput stays 3×–6× below vendor.
- **Parity Target**: Advertise HT Capabilities (Tag 45) in Association Request, send QoS Data frames, support MCS0–7 (LGI and verified SGI), and support RX/TX Block Ack (ADDBA + `rx_ba_win >= 4`).

### `GAP-02` (P0): `RateController` Is Dead Code on the STA Data TX Path
- **Where**: `crates/esp32-wifi-mac/src/smoltcp_phy.rs:1027`, `crates/esp32-wifi-mac/src/sta_fsm.rs:1008-1023`, `crates/esp32-wifi-mac/src/rate_ctrl.rs:319-356, 391`
- **Root Cause**:
  1. `transmit_staged_sta_eth` (`smoltcp_phy.rs:1027`) and `transmit_eth` (`sta_fsm.rs:1019`) always start from `STA_DATA_FALLBACK_RATES = [Rate11mL, Rate11mS, Rate6m]`.
  2. `RateController::current_data_rate()` (`rate_ctrl.rs:391`) has zero callers outside unit tests.
  3. The station does not parse the AP's Supported Rates or Extended Supported Rates elements during scan/association, and `RATE_LADDER` (`rate_ctrl.rs:345-353`) caps at `24 Mbps` (omits `36`, `48`, and `54 Mbps` OFDM as well as MCS0–7).
  4. `record_eth_tx_outcome` (`sta_fsm.rs:974-986`) notifies `rate_ctrl.on_tx_failure()` only after all 3 attempts fail, so per-rate PER statistics are distorted.
- **Impact vs Vendor**: Every `1,500 B` uplink frame transmits at `11 Mbps` CCK (`~1.2 ms` airtime vs `~0.25 ms` at `54 Mbps` OFDM or `< 0.2 ms` at MCS7), capping uplink near `5–7 Mbps` and wasting channel airtime.
- **Parity Target**: Parse peer Supported/Extended Rates + HT MCS sets, drive initial TX attempts from `RateController` up to `54 Mbps` OFDM / `MCS7`, step down per attempt on ACK failure, and feed first-attempt outcomes into PER-based rate adaptation.

### `GAP-03` (P1): Single Hardware TX Slot (`slot 0`) and No WMM EDCA Hardware Queues
- **Where**: `crates/esp32-wifi-mac/src/lmac_mmio.rs:1570-1630`, `crates/esp32-wifi-mac/src/smoltcp_phy.rs:1038-1050`
- **Root Cause**: `Esp32StaWifiDriver` owns a single `WifiTxSlot<1600>` and one `Option<PendingStaTx>`. Only one frame can occupy the hardware TX engine at a time; all traffic shares slot 0 with no WMM AC_VO / AC_VI / AC_BE / AC_BK queue separation.
- **Impact vs Vendor**: Vendor pipelines multiple TX descriptors across hardware slots (`tx_queue_size(6)` and `dynamic_tx_buf_num(10..32)` in `Louder-ESP32-RS`), keeping the air busy back-to-back and prioritizing voice/control traffic.
- **Parity Target**: Support a multi-entry TX ring (`>= 4–8` queued frames) backed by multiple LMAC TX hardware slots (or hardware DMA chaining) with WMM QoS priority mapping.

### `GAP-04` (P1): `Device::receive` Starves RX Delivery Whenever a TX Frame Is In Flight
- **Where**: `crates/esp32-wifi-mac/src/smoltcp_phy.rs:2000-2016`
- **Root Cause**: `smoltcp::phy::Device::receive` returns `Option<(RxToken, TxToken)>`. Because `Esp32StaWifiDriver` has only one TX slot, line 2010 checks:
  ```rust
  if self.tx.tx_slot.is_in_flight() || !self.tx.tx_pending_idle() {
      return None;
  }
  ```
- **Impact vs Vendor**: Even when `rx_queue` holds valid decapsulated Ethernet frames, `smoltcp` receives **zero** packets while any outbound frame awaits its 802.11 ACK. Under full-duplex TCP (e.g., HTTP/audio download + TCP ACKs), TX airtime directly stalls RX processing and triggers unnecessary RX ring overflows.
- **Parity Target**: Decouple RX delivery from TX slot availability by backing `TxToken` with a multi-slot TX queue (`GAP-03`) so `Device::receive` drains `rx_queue` without head-of-line stalls.

### `GAP-05` (P1): SoftAP Hardcodes `6 Mbps` Unicast / `1 Mbps` Broadcast With Synchronous TX
- **Where**: `crates/esp32-wifi-mac/src/ap_fsm.rs:324, 415-420`, `crates/esp32-wifi-mac/src/smoltcp_phy.rs:724`
- **Root Cause**: SoftAP transmits beacons, probe responses, and broadcasts synchronously at `1 Mbps` (`~12.5 ms` per `1,500 B` broadcast), and caps unicast downlink at `6 Mbps` with no per-client rate controller.
- **Impact vs Vendor**: SoftAP downlink caps near `4–5 Mbps`, and bursts of probe requests or broadcasts block the caller loop for tens of milliseconds.
- **Parity Target**: Add asynchronous AP TX, per-client adaptive rate control, and probe-response rate limits.

---

## 2. Hardware Interrupts, Buffering & Concurrency Deficits

### `GAP-06` (P0): Pure Polling Model — Zero Wi-Fi Hardware Interrupts and Zero Async/Embassy Integration
- **Where**: `crates/esp32-wifi-mac/src/smoltcp_phy.rs:1418`, repo-wide (zero `interrupt_handler`, zero `Waker`, zero `async fn`)
- **Root Cause**: `Esp32StaWifiDriver` registers no Xtensa Wi-Fi MAC interrupt (`WIFI_MAC` / `WIFI_PWR`). RX draining, TX completion, retries, and timers advance strictly inside caller-invoked `driver.poll(now_ms)`. It implements neither `embassy_net_driver::Driver` nor `Waker` notification.
- **Impact vs Vendor**: Vendor `esp-radio` services RX/TX completion immediately in hardware ISRs and wakes `AtomicWaker`s (`TRANSMIT_WAKER`, `SCAN_DONE_WAKER`) plus its Core 0 Wi-Fi task. In `esp32-wifi-mac-rs`, any `20–50 ms` application pause (TLS handshake, audio decode, sensor I/O) leaves hardware DMA descriptors unserviced and causes immediate packet loss.
- **Parity Target**: Add an IRAM-resident Wi-Fi MAC ISR that drains RX descriptors and completes TX slots on hardware IRQ, paired with optional `embassy-net-driver` / `AtomicWaker` traits alongside the synchronous `smoltcp::phy::Device` API.

### `GAP-07` (P0): Shallow 8-Slot Internal-DRAM RX Ring With Zero PSRAM Spill and Unconditional Scrub
- **Where**: `crates/esp32-wifi-mac/src/smoltcp_phy.rs:153-157, 1102`, `crates/esp32-wifi-mac/src/dma_ring.rs:1051-1075`
- **Root Cause**:
  1. `WifiRxRing<8, 1600>` and `RxEthQueue` (`RX_ETH_QUEUE_CAP = 8`) hold at most 8 frames, all fixed in internal DRAM.
  2. `dma_ring.rs:1051-1075` runs a volatile 32-bit zero-scrub across `prev_len` on every recycled RX descriptor, even for frames dropped immediately by address or frame-type filters (heavy on busy 2.4 GHz channels or in promiscuous AP/scan modes).
- **Impact vs Vendor**: On `Louder-ESP32-RS` live hardware (`Test-Bed`), even a `10`-slot RX queue suffered `94,291` drops (`1.91 drops/s`) during Core 0 TLS/HTTP bursts; copying RX frames into a `64`-slot PSRAM queue (`esp_alloc::ExternalMemory`) and freeing internal-SRAM DMA buffers immediately reduced drops to `0`. An 8-slot non-ISR ring overflows far faster under real TCP windows or streaming traffic.
- **Parity Target**: Add an ISR-fed decoupled RX queue with configurable depth (including optional PSRAM/external-allocator spill so internal DMA descriptors recycle immediately) and restrict buffer scrubbing to frames that actually carry sensitive payload data (or scrub only on mode/key teardown).

### `GAP-08` (P1): Zero IRAM Placement on Hot Paths and Unverified Dual-Core Flash-Cache Safety
- **Where**: `crates/esp32-wifi-mac/src/phy_bridge.rs:130-208`, `crates/esp32-rf-clock/src/rtc_rf.rs:160-180`, repo-wide (zero `#[ram]` / `.iram1` annotations)
- **Root Cause**:
  1. All RX/TX/CCMP/AES functions execute from SPI Flash through the instruction cache. Once hardware Wi-Fi IRQs (`GAP-06`) exist, any Flash erase/write (OTA or NVS) will crash if ISR-reachable code or locks live in Flash.
  2. `phy_bridge.rs` acquires a cross-core interrupt-masked spinlock (`with_mmio_rmw_lock`) across full `libphy` calls (14 channel switches per scan) and `rtc_rf.rs:160-180` busy-waits `~102 us` with interrupts masked during `temprature_sens_read`. Unlike `vendor/esp-radio/src/wifi/os_adapter/mod.rs:576-865`, it has no `FROM_CPU_INTR2` dual-core `dport_stall` handshake for ESP32 ECO 3.10 DPORT concurrency.
- **Impact vs Vendor**: High worst-case interrupt latency during channel switches and temperature reads, plus cache-miss jitter on packet paths and missing Flash-cache-off ISR safety once interrupts are enabled.
- **Parity Target**: Place ISR-reachable MAC/DMA handlers and spinlocks in IRAM (`#[ram]` / `.iram1`), keep `libphy` calls outside interrupt-masked regions where ECO 3.10 allows, and add dual-core `dport_stall` coordination for multi-core ESP32 apps.

---

## 3. Security, SoftAP & Cryptographic Deficits

### `GAP-09` (P0): SoftAP Is Open (Unencrypted) Only and Mutually Exclusive With STA
- **Where**: `crates/esp32-wifi-mac/src/ap_fsm.rs:1-6`, `crates/esp32-wifi-mac/src/smoltcp_phy.rs:1042-1050`
- **Root Cause**: `ApMacCore` supports only unencrypted Open System authentication and plaintext `ToDS`/`FromDS` data frames. `DriverTxState` tracks mode with a single `ap_active: bool`, so STA and AP cannot run simultaneously.
- **Impact vs Vendor**: Vendor supports fail-closed WPA2-PSK SoftAP (protecting setup portals and credentials on air) and concurrent `AccessPointStation` mode (needed to run a provisioning web portal while scanning nearby APs or testing user Wi-Fi credentials).
- **Parity Target**: Add an AP-side WPA2-PSK Authenticator (RSN IE in beacons/probe responses, per-client 4-Way Handshake, per-client PTK + broadcast GTK in hardware key slots) and dual-interface `AP+STA` MAC/DMA support.

### `GAP-10` (P1): No WPA3-SAE, No 802.11w PMF in STA FSM, No 802.1X EAP, and Wrong Default Feature
- **Where**: `crates/esp32-wpa2/Cargo.toml:12-13`, `crates/esp32-wpa2/src/handshake.rs`, `crates/esp32-wifi-mac/src/sta_fsm.rs`
- **Root Cause**:
  1. Pure-Rust STA handshake implements WPA/WPA2-PSK (`CCMP`/`TKIP`) only. It lacks WPA3-SAE (Dragonfly ECC P-256 + H2E), 802.11w Protected Management Frames (BIP-CMAC / IGTK + protected deauth/disassoc validation in `sta_fsm.rs`), and 802.1X EAP (Enterprise).
  2. `crates/esp32-wpa2/Cargo.toml:12` keeps `default = ["c-supplicant-ffi"]`, even though `esp32-wifi-mac` disables it (`default-features = false`). Workspace CI (`cargo test --workspace`) therefore builds with `c-supplicant-ffi` turned on and never tests the pure-Rust default shipping configuration.
- **Impact vs Vendor**: Cannot join WPA3-only or PMF-Required routers (increasingly default on Wi-Fi 6/7 APs) or enterprise networks; vulnerable to forged unauthenticated deauth frames on PMF-capable APs.
- **Parity Target**: Set `default = []` in `esp32-wpa2/Cargo.toml` and add CI coverage for both feature states; implement 802.11w PMF (BIP-CMAC + RSN cap bits) and WPA3-SAE (P-256 H2E + hunting-and-pecking).

### `GAP-11` (P1): Hardware CCMP TX Defaults to `false`; Software AES and PBKDF2 Remain Unoptimized
- **Where**: `crates/esp32-wifi-mac/src/sta_fsm.rs:493, 542`, `crates/esp32-wpa2/src/crypto/aes.rs:108-156`, `crates/esp32-wpa2/src/crypto/ccm.rs:129`, `crates/esp32-wpa2/src/kdf.rs:35-40`
- **Root Cause**:
  1. `use_hw_ccmp_tx` initializes to `false` (`sta_fsm.rs:493, 542`), so callers pay full software CCMP CPU cost on every TX packet unless they explicitly enable `set_hw_ccmp_tx(true)`.
  2. `aes.rs:108-156` computes AES byte-by-byte (`SBOX` lookups + 16 `gmul` calls per round, `~4,000–5,000` cycles/block vs `~1,000` cycles for 32-bit T-tables or `~100–250` cycles on the ESP32 hardware AES engine).
  3. `ccm.rs:129` calls `Aes128Key::new(key)` on every packet instead of storing the expanded round keys alongside PTK/GTK.
  4. `kdf.rs:35-40` calls `hmac_sha1_vector(passphrase, &[&u])` on all `8,192` PBKDF2 iterations (`32,768` SHA-1 compressions instead of `~16,400` with precomputed inner/outer SHA-1 pad states) and does not use the ESP32 hardware SHA peripheral.
- **Impact vs Vendor**: When HW CCMP TX is off, each `1,500 B` TX frame burns `~1.5–4 ms` of CPU time (comparable to or exceeding on-air time). First-connect PBKDF2 blocks `poll_tick` for `~450 ms` unless callers invoke `precompute_pmk()` beforehand.
- **Parity Target**: Validate HW CCMP TX on silicon across unicast/rekey/retry paths and flip `use_hw_ccmp_tx` default to `true`; cache expanded AES round keys; upgrade software AES to 32-bit T-tables (plus optional ESP32 hardware AES accelerator); cache PBKDF2 HMAC inner/outer SHA-1 states.

---

## 4. Connection Lifecycle, Scanning, Reliability & Power Save Deficits

### `GAP-12` (P0): No Beacon-Miss Link-Loss Detection and Broken Keepalive Error Loop
- **Where**: `crates/esp32-wifi-mac/src/sta_fsm.rs:306, 788-812, 897-900`
- **Root Cause**:
  1. While `StaState::Connected`, beacons from the associated BSSID do not update a beacon watchdog timestamp or trigger disconnect on sustained beacon loss.
  2. In `poll_tick` (`sta_fsm.rs:789-812`), after `KEEPALIVE_INTERVAL_MS` (`30,000 ms`) of silence, the station transmits a null-data frame. If the AP disappeared silently (power loss or out-of-range without deauth), `send_mpdu` returns an ACK/timeout error **before** `self.last_tx_or_rx_ms = now_ms` runs (`L806`). The FSM never transitions to `Disconnected` and re-sends a failing `1 Mbps` keepalive on every subsequent `poll_tick`.
- **Impact vs Vendor**: A router reboot or range loss leaves the station permanently stuck in `StaState::Connected` (dead link forever) while spamming failed keepalives. Vendor blobs detect missed beacons within ~2–5 seconds and automatically reconnect.
- **Parity Target**: Track last received beacon timestamp from the associated BSSID, trigger `handle_disconnection` after configurable beacon loss (e.g., `~3 s` or `N` missed beacons) or `M` consecutive failed keepalives, and always advance `last_tx_or_rx_ms` on keepalive attempt.

### `GAP-13` (P1): Slow, Regulatory-Blind Full-Channel Scan and Sluggish Reconnect
- **Where**: `crates/esp32-wifi-mac/src/sta_fsm.rs:302-308, 750-787`
- **Root Cause**:
  1. `sta_fsm.rs:751` hardcodes `self.current_scan_channel < 13`, ignoring regulatory country limits (transmits active probes on channels 12–13 in US `1..=11` domain; misses channel 14 in JP).
  2. Every connect and reconnect sweeps all 13 channels at `SCAN_CHANNEL_DWELL_MS = 90 ms` (`1,170 ms` minimum) with a single Probe Request per channel (`90 ms` is shorter than a standard `102.4 ms` beacon interval, so one lost probe misses the AP for an entire cycle).
  3. No last-channel-first fast reconnect and no early scan exit on matching BSSID/SSID.
  4. `AuthWait` (`2,000 ms`) and `AssocWait` (`2,000 ms`) never retransmit a lost Authentication or Association Request; one lost management frame wastes `2,000 ms + 500 ms backoff + 1,170 ms rescan = ~3.7 s`.
  5. `INITIAL_BACKOFF_MS = 500` delays even the very first reconnect attempt.
- **Impact vs Vendor**: Connect and reconnect latency is 2×–5× slower than Espressif's stack and violates FCC channel 12–13 active-probe restrictions.
- **Parity Target**: Enforce country regulatory channel masks (passive-only on restricted channels), probe last-known channel first on reconnect, send 2 probes or dwell `>= 110 ms` per channel with early-exit mode, retransmit Auth/Assoc every `~250 ms`, and start first reconnect immediately (`0 ms` initial backoff).

### `GAP-14` (P1): Zero 802.11 Power Save / Modem Sleep Support
- **Where**: `crates/esp32-wifi-mac/src/frames_80211.rs:1291`, repo-wide
- **Root Cause**: No TIM (Tag 5) bitmap parsing in STA beacons, no Null-Data PM-bit state transitions, no PS-Poll frame exchange, no hardware TSF beacon-sync timer, and no `phy_disable_rx` / modem-sleep duty cycling between DTIM beacons.
- **Impact vs Vendor**: Active Wi-Fi RX draws `~80–120 mA` continuously vs `~15–30 mA` average under vendor `PowerSaveMode::Minimum`/`Maximum`. Unsuitable for battery-powered ESP32 sensors.
- **Parity Target**: Implement `PowerSaveMode::{None, Minimum, Maximum}` with TIM/DTIM parsing, Null-Data PM-bit negotiation, PS-Poll / U-APSD retrieval, and RF/MAC sleep between beacons.

### `GAP-15` (P2): Hardcoded RF Config and Missing Radio / Roaming Controls
- **Where**: `crates/esp32-wifi-mac/src/smoltcp_phy.rs:1219`, `crates/esp32-wifi-mac/src/phy_bridge.rs:600`
- **Root Cause**:
  1. `smoltcp_phy.rs:1219` hardcodes `phy_set_max_tx_power_qdbm(78)` (`19.5 dBm`) during `init()`, with no public runtime setter on `Esp32StaWifiDriver`.
  2. No driver API for country code, `HT20`/`HT40` channel bandwidth, passive scan mode, explicit BSSID pinning, RSSI-threshold roaming between multi-AP BSSIDs, or hidden-SSID scan options.
- **Impact vs Vendor**: Consumers cannot reduce TX power for thermal/EMI budgets (e.g., `Louder-ESP32-RS` caps TX power to `13 dBm` / `52` qdBm to prevent audio supply droop) or enforce regional rules cleanly.
- **Parity Target**: Expose runtime TX power, country code, bandwidth, passive/targeted scan, BSSID pinning, and RSSI roam threshold APIs on `Esp32StaWifiDriver`.

---

## 5. Platform, Coexistence, RF Calibration & Ecosystem Deficits

### `GAP-16` (P0 for BTDM/BLE Apps): Zero Runtime Bluetooth / BLE Coexistence Arbiter
- **Where**: `crates/esp-wifi-sys-esp32-seam/build.rs:36-39`, `crates/esp32-rf-clock/src/rtc_rf.rs:154, 413`
- **Root Cause**: `esp-wifi-sys-esp32-seam` excludes `libcoexist.a`. While `esp32-rf-clock` reproduces `coex_bt_high_prio` (13 MMIO steps needed by `libphy` calibration), no runtime Packet Traffic Arbitration (PTA) scheduler (`coex_init`, `coex_schm_*`, `coex_preference_set`) exists to time-slice the shared 2.4 GHz radio between Wi-Fi and BTDM/BLE.
- **Impact vs Vendor**: Any ESP32 app that uses Bluetooth Classic A2DP or BLE alongside Wi-Fi (including `Louder-ESP32-RS` main firmware) cannot adopt `esp32-wifi-mac-rs` because Wi-Fi and BT collide on the single RF chain.
- **Parity Target**: Implement a Rust PTA hardware arbiter (registering Wi-Fi/BT priority windows and `CoexPreference::{Wifi, Bt, Balance}`) or provide an opt-in Cargo feature in `esp-wifi-sys-esp32-seam` that links `libcoexist.a` with Rust adapter hooks.

### `GAP-17` (P1): Classic ESP32 Only — Zero ESP32-S2 / S3 / C3 / C6 Support
- **Where**: `crates/esp32-wifi-mac/Cargo.toml:14-15`, `crates/esp32-wifi-mac/src/regs.rs`, `crates/esp-wifi-sys-esp32-seam/`
- **Root Cause**: MMIO addresses, DMA descriptor bits, key table layout, and `esp-phy` / `esp-wifi-sys-esp32 0.3.0` bindings hardcode classic ESP32 silicon.
- **Impact vs Vendor**: `esp-radio` supports ESP32, S2, S3, C2, C3, C5, C6, and H2 through one API. Projects targeting both ESP32 and ESP32-S3 (such as `Louder-ESP32-RS`) cannot switch to `esp32-wifi-mac-rs` uniformly.
- **Parity Target**: Abstract the LMAC register/DMA layer behind a chip HAL trait and add ESP32-S3 (Xtensa LX7) and ESP32-C3/C6 (RISC-V) backends.

### `GAP-18` (P1): Full RF Calibration on Every Cold Boot and Wasted `libphy` `printf` Work
- **Where**: `crates/esp32-wifi-mac/src/phy_bridge.rs:409-410`, `crates/esp32-rf-clock/src/printf_compat.rs:27-53, 403-466`, `crates/esp32-rf-clock/src/printf_fmt.rs:436-494`, `crates/esp-wifi-sys-esp32-seam/src/printf_shim.rs:42-46`
- **Root Cause**:
  1. `XtensaPhySession::new()` runs a full RF calibration on every cold boot (`~100 ms+`) with no trait/callback to load or save `esp_phy_calibration_data_t` in NVS/flash.
  2. When `sys-logs` is disabled (default), `printf_compat.rs` still formats every `libphy` log line before `printf_shim.rs:42-46` discards it, and always links unused float-formatting code (`printf_fmt.rs:436-494`) and pinned symbol tables (`nvs_misc.rs:159-164`).
- **Impact vs Vendor**: Slower cold-boot time-to-Wi-Fi, unnecessary flash bloat, and wasted CPU cycles during PHY init/calibration.
- **Parity Target**: Expose an optional `PhyCalibrationStore` load/save hook, return immediately in `printf_compat.rs` when `sys-logs` is off, and gate float formatting behind an opt-in feature.

### `GAP-19` (P2): `smoltcp` Version Lag, Extra Features, and Undocumented Consumer Profiles
- **Where**: `crates/esp32-wifi-mac/Cargo.toml:11`, `Cargo.toml:26-36`, `README.md`
- **Root Cause**:
  1. `esp32-wifi-mac` pins `smoltcp = "0.12.0"` while current `esp-hal` / `Louder-ESP32-RS` workspaces use `smoltcp = "0.13.1"`, causing duplicate crates or version conflicts.
  2. `esp32-wifi-mac/Cargo.toml:11` enables `socket-tcp`, `socket-dhcpv4`, and `iface-max-addr-count-2` even though the library uses only `smoltcp::phy` and `smoltcp::time`.
  3. Workspace `[profile.release]` (`opt-level = 3`, `lto = "fat"`) does not apply to consumer workspaces, and `README.md` does not warn consumers that `dev` defaults (`opt-level = 0`) cripple AES/SHA-1/CCMP performance.
- **Impact vs Vendor**: Friction during integration into modern `esp-hal` projects and accidental slow consumer builds.
- **Parity Target**: Upgrade to `smoltcp 0.13`, trim features to `["medium-ethernet"]` (or feature-gate `smoltcp`), and document recommended `[profile.dev.package.*]` / `[profile.release]` settings in `README.md`.

### `GAP-20` (P2): Missing Auxiliary Vendor Wi-Fi Capabilities
- **Where**: `crates/esp32-wifi-mac/src/lmac_mmio.rs:1181-1198`
- **Root Cause**: Several vendor `esp-radio` / ESP-IDF capabilities have no public API in `esp32-wifi-mac-rs`:
  - Promiscuous / Sniffer mode callback (promiscuous bypass is internal to scan/AP only)
  - Raw 802.11 management/data frame TX injection API
  - ESP-NOW connectionless peer transport
  - Hardware multicast MAC filter programming
  - CSI (Channel State Information) and FTM (Fine Timing Measurement)
- **Impact vs Vendor**: Applications needing multicast filtering (mDNS/AirPlay/Spotify Discovery), ESP-NOW, or packet capture cannot migrate without custom hooks.
- **Parity Target**: Expose multicast filter registration first (needed by mDNS/AirPlay), followed by promiscuous sniffer, raw 802.11 TX, and ESP-NOW APIs.

### `GAP-21` (P2): Zero On-Target Benchmarks or Hardware Regression Gates
- **Where**: `.github/workflows/rust.yml`, `docs/performance-review.md` (`P1`)
- **Root Cause**: Host CI verifies `fmt`, `clippy`, `deny`, unit tests, mock E2E tests, and `cargo check` for Xtensa, but there is no `benches/` suite, no on-target cycle-counter harness, no iperf throughput test, and no ELF/IRAM/DRAM size tracker.
- **Impact vs Vendor**: Performance claims and parity fixes cannot be proved against `esp-radio` on real ESP32 hardware without manual ad-hoc measurement.
- **Parity Target**: Add host Criterion micro-benchmarks (AES, CCMP, PBKDF2, frame encap/decap) and an example ESP32 firmware harness measuring TCP RX/TX Mbps, RX drop count, connect/reconnect ms, peak CPU %, and Flash/IRAM/DRAM bytes side-by-side against `esp-radio`.

---

## Recommended Phased Remediation Plan

### Phase 1 — High-ROI STA Parity Foundation (Fastest Gains, Lowest Risk)
1. **`GAP-02`**: Wire `RateController` into STA TX, parse AP Supported/Extended Rates, and add `36/48/54 Mbps` OFDM rates.
2. **`GAP-04`**: Decouple `Device::receive` from TX in-flight state (or add a small TX ring first).
3. **`GAP-12`**: Add beacon-miss link-loss detection and repair keepalive failure disconnect logic.
4. **`GAP-13`**: Add regulatory channel masks, last-channel-first reconnect, early scan exit, `>= 110 ms` dwell or dual-probe, Auth/Assoc retransmit, and `0 ms` initial reconnect.
5. **`GAP-11`**: Validate HW CCMP TX on silicon and flip `use_hw_ccmp_tx` default to `true`; cache expanded AES keys, switch SW AES to 32-bit T-tables, and cache PBKDF2 inner/outer SHA-1 states.
6. **`GAP-10`, `GAP-18`, `GAP-19`**: Set `esp32-wpa2` `default = []`, early-return `printf_compat` when `sys-logs` is off, add RF calibration store hook, and upgrade to `smoltcp 0.13` with minimal features.

### Phase 2 — Interrupts, Deep Buffering & 802.11n (Equal or Exceed Vendor STA)
1. **`GAP-21`**: Build the on-target ESP32 benchmark harness first so every Phase 2 change has before/after silicon telemetry.
2. **`GAP-06` + `GAP-08`**: Add IRAM-resident Wi-Fi RX/TX ISRs, `embassy-net-driver` async wakers, IRAM hot-path placement, and dual-core `dport_stall` protection.
3. **`GAP-07` + `GAP-03`**: Add configurable deep RX queue (with optional PSRAM spill) + filter-before-scrub, and multi-slot WMM EDCA TX queueing.
4. **`GAP-01`**: Add HT Capabilities (Tag 45), QoS Data, MCS0–7 (LGI + verified SGI), and RX/TX A-MPDU / Block Ack (`ADDBA`).

### Phase 3 — Full Security, SoftAP & Power Feature Parity
1. **`GAP-09`**: Add WPA2-PSK SoftAP authenticator and concurrent `AP+STA` mode (`GAP-05` AP rate control included).
2. **`GAP-10`**: Add 802.11w PMF (BIP-CMAC) and WPA3-SAE (P-256 H2E).
3. **`GAP-14`**: Add 802.11 Modem Sleep (`PowerSaveMode::{Minimum, Maximum}`).
4. **`GAP-15` + `GAP-20`**: Add runtime TX power, country/bandwidth APIs, hardware multicast filter, sniffer, raw 802.11 TX, and ESP-NOW.

### Phase 4 — Coexistence & Multi-Chip Parity (Drop-In for `Louder-ESP32-RS`)
1. **`GAP-16`**: Implement Rust PTA BT/Wi-Fi coexistence arbiter (or opt-in `libcoexist` seam) and validate simultaneous Wi-Fi streaming + BTDM A2DP audio.
2. **`GAP-17`**: Abstract LMAC HAL and add ESP32-S3 / C3 / C6 targets.

---

## Measurable Parity Scorecard ("Equal or Exceed" Acceptance Gate)

`esp32-wifi-mac-rs` equals or exceeds Espressif's vendor stack when an identical ESP32 board passes all checks below:

| Metric | Vendor Baseline (`esp-radio` on ESP32) | Parity / Exceed Target |
|---|---|---|
| **STA TCP Downlink (iperf, HT20)** | `~18–25 Mbps` | `>= 20 Mbps` |
| **STA TCP Uplink (iperf, HT20)** | `~15–22 Mbps` | `>= 18 Mbps` |
| **10-Min Audio/HTTP Soak RX Drops** | `0` drops (`64`-slot PSRAM RX queue) | `0` drops under `>= 100 ms` app loop stalls |
| **Cold Boot -> Associated + 4-Way** | `~0.6–1.2 s` (cached cal) | `<= 0.8 s` cold, `<= 0.3 s` reconnect |
| **Silent AP Power-Off Detection** | `~2–5 s` (beacon miss) | `<= 3 s` to `Disconnected` + clean reconnect |
| **Security Coverage** | WPA2-PSK STA/SoftAP, concurrent `AP+STA`, PMF/SAE hooks | WPA2/WPA3-SAE + PMF STA, fail-closed WPA2 SoftAP, `AP+STA` |
| **Modem Sleep Idle Current** | `~15–30 mA` (`PowerSaveMode::Minimum`) | `<= 30 mA` with intact TCP keepalives |
| **BTDM / BLE Coexistence** | Simultaneous Wi-Fi + A2DP audio (`0` drops) | Clean Wi-Fi + BT/BLE audio with `CoexPreference` |
| **Flash Footprint (Wi-Fi + Supplicant)** | `~307 KiB` (`282 KiB` C + `24.5 KiB` Rust) | `<= 150 KiB` total (already a major Pure-Rust win) |
| **Internal SRAM Footprint** | High dynamic C blob pools | `<= 48 KiB` deterministic internal DRAM (zero hidden heap spikes) |
