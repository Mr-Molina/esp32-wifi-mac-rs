#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

//! Benchmark and footprint harness for `esp32-wifi-mac` (`GAP-21`).
//!
//! Run on host with:
//! `cargo run --release -p esp32-wifi-mac --example target_bench`

use core::hint::black_box;
#[cfg(not(target_os = "none"))]
use core::mem::size_of;
#[cfg(not(target_os = "none"))]
use std::time::Instant;

use esp32_wifi_mac::frames_80211::{eth_to_80211_data, rx_80211_data_to_eth};
#[cfg(not(target_os = "none"))]
use esp32_wifi_mac::smoltcp_phy::Esp32StaWifiDriver;
#[cfg(not(target_os = "none"))]
use esp32_wifi_mac::MockWifiMmioBus;
use esp32_wpa2::crypto::aes::Aes128Key;
use esp32_wpa2::crypto::ccm::{ccmp_decrypt_mpdu, ccmp_encrypt_mpdu_split};
use esp32_wpa2::kdf::pbkdf2_hmac_sha1;

#[cfg(not(target_os = "none"))]
fn measure<F: FnMut()>(label: &str, iters: u32, mut f: F) {
    for _ in 0..8 {
        f();
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        f();
    }
    let dt = t0.elapsed();
    let ns = dt.as_nanos() / u128::from(iters);
    let ops_sec = if dt.as_nanos() > 0 {
        (u128::from(iters) * 1_000_000_000) / dt.as_nanos()
    } else {
        0
    };
    println!("{label:<34} | {ns:>9} ns/op | {ops_sec:>10} ops/s");
}

#[cfg(not(target_os = "none"))]
fn main() {
    println!("=== esp32-wifi-mac-rs Target/Host Benchmark Harness (GAP-21) ===");
    println!(
        "Driver size (MockWifiMmioBus): {} bytes",
        size_of::<Esp32StaWifiDriver<esp32_wifi_mac::Esp32Chip, MockWifiMmioBus>>()
    );

    let key = [0x42u8; 16];
    let expanded = Aes128Key::new(&key);
    let block_in = [0x11u8; 16];
    let mut block_out = [0u8; 16];
    measure("aes128_encrypt_block", 100_000, || {
        expanded.encrypt_block(black_box(&block_in), black_box(&mut block_out));
    });

    let mut hdr = [0u8; 24];
    hdr[0] = 0x08;
    hdr[1] = 0x41;
    let llc = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    let payload = [0x5au8; 1480];
    let mut mpdu = [0u8; 1600];
    let mut plain = [0u8; 1600];

    let mpdu_len = match ccmp_encrypt_mpdu_split(&key, 0, 1, &hdr, &llc, &payload, &mut mpdu) {
        Ok(len) => len,
        Err(e) => {
            eprintln!("ccmp_encrypt_mpdu_split failed: {e:?}");
            return;
        }
    };

    let mut pn = 2u64;
    measure("ccmp_encrypt_1480B", 5_000, || {
        pn = pn.wrapping_add(1);
        let _ = black_box(ccmp_encrypt_mpdu_split(
            black_box(&key),
            0,
            pn,
            black_box(&hdr),
            black_box(&llc),
            black_box(&payload),
            black_box(&mut mpdu),
        ));
    });

    measure("ccmp_decrypt_1480B", 5_000, || {
        let _ = black_box(ccmp_decrypt_mpdu(
            black_box(&key),
            black_box(&mpdu[..mpdu_len]),
            black_box(&mut plain),
        ));
    });

    let mut pmk = [0u8; 32];
    measure("pbkdf2_hmac_sha1_4096", 10, || {
        let _ = black_box(pbkdf2_hmac_sha1(
            black_box(b"super-secret-passphrase"),
            black_box(b"TestSSID"),
            4096,
            black_box(&mut pmk),
        ));
    });

    let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let sta_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let mut eth = [0u8; 1514];
    eth[0..6].copy_from_slice(&bssid);
    eth[6..12].copy_from_slice(&sta_mac);
    eth[12..14].copy_from_slice(&[0x08, 0x00]);
    let mut eth_out = [0u8; 1600];

    measure("eth_to_80211_ccmp_1514B", 2_000, || {
        pn = pn.wrapping_add(1);
        let _ = black_box(eth_to_80211_data(
            black_box(&mut mpdu),
            black_box(&eth),
            bssid,
            1,
            Some((black_box(&key), 0, pn)),
        ));
    });

    let rx_len = match eth_to_80211_data(&mut mpdu, &eth, bssid, 1, Some((&key, 0, 1))) {
        Ok(len) => len,
        Err(e) => {
            eprintln!("eth_to_80211_data failed: {e:?}");
            return;
        }
    };
    mpdu[1] = (mpdu[1] & !0x03) | 0x02;
    mpdu[4..10].copy_from_slice(&sta_mac);
    mpdu[10..16].copy_from_slice(&bssid);

    measure("rx_80211_ccmp_to_eth_1514B", 2_000, || {
        let _ = black_box(rx_80211_data_to_eth(
            black_box(&mpdu[..rx_len]),
            black_box(&mut plain),
            black_box(&mut eth_out),
            Some(black_box(&key)),
            None,
            &bssid,
            &sta_mac,
            true,
        ));
    });
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn main() -> ! {
    let key = [0x42u8; 16];
    let expanded = Aes128Key::new(&key);
    let block_in = [0x11u8; 16];
    let mut block_out = [0u8; 16];
    expanded.encrypt_block(black_box(&block_in), black_box(&mut block_out));

    let mut hdr = [0u8; 24];
    hdr[0] = 0x08;
    hdr[1] = 0x41;
    let llc = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    let payload = [0x5au8; 1480];
    let mut mpdu = [0u8; 1600];
    let mut plain = [0u8; 1600];

    if let Ok(mpdu_len) = ccmp_encrypt_mpdu_split(&key, 0, 1, &hdr, &llc, &payload, &mut mpdu) {
        let _ = black_box(ccmp_decrypt_mpdu(
            black_box(&key),
            black_box(&mpdu[..mpdu_len]),
            black_box(&mut plain),
        ));
    }

    let mut pmk = [0u8; 32];
    let _ = black_box(pbkdf2_hmac_sha1(
        black_box(b"super-secret-passphrase"),
        black_box(b"TestSSID"),
        4096,
        black_box(&mut pmk),
    ));

    let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let sta_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let mut eth = [0u8; 1514];
    eth[0..6].copy_from_slice(&bssid);
    eth[6..12].copy_from_slice(&sta_mac);
    eth[12..14].copy_from_slice(&[0x08, 0x00]);
    let mut eth_out = [0u8; 1600];
    if let Ok(rx_len) = eth_to_80211_data(&mut mpdu, &eth, bssid, 1, Some((&key, 0, 1))) {
        mpdu[1] = (mpdu[1] & !0x03) | 0x02;
        mpdu[4..10].copy_from_slice(&sta_mac);
        mpdu[10..16].copy_from_slice(&bssid);
        let _ = black_box(rx_80211_data_to_eth(
            black_box(&mpdu[..rx_len]),
            black_box(&mut plain),
            black_box(&mut eth_out),
            Some(black_box(&key)),
            None,
            &bssid,
            &sta_mac,
            true,
        ));
    }

    loop {}
}
