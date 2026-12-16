//! Shared lora-phy adapters for MeshCore RF presets
#![no_std]

#[cfg(test)]
extern crate std;

use embedded_hal_async::delay::DelayNs;
use lora_phy::LoRa;
use lora_phy::mod_params::{Bandwidth, CodingRate, ModulationParams, PacketParams, RadioError, SpreadingFactor};
use lora_phy::mod_traits::RadioKind;

/// Map a spreading factor (5..=12) to the driver enum
#[must_use]
pub fn spreading_factor(sf: u8) -> Option<SpreadingFactor> {
    Some(match sf {
        5 => SpreadingFactor::_5,
        6 => SpreadingFactor::_6,
        7 => SpreadingFactor::_7,
        8 => SpreadingFactor::_8,
        9 => SpreadingFactor::_9,
        10 => SpreadingFactor::_10,
        11 => SpreadingFactor::_11,
        12 => SpreadingFactor::_12,
        _ => return None,
    })
}

/// Map a nominal bandwidth in kHz to the driver enum.
/// The 2.4 GHz widths match either the rounded
/// label (200/400/800/1600) or the truncated exact value (203/406/812/1625), since a preset stores
/// the real width in Hz and arrives here divided by 1000.
#[inline(never)]
#[must_use]
pub fn bandwidth_khz(khz: u32) -> Option<Bandwidth> {
    Some(match khz {
        7 => Bandwidth::_7KHz,
        10 => Bandwidth::_10KHz,
        15 => Bandwidth::_15KHz,
        20 => Bandwidth::_20KHz,
        31 => Bandwidth::_31KHz,
        41 => Bandwidth::_41KHz,
        62 => Bandwidth::_62KHz,
        125 => Bandwidth::_125KHz,
        250 => Bandwidth::_250KHz,
        500 => Bandwidth::_500KHz,
        200 | 203 => Bandwidth::_203KHz,
        400 | 406 => Bandwidth::_406KHz,
        800 | 812 => Bandwidth::_812KHz,
        1600 | 1625 => Bandwidth::_1625KHz,
        _ => return None,
    })
}

/// Map a coding-rate denominator (4/5..=4/8) to the driver enum
#[must_use]
pub fn coding_rate(cr_denom: u8) -> Option<CodingRate> {
    Some(match cr_denom {
        5 => CodingRate::_4_5,
        6 => CodingRate::_4_6,
        7 => CodingRate::_4_7,
        8 => CodingRate::_4_8,
        _ => return None,
    })
}

/// The lora-phy parameters precomputed for a preset
pub struct RfParams {
    pub modulation: ModulationParams,
    pub rx_packet: PacketParams,
    pub tx_packet: PacketParams,
}

// Arguments match the driver's parameter list
/// Build modulation and RX/TX packet params for a preset
#[allow(clippy::too_many_arguments)]
pub fn create_rf_params<RK, DLY>(
    lora: &mut LoRa<RK, DLY>,
    sf: u8,
    bw_hz: u32,
    cr_denom: u8,
    freq_hz: u32,
    preamble: u16,
    explicit_header: bool,
    crc: bool,
) -> Result<RfParams, RadioError>
where
    RK: RadioKind,
    DLY: DelayNs,
{
    let modulation = lora.create_modulation_params(
        spreading_factor(sf).ok_or(RadioError::UnavailableSpreadingFactor)?,
        bandwidth_khz(bw_hz / 1000).ok_or(RadioError::UnavailableBandwidth)?,
        coding_rate(cr_denom).ok_or(RadioError::InvalidConfiguration)?,
        freq_hz,
    )?;
    let implicit_header = !explicit_header;
    let rx_packet = lora.create_rx_packet_params(preamble, implicit_header, 255, crc, false, &modulation)?;
    let tx_packet = lora.create_tx_packet_params(preamble, implicit_header, crc, false, &modulation)?;
    Ok(RfParams {
        modulation,
        rx_packet,
        tx_packet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every width the mapper offers, as its nominal kHz label and its true modulation width
    const WIDTHS: [(u32, u32); 14] = [
        (7, 7_810),
        (10, 10_420),
        (15, 15_630),
        (20, 20_830),
        (31, 31_250),
        (41, 41_670),
        (62, 62_500),
        (125, 125_000),
        (250, 250_000),
        (500, 500_000),
        (200, 203_125),
        (400, 406_250),
        (800, 812_500),
        (1600, 1_625_000),
    ];

    /// A preset holds the true width in Hz and `create_rf_params` looks it up as `bw_hz / 1000`, so
    /// a width whose label and truncated width differ (every 2.4 GHz one, and the sub-125 kHz
    /// modes) matches both.
    #[test]
    fn bandwidth_hz_round_trip() {
        for (label, hz) in WIDTHS {
            let width = bandwidth_khz(label).expect("nominal label");
            assert_eq!(width.hz(), hz, "{label} kHz width");
            assert_eq!(bandwidth_khz(hz / 1000), Some(width), "{hz} Hz preset");
        }
    }

    /// A width no LoRa modem offers, between the two families and above the widest
    #[test]
    fn unavailable_bandwidth_rejected() {
        assert_eq!(bandwidth_khz(300), None);
        assert_eq!(bandwidth_khz(2000), None);
    }
}
