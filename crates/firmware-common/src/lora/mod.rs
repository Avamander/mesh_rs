//! LoRa radio: the radio loop, chip support, calibration and diagnostics

#[cfg(feature = "beacon")]
pub mod beacon_rx;
#[cfg(feature = "firmware-debug")]
pub mod diag;
pub mod freqcal;
#[cfg(feature = "lr11xx")]
pub mod lr11xx;
#[cfg(feature = "lr20xx")]
pub mod lr20xx;
pub mod noise;
pub mod phycal;
pub mod radio;
#[cfg(feature = "radio-update")]
pub mod radio_service;
pub mod radiodiag;
pub mod sx1262;
pub mod telemetry;
pub mod transport;
#[cfg(feature = "voice-call")]
pub mod voice_radio;
