use std::{cell::Cell, collections::VecDeque, convert::Infallible, future::pending, task::Poll};

use embassy_futures::{block_on, poll_once};
use embedded_hal::{digital, spi};
use embedded_hal_async::{delay::DelayNs, digital::Wait, spi::SpiDevice};
use lora_phy::{
    LoRa, RxMode,
    mod_params::{Bandwidth, CodingRate, DutyCycleParams, PacketParams, RadioError, RadioMode, SpreadingFactor},
    mod_traits::{IrqState, RadioKind},
};
use lr20xx::{
    Config, DioNum::*, Lr20xx, Lr20xxRadio, PaLfMode, PaSetting, RegMode, Reset, RfSwitch, RxBoost, Tcxo, TcxoVoltage,
};

// Each entry spans exactly one assertion of NSS, even for a FIFO header followed by its payload
#[derive(Default)]
struct Script(VecDeque<(Vec<u8>, Vec<u8>)>);

impl Script {
    fn frame(&mut self, tx: &[u8], rx: &[u8]) {
        self.0.push_back((tx.to_vec(), rx.to_vec()));
    }

    fn status(&mut self, bytes: &[u8; 6]) {
        self.frame(&[1, 0, 0, 0, 0, 0], bytes);
    }

    fn command(&mut self, cmd: &[u8]) {
        self.frame(cmd, &[]);
        self.status(&[4, 1, 0, 0, 0, 0]);
    }

    fn query(&mut self, cmd: &[u8], reply: &[u8]) {
        self.frame(cmd, &[]);
        self.frame(&vec![0; reply.len()], reply);
    }

    fn done(&self) {
        assert!(self.0.is_empty(), "{} unissued SPI transactions", self.0.len());
    }
}

impl spi::ErrorType for Script {
    type Error = Infallible;
}

impl SpiDevice for Script {
    async fn transaction(&mut self, ops: &mut [spi::Operation<'_, u8>]) -> Result<(), Infallible> {
        let (expected, reply) = self.0.pop_front().expect("unexpected SPI transaction");
        if expected == [1, 0] {
            assert!(matches!(ops.last(), Some(spi::Operation::DelayNs(100_000))));
        }
        let mut sent = Vec::new();
        for op in ops {
            let start = sent.len();
            match op {
                spi::Operation::Write(data) => sent.extend_from_slice(data),
                spi::Operation::Read(data) => {
                    sent.resize(start + data.len(), 0);
                    data.copy_from_slice(&reply[start..sent.len()]);
                }
                spi::Operation::TransferInPlace(data) => {
                    sent.extend_from_slice(data);
                    data.copy_from_slice(&reply[start..sent.len()]);
                }
                spi::Operation::DelayNs(100_000) if expected == [1, 0] => {}
                _ => panic!("unexpected SPI operation"),
            }
        }
        assert_eq!(sent, expected);
        Ok(())
    }
}

struct Pin<'a>(&'a Cell<bool>);

impl digital::ErrorType for Pin<'_> {
    type Error = Infallible;
}

impl Wait for Pin<'_> {
    async fn wait_for_low(&mut self) -> Result<(), Infallible> {
        if self.0.get() { pending().await } else { Ok(()) }
    }

    async fn wait_for_high(&mut self) -> Result<(), Infallible> {
        if self.0.get() { Ok(()) } else { pending().await }
    }

    async fn wait_for_rising_edge(&mut self) -> Result<(), Infallible> {
        panic!("expected a level wait")
    }
    async fn wait_for_falling_edge(&mut self) -> Result<(), Infallible> {
        panic!("expected a level wait")
    }
    async fn wait_for_any_edge(&mut self) -> Result<(), Infallible> {
        panic!("expected a level wait")
    }
}

struct BoardReset;

impl Reset for BoardReset {
    async fn reset(&mut self, _: &mut impl DelayNs) -> Result<(), RadioError> {
        Ok(())
    }
}

fn radio<'a>(
    script: &'a mut Script,
    busy: &'a Cell<bool>,
    irq: &'a Cell<bool>,
) -> Lr20xxRadio<&'a mut Script, Pin<'a>, Pin<'a>, BoardReset> {
    let config = Config {
        band_hz: 863_000_000..=928_000_000,
        irq_dio: Dio8,
        switches: &[
            RfSwitch {
                dio: Dio5,
                standby: false,
                rx: true,
                tx: false,
            },
            RfSwitch {
                dio: Dio6,
                standby: false,
                rx: true,
                tx: true,
            },
        ],
        tcxo: Some(Tcxo {
            voltage: TcxoVoltage::Tcxo3v0,
            startup_us: 5_000,
        }),
        reg_mode: RegMode::SimoOff,
        rx_boost: RxBoost::Max,
        pa: |dbm| match dbm {
            0 | 10 => Some(PaSetting {
                mode: PaLfMode::LfPaFsm,
                duty_cycle: 1,
                slices: 2,
                power: (2 * dbm) as i8,
            }),
            _ => None,
        },
    };
    Lr20xxRadio::new(Lr20xx::new(script, Pin(busy)), Pin(irq), BoardReset, config)
}

fn patch_script(script: &mut Script, reported_version: u8) {
    script.query(&[1, 1], &[6, 1, 1, 0x18]);
    let image = include_bytes!("../vendor/lr2021-pram.bin");
    for (index, block) in image.chunks(128).enumerate() {
        let address = (0x801000 + 128 * index as u32).to_be_bytes();
        let mut write = vec![1, 4];
        write.extend_from_slice(&address[1..]);
        write.extend_from_slice(block);
        script.command(&write);
    }
    script.command(&[1, 0x2d, 0]);
    script.query(
        &[1, 6, 0x80, 0x0f, 0xf8, 2],
        &[6, 1, 0x60, 0x0d, 0xb0, 2, 0, 3, reported_version, 0],
    );
}

fn cold_start(spi: &mut Script) {
    patch_script(spi, 0x16);
    spi.command(&[1, 0x11]);
    spi.command(&[1, 0x20, 6, 0, 2, 0x71, 0]);
    spi.command(&[1, 0x12, 5, 0x22]);
    spi.command(&[1, 0x13, 5, 2]);
    spi.command(&[1, 0x12, 6, 0x23]);
    spi.command(&[1, 0x13, 6, 6]);
    spi.command(&[1, 0x12, 8, 0x11]);
    spi.command(&[1, 0x22, 0x6f]);
    spi.query(&[1, 0x10], &[6, 1, 0, 0]);
    spi.command(&[2, 1, 0, 7]);
    spi.command(&[2, 6, 1]);
    spi.command(&[2, 7, 0]);
    spi.command(&[2, 0x23, 0x12]);
    spi.command(&[1, 0x1e]);
    spi.command(&[1, 0x16, 0xff, 0xff, 0xff, 0xff]);
    spi.command(&[2, 2, 0, 0x12, 16]);
    spi.command(&[2, 3, 0, 5]);
    spi.command(&[1, 0x16, 0xff, 0xff, 0xff, 0xff]);
    spi.command(&[1, 0x15, 8, 0, 0, 0, 0]);
}

#[test]
fn phy_transmits_after_cold_start_and_retains_configuration_across_warm_sleep() {
    let mut spi = Script::default();
    spi.frame(&[1, 0], &[]);
    spi.command(&[1, 0x28, 0]);
    spi.command(&[1, 0x28, 0]);
    cold_start(&mut spi);
    spi.frame(&[1, 0x27, 2], &[]); // warm sleep
    spi.frame(&[1, 0], &[]);
    spi.command(&[1, 0x28, 0]);
    spi.command(&[1, 0x28, 0]);
    spi.command(&[1, 0x11]); // Clear the latched errors
    spi.command(&[1, 0x23, 0, 229, 0, 0, 0, 0]); // 915 MHz LF calibration
    spi.query(&[1, 0x10], &[6, 1, 0, 0]);
    spi.command(&[2, 0x20, 0xb4, 0x11]); // SF11/BW125, CR4/5, LDRO
    spi.command(&[2, 2, 0, 0x12, 16]);
    spi.command(&[2, 3, 20, 5]);
    spi.command(&[2, 0x21, 0, 8, 2, 2]);
    spi.command(&[2, 0, 0x36, 0x89, 0xca, 0xc0]);
    spi.command(&[1, 0x1f]);
    spi.command(&[0, 2, 7, 42]);
    spi.command(&[1, 0x16, 0xff, 0xff, 0xff, 0xff]);
    spi.command(&[1, 0x15, 8, 0, 0x28, 0, 0]); // TX_DONE | TIMEOUT
    spi.command(&[2, 0x0d, 0, 0, 0]);
    spi.query(&[1, 0x17], &[7, 1, 0, 8, 0, 0]);
    spi.frame(&[1, 0x27, 2], &[]); // warm sleep
    spi.frame(&[1, 0], &[]);
    spi.command(&[1, 0x28, 0]);
    spi.command(&[2, 6, 2]); // fallback Standby XOSC
    spi.command(&[1, 0x28, 1]);
    spi.command(&[2, 6, 1]); // fallback Standby RC, selected in standby
    spi.command(&[1, 0x28, 0]);
    spi.frame(&[1, 0x27, 2], &[]); // the chip was left awake, so a second sleep is sent

    let busy = Cell::new(false);
    let irq = Cell::new(true);
    block_on(async {
        let mut phy = LoRa::with_syncword(radio(&mut spi, &busy, &irq), 0x12, embassy_time::Delay)
            .await
            .unwrap();
        phy.sleep(true).await.unwrap();
        let modulation = phy
            .create_modulation_params(SpreadingFactor::_11, Bandwidth::_125KHz, CodingRate::_4_5, 915_000_000)
            .unwrap();
        let mut packet = phy.create_tx_packet_params(8, false, true, false, &modulation).unwrap();
        phy.prepare_for_tx(&modulation, &mut packet, 10, &[7, 42])
            .await
            .unwrap();
        phy.tx().await.unwrap();
        phy.sleep(true).await.unwrap();
        phy.set_xosc_standby(true).await.unwrap();
        phy.set_xosc_standby(false).await.unwrap();
        phy.sleep(true).await.unwrap();
    });
    spi.done();
}

#[test]
fn cold_start_rejects_another_part_and_a_bad_patch_readback() {
    let low = Cell::new(false);
    let mut spi = Script::default();
    spi.query(&[1, 1], &[6, 1, 2, 0]);
    assert_eq!(
        block_on(radio(&mut spi, &low, &low).init_lora(0x12)),
        Err(RadioError::InvalidConfiguration)
    );
    spi.done();

    patch_script(&mut spi, 0x12);
    assert_eq!(
        block_on(radio(&mut spi, &low, &low).init_lora(0x12)),
        Err(RadioError::InvalidConfiguration)
    );
    spi.done();
}

#[test]
fn consecutive_transmissions_replace_fifo_after_a_failed_command() {
    let mut spi = Script::default();
    spi.frame(&[1, 0x1f], &[]);
    spi.status(&[2, 1, 0, 0, 0, 0]);
    spi.command(&[1, 0x1f]);
    spi.command(&[0, 2, 7, 8, 9]);
    spi.command(&[1, 0x1f]);
    spi.command(&[0, 2, 42]);
    let low = Cell::new(false);
    let mut radio = radio(&mut spi, &low, &low);
    block_on(async {
        assert_eq!(
            radio.set_payload(&[0; 256]).await,
            Err(RadioError::PayloadSizeUnexpected(256))
        );
        assert_eq!(radio.set_payload(&[7, 8, 9]).await, Err(RadioError::OpError(1)));
        radio.set_payload(&[7, 8, 9]).await.unwrap();
        radio.set_payload(&[42]).await.unwrap();
    });
    spi.done();
}

#[test]
fn crc_error_discards_fifo_only_when_the_irq_is_consumed() {
    let mut spi = Script::default();
    spi.status(&[5, 1, 0, 0x44, 0, 0]); // CRC_ERROR | RX_DONE
    spi.query(&[1, 0x17], &[7, 1, 0, 0x44, 0, 0]);
    spi.command(&[1, 0x1e]);
    let low = Cell::new(false);
    let mut radio = radio(&mut spi, &low, &low);
    let mode = RadioMode::Receive(RxMode::Continuous);
    assert!(matches!(
        block_on(radio.get_irq_state(mode, None)),
        Err(RadioError::CrcMismatch)
    ));
    assert!(matches!(
        block_on(radio.process_irq_event(mode, None, true)),
        Err(RadioError::CrcMismatch)
    ));
    spi.done();
}

#[test]
fn rx_length_and_signal_metrics_belong_to_the_same_frame() {
    let mut spi = Script::default();
    let status = [6, 1, 0x11, 2, 0xf5, 91, 0, 0];
    spi.query(&[2, 0x2a], &status);
    spi.query(&[1, 0x1c], &[6, 1, 0, 2]);
    spi.frame(&[0, 1, 0, 0], &[4, 1, 7, 8]);
    spi.status(&[4, 1, 0, 0, 0, 0]);
    spi.query(&[2, 0x2a], &status);
    spi.query(&[1, 0x1c], &[6, 1, 0, 4]);
    spi.command(&[1, 0x1e]);

    let low = Cell::new(false);
    let mut radio = radio(&mut spi, &low, &low);
    let params = PacketParams {
        preamble_length: 8,
        implicit_header: false,
        payload_length: 255,
        crc_on: true,
        iq_inverted: false,
    };
    let mut out = [0; 3];
    block_on(async {
        assert_eq!(radio.get_rx_payload(&params, &mut out).await, Ok(2));
        assert_eq!(out, [7, 8, 0]);
        let st = radio.get_rx_packet_status().await.unwrap();
        assert_eq!((st.rssi, st.snr), (-91, -3));
        assert_eq!(
            radio.get_rx_payload(&params, &mut out).await,
            Err(RadioError::PayloadSizeMismatch(2, 4))
        );
        assert!(matches!(
            radio.get_rx_packet_status().await,
            Err(RadioError::InvalidRadioMode)
        ));
    });
    spi.done();
}

#[test]
fn busy_times_out_and_irq_wait_can_be_cancelled_then_rearmed() {
    let mut spi = Script::default();
    let busy = Cell::new(true);
    let irq = Cell::new(false);
    let mut radio = radio(&mut spi, &busy, &irq);
    assert_eq!(block_on(radio.dev.version()), Err(RadioError::Busy));
    assert_eq!(poll_once(radio.await_irq()), Poll::Pending);
    irq.set(true);
    assert_eq!(poll_once(radio.await_irq()), Poll::Ready(Ok(())));
    spi.done();
}

#[test]
fn duty_cycle_uses_start_to_start_period_and_leaves_the_chip_asleep() {
    let mut spi = Script::default();
    spi.command(&[1, 0x1e]);
    spi.command(&[2, 0x22, 0, 0]);
    spi.frame(&[2, 0x10, 0, 0, 33, 0, 0, 65, 0], &[]);
    let low = Cell::new(false);
    let mode = RxMode::DutyCycle(DutyCycleParams {
        rx_us: 1_000,
        sleep_us: 1_000,
    });
    block_on(radio(&mut spi, &low, &low).do_rx(mode)).unwrap();
    spi.done();
}

#[test]
fn cad_wakes_on_completion_and_reads_the_latched_detection() {
    let mut spi = Script::default();
    spi.command(&[1, 0x16, 0xff, 0xff, 0xff, 0xff]);
    spi.command(&[1, 0x15, 8, 0, 0x10, 0, 0]); // route only CAD_DONE
    spi.command(&[2, 0x27, 2, 0, 0, 0, 0, 0, 58]);
    spi.command(&[2, 0x28]);
    spi.query(&[1, 0x17], &[7, 1, 0, 0x10, 0, 0x80]); // CAD_DONE | CAD_DETECTED
    let low = Cell::new(false);
    let mut radio = radio(&mut spi, &low, &low);
    let mode = RadioMode::ChannelActivityDetection;
    let modulation = radio
        .create_modulation_params(SpreadingFactor::_8, Bandwidth::_125KHz, CodingRate::_4_5, 915_000_000)
        .unwrap();
    block_on(async {
        radio.set_irq_params(Some(mode)).await.unwrap();
        radio.do_cad(&modulation, 0, 2).await.unwrap();
        let mut detected = false;
        assert!(matches!(
            radio.process_irq_event(mode, Some(&mut detected), true).await,
            Ok(Some(IrqState::Done))
        ));
        assert!(detected);
    });
    spi.done();
}

#[test]
fn radio_timeout_reports_the_active_operation() {
    let mut spi = Script::default();
    spi.query(&[1, 0x17], &[7, 1, 0, 0x20, 0, 0]);
    spi.query(&[1, 0x17], &[7, 1, 0, 0x20, 0, 0]);
    let low = Cell::new(false);
    let mut radio = radio(&mut spi, &low, &low);
    block_on(async {
        let rx = RadioMode::Receive(RxMode::Single(8));
        assert!(matches!(
            radio.process_irq_event(rx, None, true).await,
            Err(RadioError::ReceiveTimeout)
        ));
        assert!(matches!(
            radio.process_irq_event(RadioMode::Transmit, None, true).await,
            Err(RadioError::TransmitTimeout)
        ));
    });
    spi.done();
}
