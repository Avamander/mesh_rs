//! Detect the installed S140 SoftDevice and initialize it for boards using the `softdevice`
//! feature.
//!
//! SoftDevice calls use SVC instructions, which the MBR forwards to address `0x1000`.
//! If no SoftDevice is installed, that address contains erased flash and a call causes a hard fault.
//! Check Nordic's information block in flash before making any calls,
//! because installing only the application does not install the SoftDevice.
//!
//! Once enabled, the SoftDevice manages `RADIO`, `TIMER0`, `RTC0`, `TEMP`, `RNG`, `ECB`, `CCM/AAR`,
//! `EGU2/SWI2`, `EGU5/SWI5`, the upper PPI channels, and `CLOCK`/`POWER`.
//! Use its SVC APIs for managed resources.
//! Interrupt priorities 0, 1, and 4 are reserved for the SoftDevice, and the application may use 2, 3, 5, 6, and 7.

// SoftDevice SVCs and the volatile info-block read have no safe wrapper
#![allow(unsafe_code)]

/// Address of Nordic's SoftDevice information block: `MBR_SIZE + SD_INFO_STRUCT_OFFSET` (`nrf_sdm.h`)
const INFO_ADDR: usize = 0x1000 + 0x2000;

/// Address of the magic number, four bytes into the information block
const MAGIC_ADDR: usize = INFO_ADDR + 0x04;

/// Expected `SD_MAGIC_NUMBER` value at [`MAGIC_ADDR`]
const MAGIC: u32 = 0x51B1_E5DB;

/// Check the flash information block for an installed SoftDevice.
/// Call before using the SoftDevice on builds that can run without it.
#[must_use]
pub fn present() -> bool {
    // SAFETY: an aligned read of resident flash, mapped and readable from reset
    unsafe { core::ptr::read_volatile(MAGIC_ADDR as *const u32) == MAGIC }
}

/// Read the installed SoftDevice firmware ID, family number, and encoded version.
/// The version is `major * 1_000_000 + minor * 1_000 + patch`.
/// Values are meaningful only when [`present`] returns true.
#[must_use]
pub fn resident() -> (u16, u32, u32) {
    // SAFETY: aligned reads of resident flash, mapped and readable from reset
    unsafe {
        (
            core::ptr::read_volatile((INFO_ADDR + 0x0C) as *const u16),
            core::ptr::read_volatile((INFO_ADDR + 0x10) as *const u32),
            core::ptr::read_volatile((INFO_ADDR + 0x14) as *const u32),
        )
    }
}

#[cfg(feature = "softdevice")]
mod stack {
    use embassy_executor::Spawner;
    use nrf_softdevice::{Softdevice, raw};

    /// Requested ATT MTU.
    /// A 176-byte companion frame needs at least 179 bytes including the notification header,
    /// so request 247 bytes and negotiate with the phone.
    pub(crate) const ATT_MTU: u16 = 247;

    /// Shared SoftDevice configuration: one peripheral connection, no central connections, the
    /// board's low-frequency clock source, and space for the companion GATT services.
    /// The GAP name attribute uses the SoftDevice default, and a build that names its device sets the attribute size.
    #[must_use]
    pub fn config(board: &crate::boot::Board) -> nrf_softdevice::Config {
        // Configure 20 ppm accuracy for boards with a crystal to limit receive-window widening.
        // Otherwise, use the internal RC oscillator with temperature checks every 4 seconds and
        // calibration at least every 8 seconds.
        let clock = if board.lf_crystal {
            raw::nrf_clock_lf_cfg_t {
                source: raw::NRF_CLOCK_LF_SRC_XTAL as u8,
                rc_ctiv: 0,
                rc_temp_ctiv: 0,
                accuracy: raw::NRF_CLOCK_LF_ACCURACY_20_PPM as u8,
            }
        } else {
            raw::nrf_clock_lf_cfg_t {
                source: raw::NRF_CLOCK_LF_SRC_RC as u8,
                rc_ctiv: 16,
                rc_temp_ctiv: 2,
                accuracy: raw::NRF_CLOCK_LF_ACCURACY_500_PPM as u8,
            }
        };
        nrf_softdevice::Config {
            clock: Some(clock),
            conn_gap: Some(raw::ble_gap_conn_cfg_t {
                conn_count: 1,
                event_length: raw::BLE_GAP_EVENT_LENGTH_DEFAULT as u16,
            }),
            conn_gatt: Some(raw::ble_gatt_conn_cfg_t { att_mtu: ATT_MTU }),
            // Queue multiple notifications so connection setup replies can share connection events
            conn_gatts: Some(raw::ble_gatts_conn_cfg_t { hvn_tx_queue_size: 7 }),
            gatts_attr_tab_size: Some(raw::ble_gatts_cfg_attr_tab_size_t {
                attr_tab_size: raw::BLE_GATTS_ATTR_TAB_SIZE_DEFAULT,
            }),
            gap_role_count: Some(raw::ble_gap_cfg_role_count_t {
                adv_set_count: 1,
                periph_role_count: 1,
                central_role_count: 0,
                central_sec_count: 0,
                _bitfield_1: raw::ble_gap_cfg_role_count_t::new_bitfield_1(0),
            }),
            ..Default::default()
        }
    }

    /// Set application peripheral interrupts to priority 3, outside the priorities reserved by the
    /// SoftDevice.
    /// Embassy drivers initially use priority 0.
    /// Call after `embassy_nrf::init` and before constructing drivers, passing every interrupt those drivers use.
    pub fn lower_app_priorities(irqs: &[embassy_nrf::interrupt::Interrupt]) {
        use embassy_nrf::interrupt::{InterruptExt, Priority};

        for &irq in irqs {
            irq.set_priority(Priority::P3);
        }
    }

    /// Request the 32 MHz crystal required by USBD.
    /// The SoftDevice controls `CLOCK` and may stop the crystal between radio events unless another user requests it.
    pub(crate) fn request_hfclk() {
        // SAFETY: an SVC into the enabled SoftDevice, taking no pointers
        let ret = unsafe { raw::sd_clock_hfclk_request() };
        if ret != 0 {
            defmt::warn!("SoftDevice: HFCLK request failed (error {})", ret);
        }
    }

    /// Release the request from [`request_hfclk`] and let the SoftDevice manage the crystal
    pub(crate) fn release_hfclk() {
        // SAFETY: an SVC into the enabled SoftDevice, taking no pointers
        let ret = unsafe { raw::sd_clock_hfclk_release() };
        if ret != 0 {
            defmt::warn!("SoftDevice: HFCLK release failed (error {})", ret);
        }
    }

    /// Reference count shared by USB and flash sessions that need the crystal for anomaly 244.
    /// Request HFCLK for the first user and release the request when the last user finishes.
    static HFCLK_REFS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    fn hfclk_acquire() {
        use core::sync::atomic::Ordering;
        if HFCLK_REFS.fetch_add(1, Ordering::AcqRel) == 0 {
            request_hfclk();
        }
    }

    fn hfclk_release() {
        use core::sync::atomic::Ordering;
        if HFCLK_REFS.fetch_sub(1, Ordering::AcqRel) == 1 {
            release_hfclk();
        }
    }

    /// Whether USB holds an HFCLK reference, used to balance acquire and release calls
    static HFCLK_VBUS_HELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    /// Hold an HFCLK reference while USB bus power is present.
    /// Release it when disconnected to reduce power use.
    /// Repeated reports of the same state do not change the reference count.
    pub(crate) fn hfclk_follow_vbus(present: bool) {
        use core::sync::atomic::Ordering;

        if HFCLK_VBUS_HELD.swap(present, Ordering::Relaxed) == present {
            return;
        }
        if present {
            hfclk_acquire();
        } else {
            hfclk_release();
        }
    }

    /// Prevent nRF52840 anomaly 244 by keeping the crystal on during a flash session.
    /// The SoftDevice otherwise switches HFCLK sources around radio events,
    /// which can corrupt concurrent QSPI transfers.
    /// Returns `None` if no SoftDevice is enabled.
    /// The HFCLK reference count is shared with USB.
    #[must_use]
    pub fn hfclk_guard() -> Option<HfclkGuard> {
        (super::present() && crate::reset::softdevice_enabled()).then(|| {
            hfclk_acquire();
            HfclkGuard(())
        })
    }

    /// Release the HFCLK reference acquired by [`hfclk_guard`] when dropped
    pub struct HfclkGuard(());

    impl Drop for HfclkGuard {
        fn drop(&mut self) {
            hfclk_release();
        }
    }

    /// Enable constant-latency mode through the SoftDevice, which controls `POWER`
    pub(crate) fn constant_latency() {
        // SAFETY: an SVC into the enabled SoftDevice, taking no pointers
        let ret = unsafe { raw::sd_power_mode_set(raw::NRF_POWER_MODES_NRF_POWER_MODE_CONSTLAT as u8) };
        if ret != 0 {
            defmt::warn!("SoftDevice: enabling constant-latency mode failed (error {})", ret);
        }
    }

    /// Restore low-power mode after [`constant_latency`]
    pub(crate) fn low_power() {
        // SAFETY: an SVC into the enabled SoftDevice, taking no pointers
        let ret = unsafe { raw::sd_power_mode_set(raw::NRF_POWER_MODES_NRF_POWER_MODE_LOWPWR as u8) };
        if ret != 0 {
            defmt::warn!("SoftDevice: enabling low-power mode failed (error {})", ret);
        }
    }

    /// Enable USB detection, removal, and power-ready events.
    /// The SoftDevice disables them by default, and enabling them lets [`crate::usb::on_soc_event`] handle cable
    /// changes after startup.
    fn enable_usb_power_events() {
        // SAFETY: three SVCs into the enabled SoftDevice that each pass a flag by value
        let calls = [
            ("usbdetected", unsafe { raw::sd_power_usbdetected_enable(1) }),
            ("usbremoved", unsafe { raw::sd_power_usbremoved_enable(1) }),
            ("usbpwrrdy", unsafe { raw::sd_power_usbpwrrdy_enable(1) }),
        ];
        for (event, ret) in calls {
            if ret != 0 {
                defmt::warn!("SoftDevice: enabling {} events failed (error {})", event, ret);
            }
        }
    }

    /// Extend a connection event past `event_length` while another packet pair fits before the next
    /// connection interval, so queued notifications share one event.
    fn extend_connection_events() {
        let opt = raw::ble_opt_t {
            common_opt: raw::ble_common_opt_t {
                conn_evt_ext: raw::ble_common_opt_conn_evt_ext_t {
                    _bitfield_1: raw::ble_common_opt_conn_evt_ext_t::new_bitfield_1(1),
                },
            },
        };
        // SAFETY: an SVC into the enabled SoftDevice, which copies the option before returning
        let ret = unsafe { raw::sd_ble_opt_set(raw::BLE_COMMON_OPTS_BLE_COMMON_OPT_CONN_EVT_EXT, &opt) };
        if ret != 0 {
            defmt::warn!("SoftDevice: enabling connection event extension failed (error {})", ret);
        }
    }

    /// Run SoftDevice event dispatch for BLE and SoC events, forwarding USB power events to the
    /// shared USB handler. Stack operations require this task to run.
    #[embassy_executor::task]
    pub(crate) async fn softdevice_task(sd: &'static Softdevice) -> ! {
        sd.run_with_callback(crate::usb::on_soc_event).await
    }

    /// Initialize USB power tracking before enabling the SoftDevice under `config`.
    /// Then `register` adds GATT services while the SoftDevice is held exclusively,
    /// event dispatch starts, HFCLK is requested if USB is connected, and DC/DC is enabled if configured.
    /// Call after [`lower_app_priorities`] and all direct accesses to `POWER`.
    pub fn enable<R>(
        spawner: Spawner,
        board: &crate::boot::Board,
        config: &nrf_softdevice::Config,
        register: impl FnOnce(&mut Softdevice) -> R,
    ) -> (&'static Softdevice, R) {
        crate::usb::stack_takes_power();
        let sd = Softdevice::enable(config);
        // Enable USB power events so cable changes update the power-source reading after startup
        enable_usb_power_events();
        extend_connection_events();
        // Log the installed SoftDevice family, version, and firmware ID
        let (fwid, family, version) = super::resident();
        defmt::info!(
            "SoftDevice: S{} {}.{}.{} firmware ID {=u16:#x}",
            family,
            version / 1_000_000,
            version / 1000 % 1000,
            version % 1000,
            fwid
        );
        let registered = register(&mut *sd);
        let sd: &'static Softdevice = sd;
        firmware_common::random::install(stack_random);
        spawner.spawn(softdevice_task(sd).expect("Failed to spawn SoftDevice event task"));
        // Enabling the SoftDevice reports no cable that was already connected, so `USBREGSTATUS` is read once
        // here through the SoftDevice API that now owns it, and the events report every change after that.
        crate::supply::refresh();
        if board.dcdc {
            let dcdc = crate::config::enable_dcdc_via_softdevice();
            if dcdc != 0 {
                defmt::warn!("SoftDevice: enabling DC/DC failed (error {})", dcdc);
            }
        }
        (sd, registered)
    }

    /// The random source [`enable`] registers and a BLE link draws its keys from, valid once the
    /// SoftDevice is enabled.
    pub fn stack_random(buf: &mut [u8]) -> bool {
        // SAFETY: the stack is enabled and no `&mut Softdevice` outlives `enable`
        let sd = unsafe { Softdevice::steal() };
        crate::entropy::fill(buf, |b| draw_random(sd, b))
    }

    /// Read random bytes in eight-byte chunks as the SoftDevice CSPRNG pool refills.
    /// Retries are limited per chunk, and this returns false if the pool has no random data after them.
    fn draw_random(sd: &Softdevice, buf: &mut [u8]) -> bool {
        for chunk in buf.chunks_mut(8) {
            let mut waits = 0u32;
            while nrf_softdevice::random_bytes(sd, chunk).is_err() {
                waits += 1;
                if waits > 20_000 {
                    return false;
                }
                cortex_m::asm::delay(6_400);
            }
        }
        true
    }
}

#[cfg(feature = "softdevice")]
pub use stack::*;
