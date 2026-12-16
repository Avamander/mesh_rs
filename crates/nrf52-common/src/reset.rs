//! Reboot handling and the GPREGRET value read by the bootloader during startup

// SoftDevice SVCs and the direct VTOR write have no safe wrapper
#![allow(unsafe_code)]

/// Reboot into the bootloader's DFU mode.
/// GPREGRET survives a soft reset and the bootloader reads its magic there as "enter DFU instead of starting the app".
pub fn into_dfu() -> ! {
    enter_dfu(firmware_common::dfu::DFU_MAGIC)
}

/// Reboot into the bootloader's DFU mode with the Coded PHY request in GPREGRET.
/// A fleet bootloader without the Coded PHY mode advertises on 1M PHY.
pub fn into_dfu_coded() -> ! {
    enter_dfu(firmware_common::dfu::DFU_MAGIC_CODED)
}

/// Write `magic` to GPREGRET and reset
fn enter_dfu(magic: u8) -> ! {
    // The hard-fault and panic paths reach here from handler mode, where an SVC faults, so the magic goes straight to
    // GPREGRET and the reset follows at once.
    // The stack's fault callback is the same.
    if in_handler_mode() {
        embassy_nrf::pac::POWER.gpregret().write(|w| w.set_gpregret(magic));
        cortex_m::peripheral::SCB::sys_reset();
    }
    set_gpregret(magic);
    // A running SoftDevice owns POWER, so disable it and write the magic directly as well,
    // so DFU entry does not depend on the SVC pair alone.
    // The SDK's buttonless service resets in this order too.
    #[cfg(feature = "softdevice")]
    if crate::softdevice::present() && softdevice_enabled() {
        // SAFETY: an SVC into the running SoftDevice, taking no pointers
        unsafe { nrf_softdevice::raw::sd_softdevice_disable() };
        embassy_nrf::pac::POWER.gpregret().write(|w| w.set_gpregret(magic));
    }
    cortex_m::peripheral::SCB::sys_reset();
}

/// Register the resets for `dfu` from the frame CLI and for `ota coded`.
/// `ota coded` requires the Nordic Secure bootloader and a SoftDevice for the bootloader's BLE transport.
/// Called once at boot after the identity is set.
pub(crate) fn register_dfu() {
    firmware_common::dfu::set_dfu(into_dfu);
    if firmware_common::dfu::bootloader() == Some("secure") && crate::softdevice::present() {
        firmware_common::dfu::set_coded_dfu(into_dfu_coded, dfu_address());
    }
}

/// The address the bootloader's BLE DFU transport advertises with, in wire order.
/// The SoftDevice default address is FICR DEVICEADDR as a random static address, with the two top bits of the most
/// significant byte set.
/// The SDK's `gap_address_change` adds 1 to the least significant byte as a `uint8_t`, so the sum wraps within it.
fn dfu_address() -> [u8; 6] {
    let mut addr = crate::hardware::device_addr();
    addr[5] |= 0xC0;
    addr[0] = addr[0].wrapping_add(1);
    addr
}

/// Whether the caller is running in an exception, where an SVC escalates to a fault.
/// Thread mode reads as exception number zero, any handler as non-zero.
fn in_handler_mode() -> bool {
    cortex_m::peripheral::SCB::vect_active() != cortex_m::peripheral::scb::VectActive::ThreadMode
}

/// GPREGRET is in `POWER`, which the SoftDevice owns once enabled, so a direct write then faults and the write goes
/// through an SVC.
/// Checked at runtime, since the panic and fault paths reach here before or after enable.
pub(crate) fn set_gpregret(value: u8) {
    // The query for whether the SoftDevice is enabled is itself an SVC, safe only where one is resident.
    // With none installed it faults, and a second fault from the fault handler locks up the board.
    // The SoftDevice information block in flash gates the query.
    #[cfg(feature = "softdevice")]
    if crate::softdevice::present() && softdevice_enabled() {
        // SAFETY: SVCs into the running SoftDevice, taking no pointers.
        // Set ORs bits in, so the previous value is cleared first.
        unsafe {
            nrf_softdevice::raw::sd_power_gpregret_clr(0, 0xFF);
            nrf_softdevice::raw::sd_power_gpregret_set(0, u32::from(value));
        }
        return;
    }
    embassy_nrf::pac::POWER.gpregret().write(|w| w.set_gpregret(value));
}

/// Whether the resident SoftDevice is running.
/// The MBR forwards this SVC either way, so the query is safe before `Softdevice::enable` as well as after, but only
/// where one is installed.
/// Check [`crate::softdevice::present`] first on any path a board with none can reach.
#[cfg(feature = "softdevice")]
#[must_use]
pub(crate) fn softdevice_enabled() -> bool {
    let mut enabled: u8 = 0;
    // SAFETY: writes one byte through a pointer to a live local
    unsafe { nrf_softdevice::raw::sd_softdevice_is_enabled(&raw mut enabled) };
    enabled != 0
}

/// Point exceptions at this image's vector table, dropping the VTOR forwarding through the MBR/SoftDevice chain the
/// bootloader jumps here with.
/// Never on a SoftDevice build: its SVC handler is in the resident table at `0x1000`, so pointing VTOR at this image's
/// table sends every `svc` to the default handler.
pub fn claim_vector_table() {
    unsafe extern "C" {
        // Provided by cortex-m-rt at the start of the flash image
        static __vector_table: u32;
    }
    // SAFETY: points VTOR at this image's own table before interrupts are enabled
    unsafe {
        let vtor = core::ptr::addr_of!(__vector_table) as u32;
        (*cortex_m::peripheral::SCB::PTR).vtor.write(vtor);
    }
}
