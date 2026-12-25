//! Raw I/Q captures between 1.84 and 2.7 GHz through the ESP32-S3 Wi-Fi PHY and its MAC dump
//! engine, for cellular broadcast reception.
//!
//! The register sequence follows NoModem's `esp_sdr` (GPL-3.0-or-later), itself based on ESPARGOS
//! esp-sdr: the dump engine, its bank selection and the receive LO divider are undocumented.
//! The engine writes into one of three fixed 64 KiB banks of internal SRAM.
//! This driver uses bank 1 (`0x3FCC0000`), which lies inside the CPU0 stack below its deepest expected use.
//! With `cell-bank2` it uses bank 2 (`0x3FCD0000`), which starts above the CPU0 stack end, and a capture is shortened
//! to the part of the bank below the lowest main stack address in use.

// The PHY blob, ROM functions and undocumented registers are reached through raw addresses and C calls
#![allow(unsafe_code)]

use alloc::vec::Vec;

use esp_hal::peripherals::{APB_CTRL, LPWR, SENSITIVE};
use esp_hal::time::{Duration, Instant};
use firmware_common::power::{Awake, CpuHold, hold_awake, hold_cpu_speed};

unsafe extern "C" {
    static _stack_start: u8;
    static _stack_end: u8;

    fn phy_wifi_enable_set(enable: u8);
    fn set_chanfreq(mhz: u16, bandwidth: u8);
    fn set_rf_freq_offset(xtal: u8, mhz: u16, khz: i16);
    fn stop_tx_tone(mode: u32);
    fn phy_force_rx_gain(force: u8, index: u8);
    fn rom_pbus_workmode();
    fn rom_pbus_xpd_rx_on(enable: u32);
    fn rom_pbus_xpd_tx_off();
    fn rom_set_rxclk_en(enable: u32);
    fn rom_chip_i2c_readReg(block: u32, host: u32, reg: u32) -> u32;
    fn rom_chip_i2c_writeReg(block: u32, host: u32, reg: u32, data: u32);
}

/// Dump engine control: run bit 31, trigger bit 19, done bit 18, rate bits 16 and 15, count 13:0
const DUMP_CTRL: usize = 0x6003_3d5c;
const DUMP_RUN: u32 = 1 << 31;
const DUMP_TRIGGER: u32 = 1 << 19;
const DUMP_DONE: u32 = 1 << 18;
const DUMP_16MSPS: u32 = 1 << 16;
/// Dump engine lane selection
const DUMP_CONFIG: usize = 0x6003_3d90;
/// Receive I and Q on the four 6-bit lane selectors
const DUMP_CONFIG_IQ: u32 = 0x000c_2040;
/// Longest wait for the engine's done bit
const DUMP_TIMEOUT: Duration = Duration::from_millis(20);
/// Masked time before a capture start for the register setup, on top of the stack scan
const MASKED_LEAD: Duration = Duration::from_micros(100);
/// CPU cycles per word of the `census::scanned_peak` loop, a bound on its load, compare, branch and add
const SCAN_CYCLES_PER_WORD: u64 = 8;
/// CPU clock in MHz, as set by `CpuClock::max()` on every board
const CPU_MHZ: u64 = 240;
/// Longest wait for a capture start, above the 5.12 s of the longest NR SI period
const WAIT_MAX: Duration = Duration::from_secs(6);
/// The thread sleeps until this long before a capture start and spins the rest.
/// Two 10 ms esp-rtos time slices, so a main task holding the CPU at the wake does not delay the start.
const SLEEP_LEAD: Duration = Duration::from_millis(20);
/// Largest crystal correction accepted by `Receiver::tune` in parts per billion
const PPB_MAX: i32 = 50_000;

/// Start address of dump bank 1
#[cfg(not(feature = "cell-bank2"))]
pub const BANK: usize = 0x3FCC_0000;
/// Start address of dump bank 2
#[cfg(feature = "cell-bank2")]
pub const BANK: usize = 0x3FCD_0000;
/// Dump bank size in bytes
pub const BANK_SIZE: usize = 0x1_0000;
/// `MAC_DUMP_USAGE` one-hot bit of bank 1
#[cfg(not(feature = "cell-bank2"))]
const BANK_USAGE: u8 = 1 << 1;
/// `MAC_DUMP_USAGE` one-hot bit of bank 2
#[cfg(feature = "cell-bank2")]
const BANK_USAGE: u8 = 1 << 2;
/// Stack bytes kept free between the captured words and the stack pointer when a capture starts
const STACK_MARGIN: usize = 4096;

/// Most words in one capture, 1.024 ms at 16 MS/s
pub const WORDS_MAX: usize = 16_380;
/// Fewest words in a capture, 0.5 ms at 16 MS/s
pub const WORDS_MIN: usize = 8_000;
/// Word written to the first and last capture slot, which the engine overwrites
const SENTINEL: u32 = 0xa5a0_055a;

/// Forced receive gain register, whose bits 14:8 hold the largest gain index
const AGC_FORCE: usize = 0x6001_c02c;
/// Largest calibrated gain index on the S3
const GAIN_MAX_VALID: u8 = 82;
/// Gain index used until set otherwise
pub const GAIN_DEFAULT: u8 = 40;
/// Re-apply forced gain before a capture once this interval has elapsed, since the PHY occasionally drops it
const GAIN_REFRESH: Duration = Duration::from_millis(20);

/// RF PLL I2C block, whose register 12 bits 3:2 are 0 while the VCO is inside its window
const RFPLL_BLOCK: u32 = 0x62;
const RFPLL_STATUS: u32 = 12;
const RFPLL_VCO: u32 = 0x0c;
/// Receive LO divider selector, I2C block 0x65 register 0 bit 4
const LO_BLOCK: u32 = 0x65;
const LO_HOST: u32 = 1;
const LO_REG: u32 = 0;
const LO_DIVIDED: u32 = 0x10;
/// Below this frequency the PLL runs at 6/5 of the receive frequency and the LO divides by 6/5
const DIVIDER_BELOW_KHZ: u32 = 2_210_000;
/// Wi-Fi channel that the PLL is set to before applying the frequency offset
const CAL_CHANNEL_MHZ: u16 = 2412;
/// Baseband filter, I2C block 0x67 registers 4 and 5 bits 5:0
const BBTOP_BLOCK: u32 = 0x67;
const BBTOP_HOST: u32 = 0;
const BBTOP_LPF_REG: u32 = 4;
const BBTOP_LPF_DCAP: u32 = 0x3f;
/// Filter code for about 16 MHz two-sided bandwidth
const LPF_16MHZ: u32 = 48;
/// PLL and front end settling time after a retune
const SETTLE: Duration = Duration::from_millis(3);

/// Lowest and highest receive frequency in kHz
pub const FREQ_MIN_KHZ: u32 = 1_842_000;
pub const FREQ_MAX_KHZ: u32 = 2_700_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, defmt::Format)]
pub enum CaptureError {
    /// The CPU0 stack does not contain the dump bank with room above it
    StackLayout { stack_end: u32, stack_start: u32 },
    /// The lowest main stack address in use leaves too few words of the dump bank below it
    StackDepth { floor: u32 },
    FrequencyRange,
    /// The PLL VCO is outside its window at this frequency
    PllUnlocked,
    WordCount,
    /// The capture start lies more than [`WAIT_MAX`] ahead, in microseconds
    StartTooFar { wait_us: u64 },
    /// The engine did not finish, or left the first or last word unwritten
    Timeout,
    /// The setup with interrupts masked ended after the capture start, in microseconds
    Late { late_us: u64 },
}

fn read_reg(addr: usize) -> u32 {
    // SAFETY: `addr` is a dump engine or AGC register of the Wi-Fi block, clocked by `power_up`
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

fn write_reg(addr: usize, value: u32) {
    // SAFETY: as `read_reg`
    unsafe { core::ptr::write_volatile(addr as *mut u32, value) }
}

fn i2c_read(block: u32, host: u32, reg: u32) -> u32 {
    // SAFETY: ROM analog I2C access, serialised by the critical section
    critical_section::with(|_| unsafe { rom_chip_i2c_readReg(block, host, reg) })
}

fn i2c_write(block: u32, host: u32, reg: u32, value: u32) {
    // SAFETY: as `i2c_read`
    critical_section::with(|_| unsafe { rom_chip_i2c_writeReg(block, host, reg, value) });
}

/// Approximate current stack pointer
#[inline(never)]
fn stack_pointer() -> usize {
    let probe = 0u8;
    core::ptr::addr_of!(probe) as usize
}

/// Enable the modem power domain and clocks, matching esp-radio's startup sequence
fn power_up() {
    const WIFI_CLK_EN: u32 = 0x00FB_9FCF;
    const WIFI_BT_SDIO_CLK: u32 = (1 << 5) | (1 << 12) | (1 << 13);
    const MODEM_RESET: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 9) | (1 << 11) | (1 << 13);
    let apb = APB_CTRL::regs();
    // SAFETY: the Wi-Fi clock enable mask from esp-radio's S3 clock setup
    apb.wifi_clk_en()
        .modify(|r, w| unsafe { w.bits(r.bits() & !WIFI_BT_SDIO_CLK | WIFI_CLK_EN) });
    let rtc = LPWR::regs();
    rtc.dig_pwc().modify(|_, w| w.wifi_force_pd().clear_bit());
    let start = Instant::now();
    while start.elapsed() < Duration::from_micros(10) {}
    // SAFETY: pulses the modem subsystem resets as esp-radio does at power-up
    apb.wifi_rst_en()
        .modify(|r, w| unsafe { w.bits(r.bits() | MODEM_RESET) });
    // SAFETY: as above
    apb.wifi_rst_en()
        .modify(|r, w| unsafe { w.bits(r.bits() & !MODEM_RESET) });
    rtc.dig_iso().modify(|_, w| w.wifi_force_iso().clear_bit());
}

/// The Wi-Fi PHY held as a receiver. No BLE or Wi-Fi controller may run while it exists
pub struct Receiver {
    _phy: esp_phy::PhyInitGuard<'static>,
    gain: u8,
    /// Gain forced to `gain` rather than set by the AGC
    forced: bool,
    gain_applied: Instant,
    freq_khz: u32,
    /// BBTOP low-pass filter registers as found before the first tune, restored on drop
    lpf_saved: Option<[u32; 2]>,
}

impl Drop for Receiver {
    /// Undo the front end settings of `new` and `tune` before the PHY guard drops.
    /// The BLE and Wi-Fi controllers then start from the calibrated PHY state.
    fn drop(&mut self) {
        let lo = i2c_read(LO_BLOCK, LO_HOST, LO_REG);
        i2c_write(LO_BLOCK, LO_HOST, LO_REG, lo & !LO_DIVIDED);
        if let Some(saved) = self.lpf_saved {
            for (reg, value) in (BBTOP_LPF_REG..).zip(saved) {
                i2c_write(BBTOP_BLOCK, BBTOP_HOST, reg, value);
            }
        }
        // SAFETY: PHY blob calls on the PHY enabled by `_phy`, which drops after this body
        unsafe {
            phy_force_rx_gain(0, 0);
            phy_wifi_enable_set(0);
        }
    }
}

impl Receiver {
    /// Power the PHY up, calibrate it and set the receive front end.
    ///
    /// # Errors
    /// [`CaptureError::StackLayout`] when the dump bank is not inside the CPU0 stack.
    pub fn new() -> Result<Self, CaptureError> {
        let stack_end = core::ptr::addr_of!(_stack_end) as usize;
        let stack_start = core::ptr::addr_of!(_stack_start) as usize;
        // The stack guard word and the unpainted stack floor lie below the bank
        let painted = stack_end + crate::census::STACK_FLOOR_SKIP <= BANK;
        #[cfg(not(feature = "cell-bank2"))]
        let fits = painted && stack_start >= BANK + BANK_SIZE + STACK_MARGIN;
        #[cfg(feature = "cell-bank2")]
        let fits = painted && stack_start >= BANK + WORDS_MIN * 4 + STACK_MARGIN;
        if !fits {
            return Err(CaptureError::StackLayout {
                stack_end: stack_end as u32,
                stack_start: stack_start as u32,
            });
        }
        power_up();
        let phy = esp_phy::enable_phy();
        // SAFETY: the PHY is enabled by `phy`
        unsafe { phy_wifi_enable_set(1) };
        Ok(Self {
            _phy: phy,
            gain: GAIN_DEFAULT,
            forced: true,
            gain_applied: Instant::now(),
            freq_khz: 0,
            lpf_saved: None,
        })
    }

    /// Largest gain index in the AGC table, or 0 when the register reads an uncalibrated value
    #[must_use]
    pub fn gain_max() -> u8 {
        let max = ((read_reg(AGC_FORCE) >> 8) & 0x7f) as u8;
        if max <= GAIN_MAX_VALID { max } else { 0 }
    }

    pub fn set_gain(&mut self, index: u8) {
        self.gain = index.min(Self::gain_max());
        self.forced = true;
        self.apply_gain();
    }

    /// Return gain control to the AGC
    pub fn release_gain(&mut self) {
        self.forced = false;
        self.apply_gain();
    }

    /// Raw forced gain register
    #[must_use]
    pub fn agc_register() -> u32 {
        read_reg(AGC_FORCE)
    }

    #[must_use]
    pub fn gain(&self) -> u8 {
        self.gain
    }

    fn apply_gain(&mut self) {
        // SAFETY: PHY blob call on the enabled PHY
        unsafe { phy_force_rx_gain(u8::from(self.forced), self.gain.min(Self::gain_max())) };
        self.gain_applied = Instant::now();
    }

    /// Tune the receiver to `khz`, with `ppb` of crystal correction limited to ±50,000, and wait for
    /// it to settle.
    ///
    /// # Errors
    /// [`CaptureError::FrequencyRange`] or [`CaptureError::PllUnlocked`].
    pub fn tune(&mut self, khz: u32, ppb: i32) -> Result<(), CaptureError> {
        if !(FREQ_MIN_KHZ..=FREQ_MAX_KHZ).contains(&khz) {
            return Err(CaptureError::FrequencyRange);
        }
        let divided = khz < DIVIDER_BELOW_KHZ;
        let rf_hz = i64::from(khz) * 1000;
        let ppb = i64::from(ppb.max(-PPB_MAX).min(PPB_MAX));
        // Request f / (1 + ppb) to compensate for crystal frequency error
        let corrected = rf_hz - rf_hz * ppb / (1_000_000_000 + ppb);
        let pll_hz = if divided { corrected * 6 / 5 } else { corrected };
        let pll_khz = (pll_hz + 500) / 1000;
        let mhz = (pll_khz / 1000) as u16;
        let offset_khz = (pll_khz % 1000) as i16;
        i2c_write(LO_BLOCK, LO_HOST, LO_REG, i2c_read(LO_BLOCK, LO_HOST, LO_REG) & !LO_DIVIDED);
        // SAFETY: PHY blob tuning calls on the enabled PHY
        unsafe {
            set_chanfreq(CAL_CHANNEL_MHZ, 0);
            set_rf_freq_offset(0, mhz, offset_khz);
            stop_tx_tone(1);
            rom_pbus_workmode();
            rom_pbus_xpd_tx_off();
            rom_pbus_xpd_rx_on(1);
            rom_set_rxclk_en(1);
        }
        self.apply_gain();
        let lo = i2c_read(LO_BLOCK, LO_HOST, LO_REG) & !LO_DIVIDED;
        i2c_write(LO_BLOCK, LO_HOST, LO_REG, if divided { lo | LO_DIVIDED } else { lo });
        if self.lpf_saved.is_none() {
            self.lpf_saved = Some(core::array::from_fn(|i| i2c_read(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG + i as u32)));
        }
        for reg in BBTOP_LPF_REG..BBTOP_LPF_REG + 2 {
            let value = i2c_read(BBTOP_BLOCK, BBTOP_HOST, reg);
            i2c_write(BBTOP_BLOCK, BBTOP_HOST, reg, (value & !BBTOP_LPF_DCAP) | LPF_16MHZ);
        }
        let start = Instant::now();
        while start.elapsed() < SETTLE {}
        self.freq_khz = khz;
        if i2c_read(RFPLL_BLOCK, LO_HOST, RFPLL_STATUS) & RFPLL_VCO != 0 {
            return Err(CaptureError::PllUnlocked);
        }
        Ok(())
    }

    #[must_use]
    pub fn freq_khz(&self) -> u32 {
        self.freq_khz
    }

    /// Capture up to `out.capacity()` samples at 16 MS/s into `out`, starting at `at` or at once when `at` has passed.
    /// The dump bank lies in the CPU0 main stack, and the main task can run between steps when the caller runs on
    /// another thread, so the capture is sized, taken, copied out and repainted with interrupts masked.
    /// The capture holds as many words as fit below the lowest main stack address in use, at least [`WORDS_MIN`].
    ///
    /// # Errors
    /// [`CaptureError::WordCount`], [`CaptureError::StartTooFar`], [`CaptureError::StackDepth`],
    /// [`CaptureError::Late`] or [`CaptureError::Timeout`].
    pub fn capture_into(&mut self, at: Instant, out: &mut Vec<u32>) -> Result<(), CaptureError> {
        let wanted = out.capacity().min(WORDS_MAX);
        if wanted < WORDS_MIN {
            return Err(CaptureError::WordCount);
        }
        let now = Instant::now();
        if at > now + WAIT_MAX {
            return Err(CaptureError::StartTooFar { wait_us: (at - now).as_micros() });
        }
        if self.gain_applied.elapsed() > GAIN_REFRESH {
            self.apply_gain();
        }
        out.clear();
        let sensitive = SENSITIVE::regs();
        let immediate = at <= now;
        if at > now + SLEEP_LEAD {
            esp_rtos::CurrentThreadHandle::get().delay_until(at - SLEEP_LEAD);
        }
        let lead = masked_lead();
        while Instant::now() + lead < at {}
        critical_section::with(|_| {
            let floor = main_stack_floor();
            let words = words_below(floor, wanted).ok_or(CaptureError::StackDepth { floor: floor as u32 })?;
            // Check before the sentinels are written, so a refused capture leaves the bank painted
            let ready = Instant::now();
            if !immediate && ready > at {
                return Err(CaptureError::Late { late_us: (ready - at).as_micros() });
            }
            let first = BANK as *mut u32;
            // SAFETY: `words` words from the bank start lie in painted main stack memory below `floor - STACK_MARGIN`,
            // checked by `words_below`, and no frame can grow into them while interrupts are masked.
            let last = unsafe { first.add(words - 1) };
            // SAFETY: as `last`
            unsafe {
                first.write_volatile(SENTINEL);
                last.write_volatile(SENTINEL);
            }
            while Instant::now() < at {}
            let saved = sensitive.internal_sram_usage_3().read().bits();
            write_reg(DUMP_CTRL, 0);
            write_reg(DUMP_CONFIG, DUMP_CONFIG_IQ);
            // SAFETY: selects the dump bank for the dump engine, restored below
            sensitive
                .internal_sram_usage_3()
                .write(|w| unsafe { w.bits(saved & !0x0f | u32::from(BANK_USAGE)) });
            let ctrl = DUMP_RUN | DUMP_16MSPS | (words as u32 & 0x3fff);
            write_reg(DUMP_CTRL, ctrl);
            write_reg(DUMP_CTRL, ctrl | DUMP_TRIGGER);
            write_reg(DUMP_CTRL, ctrl);
            let start = Instant::now();
            let mut done = false;
            while !done && start.elapsed() < DUMP_TIMEOUT {
                done = read_reg(DUMP_CTRL) & DUMP_DONE != 0;
            }
            write_reg(DUMP_CTRL, 0);
            // SAFETY: restores the saved usage bits
            sensitive.internal_sram_usage_3().write(|w| unsafe { w.bits(saved) });
            // SAFETY: as `last`
            let unwritten = unsafe { first.read_volatile() == SENTINEL || last.read_volatile() == SENTINEL };
            if done && !unwritten {
                // SAFETY: `k` is inside the captured words, and `words` is at most the capacity of `out`, so the
                // extend does not allocate.
                out.extend((0..words).map(|k| unsafe { first.add(k).read_volatile() }));
            }
            // SAFETY: the captured words were painted before the capture, and no frame uses them, as for `last`
            unsafe { crate::census::repaint_stack(BANK, words) };
            if done && !unwritten { Ok(()) } else { Err(CaptureError::Timeout) }
        })
    }
}

/// Radio users of the PHY, shared between [`PhyLease`], the BLE antenna and the Wi-Fi link task
#[derive(Clone, Copy)]
struct PhyUsers {
    /// Raised by [`PhyLease::take`] until the lease drops
    wanted: bool,
    /// A BLE controller exists or is being built
    ble_up: bool,
    /// The Wi-Fi link task runs on this board
    wifi_present: bool,
    /// True when the Wi-Fi link task does not hold a controller and waits for the lease to drop
    wifi_parked: bool,
}

static PHY_USERS: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    core::cell::Cell<PhyUsers>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(PhyUsers {
    wanted: false,
    ble_up: false,
    wifi_present: false,
    wifi_parked: false,
}));

type PhySignal = embassy_sync::signal::Signal<embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex, ()>;

/// Woken when a radio user stops, waited on by [`PhyLease::take`]
static USERS_STOPPED: PhySignal = PhySignal::new();
/// Woken when the lease is raised or dropped, waited on by the BLE task
static BLE_WAKE: PhySignal = PhySignal::new();
/// Woken when the lease is raised or dropped, waited on by the Wi-Fi link task
static WIFI_WAKE: PhySignal = PhySignal::new();

/// Update [`PHY_USERS`] with `change` and return the new state
fn phy_users(change: impl FnOnce(&mut PhyUsers)) -> PhyUsers {
    PHY_USERS.lock(|cell| {
        let mut users = cell.get();
        change(&mut users);
        cell.set(users);
        users
    })
}

/// Exclusive use of the PHY for captures, with the BLE and Wi-Fi controllers stopped until the lease drops.
/// Prevents light sleep and pins the CPU to full speed for the lease because capture timing assumes full CPU speed.
pub struct PhyLease {
    _awake: Awake,
    _cpu: CpuHold,
}

impl PhyLease {
    /// Ask the BLE task and the Wi-Fi link task to stop their controllers, and wait until both have
    pub async fn take() -> Self {
        phy_users(|users| users.wanted = true);
        BLE_WAKE.signal(());
        WIFI_WAKE.signal(());
        loop {
            let users = phy_users(|_| {});
            if !users.ble_up && (!users.wifi_present || users.wifi_parked) {
                return Self {
                    _awake: hold_awake(),
                    _cpu: hold_cpu_speed(),
                };
            }
            USERS_STOPPED.wait().await;
        }
    }
}

impl Drop for PhyLease {
    fn drop(&mut self) {
        phy_users(|users| users.wanted = false);
        BLE_WAKE.signal(());
        WIFI_WAKE.signal(());
    }
}

/// Mark a BLE controller as starting, or wait while a lease is raised.
/// Call before building the controller, with no await between this and the build.
pub async fn ble_claim() {
    loop {
        let mut granted = false;
        phy_users(|users| {
            if !users.wanted {
                users.ble_up = true;
                granted = true;
            }
        });
        if granted {
            return;
        }
        BLE_WAKE.wait().await;
    }
}

/// Mark the BLE controller as dropped
pub fn ble_release() {
    phy_users(|users| users.ble_up = false);
    USERS_STOPPED.signal(());
}

/// Resolve once a lease is raised, for the BLE task to end its window
pub async fn ble_wanted() {
    while !phy_users(|_| {}).wanted {
        BLE_WAKE.wait().await;
    }
}

/// Record that this board runs the Wi-Fi link task, which then parks for every lease
pub fn wifi_present() {
    phy_users(|users| users.wifi_present = true);
}

/// Resolve once a lease is raised, for the Wi-Fi link task to drop its controller
pub async fn wifi_wanted() {
    while !phy_users(|_| {}).wanted {
        WIFI_WAKE.wait().await;
    }
}

/// With no Wi-Fi controller held, wait until no lease is raised
pub async fn wifi_park() {
    loop {
        let users = phy_users(|users| users.wifi_parked = users.wanted);
        if !users.wanted {
            return;
        }
        USERS_STOPPED.signal(());
        WIFI_WAKE.wait().await;
    }
}

/// Gain settling time after a change
const GAIN_SETTLE: Duration = Duration::from_millis(5);

impl firmware_common::cell::acquire::Capture for Receiver {
    /// A VCO outside its window is logged and the capture goes ahead, because the PLL locks up to about 12 MHz
    /// outside it.
    fn tune(&mut self, khz: u32, ppb: i32) -> bool {
        match Receiver::tune(self, khz, ppb) {
            Ok(()) => true,
            Err(CaptureError::PllUnlocked) => {
                defmt::warn!("cell: {=u32} kHz is outside the VCO window", khz);
                true
            }
            Err(err) => {
                defmt::warn!("cell: tuning to {=u32} kHz failed: {}", khz, err);
                false
            }
        }
    }

    fn set_gain(&mut self, index: u8) {
        Receiver::set_gain(self, index);
        let start = Instant::now();
        while start.elapsed() < GAIN_SETTLE {}
    }

    fn now(&mut self) -> firmware_common::cell::acquire::Micros {
        Instant::now().duration_since_epoch().as_micros()
    }

    fn capture_at(&mut self, at: firmware_common::cell::acquire::Micros, words: &mut Vec<u32>) -> bool {
        match self.capture_into(Instant::EPOCH + Duration::from_micros(at), words) {
            Ok(()) => true,
            Err(err) => {
                defmt::warn!("cell: capture failed: {}", err);
                false
            }
        }
    }
}

/// Masked lead before a capture start: [`MASKED_LEAD`] plus the `census::scanned_peak` scan of the whole main stack
fn masked_lead() -> Duration {
    let words = crate::census::stack_size() as u64 / 4;
    MASKED_LEAD + Duration::from_micros(words * SCAN_CYCLES_PER_WORD / CPU_MHZ)
}

/// Lowest CPU0 main stack address in use: the deepest frame since boot from the stack paint, or the stack pointer
/// when the caller runs on the main stack below it.
fn main_stack_floor() -> usize {
    let start = core::ptr::addr_of!(_stack_start) as usize;
    let end = core::ptr::addr_of!(_stack_end) as usize;
    let deepest = start - crate::census::scanned_peak();
    let sp = stack_pointer();
    if (end..start).contains(&sp) { deepest.min(sp) } else { deepest }
}

/// Largest capture of at most `words` words that ends `STACK_MARGIN` bytes below `floor`, or `None` when the stack
/// reaches into bank 1.
#[cfg(not(feature = "cell-bank2"))]
fn words_below(floor: usize, words: usize) -> Option<usize> {
    (floor >= BANK + BANK_SIZE + STACK_MARGIN).then_some(words)
}

/// Largest capture of at most `words` words that ends `STACK_MARGIN` bytes below `floor`, or `None` when it would be
/// shorter than [`WORDS_MIN`].
#[cfg(feature = "cell-bank2")]
fn words_below(floor: usize, words: usize) -> Option<usize> {
    let room = floor.saturating_sub(BANK + STACK_MARGIN) / 4;
    (room >= WORDS_MIN).then_some(words.min(room))
}
