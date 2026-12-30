//! SPI bus that enables its peripheral before every transfer

use embedded_hal_async::spi::{ErrorType, SpiBus};

/// SPI bus over `B` for a peripheral that can be disabled while the CPU sleeps between two transfers
pub struct EnabledBus<B> {
    bus: B,
    /// Function that enables the peripheral, or `None` for an instance not disabled in sleep
    enable: Option<fn()>,
}

impl<B> EnabledBus<B> {
    #[must_use]
    pub const fn new(bus: B, enable: Option<fn()>) -> EnabledBus<B> {
        EnabledBus { bus, enable }
    }

    fn enabled(&mut self) -> &mut B {
        if let Some(enable) = self.enable {
            enable();
        }
        &mut self.bus
    }
}

impl<B: ErrorType> ErrorType for EnabledBus<B> {
    type Error = B::Error;
}

impl<B: SpiBus> SpiBus for EnabledBus<B> {
    async fn read(&mut self, words: &mut [u8]) -> Result<(), Self::Error> {
        self.enabled().read(words).await
    }

    async fn write(&mut self, words: &[u8]) -> Result<(), Self::Error> {
        self.enabled().write(words).await
    }

    async fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error> {
        self.enabled().transfer(read, write).await
    }

    async fn transfer_in_place(&mut self, words: &mut [u8]) -> Result<(), Self::Error> {
        self.enabled().transfer_in_place(words).await
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.bus.flush().await
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::Cell;
    use core::convert::Infallible;

    use embassy_futures::block_on;

    use super::*;

    std::thread_local! {
        static ENABLE: Cell<bool> = const { Cell::new(false) };
    }

    /// Bus with the behaviour measured on SPIM3: a disabled instance completes a transfer without driving the bus, and
    /// the sleep after a transfer disables the instance.
    #[derive(Default)]
    struct SleepDisabled {
        driven: usize,
        silent: usize,
    }

    impl SleepDisabled {
        fn transfer(&mut self) -> Result<(), Infallible> {
            if ENABLE.replace(false) {
                self.driven += 1;
            } else {
                self.silent += 1;
            }
            Ok(())
        }
    }

    impl ErrorType for SleepDisabled {
        type Error = Infallible;
    }

    impl SpiBus for SleepDisabled {
        async fn read(&mut self, _: &mut [u8]) -> Result<(), Infallible> {
            self.transfer()
        }

        async fn write(&mut self, _: &[u8]) -> Result<(), Infallible> {
            self.transfer()
        }

        async fn transfer(&mut self, _: &mut [u8], _: &[u8]) -> Result<(), Infallible> {
            SleepDisabled::transfer(self)
        }

        async fn transfer_in_place(&mut self, _: &mut [u8]) -> Result<(), Infallible> {
            SleepDisabled::transfer(self)
        }

        async fn flush(&mut self) -> Result<(), Infallible> {
            Ok(())
        }
    }

    #[test]
    fn every_transfer_drives_a_bus_disabled_by_sleep() {
        ENABLE.set(false);
        let mut bus = EnabledBus::new(SleepDisabled::default(), Some(|| ENABLE.set(true)));
        block_on(async {
            for _ in 0..2 {
                bus.write(&[0x1D]).await.unwrap();
                bus.read(&mut [0; 2]).await.unwrap();
                bus.transfer(&mut [0; 2], &[0; 2]).await.unwrap();
                bus.transfer_in_place(&mut [0; 2]).await.unwrap();
                bus.flush().await.unwrap();
            }
        });
        assert_eq!((bus.bus.driven, bus.bus.silent), (8, 0));
    }
}
