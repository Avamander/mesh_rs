use arbitrary_int::TryNewError;
use embedded_hal::digital;
use embedded_hal_async::spi;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("Last command could not be executed")]
    Fail,
    #[error("Last command could not be processed (wrong opcode, arguments, no read data available)")]
    Processing,
    #[error("Wrong state (in bootloader or in application)")]
    Bootloader,
    #[error("SPI: {0}")]
    Spi(spi::ErrorKind),
    #[error("BUSY: {0}")]
    Busy(digital::ErrorKind),
    #[error("Value error")]
    Value,
    #[error("BUSY stayed high past the time limit")]
    Timeout,
}

impl defmt::Format for Error {
    fn format(&self, fmt: defmt::Formatter) {
        match self {
            Self::Fail => defmt::write!(fmt, "Fail"),
            Self::Processing => defmt::write!(fmt, "Processing"),
            Self::Bootloader => defmt::write!(fmt, "Bootloader"),
            Self::Spi(_kind) => defmt::write!(fmt, "Spi"),
            Self::Busy(_kind) => defmt::write!(fmt, "Busy"),
            Self::Value => defmt::write!(fmt, "Value"),
            Self::Timeout => defmt::write!(fmt, "Timeout"),
        }
    }
}

impl From<spi::ErrorKind> for Error {
    fn from(value: spi::ErrorKind) -> Self {
        Error::Spi(value)
    }
}

impl From<digital::ErrorKind> for Error {
    fn from(value: digital::ErrorKind) -> Self {
        Error::Busy(value)
    }
}

impl From<TryNewError> for Error {
    fn from(_value: TryNewError) -> Self {
        Self::Value
    }
}

pub type Result<T> = core::result::Result<T, Error>;
