//! The SPI bus wrapper on the host, compiling the module and its `#[cfg(test)]` test directly since
//! `[lib] test = false`.
#[path = "../src/platform/spi_bus.rs"]
mod spi_bus;
