fn main() {
    firmware_build::nrf_linker();
    firmware_build::nrf_app_flash_end();
    firmware_build::emit_build_epoch();
    firmware_build::emit_version();
}
