fn main() {
    firmware_build::esp_linker();
    firmware_build::emit_build_epoch();
    firmware_build::emit_version();
}
