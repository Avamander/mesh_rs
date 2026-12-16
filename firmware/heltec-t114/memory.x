/* nRF52840 app slot behind the Secure Bootloader and S140.
   The app ends at 0xB3000, the store is at 0xB3000 to 0xF3000, the identity page at 0xF3000 and the
   bootloader at 0xF4000.
   The store and the identity page are absolute offsets in node_config, not regions here.
   A firmware update writes only the app slot, so it preserves both.
   LENGTH is the app slot rather than the bootloader's update limit, which is 0xF3000, so an image that
   would overlap the store fails to link.
   RAM starts at 0x20006000 because everything below is reserved for the SoftDevice on images that
   use it.
   RETAINED is a fixed region at the top of RAM, outside the SoftDevice's region, preserved across
   resets. */
MEMORY
{
  FLASH    : ORIGIN = 0x00027000, LENGTH = 0x8C000
  RAM      : ORIGIN = 0x20006000, LENGTH = 0x39EE0
  RETAINED : ORIGIN = 0x2003FEE0, LENGTH = 0x120
}

/* A NOLOAD section pinned to RETAINED, so its address does not move with `.uninit`.
   It is a standalone block, processed before cortex-m-rt's SECTIONS, so its location counter
   assignments cannot shift `__ebss` and extend the startup zeroing over it. */
SECTIONS
{
  .retained (NOLOAD) : ALIGN(4)
  {
    KEEP(*(.retained.clock))
    KEEP(*(.retained .retained.*))
    . = ALIGN(4);
  } > RETAINED
}
