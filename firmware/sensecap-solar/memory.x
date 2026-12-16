/* nRF52840 app slot behind the Secure Bootloader and S140.
   The app ends at 0xE8000, below the identity page at 0xF3000 and the bootloader at 0xF4000.
   The identity page is an absolute offset in node_config, not a region here, and the store is
   on the QSPI NOR.
   RETAINED is a fixed region at the base of RAM above the MBR's reserved words, preserved across
   resets. */
MEMORY
{
  FLASH    : ORIGIN = 0x00027000, LENGTH = 0xC1000
  RETAINED : ORIGIN = 0x20000008, LENGTH = 0x120
  RAM      : ORIGIN = 0x20000128, LENGTH = 0x3FED8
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
