/* nRF52840 app slot behind the Secure Bootloader and S140, shared by the repeater and the BLE companion.
   The app ends at 0xE8000, below the identity page at 0xF3000 and the bootloader at 0xF4000.
   The identity page is an absolute offset in node_config, not a region here, and the store is
   on the QSPI NOR.
   RAM starts at 0x20006000 because everything below is reserved for the SoftDevice, and `__sdata` is the RAM
   base a BLE build passes to the stack.
   RETAINED is a fixed region at the top of RAM, outside the SoftDevice's region, preserved across
   resets. */
MEMORY
{
  FLASH    : ORIGIN = 0x00027000, LENGTH = 0xC1000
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
