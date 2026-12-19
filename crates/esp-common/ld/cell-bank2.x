/* Dump bank 2 starts at 0x3FCD0000, above the CPU0 stack end and its 256-byte unpainted floor */
ASSERT(_stack_end_cpu0 + 256 <= 0x3FCD0000, "cell-bank2: the CPU0 stack end and its 256-byte floor reach into dump bank 2 at 0x3FCD0000. Move internal statics to PSRAM.");
/* A capture of 8,000 words and the 4,096-byte stack margin fit below the CPU0 stack top */
ASSERT(_stack_start_cpu0 >= 0x3FCD0000 + 32000 + 4096, "cell-bank2: the CPU0 stack top leaves no room for an 8,000-word capture in dump bank 2.");
