/* Secure image, QEMU mps2-an505. Keep in sync with secure/platform.h. */
MEMORY
{
  S_CODE (rx)  : ORIGIN = 0x10000000, LENGTH = 0x000FF000
  S_NSC  (rx)  : ORIGIN = 0x100FF000, LENGTH = 0x00001000
  S_RAM  (rwx) : ORIGIN = 0x38000000, LENGTH = 0x00200000
}

ENTRY(Reset_Handler)

SECTIONS
{
  .text :
  {
    KEEP(*(.vectors))
    *(.text .text.*)
    *(.rodata .rodata.*)
    . = ALIGN(4);
  } > S_CODE

  .ARM.exidx :
  {
    *(.ARM.exidx* .gnu.linkonce.armexidx.*)
  } > S_CODE

  /* SG veneers that the linker generates for each cmse_nonsecure_entry
   * function (SG; B.W __acle_se_<fn>). The SAU marks exactly this range NSC. */
  .gnu.sgstubs : ALIGN(32)
  {
    KEEP(*(.gnu.sgstubs*))
  } > S_NSC
  /* The linker sizes the veneer section only after evaluating symbols placed
   * inside it, so take the bounds from ADDR/SIZEOF instead (bug I hit #1). */
  __sg_start = ADDR(.gnu.sgstubs);
  __sg_end   = ALIGN(ADDR(.gnu.sgstubs) + SIZEOF(.gnu.sgstubs), 32);

  .data : ALIGN(4)
  {
    __data_start = .;
    KEEP(*(.secure_storage))   /* first: lands at 0x38000000 */
    *(.data .data.*)
    . = ALIGN(4);
    __data_end = .;
  } > S_RAM AT > S_CODE
  __data_load = LOADADDR(.data);

  .bss (NOLOAD) : ALIGN(4)
  {
    __bss_start = .;
    *(.bss .bss.* COMMON)
    . = ALIGN(4);
    __bss_end = .;
  } > S_RAM AT > S_RAM

  .stack (NOLOAD) : ALIGN(8)
  {
    __stack_limit = .;
    . += 0x4000;
    __stack_top = .;
  } > S_RAM AT > S_RAM
}
