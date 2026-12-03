/* Non-secure image, QEMU mps2-an505. Keep in sync with secure/platform.h. */
MEMORY
{
  NS_CODE (rx)  : ORIGIN = 0x00200000, LENGTH = 0x00200000
  NS_RAM  (rwx) : ORIGIN = 0x28200000, LENGTH = 0x00200000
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
  } > NS_CODE

  .ARM.exidx :
  {
    *(.ARM.exidx* .gnu.linkonce.armexidx.*)
  } > NS_CODE

  .data : ALIGN(4)
  {
    __data_start = .;
    *(.data .data.*)
    . = ALIGN(4);
    __data_end = .;
  } > NS_RAM AT > NS_CODE
  __data_load = LOADADDR(.data);

  .bss (NOLOAD) : ALIGN(4)
  {
    __bss_start = .;
    *(.bss .bss.* COMMON)
    . = ALIGN(4);
    __bss_end = .;
  } > NS_RAM AT > NS_RAM

  .stack (NOLOAD) : ALIGN(8)
  {
    __stack_limit = .;
    . += 0x4000;
    __stack_top = .;
  } > NS_RAM AT > NS_RAM
}
