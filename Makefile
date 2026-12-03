# secure-meter: TrustZone-M firmware for QEMU mps2-an505 (Cortex-M33)
#
#   make          build secure.elf + nonsecure.elf
#   make run      boot both images in QEMU (Ctrl-A X to quit)
#   make test     run headless, save build/qemu.log, check it, write build/results.json
#   make debug    QEMU waits for GDB on :1234

CROSS   ?= arm-none-eabi-
CC      := $(CROSS)gcc
SIZE    := $(CROSS)size
QEMU    ?= qemu-system-arm
PYTHON  ?= python3
BUILD   ?= build

ARCH    := -mcpu=cortex-m33+nofp -mthumb -mfloat-abi=soft
CFLAGS  := $(ARCH) -std=gnu11 -O2 -g3 -Wall -Wextra -Wshadow \
           -ffreestanding -fno-common -fno-tree-loop-distribute-patterns \
           -MMD -MP -Icommon/include
LDFLAGS := $(ARCH) -nostdlib -nostartfiles

# Secure image: -mcmse enables the CMSE intrinsics and entry-function codegen.
S_CFLAGS  := $(CFLAGS) -mcmse -DTZ_SECURE_BUILD -Isecure
NS_CFLAGS := $(CFLAGS) -Inonsecure

S_SRCS  := secure/startup.c secure/main.c secure/console.c secure/isolation.c \
           secure/ns_check.c secure/crypto.c secure/services.c secure/fault.c \
           common/fmt.c common/minilib.c
NS_SRCS := nonsecure/startup.c nonsecure/main.c nonsecure/ns_console.c \
           common/fmt.c common/minilib.c
NS_ASM  := nonsecure/ns_setjmp.S

S_OBJS  := $(S_SRCS:%.c=$(BUILD)/s/%.o)
NS_OBJS := $(NS_SRCS:%.c=$(BUILD)/ns/%.o) $(NS_ASM:%.S=$(BUILD)/ns/%.o)

S_ELF    := $(BUILD)/secure.elf
NS_ELF   := $(BUILD)/nonsecure.elf
# CMSE import library: veneer addresses the NS image links against
S_IMPLIB := $(BUILD)/secure_veneers.o

QEMU_FLAGS := -M mps2-an505 -cpu cortex-m33 -nographic \
              -semihosting-config enable=on,target=native \
              -kernel $(S_ELF) -device loader,file=$(NS_ELF)

.PHONY: all run test debug clean

all: $(S_ELF) $(NS_ELF)
	@$(SIZE) $(S_ELF) $(NS_ELF)

$(S_ELF): $(S_OBJS) secure/secure.ld
	$(CC) $(LDFLAGS) -T secure/secure.ld \
	    -Wl,--cmse-implib -Wl,--out-implib=$(S_IMPLIB) \
	    -Wl,-Map=$(BUILD)/secure.map -o $@ $(S_OBJS) -lgcc

$(S_IMPLIB): $(S_ELF) ;

$(NS_ELF): $(NS_OBJS) $(S_IMPLIB) nonsecure/nonsecure.ld
	$(CC) $(LDFLAGS) -T nonsecure/nonsecure.ld \
	    -Wl,-Map=$(BUILD)/nonsecure.map -o $@ $(NS_OBJS) $(S_IMPLIB) -lgcc

$(BUILD)/s/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(S_CFLAGS) -c $< -o $@

$(BUILD)/ns/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(NS_CFLAGS) -c $< -o $@

$(BUILD)/ns/%.o: %.S
	@mkdir -p $(@D)
	$(CC) $(ARCH) -c $< -o $@

run: all
	$(QEMU) $(QEMU_FLAGS)

test: all
	$(PYTHON) scripts/run_qemu.py --qemu $(QEMU) --secure $(S_ELF) --nonsecure $(NS_ELF) \
	    --log $(BUILD)/qemu.log --expect tests/expected.txt
	$(PYTHON) scripts/parse_events.py $(BUILD)/qemu.log -o $(BUILD)/results.json --strict

debug: all
	@echo "gdb-multiarch $(S_ELF) -ex 'add-symbol-file $(NS_ELF)' -ex 'target remote :1234'"
	$(QEMU) $(QEMU_FLAGS) -s -S

clean:
	rm -rf $(BUILD)

-include $(S_OBJS:.o=.d) $(NS_OBJS:.o=.d)
