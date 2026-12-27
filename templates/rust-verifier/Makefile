TARGET := riscv64imac-unknown-none-elf
LINKER := $(CURDIR)/linker.ld
RUSTFLAGS := -C target-feature=+m,-a,-c,-zca,-f,-d -C link-arg=-T$(LINKER)
OBJCOPY := $(shell find "$${RUSTUP_HOME:-$$HOME/.rustup}" -name llvm-objcopy 2>/dev/null | head -n 1)

.PHONY: all clean probe

all: verify_qc.bin

verify_qc.bin: src/main.rs Cargo.toml linker.ld
	@if [ -z "$(OBJCOPY)" ]; then echo "error: llvm-objcopy not found (run: rustup component add llvm-tools-preview)"; exit 1; fi
	RUSTFLAGS="$(RUSTFLAGS)" cargo +nightly build --release --target $(TARGET) -Z build-std=core
	"$(OBJCOPY)" -O binary target/$(TARGET)/release/custom_verify_qc verify_qc.bin
	@SIZE=$$(wc -c < verify_qc.bin | tr -d ' '); \
	REM=$$(( SIZE % 4 )); \
	if [ $$REM -ne 0 ]; then \
		PAD=$$(( 4 - REM )); \
		dd if=/dev/zero bs=1 count=$$PAD >> verify_qc.bin 2>/dev/null; \
	fi
	@ls -lh verify_qc.bin

probe: verify_qc.bin
	bunkernet-cli probe --bin ./verify_qc.bin

clean:
	rm -rf target verify_qc.bin
