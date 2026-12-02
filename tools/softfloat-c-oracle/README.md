# `softfloat-c-oracle` (Standalone Differential Oracle)

Standalone test-only harness (intentionally excluded from the root Cargo workspace)
that differentially verifies the pure-Rust `antelope-softfloat` crate bit-for-bit against:

1. **BSD-3 `AntelopeIO/berkeley-softfloat-3`** (`19cbea6c`, `8086-SSE` specialization)
   across all **92** Antelope SoftFloat operations (58 WASM float ops + 34 `env.*` builtins).
2. **BSD-3 Berkeley TestFloat (`testfloat_gen -rnear_even -tininessafter`)** across **45**
   IEEE-754 `f32`/`f64`/`f128` test suites (~hundreds of thousands of adversarial vectors).

Zero `eos-vm` linkage; strictly BSD-3 upstream SoftFloat/TestFloat only.

## Local Linux / WSL2 Usage

```bash
WORK=/tmp/antelope-softfloat-oracle
mkdir -p "$WORK" && cd "$WORK"
git clone https://github.com/AntelopeIO/berkeley-softfloat-3.git
git -C berkeley-softfloat-3 checkout 19cbea6c254cdbb5d539584e5696675de997721d
make -C berkeley-softfloat-3/build/Linux-x86_64-GCC SPECIALIZE_TYPE=8086-SSE -j"$(nproc)"

git clone https://github.com/ucb-bar/berkeley-testfloat-3.git
git -C berkeley-testfloat-3 checkout a9c849f1b0eb0264b626d9686ffae167d996e3be
make -C berkeley-testfloat-3/build/Linux-x86_64-GCC \
  TESTFLOAT_OPTS="-DFLOAT16 -DFLOAT64 -DEXTFLOAT80 -DFLOAT128 -DFLOAT_ROUND_ODD -DLONG_DOUBLE_IS_EXTFLOAT80" \
  testfloat_gen -j"$(nproc)"

cd /path/to/antelope-rust
SOFTFLOAT_C_DIR="$WORK/berkeley-softfloat-3" \
TESTFLOAT_GEN_BIN="$WORK/berkeley-testfloat-3/build/Linux-x86_64-GCC/testfloat_gen" \
  cargo run --release --manifest-path tools/softfloat-c-oracle/Cargo.toml
```
