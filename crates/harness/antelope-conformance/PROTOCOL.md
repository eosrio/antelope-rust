# Antelope Conformance Runner IPC Protocol (`ANCR` v1)

**Crate:** `antelope-conformance`  
**Transport:** Bidirectional binary pipes (`stdin` = host → worker, `stdout` = worker → host; `stderr` = worker diagnostics only)  
**License boundary:** Strict OS-process isolation. The reference C++ worker (`antelope-compat-cpp`) lives in a **separate repository** and is NEVER linked into `antelope-rust`.

---

## 1. Stream & Framing Rules

1. **Binary `stdout` discipline (CRITICAL):**
   - Workers MUST NEVER write log messages, banner text, or `fc::logger` output to `stdout`. All logging MUST go to `stderr` (or be disabled).
   - On Windows, workers MUST open `stdin` and `stdout` in binary mode (`_setmode(_fileno(stdin), _O_BINARY)` / `_setmode(_fileno(stdout), _O_BINARY)`).
   - Workers MUST flush `stdout` after every response frame.
2. **12-Byte Fixed Frame Header + Payload:**

| Offset | Size | Type | Value / Meaning |
|---|---|---|---|
| `0` | 4 | ASCII bytes | Magic: `0x41 0x4E 0x43 0x52` (`"ANCR"`) |
| `4` | 2 | `u16` LE | Protocol version: `1` (`0x01 0x00`) |
| `6` | 1 | `u8` | Codec tag: `1` = Canonical UTF-8 JSON envelope (`2` reserved for Protobuf/binary) |
| `7` | 1 | `u8` | Flags: `0` (reserved; must be `0` in v1) |
| `8` | 4 | `u32` LE | Payload byte length `N` (`1 <= N <= max_frame_bytes`, default `64 MiB`) |
| `12` | `N` | bytes | Payload bytes encoded per codec tag |

3. **Clean EOF:** Closing `stdin` at a frame boundary signals clean termination (exit `0`).

---

## 2. Envelope Messages (`codec = 1`, UTF-8 JSON)

All envelopes are tagged objects (`"type"` field in `snake_case`). Binary inputs and outputs are carried as **lowercase hexadecimal strings** (`input_hex`, `output_hex`) so raw Antelope `fc::raw` bytes, IEEE-754 bit patterns, and WASM modules never lose precision or fail UTF-8 encoding.

### 2.1 Startup Handshake (`hello` → `hello_ack`)

Host sends immediately after spawning the worker:
```json
{
  "type": "hello",
  "client_name": "antelope-conformance",
  "protocol_version": 1
}
```

Worker replies within `request_timeout_ms`:
```json
{
  "type": "hello_ack",
  "oracle_name": "spring-ipc-v1.3.0-dev",
  "oracle_version": "e6a99f68b",
  "protocol_version": 1,
  "supported_harnesses": [
    "CodecV1",
    "SoftFloatV1",
    "WasmValidateV1",
    "HostFnV1",
    "TrxV1",
    "BlockFinalityV1"
  ]
}
```

### 2.2 Fixture Execution (`execute` → `execute_result` | `error`)

Host sends:
```json
{
  "type": "execute",
  "request_id": 42,
  "harness": "SoftFloatV1",
  "fixture_id": "sf_f32_min_snan_payload",
  "input_hex": "060100807f0000803f",
  "expected_output_digest_hex": "a1b2...64hex..."
}
```
(`expected_output_digest_hex` is optional and may be omitted.)

Worker replies with matching `request_id`, `harness`, and `fixture_id`:
```json
{
  "type": "execute_result",
  "request_id": 42,
  "harness": "SoftFloatV1",
  "fixture_id": "sf_f32_min_snan_payload",
  "status": "Ok",
  "output_hex": "0100807f",
  "diagnostic": null
}
```

- `status` MUST be one of:
  - `"Ok"` — fixture executed and produced canonical `output_hex` bytes.
  - `"Rejected"` — fixture deterministically rejected by validation/consensus rules.
  - `"Trapped"` — execution trapped (e.g., OOB memory, call depth, unreachable, timeout trap).
- `diagnostic` is informational only and is **never** compared for consensus equality.

### 2.3 Protocol Error (`error`)

```json
{
  "type": "error",
  "request_id": 42,
  "code": "unsupported_harness",
  "message": "harness 'trx_v1' not implemented"
}
```
Valid `code` values: `"unsupported_harness"`, `"invalid_request"`, `"frame_too_large"`, `"internal"`.

### 2.4 Graceful Shutdown (`shutdown`)

```json
{ "type": "shutdown" }
```
Worker flushes pending writes and exits with status `0`. If a worker hangs beyond `request_timeout_ms`, the host terminates the child (`kill` + `wait`) and respawns a fresh worker on the next request.

---

## 3. Conformance Harness Payload Contracts

| Harness Enum | Wire Name | Input Payload (`input_hex`) | Canonical Output (`output_hex`) |
|---|---|---|---|
| `CodecV1` | `codec_v1` | `[u8 type_tag][fc::raw or JSON bytes]` | Canonical re-encoded `fc::raw` bytes + SHA-256 |
| `SoftFloatV1` | `softfloat_v1` | `[u8 opcode][LE raw IEEE-754 / integer operand bits]` (all 95 ops, see §3.1) | LE raw result bits (`4`, `8`, or `16` bytes), or `Trapped` for trapping truncations |
| `WasmValidateV1` | `wasm_validate_v1` | `[mode: u8 (0=Setcode, 1=Apply)][11 x u32 LE wasm_config][feature_mask: u32 LE][raw wasm bytes]` (49-byte fixed header + raw WASM module bytes, see §3.2) | `Ok` (empty) on accept; `Rejected` on reject |
| `HostFnV1` | `host_fn_v1` | `[u16 intrinsic_id][fc::raw mock context + args]` | `[i32 LE return_code][fc::raw mutated buffers/deltas]` |
| `TrxV1` | `trx_v1` | `[fc::raw pre-state slice + packed_transaction]` | Canonical `fc::raw` `transaction_receipt` + state delta digest |
| `BlockFinalityV1` | `block_finality_v1` | `[fc::raw finality_core + qc_t / signed_block]` | Canonical `fc::raw` updated `finality_data_t` / `finality_digest` |

### 3.1 `softfloat_v1` Opcode Table (All 95 Operations)

All 17 original Phase 0 tags (`0x01..=0x07`, `0x11..=0x17`, `0x21..=0x23`) remain unchanged. Every boolean comparison returns `[u32 LE]` (`0` or `1`, matching WebAssembly `i32`); every `f128_*tf2` / `f128_unordtf2` builtin returns `[i32 LE]`.

| Opcode(s) | Operation(s) | Input Layout (LE) | Output Layout (LE) |
|---|---|---|---|
| `0x01`–`0x04` | `f32_{add,sub,mul,div}` | `[op:u8][a:u32][b:u32]` (9 B) | `[res:u32]` (4 B) |
| `0x05` | `f32_sqrt` | `[op:u8][a:u32]` (5 B) | `[res:u32]` (4 B) |
| `0x06`–`0x07` | `f32_{min,max}` (Antelope unquieted sNaN) | `[op:u8][a:u32][b:u32]` (9 B) | `[res:u32]` (4 B) |
| `0x08`–`0x09` | `f32_{abs,neg}` | `[op:u8][a:u32]` (5 B) | `[res:u32]` (4 B) |
| `0x0A` | `f32_copysign` | `[op:u8][a:u32][b:u32]` (9 B) | `[res:u32]` (4 B) |
| `0x0B`–`0x0E` | `f32_{ceil,floor,trunc,nearest}` (Antelope unquieted sNaN) | `[op:u8][a:u32]` (5 B) | `[res:u32]` (4 B) |
| `0x0F`–`0x10`, `0x30`–`0x33` | `f32_{eq,ne,lt,le,gt,ge}` | `[op:u8][a:u32][b:u32]` (9 B) | `[0\|1:u32]` (4 B) |
| `0x11`–`0x14` | `f64_{add,sub,mul,div}` | `[op:u8][a:u64][b:u64]` (17 B) | `[res:u64]` (8 B) |
| `0x15` | `f64_sqrt` | `[op:u8][a:u64]` (9 B) | `[res:u64]` (8 B) |
| `0x16`–`0x17` | `f64_{min,max}` (Antelope unquieted sNaN) | `[op:u8][a:u64][b:u64]` (17 B) | `[res:u64]` (8 B) |
| `0x18`–`0x19` | `f64_{abs,neg}` | `[op:u8][a:u64]` (9 B) | `[res:u64]` (8 B) |
| `0x1A` | `f64_copysign` | `[op:u8][a:u64][b:u64]` (17 B) | `[res:u64]` (8 B) |
| `0x1B`–`0x1E` | `f64_{ceil,floor,trunc,nearest}` (Antelope unquieted sNaN) | `[op:u8][a:u64]` (9 B) | `[res:u64]` (8 B) |
| `0x1F`–`0x20`, `0x34`–`0x37` | `f64_{eq,ne,lt,le,gt,ge}` | `[op:u8][a:u64][b:u64]` (17 B) | `[0\|1:u32]` (4 B) |
| `0x40` | `f32_promote` (`f32 -> f64`) | `[op:u8][a:u32]` (5 B) | `[res:u64]` (8 B) |
| `0x41` | `f64_demote` (`f64 -> f32`) | `[op:u8][a:u64]` (9 B) | `[res:u32]` (4 B) |
| `0x42`, `0x44` | `f32_trunc_i32{s,u}` (may trap) | `[op:u8][a:u32]` (5 B) | `[res:i32\|u32]` (4 B) or `Trapped` |
| `0x43`, `0x45` | `f64_trunc_i32{s,u}` (may trap) | `[op:u8][a:u64]` (9 B) | `[res:i32\|u32]` (4 B) or `Trapped` |
| `0x46`, `0x48` | `f32_trunc_i64{s,u}` (may trap) | `[op:u8][a:u32]` (5 B) | `[res:i64\|u64]` (8 B) or `Trapped` |
| `0x47`, `0x49` | `f64_trunc_i64{s,u}` (may trap) | `[op:u8][a:u64]` (9 B) | `[res:i64\|u64]` (8 B) or `Trapped` |
| `0x4A`, `0x4C` | `{i32,ui32}_to_f32` | `[op:u8][a:i32\|u32]` (5 B) | `[res:u32]` (4 B) |
| `0x4B`, `0x4D` | `{i64,ui64}_to_f32` | `[op:u8][a:i64\|u64]` (9 B) | `[res:u32]` (4 B) |
| `0x4E`, `0x50` | `{i32,ui32}_to_f64` | `[op:u8][a:i32\|u32]` (5 B) | `[res:u64]` (8 B) |
| `0x4F`, `0x51` | `{i64,ui64}_to_f64` | `[op:u8][a:i64\|u64]` (9 B) | `[res:u64]` (8 B) |
| `0x21`–`0x24` | `f128_{add,sub,mul,div}` (`__{add,sub,mul,div}tf3`) | `[op:u8][a:f128][b:f128]` (33 B) | `[lo:u64][hi:u64]` (16 B) |
| `0x25` | `f128_neg` (`__negtf2`) | `[op:u8][a:f128]` (17 B) | `[lo:u64][hi:u64]` (16 B) |
| `0x26`–`0x29` | `f128_{eq,ne,lt,le}` | `[op:u8][a:f128][b:f128]` (33 B) | `[0\|1:u32]` (4 B) |
| `0x2A`–`0x2F`, `0x60`–`0x61` | `f128_{eq,ne,ge,gt,le,lt,cmp,unord}tf2` | `[op:u8][a:f128][b:f128]` (33 B) | `[res:i32]` (4 B) |
| `0x62` | `f32_to_f128` (`__extendsftf2`) | `[op:u8][a:u32]` (5 B) | `[lo:u64][hi:u64]` (16 B) |
| `0x63` | `f64_to_f128` (`__extenddftf2`) | `[op:u8][a:u64]` (9 B) | `[lo:u64][hi:u64]` (16 B) |
| `0x64` | `f128_to_f32` (`__trunctfsf2`) | `[op:u8][a:f128]` (17 B) | `[res:u32]` (4 B) |
| `0x65` | `f128_to_f64` (`__trunctfdf2`) | `[op:u8][a:f128]` (17 B) | `[res:u64]` (8 B) |
| `0x66`–`0x67` | `{i32,ui32}_to_f128` (`__float{,un}sitf`) | `[op:u8][a:i32\|u32]` (5 B) | `[lo:u64][hi:u64]` (16 B) |
| `0x68`–`0x69` | `{i64,ui64}_to_f128` (`__float{,un}ditf`) | `[op:u8][a:i64\|u64]` (9 B) | `[lo:u64][hi:u64]` (16 B) |
| `0x6A`–`0x6B` | `f128_to_{i32,ui32}` (`__fix{,uns}tfsi`) | `[op:u8][a:f128]` (17 B) | `[res:i32\|u32]` (4 B) |
| `0x6C`–`0x6D` | `f128_to_{i64,ui64}` (`__fix{,uns}tfdi`) | `[op:u8][a:f128]` (17 B) | `[res:i64\|u64]` (8 B) |
| `0x6E`–`0x6F` | `f128_to_{i128,ui128}` (`__fix{,uns}tfti`) | `[op:u8][a:f128]` (17 B) | `[res:i128\|u128]` (16 B) |
| `0x70`–`0x71` | `f32_to_{i128,ui128}` (`__fix{,uns}sfti`) | `[op:u8][a:u32]` (5 B) | `[res:i128\|u128]` (16 B) |
| `0x72`–`0x73` | `f64_to_{i128,ui128}` (`__fix{,uns}dfti`) | `[op:u8][a:u64]` (9 B) | `[res:i128\|u128]` (16 B) |
| `0x74`–`0x75` | `{i128,ui128}_to_f64` (`__float{,un}tidf`) | `[op:u8][a:i128\|u128]` (17 B) | `[res:u64]` (8 B) |

Malformed operand lengths or unknown opcodes MUST return `status = "Rejected"` with empty `output_hex`.

### 3.2 `wasm_validate_v1` Binary Wire Payload

Every `WasmValidateV1` `input_hex` decodes to a **49-byte fixed header** immediately followed by raw WebAssembly module bytes (no `varuint32` length prefix):

| Offset | Size | Type | Field |
|---|---|---|---|
| `0` | 1 | `u8` | `mode`: `0` = `Setcode` (strict deployment check), `1` = `Apply` (legacy replay check) |
| `1` | 44 | `11 × u32 LE` | `wasm_config` fields in exact Spring order: `max_mutable_global_bytes`, `max_table_elements`, `max_section_elements`, `max_linear_memory_init`, `max_func_local_bytes`, `max_nested_structures`, `max_symbol_bytes`, `max_module_bytes`, `max_code_bytes`, `max_pages`, `max_call_depth` |
| `45` | 4 | `u32 LE` | `feature_mask` (`FEAT_*` bitmask controlling active host-intrinsic whitelist) |
| `49` | `M` | bytes | Raw WebAssembly module binary (`M >= 0`) |

Workers reply `status = "Ok"` with empty `output_hex` when validation accepts the module, or `status = "Rejected"` with empty `output_hex` (optional `diagnostic`) when rejected.

---

## 4. Minimal C++ Worker Skeleton (`antelope-compat-cpp`, <100 LOC Core Loop)

The standalone `antelope-compat-cpp` repository links against Spring (`e6a99f68b`, MIT) and `fc::json` (already included in Spring — **no `protoc` required**):

```cpp
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <fc/io/json.hpp>
#include <fc/crypto/hex.hpp>

static constexpr uint8_t kMagic[4] = {'A', 'N', 'C', 'R'};
static constexpr uint16_t kVersion = 1;
static constexpr uint32_t kMaxFrame = 64u * 1024u * 1024u;

static bool read_exact(uint8_t* dst, size_t n) {
   return static_cast<bool>(std::cin.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n)));
}

static bool write_frame(const fc::variant& msg) {
   const std::string payload = fc::json::to_string(msg, fc::time_point::maximum());
   if (payload.empty() || payload.size() > kMaxFrame) return false;
   uint8_t hdr[12] = {'A','N','C','R', 1,0, 1, 0, 0,0,0,0};
   uint32_t len = static_cast<uint32_t>(payload.size());
   std::memcpy(hdr + 8, &len, 4); // little-endian host
   std::cout.write(reinterpret_cast<const char*>(hdr), 12);
   std::cout.write(payload.data(), static_cast<std::streamsize>(payload.size()));
   std::cout.flush();
   return static_cast<bool>(std::cout);
}

int main() {
   std::ios::sync_with_stdio(false);
   // Redirect all fc/nodeos loggers to std::cerr before entering loop.
   uint8_t hdr[12];
   while (read_exact(hdr, 12)) {
      if (std::memcmp(hdr, kMagic, 4) != 0 || hdr[6] != 1 || hdr[7] != 0) return 1;
      uint16_t ver = static_cast<uint16_t>(hdr[4] | (hdr[5] << 8));
      uint32_t len = 0; std::memcpy(&len, hdr + 8, 4);
      if (ver != kVersion || len == 0 || len > kMaxFrame) return 1;

      std::string body(len, '\0');
      if (!read_exact(reinterpret_cast<uint8_t*>(body.data()), len)) return 1;
      fc::variant_object req = fc::json::from_string(body).get_object();
      const std::string type = req["type"].as_string();

      if (type == "hello") {
         write_frame(fc::mutable_variant_object()
            ("type", "hello_ack")
            ("oracle_name", "spring-ipc-v1.3.0-dev")
            ("oracle_version", "e6a99f68b")
            ("protocol_version", 1)
            ("supported_harnesses", fc::variants{"SoftFloatV1", "WasmValidateV1"}));
      } else if (type == "execute") {
         // Decode input_hex -> dispatch to Spring harness -> emit execute_result.
      } else if (type == "shutdown") {
         return 0;
      }
   }
   return 0;
}
```
