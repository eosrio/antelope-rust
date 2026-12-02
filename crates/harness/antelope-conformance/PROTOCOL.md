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
| `SoftFloatV1` | `softfloat_v1` | `[u8 opcode][LE raw IEEE-754 operand bits]` (see §3.1) | LE raw IEEE-754 result bits (`4`, `8`, or `16` bytes) |
| `WasmValidateV1` | `wasm_validate_v1` | `[fc::raw wasm_config][varuint32 wasm_len][wasm bytes]` | `Ok` (empty) on accept; `Rejected` on reject |
| `HostFnV1` | `host_fn_v1` | `[u16 intrinsic_id][fc::raw mock context + args]` | `[i32 LE return_code][fc::raw mutated buffers/deltas]` |
| `TrxV1` | `trx_v1` | `[fc::raw pre-state slice + packed_transaction]` | Canonical `fc::raw` `transaction_receipt` + state delta digest |
| `BlockFinalityV1` | `block_finality_v1` | `[fc::raw finality_core + qc_t / signed_block]` | Canonical `fc::raw` updated `finality_data_t` / `finality_digest` |

### 3.1 `softfloat_v1` Opcode Table (Frozen in Phase 0)

| Opcode | Operation | Input Layout (LE) | Output Layout (LE) |
|---|---|---|---|
| `0x01`–`0x04` | `f32_{add,sub,mul,div}` | `[op:u8][a:u32][b:u32]` (9 B) | `[res:u32]` (4 B) |
| `0x05` | `f32_sqrt` | `[op:u8][a:u32]` (5 B) | `[res:u32]` (4 B) |
| `0x06`–`0x07` | `f32_{min,max}` (Antelope sNaN rules) | `[op:u8][a:u32][b:u32]` (9 B) | `[res:u32]` (4 B) |
| `0x11`–`0x14` | `f64_{add,sub,mul,div}` | `[op:u8][a:u64][b:u64]` (17 B) | `[res:u64]` (8 B) |
| `0x15` | `f64_sqrt` | `[op:u8][a:u64]` (9 B) | `[res:u64]` (8 B) |
| `0x16`–`0x17` | `f64_{min,max}` (Antelope sNaN rules) | `[op:u8][a:u64][b:u64]` (17 B) | `[res:u64]` (8 B) |
| `0x21`–`0x23` | `f128_{add,sub,mul}` | `[op:u8][a_lo:u64][a_hi:u64][b_lo:u64][b_hi:u64]` (33 B) | `[lo:u64][hi:u64]` (16 B) |

Malformed operand lengths or unknown opcodes MUST return `status = "Rejected"` with empty `output_hex`.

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
