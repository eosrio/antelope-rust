//! Explicit Rust reproduction of `eos-vm` / `eos-vm-oc` guard-page pointer
//! validation rules (`common.hpp:68-109`, `memory.cpp:4-25`, `allocator.hpp:486`).
//!
//! Because `eos-vm` maps a single `PROT_READ` guard page immediately *before*
//! linear memory offset 0 and `PROT_NONE` pages after `mem_len`, several subtle
//! zero-length and `memcpy`/`memset` boundary checks are consensus-visible.
//! [`GuardPageSemantics`] reproduces those exact rules in pure bounds arithmetic
//! without requiring OS guard pages on host calls.

use core::ops::Range;

use antelope_wasm_engine::TrapKind;
use thiserror::Error;

/// Metadata describing a contract instance's active linear memory.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct LinearMemoryView {
    /// `true` if the contract declared a memory section (even if currently 0 pages);
    /// `false` if the module has no memory section at all (in which case even `(0, 0)` traps).
    pub has_memory_section: bool,
    /// Current accessible byte length (`current_pages * 65536`).
    pub byte_len: u32,
}

impl LinearMemoryView {
    /// Constructs a memory view for a contract with a declared memory section of `pages` pages.
    pub const fn with_pages(pages: u32) -> Self {
        Self {
            has_memory_section: true,
            byte_len: pages.saturating_mul(65_536),
        }
    }

    /// Constructs a memory view for a contract with a declared memory section of exact `byte_len`.
    pub const fn with_bytes(byte_len: u32) -> Self {
        Self {
            has_memory_section: true,
            byte_len,
        }
    }

    /// Constructs a memory view for a contract declaring **no** memory section.
    pub const fn no_memory() -> Self {
        Self {
            has_memory_section: false,
            byte_len: 0,
        }
    }
}

/// Consensus pointer-validation errors raised by [`GuardPageSemantics`].
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum PointerError {
    /// Module has no declared linear memory section (even `(0, 0)` traps in `eos-vm-oc`).
    #[error("linear memory access attempted on module with no memory section")]
    NoMemorySection,
    /// A `legacy_ptr<T>` host argument received pointer `0` (`common.hpp:99-101`).
    #[error("references cannot be created for null pointers")]
    NullLegacyPointer,
    /// `count * elem_size` exceeded `u32::MAX` (`execution_interface.hpp:31-35`).
    #[error("pointer length overflow: count {count} * elem_size {elem_size} exceeds u32::MAX")]
    LengthOverflow { count: u32, elem_size: u32 },
    /// Pointer or `[ptr, ptr + byte_len)` fell outside `[0, mem_len]`.
    #[error("memory access out of bounds: ptr={ptr}, byte_len={byte_len}, mem_len={mem_len}")]
    OutOfBounds {
        ptr: u32,
        byte_len: u64,
        mem_len: u32,
    },
    /// `memcpy` destination and source ranges overlap (`memory.cpp:6-7`).
    #[error("memcpy can only accept non-aliasing pointers (dst={dst}, src={src}, len={len})")]
    AliasingBuffers { dst: u32, src: u32, len: u32 },
    /// Null-terminated string scan reached end of linear memory without finding `0u8`.
    #[error("unterminated C-string starting at offset {ptr} (mem_len={mem_len})")]
    UnterminatedCString { ptr: u32, mem_len: u32 },
}

impl From<PointerError> for TrapKind {
    fn from(err: PointerError) -> Self {
        match err {
            PointerError::OutOfBounds { ptr, byte_len, .. } => TrapKind::MemoryOutOfBounds {
                offset: u64::from(ptr),
                len: byte_len,
            },
            PointerError::NoMemorySection => TrapKind::MemoryOutOfBounds { offset: 0, len: 0 },
            other => TrapKind::HostAbort {
                message: other.to_string(),
            },
        }
    }
}

/// Pure-arithmetic helper reproducing `eos-vm` guard-page pointer validation rules.
#[derive(Copy, Clone, Debug, Default)]
pub struct GuardPageSemantics;

impl GuardPageSemantics {
    /// Validates a typed span `(ptr, count)` of `elem_size`-byte elements, reproducing
    /// `eos-vm`'s `validate_pointer<T>(ptr, count)` (`allocator.hpp:486`, `execution_interface.hpp:31-35`):
    ///
    /// - Rejects any access when `!mem.has_memory_section` (even `ptr = 0, count = 0`).
    /// - Rejects `elem_size == 0` or `count > u32::MAX / elem_size`.
    /// - When `byte_len == 0`: succeeds iff `ptr <= mem.byte_len` (mirroring the `-1`
    ///   `PROT_READ` pre-memory guard page, so `ptr == mem.byte_len` succeeds while
    ///   `ptr == mem.byte_len + 1` traps!).
    /// - When `byte_len > 0`: succeeds iff `u64::from(ptr) + byte_len <= u64::from(mem.byte_len)`.
    pub fn validate_span(
        mem: LinearMemoryView,
        ptr: u32,
        count: u32,
        elem_size: u32,
    ) -> Result<Range<usize>, PointerError> {
        if !mem.has_memory_section {
            return Err(PointerError::NoMemorySection);
        }
        if elem_size == 0 || count > u32::MAX / elem_size {
            return Err(PointerError::LengthOverflow { count, elem_size });
        }

        let byte_len = u64::from(count) * u64::from(elem_size);
        let mem_len = u64::from(mem.byte_len);

        if byte_len == 0 {
            if u64::from(ptr) > mem_len {
                return Err(PointerError::OutOfBounds {
                    ptr,
                    byte_len: 0,
                    mem_len: mem.byte_len,
                });
            }
            let start = ptr as usize;
            return Ok(start..start);
        }

        let end = u64::from(ptr) + byte_len;
        if end > mem_len {
            return Err(PointerError::OutOfBounds {
                ptr,
                byte_len,
                mem_len: mem.byte_len,
            });
        }

        Ok((ptr as usize)..(end as usize))
    }

    /// Validates a `legacy_ptr<T>` single-element pointer (`common.hpp:99-103`):
    /// explicitly rejects `ptr == 0` before checking bounds for `1 * elem_size` bytes.
    pub fn validate_legacy_ptr(
        mem: LinearMemoryView,
        ptr: u32,
        elem_size: u32,
    ) -> Result<Range<usize>, PointerError> {
        if ptr == 0 {
            return Err(PointerError::NullLegacyPointer);
        }
        Self::validate_span(mem, ptr, 1, elem_size)
    }

    /// Validates `env.memcpy(dst, src, len)` (`common.hpp:68-73`, `memory.cpp:4-9`):
    /// validates `dst` and `src` for `len` bytes, performs the consensus **extra 1-byte
    /// destination check** even when `len == 0`, and rejects overlapping buffers.
    pub fn validate_memcpy(
        mem: LinearMemoryView,
        dst: u32,
        src: u32,
        len: u32,
    ) -> Result<(Range<usize>, Range<usize>), PointerError> {
        let dst_range = Self::validate_span(mem, dst, len, 1)?;
        let src_range = Self::validate_span(mem, src, len, 1)?;
        // Consensus quirk: memcpy_params validates dst for 1 byte even when len == 0.
        let _ = Self::validate_span(mem, dst, 1, 1)?;
        if dst.abs_diff(src) < len {
            return Err(PointerError::AliasingBuffers { dst, src, len });
        }
        Ok((dst_range, src_range))
    }

    /// Validates `env.memmove(dst, src, len)` (`common.hpp:68-73`, `memory.cpp:11-14`):
    /// shares `memcpy_params` (including the extra 1-byte destination check) but allows overlap.
    pub fn validate_memmove(
        mem: LinearMemoryView,
        dst: u32,
        src: u32,
        len: u32,
    ) -> Result<(Range<usize>, Range<usize>), PointerError> {
        let dst_range = Self::validate_span(mem, dst, len, 1)?;
        let src_range = Self::validate_span(mem, src, len, 1)?;
        let _ = Self::validate_span(mem, dst, 1, 1)?;
        Ok((dst_range, src_range))
    }

    /// Validates `env.memset(dst, val, len)` (`common.hpp:81-85`):
    /// validates `dst` for `len` bytes PLUS the consensus extra 1-byte destination check.
    pub fn validate_memset(
        mem: LinearMemoryView,
        dst: u32,
        len: u32,
    ) -> Result<Range<usize>, PointerError> {
        let dst_range = Self::validate_span(mem, dst, len, 1)?;
        let _ = Self::validate_span(mem, dst, 1, 1)?;
        Ok(dst_range)
    }

    /// Validates `env.memcmp(lhs, rhs, len)` (`common.hpp:75-79`):
    /// does **NOT** perform the extra 1-byte check, so `memcmp(mem_len, mem_len, 0)` succeeds.
    pub fn validate_memcmp(
        mem: LinearMemoryView,
        lhs: u32,
        rhs: u32,
        len: u32,
    ) -> Result<(Range<usize>, Range<usize>), PointerError> {
        let lhs_range = Self::validate_span(mem, lhs, len, 1)?;
        let rhs_range = Self::validate_span(mem, rhs, len, 1)?;
        Ok((lhs_range, rhs_range))
    }

    /// Validates a null-terminated C string in `mem` starting at `ptr` (`execution_interface.hpp:44-47`).
    ///
    /// Returns the byte slice up to (excluding) the terminating `0u8`, or traps if `ptr`
    /// is out of bounds or no `0u8` appears before the end of linear memory.
    pub fn validate_cstr(
        mem: &[u8],
        has_memory_section: bool,
        ptr: u32,
    ) -> Result<&[u8], PointerError> {
        if !has_memory_section {
            return Err(PointerError::NoMemorySection);
        }
        let start = ptr as usize;
        let mem_len = u32::try_from(mem.len()).unwrap_or(u32::MAX);
        if start >= mem.len() {
            return Err(PointerError::UnterminatedCString { ptr, mem_len });
        }
        let tail = &mem[start..];
        let Some(nul_pos) = tail.iter().position(|&b| b == 0) else {
            return Err(PointerError::UnterminatedCString { ptr, mem_len });
        };
        Ok(&tail[..nul_pos])
    }

    /// Returns `true` if two memory ranges alias (`preconditions.hpp:70-93`).
    ///
    /// Per `core_precondition`, zero-length ranges never alias with any range.
    pub const fn ranges_alias(a: &Range<usize>, b: &Range<usize>) -> bool {
        if a.start == a.end || b.start == b.end {
            return false;
        }
        a.start < b.end && b.start < a.end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_len_at_end_ok_and_plus_one_byte_traps() {
        let mem = LinearMemoryView::with_pages(1); // 65,536 bytes

        // (0, 0) on 0-page declared memory succeeds (PROT_READ -1 guard page)
        let zero_page = LinearMemoryView::with_pages(0);
        assert_eq!(
            GuardPageSemantics::validate_span(zero_page, 0, 0, 1),
            Ok(0..0)
        );
        assert!(matches!(
            GuardPageSemantics::validate_span(zero_page, 1, 0, 1),
            Err(PointerError::OutOfBounds { ptr: 1, .. })
        ));

        // Zero-length at exact end of memory succeeds; +1 byte traps!
        assert_eq!(
            GuardPageSemantics::validate_span(mem, 65_536, 0, 1),
            Ok(65_536..65_536)
        );
        assert!(matches!(
            GuardPageSemantics::validate_span(mem, 65_537, 0, 1),
            Err(PointerError::OutOfBounds { ptr: 65_537, .. })
        ));

        // 1 byte at end - 1 succeeds; 1 byte at exact end traps
        assert_eq!(
            GuardPageSemantics::validate_span(mem, 65_535, 1, 1),
            Ok(65_535..65_536)
        );
        assert!(matches!(
            GuardPageSemantics::validate_span(mem, 65_536, 1, 1),
            Err(PointerError::OutOfBounds {
                ptr: 65_536,
                byte_len: 1,
                ..
            })
        ));
    }

    #[test]
    fn no_memory_section_traps_even_zero_zero() {
        let no_mem = LinearMemoryView::no_memory();
        assert_eq!(
            GuardPageSemantics::validate_span(no_mem, 0, 0, 1),
            Err(PointerError::NoMemorySection)
        );
    }

    #[test]
    fn memcpy_and_memset_check_one_dest_byte_on_len_zero_but_memcmp_does_not() {
        let mem = LinearMemoryView::with_pages(1); // 65,536 bytes

        // memcpy(mem_len, 0, 0) MUST trap (wasm_config_tests.cpp:888-889)
        assert!(matches!(
            GuardPageSemantics::validate_memcpy(mem, 65_536, 0, 0),
            Err(PointerError::OutOfBounds {
                ptr: 65_536,
                byte_len: 1,
                ..
            })
        ));

        // memset(mem_len, 0) MUST trap
        assert!(matches!(
            GuardPageSemantics::validate_memset(mem, 65_536, 0),
            Err(PointerError::OutOfBounds {
                ptr: 65_536,
                byte_len: 1,
                ..
            })
        ));

        // memcmp(mem_len, mem_len, 0) SUCCEEDS (no extra 1-byte check)
        assert_eq!(
            GuardPageSemantics::validate_memcmp(mem, 65_536, 65_536, 0),
            Ok((65_536..65_536, 65_536..65_536))
        );

        // memcpy rejects overlapping buffers; adjacent is OK; memmove allows overlap
        assert_eq!(
            GuardPageSemantics::validate_memcpy(mem, 0, 4, 4),
            Ok((0..4, 4..8))
        );
        assert_eq!(
            GuardPageSemantics::validate_memcpy(mem, 0, 3, 4),
            Err(PointerError::AliasingBuffers {
                dst: 0,
                src: 3,
                len: 4
            })
        );
        assert_eq!(
            GuardPageSemantics::validate_memmove(mem, 0, 3, 4),
            Ok((0..4, 3..7))
        );
    }

    #[test]
    fn legacy_ptr_rejects_null_and_checks_element_bounds() {
        let mem = LinearMemoryView::with_pages(1);
        assert_eq!(
            GuardPageSemantics::validate_legacy_ptr(mem, 0, 8),
            Err(PointerError::NullLegacyPointer)
        );
        assert_eq!(
            GuardPageSemantics::validate_legacy_ptr(mem, 16, 8),
            Ok(16..24)
        );
        assert!(matches!(
            GuardPageSemantics::validate_legacy_ptr(mem, 65_532, 8),
            Err(PointerError::OutOfBounds { .. })
        ));
    }

    #[test]
    fn cstr_and_aliasing_helpers() {
        let buf = b"hello\0world";
        assert_eq!(
            GuardPageSemantics::validate_cstr(buf, true, 0),
            Ok(&b"hello"[..])
        );
        assert!(matches!(
            GuardPageSemantics::validate_cstr(buf, true, 6),
            Err(PointerError::UnterminatedCString { ptr: 6, .. })
        ));
        assert_eq!(
            GuardPageSemantics::validate_cstr(buf, false, 0),
            Err(PointerError::NoMemorySection)
        );

        assert!(!GuardPageSemantics::ranges_alias(&(4..4), &(0..8)));
        assert!(!GuardPageSemantics::ranges_alias(&(0..4), &(4..8)));
        assert!(GuardPageSemantics::ranges_alias(&(0..5), &(4..8)));
    }
}
