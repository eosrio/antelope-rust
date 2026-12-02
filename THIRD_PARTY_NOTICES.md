# Third-Party Notices & Attributions

`antelope-rust` is licensed under the MIT License (see `LICENSE`). Certain crates implement algorithms translated from or derived from permissively licensed third-party specifications and reference implementations. Their required copyright and license notices are preserved verbatim below.

---

## 1. Berkeley SoftFloat Release 3e (BSD-3-Clause)

Used as the algorithmic specification and reference translation source for IEEE-754 binary32 (`f32`), binary64 (`f64`), and binary128 (`f128`) arithmetic, rounding, `8086-SSE` NaN propagation, and reciprocal-estimate division/square-root routines in `crates/foundations/antelope-softfloat` (`f32_ops.rs`, `f64_ops.rs`, `f128_ops.rs`).

Upstream repository tracked by `AntelopeIO/spring`: `https://github.com/AntelopeIO/berkeley-softfloat-3` (Berkeley SoftFloat Release 3e by John R. Hauser, 2018-01-20).

```text
License for Berkeley SoftFloat Release 3e

John R. Hauser
2018 January 20

The following applies to the whole of SoftFloat Release 3e as well as to
each source file individually.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions, and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors
    may be used to endorse or promote products derived from this software
    without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

---

## 2. LLVM Project `compiler-rt` Builtins (MIT / University of Illinois NCSA; Apache-2.0 WITH LLVM-exception)

Used as the reference algorithm for the 128-bit integer/floating-point conversion routines (`__fixsfti`, `__fixdfti`, `__fixtfti`, `__fixunssfti`, `__fixunsdfti`, `__fixunstfti`, `__floattidf`, `__floatuntidf`) in `crates/foundations/antelope-softfloat/src/f128_ops.rs`, matching the `compiler-rt` builtins vendored in `AntelopeIO/spring/libraries/builtins/`.

Spring's vendored `libraries/builtins/*.c` files carry the pre-2019 dual MIT / University of Illinois/NCSA Open Source License header, and upstream LLVM `compiler-rt` is additionally licensed under the Apache License v2.0 with LLVM Exceptions (`Apache-2.0 WITH LLVM-exception`).

```text
University of Illinois/NCSA
Open Source License

Copyright (c) 2009-2018 by the contributors listed in CREDITS.TXT

All rights reserved.

Developed by:

    LLVM Team

    University of Illinois at Urbana-Champaign

    http://llvm.org

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal with
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

    * Redistributions of source code must retain the above copyright notice,
      this list of conditions and the following disclaimers.

    * Redistributions in binary form must reproduce the above copyright notice,
      this list of conditions and the following disclaimers in the
      documentation and/or other materials provided with the distribution.

    * Neither the names of the LLVM Team, University of Illinois at
      Urbana-Champaign, nor the names of its contributors may be used to
      endorse or promote products derived from this software without specific
      prior written permission.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL THE
CONTRIBUTORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS WITH THE
SOFTWARE.
```

Upstream LLVM Project (`https://llvm.org/LICENSE.txt`): `Apache-2.0 WITH LLVM-exception`.

---

## 3. AntelopeIO Spring (MIT)

Protocol definitions, wire formats, Savanna finality rules, host-intrinsic semantics, and SoftFloat unquieted-sNaN wrappers are referenced strictly against MIT-licensed `AntelopeIO/spring` `main` at commit `e6a99f68b67abc4d89fe716755b2e1394a4991f7` (relicensed to MIT on 2025-11-12; copyright Vaulta Foundation, EOS Network Foundation, and Block.one).

No code from `AntelopeIO/eos-vm` (`EOS VM License v1.0`) or `wire-network/wire-sysio` (`FSL-1.1-Apache-2.0`) is ported, translated, or linked in this repository.
