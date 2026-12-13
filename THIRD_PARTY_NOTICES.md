# Third-party notices

emp-tool contains or distributes the following third-party material.

- **BLAKE3 1.8.5** — dual-licensed CC0-1.0 or Apache-2.0, including the
  Apache-2.0 LLVM exception variant. The complete license texts and vendoring
  metadata are in `third_party/blake3/` and are installed when BLAKE3 is built.
- **sse2neon** — MIT License. The complete copyright and permission notice is
  retained at the top of the installed `emp-tool/third_party/sse2neon.h`.
- **progschj ThreadPool** — zlib-style license. The complete notice is retained
  at the top of the installed `emp-tool/third_party/ThreadPool.h`; emp-tool's
  deterministic test-lane integration, the exception-free enqueue error path
  (`emp::expecting` instead of `throw`) and the move into `namespace emp` are
  marked as alterations in that file.
- **Berkeley SoftFloat 3e** — BSD 3-Clause. Earlier generated circuit assets
  were derived from it; the complete notice is kept beside the `.empbc` assets
  in `emp-tool/ir/files/README.md`.
- **AES S-box and MixColumns circuits** — straight-line programs
  `aes-sbox-a28-ad4-g131-gd31-xx103-43` (contributed by Milad Nasr) and
  `aes-mixcols-xor88-depth5` (Xiang et al., CRYPTO 2020) from the NIST Circuit
  Complexity repository (github.com/usnistgov/Circuits), as composed in
  verifyhash/aes-full-boolean-circuits (MIT License,
  doi:10.5281/zenodo.25099403), used in `emp-tool/circuits/crypto/aes128.h` and
  the `aes128.empbc` asset. The attribution is kept in `aes128.h`.

This file is informational; the license texts named above govern their
respective components.
