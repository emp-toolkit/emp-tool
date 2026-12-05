# emp-tool

![build](https://github.com/emp-toolkit/emp-tool/workflows/build/badge.svg)
[![CodeQL](https://github.com/emp-toolkit/emp-tool/actions/workflows/codeql.yml/badge.svg)](https://github.com/emp-toolkit/emp-tool/actions/workflows/codeql.yml)

<img src="https://raw.githubusercontent.com/emp-toolkit/emp-readme/master/art/logo-full.jpg" width=300px/>

emp-tool is the foundation of the
[emp-toolkit](https://github.com/emp-toolkit) libraries for secure
computation. It provides what the protocol libraries share:

- **Cryptographic building blocks**: a 128-bit `block` type, AES, a
  pseudorandom generator, hashes, a random oracle, GF(2^128) arithmetic and
  elliptic curves.
- **IO channels** between the parties, over TCP or TLS, which count traffic
  and can hash the transcript.
- **Boolean circuits**: typed values (bits, integers, floating point) and a
  frontend that compiles a circuit function once and runs it on any backend.

A backend is a *context*, which says how each gate is evaluated: in
plaintext, recorded into a program, or under a protocol such as garbled
circuits. The same circuit code runs over all of them.

## Requirements

- CMake ≥ 3.25
- A C++20 compiler: GCC ≥ 10, Clang ≥ 12 or AppleClang 14+. CI runs the
  current GCC, Clang and AppleClang releases, not these minimums.
- OpenSSL ≥ 3.0
- pthreads
- Linux or macOS, on one of:
  - x86_64 with AES-NI + PCLMULQDQ + SSE4.2
  - arm64 with `armv8-a+crypto+crc`

  Other platforms fail at CMake configuration time.

## Build and install

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
cmake --install build           # respects CMAKE_INSTALL_PREFIX
```

A Release build uses `-O3 -funroll-loops`. By default it also tunes for the
build host's instruction set (ISA):

- **Native (default).** `-march=native` on x86_64, `-mcpu=native` on arm64.
  This enables the best SIMD tiers the host has, but the binary may SIGILL on
  an older CPU.
- **Portable.** `-DEMP_TOOL_NATIVE_ARCH=OFF` builds for the baseline: AES-NI +
  PCLMUL + SSE4.2 on x86_64, `armv8-a+crypto+crc` on arm64.
- **arm64.** Configuration stops if `-mcpu=native` does not enable the AES
  and PMULL instructions. Apple Silicon is the exception: there the build
  uses the `armv8-a+crypto+crc` baseline instead.

A default-constructed PRG takes its seed from the kernel through
`getentropy()` on every supported platform.

The CMake package version is the numeric `1.0.0`, because `project(VERSION)`
cannot carry a prerelease suffix; the git tag carries the alpha status. The
API may change from one alpha tag to the next and before the final `1.0.0`.

### CMake options

| Option | Default | Effect |
|---|---|---|
| `EMP_TOOL_NATIVE_ARCH` | `ON` | Tune for the build host's ISA. Set `OFF` for a portable baseline binary. |
| `EMP_TOOL_BUILD_TESTS` | `ON` when top-level | Build the test suite under `test/`. |
| `EMP_TOOL_BUILD_BENCHMARKS` | `OFF` | Build throughput benchmarks under `bench/`; not registered with `ctest`. |
| `EMP_TOOL_BUILD_TOOLS` | `ON` when top-level | Build command-line tools such as `empbc-tool`. |
| `EMP_TOOL_INSTALL` | `ON` when top-level | Generate install + export rules. |
| `EMP_WITH_BLAKE3` | `OFF` | Compile the vendored BLAKE3 backend so `HashT<HashOption::blake3>` is usable while the default `Hash` stays `sha256`. Auto-`ON` when `EMP_HASH_BACKEND` or `EMP_FS_HASH` is `blake3`. |
| `EMP_HASH_BACKEND` | `sha256` | Default `emp::Hash` backend (`sha256` or `blake3`); changes every hash use, transcript-wide. Inherited by consumers. |
| `EMP_FS_HASH` | `default` | Fiat–Shamir transcript hash only (`default` = follow `EMP_HASH_BACKEND`, `sha256`, `blake3`); commitments/RO keep `emp::Hash`. Inherited by consumers; both parties must build with the same value. |
| `EMP_DETERMINISTIC_MODE` | `OFF` | Deterministic, insecure randomness for wire-byte tests (see "Wire-byte equivalence" below). Inherited by consumers. |

## Consuming from another CMake project

After `cmake --install build`:

```cmake
find_package(emp-tool CONFIG REQUIRED)
target_link_libraries(my-app PRIVATE emp-tool::emp-tool)
```

Without installing, the build tree exports its own targets file:

```cmake
find_package(emp-tool CONFIG REQUIRED PATHS /path/to/emp-tool/build)
target_link_libraries(my-app PRIVATE emp-tool::emp-tool)
```

Or as a subdirectory:

```cmake
add_subdirectory(third_party/emp-tool)
target_link_libraries(my-app PRIVATE emp-tool::emp-tool)
```

A single header pulls in the whole library (runtime + ir + circuits):

```cpp
#include <emp-tool/emp-tool.h>
using namespace emp;
```

Code that needs only one layer includes that layer's umbrella:
`emp-tool/runtime/runtime.h`, `emp-tool/ir/ir.h` or
`emp-tool/circuits/circuits.h`. The circuit values live in
`emp-tool/circuits/typed.h` and the frontend in
`emp-tool/circuits/frontend/` (see "Circuit frontend" below).

A **session** owns the I/O boundary and the protocol state, and exposes a
**direct context** through `ctx()` (`Session` / `DirectSession` in
`ir/session/`). Circuit values are bound to a context (`UInt_T<ctx_t,N>`
etc.), and `input` / `reveal` accept any `WireValue`. A session therefore
names no value family, and a new value family needs no change to a session.
`ClearSession` is the plaintext session; protocol libraries provide their own
over a garbled context.

## Layout

The library has three layers, and each depends on the next:
**circuits → ir → runtime**. Each has an umbrella header
(`runtime/runtime.h`, `ir/ir.h`, `circuits/circuits.h`), and
`emp-tool/emp-tool.h` includes all three.

```
emp-tool/
├── runtime/      substrate
│   ├── core/        block, constants, utils, deterministic_mode
│   ├── crypto/      PRG, PRP, AES, Rijndael-256, Hash, RO, CCRH, MITCCRH, f2k, ec
│   ├── io/          IOChannel, NetIO, TLSIO, TraceIO
│   └── execution/   half-gate garbling leaf primitives
├── ir/           context-free Boolean IR + execution contracts
│   ├── program/validate/visit/passes/execute/schedule + .empbc assets/builtins/artifact
│   ├── wire_value.h   the generic WireValue concept
│   ├── context/       BooleanContext concept + Clear/Record/Count/Digest contexts
│   └── session/       Session / DirectSession / SessionIO contracts + ClearSession
├── circuits/     concrete value families + circuit libraries + frontend
│   ├── typed values (Bit_T/BitVec_T/UInt_T/Int_T/Float_T<Ctx>) + numeric kernels + sort
│   ├── crypto/        in-circuit AES-128 / SHA-256 / Keccak
│   └── frontend/      compile / run pure circuit functions on any context (emp::frontend)
└── third_party/  ThreadPool, sse2neon
```

The vendored BLAKE3 sources live in `third_party/blake3/` at the repository
root. They are compiled into `libemp-tool` when `EMP_WITH_BLAKE3` is on, set
directly or by selecting a blake3 backend.

Circuit values are the typed values in `circuits/typed.h`: `Bit_T<Ctx>`,
`UInt_T<Ctx,N>`, `Int_T<Ctx,N>`, `Float_T<Ctx,W>` and `BitVec_T<Ctx,N>`. Each
is a template over a `BooleanContext` `Ctx`, the type that evaluates gates.
There is no global backend: every value carries its context and issues its
gates on it, and each gate returns a value.

The numeric types make signedness explicit:

- `UInt_T<Ctx,N>` wraps mod 2^N, like `uint{N}_t`.
- `Int_T<Ctx,N>` is two's complement, like `int{N}_t` on hardware. Overflow
  wraps deterministically; C's signed-overflow undefined behavior does not
  apply.
- `Float_T<Ctx,W>` carries IEEE binary{16,32,64} values. `+ − × ÷`, `min`,
  `max`, `sqrt` and `recip` are correctly rounded; `fma` and `rsqrt` are
  unfused (two roundings each). See
  [docs/floating_point_circuits.md](docs/floating_point_circuits.md).
- Comparisons return `Bit_T<Ctx>`.
- The host clear types are `bool`, `uint64_t`, `int64_t` and the host float.

## Usage

### PRG

```cpp
PRG prg;                                         // secure random seed
block rand_block[3];
int rand_int;

prg.random_block(rand_block, 3);                 // 3 × 128 random bits
prg.random_data_unaligned(&rand_int, 4);         // arbitrary-aligned dest

prg.reseed(&rand_block[1]);                      // reset seed + counter
```

`random_data` takes a 16-byte-aligned destination and stops the process on
an unaligned one, in every build. Use `random_data_unaligned` for any other
destination (stack ints, small structs, etc.). Both write the same bytes
through the same kernel.

### PRP / CCRH

`PRP` is the bare AES wrapper. The hashes are built on it:

| Class | Models |
|---|---|
| `CCRH`    | circular correlation-robust hash |
| `MITCCRH` | multi-instance tweakable CCRH, as a stream of single-use tweaks |
| `MITCCRHBulk` | the same hash, repositionable, for runs that span key buckets |

```cpp
block key;
PRG().random_block(&key, 1);

PRP prp(key);
block buf[64];
prp.permute_block(buf, 64);                      // in-place AES of 64 blocks

CCRH ccrh(key);                                  // the key is required
block out[8];
ccrh.H<8>(out, buf);                             // compile-time batch
block one = ccrh.H(buf[0]);                      // single-block form
```

`CCRH` has three call shapes:

- `H(block)` hashes one block and returns it.
- `H<n>(out, in)` hashes a batch of compile-time size, which the compiler
  unrolls; best for small `n`.
- `Hn(out, in, n)` hashes a batch of run-time size; use it for large batches.

`CCRH` is the single correlation-robust hash. Its `sigma` preprocessing rules
out a class of misuse in which a plain CRH leaves `H(in)` and `H(in ⊕ Δ)`
correlated.

`CCRH` has no default key. A key that every instance shares makes the hash
one fixed permutation for all of them, so one evaluation can be tested
against every instance's secret inputs at once. Give each instance its own
key, for example one derived from its session id.

`MITCCRH` has a different shape: `setS` starts a stream of tweaks (gids), and
each call takes the next ones. See `crypto/mitccrh.h`.

### Rijndael-256

Rijndael with a 256-bit block and a 256-bit key (14 rounds), computed with
the AES round instructions. A 256-bit block is two consecutive `block`s.
Encryption and decryption each have their own key-schedule type.

```cpp
block key[2];                                    // 256-bit key
PRG().random_block(key, 2);
R256_KEY ek;
R256_set_encrypt_key(key, &ek);
R256_DEC_KEY dk;
R256_set_decrypt_key(key, &dk);

block buf[2 * 16];                               // 16 blocks of 256 bits
R256_ecb_encrypt_blks(buf, 16, &ek);             // in place, runtime count
R256_ecb_decrypt_blks(buf, 16, &dk);             // and back
R256_ecb_encrypt_blks<4>(buf, &ek);              // compile-time count
```

### Hash

```cpp
Hash hash;
char data[1024];
char dig[Hash::DIGEST_SIZE];                     // 32 bytes

hash.put(data, sizeof(data));
hash.digest(dig);                                // resets after digesting
```

`Hash` is an alias for `HashT<>`: SHA-256 by default, and the vendored BLAKE3
when built with `-DEMP_HASH_BACKEND=blake3`. `DIGEST_SIZE` is 32 bytes
either way.

### Random oracle

`RO` absorbs fields of different types into one transcript, framing each,
and squeezes a digest. The domain string and the session id separate one
protocol's transcript from another's. Both are mandatory: sharing them
across protocols defeats the separation.

```cpp
block sid;
PRG().random_block(&sid, 1);

RO ro("my-protocol:v1", sid);                    // domain + session id
ro.absorb((uint64_t)7).absorb(sid);              // typed, length-framed fields
block h = ro.squeeze_block();                    // or squeeze_digest / squeeze_point
```

### GF(2^128) multiplication

`block` is a typedef for `__m128i`, so the f2k kernels accept it directly.

```cpp
block a, b, c;
PRG prg;
prg.random_block(&a, 1);
prg.random_block(&b, 1);
gfmul(a, b, &c);                                 // c = a · b in GF(2^128)
```

### Elliptic curves

`ECGroup` wraps an OpenSSL `EC_GROUP` + `BN_CTX`. The curve is P-384
(`NID_secp384r1`) by default. The constructor also accepts P-256
(`NID_X9_62_prime256v1`) and rejects every other value. `Scalar` and `Point`
are the corresponding handles.

```cpp
ECGroup G;                                       // P-384 by default
Scalar a = G.rand_scalar();                      // uniform in [1, order)
Point P = G.mul_gen(a);                          // P = a · G_generator

// Hash to curve, RFC 9380 §6 SSWU_RO_ (the curve's suite). Each protocol must pick its
// own domain-separation tag (DST); there's no default — sharing a
// DST across protocols defeats the point.
const char dst[] = "my-protocol:v1";
Point T = G.hash_to_point("my message", 10, dst, sizeof(dst) - 1);
```

### Network IO

```cpp
auto io = (party == ALICE) ? NetIO::listen(12345)
                           : NetIO::connect("127.0.0.1", 12345);
io->send_data(buf, n);                           // buffered
io->flush();                                     // drain outbound
io->recv_data(buf, n);                           // blocks until n bytes arrive
```

Every channel counts bytes, rounds and flushes;
`io->get_statistics_string()` returns them. `TLSIO`
(`runtime/io/tls_io_channel.h`) is a drop-in `IOChannel` that speaks TLS 1.3
under the same flush and threading contract, configured through `TLSConfig`.
See [docs/io_channel.md](docs/io_channel.md) for the channel contract.

### Fiat–Shamir transcripts

Any `IOChannel` can hash everything it sends and receives, which gives both
parties a Fiat–Shamir challenge:

```cpp
io->enable_fs(party == ALICE);                   // exactly one party passes true
// ... protocol traffic ...
block chal = io->get_digest();                   // both parties derive the same block
```

Both parties must select the same transcript hash (CMake `EMP_FS_HASH`).
`get_send_digest()` / `get_recv_digest()` snapshot one direction. They check
for wire regressions without the files `TraceIO` writes.

### Plaintext circuit evaluation

`ClearCtx` is the plaintext `BooleanContext`. It evaluates typed values in
the clear with no cryptography, and a circuit's gate counts match exactly
what a protocol context would run. Build typed values over it and operate on
them directly:

```cpp
#include <emp-tool/emp-tool.h>
using namespace emp;

ClearSession sess;                               // owns a ClearCtx + the I/O boundary
using Ctx = ClearSession::ctx_t;                 // the gate context values are built over
using S32 = Int_T<Ctx, 32>;

auto a = sess.input<S32>(ALICE, 7);              // feed inputs through the session
auto b = sess.input<S32>(BOB,   35);
auto c = a * b + S32::constant(sess.ctx(), 1);          // pure value-return gates; +1 is a public constant

std::cout << sess.reveal(c, PUBLIC).value() << "\n";  // reveal -> std::optional<clear_t>

// Wrap on overflow is well-defined and matches int32_t / uint32_t hardware:
using U32 = UInt_T<Ctx, 32>;
auto big = sess.input<U32>(ALICE, UINT32_MAX);
auto wrapped = big + U32::constant(sess.ctx(), 1u);   // == 0
```

`UInt_T` wraps mod 2^N, `Int_T` is two's complement, and `Float_T` carries
IEEE binary{16,32,64} values (per-operation semantics:
[docs/floating_point_circuits.md](docs/floating_point_circuits.md)).
Comparisons return `Bit_T<ClearCtx>`.

The same typed circuit code runs over any `BooleanContext` unchanged. Only
the session that feeds inputs and reveals outputs differs: a protocol session
over a garbled context takes the place of `ClearSession`. Pure circuit bodies
never do I/O.

`reveal` returns `std::optional<clear_t>`: the value on a party that learns
it, and `std::nullopt` otherwise. A plaintext `ClearSession` always returns
the value.

### Circuit frontend: compile once, run on any context

A **pure circuit function** takes its inputs as arguments and returns its
output, with no `input` / `reveal` inside. Write one over the typed values
`Bit/BitVec/UInt/Int/Float<Ctx>`, then either:

- call it live, or
- **compile it once into a context-free `Circuit`** and `run` it on any
  context: plaintext, garbled two-party computation (2PC), zero knowledge
  (ZK).

There is no global backend. I/O is the session's job, around the circuit.
The frontend is in `emp-tool/circuits/frontend/circuit_fn.h`.

```cpp
#include <emp-tool/circuits/frontend/circuit_fn.h>
#include <emp-tool/circuits/frontend/rec.h>
#include <emp-tool/ir/session/clear_session.h>
using namespace emp;
namespace cf = emp::frontend;

auto add  = [](auto a, auto b){ return a + b; };               // pure circuit (implicit ctx)
auto circ = cf::compile<rec::UInt<32>, rec::UInt<32>>(add);    // record ONCE -> Circuit

ClearSession sess;                                             // ... then run on any session's context
using Ctx = ClearSession::ctx_t;
auto x = sess.input<UInt_T<Ctx,32>>(ALICE, 7);
auto y = sess.input<UInt_T<Ctx,32>>(BOB,   5);
auto z = cf::run(sess.ctx(), circ, x, y);                      // replay -> UInt_T<Ctx,32> (== 12)
```

The same `circ` runs identically on the plaintext session, on a protocol's
garbled context and on future contexts, so user circuits are as portable as
the built-in `.empbc` files.

- Arguments are named by the recording value types (`rec::UInt<32>`,
  `rec::Bit`, `rec::Float<32>`, …).
- The compiled `Circuit` holds a validated `BooleanProgram` and its
  signature.
- Bodies are C++20, in one of two forms: implicit-context
  (`[](auto a, auto b){…}`, with constants via `a.constant(v)`) or
  explicit-context (`[](auto& ctx, …){…}`, required for circuits with no
  arguments).

See [docs/frontend.md](docs/frontend.md).

### Native circuit files (`.empbc`)

Circuits load from the native binary `.empbc` format into one
`emp::circuit::BooleanProgram` and replay through any `BooleanContext`. A
program is flat: its inputs are wires `[0, num_inputs)` and its outputs are
an explicit wire list.

- **Validation.** The loader checks structure (bounds, single definition,
  topological order) and rejects malformed files.
- **Lookup.** Assets resolve from `$EMP_CIRCUIT_DIR` if set, then the build
  tree, then the install tree. Point `EMP_CIRCUIT_DIR` at assets staged
  anywhere else.
- **Shipped assets.** The floating-point `.empbc` assets are in
  `emp-tool/ir/files/`.
  [docs/floating_point_circuits.md](docs/floating_point_circuits.md) has the
  asset format and regeneration notes.
- **Your own.** `compile` a pure circuit function (above), or capture a
  recorded program, and load it through this API.

```cpp
#include <emp-tool/ir/context/context.h>   // execute_program
#include <emp-tool/ir/session/clear_session.h>
#include <emp-tool/ir/empbc.h>     // load_empbc_file
using namespace emp;
using namespace emp::circuit;

BooleanProgram program = load_empbc_file("my_circuit.empbc");

using Ctx = ClearSession::ctx_t;                         // any BooleanContext
Ctx ctx;
std::vector<Ctx::Wire> inputs(program.num_inputs);
// ... fill inputs (the leading wires) ...
std::vector<Ctx::Wire> out =
    execute_program(ctx, program,
                    std::span<const Ctx::Wire>(inputs.data(), inputs.size()));
```

`execute_program(ctx, program, inputs)` walks the gate list and issues each
gate on the context. The same loaded program therefore runs unchanged on the
plaintext context, a protocol's garbled context or any other context. A
context that works in bulk or is sensitive to rounds can move the program
into a `ScheduledProgram` and consume its AND-depth schedule with
`scheduled_execute_program`.

### Circuit statistics and asset manifests

Top-level builds also produce `empbc-tool`. It uses the library's loader,
which rejects malformed files and, by default, files with more than 2^30
wires. It also uses the library's IR passes, which allocate memory in
proportion to the wire count.

```bash
./build/empbc-tool inspect emp-tool/ir/files/aes128.empbc
./build/empbc-tool inspect --json emp-tool/ir/files/aes128.empbc
./build/empbc-tool compare old.empbc new.empbc
./build/empbc-tool manifest --output emp-tool/ir/files/manifests emp-tool/ir/files
./build/empbc-tool check-manifest emp-tool/ir/files/manifests emp-tool/ir/files
```

A report includes:

- SHA-256 and format/index width
- stored and dense wire counts, and gate mix
- AND depth and maximum level width
- output-rooted reachability and dead gates
- peak live wires and maximum fanout
- stable program digests

The checked-in `emp-tool/ir/files/manifests/` directory keeps one compact
JSON baseline per asset, so a changed binary or a large change in complexity
shows up as a small diff in code review. Set `EMP_TOOL_BUILD_TOOLS=OFF` when
only the library is wanted.

## Tests

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Each test file under `test/` doubles as a tutorial for the corresponding
header. `docs/test_conventions.md` has the file conventions (`example()` /
`run_correctness()` per file).

Two-party tests and benchmarks need both parties. `./run <binary> [args]`
launches party 1 and party 2 locally:

- The port is `EMP_PORT`, or 12345 when unset. `ctest` already wraps the
  two-party tests in `./run` and gives each its own port.
- The harness fails if either party fails, and then terminates the other.
- It times out after 120 seconds. Set `EMP_RUN_TIMEOUT` to another positive
  number of seconds when a longer benchmark needs it.

For a run on two machines, start `<binary> 1 ...` and `<binary> 2 ...`
directly:

- Set `EMP_PORT`, the shared port, on both hosts.
- Set `EMP_PEER_IP`, party 1's address, on party 2's host; party 2 connects
  to it.

### Benchmarks

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DEMP_TOOL_BUILD_BENCHMARKS=ON
cmake --build build -j
./build/bench/bench_aes 0.3
./run ./build/bench/bench_netio
```

Benchmarks live under `bench/` and are separate from `ctest`. See
`docs/benchmark_conventions.md`.

### Wire-byte equivalence (deterministic mode)

A deterministic-mode build (`-DEMP_DETERMINISTIC_MODE=ON`) replaces every
randomness source in the toolkit (a default-constructed `PRG`,
`ECGroup::rand_scalar`) with a deterministic stream seeded by party, lane and
draw. Two runs of the same code, single- or multi-threaded, then put
byte-identical output on the wire, while the parties of one run still draw
different values.

`TraceIO` is an `IOChannel` adapter that copies the wire bytes to a file.
Together the two let you verify that an optimization or refactor doesn't
change a protocol's observable behavior:

```bash
cmake -B build-det -DEMP_DETERMINISTIC_MODE=ON && cmake --build build-det -j
./run ./build-det/your_protocol_test before
# … apply your refactor, rebuild …
./run ./build-det/your_protocol_test after
diff before.alice.send after.alice.send   # each direction, checked at its sender
diff before.bob.send   after.bob.send     # both must be empty
```

See [docs/deterministic_mode.md](docs/deterministic_mode.md) for the full
design, determinism contract, and limitations.

## Documentation

| Topic | Doc |
|---|---|
| Typed circuit values, circuit authoring | [docs/circuits.md](docs/circuits.md) |
| Numeric semantics (wrap, shifts, float) | [docs/numeric_semantics.md](docs/numeric_semantics.md) |
| Circuit frontend (compile once, run anywhere) | [docs/frontend.md](docs/frontend.md) |
| Implementing a `BooleanContext` / session backend | [docs/backend.md](docs/backend.md) |
| IOChannel contract (flush, threads, Fiat–Shamir) | [docs/io_channel.md](docs/io_channel.md) |
| API conventions and failure model | [docs/api_conventions.md](docs/api_conventions.md) |
| Translating C++ / Python to circuits | [docs/EMP_TRANSLATION.md](docs/EMP_TRANSLATION.md) |
| Floating-point circuit assets | [docs/floating_point_circuits.md](docs/floating_point_circuits.md) |
| Deterministic mode / wire-byte determinism | [docs/deterministic_mode.md](docs/deterministic_mode.md) |
| Test and benchmark conventions | [docs/test_conventions.md](docs/test_conventions.md), [docs/benchmark_conventions.md](docs/benchmark_conventions.md) |
| Composing circuits (inline, replay, reuse) | [docs/composition.md](docs/composition.md) |
| Static initialization safety | [docs/static_init.md](docs/static_init.md) |
| Tracked future work (ISA dispatch, embedder hook, asset reproducibility) | [docs/roadmap.md](docs/roadmap.md) |

## Security

- **Research software.** It has been reviewed by its maintainer and by
  automated tooling (ASan/UBSan CI legs, CodeQL, always-on contract checks,
  the test suite), not by an independent security audit.
- **No systematic constant-time guarantee.** AES-based kernels use CPU AES
  instructions (AES-NI, or NEON via sse2neon), and elliptic-curve operations
  call OpenSSL. Other kernels are written for throughput, and
  secret-dependent timing has not been audited across the tree.
- **`TLSIO` authenticates the peer by its public key.** Each party configures
  its own private key and the peer's public key, and the handshake fails
  unless the peer proves it holds the matching private key. There is no
  certificate authority: getting each party the other's authentic public key
  is the deployment's job.
- **Failures are fail-stop.** A violated check terminates the process
  ([docs/api_conventions.md](docs/api_conventions.md)).
- **Deterministic mode is insecure.** A deterministic-mode build
  (`-DEMP_DETERMINISTIC_MODE=ON`) makes all randomness predictable and is
  never safe for real secrets.
- Report vulnerabilities to wangxiao1254@gmail.com.

## [Acknowledgement, Reference, and Questions](https://github.com/emp-toolkit/emp-readme/blob/master/README.md#citation)

## License

Licensed under the Apache License, Version 2.0 — see [LICENSE](LICENSE).
