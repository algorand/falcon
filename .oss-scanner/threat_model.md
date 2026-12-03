# Threat model

## What this project does

`algorand/falcon` is a C implementation of the Falcon post-quantum signature scheme (a NIST PQC
selection), extended with a fully deterministic — "derandomized" — signing mode. The generic Falcon
API is in `falcon.h`; the deterministic mode is specified in `falcon-det.pdf` and exposed through
`deterministic.h`. The repository is also a Go module: `falcon.go` wraps the C code with cgo, and
`go-algorand` consumes it as `github.com/algorand/falcon`.

The C core is derived from the reference Falcon implementation by Thomas Pornin. The deterministic
layer, the cgo bindings and the deterministic known-answer tests are Algorand's.

Verification code in this library runs on Algorand nodes against data relayed by untrusted peers.
Treat the verification path as remotely reachable.

## Where untrusted input enters

Every byte of the following is attacker-controlled, including the length arguments that accompany
it (`sig_len`, `data_len`, `len`):

- **Signatures** given to `falcon_verify`, `falcon_verify_start`, `falcon_verify_finish`,
  `falcon_det1024_verify_compressed`, `falcon_det1024_verify_ct`,
  `falcon_det1024_convert_compressed_to_ct`, `falcon_det1024_get_salt_version`,
  `falcon_det1024_s2_coeffs`, and each `falcon_det512_*` counterpart. The declared length, the
  header byte, the salt version and all coefficient data are chosen by the attacker, and need not
  agree with each other.
- **Public keys** given to any verify entry point, to `falcon_get_logn`, or to
  `falcon_det1024_pubkey_coeffs` / `falcon_det512_pubkey_coeffs`.
- **Messages** of arbitrary length given to the verify entry points and to
  `falcon_det1024_hash_to_point_coeffs` / `falcon_det512_hash_to_point_coeffs`.
- **Anything decoded in `codec.c`.** `Zf(modq_decode)`, `Zf(trim_i16_decode)`,
  `Zf(trim_i8_decode)` and `Zf(comp_decode)` are the first code to touch attacker bytes and are the
  highest-value targets in the tree.

Out of scope on the input side: a caller that passes a buffer smaller than the documented
`FALCON_*_SIZE` / `FALCON_DET*_SIZE` macro, or that lies about `tmp_len`. Those sizes are the
library's documented contract with its caller.

Private keys are not attacker-supplied, but see "Determinism is a security property" below.

## Components, most to least important

1. `codec.c`, `vrfy.c` — decode and verify attacker bytes. Any out-of-bounds read or write here is
   remotely reachable and should be treated as the worst case.
2. `deterministic1024.c`, `deterministic512.c`, `deterministic.h` — the Algorand-specific layer:
   salt-version handling, the header byte, and compressed-to-CT conversion. These two `.c` files
   are generated from `deterministic.c.tmpl` by `scripts/gen_deterministic.sh`; report a finding
   against the template as well as the generated file, since a fix applied only to the generated
   file is undone by the next `make gen`.
3. `falcon.go` — the cgo boundary. In scope: Go slice lengths that disagree with the sizes the C
   side assumes, missing length checks before `unsafe.Pointer` conversions, pointers to Go memory
   outliving a call, and error codes that are dropped rather than returned.
4. `falcon.c` — the public API and its buffer and length plumbing.
5. `shake.c`, `common.c` — SHAKE256 and hash-to-point, reached with attacker-controlled messages.
6. `keygen.c`, `sign.c`, `fft.c`, `fpr.c` — the signing side. Not reachable from untrusted input,
   so ordinary memory-safety bugs here are lower severity, but determinism and key-recovery issues
   are not (below).

## Determinism is a security property

Deterministic mode derives the signature nonce from the message and the private key instead of from
randomness. A signature that differs between two runs on the same (key, message) pair, or between
two platforms, compilers or optimisation levels, is a **critical** failure, not a cosmetic one: it
breaks the canonical-signature assumption these signatures are used under, and nonce reuse across
differing signatures is a known route to private-key recovery in lattice schemes.

`config.h` therefore pins `FALCON_FPEMU=1` with `FALCON_FPNATIVE=0`, `FALCON_AVX2=0` and
`FALCON_FMA=0`, so that all floating-point work is integer-emulated and bit-identical everywhere.
Report anything that could reintroduce platform-dependent floating-point behaviour, any
uninitialised read or other undefined behaviour on the signing path that could make output
non-reproducible, and any divergence between `fpr.c` and the IEEE-754 semantics it emulates.

## How to exercise it

The Dockerfile at `.oss-scanner/Dockerfile` builds everything and leaves the drivers in `/src`:

- `tests/test_falcon` — the upstream self-tests for the generic API.
- `tests/test_deterministic1024`, `tests/test_deterministic512` — known-answer tests for
  deterministic mode, against the vectors in `tests/test_deterministic*_kat.h`.
- `tests/test_det_generic` — cross-checks the deterministic API against the generic one.
- `tests/speed 1` — a smoke test; it is a benchmark, not a correctness check.
- `go test ./...` — the cgo bindings' tests in `falcon_test.go`. The module has no external
  dependencies, so this runs with no network.

To rebuild after a change: `make -j"$(nproc)" CC=clang LD=clang CFLAGS="-Wall -Wextra -Wshadow
-Wundef -O3 -g -fno-omit-frame-pointer" LIBS="-lm"`. A reproducer is most useful as a small C driver
that calls a public `falcon.h` or `deterministic.h` entry point, or as a Go test, rather than as a
call to an internal `Zf()` function.

## How we rate severity

- **Critical** — memory corruption on the verification path that is reachable from a signature,
  public key or message and looks exploitable beyond a crash; any private-key recovery or leak; any
  determinism break in deterministic signing, as described above; a forgery, meaning a signature
  accepted under a key and message it was not produced for.
- **High** — any out-of-bounds read or write, use of uninitialised memory, or other memory-safety
  defect on the verification path, even without a demonstrated exploit; a secret-dependent timing or
  memory-access pattern in signing or key generation that is plausibly observable by an attacker who
  does not run on the signing host.
- **Medium** — a remotely reachable crash, unbounded allocation or non-terminating loop (denial of
  service) with no memory corruption; memory-safety defects reachable only with a private key or
  only from the key-generation path; a verifier that rejects a signature it should accept.
- **Low** — undefined behaviour with no reachable consequence on the supported toolchains, missing
  hardening, and defects reachable only through an internal `Zf()` function that no public entry
  point can drive into that state.

Please state which entry point in `falcon.h`, `deterministic.h` or `falcon.go` reaches the bug. A
finding that cannot be reached from any of them is at most low.

## Anything to leave alone

- `falcon-det.pdf` is the specification document, not code.
- `tests/` and `scripts/` are test and build tooling. Report a bug in `scripts/gen_deterministic.sh`
  only if it changes the generated library code; do not report findings about the test drivers
  themselves, including `tests/speed.c`, which is a benchmark and intentionally unhardened.
- The `-40+1` adjustments in the `FALCON_DET*_SIG_*` size macros in `deterministic.h` are deliberate:
  deterministic mode replaces the 40-byte random salt with a one-byte salt version.
- Constant-time concerns apply to the signing and key-generation paths. Verification handles only
  public data, so a timing variation there is not by itself a finding.
