# algorand/falcon threat model

`algorand/falcon` is a C implementation of the Falcon post-quantum signature scheme (the reference implementation
by Thomas Pornin, behind `falcon.h`), with a deterministic signing mode added (`deterministic.h`, specified in
`falcon-det.pdf`) and a Go package that wraps that mode (`falcon.go`, cgo). go-algorand imports the Go package:
Algorand nodes verify Falcon signatures taken from the network with it, and sign with keys they generated.

## Who is trusted

| Input | Trust | Notes |
|---|---|---|
| Signatures, public keys and messages, with their lengths | Untrusted | Every byte is the attacker's; header byte, salt version and length need not agree. |
| Private keys and key generation seeds | Trusted | The node's own. A defect that needs a private key the attacker constructed is low, unless key generation can produce such a key. |
| Buffer sizes and `tmp_len` | Trusted | The size macros are the library's contract with its caller. Alignment is not part of it: `falcon.h` says temporaries need none. |

## Scope

Most to least important:

1. Verification of untrusted input: `Verify`, `ConvertToCT` and the other functions of `falcon.go` that take a
   signature or a public key, the `falcon_det*` functions under them, `falcon_verify`, and the decoders in
   `codec.c` and `vrfy.c`.
2. The cgo boundary in `falcon.go`: lengths and pointers passed to C, error codes that are dropped.
3. Signing and key generation (`sign.c`, `keygen.c`, `fft.c`, `fpr.c`, `rng.c`). Untrusted input does not reach
   them, so a memory-safety bug here is lower severity; a determinism or key-recovery issue is not.
4. What only a direct caller of `falcon.h` can reach (`falcon_sign_tree`, the padded format, format inference
   with `sig_type` 0). Nothing in `falcon.go` uses it: rate it one level lower.

A finding that exists only at degrees 2 to 256 is low: `falcon.h` calls them "reduced versions" that "do not
provide adequate security". Out of scope: `tests/`, `scripts/` unless a bug there changes the generated code,
and code that `config.h` compiles out.

## Determinism is a security property

Deterministic mode fixes the salt and derives the sampler's randomness from the private key and the message, so
that a key and a message always give the same signature. Two different signatures of one message can reveal the
private key. `falcon_det*_sign_compressed` must therefore produce the same bytes on every platform, compiler
and optimisation level; `config.h` pins `FALCON_FPEMU=1` with `FALCON_FPNATIVE`, `FALCON_AVX2` and `FALCON_FMA`
at 0 for this reason. Anything that could make its output differ is critical: an uninitialised read or undefined
behaviour on the signing path, an emulated floating-point operation that departs from IEEE-754 for values the
signer produces, a fix that changes the signature of any valid key and message.

Verification is consensus-critical in the same way: a signature that verifies on one platform or build and not
on another splits the nodes that disagree.

## How to exercise it

The image builds everything with gcc, the compiler Go's cgo uses on Linux. The checkout is `/src`, and nothing
below needs the network.

- `go test ./...`; `-race` and `-asan` work. For ASan and UBSan together, with every report fatal:
  `CGO_CFLAGS="-g -O2 -fsanitize=address,undefined -fno-sanitize-recover=all" CGO_LDFLAGS="-fsanitize=address,undefined" go test -count=1 ./...`
- `tests/test_deterministic1024` and `tests/test_deterministic512` (known-answer tests), `tests/test_det_generic`
  and `tests/test_falcon`.
- To rebuild the drivers: `make clean && make -j"$(nproc)" CC=gcc LD=gcc`, with
  `CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all" LDFLAGS="-fsanitize=address,undefined"`
  for sanitizers. `make check-gen CC=gcc` checks the generated sources against their template.
- On x86, `inner.h` reads unaligned words on purpose and UBSan reports those first: add `-DFALCON_UNALIGNED=0`
  (for cgo, `CGO_CPPFLAGS="-DFALCON_UNALIGNED=0"`).
- clang, `llvm-symbolizer` and gdb are installed as well.

## How we rate severity

- **Critical**: a forgery; exploitable memory corruption reachable from a signature, public key or message;
  recovering or leaking a private key; a determinism break as described above; an input that crashes or hangs
  verification (every node verifies the same data, so one such input stops them all).
- **High**: any other out-of-bounds access or use of uninitialised memory reachable from those inputs; a
  secret-dependent timing or memory-access pattern in signing or key generation.
- **Medium**: a valid signature rejected, or a malformed encoding accepted, with the same verdict everywhere;
  a memory-safety defect in signing or key generation with a valid key.
- **Low**: undefined behaviour with no observable effect on current compilers; missing hardening.

Verification handles public data only, so a timing difference there is not a finding.

## Already known

- `falcon_sign_dyn` and `falcon_sign_tree` can return different signatures for the same key, message and seed
  (ePrint 2024/1709). Deterministic mode signs through `falcon_sign_dyn_finish` only, so it has one signer; a
  second signing path would make this critical.
- The floating-point emulation covers normal numbers and zero only, as `fpr.h` says: `fpr_floor(-0)` is -1, and
  `fpr_mul` underflows early (ePrint 2024/321). Report a divergence from IEEE-754 only for values the signer
  can produce at degree 512 or 1024.
- A compressed signature can be re-encoded in CT form, by design (`falcon_det*_convert_compressed_to_ct`).

## Reports and patches

- One report per root cause, naming the function of `falcon.go`, `deterministic.h` or `falcon.h` that reaches it.
- `deterministic1024.c` and `deterministic512.c` are generated: patch `deterministic.c.tmpl` and run `make gen`.
- A patch must leave the known-answer tests passing unchanged. If it has to change what the signer outputs, say
  so: that needs a new salt version (`FALCON_DET*_CURRENT_SALT_VERSION`) and is not a routine fix.
- Keep patches to the reference implementation's files minimal, and include a regression test: a Go test in
  `falcon_test.go`, or a check in the nearest driver under `tests/`.
