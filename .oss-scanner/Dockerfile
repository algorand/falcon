# Build environment for Anthropic's OSS Scanner (https://github.com/anthropics/oss-scanner).
# The scanner builds this with the repository checkout as the build context, then runs its security audit inside
# the resulting image with no network access, so everything the audit might need is installed here.
#
# Same base image as go-algorand's .oss-scanner/Dockerfile: go-algorand is this library's consumer, and its Go
# toolchain compiles these C sources through cgo. Keep the Go version in sync with go-algorand's.
FROM golang:1.27.4-bookworm

# The C compiler is gcc throughout: it is what Go's cgo uses by default on Linux, so it is the compiler that
# builds this code for an Algorand node. (The Makefile's own default is clang; the build below overrides it.)
# CGO_ENABLED is set rather than left to its default, which silently becomes 0 when no C compiler is found;
# falcon.go imports "C", so the package would then build empty and its tests would pass without running.
# GOTOOLCHAIN=local stops Go from trying to download another toolchain once offline.
ENV DEBIAN_FRONTEND=noninteractive \
    CGO_ENABLED=1 \
    GOTOOLCHAIN=local

# Tools for the audit, none of them needed by the build: gdb, and clang with its sanitizer runtimes and
# llvm-symbolizer as a second compiler. gcc's own ASan and UBSan runtimes come with the base image.
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang gdb libclang-rt-14-dev llvm \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

# The C library and its five test drivers, with the Makefile's flags plus debug information and frame pointers.
# config.h is left as it is: it pins FALCON_FPEMU=1 with FALCON_FPNATIVE, FALCON_AVX2 and FALCON_FMA at 0, and
# deterministic signing depends on that.
RUN make -j"$(nproc)" \
      CC=gcc \
      LD=gcc \
      CFLAGS="-Wall -Wextra -Wshadow -Wundef -O3 -g -fno-omit-frame-pointer"

# The Go package, compiled exactly as a Go program that imports it compiles it: the flags are the #cgo line of
# falcon.go (-O3 -fomit-frame-pointer) after Go's default -g -O2. Fail the image if the cgo half is not built.
RUN test "$(go env CGO_ENABLED)" = 1 && test "$(go env CC)" = gcc \
    && test "$(go list -f '{{len .CgoFiles}}' .)" = 1 \
    || { echo "cgo is off or not using gcc: falcon.go would not be built as shipped"; exit 1; }
RUN go build ./...

# Run what CI runs (.github/workflows/test.yml). This also puts the test binary in the Go build cache for the
# offline audit. Failures are reported but do not fail the image.
RUN make check-gen CC=gcc \
    || echo "WARNING: deterministic*.c are out of sync with deterministic.c.tmpl"
RUN for t in test_deterministic1024 test_deterministic512 test_det_generic test_falcon "speed 1"; do \
      ./tests/$t || echo "WARNING: tests/$t failed"; \
    done
RUN go test -count=1 ./... \
    || echo "WARNING: go test reported failures"

# Reproducers and patches written during the audit must also build with the network disabled. The module has
# no dependencies, so nothing needs fetching; this makes an accidental fetch fail at once instead of hanging.
ENV GOPROXY=off \
    GOSUMDB=off

CMD ["bash"]
