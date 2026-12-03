# Build environment for Anthropic's OSS Scanner (https://red.anthropic.com/oss-scanner).
#
# Builds the Falcon C library, its five test drivers and the cgo Go bindings the same way CI builds
# them, with debug information added. The scanner runs this file with the repository as the build
# context. Network access is available while this file runs and is removed before the analysis, so
# anything the analysis might need has to be installed here.

FROM debian:bookworm

ENV DEBIAN_FRONTEND=noninteractive

# clang and make build the C library; coreutils supplies the expand/unexpand that
# scripts/gen_deterministic.sh uses if make decides to regenerate deterministic*.c.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates clang make git curl coreutils \
    && rm -rf /var/lib/apt/lists/*

# go.mod requires Go >= 1.24 for the cgo bindings; Debian bookworm ships 1.19, so take the
# toolchain from upstream. GOTOOLCHAIN=local keeps Go from trying to fetch another one later,
# when there is no network.
ARG GO_VERSION=1.27.4
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    curl -fsSL -o /tmp/go.tar.gz "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz"; \
    tar -C /usr/local -xzf /tmp/go.tar.gz; \
    rm /tmp/go.tar.gz

# CGO_ENABLED and CC are set explicitly. Go defaults CC to gcc, which is not installed here, and a
# missing C compiler makes it turn cgo off rather than fail -- which would drop falcon.go from the
# package entirely, since it imports "C", and leave the bindings unbuilt and unanalysed.
ENV PATH=/usr/local/go/bin:/go/bin:$PATH \
    GOPATH=/go \
    GOTOOLCHAIN=local \
    CGO_ENABLED=1 \
    CC=clang

# Scanner contract: the checkout lives inside the image, at /src.
COPY . /src
WORKDIR /src

# Build the library and the test drivers. CFLAGS repeats the Makefile's own flags and adds -g and
# frame pointers so a crash can be symbolised. Leave config.h alone: it pins FALCON_FPEMU=1 with
# FALCON_FPNATIVE, FALCON_AVX2 and FALCON_FMA at 0, and deterministic signing depends on that.
RUN make -j"$(nproc)" \
      CC=clang \
      LD=clang \
      CFLAGS="-Wall -Wextra -Wshadow -Wundef -O3 -g -fno-omit-frame-pointer" \
      LIBS="-lm"

# Run the suites CI runs. Failures belong in the build log but must not abort the build.
RUN set -x; \
    ./tests/test_deterministic1024 || echo "WARNING: tests/test_deterministic1024 failed"; \
    ./tests/test_deterministic512  || echo "WARNING: tests/test_deterministic512 failed"; \
    ./tests/test_det_generic       || echo "WARNING: tests/test_det_generic failed"; \
    ./tests/test_falcon            || echo "WARNING: tests/test_falcon failed"; \
    ./tests/speed 1                || echo "WARNING: tests/speed failed"

# Guard the cgo setting described above: without this, a toolchain change turns the Go half of this
# project into an empty package and nothing visibly fails. A broken environment should fail here.
RUN test "$(go env CGO_ENABLED)" = 1 || { echo "cgo is disabled: falcon.go would not be built"; exit 1; }
RUN go build ./...

# Run the bindings' tests. This also warms the Go build cache, so `go test ./...` works later with
# no network; the module has no external dependencies to fetch. Test failures stay non-fatal.
RUN go test ./... || echo "WARNING: go test reported failures"

# Confirm the generated sources still match the template. Informational only.
RUN make check-gen || echo "WARNING: deterministic*.c are out of sync with deterministic.c.tmpl"
