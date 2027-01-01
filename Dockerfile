# syntax=docker/dockerfile:1.7

FROM node:24-bookworm-slim AS node-runtime

# Build the reference decoder and collect its test corpus from one commit.
FROM rust:1.88-slim-bookworm AS wireshark
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        git cmake ninja-build g++ flex bison python3 pkg-config \
        libpcap-dev libglib2.0-dev libgcrypt20-dev libpcre2-dev libc-ares-dev \
        libspeexdsp-dev libnghttp2-dev libnghttp3-dev libzstd-dev zlib1g-dev \
        liblz4-dev libxml2-dev libgnutls28-dev libmaxminddb-dev libbrotli-dev libcap-dev \
    && rm -rf /var/lib/apt/lists/*

COPY nata-tshark/wireshark-revision /opt/wireshark/revision
WORKDIR /src
RUN revision="$(cat /opt/wireshark/revision)" \
    && git init -q \
    && git fetch --depth=1 --no-tags https://gitlab.com/wireshark/wireshark.git "$revision" \
    && git checkout --detach FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$revision" \
    && cmake -S . -B /opt/wireshark -G Ninja \
        -DBUILD_wireshark=OFF -DENABLE_WERROR=OFF -DENABLE_PLUGINS=OFF \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS_RELEASE="-O0 -DNDEBUG" \
        -DCMAKE_CXX_FLAGS_RELEASE="-O0 -DNDEBUG" \
    && cmake --build /opt/wireshark --target tshark --parallel "$(nproc)" \
    && mkdir -p /opt/wireshark/test \
    && cp -a test/captures /opt/wireshark/test/
RUN cmake --build /opt/wireshark --target copy_data_files

FROM rust:1.88-slim-bookworm AS nata-build

ARG STABLE_TOOLCHAIN=stable
ARG MSRV_TOOLCHAIN=1.88.0
ARG BETA_TOOLCHAIN=beta
ARG JUST_VERSION=1.58.0
ARG WASM_PACK_VERSION=0.15.0
ARG CARGO_LLVM_COV_VERSION=0.8.7
ARG USER_UID=1000
ARG USER_GID=1000

COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        git \
        libpcap-dev \
        pkg-config \
        python3-venv \
        libglib2.0-0 libgcrypt20 libc-ares2 libspeexdsp1 libnghttp2-14 libnghttp3-3 \
        libzstd1 zlib1g liblz4-1 libxml2 libgnutls30 libmaxminddb0 libbrotli1 libcap2 \
    && rm -rf /var/lib/apt/lists/*

ENV VIRTUAL_ENV=/opt/scapy
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"
RUN python3 -m venv "$VIRTUAL_ENV" \
    && python -m pip install --no-cache-dir scapy==2.6.1

RUN rustup toolchain install "${MSRV_TOOLCHAIN}" --profile minimal \
    && rustup toolchain install "${STABLE_TOOLCHAIN}" --profile minimal \
    && rustup toolchain install "${BETA_TOOLCHAIN}" --profile minimal \
    && for toolchain in "${MSRV_TOOLCHAIN}" "${STABLE_TOOLCHAIN}" "${BETA_TOOLCHAIN}"; do \
        rustup component add --toolchain "${toolchain}" clippy rustfmt; \
        rustup target add --toolchain "${toolchain}" \
            thumbv7em-none-eabihf \
            thumbv6m-none-eabi \
            wasm32-unknown-unknown; \
    done \
    && rustup component add --toolchain "${STABLE_TOOLCHAIN}" llvm-tools-preview

RUN --mount=type=cache,id=nata-tools-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=nata-tools-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nata-tools-target,target=/tmp/cargo-target,sharing=locked \
    export CARGO_TARGET_DIR=/tmp/cargo-target \
    && cargo +${STABLE_TOOLCHAIN} install just --version "${JUST_VERSION}" --locked \
    && cargo +${STABLE_TOOLCHAIN} install wasm-pack --version "${WASM_PACK_VERSION}" --locked \
    && cargo +${STABLE_TOOLCHAIN} install cargo-llvm-cov --version "${CARGO_LLVM_COV_VERSION}" --locked

RUN groupadd --gid "${USER_GID}" nata \
    && useradd --uid "${USER_UID}" --gid "${USER_GID}" --create-home --shell /bin/bash nata \
    && install -d -o nata -g nata \
        /home/nata/.cargo/registry \
        /home/nata/.cargo/git \
        /workspace/target

ENV CARGO_HOME=/home/nata/.cargo \
    CARGO_TARGET_DIR=/workspace/target \
    CARGO_TERM_COLOR=always \
    NATA_STABLE_TOOLCHAIN=${STABLE_TOOLCHAIN} \
    NATA_MSRV_TOOLCHAIN=${MSRV_TOOLCHAIN} \
    NATA_BETA_TOOLCHAIN=${BETA_TOOLCHAIN}

COPY --from=wireshark /opt/wireshark/run/ /opt/wireshark/run/
COPY --from=wireshark /opt/wireshark/test/ /opt/wireshark/test/
COPY --from=wireshark /opt/wireshark/revision /opt/wireshark/revision
ENV PATH="/opt/wireshark/run:${PATH}"
RUN tshark --version

USER nata
WORKDIR /workspace
