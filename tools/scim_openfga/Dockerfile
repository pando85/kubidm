# The Kubidm SCIM to OpenFGA adapter. Not built by CI; build it from the repository root:
#
#   docker build -f tools/scim_openfga/Dockerfile -t kubidm-scim-openfga .
ARG BASE_IMAGE=debian:trixie-slim

FROM ${BASE_IMAGE} AS builder
ENV RUSTFLAGS="-Clinker=clang"

RUN apt-get update && apt-get install -y --no-install-recommends \
    cargo \
    clang \
    gcc \
    make \
    libudev-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . /usr/src/kubidm
WORKDIR /usr/src/kubidm/

RUN \
    --mount=type=cache,id=cargo,target=/cargo \
    export CARGO_HOME=/cargo; \
    export CC="/usr/bin/clang"; \
    cargo build --locked -p kubidm-scim-openfga \
        --target-dir="/usr/src/kubidm/target/" \
        --release

FROM ${BASE_IMAGE}

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/src/kubidm/target/release/kubidm-scim-openfga /usr/local/bin/
COPY ./tools/scim_openfga/model.fga /usr/share/kubidm-scim-openfga/model.fga

USER 65534:65534
ENV SCIM_OPENFGA_LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT [ "/usr/local/bin/kubidm-scim-openfga" ]
