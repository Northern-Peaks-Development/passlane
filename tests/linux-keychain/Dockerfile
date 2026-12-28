# syntax=docker/dockerfile:1
#
# The Linux keychain check (passlane#156): the real CLI in two Linux
# systems, one without a Secret Service and one with GNOME Keyring.
# Run it with tests/linux-keychain/run.sh; docs/features/keychain.md
# says what it checks.

FROM rust:1-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        pkg-config libusb-1.0-0-dev \
        libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# The CLI, and the unit-test binary for the tests that write to a real
# store (ignored in a plain `cargo test`).
RUN --mount=type=cache,target=/src/target,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --locked --bin passlane \
    && cp target/debug/passlane /usr/local/bin/passlane \
    && cp "$(cargo test --locked --bin passlane --no-run --message-format=json \
            | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)" \
        /usr/local/bin/passlane-unit-tests

# A Linux system with no Secret Service: no D-Bus, no keyring daemon.
FROM debian:bookworm-slim AS bare
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        expect libusb-1.0-0 libxcb1 libxcb-render0 libxcb-shape0 libxcb-xfixes0 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/passlane /usr/local/bin/passlane-unit-tests /usr/local/bin/
COPY tests/linux-keychain/check.sh /usr/local/bin/check.sh
ENV HOME=/root
CMD ["check.sh", "absent"]

# The same system with a D-Bus session and GNOME Keyring, the Secret
# Service of most desktops. check.sh starts both.
FROM bare AS keyring
RUN apt-get update \
    && apt-get install -y --no-install-recommends dbus dbus-daemon gnome-keyring \
    && rm -rf /var/lib/apt/lists/*
CMD ["check.sh", "present"]
