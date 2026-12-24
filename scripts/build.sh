#!/usr/bin/env bash
# Build portable, self-contained binaries -- one file per platform, each with
# the entire frontend compiled in.
#
# What you get is a single executable with no runtime dependencies at all: no
# Docker, no Rust toolchain, no ./static directory, no language.yaml. Copy it
# to a machine, run it, and it serves the app. That is possible because of
# three choices working together:
#
#   musl on Linux   static linking, so there is no libc version to match
#   include_dir!    the frontend lives inside the binary, compiled in
#   redb            the database is one file the binary creates on first run
#
# Docker is still the better answer for a long-lived internet-facing
# deployment -- it is where the read-only filesystem, dropped capabilities,
# and restart policy come from. These binaries are for everything else:
# handing a colleague a working copy, an internal box with no container
# runtime, a Raspberry Pi, a USB stick.
#
# The binary name, the output directory, and the target list are the build:
# section of config/config.yaml. Targets given on the command line replace
# the list for one run:
#
#   scripts/build.sh                  build every target in build.targets
#   scripts/build.sh linux/amd64      build one
#   scripts/build.sh darwin/arm64 linux/arm64
#
# A target is os/arch. The one this machine is (the "host" line of
# `rustc -vV`) is built with plain `cargo build`. Any other needs
# cargo-zigbuild, which uses Zig as the linker, and its Rust target installed:
#
#   brew install zig            (or: pip install ziglang)
#   cargo install --locked cargo-zigbuild
#   rustup target add <triple>  (this script prints the line for each missing one)
#
# The Cargo package and binary are always called "server"; this script copies
# the result to build.binary_name.
set -euo pipefail
cd "$( dirname "${BASH_SOURCE[0]}" )/.."

if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
	echo "ERROR: cargo is not on PATH. Install Rust (https://rustup.rs/) and re-run." >&2
	exit 1
fi

# config.yaml is read through the app itself rather than parsed here, so this
# script gets the same defaults and validation as the server -- and Rust is
# already required to build. With no config/config.yaml yet (a fresh clone),
# the defaults from config/defaults.yaml apply.
#
# Assigned before it is eval'd so that a config error stops the script:
# `eval "$( failing )"` would quietly eval nothing and carry on.
if ! BUILD_CONFIG="$( cargo run --quiet --target-dir target -- config shell --file ./config/config.yaml build )"; then
	echo "ERROR: could not read the build: section of config/config.yaml (above)." >&2
	exit 1
fi
eval "$BUILD_CONFIG"
if [ -f ./config/config.yaml ]; then
	CONFIG_NOTE="$( pwd )/config/config.yaml"
else
	CONFIG_NOTE="none yet -- the defaults in config/defaults.yaml"
fi

BINARY_NAME="$build_binary_name"
OUTPUT_DIR="$build_output_dir"

if [ $# -gt 0 ]; then
	TARGETS=( "$@" )
else
	read -r -a TARGETS <<< "$build_targets"
fi

# The Rust target triple for an os/arch pair. Linux is always musl: a static
# binary, whatever libc the machine it lands on has.
triple_for() {
	case "$1" in
		darwin/amd64)  echo "x86_64-apple-darwin" ;;
		darwin/arm64)  echo "aarch64-apple-darwin" ;;
		linux/amd64)   echo "x86_64-unknown-linux-musl" ;;
		linux/arm64)   echo "aarch64-unknown-linux-musl" ;;
		linux/arm)     echo "armv7-unknown-linux-musleabihf" ;;
		windows/amd64) echo "x86_64-pc-windows-gnu" ;;
		windows/arm64) echo "aarch64-pc-windows-gnullvm" ;;
		*) return 1 ;;
	esac
}

HOST_TRIPLE="$( rustc -vV | sed -n 's/^host: //p' )"

# Version metadata, stamped into the binary and readable later with
# `./mastodon version`. Being able to ask a binary what it is beats
# guessing from a filename once a few copies are in circulation. It reaches the
# compiler as BUILD_* variables, which the program reads with option_env!; the
# running server reads no environment.
# The version is the UTC build time (2026.10.23-1412): it sorts, it says
# when, and the commit hash is stamped separately alongside it.
VERSION="$( date -u +%Y.%m.%d-%H%M )"
COMMIT="$( git rev-parse --short HEAD 2>/dev/null || echo "unknown" )"
# The commit's own timestamp rather than "now", so building the same commit
# twice produces the same bytes. Outside a git checkout there is no commit to
# anchor to, and the current time is the honest answer. (`date -r` is BSD and
# macOS; `date -d @` is GNU.)
BUILD_EPOCH="$( git log -1 --format=%ct 2>/dev/null || date +%s )"
BUILD_DATE="$( date -u -r "$BUILD_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
  || date -u -d "@$BUILD_EPOCH" +%Y-%m-%dT%H:%M:%SZ )"
# The skill and commit this app was scaffolded from, for /api/me. Empty
# without .skill-origin.yaml (scripts/lib.sh read_skill_origin does the same).
SKILL="$( sed -n 's/^skill:[[:space:]]*//p' .skill-origin.yaml 2>/dev/null | head -n 1 | tr -d "\"' \r" )"
SKILL_COMMIT="$( sed -n 's/^commit:[[:space:]]*//p' .skill-origin.yaml 2>/dev/null | head -n 1 | tr -d "\"' \r" )"

# Keeps the build machine's paths out of the binary, which also makes the
# output the same whichever folder the project is checked out in. The encoded
# form separates flags with a control character, so a space in a path is safe.
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$( pwd )=/build"$'\x1f'"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
export CARGO_ENCODED_RUSTFLAGS

# Before building anything: every target must be one this script knows, and
# anything that is not the host needs cargo-zigbuild.
NEED_ZIGBUILD=false
for TARGET in "${TARGETS[@]}"; do
	if ! TRIPLE="$( triple_for "$TARGET" )"; then
		echo "ERROR: unknown target '${TARGET}'. Use os/arch: darwin/amd64, darwin/arm64," >&2
		echo "       linux/amd64, linux/arm64, linux/arm, windows/amd64 or windows/arm64." >&2
		exit 1
	fi
	[ "$TRIPLE" = "$HOST_TRIPLE" ] || NEED_ZIGBUILD=true
done
if [ "$NEED_ZIGBUILD" = "true" ] && ! cargo zigbuild --help >/dev/null 2>&1; then
	echo "ERROR: a target here is not this machine (${HOST_TRIPLE}), and cross builds" >&2
	echo "       need cargo-zigbuild, which is not installed. Install it with:" >&2
	echo "" >&2
	echo "         brew install zig            (or: pip install ziglang)" >&2
	echo "         cargo install --locked cargo-zigbuild" >&2
	echo "" >&2
	echo "       or build only the host's own target: scripts/build.sh <os>/<arch>" >&2
	exit 1
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_ABS="$( cd "$OUTPUT_DIR" && pwd )"

echo "Building ${BINARY_NAME} ${VERSION} (${COMMIT})"
echo "  config   ${CONFIG_NOTE}"
echo "  targets  ${TARGETS[*]}$( [ $# -gt 0 ] && echo "  (from the command line)" || echo "  (build.targets)" )"
echo "  output   ${OUTPUT_ABS}/  (build.output_dir)"
echo ""

INSTALLED_TARGETS=""
if command -v rustup >/dev/null 2>&1; then
	INSTALLED_TARGETS="$( rustup target list --installed 2>/dev/null || true )"
fi

ERROR_LOG="$( mktemp )"
trap 'rm -f "$ERROR_LOG"' EXIT

FAILED=()
for TARGET in "${TARGETS[@]}"; do
	TARGET_OS="${TARGET%%/*}"
	TARGET_ARCH="${TARGET##*/}"
	TRIPLE="$( triple_for "$TARGET" )"

	OUTPUT="${OUTPUT_DIR}/${BINARY_NAME}_${VERSION}_${TARGET_OS}_${TARGET_ARCH}"
	BUILT="target/${TRIPLE}/release/server"
	if [ "$TARGET_OS" = "windows" ]; then
		OUTPUT="${OUTPUT}.exe"
		BUILT="${BUILT}.exe"
	fi

	printf "  %-22s " "${TARGET}"

	# rustup only knows its own list; without rustup, cargo says what is missing.
	if [ -n "$INSTALLED_TARGETS" ] && ! grep -qx "$TRIPLE" <<< "$INSTALLED_TARGETS"; then
		echo "FAILED"
		echo "      the Rust target ${TRIPLE} is not installed: rustup target add ${TRIPLE}" >&2
		FAILED+=( "$TARGET" )
		continue
	fi

	if [ "$TRIPLE" = "$HOST_TRIPLE" ]; then
		BUILD_COMMAND=( cargo build )
	else
		BUILD_COMMAND=( cargo zigbuild )
	fi
	if BUILD_VERSION="$VERSION" BUILD_COMMIT="$COMMIT" BUILD_DATE="$BUILD_DATE" \
		BUILD_SKILL="$SKILL" BUILD_SKILL_COMMIT="$SKILL_COMMIT" \
		"${BUILD_COMMAND[@]}" --release --target-dir target --target "$TRIPLE" 2>"$ERROR_LOG" \
	   && cp "$BUILT" "$OUTPUT"; then
		SIZE="$( du -h "$OUTPUT" | cut -f1 | tr -d ' ' )"
		echo "ok  ${SIZE}  ${OUTPUT}"
	else
		echo "FAILED"
		sed 's/^/      /' "$ERROR_LOG" >&2
		FAILED+=( "$TARGET" )
	fi
done

# Checksums, so whoever receives a binary can confirm it is the one you built.
# Handing someone an executable is a trust decision; give them a way to check.
if command -v shasum >/dev/null 2>&1; then
	( cd "$OUTPUT_DIR" && shasum -a 256 "${BINARY_NAME}"_* > SHA256SUMS 2>/dev/null ) || true
elif command -v sha256sum >/dev/null 2>&1; then
	( cd "$OUTPUT_DIR" && sha256sum "${BINARY_NAME}"_* > SHA256SUMS 2>/dev/null ) || true
fi

echo ""
if [ ${#FAILED[@]} -gt 0 ]; then
	echo "Failed: ${FAILED[*]}" >&2
	exit 1
fi

cat <<NOTE
Done. ${OUTPUT_DIR}/ holds one self-contained binary per platform, plus
SHA256SUMS.

To run one (<os> and <arch> as in its file name):

  ./${OUTPUT_DIR}/${BINARY_NAME}_${VERSION}_<os>_<arch>

That is the whole command. No files need to sit beside it -- the frontend is
compiled in. Its one config file is ./config/config.yaml if there is one under
the directory it is started from, else ~/.config/mastodon/config.yaml,
which it creates on first run along with the rest of its state:

  ~/.config/mastodon/
    config.yaml     every setting; the owner can change most of them from
                    the Settings screen while it runs (mode 0600)
    secret.key      the key that encrypts the database (mode 0600)
    control.db      the control database
    instances/      one directory per instance: its app.db, storage/ and logs/

server.app_dir in that config.yaml moves the state somewhere else. Ask a
built binary where it is looking with:

  ./${BINARY_NAME} manage paths

Two things to pass on with any binary you hand someone:

  * Back up secret.key together with the databases (control.db and instances/).
    It is the key that encrypts them, so they are unreadable without it -- and
    either one alone is useless. config.yaml holds no secret.
  * server.secure_cookies must be true anywhere real, behind an HTTPS proxy.
    It defaults to true; set it false only for local http://localhost, or the
    browser will drop the session cookie and login will look like it silently
    does nothing.

The binary is also the admin CLI:

  ./${BINARY_NAME} manage list-users
  ./${BINARY_NAME} manage reissue-login --user-id 1
  ./${BINARY_NAME} version

If a static/ directory sits in the project directory (the folder holding
config/), or a language.yaml in the app directory, those are used instead of
the embedded copies -- which is what makes editing the frontend during
development work, and lets an operator reword the UI without a rebuild.
NOTE
