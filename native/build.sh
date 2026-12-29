#!/usr/bin/env bash
# Link the actual apps/openssl objects together with the static providers.
# Only calls from this relocatable object are redirected, never those of GPUI,
# the SQLite library, Rust's runtime, or the host's C library.
set -euo pipefail
cache=$1
out=$2
src=$(cd "$(dirname "$0")" && pwd)
release=openssl-4.1.1
sha=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
case "$(uname -m)" in
    x86_64) platform=linux-x86_64 ;;
    aarch64) platform=linux-aarch64 ;;
    *) exit 1 ;;
esac
mkdir -p "$cache" "$out"
exec 9>"$cache/.build.lock"
flock 9
tarball=${ALTASCI_OPENSSL_TARBALL:-"$cache/$release.tar.gz"}
if [[ ! -f "$tarball" ]]; then
    if [[ -n "${ALTASCI_OPENSSL_TARBALL:-}" ]]; then
        echo "OpenSSL tarball does not exist: $tarball" >&2
        exit 1
    fi
    curl --fail --silent --show-error --location --retry 3 --proto '=https' \
        "https://github.com/openssl/openssl/releases/download/$release/$release.tar.gz" \
        -o "$tarball.part"
    mv "$tarball.part" "$tarball"
fi
printf '%s  %s\n' "$sha" "$tarball" | sha256sum --check
tarball=$(realpath "$tarball")
cd "$cache"
stamp="$release-$platform-$(sha256sum "$src/build.sh" | cut -c 1-12)"
if [[ ! -f "$stamp.o" ]]; then
    build=$(mktemp -d "$cache/build.XXXXXXXX")
    trap 'rm -rf -- "$build"' EXIT
    tar -xzf "$tarball" -C "$build" --strip-components=1
    (
        cd "$build"
        ./Configure "$platform" no-shared no-module no-dso no-tests \
            --prefix=/altasci --openssldir=/etc/ssl -fPIC -fstack-protector-strong -fvisibility=hidden
        jobs=${NUM_JOBS:-4}
        if ((jobs > 6)); then jobs=6; fi
        make -j"$jobs" build_generated
        make -j"$jobs" apps/openssl
        ld -r -o combined.o apps/openssl-bin-*.o apps/lib/openssl-bin-*.o \
            apps/libapps.a libssl.a libcrypto.a
        mv combined.o "$cache/$stamp.o"
    ) >"$cache/openssl-build.log"
fi
objcopy --redefine-syms="$src/redirect.txt" "$stamp.o" "$out/openssl.o"
cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -fvisibility=hidden \
    -D_FORTIFY_SOURCE=2 -fstack-protector-strong -c "$src/worker.c" -o "$out/worker.o"
ar rcs "$out/libaltasci_ssl.a" "$out/worker.o" "$out/openssl.o"
