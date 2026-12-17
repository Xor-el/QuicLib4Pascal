#!/usr/bin/env bash
# Builds the peers of the direct interop matrix from their upstream release tags, which
# quic-interop-peers.json pins:
#   * ngtcp2's HTTP/0.9 client and server over aws-lc,
#   * OpenSSL's hq-interop client and server, and its command-line tool.
# usage: build-quic-peers.sh <work-dir> [ngtcp2|openssl|all]
# The programs land in <work-dir>/install/<peer>/bin, with a stamp naming the tags they came
# from; a peer whose stamp matches is not built again, so <work-dir>/install can be cached.
# Needs git, python3, a C and C++20 compiler, cmake, ninja, pkg-config, perl and the libev
# headers and static library. The programs need nothing but the C and C++ runtimes. Nothing is
# installed system-wide and nothing outside <work-dir> is written.
# The ngtcp2 pin, v1.15.1, follows the local build host: the example programs of the later
# releases tried, v1.21.0 and v1.26.0, do not compile with its gcc 11. CI's compiler is newer,
# and v1.26.0 has not been tried with it.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PEERS_JSON="$HERE/quic-interop-peers.json"
WORK="${1:?usage: build-quic-peers.sh <work-dir> [ngtcp2|openssl|all]}"
WHICH="${2:-all}"
mkdir -p "$WORK/src" "$WORK/build" "$WORK/install"
WORK="$(cd "$WORK" && pwd)"
JOBS="$(nproc 2>/dev/null || echo 2)"

pin() { # <source> <repository|tag>
  python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["sources"][sys.argv[2]][sys.argv[3]])' \
    "$PEERS_JSON" "$1" "$2"
}

# Prints the source folder of a pinned tag, cloning it first when it is not there.
fetch() { # <source> [submodule...]
  local name="$1" repository tag dir
  shift
  repository="$(pin "$name" repository)"
  tag="$(pin "$name" tag)"
  dir="$WORK/src/$name-$tag"
  if [ ! -d "$dir/.git" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "$repository" "$dir" >&2
  fi
  if [ "$#" -gt 0 ]; then
    git -C "$dir" submodule update -q --init --depth 1 -- "$@" >&2
  fi
  echo "source: $name $tag $(git -C "$dir" rev-parse HEAD)" >&2
  printf '%s\n' "$dir"
}

up_to_date() { # <peer> <stamp>
  [ -f "$WORK/install/$1/stamp" ] && [ "$(cat "$WORK/install/$1/stamp")" = "$2" ]
}

build_h09() { # <program> <source> <build> <deps> <unit...>
  local program="$1" source="$2" out="$3" deps="$4" unit objects=() includes=()
  shift 4
  mkdir -p "$out/h09/$program"
  includes=(-I"$source/lib/includes" -I"$out/lib/includes" -I"$source/crypto/includes"
    -I"$source/third-party" -I"$source/third-party/urlparse" -I"$source/examples" -I"$out"
    -I"$deps/include")
  for unit in "$@"; do
    "${CXX:-g++}" -std=gnu++20 -O2 -DWITH_EXAMPLE_BORINGSSL -DHAVE_CONFIG_H "${includes[@]}" \
      -c "$source/examples/$unit.cc" -o "$out/h09/$program/$unit.o"
    objects+=("$out/h09/$program/$unit.o")
  done
  for unit in urlparse/urlparse http-parser/http_parser; do
    "${CC:-gcc}" -O2 -DHAVE_CONFIG_H "${includes[@]}" -c "$source/third-party/$unit.c" \
      -o "$out/h09/$program/${unit##*/}.o"
    objects+=("$out/h09/$program/${unit##*/}.o")
  done
  "${CXX:-g++}" -O2 -o "$WORK/install/ngtcp2/bin/$program" "${objects[@]}" \
    "$out/crypto/boringssl/libngtcp2_crypto_boringssl.a" "$out/lib/libngtcp2.a" \
    "$deps/lib/libnghttp3.a" "$deps/lib/libssl.a" "$deps/lib/libcrypto.a" \
    -l:libev.a -lm -lpthread -ldl
}

build_ngtcp2() {
  local stamp aws nghttp3 ngtcp2 deps out
  stamp="aws-lc $(pin aws-lc tag), nghttp3 $(pin nghttp3 tag), ngtcp2 $(pin ngtcp2 tag), static"
  if up_to_date ngtcp2 "$stamp"; then
    echo "ngtcp2: up to date ($stamp)"
    return
  fi
  aws="$(fetch aws-lc)"
  nghttp3="$(fetch nghttp3 lib/sfparse)"
  ngtcp2="$(fetch ngtcp2 third-party/urlparse)"
  deps="$WORK/build/deps-$(pin ngtcp2 tag)"

  cmake -S "$aws" -B "$WORK/build/aws-lc-$(pin aws-lc tag)" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF -DBUILD_SHARED_LIBS=OFF -DDISABLE_GO=ON \
    -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX="$deps"
  cmake --build "$WORK/build/aws-lc-$(pin aws-lc tag)" --target install

  cmake -S "$nghttp3" -B "$WORK/build/nghttp3-$(pin nghttp3 tag)" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF \
    -DBUILD_TESTING=OFF -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX="$deps"
  cmake --build "$WORK/build/nghttp3-$(pin nghttp3 tag)" --target install

  out="$WORK/build/ngtcp2-$(pin ngtcp2 tag)"
  PKG_CONFIG_PATH="$deps/lib/pkgconfig" cmake -S "$ngtcp2" -B "$out" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DENABLE_SHARED_LIB=OFF -DENABLE_OPENSSL=OFF \
    -DENABLE_BORINGSSL=ON -DBUILD_TESTING=OFF -DCMAKE_PREFIX_PATH="$deps" \
    -DBORINGSSL_INCLUDE_DIR="$deps/include" -DCMAKE_DISABLE_FIND_PACKAGE_Libbrotlienc=ON \
    -DCMAKE_DISABLE_FIND_PACKAGE_Libbrotlidec=ON \
    -DBORINGSSL_LIBRARIES="$deps/lib/libssl.a;$deps/lib/libcrypto.a;pthread;dl"
  cmake --build "$out" --target ngtcp2_static ngtcp2_crypto_boringssl_static

  # the HTTP/0.9 programs speak hq-interop; the release's build files compile them over another
  # TLS library only, so they are compiled here from its unchanged sources
  mkdir -p "$WORK/install/ngtcp2/bin"
  build_h09 h09client "$ngtcp2" "$out" "$deps" h09client client_base debug util shared \
    tls_client_context_boringssl tls_client_session_boringssl tls_session_base_quictls \
    tls_shared_boringssl util_openssl
  build_h09 h09server "$ngtcp2" "$out" "$deps" h09server server_base debug util http shared \
    siphash tls_server_context_boringssl tls_server_session_boringssl tls_session_base_quictls \
    tls_shared_boringssl util_openssl
  printf '%s\n' "$stamp" > "$WORK/install/ngtcp2/stamp"
  echo "ngtcp2: built ($stamp)"
}

build_openssl() {
  local stamp source out demo
  stamp="openssl $(pin openssl tag), test client writes locally and can update keys"
  if up_to_date openssl "$stamp"; then
    echo "openssl: up to date ($stamp)"
    return
  fi
  source="$(fetch openssl)"
  out="$WORK/build/$(pin openssl tag)"
  mkdir -p "$out"
  demo=test/quic-openssl-docker/hq-interop
  # Two changes to the test client, from a clean copy each time:
  # it writes into /downloads, which only a container or root can make, so have it write into
  # its working folder; and with KEY_UPDATE set it asks for a key update once data arrives, as
  # later releases of the same program do, there being no other way to have this one ask.
  git -C "$source" checkout -q -- "$demo/quic-hq-interop.c"
  sed -i \
    -e 's|"/downloads/%s", req|"%s", req|' \
    -e '/BIO_write(outbiolist\[poll_idx\], buf, readbytes);/a { static int asked; if (!asked \&\& getenv("KEY_UPDATE") != NULL \&\& SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED)) { asked = 1; fprintf(stderr, "key update initiated\\n"); } }' \
    "$source/$demo/quic-hq-interop.c"
  if ! grep -q 'outfilename, REQ_STRING_SZ, "%s", req' "$source/$demo/quic-hq-interop.c" ||
    ! grep -q 'SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED)' "$source/$demo/quic-hq-interop.c"
  then
    echo "openssl: the test client could not be adapted" >&2
    exit 1
  fi
  (
    cd "$out"
    "$source/Configure" enable-hqinterop enable-sslkeylog no-shared no-docs no-module \
      --prefix="$WORK/install/openssl" --openssldir="$WORK/install/openssl/ssl"
    make -j "$JOBS" build_generated
    make -j "$JOBS" apps/openssl "$demo/quic-hq-interop" "$demo/quic-hq-interop-server"
  )
  mkdir -p "$WORK/install/openssl/bin"
  cp "$out/apps/openssl" "$out/$demo/quic-hq-interop" "$out/$demo/quic-hq-interop-server" \
    "$WORK/install/openssl/bin/"
  printf '%s\n' "$stamp" > "$WORK/install/openssl/stamp"
  echo "openssl: built ($stamp)"
}

case "$WHICH" in
  ngtcp2) build_ngtcp2 ;;
  openssl) build_openssl ;;
  all)
    build_ngtcp2
    build_openssl ;;
  *) echo "unknown peer: $WHICH" >&2; exit 2 ;;
esac
