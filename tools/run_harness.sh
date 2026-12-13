#!/bin/sh
# Build + run harness against a liboqs install.
# Env: OQS_PREFIX (default $HOME/_oqs). CI builds liboqs minimal and sets it.
set -eu
OQS_PREFIX="${OQS_PREFIX:-$HOME/_oqs}"
cd "$(dirname "$0")/.."
cc -O2 -std=c11 -Wall -Wextra -I"$OQS_PREFIX/include" tools/harness.c \
   -L"$OQS_PREFIX/lib" -Wl,-rpath,"$OQS_PREFIX/lib" -loqs -lcrypto -o /tmp/qmr-harness
/tmp/qmr-harness
