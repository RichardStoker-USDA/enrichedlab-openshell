#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 Richard Stoker
# SPDX-License-Identifier: Apache-2.0
#
# Derive a matching C++ compiler wrapper from the Linux C compiler wrapper exported by upstream's
# nix develop shell (nix/toolchain/linux.nix), without patching upstream Nix files or breaking the
# upstream Cachix cache. Used when building vendored Z3 5.3.3 (--features vendored-z3) so CMake
# compiles C++ against Nix's glibc-2.28 sysroot instead of the host runner's newer /usr/bin/g++.

set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <linux-target-triple> <output-wrapper-path>" >&2
  exit 2
fi

triple=$1
out=$2
cc_var="CC_${triple//-/_}"
cc_wrapper=${!cc_var:-}

if [[ -z $cc_wrapper || ! -r $cc_wrapper ]]; then
  echo "error: ${cc_var} is not set to a readable compiler wrapper inside nix develop" >&2
  exit 1
fi

python3 - "$cc_wrapper" "$out" <<'PY'
import os
import re
import sys

cc_wrapper, out_path = sys.argv[1], sys.argv[2]
with open(cc_wrapper, "r", encoding="utf-8") as fh:
    text = fh.read()

match = re.search(r"(?m)^exec\s+(\S+)", text)
if not match:
    sys.exit(f"error: could not locate exec compiler path in {cc_wrapper}")

gcc_path = match.group(1)
if not gcc_path.endswith("gcc"):
    sys.exit(f"error: expected gcc compiler path in {cc_wrapper}, got {gcc_path}")

gxx_path = gcc_path[:-3] + "g++"
if not os.access(gxx_path, os.X_OK):
    sys.exit(f"error: matching g++ compiler not executable at {gxx_path}")

updated = text[:match.start(1)] + gxx_path + text[match.end(1):]
# Place sysroot C headers after GCC's built-in C++ headers so #include_next <stdlib.h> resolves.
updated = re.sub(r"-isystem([^'\"\s]*/usr/include)", r"-idirafter\1", updated)

os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(updated)
os.chmod(out_path, 0o755)
PY

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

cat >"$tmpdir/probe.cpp" <<'CPP'
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>

int main() {
  std::timed_mutex mu;
  auto ptr = std::make_shared<int>(std::stoi("0"));
  return mu.try_lock() ? (mu.unlock(), *ptr) : 1;
}
CPP

"$out" -std=c++17 -c "$tmpdir/probe.cpp" -o "$tmpdir/probe.o"
"$out" "$tmpdir/probe.o" -pthread -o "$tmpdir/probe"

printf '%s\n' "$out"
