#!/usr/bin/env bash
# Runs the same scenarios through this plugin, cpa-reductant and cpa-masking and
# prints one table. See README.md in this directory.
#
#   compare/run.sh              table on stdout, sources in a temporary directory
#   WORK=~/compare-work compare/run.sh   keep sources, modules and build cache
#
# Override what is compared with PLUGIN_REF, REDUCTANT_REF, MAGPIE_REF and
# MASKING_REF, the container engine with ENGINE and the image with IMAGE.
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)

PLUGIN_REF=${PLUGIN_REF:-HEAD}
REDUCTANT_REF=${REDUCTANT_REF:-0e22abfcf59de2cb1ab86a6af6637554ecca0b85}
# The Magpie commit cpa-reductant pins in its sources.json; move both together.
MAGPIE_REF=${MAGPIE_REF:-d6f224b544d2d48613c9e9dcd8c6a7697589e0ce}
MASKING_REF=${MASKING_REF:-17c557def3e582ba52d09419530ac2f13e728922}
ENGINE=${ENGINE:-podman}
IMAGE=${IMAGE:-docker.io/library/golang:1.26-bookworm}

if [[ -z ${WORK:-} ]]; then
  WORK=$(mktemp -d "${TMPDIR:-/tmp}/compare-XXXXXX")
  tmp=$WORK
  trap 'rm -rf -- "$tmp"' EXIT
fi
# A directory of its own below WORK, so that nothing else there is touched.
mkdir -p "$WORK/cpa-compare"
WORK=$(cd -- "$WORK/cpa-compare" && pwd)
echo "working in $WORK" >&2

# Every source tree is made afresh; only modules and build caches are kept.
rm -rf -- "$WORK/src"
mkdir -p "$WORK/src/pseudonymizer" "$WORK/mod" "$WORK/log"

fetch() { # url commit directory
  git init -q "$3"
  git -C "$3" fetch -q --depth 1 "$1" "$2"
  git -C "$3" checkout -q FETCH_HEAD
}

git -C "$repo" archive "$PLUGIN_REF" | tar -x -C "$WORK/src/pseudonymizer"
fetch https://github.com/ygq-future/cpa-masking "$MASKING_REF" "$WORK/src/masking" &
fetch https://github.com/Moraxyc/cpa-reductant "$REDUCTANT_REF" "$WORK/src/reductant" &
fetch https://github.com/yetone/magpie "$MAGPIE_REF" "$WORK/magpie.$$" &
for job in $(jobs -p); do wait "$job"; done

# What cpa-reductant's scripts/prepare.sh does: Magpie with its patches, where
# go.mod expects it.
mkdir -p "$WORK/src/reductant/.cache"
mv "$WORK/magpie.$$" "$WORK/src/reductant/.cache/magpie"
for patch in "$WORK"/src/reductant/patches/magpie/*.patch; do
  git -C "$WORK/src/reductant/.cache/magpie" apply "$patch"
done

plant() { # name package directory
  sed "s/^package PKG\$/package $2/" "$here/probe_common.go.txt" >"$WORK/src/$1/$3/zz_probe_common_test.go"
  cp "$here/adapter_$1.go.txt" "$WORK/src/$1/$3/zz_probe_adapter_test.go"
}
plant pseudonymizer main .
plant reductant engine internal/engine
plant masking masking internal/masking

in_container() { # name, extra engine options up to --, command
  local name=$1 opts=()
  shift
  while [[ $1 != -- ]]; do opts+=("$1"); shift; done
  shift
  mkdir -p "$WORK/build-$name"
  "$ENGINE" run --rm "${opts[@]}" \
    -e GOFLAGS="-mod=mod -modcacherw" -e GOTOOLCHAIN=local \
    -v "$WORK/mod:/go/pkg/mod:z" -v "$WORK/build-$name:/root/.cache:Z" \
    -v "$WORK/src/$name:/src:Z" -w /src "$IMAGE" "$@"
}

# Modules are fetched with the network on, one tree after the other because they
# share the cache. No code of the plugins runs in this step.
for name in pseudonymizer reductant masking; do
  in_container "$name" -- go mod download
done

# The plugins' code runs without a network.
probe() { # name directory
  in_container "$1" --network none -- go test -v -count=1 -run '^TestZZProbe$' "$2" >"$WORK/log/$1.txt" 2>&1
}
declare -A job
probe pseudonymizer . & job[pseudonymizer]=$!
probe reductant ./internal/engine & job[reductant]=$!
probe masking ./internal/masking & job[masking]=$!
failed=0
for name in pseudonymizer reductant masking; do
  if ! wait "${job[$name]}"; then
    echo "the test of $name failed:" >&2
    grep -v 'PROBE|' "$WORK/log/$name.txt" | tail -20 >&2
    failed=1
  fi
done
[[ $failed == 0 ]] || exit 1

echo "pseudonymizer $(git -C "$repo" rev-parse --short "$PLUGIN_REF"), cpa-reductant ${REDUCTANT_REF:0:7}, cpa-masking ${MASKING_REF:0:7}"
echo
python3 -I "$here/matrix.py" "$WORK/log/pseudonymizer.txt" "$WORK/log/reductant.txt" "$WORK/log/masking.txt"
