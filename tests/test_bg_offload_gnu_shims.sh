#!/usr/bin/env bash
# Run directly on Linux. No CI requests leave the local fixture.
set -euo pipefail

if [ "$(uname -s)" != Linux ]; then
  echo "SKIP: requires Linux"
  exit 0
fi

offload="$(dirname "${BASH_SOURCE[0]}")/../bin/bg-offload"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
fakebin="$scratch/bin"
tmp="$scratch/tmp"
repo="$scratch/repo"
mkdir "$fakebin" "$tmp" "$repo"

gnu_tools=(awk sed timeout readlink mktemp head tail wc date tr find grep sort sha256sum)
for name in "${gnu_tools[@]}"; do
  tool=$(type -P "$name")
  if [ "$name" = awk ]; then tool=$(type -P gawk || printf '%s\n' "$tool"); fi
  version=$(LC_ALL=C "$tool" --version </dev/null)
  [[ "${version%%$'\n'*}" == *GNU* ]] || { echo "requires GNU $name" >&2; exit 1; }
  ln -s "$tool" "$fakebin/$name"
done
for name in git chmod ln mkdir rm; do
  ln -s "$(type -P "$name")" "$fakebin/$name"
done

{
  printf '#!%s\nfor tool in' "$BASH"
  printf ' g%s' "${gnu_tools[@]}"
  # The generated stub expands tool when bg-offload invokes it.
  # shellcheck disable=SC2016
  printf '; do command -v "$tool" >/dev/null || exit 1; done\necho false\n'
} > "$fakebin/gh"
chmod +x "$fakebin/gh"
git -C "$repo" init -q
git -C "$repo" remote add origin https://github.com/test/repo

probe() {
  local platform="$1" missing="${2:-}" rc=0 output
  printf '#!%s\necho %s\n' "$BASH" "$platform" > "$fakebin/uname"
  chmod +x "$fakebin/uname"
  output=$(env -i HOME="$scratch" TMPDIR="$tmp" PATH="$fakebin" \
    BG_OFFLOAD_TESTING=1 BG_OFFLOAD_RUNNER="$fakebin/gh" \
    "$BASH" "$offload" --probe "$repo" 2>&1) || rc=$?
  if [ -z "$missing" ]; then
    [ "$rc" = 0 ] || { printf '%s\n' "$output" >&2; return 1; }
  else
    [[ "$rc" = 69 && "$output" == *"required tool '$missing' not found"* ]] || {
      printf 'Unexpected result (%s): %s\n' "$rc" "$output" >&2
      return 1
    }
  fi
  [ -z "$(ls -A "$tmp")" ] || { echo "offload leaked its scratch directory" >&2; return 1; }
}

probe Linux
probe Darwin gawk
rm -- "$fakebin/timeout"
printf '#!%s\necho "BusyBox timeout"\n' "$BASH" > "$fakebin/timeout"
chmod +x "$fakebin/timeout"
probe Linux gtimeout
echo "PASS: Linux shims, Darwin behavior, non-GNU rejection, and cleanup"
