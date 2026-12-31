#!/bin/sh
# fwe beside a Linux VM and native macOS, on this Mac: the benchmarks of
# run.py (`linux`) in a Linux VM (Lima, on Apple's Virtualization
# framework), then under fwe and natively (`macos`), in one table with
# fwe's ratio to each and fwe's share of the programs that compute.
#
# Needs Lima, Homebrew's builds the native side runs and the Mac's Vulkan
# driver:
#     brew install lima llvm@22 python@3.14 sqlite git xz openjdk@25 node@24 \
#         luajit postgresql@18 xorg-server molten-vk vulkan-tools vulkan-headers
# Run from the repository: sh tools/bench/vm.sh. The VM (fwe-bench) is
# kept, stopped, for the next run; `limactl delete fwe-bench` removes it.
# A Linux VM is a hypervisor client: not while fwe's VM tests run.
#
# Lima provisions the VM as its root at each boot: Docker and GCC
# installed, the VM's user in the docker group. In it the benchmarks run
# as CI runs them, as root in a privileged container (tools/in-container.sh,
# Xvfb installed there). A fwe-bench made by a vm.sh without that
# provisioning is refused: `limactl delete fwe-bench`, then run again.
#
# `--fwe-vm` adds a column of the same benchmarks under fwe's own VM
# backend (`fwe --vm`), signed with the hypervisor entitlement for it, run
# after the Linux VM has stopped. Misusing the hypervisor can bring a Mac
# down (docs/hypervisor.md): run it only on a Mac whose crash costs
# nothing, with no other hypervisor client (Lima, Podman's krunkit, UTM,
# Docker Desktop) running.
set -eu
fwe_vm=false
for arg in "$@"; do
    case "$arg" in
        --fwe-vm) fwe_vm=true ;;
        *) echo "vm.sh: unknown argument $arg" >&2; exit 2 ;;
    esac
done
repo=$(cd "$(dirname "$0")/../.." && pwd)
out=/tmp/lima/fwe-bench
vm=fwe-bench
cd "$repo"
command -v limactl >/dev/null || { echo "vm.sh: needs Lima (brew install lima)" >&2; exit 1; }
mkdir -p "$out"

# The VM: Ubuntu, all of the Mac's cores, 8 GiB. Lima shares the home
# directory read-only (the repository) and /tmp/lima writable (the results).
# Its provisioning, which Lima runs as root at each boot: a string of the
# yq expression below, so no double quote or backslash in it; Lima fills
# in {{.User}}.
provision='#!/bin/sh
set -eu
if ! command -v docker >/dev/null || ! command -v gcc >/dev/null; then
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -qy docker.io gcc
fi
usermod -aG docker {{.User}}'
if ! limactl list -q | grep -qx "$vm"; then
    limactl create --name="$vm" --cpus="$(sysctl -n hw.ncpu)" --memory=8 --tty=false \
        --set ".provision += [{\"mode\": \"system\", \"script\": \"$provision\"}]" template://default
fi
limactl start "$vm"
# A session of its own (`--reconnect`), not one opened before the first
# boot's provisioning put the user in the docker group.
limactl shell --reconnect --workdir "$repo" "$vm" sh -euc "
    command -v docker >/dev/null && command -v gcc >/dev/null && id -nG | grep -qw docker || {
        echo 'vm.sh: $vm lacks the provisioning of this vm.sh: limactl delete $vm, then run again' >&2
        exit 1
    }
    gcc -O2 -static-pie -o $out/bench guests/c/bench.c
    gcc -O2 -static-pie -Wl,-z,max-page-size=4096 -o $out/bench-4k guests/c/bench.c
    # Docker's official Alpine image, from its AWS mirror (as in CI).
    docker run --rm -v $repo:/w:ro -v $out:/out -w /w public.ecr.aws/docker/library/alpine:3.24 sh -c \
        'apk add -q gcc musl-dev vulkan-headers && gcc -O2 -o /out/vkbench tools/bench/vkbench.c'
    tools/in-container.sh -p python3 -p curl -p ca-certificates -p xvfb -- python3 tools/bench/run.py linux \
        --bench $out/bench --cache $out/cache --roots $out/roots --xvfb /usr/bin/Xvfb --out $out/linux-vm.json
    # fwe's Wine, for the Windows program's rows.
    python3 tools/wine/build.py $out/cache $out/roots $out/wine
"
limactl stop "$vm"

# The same Linux build under fwe, its source natively.
cargo build --release -p fwe
clang -O2 -Wno-deprecated-declarations -o "$out/bench-mac" guests/c/bench.c
clang -O2 -I"$(brew --prefix)/include" -o "$out/vkbench-mac" tools/bench/vkbench.c
with_vm=""
if $fwe_vm; then
    # Every program in fwe's VM: fwe signed for the hypervisor, called
    # with `--vm` (its budgets against macOS are not this run's to keep).
    codesign --sign - --entitlements hypervisor.entitlements --force target/release/fwe
    printf '#!/bin/sh\nexec "%s" --vm "$@"\n' "$repo/target/release/fwe" > "$out/fwe-vm"
    chmod +x "$out/fwe-vm"
    python3 tools/bench/run.py macos --fwe "$out/fwe-vm" --bench "$out/bench" --bench-4k "$out/bench-4k" \
        --native "$out/bench-mac" --brew "$(brew --prefix)" --wine "$out/wine" --cache target/bench-cache \
        --roots target/bench-roots --xvfb "$(brew --prefix)/bin/Xvfb" --vkbench "$out/vkbench" \
        --vkbench-native "$out/vkbench-mac" --no-gpu --out "$out/macos-vm.json" || true
    with_vm="--fwe-vm $out/macos-vm.json"
fi
# shellcheck disable=SC2086 # `with_vm` is two words or none
python3 tools/bench/run.py macos --fwe target/release/fwe --bench "$out/bench" --bench-4k "$out/bench-4k" \
    --native "$out/bench-mac" --brew "$(brew --prefix)" --wine "$out/wine" --cache target/bench-cache \
    --roots target/bench-roots --xvfb "$(brew --prefix)/bin/Xvfb" --vkbench "$out/vkbench" \
    --vkbench-native "$out/vkbench-mac" \
    --linux-vm "$out/linux-vm.json" $with_vm --out "$out/macos.json"
