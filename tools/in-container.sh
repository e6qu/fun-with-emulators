#!/usr/bin/env bash
# Run a command as root in a privileged container of Ubuntu, with packages
# installed there by apt:
#
#     tools/in-container.sh [-v DIR]... [-p PACKAGE]... -- COMMAND [ARG]...
#
# What needs root on a Linux host (programs installed, Podman's containers
# as root, `chroot` and its mounts) runs so for a user of no privilege on
# the host but the docker group's (CI's runners' user). The image is Docker's official
# Ubuntu image of the host's own release, from its AWS mirror (Docker Hub
# refuses anonymous pulls from CI runners' shared addresses), pulled as
# tools/pull-image.sh asks again: the host's docker CLI runs in it, and
# what apt installs is the host distribution's build.
#
# The container is privileged: its root is root as on the host, with every
# capability, mounts and namespaces of its own to make, and no seccomp
# filter or AppArmor profile on its calls, so a benchmark run in it makes
# the host kernel's calls as it does natively. It has the host's network,
# IPC and cgroup namespaces: the host's loopback, /dev/shm and System V
# IPC, and Podman's cgroups made in the host's hierarchy, as root's are on
# the host. The working directory, /tmp and each DIR are at the same paths
# inside as here, and Docker's socket and CLI are there: a docker call made
# inside starts a container beside this one, in which those paths (a
# temporary directory under /tmp among them) mean the same.
set -euo pipefail
usage() {
    echo "usage: tools/in-container.sh [-v DIR]... [-p PACKAGE]... -- COMMAND [ARG]..." >&2
    exit 2
}
here=$(cd "$(dirname "$0")" && pwd)
mounts=()
packages=()
while getopts v:p: opt; do
    case $opt in
    v)
        dir=$(cd "$OPTARG" && pwd)
        # (Mounted already.)
        case $dir in
        "$PWD" | /tmp) ;;
        *) mounts+=(-v "$dir:$dir") ;;
        esac
        ;;
    p) packages+=("$OPTARG") ;;
    *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || usage

. /etc/os-release
if [ "$ID" != ubuntu ]; then
    echo "in-container.sh: needs an Ubuntu host (this is $ID): its docker CLI runs in the container" >&2
    exit 1
fi
image=public.ecr.aws/docker/library/ubuntu:$VERSION_ID
docker image inspect "$image" >/dev/null 2>&1 || "$here/pull-image.sh" "$image"
docker=$(command -v docker)

exec docker run --rm --privileged --network host --ipc host --cgroupns host \
    -v "$PWD:$PWD" -w "$PWD" -v /tmp:/tmp "${mounts[@]}" \
    -v /var/run/docker.sock:/var/run/docker.sock -v "$docker:/usr/local/bin/docker:ro" \
    -e DEBIAN_FRONTEND=noninteractive -e "PACKAGES=${packages[*]}" \
    "$image" sh -euc '
        if [ -n "$PACKAGES" ]; then
            apt-get update -q
            apt-get install -qy $PACKAGES
        fi
        exec "$@"' sh "$@"
