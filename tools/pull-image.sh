#!/bin/sh
# Pull a container image, asking again after a registry's refusal for too
# many requests, as its answer (HTTP 429) asks:
#
#     tools/pull-image.sh IMAGE
#
# Registries limit anonymous pulls by address, per second or per hour, and
# CI runners share their addresses, so a pull is at times refused for
# others' pulls. Asked again 10, 30, 60 and 120 s later; any other failure
# ends it at once. Run as `sudo` where docker needs it.
set -u
image=$1
for wait in 10 30 60 120 end; do
    if out=$(docker pull -q "$image" 2>&1); then
        exit 0
    fi
    echo "$out" >&2
    case $out in
    *toomanyrequests*) ;;
    *) exit 1 ;;
    esac
    [ "$wait" = end ] && exit 1
    echo "pull of $image refused for too many requests: asked again in $wait s" >&2
    sleep "$wait"
done
