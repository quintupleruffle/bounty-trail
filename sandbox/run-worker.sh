#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: run-worker.sh <image@sha256:digest|sha256:local-image-id> <packet.json>" >&2
    exit 1
fi

image=$1
packet_input=$2
case "$image" in
    sha256:*) image_name=local; digest=${image#sha256:} ;;
    *@sha256:*) image_name=${image%@sha256:*}; digest=${image##*@sha256:} ;;
    *) echo "worker image needs a pinned sha256 digest or local image ID" >&2; exit 1 ;;
esac
if [ -z "$image_name" ] || [ "${#digest}" -ne 64 ]; then
    echo "worker image needs a pinned sha256 digest" >&2
    exit 1
fi
case "$image_name" in
    *[!A-Za-z0-9._/:-]* | -* )
        echo "invalid worker image name" >&2
        exit 1 ;;
esac
case "$digest" in
    *[!0123456789abcdef]* )
        echo "invalid worker image digest" >&2
        exit 1 ;;
esac

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case "$root" in
    *,* ) echo "worker path cannot contain a comma" >&2; exit 1 ;;
esac
if [ -L "$root/.data" ] || [ -L "$root/.data/packets" ] ||
   [ -L "$root/.data/capabilities" ] || [ -L "$root/.data/live_packets" ] ||
   [ -L "$root/.data/live_capabilities" ] || [ -L "$root/.data/broker_socket" ]; then
    echo "worker data directories cannot be symlinks" >&2
    exit 1
fi
packet_dir=$(CDPATH= cd -- "$(dirname -- "$packet_input")" && pwd -P)
packet_name=$(basename -- "$packet_input")
case "$packet_name" in
    '' | *[!A-Za-z0-9._-]* )
        echo "invalid packet name" >&2
        exit 1 ;;
esac
case "$packet_name" in
    *.json ) ;;
    * ) echo "worker packet must be JSON" >&2; exit 1 ;;
esac
packet="$packet_dir/$packet_name"
if [ ! -f "$packet" ] || [ -L "$packet" ]; then
    echo "packet must be a regular private file" >&2
    exit 1
fi
case "$packet_dir" in
    "$root/.data/packets")
        execution_mode=simulated
        capability_dir="$root/.data/capabilities" ;;
    "$root/.data/live_packets")
        execution_mode=live
        capability_dir="$root/.data/live_capabilities" ;;
    *) echo "packet must be in .data/packets or .data/live_packets" >&2; exit 1 ;;
esac
capability="$capability_dir/${packet_name%.json}.token"
if [ ! -f "$capability" ] || [ -L "$capability" ]; then
    echo "private worker capability is missing" >&2
    exit 1
fi
if [ ! -r "$packet" ] || [ ! -r "$capability" ]; then
    echo "worker packet and capability must be readable by this user" >&2
    exit 1
fi

socket_dir="$root/.data/broker_socket"
socket="$socket_dir/bounty-trail-broker.sock"
if [ ! -S "$socket" ] || [ -L "$socket" ]; then
    echo "local broker socket is missing" >&2
    exit 1
fi
if [ ! -w "$socket" ]; then
    echo "local broker socket must be accessible to this user" >&2
    exit 1
fi
file_mode() {
    stat -f '%Lp' "$1" 2>/dev/null || stat -c '%a' "$1" 2>/dev/null
}
file_owner() {
    stat -f '%u' "$1" 2>/dev/null || stat -c '%u' "$1" 2>/dev/null
}
worker_uid=$(id -u)
worker_gid=$(id -g)
if [ "$worker_uid" -eq 0 ]; then
    echo "run the worker launcher as a non-root user" >&2
    exit 1
fi
for directory in "$root/.data" "$packet_dir" "$capability_dir" "$socket_dir"; do
    if [ "$(file_mode "$directory")" != 700 ] ||
       [ "$(file_owner "$directory")" != "$worker_uid" ]; then
        echo "worker data directories must be owned by this user and mode 700" >&2
        exit 1
    fi
done
for private_file in "$packet" "$capability" "$socket"; do
    if [ "$(file_mode "$private_file")" != 600 ] ||
       [ "$(file_owner "$private_file")" != "$worker_uid" ]; then
        echo "worker files and socket must be owned by this user and mode 600" >&2
        exit 1
    fi
done
if ! command -v docker >/dev/null 2>&1; then
    echo "Docker is needed to run the worker sandbox" >&2
    exit 1
fi

container_name=${BOUNTY_TRAIL_CONTAINER_NAME:-bounty-trail-worker-$$}
case "$container_name" in
    bounty-trail-*) ;;
    *) echo "invalid worker container name" >&2; exit 1 ;;
esac
case "$container_name" in
    *[!A-Za-z0-9_.-]*) echo "invalid worker container name" >&2; exit 1 ;;
esac

exec docker run --rm -i --name="$container_name" --pull=never --network=none --read-only \
    --cap-drop=ALL --security-opt=no-new-privileges \
    --pids-limit=64 --memory=256m --cpus=1 --user="$worker_uid:$worker_gid" \
    --tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m \
    --mount "type=bind,source=$packet,target=/work/packet.json,readonly" \
    --mount "type=bind,source=$capability,target=/run/bounty-trail/capability,readonly" \
    --mount "type=bind,source=$socket_dir,target=/run/bounty-trail-socket,readonly" \
    --workdir=/work --env HOME=/tmp \
    --env BOUNTY_TRAIL_BROKER_SOCKET=/run/bounty-trail-socket/bounty-trail-broker.sock \
    --env BOUNTY_TRAIL_CAPABILITY_FILE=/run/bounty-trail/capability \
    --env BOUNTY_TRAIL_EXECUTION_MODE="$execution_mode" \
    --entrypoint=/worker "$image" /work/packet.json
