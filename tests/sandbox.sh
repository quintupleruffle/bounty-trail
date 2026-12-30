#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d /tmp/bt.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/project/sandbox" "$tmp/project/.data/packets" \
    "$tmp/project/.data/capabilities" "$tmp/project/.data/broker_socket" "$tmp/bin"
chmod 700 "$tmp/project/.data" "$tmp/project/.data/packets" \
    "$tmp/project/.data/capabilities" "$tmp/project/.data/broker_socket"
cp "$root/sandbox/run-worker.sh" "$tmp/project/sandbox/run-worker.sh"
printf '%s\n' '{"synthetic":true}' > "$tmp/project/.data/packets/demo.json"
printf '%064d\n' 0 > "$tmp/project/.data/capabilities/demo.token"
chmod 600 "$tmp/project/.data/packets/demo.json" \
    "$tmp/project/.data/capabilities/demo.token"
if sh "$tmp/project/sandbox/run-worker.sh" example/worker:latest \
    "$tmp/project/.data/packets/demo.json" >/dev/null 2>&1; then
    echo "sandbox launcher accepted an unpinned image" >&2
    exit 1
fi
if python3 - "$tmp/project/.data/broker_socket/bounty-trail-broker.sock" <<'PY'
import socket, sys
sock = socket.socket(socket.AF_UNIX)
try:
    sock.bind(sys.argv[1])
except PermissionError:
    sys.exit(77)
sock.close()
PY
then
    chmod 600 "$tmp/project/.data/broker_socket/bounty-trail-broker.sock"
    :
else
    status=$?
    if [ "$status" -eq 77 ]; then
        echo "sandbox launcher test skipped: Unix sockets are blocked here" >&2
        exit 0
    fi
    exit "$status"
fi
cat > "$tmp/bin/docker" <<'SH'
#!/bin/sh
printf '%s\n' "$@" > "$DOCKER_CAPTURE"
SH
chmod +x "$tmp/bin/docker"

image="example/worker@sha256:$(printf '%064d' 0)"
DOCKER_CAPTURE="$tmp/docker-args" PATH="$tmp/bin:$PATH" \
    sh "$tmp/project/sandbox/run-worker.sh" "$image" \
    "$tmp/project/.data/packets/demo.json"
python3 - "$tmp/docker-args" "$image" "$tmp/project" <<'PY'
import sys
import os
args = open(sys.argv[1]).read().splitlines()
for flag in ('--network=none', '--read-only', '--cap-drop=ALL',
             '--security-opt=no-new-privileges', '--pull=never',
             '--entrypoint=/worker'):
    assert flag in args, flag
assert '--privileged' not in args
assert '--user=' + str(os.getuid()) + ':' + str(os.getgid()) in args
assert args[-2:] == [sys.argv[2], '/work/packet.json']
mounts = [arg for arg in args if arg.startswith('type=bind,')]
project = os.path.realpath(sys.argv[3])
assert mounts == [
    f'type=bind,source={project}/.data/packets/demo.json,'
    'target=/work/packet.json,readonly',
    f'type=bind,source={project}/.data/capabilities/demo.token,'
    'target=/run/bounty-trail/capability,readonly',
    f'type=bind,source={project}/.data/broker_socket,'
    'target=/run/bounty-trail-socket,readonly',
]
PY
local_image="sha256:$(printf '%064d' 1)"
DOCKER_CAPTURE="$tmp/docker-args" PATH="$tmp/bin:$PATH" \
    sh "$tmp/project/sandbox/run-worker.sh" "$local_image" \
    "$tmp/project/.data/packets/demo.json"
python3 - "$tmp/docker-args" "$local_image" <<'PY'
import sys
assert open(sys.argv[1]).read().splitlines()[-2:] == [sys.argv[2], '/work/packet.json']
PY
chmod 644 "$tmp/project/.data/packets/demo.json"
if DOCKER_CAPTURE="$tmp/docker-args" PATH="$tmp/bin:$PATH" \
    sh "$tmp/project/sandbox/run-worker.sh" "$image" \
    "$tmp/project/.data/packets/demo.json" >/dev/null 2>&1; then
    echo "sandbox launcher accepted a readable packet" >&2
    exit 1
fi
