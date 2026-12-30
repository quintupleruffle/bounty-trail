from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading


SOURCE = Path(__file__).resolve().parent.parent


def main():
    image = subprocess.run(
        ["docker", "image", "inspect", "bounty-trail-probe:local", "--format", "{{.Id}}"],
        check=True, capture_output=True, text=True).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="bt-", dir="/tmp") as directory:
        root = Path(directory)
        sandbox = root / "sandbox"
        sandbox.mkdir()
        shutil.copy2(SOURCE / "sandbox" / "run-worker.sh", sandbox / "run-worker.sh")
        data = root / ".data"
        packets = data / "packets"
        capabilities = data / "capabilities"
        socket_dir = data / "broker_socket"
        for path in (data, packets, capabilities, socket_dir):
            path.mkdir(mode=0o700)
        packet = packets / "probe-A1.json"
        packet.write_text('{"synthetic":true}\n')
        capability = capabilities / "probe-A1.token"
        capability.write_text("0" * 64 + "\n")
        for path in (packet, capability):
            path.chmod(0o600)
        sock = socket.socket(socket.AF_UNIX)
        socket_path = socket_dir / "bounty-trail-broker.sock"
        try:
            sock.bind(str(socket_path))
            socket_path.chmod(0o600)
            sock.listen(1)
            errors = []
            def reply():
                try:
                    sock.settimeout(10)
                    connection, _ = sock.accept()
                    with connection:
                        assert connection.recv(100) == b"PING\n"
                        connection.sendall(b"PONG\n")
                except Exception as error:
                    errors.append(error)
            server = threading.Thread(target=reply)
            server.start()
            run = subprocess.run(
                ["sh", str(sandbox / "run-worker.sh"), image, str(packet)],
                check=False, capture_output=True, text=True, timeout=20)
            server.join(timeout=11)
            assert not server.is_alive() and not errors, errors
            if run.returncode != 0:
                raise AssertionError(run.stderr.strip() or run.stdout.strip())
            assert run.stdout.strip() == "offline worker mount probe passed", run.stdout
        finally:
            sock.close()
            socket_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
