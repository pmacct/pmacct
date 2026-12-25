#!/usr/bin/env python3
"""Check that nfacctd and sfacctd handle signals while they receive no data.

Run explicitly: ./check_collectors_idle_signals.py /path/to/src
Requires Python 3 and compiled nfacctd and sfacctd; no privileges are needed.
The daemons listen on 127.0.0.1 only and no external traffic is sent.
Runtime is about one minute. This standalone script is not collected by pytest.
"""

import argparse
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


# How long an idle daemon may take to act on a signal
TIMEOUT = 5


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(condition, seconds, message):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = condition()
        if result:
            return result
        time.sleep(0.1)
    raise AssertionError(message)


def children(pid):
    output = subprocess.run(["pgrep", "-P", str(pid)], stdout=subprocess.PIPE, universal_newlines=True).stdout
    return [int(child) for child in output.split()]


def netflow_v5():
    header = struct.pack("!HHIIIIBBH", 5, 1, 60000, int(time.time()), 0, 0, 0, 0, 0)
    record = struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", socket.inet_aton("192.0.2.1"),
                         socket.inet_aton("192.0.2.2"), bytes(4), 0, 0, 7, 700, 0, 1000,
                         1234, 80, 0, 0, 17, 0, 0, 0, 0, 0, 0)
    return header + record


def plugin_exit(process, port, output):
    os.kill(children(process.pid)[0], signal.SIGKILL)
    process.wait(timeout=TIMEOUT)


def sigterm(process, port, output):
    process.terminate()
    process.wait(timeout=TIMEOUT)


def receive_after_idle(process, port, output):
    time.sleep(3)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.sendto(netflow_v5(), ("127.0.0.1", port))
    wait_for(lambda: output.exists() and "192.0.2.1" in output.read_text(), 10, "flow was not collected")


CASES = (
    ("nfacctd", plugin_exit, False),
    ("nfacctd", sigterm, False),
    ("nfacctd", receive_after_idle, False),
    ("nfacctd", plugin_exit, True),
    ("nfacctd", sigterm, True),
    ("nfacctd", receive_after_idle, True),
    ("sfacctd", plugin_exit, False),
    ("sfacctd", sigterm, False),
)


def run_case(binary, check, templates_port):
    port = free_port()
    with tempfile.TemporaryDirectory(prefix="pmacct-idle-signals-") as directory:
        directory = Path(directory)
        output = directory / "flows.csv"
        config = directory / "daemon.conf"
        log = directory / "daemon.log"
        config.write_text(
            "daemonize: false\n"
            + binary.name + "_ip: 127.0.0.1\n"
            + binary.name + "_port: " + str(port) + "\n"
            + ("nfacctd_templates_port: " + str(free_port()) + "\n" if templates_port else "") +
            "plugins: print\n"
            "aggregate: src_host, dst_host\n"
            "print_output: csv\n"
            "print_refresh_time: 1\n"
            "print_output_file: " + str(output) + "\n"
            "print_output_file_append: true\n"
        )
        with log.open("w") as stream:
            process = subprocess.Popen([str(binary), "-f", str(config)], stdout=stream, stderr=stream,
                                       cwd=str(directory), start_new_session=True)
        try:
            wait_for(lambda: "waiting for" in log.read_text() and children(process.pid), 15, "daemon did not start")
            time.sleep(1)
            check(process, port, output)
        except BaseException:
            print(log.read_text(), file=sys.stderr, flush=True)
            raise
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", type=Path, help="directory with compiled nfacctd and sfacctd")
    args = parser.parse_args()
    failed = 0
    for daemon, check, templates_port in CASES:
        name = daemon + " " + check.__name__ + (" templates_port" if templates_port else "")
        try:
            run_case((args.directory / daemon).resolve(), check, templates_port)
        except (AssertionError, subprocess.TimeoutExpired) as error:
            print("FAIL {}: {}".format(name, error), flush=True)
            failed += 1
        else:
            print("PASS " + name, flush=True)
    print("{} passed; {} failed".format(len(CASES) - failed, failed), flush=True)
    return int(failed != 0)


if __name__ == "__main__":
    sys.exit(main())
