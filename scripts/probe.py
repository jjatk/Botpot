"""Probe every sensor from the outside, the way an attacker's scanner would.

Expected: 2222 (Cowrie SSH) and 2223 (Cowrie Telnet) open; 22 and 23 closed, because the
VM's real sshd is off and the security group only allows 2222-2223. Runs nmap too when it
is installed (https://nmap.org/download).

    python scripts/probe.py               # sensor IPs from `terraform output`
    python scripts/probe.py 54.1.2.3      # or give IPs yourself
"""

import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path

INFRA = Path(__file__).resolve().parent.parent / "infrastructure"
EXPECTED = {22: False, 23: False, 2222: True, 2223: True}


def sensor_ips():
    terraform = shutil.which("terraform")
    if not terraform:
        sys.exit("terraform not found; pass sensor IPs as arguments instead")
    out = subprocess.run([terraform, f"-chdir={INFRA}", "output", "-json", "sensors"],
                         capture_output=True, text=True, check=True).stdout
    return {region: s["public_ip"] for region, s in json.loads(out).items()}


def is_open(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=4) as sock:
            if port == 2222:
                sock.settimeout(4)
                return True, sock.recv(64).decode(errors="replace").strip()
            return True, ""
    except OSError:
        return False, ""


def main():
    targets = {ip: ip for ip in sys.argv[1:]} if len(sys.argv) > 1 else sensor_ips()
    ok = True
    for name, ip in targets.items():
        print(f"\n== {name} ({ip})")
        for port, want_open in EXPECTED.items():
            got_open, banner = is_open(ip, port)
            verdict = "OK " if got_open == want_open else "BAD"
            ok &= got_open == want_open
            print(f"  [{verdict}] port {port:<5} {'open' if got_open else 'closed/filtered':<16} "
                  f"(expected {'open' if want_open else 'closed'}) {banner}")
        if shutil.which("nmap"):
            ports = ",".join(str(p) for p in EXPECTED)
            subprocess.run(["nmap", "-Pn", "-sV", "-p", ports, ip])
    print("\nAll sensors look right." if ok else "\nSomething is exposed that shouldn't be (or Cowrie is down).")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
