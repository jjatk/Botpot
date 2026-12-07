"""Probe every sensor from the outside, the way an attacker's scanner would.

Expected: Cowrie answers on 2222 (SSH) and 2223 (Telnet). Ports 22 and 23 are closed, because
the VM's real sshd is off and the security group blocks them, unless expose_standard_ports is on.
Then they are open too, and 22 must send the same fake banner as 2222: that shows it is Cowrie,
not a real SSH server. Runs nmap too when it is installed (https://nmap.org/download).

    python scripts/probe.py                             # sensors from `terraform output`
    python scripts/probe.py 54.1.2.3                    # or give IPs yourself
    python scripts/probe.py --standard-ports 54.1.2.3   # ...of sensors with 22/23 exposed
"""

import argparse
import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path

INFRA = Path(__file__).resolve().parent.parent / "infrastructure"
PORTS = (22, 23, 2222, 2223)
COWRIE_PORTS = {2222, 2223}
STANDARD_PORTS = {22, 23}


def sensors_from_terraform():
    terraform = shutil.which("terraform")
    if not terraform:
        sys.exit("terraform not found; pass sensor IPs as arguments instead")
    out = subprocess.run([terraform, f"-chdir={INFRA}", "output", "-json", "sensors"],
                         capture_output=True, text=True, check=True).stdout
    return {region: (s["public_ip"], set(s.get("honeypot_ports", COWRIE_PORTS)))
            for region, s in json.loads(out).items()}


def probe(ip, port):
    """Returns (open, banner). SSH servers speak first, so read the banner on the SSH ports."""
    try:
        with socket.create_connection((ip, port), timeout=4) as sock:
            if port in (22, 2222):
                sock.settimeout(4)
                return True, sock.recv(64).decode(errors="replace").strip()
            return True, ""
    except OSError:
        return False, ""


def main():
    parser = argparse.ArgumentParser(description="Probe Botpot sensors from the outside.")
    parser.add_argument("ips", nargs="*", help="sensor IPs (default: read them from terraform output)")
    parser.add_argument("--standard-ports", action="store_true",
                        help="the sensors also expose 22/23 (expose_standard_ports = true)")
    args = parser.parse_args()
    expected = COWRIE_PORTS | (STANDARD_PORTS if args.standard_ports else set())
    targets = {ip: (ip, expected) for ip in args.ips} if args.ips else sensors_from_terraform()

    ok = True
    for name, (ip, want_open) in targets.items():
        print(f"\n== {name} ({ip})")
        banners = {}
        for port in PORTS:
            got_open, banners[port] = probe(ip, port)
            good = got_open == (port in want_open)
            ok &= good
            print(f"  [{'OK ' if good else 'BAD'}] port {port:<5} {'open' if got_open else 'closed/filtered':<16} "
                  f"(expected {'open' if port in want_open else 'closed'}) {banners[port]}")
        if 22 in want_open and banners[22] and banners[22] != banners[2222]:
            ok = False
            print("  [BAD] port 22 sends a different banner from Cowrie's on 2222: is a real SSH server on 22?")
        if shutil.which("nmap"):
            subprocess.run(["nmap", "-Pn", "-sV", "-p", ",".join(map(str, PORTS)), ip])
    print("\nAll sensors look right." if ok else "\nSomething is exposed that shouldn't be (or Cowrie is down).")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
