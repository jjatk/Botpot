#!/usr/bin/env python3
"""botpot-agent: ships this sensor's Cowrie JSON log to S3 every BOTPOT_INTERVAL seconds.

Runs on the EC2 host (not in the Cowrie container), as a systemd service. Standard library
only (Amazon Linux 2023 ships Python 3.9); uploads use the preinstalled AWS CLI with the
instance role, which may only s3:PutObject under raw/<region>/.

Every upload is one gzipped JSON-lines batch: a "botpot.batch" header line (which doubles as
the sensor heartbeat, so a batch is sent even when nothing happened) followed by the new
Cowrie events, unchanged.
"""

import gzip
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone

BUCKET = os.environ.get("BOTPOT_BUCKET", "")
REGION = os.environ.get("BOTPOT_REGION", "unknown")  # region of this sensor
HOME_REGION = os.environ.get("BOTPOT_HOME_REGION", "us-east-1")  # region of the bucket
INTERVAL = int(os.environ.get("BOTPOT_INTERVAL", "30"))
COWRIE_VAR = os.environ.get("BOTPOT_COWRIE_VAR", "/var/lib/docker/volumes/cowrie-var/_data")
STATE_FILE = os.environ.get("BOTPOT_STATE", "/var/lib/botpot-agent/state.json")
DRY_RUN_DIR = os.environ.get("BOTPOT_DRY_RUN_DIR", "")  # local testing: write batches here instead of S3

LOG_FILE = os.path.join(COWRIE_VAR, "log", "cowrie", "cowrie.json")
MAX_BATCH_BYTES = 20 * 1024 * 1024
CLEANUP = [  # (directory, max age in seconds): keep the sensor's disk from filling up
    (os.path.join(COWRIE_VAR, "log", "cowrie"), 2 * 86400),
    (os.path.join(COWRIE_VAR, "lib", "cowrie", "downloads"), 86400),
    (os.path.join(COWRIE_VAR, "lib", "cowrie", "tty"), 2 * 86400),
]


def log(msg):
    print(f"botpot-agent: {msg}", flush=True)


def imds(path):
    """Read EC2 instance metadata with IMDSv2. Returns "" when not on EC2."""
    try:
        token_req = urllib.request.Request(
            "http://169.254.169.254/latest/api/token",
            method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "300"},
        )
        token = urllib.request.urlopen(token_req, timeout=2).read().decode()
        req = urllib.request.Request(
            f"http://169.254.169.254/latest/meta-data/{path}", headers={"X-aws-ec2-metadata-token": token}
        )
        return urllib.request.urlopen(req, timeout=2).read().decode().strip()
    except Exception:
        return ""


def load_state():
    try:
        with open(STATE_FILE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"inode": None, "offset": 0}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE_FILE)


def read_complete_lines(path, offset):
    """Read whole lines from offset. Returns (lines, new offset); a half-written last line waits."""
    with open(path, "rb") as fh:
        fh.seek(offset)
        data = fh.read(MAX_BATCH_BYTES)
    end = data.rfind(b"\n")
    if end < 0:
        return [], offset
    chunk = data[: end + 1]
    lines = [ln for ln in chunk.decode("utf-8", "replace").splitlines() if ln.strip()]
    return lines, offset + len(chunk)


def find_by_inode(directory, inode):
    try:
        for name in os.listdir(directory):
            path = os.path.join(directory, name)
            if os.stat(path).st_ino == inode:
                return path
    except OSError:
        pass
    return None


def collect(state):
    """New log lines since the last successful upload, following Cowrie's daily rotation."""
    try:
        st = os.stat(LOG_FILE)
    except FileNotFoundError:
        return [], state
    lines = []
    if state.get("inode") not in (None, st.st_ino):
        rotated = find_by_inode(os.path.dirname(LOG_FILE), state["inode"])
        if rotated:  # finish the file Cowrie rotated away at midnight
            old_lines, _ = read_complete_lines(rotated, state.get("offset", 0))
            lines.extend(old_lines)
        state = {"inode": st.st_ino, "offset": 0}
    if state.get("inode") is None:
        state = {"inode": st.st_ino, "offset": 0}
    if st.st_size < state["offset"]:  # truncated
        state["offset"] = 0
    new_lines, new_offset = read_complete_lines(LOG_FILE, state["offset"])
    lines.extend(new_lines)
    return lines, {"inode": st.st_ino, "offset": new_offset}


def cowrie_running():
    try:
        out = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", "cowrie"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() == "true"
    except Exception:
        return False


def ship(lines, sensor_id, public_ip):
    now = datetime.now(timezone.utc)
    header = {
        "eventid": "botpot.batch",
        "region": REGION,
        "sensor_id": sensor_id,
        "public_ip": public_ip,
        "sent_at": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "events": len(lines),
        "cowrie_running": cowrie_running(),
    }
    body = gzip.compress(("\n".join([json.dumps(header)] + lines) + "\n").encode("utf-8"))
    name = f"{int(now.timestamp() * 1000)}.jsonl.gz"
    key = f"raw/{REGION}/{sensor_id}/{now:%Y/%m/%d}/{name}"

    if DRY_RUN_DIR:
        os.makedirs(DRY_RUN_DIR, exist_ok=True)
        with open(os.path.join(DRY_RUN_DIR, name), "wb") as fh:
            fh.write(body)
        return key

    with tempfile.NamedTemporaryFile(suffix=".jsonl.gz", delete=False) as tmp:
        tmp.write(body)
    try:
        subprocess.run(
            ["aws", "s3", "cp", tmp.name, f"s3://{BUCKET}/{key}", "--region", HOME_REGION, "--only-show-errors"],
            check=True, timeout=120,
        )
    finally:
        os.unlink(tmp.name)
    return key


def cleanup():
    cutoff_now = time.time()
    for directory, max_age in CLEANUP:
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        for name in names:
            path = os.path.join(directory, name)
            if path == LOG_FILE or not os.path.isfile(path):
                continue
            try:
                if cutoff_now - os.stat(path).st_mtime > max_age:
                    os.remove(path)
            except OSError:
                pass


def main():
    once = "--once" in sys.argv
    if not BUCKET and not DRY_RUN_DIR:
        sys.exit("BOTPOT_BUCKET is not set")
    sensor_id = imds("instance-id") or socket.gethostname()
    public_ip, ip_checked = "", 0.0
    log(f"starting: sensor={sensor_id} region={REGION} bucket={BUCKET} every {INTERVAL}s")
    state = load_state()
    while True:
        started = time.time()
        if started - ip_checked > 300:  # the Elastic IP can attach after boot
            public_ip, ip_checked = imds("public-ipv4") or public_ip, started
        try:
            lines, new_state = collect(state)
            key = ship(lines, sensor_id, public_ip)
            state = new_state
            save_state(state)
            if lines:
                log(f"shipped {len(lines)} events to {key}")
        except Exception as err:  # keep running; the same lines are retried next round
            log(f"upload failed, will retry: {err}")
        cleanup()
        if once:
            return
        time.sleep(max(1.0, INTERVAL - (time.time() - started)))


if __name__ == "__main__":
    main()
