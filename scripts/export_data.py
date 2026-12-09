"""Export everything the honeypots recorded to data/ at the top of the repository, so the data
outlives the AWS deployment and can be browsed on GitHub.

    python scripts/export_data.py                              # table from `terraform output`
    python scripts/export_data.py --table botpot-dev           # or name it yourself
    python scripts/export_data.py --exclude-ip 198.51.100.23   # leave out your own test logins

Writes three files, replacing any earlier export:

  data/sessions.jsonl  every session, one JSON object per line: attacker, location, logins,
                       files, AI summary and the full transcript
  data/sessions.csv    the same sessions, one row each, without the transcript
  data/README.md       what the bots did: totals, top credentials and commands, the scripts
                       they ran, the files they transferred, and the latest AI summaries

Needs AWS credentials that can read (Scan) the DynamoDB table.
"""

import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT / "infrastructure"
sys.path.insert(0, str(ROOT / "lambdas"))

import boto3  # noqa: E402
from boto3.dynamodb.conditions import Attr  # noqa: E402

import common  # noqa: E402

# Session fields in the order they are written; any others follow, alphabetically.
SESSION_FIELDS = (
    "session_id", "start_time", "end_time", "duration", "sensor_region", "sensor_id", "protocol", "dst_port",
    "src_ip", "country", "country_code", "city", "lat", "lon", "client_version", "login_attempts",
    "login_success", "username", "password", "command_count", "downloads", "summary", "summary_status",
    "summary_model", "summary_cached", "closed", "last_event_time",
)
INTERNAL_FIELDS = {"pk", "sk", "gsi1pk", "gsi1sk", "summary_fingerprint", "summary_updated_at"}
# A file with no URL or name was written at the shell (echo -ne '\x7f\x45...' > .d); Cowrie only has its hash.
SHELL_FILE = "(written in the shell)"
CSV_COLUMNS = (
    "start_time", "end_time", "duration", "sensor_region", "protocol", "dst_port", "src_ip", "country",
    "city", "client_version", "login_attempts", "login_success", "username", "password", "command_count",
    "commands", "files", "summary", "session_id",
)


# --- Reading the table -------------------------------------------------------------------------

def table_from_terraform():
    terraform = shutil.which("terraform")
    if not terraform:
        sys.exit("terraform not found; pass --table instead")
    result = subprocess.run([terraform, f"-chdir={INFRA}", "output", "-raw", "table_name"],
                            capture_output=True, text=True)
    if result.returncode != 0 or not result.stdout.strip():
        sys.exit("could not read the table name from `terraform output`; pass --table instead")
    return result.stdout.strip()


def load_sessions(table_name, region):
    """Every session with its transcript, oldest first, from one Scan of the SESSION# items."""
    table = boto3.resource("dynamodb", region_name=region).Table(table_name)
    metadata, events = {}, defaultdict(list)
    kwargs = {"FilterExpression": Attr("pk").begins_with("SESSION#")}
    while True:
        resp = table.scan(**kwargs)
        for item in resp.get("Items", []):
            session_id = item["pk"].removeprefix("SESSION#")
            if item["sk"] == "METADATA":
                metadata[session_id] = item
            elif item["sk"].startswith("EVENT#"):
                events[session_id].append(item)
        if "LastEvaluatedKey" not in resp:
            break
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    sessions = [clean_session(sid, item, events.get(sid, [])) for sid, item in metadata.items()]
    sessions.sort(key=lambda s: (s.get("start_time") or "", s["session_id"]))
    return sessions


def clean_session(session_id, item, event_items):
    item = common.from_ddb(item)
    item.setdefault("session_id", session_id)
    out = {k: item[k] for k in SESSION_FIELDS if k in item}
    out.update({k: item[k] for k in sorted(item) if k not in out and k not in INTERNAL_FIELDS})
    out["events"] = [clean_event(e, out.get("src_ip")) for e in sorted(event_items, key=lambda e: e["sk"])]
    return out


def clean_event(item, src_ip):
    ev = common.from_ddb(item)
    out = {"ts": ev.get("ts"), "kind": ev.get("kind")}
    for key, value in ev.items():
        if key in ("pk", "sk", "ts", "kind"):
            continue
        if key == "src_ip" and value == src_ip:
            continue  # the same on every event of a session; it is on the session already
        if key == "dst_ip" and ev.get("kind") != "tcpip_request":
            continue  # Cowrie's own container address; only a tunnel request's target is interesting
        out[key] = value
    return out


def commands(session):
    return [e.get("input", "") for e in session["events"] if e["kind"] == "command"]


# --- sessions.jsonl and sessions.csv -----------------------------------------------------------

def write_jsonl(path, sessions):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for s in sessions:
            f.write(json.dumps(s, separators=(",", ":")) + "\n")


def spreadsheet_safe(value):
    """Attackers chose these strings: stop a spreadsheet from running one as a formula (CSV injection)."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def write_csv(path, sessions):
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        for s in sessions:
            row = dict(s)
            row["login_success"] = bool(s.get("login_success"))
            row["commands"] = "\n".join(commands(s))
            row["files"] = "\n".join(
                f"{d.get('url') or d.get('filename') or SHELL_FILE} sha256:{d.get('shasum', '?')}"
                for d in s.get("downloads", [])
            )
            writer.writerow([spreadsheet_safe(row.get(col, "")) for col in CSV_COLUMNS])


# --- README.md ---------------------------------------------------------------------------------

def num(value):
    return f"{value:,}"


def when(ts):
    return ts[:16].replace("T", " ") if ts else "?"


def location(s):
    return ", ".join(p for p in (s.get("city"), s.get("country")) if p) or "Unknown"


def longest_backtick_run(text):
    return max((len(run) for run in re.findall(r"`+", text)), default=0)


def code(value, limit=80):
    """Attacker-chosen text as inline code for a table cell: never a link, tag or formatting."""
    text = str(value).replace("\r", "").replace("\n", " ↵ ").replace("\t", " ")
    if not text.strip():
        return "*(empty)*"
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    ticks = "`" * (longest_backtick_run(text) + 1)
    return f"{ticks} {text} {ticks}".replace("|", "\\|")


def file_name(name):
    return f"*{SHELL_FILE}*" if name == SHELL_FILE else code(name, 70)


def code_block(lines, max_lines=40, max_width=300):
    shown = [line.replace("\r", "")[:max_width] for line in lines[:max_lines]]
    if len(lines) > max_lines:
        shown.append(f"# ... and {len(lines) - max_lines} more commands")
    text = "\n".join(shown)
    fence = "`" * max(3, longest_backtick_run(text) + 1)
    return f"{fence}sh\n{text}\n{fence}"


def defang(text):
    """Keep URLs from turning into links: http://x -> hxxp://x, www.x -> www[.]x."""
    text = re.sub(r"(?i)\b(h)tt(ps?)://", r"\1xx\2://", text)
    text = re.sub(r"(?i)\bftp://", "fxp://", text)
    return re.sub(r"(?i)\bwww\.(?=\w)", "www[.]", text)


def prose(text):
    """Model-written text, on one line, with HTML and autolinks neutralised outside code spans."""
    text = defang(" ".join(str(text).split()))
    parts = re.split(r"(`[^`]*`)", text)
    return "".join(p if i % 2 else p.replace("<", "&lt;") for i, p in enumerate(parts))


def md_table(headers, rows, numeric=()):
    align = ["---:" if i in numeric else "---" for i in range(len(headers))]
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(align) + " |"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def build_report(sessions, table_name, exported_at, excluded_ip_count):
    out = []
    add = out.extend

    add(["# Botpot data: what the bots did", ""])
    if not sessions:
        add(["No sessions were recorded.", ""])
        return "\n".join(out)

    ips = Counter(s.get("src_ip") or "?" for s in sessions)
    countries = Counter(s.get("country") or "Unknown" for s in sessions)
    country_ips = defaultdict(set)
    for s in sessions:
        country_ips[s.get("country") or "Unknown"].add(s.get("src_ip"))
    first = sessions[0]["start_time"]
    last = max(s.get("last_event_time") or s.get("start_time") or "" for s in sessions)

    add([
        f"Everything the Botpot honeypots recorded from **{when(first)}** to **{when(last)} UTC**: "
        f"{num(len(sessions))} sessions from {num(len(ips))} IP addresses in {num(len(countries))} countries. "
        f"Exported from the DynamoDB table `{table_name}` on {exported_at:%Y-%m-%d %H:%M} UTC by "
        "[`scripts/export_data.py`](../scripts/export_data.py); run it again to refresh these files.",
        "",
        "A *session* is one connection to a sensor. Cowrie, the honeypot, accepts most logins and fakes a "
        "Debian shell, so a bot that \"logged in\" only believes it got in. Every command below ran against "
        "that fake shell.",
        "",
    ])
    if excluded_ip_count:
        add([f"Sessions from {excluded_ip_count} IP address(es) we used for our own testing are left out.", ""])

    add([
        "| File | What's in it |",
        "| --- | --- |",
        "| [`sessions.jsonl`](sessions.jsonl) | Every session, one JSON object per line, with its full transcript "
        "and AI summary. Field list at the end of this page. |",
        "| [`sessions.csv`](sessions.csv) | One row per session, without the transcript: opens in Excel, "
        "Google Sheets or pandas. |",
        "",
        "URLs on this page are shown as code or defanged (`hxxp://`) so they can't be clicked; the files above "
        "keep the exact values. Don't run any of the commands or fetch any of the URLs: they're live malware "
        "infrastructure.",
        "",
    ])

    # Totals
    logins = [e for s in sessions for e in s["events"] if e["kind"] in ("login_failed", "login_success")]
    command_events = [(s, e) for s in sessions for e in s["events"] if e["kind"] == "command"]
    files = defaultdict(lambda: {"names": Counter(), "sessions": set(), "ips": set(), "first": None})
    failed_urls = Counter()
    tunnels = Counter()
    for s in sessions:
        for e in s["events"]:
            if e["kind"] in ("download", "upload") and e.get("shasum"):
                f = files[e["shasum"]]
                f["names"][e.get("url") or e.get("filename") or SHELL_FILE] += 1
                f["sessions"].add(s["session_id"])
                f["ips"].add(s.get("src_ip"))
                f["first"] = min(filter(None, (f["first"], e["ts"])))
            elif e["kind"] == "download_failed" and e.get("url"):
                failed_urls[e["url"]] += 1
            elif e["kind"] == "tcpip_request":
                tunnels[f"{e.get('dst_ip', '?')}:{e.get('dst_port', '?')}"] += 1
    summarized = [s for s in sessions if s.get("summary_status") == "done" and s.get("summary")]

    add(["## At a glance", ""])
    add([md_table(["", "Count"], [
        ["Sessions", num(len(sessions))],
        ["Attacker IP addresses", num(len(ips))],
        ["Countries", num(len(countries))],
        ["Login attempts", num(len(logins))],
        ["Sessions that got in", num(sum(1 for s in sessions if s.get("login_success")))],
        ["Sessions that ran commands", num(sum(1 for s in sessions if s.get("command_count")))],
        ["Commands run", num(len(command_events))],
        ["Distinct files transferred (by SHA-256)", num(len(files))],
        ["Sessions with an AI summary", num(len(summarized))],
    ], numeric={1}), ""])

    ports = Counter(f"{s.get('protocol') or '?'} on port {s.get('dst_port', '?')}" for s in sessions)
    add([md_table(["Protocol", "Sessions"], [[p, num(c)] for p, c in ports.most_common()], numeric={1}), ""])

    # Daily activity
    days = defaultdict(lambda: {"sessions": 0, "ips": set(), "in": 0, "cmds": 0})
    for s in sessions:
        d = days[(s.get("start_time") or "?")[:10]]
        d["sessions"] += 1
        d["ips"].add(s.get("src_ip"))
        d["in"] += bool(s.get("login_success"))
        d["cmds"] += bool(s.get("command_count"))
    add(["## Day by day (UTC)", ""])
    add([md_table(["Day", "Sessions", "IP addresses", "Got in", "Ran commands"], [
        [day, num(d["sessions"]), num(len(d["ips"])), num(d["in"]), num(d["cmds"])] for day, d in sorted(days.items())
    ], numeric={1, 2, 3, 4}), ""])

    # Where from
    add(["## Where they came from", "", "Locations are from the DB-IP Lite database, by the connecting IP address.", ""])
    add([md_table(["Country", "Sessions", "IP addresses"], [
        [c, num(n), num(len(country_ips[c]))] for c, n in countries.most_common(20)
    ], numeric={1, 2}), ""])

    by_ip = defaultdict(list)
    for s in sessions:
        by_ip[s.get("src_ip") or "?"].append(s)
    add(["### Busiest IP addresses", ""])
    add([md_table(["IP address", "Location", "Sessions", "Login attempts", "Commands", "First seen", "Last seen"], [
        [ip, location(ss[0]), num(len(ss)), num(sum(s.get("login_attempts", 0) for s in ss)),
         num(sum(s.get("command_count", 0) for s in ss)), when(ss[0].get("start_time")), when(ss[-1].get("start_time"))]
        for ip, ss in sorted(by_ip.items(), key=lambda kv: -len(kv[1]))[:15]
    ], numeric={2, 3, 4}), ""])

    # Credentials
    usernames = Counter(e.get("username", "") for e in logins)
    passwords = Counter(e.get("password", "") for e in logins)
    pairs = Counter((e.get("username", ""), e.get("password", "")) for e in logins)
    add(["## Usernames and passwords they tried", "", f"Counted per login attempt ({num(len(logins))} in all).", ""])
    add(["### Usernames", "", md_table(["Username", "Attempts"], [[code(u), num(c)] for u, c in usernames.most_common(20)], numeric={1}), ""])
    add(["### Passwords", "", md_table(["Password", "Attempts"], [[code(p), num(c)] for p, c in passwords.most_common(20)], numeric={1}), ""])
    add(["### Username and password pairs", "", md_table(["Username", "Password", "Attempts"], [
        [code(u), code(p), num(c)] for (u, p), c in pairs.most_common(20)
    ], numeric={2}), ""])

    clients = Counter(s["client_version"] for s in sessions if s.get("client_version"))
    if clients:
        add(["### SSH clients", "", "The version string each SSH client sent; it often names the bot's library.", ""])
        add([md_table(["Client", "Sessions"], [[code(v), num(c)] for v, c in clients.most_common(10)], numeric={1}), ""])

    # Commands and scripts
    if command_events:
        runs = Counter(e.get("input", "").strip() for _, e in command_events)
        sessions_per_command = defaultdict(set)
        for s, e in command_events:
            sessions_per_command[e.get("input", "").strip()].add(s["session_id"])
        add(["## Commands they ran", "", "Each line a bot typed at the fake shell, most common first.", ""])
        add([md_table(["Command", "Times run", "Sessions"], [
            [code(cmd, 120), num(c), num(len(sessions_per_command[cmd]))] for cmd, c in runs.most_common(25)
        ], numeric={1, 2}), ""])

        scripts = defaultdict(list)
        for s in sessions:
            if s.get("command_count"):
                scripts[tuple(commands(s))].append(s)
        ranked = sorted(scripts.items(), key=lambda kv: (-len(kv[1]), kv[1][0].get("start_time") or ""))
        add(["## The scripts they ran most", "",
             f"Bots repeat themselves: {num(sum(1 for s in sessions if s.get('command_count')))} sessions that ran "
             f"commands ran {num(len(scripts))} distinct command sequences. These are the most common, with "
             "Grok's summary of one of the sessions.", ""])
        for rank, (cmds, ss) in enumerate(ranked[:10], 1):
            seq_ips = {s.get("src_ip") for s in ss}
            summary = next((s["summary"] for s in ss if s.get("summary_status") == "done" and s.get("summary")), None)
            add([f"### {rank}. {num(len(ss))} session{'s' if len(ss) != 1 else ''} from "
                 f"{num(len(seq_ips))} IP address{'es' if len(seq_ips) != 1 else ''}", "",
                 f"First seen {when(ss[0].get('start_time'))} UTC, last seen {when(ss[-1].get('start_time'))} UTC. "
                 f"Example session `{ss[0]['session_id']}`.", ""])
            if summary:
                add([f"> **AI summary:** {prose(summary)}", ""])
            add([code_block(list(cmds)), ""])

    # Files
    if files or failed_urls:
        add(["## Files they transferred", "",
             "Files the bots downloaded with `wget`/`curl`, uploaded over SFTP/SCP, or wrote at the shell "
             "(`echo -ne '\\x7f\\x45...' > .d`, which Cowrie saves without a name). Cowrie kept the files on the "
             "sensor; only their SHA-256 hashes are here. Each hash links to its VirusTotal report.", ""])
    if files:
        ranked_files = sorted(files.items(), key=lambda kv: (-len(kv[1]["sessions"]), kv[1]["first"] or ""))
        add([md_table(["SHA-256", "URL or file name", "Sessions", "IP addresses", "First seen"], [
            [f"[`{sha[:16]}…`](https://www.virustotal.com/gui/file/{sha})" if re.fullmatch(r"[0-9a-f]{64}", sha) else code(sha),
             file_name(f["names"].most_common(1)[0][0]), num(len(f["sessions"])), num(len(f["ips"])), when(f["first"])]
            for sha, f in ranked_files[:30]
        ], numeric={2, 3}), ""])
    if failed_urls:
        add(["### Downloads that failed", "", "URLs the bots tried to fetch while the server behind them was down.", ""])
        add([md_table(["URL", "Attempts"], [[code(u, 100), num(c)] for u, c in failed_urls.most_common(15)], numeric={1}), ""])

    if tunnels:
        add(["## Tunnel requests", "", "SSH port-forwarding requests: bots trying to use the sensor as a proxy to "
             "reach these addresses. Cowrie doesn't forward the traffic.", ""])
        add([md_table(["Destination", "Requests"], [[code(t), num(c)] for t, c in tunnels.most_common(15)], numeric={1}), ""])

    # Latest AI summaries, one per distinct text
    if summarized:
        same_text = Counter(s["summary"] for s in summarized)
        add(["## Latest AI summaries", "",
             "Grok's plain-English summaries of the newest sessions that ran commands or transferred files. Sessions "
             "with the same commands and files share one summary, so each summary appears once.", ""])
        seen = set()
        for s in reversed(summarized):
            if s["summary"] in seen:
                continue
            seen.add(s["summary"])
            others = same_text[s["summary"]] - 1
            also = f" (and {num(others)} other session{'s' if others != 1 else ''})" if others else ""
            add([f"- **{when(s.get('start_time'))} UTC** · {s.get('src_ip', '?')} ({location(s)}) · "
                 f"{num(s.get('command_count', 0))} commands{also}: {prose(s['summary'])}"])
            if len(seen) == 20:
                break
        add([""])

    add([
        "## Fields in sessions.jsonl",
        "",
        "Times are UTC (ISO 8601). Fields that don't apply to a session are left out. Text longer than 2,000 "
        "characters was cut by the pipeline; the raw Cowrie logs in the S3 bucket have everything.",
        "",
        md_table(["Field", "Meaning"], [
            ["`session_id`", "Cowrie's session ID"],
            ["`start_time`, `end_time`, `duration`", "When the connection opened and closed; duration in seconds"],
            ["`sensor_region`, `sensor_id`", "Which sensor (AWS region, EC2 instance) was attacked"],
            ["`protocol`, `dst_port`", "`ssh` or `telnet`, and the sensor port the bot connected to"],
            ["`src_ip`, `country`, `country_code`, `city`, `lat`, `lon`", "The attacker's IP address and its DB-IP Lite location"],
            ["`client_version`", "SSH client version string"],
            ["`login_attempts`, `login_success`, `username`, `password`", "Number of logins tried; the credentials that got in, if any"],
            ["`command_count`", "Commands typed at the fake shell"],
            ["`downloads`", "Files fetched or uploaded: `url` or `filename`, and `shasum` (SHA-256)"],
            ["`summary`, `summary_status`, `summary_model`, `summary_cached`", "Grok's summary; `summary_cached` means it was reused from a session with the same commands and files"],
            ["`events`", "The transcript, in order: `ts`, `kind` and the event's fields"],
        ]),
        "",
        md_table(["Event `kind`", "Fields"], [
            ["`connect`", "`src_port`, `dst_port`, `protocol`"],
            ["`client_version`", "`version`"],
            ["`login_failed`, `login_success`", "`username`, `password`"],
            ["`command`", "`input`: the line typed"],
            ["`download`, `upload`", "`url` or `filename`, `shasum`, `outfile`"],
            ["`download_failed`", "`url`"],
            ["`tcpip_request`", "`dst_ip`, `dst_port`: where the bot asked to tunnel to"],
            ["`closed`", "`duration` or `duration_ms`"],
        ]),
        "",
        "Load it in Python:",
        "",
        "```python",
        "import pandas as pd",
        "",
        'sessions = pd.read_json("data/sessions.jsonl", lines=True)',
        'events = pd.json_normalize(sessions.to_dict("records"), "events", ["session_id", "src_ip", "country"])',
        'events[events.kind == "command"].input.value_counts().head(20)',
        "```",
        "",
        "Or with [jq](https://jqlang.org/), every command one IP address ran:",
        "",
        "```sh",
        "jq -r 'select(.src_ip == \"203.0.113.9\") | .events[] | select(.kind == \"command\") | .input' data/sessions.jsonl",
        "```",
        "",
    ])
    return "\n".join(out)


# --- Main ----------------------------------------------------------------------------------------

def export(sessions, out_dir, table_name, excluded_ip_count=0, exported_at=None):
    out_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(out_dir / "sessions.jsonl", sessions)
    write_csv(out_dir / "sessions.csv", sessions)
    report = build_report(sessions, table_name, exported_at or datetime.now(timezone.utc), excluded_ip_count)
    (out_dir / "README.md").write_text(report, encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--table", help="DynamoDB table (default: terraform output table_name)")
    parser.add_argument("--region", default="us-east-1", help="the table's region (default: us-east-1)")
    parser.add_argument("--out", type=Path, default=ROOT / "data", help="output folder (default: data/)")
    parser.add_argument("--exclude-ip", action="append", default=[], metavar="IP",
                        help="leave out sessions from this IP address, such as your own test logins; repeatable")
    args = parser.parse_args()

    table_name = args.table or table_from_terraform()
    sessions = load_sessions(table_name, args.region)
    excluded = set(args.exclude_ip)
    kept = [s for s in sessions if s.get("src_ip") not in excluded]
    export(kept, args.out, table_name, len(excluded & {s.get("src_ip") for s in sessions}))

    events = sum(len(s["events"]) for s in kept)
    print(f"Exported {len(kept):,} sessions ({events:,} transcript events) from {table_name} to {args.out}"
          + (f"; left out {len(sessions) - len(kept):,} sessions from excluded IPs" if excluded else ""))
    for name in ("sessions.jsonl", "sessions.csv", "README.md"):
        print(f"  {name:15} {(args.out / name).stat().st_size / 1e6:8.2f} MB")


if __name__ == "__main__":
    main()
