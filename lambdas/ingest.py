"""session-builder: turns raw Cowrie log batches from S3 into sessions, transcripts and stats.

Trigger: S3 ObjectCreated on s3://<logs bucket>/raw/*.jsonl.gz, written by botpot-agent on
each sensor. Line 1 of every batch is a "botpot.batch" header (sensor heartbeat); the rest
are Cowrie JSON events, unchanged.
"""

import gzip
import hashlib
import json
import logging
import os
import urllib.parse
from collections import Counter, defaultdict

import boto3
from botocore.exceptions import ClientError

import common
import geoip

log = logging.getLogger()
log.setLevel(logging.INFO)

s3 = boto3.client("s3")
lambda_client = boto3.client("lambda")

# Cowrie event -> transcript kind. Everything else (kex, terminal size, ...) is archived in S3 only.
TRANSCRIPT_KINDS = {
    "cowrie.session.connect": "connect",
    "cowrie.client.version": "client_version",
    "cowrie.login.failed": "login_failed",
    "cowrie.login.success": "login_success",
    "cowrie.command.input": "command",
    "cowrie.session.file_download": "download",
    "cowrie.session.file_download.failed": "download_failed",
    "cowrie.session.file_upload": "upload",
    "cowrie.direct-tcpip.request": "tcpip_request",
    "cowrie.session.closed": "closed",
}
EVENT_FIELDS = (
    "src_ip", "src_port", "dst_port", "protocol", "version", "username", "password",
    "input", "url", "shasum", "filename", "outfile", "dst_ip", "duration", "duration_ms",
)
MAX_STAT_VALUE = 200  # characters kept for a counted username/password/command


def handler(event, context):
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])
        if not common.claim_object(key):
            log.info("skipping already processed object %s", key)
            continue
        try:
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            process_batch(parse_lines(gzip.decompress(body).decode("utf-8", "replace")))
        except Exception:
            common.release_object(key)  # let the Lambda retry re-process this object
            raise
        common.finish_object(key)
        log.info("processed %s", key)


def parse_lines(text):
    events = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def process_batch(events):
    header = next((e for e in events if e.get("eventid") == "botpot.batch"), {})
    region = header.get("region", "unknown")
    sensor_id = header.get("sensor_id", "unknown")

    by_session = defaultdict(list)
    for ev in events:
        if str(ev.get("eventid", "")).startswith("cowrie.") and ev.get("session"):
            ts = common.parse_ts(ev.get("timestamp"))
            if ts is None:
                continue
            ev["_ts"] = common.iso(ts)
            by_session[ev["session"]].append(ev)

    stats = Counter()
    for session_id, session_events in by_session.items():
        session_events.sort(key=lambda e: e["_ts"])
        build_session(session_id, session_events, region, sensor_id, stats)

    write_stats(stats)
    if header:
        write_heartbeat(header, region, sensor_id)
    return {"sessions": len(by_session), "events": sum(len(v) for v in by_session.values())}


class _Update:
    """Builder for one DynamoDB UpdateExpression. Each attribute appears once (last write wins)."""

    def __init__(self):
        self.ops = {}  # attribute name -> (operation, value)

    def set(self, name, value):
        self.ops[name] = ("set", value)

    def set_if_missing(self, name, value):
        if self.ops.get(name, ("",))[0] != "set":
            self.ops[name] = ("set_if_missing", value)

    def append(self, name, items):
        self.ops[name] = ("append", items)

    def add(self, name, amount):
        self.ops[name] = ("add", amount)

    def kwargs(self):
        sets, adds, names, values = [], [], {}, {}
        for i, (name, (op, value)) in enumerate(self.ops.items()):
            n, v = f"#a{i}", f":v{i}"
            names[n] = name
            values[v] = common.to_ddb(value)
            if op == "set":
                sets.append(f"{n} = {v}")
            elif op == "set_if_missing":
                sets.append(f"{n} = if_not_exists({n}, {v})")
            elif op == "append":
                values[":empty_list"] = []
                sets.append(f"{n} = list_append(if_not_exists({n}, :empty_list), {v})")
            else:
                adds.append(f"{n} {v}")
        expr = []
        if sets:
            expr.append("SET " + ", ".join(sets))
        if adds:
            expr.append("ADD " + ", ".join(adds))
        return {"UpdateExpression": " ".join(expr), "ExpressionAttributeNames": names, "ExpressionAttributeValues": values}


def closed_duration(ev):
    """Session length in seconds: Cowrie 3.x logs duration_ms, older versions duration (seconds)."""
    try:
        if ev.get("duration_ms") is not None:
            return round(float(ev["duration_ms"]) / 1000, 1)
        if ev.get("duration") is not None:
            return round(float(ev["duration"]), 1)
    except (TypeError, ValueError):
        pass
    return None


def stat_value(value):
    text = str(value if value is not None else "")
    return (text[:MAX_STAT_VALUE] if text else "(empty)")


def build_session(session_id, events, region, sensor_id, stats):
    """Upsert the session's METADATA item, write its transcript events, and count stats."""
    first, last = events[0], events[-1]
    src_ip = next((e.get("src_ip") for e in events if e.get("src_ip")), None)
    geo = geoip.lookup(src_ip) if src_ip else {}

    up = _Update()
    up.set("session_id", session_id)
    up.set_if_missing("sensor_region", region)
    up.set_if_missing("sensor_id", sensor_id)
    up.set_if_missing("start_time", first["_ts"])
    up.set_if_missing("gsi1pk", "SESSIONS")
    up.set_if_missing("gsi1sk", f"{first['_ts']}#{session_id}")
    up.set("last_event_time", last["_ts"])
    if src_ip:
        up.set_if_missing("src_ip", src_ip)
    for field, value in geo.items():
        up.set_if_missing(field, value)

    logins = commands = 0
    downloads = []
    for ev in events:
        eid, day = ev["eventid"], ev["_ts"][:10]
        if eid == "cowrie.session.connect":
            if ev.get("protocol"):
                up.set_if_missing("protocol", ev["protocol"])
            if ev.get("dst_port") is not None:
                up.set_if_missing("dst_port", ev["dst_port"])
            stats[("region", day, region)] += 1
            stats[("country", day, geo.get("country", "Unknown"))] += 1
        elif eid == "cowrie.client.version":
            up.set("client_version", ev.get("version", ""))
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
            logins += 1
            stats[("username", day, stat_value(ev.get("username")))] += 1
            stats[("password", day, stat_value(ev.get("password")))] += 1
            if eid == "cowrie.login.success":
                up.set("login_success", True)
                up.set("username", ev.get("username", ""))
                up.set("password", ev.get("password", ""))
        elif eid == "cowrie.command.input":
            commands += 1
            stats[("command", day, stat_value((ev.get("input") or "").strip()))] += 1
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            downloads.append({k: ev[k] for k in ("url", "shasum", "filename") if ev.get(k)})
        elif eid == "cowrie.session.closed":
            up.set("closed", True)
            up.set("end_time", ev["_ts"])
            seconds = closed_duration(ev)
            if seconds is not None:
                up.set("duration", seconds)

    up.add("login_attempts", logins)
    up.add("command_count", commands)
    if downloads:
        up.append("downloads", downloads[:20])

    table = common.table()
    item = table.update_item(
        Key={"pk": f"SESSION#{session_id}", "sk": "METADATA"}, ReturnValues="ALL_NEW", **up.kwargs()
    )["Attributes"]

    with table.batch_writer(overwrite_by_pkeys=["pk", "sk"]) as batch:
        for ev in events:
            kind = TRANSCRIPT_KINDS.get(ev["eventid"])
            if not kind:
                continue
            digest = hashlib.sha1(json.dumps(ev, sort_keys=True, default=str).encode()).hexdigest()[:8]
            row = {"pk": f"SESSION#{session_id}", "sk": f"EVENT#{ev['_ts']}#{digest}", "kind": kind, "ts": ev["_ts"]}
            for field in EVENT_FIELDS:
                if ev.get(field) is not None:
                    row[field] = common.to_ddb(ev[field])
            batch.put_item(Item=row)

    # Summarize sessions that did something: ran commands or transferred files. Bots often upload
    # malware over SFTP/SCP without typing a single command.
    did_something = int(item.get("command_count", 0)) > 0 or bool(item.get("downloads"))
    if item.get("closed") and did_something and "summary_status" not in item:
        request_summary(session_id)


def request_summary(session_id):
    """Mark the session pending (once) and ask the summarizer to run asynchronously."""
    function = os.environ.get("SUMMARIZER_FUNCTION")
    if not function:
        return
    try:
        common.table().update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "METADATA"},
            UpdateExpression="SET summary_status = :pending",
            ConditionExpression="attribute_not_exists(summary_status)",
            ExpressionAttributeValues={":pending": "pending"},
        )
    except ClientError as err:
        if err.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return
        raise
    lambda_client.invoke(
        FunctionName=function, InvocationType="Event", Payload=json.dumps({"session_id": session_id})
    )


def write_stats(stats):
    table = common.table()
    for (kind, day, value), count in stats.items():
        table.update_item(
            Key={"pk": f"STAT#{kind}#{day}", "sk": value},
            UpdateExpression="ADD #c :n",
            ExpressionAttributeNames={"#c": "count"},
            ExpressionAttributeValues={":n": count},
        )


def write_heartbeat(header, region, sensor_id):
    processed = common.now()
    sent = common.parse_ts(header.get("sent_at"))
    up = _Update()
    up.set("region", region)
    up.set("sensor_id", sensor_id)
    up.set("public_ip", header.get("public_ip", ""))
    up.set("last_seen", header.get("sent_at") or common.iso(processed))
    up.set("processed_at", common.iso(processed))
    up.set("cowrie_running", bool(header.get("cowrie_running")))
    if sent:
        up.set("lag_seconds", round((processed - sent).total_seconds(), 1))
    up.add("batches", 1)
    up.add("events_shipped", int(header.get("events", 0)))
    common.table().update_item(Key={"pk": "SENSOR", "sk": f"{region}#{sensor_id}"}, **up.kwargs())
