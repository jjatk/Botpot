"""api: the dashboard's REST API behind API Gateway (HTTP API, payload v2, Cognito JWT authorizer)."""

import base64
import json
from collections import Counter
from datetime import timedelta

from boto3.dynamodb.conditions import Key

import common

HEALTHY_SECONDS = 180  # a sensor is "down" if no batch arrived for 3 minutes (it ships every 30 s)
STAT_KINDS = {"usernames": "username", "passwords": "password", "commands": "command",
              "regions": "region", "countries": "country"}


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


def response(status_code, data):
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(common.from_ddb(data)),
    }


def lambda_handler(event, context):
    route = event.get("routeKey")
    params = event.get("queryStringParameters") or {}
    path = event.get("pathParameters") or {}
    try:
        if route == "GET /v1/health":
            return health()
        if route == "GET /v1/sensors":
            return response(200, {"sensors": sensors()})
        if route == "GET /v1/sessions":
            return list_sessions(params)
        if route == "GET /v1/sessions/{id}":
            return get_session(path["id"])
        if route == "GET /v1/stats/{name}":
            return get_stats(path["name"], params)
        raise ApiError(404, "Route not found")
    except ApiError as err:
        return response(err.status, {"error": err.message})


def sensors():
    """The current sensor in each region. A rebuilt sensor VM reports under its new instance ID, so
    the old VM's record is left behind; keep only the latest heartbeat per region, so the old one
    doesn't show as down forever (Terraform runs one sensor per region)."""
    now = common.now()
    latest = {}
    for item in common.query_all("SENSOR"):
        seen = common.parse_ts(item.get("last_seen"))
        best = latest.get(item.get("region"))
        if best is None or (seen is not None and (best[0] is None or seen > best[0])):
            latest[item.get("region")] = (seen, item)
    out = []
    for seen, item in latest.values():
        age = round((now - seen).total_seconds()) if seen else None
        item["age_seconds"] = age
        item["healthy"] = age is not None and age < HEALTHY_SECONDS and bool(item.get("cowrie_running"))
        item.pop("pk", None)
        item.pop("sk", None)
        out.append(item)
    return out


def health():
    """Public: sensor liveness and pipeline lag, without revealing sensor IP addresses."""
    items = [
        {k: s.get(k) for k in ("region", "sensor_id", "healthy", "age_seconds", "lag_seconds", "cowrie_running")}
        for s in sensors()
    ]
    ok = bool(items) and all(s["healthy"] for s in items)
    return response(200 if ok else 503, {"status": "healthy" if ok else "degraded", "sensors": items})


def _int_param(params, name, default, low, high):
    raw = params.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ApiError(400, f"'{name}' must be an integer")
    if not low <= value <= high:
        raise ApiError(400, f"'{name}' must be between {low} and {high}")
    return value


def list_sessions(params):
    limit = _int_param(params, "limit", 25, 1, 100)
    kwargs = {
        "IndexName": "gsi1",
        "KeyConditionExpression": Key("gsi1pk").eq("SESSIONS"),
        "ScanIndexForward": False,
        "Limit": limit,
    }
    if params.get("cursor"):
        try:
            kwargs["ExclusiveStartKey"] = json.loads(base64.urlsafe_b64decode(params["cursor"].encode()))
        except (ValueError, TypeError):
            raise ApiError(400, "invalid cursor")
    resp = common.table().query(**kwargs)
    items = []
    for item in resp.get("Items", []):
        for k in ("pk", "sk", "gsi1pk", "gsi1sk"):
            item.pop(k, None)
        items.append(item)
    cursor = None
    if "LastEvaluatedKey" in resp:
        cursor = base64.urlsafe_b64encode(json.dumps(common.from_ddb(resp["LastEvaluatedKey"])).encode()).decode()
    return response(200, {"sessions": items, "next_cursor": cursor})


def get_session(session_id):
    table = common.table()
    item = table.get_item(Key={"pk": f"SESSION#{session_id}", "sk": "METADATA"}).get("Item")
    if not item:
        raise ApiError(404, "Session not found")
    for k in ("pk", "sk", "gsi1pk", "gsi1sk"):
        item.pop(k, None)
    events = common.query_all(f"SESSION#{session_id}", "EVENT#", limit=2000)
    for ev in events:
        ev.pop("pk", None)
        ev.pop("sk", None)
    item["events"] = events
    return response(200, item)


def get_stats(name, params):
    kind = STAT_KINDS.get(name)
    if not kind:
        raise ApiError(404, f"Unknown stat '{name}'. Use one of: {', '.join(STAT_KINDS)}")
    days = _int_param(params, "days", 7, 1, 30)
    today = common.now()
    totals = Counter()
    for offset in range(days):
        day = (today - timedelta(days=offset)).strftime("%Y-%m-%d")
        for item in common.query_all(f"STAT#{kind}#{day}"):
            totals[item["sk"]] += int(item.get("count", 0))
    top = [{"value": value, "count": count} for value, count in totals.most_common(10)]
    return response(200, {"name": name, "days": days, "total": sum(totals.values()), "top": top})
