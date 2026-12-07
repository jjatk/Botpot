"""Helpers shared by the Botpot Lambda functions (ingest, summarizer, api).

Single-table DynamoDB layout (table "botpot-<env>"):

  pk                      sk                         what
  SESSION#<id>            METADATA                   one attack session (+ AI summary)
  SESSION#<id>            EVENT#<ts>#<hash>          transcript events, in time order
  STAT#<kind>#<yyyy-mm-dd> <value>                   daily counter (count)
  SENSOR                  <region>#<sensor id>       last heartbeat of a sensor
  SUMMARY#<sha256>        METADATA                   cached summary by command fingerprint
  QUOTA#<name>            <yyyy-mm-dd>               daily AI summary call counter
  OBJECT#<s3 key>         METADATA                   "already processed" marker (TTL)

GSI "gsi1" (gsi1pk = "SESSIONS", gsi1sk = "<start time>#<id>") lists sessions newest first.
"""

import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

_table = None


def table():
    global _table
    if _table is None:
        _table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    return _table


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    """Fixed-width UTC timestamp, so strings sort in time order."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_ts(value):
    """Parse a Cowrie/ISO timestamp into an aware datetime (UTC). Returns None if invalid."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def to_ddb(value, max_len=2000):
    """Convert a JSON value into something boto3 can store (no floats allowed)."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, float):
        return Decimal(str(round(value, 6)))
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return value[:max_len]
    if isinstance(value, (list, tuple)):
        return [to_ddb(v, max_len) for v in value]
    if isinstance(value, dict):
        return {str(k): to_ddb(v, max_len) for k, v in value.items()}
    return str(value)[:max_len]


def from_ddb(value):
    """Convert DynamoDB values (Decimal, set) back into plain JSON types."""
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, (list, tuple)):
        return [from_ddb(v) for v in value]
    if isinstance(value, set):
        return sorted(from_ddb(v) for v in value)
    if isinstance(value, dict):
        return {k: from_ddb(v) for k, v in value.items()}
    return value


def query_all(pk, sk_prefix=None, limit=None):
    """Return every item in a partition (optionally with a sort-key prefix), in sk order."""
    cond = Key("pk").eq(pk)
    if sk_prefix:
        cond = cond & Key("sk").begins_with(sk_prefix)
    items, kwargs = [], {"KeyConditionExpression": cond}
    while True:
        resp = table().query(**kwargs)
        items.extend(resp.get("Items", []))
        if limit and len(items) >= limit:
            return items[:limit]
        if "LastEvaluatedKey" not in resp:
            return items
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def claim_object(key, ttl_days=7):
    """Claim an S3 object for processing. Returns False if it is done or another run is on it.

    A claim still "processing" after CLAIM_STALE_SECONDS (longer than the Lambda timeout) is
    abandoned (timeout, out of memory), so a retry may take it over instead of dropping the batch.
    """
    now_s = int(now().timestamp())
    stale_after = int(os.environ.get("CLAIM_STALE_SECONDS", "330"))
    try:
        table().put_item(
            Item={
                "pk": f"OBJECT#{key}",
                "sk": "METADATA",
                "state": "processing",
                "claimed_at": now_s,
                "expires_at": now_s + ttl_days * 86400,
            },
            ConditionExpression="attribute_not_exists(pk) OR (#st = :processing AND claimed_at < :stale)",
            ExpressionAttributeNames={"#st": "state"},
            ExpressionAttributeValues={":processing": "processing", ":stale": now_s - stale_after},
        )
        return True
    except ClientError as err:
        if err.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def finish_object(key):
    table().update_item(
        Key={"pk": f"OBJECT#{key}", "sk": "METADATA"},
        UpdateExpression="SET #st = :done",
        ExpressionAttributeNames={"#st": "state"},
        ExpressionAttributeValues={":done": "done"},
    )


def release_object(key):
    table().delete_item(Key={"pk": f"OBJECT#{key}", "sk": "METADATA"})


def take_quota(name, limit):
    """Atomically count one call against today's quota. Returns False once the limit is reached."""
    if limit <= 0:
        return False
    try:
        table().update_item(
            Key={"pk": f"QUOTA#{name}", "sk": now().strftime("%Y-%m-%d")},
            UpdateExpression="ADD calls :one SET expires_at = :exp",
            ConditionExpression="attribute_not_exists(calls) OR calls < :limit",
            ExpressionAttributeValues={
                ":one": 1,
                ":limit": limit,
                ":exp": int((now() + timedelta(days=30)).timestamp()),
            },
        )
        return True
    except ClientError as err:
        if err.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
