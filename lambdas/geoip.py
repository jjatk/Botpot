"""IP -> country/city lookups with the free DB-IP Lite city database (CC BY 4.0, no license key).

The database (~60 MB gzipped) is fetched once a month from download.db-ip.com, cached in the
logs bucket under geoip/, and kept in /tmp while the Lambda container stays warm.
Any failure just means "location unknown"; it never breaks ingestion.
"""

import gzip
import ipaddress
import logging
import os
import shutil
import time
import urllib.request
from datetime import datetime, timezone

import boto3
import maxminddb

log = logging.getLogger(__name__)

DB_URL = "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz"
LOCAL_DB = "/tmp/dbip-city-lite.mmdb"
RETRY_AFTER_SECONDS = 600

_reader = None
_failed_at = 0.0


def _candidate_months():
    """This month's file, then last month's (a new month's file can appear a few days late)."""
    today = datetime.now(timezone.utc)
    if today.month == 1:
        prev_month = f"{today.year - 1}-12"
    else:
        prev_month = f"{today.year}-{today.month - 1:02d}"
    return [today.strftime("%Y-%m"), prev_month]


def _fetch_gz(bucket, dest):
    """Get the gzipped DB from the S3 cache, or download it from DB-IP and cache it."""
    s3 = boto3.client("s3")
    for month in _candidate_months():
        key = f"geoip/dbip-city-lite-{month}.mmdb.gz"
        try:
            s3.download_file(bucket, key, dest)
            return
        except Exception:  # not cached yet (or no access): fall through to DB-IP
            pass
        try:
            req = urllib.request.Request(DB_URL.format(month=month), headers={"User-Agent": "botpot"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
                shutil.copyfileobj(resp, out)
        except Exception as err:
            log.warning("DB-IP download for %s failed: %s", month, err)
            continue
        try:
            s3.upload_file(dest, bucket, key)
        except Exception as err:
            log.warning("could not cache GeoIP DB in s3://%s/%s: %s", bucket, key, err)
        return
    raise RuntimeError("no DB-IP Lite database could be fetched")


def _open():
    global _reader, _failed_at
    if _reader is not None:
        return _reader
    if _failed_at and time.time() - _failed_at < RETRY_AFTER_SECONDS:
        return None
    try:
        if not os.path.exists(LOCAL_DB):
            gz_path = LOCAL_DB + ".gz"
            _fetch_gz(os.environ["GEOIP_BUCKET"], gz_path)
            with gzip.open(gz_path, "rb") as src, open(LOCAL_DB + ".part", "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.replace(LOCAL_DB + ".part", LOCAL_DB)
            os.remove(gz_path)
        _reader = maxminddb.open_database(LOCAL_DB)
        return _reader
    except Exception as err:
        log.warning("GeoIP database unavailable: %s", err)
        _failed_at = time.time()
        return None


def lookup(ip):
    """Return {country, country_code, city, lat, lon} for a public IP, or {} if unknown."""
    try:
        addr = ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return {}
    if not addr.is_global:
        return {}
    reader = _open()
    if reader is None:
        return {}
    try:
        rec = reader.get(str(addr)) or {}
    except Exception:
        return {}
    country = rec.get("country") or {}
    city = rec.get("city") or {}
    loc = rec.get("location") or {}
    out = {
        "country": (country.get("names") or {}).get("en"),
        "country_code": country.get("iso_code"),
        "city": (city.get("names") or {}).get("en"),
        "lat": loc.get("latitude"),
        "lon": loc.get("longitude"),
    }
    return {k: v for k, v in out.items() if v not in (None, "")}
