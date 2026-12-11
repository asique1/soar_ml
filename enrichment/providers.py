from __future__ import annotations

import os
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import geoip2.database
from geoip2.errors import AddressNotFoundError
import httpx


HTTP_TIMEOUT_SECONDS = 5.0


def _mock_geoip(ip: str) -> dict[str, Any]:
    try:
        ip_address(ip)
    except ValueError:
        return {"source": "mock", "status": "invalid_ip", "country": "Unknown"}
    return {"source": "mock", "country": "Unknown", "city": "Unknown", "asn": "Unknown"}


def lookup_geoip(ip: str) -> dict[str, Any]:
    try:
        ip_address(ip)
    except ValueError:
        return _mock_geoip(ip)

    database_path = os.getenv("GEOIP_DB_PATH", "").strip()
    if not database_path or not Path(database_path).is_file():
        return _mock_geoip(ip)

    try:
        with geoip2.database.Reader(database_path) as reader:
            database_type = reader.metadata().database_type
            if "ASN" in database_type:
                record = reader.asn(ip)
                return {
                    "source": "geoip2",
                    "status": "enriched",
                    "country": "Unknown",
                    "city": "Unknown",
                    "asn": record.autonomous_system_number or "Unknown",
                }
            if "City" in database_type:
                record = reader.city(ip)
                return {
                    "source": "geoip2",
                    "status": "enriched",
                    "country": record.country.name or record.country.iso_code or "Unknown",
                    "city": record.city.name or "Unknown",
                    "asn": "Unknown",
                }

            record = reader.country(ip)
            return {
                "source": "geoip2",
                "status": "enriched",
                "country": record.country.name or record.country.iso_code or "Unknown",
                "city": "Unknown",
                "asn": "Unknown",
            }
    except AddressNotFoundError:
        return {
            "source": "geoip2",
            "status": "not_found",
            "country": "Unknown",
            "city": "Unknown",
            "asn": "Unknown",
        }


async def enrich_ip(ip: str | None) -> dict[str, Any]:
    if not ip:
        return {"status": "skipped", "reason": "No source IP supplied"}

    try:
        ip_address(ip)
    except ValueError:
        return {"status": "invalid", "reason": "Invalid source IP"}

    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not abuse_key:
        abuse = {"source": "mock", "abuse_confidence": 0, "status": "mock"}
    else:
        try:
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS) as client:
                response = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": abuse_key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                )
                response.raise_for_status()
                data = response.json().get("data", {})
                abuse = {
                    "source": "abuseipdb",
                    "abuse_confidence": data.get("abuseConfidenceScore"),
                    "status": "enriched",
                }
        except (httpx.HTTPError, ValueError):
            abuse = {"source": "fallback", "abuse_confidence": 0, "status": "error"}

    return {
        "ip": ip,
        "abuseipdb": abuse,
        "geoip": lookup_geoip(ip),
    }


async def enrich_hash(file_hash: str | None) -> dict[str, Any]:
    if not file_hash:
        return {"status": "skipped", "reason": "No file hash supplied"}

    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not vt_key:
        return {
            "status": "mock",
            "source": "mock",
            "malicious": 0,
            "suspicious": 0,
        }

    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS) as client:
            response = await client.get(
                f"https://www.virustotal.com/api/v3/files/{file_hash}",
                headers={"x-apikey": vt_key},
            )
            response.raise_for_status()
            stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "status": "enriched",
                "source": "virustotal",
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
            }
    except (httpx.HTTPError, ValueError):
        return {
            "status": "error",
            "source": "fallback",
            "malicious": 0,
            "suspicious": 0,
        }


async def enrich_alert(alert: dict[str, Any]) -> dict[str, Any]:
    source = alert.get("source")
    ip = source.get("ip") if isinstance(source, dict) else None
    return {
        "ip": await enrich_ip(ip),
        "file_hash": await enrich_hash(alert.get("file_hash")),
    }
