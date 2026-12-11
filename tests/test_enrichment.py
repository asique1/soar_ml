from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import httpx

from enrichment.providers import enrich_hash, enrich_ip


class TimeoutClient:
    def __init__(self, timeout: float) -> None:
        assert timeout == 5.0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get(self, *args, **kwargs):
        raise httpx.TimeoutException("provider timed out")


def test_abuseipdb_timeout_falls_back(monkeypatch) -> None:
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr("enrichment.providers.httpx.AsyncClient", TimeoutClient)

    result = asyncio.run(enrich_ip("198.51.100.10"))
    assert result["abuseipdb"]["status"] == "error"
    assert result["abuseipdb"]["source"] == "fallback"


def test_virustotal_timeout_falls_back(monkeypatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    monkeypatch.setattr("enrichment.providers.httpx.AsyncClient", TimeoutClient)

    result = asyncio.run(enrich_hash("a" * 64))
    assert result["status"] == "error"
    assert result["source"] == "fallback"
    assert result["malicious"] == 0
    assert result["suspicious"] == 0


def test_missing_api_keys_returns_mock_provider_values(monkeypatch) -> None:
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("GEOIP_DB_PATH", raising=False)

    ip_result = asyncio.run(enrich_ip("198.51.100.10"))
    hash_result = asyncio.run(enrich_hash("a" * 64))

    assert ip_result["abuseipdb"] == {
        "source": "mock",
        "abuse_confidence": 0,
        "status": "mock",
    }
    assert ip_result["geoip"] == {
        "source": "mock",
        "country": "Unknown",
        "city": "Unknown",
        "asn": "Unknown",
    }
    assert hash_result == {
        "status": "mock",
        "source": "mock",
        "malicious": 0,
        "suspicious": 0,
    }


def test_provider_responses_are_parsed(monkeypatch) -> None:
    class Response:
        def __init__(self, body) -> None:
            self.body = body

        def raise_for_status(self) -> None:
            return None

        def json(self):
            return self.body

    class ProviderClient:
        def __init__(self, timeout: float) -> None:
            assert timeout == 5.0

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, **kwargs):
            if "abuseipdb" in url:
                return Response({"data": {"abuseConfidenceScore": 82}})
            return Response({
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 2, "suspicious": 3}
                    }
                }
            })

    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    monkeypatch.delenv("GEOIP_DB_PATH", raising=False)
    monkeypatch.setattr("enrichment.providers.httpx.AsyncClient", ProviderClient)

    ip_result = asyncio.run(enrich_ip("198.51.100.10"))
    hash_result = asyncio.run(enrich_hash("a" * 64))

    assert ip_result["abuseipdb"]["abuse_confidence"] == 82
    assert hash_result["malicious"] == 2
    assert hash_result["suspicious"] == 3


def test_geoip_uses_configured_city_database(monkeypatch, tmp_path: Path) -> None:
    database_path = tmp_path / "GeoLite2-City.mmdb"
    database_path.touch()

    class Reader:
        def __init__(self, path: str) -> None:
            assert path == str(database_path)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def metadata(self):
            return SimpleNamespace(database_type="GeoLite2-City")

        def city(self, ip: str):
            assert ip == "198.51.100.10"
            return SimpleNamespace(
                country=SimpleNamespace(name="United States", iso_code="US"),
                city=SimpleNamespace(name="Example City"),
            )

    monkeypatch.setenv("GEOIP_DB_PATH", str(database_path))
    monkeypatch.setattr("enrichment.providers.geoip2.database.Reader", Reader)

    result = asyncio.run(enrich_ip("198.51.100.10"))

    assert result["geoip"] == {
        "source": "geoip2",
        "status": "enriched",
        "country": "United States",
        "city": "Example City",
        "asn": "Unknown",
    }


def test_missing_geoip_database_uses_mock_values(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GEOIP_DB_PATH", str(tmp_path / "missing.mmdb"))

    result = asyncio.run(enrich_ip("198.51.100.10"))

    assert result["geoip"] == {
        "source": "mock",
        "country": "Unknown",
        "city": "Unknown",
        "asn": "Unknown",
    }
