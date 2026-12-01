"""GeoIP enrichment tools — IP geolocation and ASN lookup via MaxMind GeoLite2."""

from __future__ import annotations

import ipaddress
import logging
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..toolchain import join_platform_path
from ..tshark.client import TSharkClient  # noqa: TCH001
from .envelope import envelope_response, error_response, normalize_tool_result, parse_tool_result, success_response
from .formatting import INFO, has_tsv_data_rows, tsv_body_and_rows

if TYPE_CHECKING:
    from collections.abc import Mapping

logger = logging.getLogger("wireshark_mcp")

_GEOIP_AVAILABLE = False
_geoip2_readers: dict[tuple[str, str | None], tuple[Any, Any]] = {}
_ADDRESS_NOT_FOUND_ERRORS: tuple[type[BaseException], ...] = ()
_GEOIP_DB_FILENAMES = ("GeoLite2-City.mmdb", "GeoLite2-Country.mmdb", "GeoLite2-ASN.mmdb")

try:
    import geoip2.database
    import geoip2.errors

    _GEOIP_AVAILABLE = True
    _ADDRESS_NOT_FOUND_ERRORS = (geoip2.errors.AddressNotFoundError,)
except ImportError:
    pass


def is_geoip_available() -> bool:
    """Return True when geoip2 is installed and a GeoLite2 .mmdb file is discoverable."""
    return bool(_GEOIP_AVAILABLE and _find_geoip_dbs()[0] is not None)


def _iter_geoip_dirs(
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    home: str | None = None,
) -> list[str]:
    """Return ordered GeoLite2 search directories for the target platform."""
    plat = platform or sys.platform
    environ = os.environ if env is None else env
    resolved_home = home or os.path.expanduser("~")

    candidates = [join_platform_path(resolved_home, ".wireshark-mcp", "geoip", platform=plat)]
    if plat == "win32":
        program_data = environ.get("PROGRAMDATA") or r"C:\ProgramData"
        local_appdata = environ.get("LOCALAPPDATA") or join_platform_path(
            resolved_home, "AppData", "Local", platform="win32"
        )
        candidates.extend(
            [
                join_platform_path(program_data, "MaxMind", "GeoIPUpdate", "GeoIP", platform="win32"),
                join_platform_path(program_data, "GeoIP", platform="win32"),
                join_platform_path(local_appdata, "GeoIP", platform="win32"),
            ]
        )
    else:
        candidates.extend(
            [
                "/var/lib/GeoIP",
                "/usr/share/GeoIP",
                "/usr/local/share/GeoIP",
                "/opt/homebrew/share/GeoIP",
            ]
        )

    deduped: list[str] = []
    for candidate in candidates:
        if candidate not in deduped:
            deduped.append(candidate)
    return deduped


def _find_geoip_dbs() -> tuple[Path | None, Path | None]:
    """Locate the primary GeoLite2 database and an optional companion ASN database."""
    candidates: list[Path] = []
    asn_candidates: list[Path] = []

    env_path = os.environ.get("GEOIP_DB_PATH")
    if env_path:
        explicit = Path(env_path)
        if explicit.is_dir():
            candidates.extend(explicit / name for name in _GEOIP_DB_FILENAMES)
            asn_candidates.append(explicit / "GeoLite2-ASN.mmdb")
        else:
            candidates.append(explicit)
            if explicit.name != "GeoLite2-ASN.mmdb":
                asn_candidates.append(explicit.parent / "GeoLite2-ASN.mmdb")

    for directory in _iter_geoip_dirs():
        base = Path(directory)
        candidates.extend(base / name for name in _GEOIP_DB_FILENAMES)
        asn_candidates.append(base / "GeoLite2-ASN.mmdb")

    primary = next((p for p in candidates if p.is_file()), None)
    if primary is None:
        return None, None

    if primary.name == "GeoLite2-ASN.mmdb":
        return primary, None

    sibling_asn = primary.parent / "GeoLite2-ASN.mmdb"
    if sibling_asn not in asn_candidates:
        asn_candidates.insert(0, sibling_asn)
    companion_asn = next((p for p in asn_candidates if p != primary and p.is_file()), None)
    return primary, companion_asn


def _find_geoip_db() -> Path | None:
    """Search for GeoLite2 database in standard locations."""
    return _find_geoip_dbs()[0]


def _get_readers() -> tuple[Any, Any] | None:
    """Get or create cached GeoIP2 database readers keyed by resolved database paths."""
    primary, companion_asn = _find_geoip_dbs()
    if primary is None:
        return None

    key = (str(primary), str(companion_asn) if companion_asn else None)
    cached = _geoip2_readers.get(key)
    if cached is not None:
        return cached

    primary_reader = geoip2.database.Reader(str(primary))
    asn_reader = geoip2.database.Reader(str(companion_asn)) if companion_asn else None
    readers = (primary_reader, asn_reader)
    _geoip2_readers[key] = readers
    logger.info("GeoIP database loaded: %s", primary)
    if companion_asn is not None:
        logger.info("GeoIP companion ASN database loaded: %s", companion_asn)
    return readers


def _get_reader() -> Any:
    """Get or create the primary GeoIP2 database reader."""
    readers = _get_readers()
    return readers[0] if readers is not None else None


def _lookup_ip(primary_reader: Any, asn_reader: Any, ip: str) -> tuple[str, str, str, str]:
    """Dispatch lookup according to reader metadata (City, Country, or ASN)."""
    country = city = asn = org = "—"
    metadata_fn = getattr(primary_reader, "metadata", None)
    db_type = str(getattr(metadata_fn(), "database_type", "")) if callable(metadata_fn) else ""

    try:
        if "ASN" in db_type:
            resp = primary_reader.asn(ip)
            if getattr(resp, "autonomous_system_number", None):
                asn = f"AS{resp.autonomous_system_number}"
            org = getattr(resp, "autonomous_system_organization", None) or "—"
        elif "Country" in db_type and "City" not in db_type:
            resp = primary_reader.country(ip)
            country = resp.country.iso_code or "—"
        else:
            resp = primary_reader.city(ip)
            country = resp.country.iso_code or "—"
            city = resp.city.name or "—"
            if hasattr(resp, "traits") and resp.traits.autonomous_system_number:
                asn = f"AS{resp.traits.autonomous_system_number}"
                org = resp.traits.autonomous_system_organization or "—"
    except _ADDRESS_NOT_FOUND_ERRORS:
        logger.debug("No GeoIP record for %s", ip)
    except Exception as exc:
        logger.warning("GeoIP lookup failed for %s: %s", ip, exc)

    if asn == "—" and asn_reader is not None and asn_reader is not primary_reader:
        try:
            asn_resp = asn_reader.asn(ip)
            if getattr(asn_resp, "autonomous_system_number", None):
                asn = f"AS{asn_resp.autonomous_system_number}"
            org = getattr(asn_resp, "autonomous_system_organization", None) or "—"
        except _ADDRESS_NOT_FOUND_ERRORS:
            logger.debug("No GeoIP ASN record for %s", ip)
        except Exception as exc:
            logger.warning("GeoIP ASN lookup failed for %s: %s", ip, exc)

    return country, city, asn, org


def _is_public_ip(ip_str: str) -> bool:
    """Return True only when ``ip_str`` is a valid globally routable IP address."""
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def make_geoip_tools(client: TSharkClient) -> list[tuple[str, Any]]:
    """Build GeoIP enrichment tools."""

    async def wireshark_geoip_enrich(pcap_file: str, limit: int = 50) -> str:
        """[Enrichment] GeoIP lookup for unique IPs — country, city, ASN. Needs GeoLite2 DB."""
        if not _GEOIP_AVAILABLE:
            return error_response(
                "geoip2 library not installed. Install with: pip install wireshark-mcp[geoip]",
                error_type="DependencyMissing",
            )

        readers = _get_readers()
        if readers is None:
            return error_response(
                "GeoLite2 database not found. Place GeoLite2-City.mmdb in "
                "~/.wireshark-mcp/geoip/ or set GEOIP_DB_PATH environment variable. "
                "Download from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data",
                error_type="DatabaseMissing",
            )
        primary_reader, asn_reader = readers

        result = await client.extract_fields(
            pcap_file, ["ip.src", "ip.dst", "ipv6.src", "ipv6.dst"], display_filter="ip || ipv6", limit=10000
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No IP packets found in capture.")

        _, rows = tsv_body_and_rows(data, header_hints=("ip.src", "ipv6.src"))
        unique_ips: set[str] = set()
        for parts in rows:
            for part in parts:
                for candidate in part.split(","):
                    ip = candidate.strip().strip('"')
                    if ip and _is_public_ip(ip):
                        unique_ips.add(ip)

        if not unique_ips:
            return success_response(f"{INFO} All IPs are private/reserved — no GeoIP data to enrich.")

        results: list[str] = []
        results.append(f"{'IP':<39} {'Country':<8} {'City':<20} {'ASN':<10} {'Org'}")
        results.append("-" * 100)

        enriched = 0
        for ip in sorted(unique_ips)[:limit]:
            country, city, asn, org = _lookup_ip(primary_reader, asn_reader, ip)
            results.append(f"{ip:<39} {country:<8} {city:<20} {asn:<10} {org}")
            enriched += 1

        header = f"{INFO} Enriched {enriched}/{len(unique_ips)} public IPs"
        scan_truncated = wrapped.get("truncated") is True
        truncated = scan_truncated or len(unique_ips) > limit
        if len(unique_ips) > limit:
            header += f" (showing first {limit})"
        if scan_truncated:
            header += " [packet scan hit 10,000-row ceiling]"
        results.insert(0, header + "\n")

        if truncated:
            return envelope_response("\n".join(results), coverage={"status": "partial"}, truncated=True)
        return success_response("\n".join(results))

    return [
        ("wireshark_geoip_enrich", wireshark_geoip_enrich),
    ]
