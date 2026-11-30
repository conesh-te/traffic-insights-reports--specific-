#!/usr/bin/env python3
"""Create a branded, read-only ThousandEyes single-IP investigation report."""

from __future__ import annotations

import base64
import getpass
import html
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import truststore


API_BASE = "https://api.thousandeyes.com/v7"
API_HOST = "api.thousandeyes.com"
MAX_LOOKBACK_SECONDS = 30 * 24 * 60 * 60  # Traffic Insights provides a 30-day view.
MAX_PAGES_PER_ACCOUNT = 1000
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
OUTPUT_DIR = Path(__file__).resolve().parent / "reports"
LOGO_PATH = Path(__file__).resolve().parent / "assets" / "thousandeyes-mark.png"


class ApiError(RuntimeError):
    """A safe, user-facing API retrieval error."""


API_SSL_CONTEXT = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def create_ssl_context(ca_bundle: str = "") -> ssl.SSLContext:
    """Use OS trust roots and, optionally, add a corporate PEM CA certificate."""
    context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # PROTOCOL_TLS_CLIENT enables CERT_REQUIRED and hostname checking by default.
    if ca_bundle:
        pem_path = Path(ca_bundle).expanduser()
        if not pem_path.is_file():
            raise ApiError(f"CA PEM file not found: {pem_path}")
        try:
            context.load_verify_locations(cafile=str(pem_path))
        except (OSError, ssl.SSLError) as exc:
            raise ApiError("Could not load the corporate CA PEM file. Check that it is a valid PEM certificate.") from exc
    return context


def configure_ssl_context() -> None:
    """Use system trust by default; optionally add a corporate CA PEM from TE_CA_BUNDLE."""
    global API_SSL_CONTEXT
    ca_bundle = os.environ.get("TE_CA_BUNDLE", "").strip()
    API_SSL_CONTEXT = create_ssl_context(ca_bundle)


def render_progress(current: int, total: int, message: str, newline: bool = False) -> None:
    """Render truthful account-level progress and the current retrieval status."""
    total = max(1, total)
    current = max(0, min(current, total))
    percent = int(current / total * 100)
    width = 24
    filled = int(width * percent / 100)
    bar = "#" * filled + "-" * (width - filled)
    line = f"[{bar}] {percent:3d}%  {message}"
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[2K" + line)
        if newline:
            sys.stderr.write("\n")
        sys.stderr.flush()
    else:
        print(line, file=sys.stderr, flush=True)


def render_status(message: str, newline: bool = False) -> None:
    """Update the current terminal status line without creating another progress bar."""
    line = f"Status: {message}"
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[2K" + line)
        if newline:
            sys.stderr.write("\n")
        sys.stderr.flush()
    else:
        print(line, file=sys.stderr, flush=True)


def validate_api_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname != API_HOST
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 443)
        or parsed.fragment
    ):
        raise ApiError("The API returned a pagination link outside the approved ThousandEyes host.")
    if not (parsed.path == "/v7" or parsed.path.startswith("/v7/")):
        raise ApiError("The API returned a pagination link outside the v7 API path.")
    return url


def api_get(url: str, token: str, retries: int = 3, timeout: int = 45) -> dict[str, Any]:
    """Make one authenticated, TLS-verified GET request to the standard API host."""
    url = validate_api_url(url)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/hal+json",
        "User-Agent": "TrafficInsightsCustomReport/1.0",
    }

    for attempt in range(retries + 1):
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=API_SSL_CONTEXT) as response:
                validate_api_url(response.geturl())
                raw = response.read()
            try:
                payload = json.loads(raw.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ApiError("ThousandEyes returned a response that was not valid JSON.") from exc
            if not isinstance(payload, dict):
                raise ApiError("ThousandEyes returned an unexpected response format.")
            return payload
        except urllib.error.HTTPError as exc:
            if exc.code in RETRYABLE_STATUS and attempt < retries:
                retry_after = exc.headers.get("Retry-After", "")
                try:
                    delay = min(max(float(retry_after), 0), 30)
                except ValueError:
                    delay = min(2**attempt, 8)
                time.sleep(delay)
                continue
            # Do not print request URLs, response bodies, or authorization headers.
            raise ApiError(f"ThousandEyes API returned HTTP {exc.code} for {urllib.parse.urlsplit(url).path}.") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            if attempt < retries:
                time.sleep(min(2**attempt, 8))
                continue
            if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ssl.SSLCertVerificationError):
                raise ApiError(
                    "TLS certificate verification failed. Check the system trust store or provide the corporate CA PEM file."
                ) from exc
            raise ApiError("Could not reach the ThousandEyes API. Check network access and TLS certificates.") from exc

    raise ApiError("The ThousandEyes request failed after retries.")


def query_url(path: str, params: dict[str, str] | None = None) -> str:
    query = urllib.parse.urlencode(params or {})
    return f"{API_BASE}{path}" + (f"?{query}" if query else "")


def get_account_groups(token: str) -> list[dict[str, Any]]:
    payload = api_get(query_url("/account-groups"), token)
    groups = payload.get("accountGroups")
    if not isinstance(groups, list):
        raise ApiError("The account-groups response did not contain an accountGroups list.")
    return [group for group in groups if isinstance(group, dict) and group.get("aid")]


def get_flow_records(
    token: str,
    aid: str,
    start: datetime,
    end: datetime,
    progress_callback: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    params = {
        "aid": aid,
        "startDate": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "endDate": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    next_url: str | None = query_url("/traffic-insights/flows", params)
    records: list[dict[str, Any]] = []
    page_count = 0

    while next_url:
        page_count += 1
        if page_count > MAX_PAGES_PER_ACCOUNT:
            raise ApiError(f"Pagination exceeded {MAX_PAGES_PER_ACCOUNT} pages for AID {aid}.")
        if progress_callback:
            progress_callback(f"AID {aid} · waiting for page {page_count}")
        payload = api_get(next_url, token)
        if payload.get("error"):
            # The API can report a stream failure inside an HTTP 200 response.
            raise ApiError(f"The Traffic Insights export for AID {aid} was incomplete.")
        flows = payload.get("flows", [])
        if not isinstance(flows, list):
            raise ApiError(f"The Traffic Insights response for AID {aid} had an unexpected flows field.")
        records.extend(flow for flow in flows if isinstance(flow, dict))
        if progress_callback:
            progress_callback(f"AID {aid} · received page {page_count} · {len(records):,} flow records")

        links = payload.get("_links", {})
        next_link = links.get("next") if isinstance(links, dict) else None
        href = next_link.get("href") if isinstance(next_link, dict) else None
        next_url = urllib.parse.urljoin(next_url, href) if href else None
        if next_url:
            validate_api_url(next_url)

    return records


def prompt_duration() -> timedelta:
    while True:
        raw = input("Lookback period [24h; examples: 1h, 24h, 7d, 15d, 30d; max 30d]: ").strip() or "24h"
        match = re.fullmatch(r"(\d+)\s*([smhdSMHD]?)", raw)
        if not match:
            print("Enter a whole number with an optional unit: s (seconds), m (minutes), h (hours), or d (days).")
            continue
        amount = int(match.group(1))
        unit = (match.group(2) or "h").lower()
        seconds_per_unit = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        seconds = amount * seconds_per_unit
        if 1 <= seconds <= MAX_LOOKBACK_SECONDS:
            return timedelta(seconds=seconds)
        print("Enter a period of at least 1 second and no more than 30 days.")


def prompt_ip_address() -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    while True:
        raw = input("IP address to investigate: ").strip()
        try:
            return ipaddress.ip_address(raw)
        except ValueError:
            print("Enter a valid IPv4 or IPv6 address.")


def prompt_ip_role() -> tuple[str, str]:
    while True:
        print("\nSearch this IP as:")
        print("  1. Source / client (clientIp)")
        print("  2. Destination / server (serverIp)")
        choice = input("Choose 1 or 2: ").strip()
        if choice == "1":
            return "clientIp", "Source / client"
        if choice == "2":
            return "serverIp", "Destination / server"
        print("Enter 1 or 2.")


def prompt_timezone() -> ZoneInfo:
    while True:
        value = input("Report time zone [America/Mexico_City]: ").strip() or "America/Mexico_City"
        try:
            return ZoneInfo(value)
        except ZoneInfoNotFoundError:
            print("Unknown IANA time zone. Example: America/Mexico_City.")


def prompt_yes_no(question: str, default_no: bool = True) -> bool:
    hint = "y/N" if default_no else "Y/n"
    answer = input(f"{question} [{hint}]: ").strip().lower()
    if not answer:
        return not default_no
    return answer in {"s", "si", "sí", "y", "yes"}


def prompt_token() -> str:
    token = getpass.getpass("ThousandEyes API token (input hidden): ").strip()
    if not token:
        raise ApiError("No token was entered.")
    if any(ch.isspace() for ch in token):
        raise ApiError("The token contains whitespace; check its value locally.")
    return token


def prompt_aids() -> list[str]:
    raw_aids = input("AID or comma-separated AIDs to include: ").strip()
    aids = list(dict.fromkeys(item.strip() for item in raw_aids.split(",") if item.strip()))
    if not aids or any(not aid.isdigit() for aid in aids):
        raise ApiError("Enter one or more numeric AIDs separated by commas.")
    return aids


def select_account_groups(
    groups: list[dict[str, Any]], all_org: bool, requested_aids: list[str] | None = None
) -> tuple[list[dict[str, Any]], str | None, str | None]:
    if all_org:
        orgs: dict[str, str] = {}
        for group in groups:
            org_id = str(group.get("orgId", "")).strip()
            if org_id:
                orgs.setdefault(org_id, str(group.get("organizationName") or "Organization"))
        if not orgs:
            raise ApiError("No OrgID values were found in the account groups visible to this token.")
        print("\nOrganizations available to this token:")
        for org_id, org_name in sorted(orgs.items()):
            count = sum(1 for group in groups if str(group.get("orgId", "")) == org_id)
            print(f"  {org_id}  |  {org_name}  |  {count} AID(s)")
        org_id = input("OrgID to include: ").strip()
        selected = [group for group in groups if str(group.get("orgId", "")) == org_id]
        if not selected:
            raise ApiError("That OrgID is not among the account groups accessible to this token.")
        return selected, org_id, orgs.get(org_id, "Organization")

    aids = requested_aids if requested_aids is not None else prompt_aids()
    groups_by_aid = {str(group.get("aid")): group for group in groups}
    selected = []
    for aid in aids:
        group = groups_by_aid.get(aid)
        if group is None:
            print(f"Notice: AID {aid} was not listed for this token; it will be queried directly.")
            group = {"aid": aid, "accountGroupName": f"AID {aid}"}
        selected.append(group)
    return selected, None, None


def format_time(value: datetime | None, zone: ZoneInfo) -> str:
    if not value:
        return "No timestamped data"
    return value.astimezone(zone).strftime("%b %d, %Y · %I:%M:%S %p")


def parse_flow_time(value: Any) -> datetime | None:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def integer(value: Any) -> int:
    try:
        return int(value or 0)
    except (ValueError, TypeError):
        return 0


def protocol_label(value: Any) -> str:
    """Translate common IANA IP protocol numbers to readable labels."""
    labels = {
        "1": "ICMP",
        "2": "IGMP",
        "6": "TCP",
        "17": "UDP",
        "47": "GRE",
        "50": "ESP",
        "51": "AH",
        "58": "ICMPv6",
        "89": "OSPF",
    }
    raw = str(value).strip() if value not in (None, "") else ""
    return labels.get(raw, raw.upper() if raw else "Not reported")


def traffic_size(value: int | float) -> str:
    amount = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if amount < 1000 or unit == "TB":
            return f"{amount:,.2f} {unit}"
        amount /= 1000
    return f"{amount:,.2f} TB"


def duration_label(seconds: float) -> str:
    """Format a non-negative time delta without losing useful boundary detail."""
    remaining = max(0, int(round(seconds)))
    days, remaining = divmod(remaining, 86400)
    hours, remaining = divmod(remaining, 3600)
    minutes, remaining = divmod(remaining, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    if minutes or hours or days:
        parts.append(f"{minutes}m")
    if remaining or not parts:
        parts.append(f"{remaining}s")
    return " ".join(parts)


def analyze_coverage(
    records: list[tuple[dict[str, Any], dict[str, Any]]],
    failures: list[tuple[dict[str, Any], str]],
    start: datetime,
    end: datetime,
) -> dict[str, Any]:
    timestamps = [parse_flow_time(flow.get("ts")) for _, flow in records]
    timestamps = [stamp for stamp in timestamps if stamp]
    obs_start = min(timestamps) if timestamps else None
    obs_end = max(timestamps) if timestamps else None
    requested_seconds = max(1, (end - start).total_seconds())
    start_gap = max(0, (obs_start - start).total_seconds()) if obs_start else requested_seconds
    end_gap = max(0, (end - obs_end).total_seconds()) if obs_end else requested_seconds
    overlap_start = max(obs_start, start) if obs_start else None
    overlap_end = min(obs_end, end) if obs_end else None
    observed_seconds = max(0, (overlap_end - overlap_start).total_seconds()) if overlap_start and overlap_end else 0
    coverage_pct = min(100, observed_seconds / requested_seconds * 100)
    edge_tolerance = min(300, requested_seconds * .02)
    complete_window = bool(timestamps) and not failures and start_gap <= edge_tolerance and end_gap <= edge_tolerance

    if failures:
        status = "INCOMPLETE EXPORT"
        message = f"{len(failures)} account group(s) failed to export. Organization-wide totals are incomplete."
    elif not timestamps:
        status = "NO FLOW RECORDS"
        message = "No timestamped flow records were returned for the requested window."
    elif complete_window:
        status = "COMPLETE COVERAGE"
        message = (
            f"Returned timestamps reach both edges of the requested {duration_label(requested_seconds)} window "
            f"within a {duration_label(edge_tolerance)} boundary tolerance. API pagination completed for all queried AIDs."
        )
    else:
        status = "PARTIAL COVERAGE"
        start_note = (
            f"first record is {duration_label(start_gap)} after the requested start"
            if start_gap > edge_tolerance else f"start edge is within {duration_label(edge_tolerance)} of the first record"
        )
        end_note = (
            f"last record is {duration_label(end_gap)} before the requested end"
            if end_gap > edge_tolerance else f"end edge is within {duration_label(edge_tolerance)} of the last record"
        )
        message = (
            f"The requested window was {duration_label(requested_seconds)}. The {duration_label(observed_seconds)} "
            f"timestamp span covers {coverage_pct:.1f}% of it; {start_note}, and the {end_note}. "
            f"Total uncovered time at the window edges: {duration_label(start_gap + end_gap)}."
        )

    message += " Coverage status is based on first/last record timestamps and successful pagination; it does not assert continuous telemetry."
    return {
        "status": status,
        "message": message,
        "obs_start": obs_start,
        "obs_end": obs_end,
        "requested_seconds": requested_seconds,
        "observed_seconds": observed_seconds,
        "coverage_pct": coverage_pct,
        "start_gap": start_gap,
        "end_gap": end_gap,
        "edge_tolerance": edge_tolerance,
    }


def aggregate(
    records_by_group: list[tuple[dict[str, Any], list[dict[str, Any]]]],
    org_wide: bool,
) -> dict[str, Any]:
    talkers: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    apps: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    servers: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    protocols: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    account_totals: dict[str, list[Any]] = {}
    all_records: list[tuple[dict[str, Any], dict[str, Any]]] = []
    client_total = server_total = 0

    for group, records in records_by_group:
        aid = str(group.get("aid", ""))
        group_name = str(group.get("accountGroupName") or f"AID {aid}")
        account_totals[aid] = [group_name, 0, 0, 0, []]
        for flow in records:
            cb = integer(flow.get("clientBytes"))
            sb = integer(flow.get("serverBytes"))
            client_total += cb
            server_total += sb
            account_totals[aid][1] += cb + sb
            account_totals[aid][2] += 1
            timestamp = parse_flow_time(flow.get("ts"))
            if timestamp:
                account_totals[aid][4].append(timestamp)
            all_records.append((group, flow))

            ip = str(flow.get("clientIp") or "Unclassified / unavailable")
            server_ip = str(flow.get("serverIp") or "Unclassified / unavailable")
            app = str(flow.get("appNameLong") or flow.get("finalAppName") or flow.get("appName") or "Unclassified / unavailable")
            protocol = protocol_label(flow.get("protocol"))
            if org_wide:
                ip = f"{group_name} · AID {aid} · {ip}"
                server_ip = f"{group_name} · AID {aid} · {server_ip}"
            for bucket, key in ((talkers, ip), (apps, app), (servers, server_ip), (protocols, protocol)):
                bucket[key][0] += cb + sb
                bucket[key][1] += 1

    totals = {
        "talkers": sorted(talkers.items(), key=lambda item: item[1][0], reverse=True)[:15],
        "apps": sorted(apps.items(), key=lambda item: item[1][0], reverse=True)[:15],
        "servers": sorted(servers.items(), key=lambda item: item[1][0], reverse=True)[:15],
        "protocols": sorted(protocols.items(), key=lambda item: item[1][0], reverse=True)[:15],
        "accounts": sorted(account_totals.items(), key=lambda item: item[1][1], reverse=True),
        "records": all_records,
        "client_bytes": client_total,
        "server_bytes": server_total,
    }
    return totals


def filter_records_for_ip(
    records_by_group: list[tuple[dict[str, Any], list[dict[str, Any]]]],
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    field: str,
) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """Filter records in memory by an exact clientIp or serverIp address."""
    filtered = []
    for group, records in records_by_group:
        matches = []
        for flow in records:
            try:
                flow_ip = ipaddress.ip_address(str(flow.get(field, "")))
            except ValueError:
                continue
            if flow_ip == target_ip:
                matches.append(flow)
        filtered.append((group, matches))
    return filtered


def render_table(rows: list[tuple[str, list[Any]]], title: str, kind: str) -> str:
    if not rows:
        return f'<section class="panel"><h2>{html.escape(title)}</h2><p class="muted">No matching flow records.</p></section>'
    peak = max((row[1][0] for row in rows), default=1) or 1
    body = []
    for index, (name, values) in enumerate(rows, 1):
        width = max(1, values[0] / peak * 100)
        body.append(
            f"<tr><td class='rank'>{index:02d}</td><td class='name'>{html.escape(str(name))}</td>"
            f"<td class='num'>{traffic_size(values[0])}</td><td><div class='track'><i style='width:{width:.2f}%'></i></div></td>"
            f"<td class='num records'>{values[1]:,}</td></tr>"
        )
    return (
        f'<section class="panel"><div class="section-heading"><div><span class="section-label">{html.escape(kind)}</span>'
        f"<h2>{html.escape(title)}</h2></div><span class='sort-label'>RANKED BY VOLUME</span></div>"
        f"<div class='table-wrap'><table><thead><tr><th>#</th><th>{html.escape(kind)}</th><th class='num'>Traffic</th>"
        f"<th>Relative volume</th><th class='num records'>Records</th></tr></thead><tbody>{''.join(body)}</tbody></table></div></section>"
    )


def excel_safe(value: Any) -> Any:
    """Prevent text values from being interpreted as spreadsheet formulas."""
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def write_excel(
    path: Path,
    selected: list[dict[str, Any]],
    records_by_group: list[tuple[dict[str, Any], list[dict[str, Any]]]],
    start: datetime,
    end: datetime,
    fetched_at: datetime,
    zone: ZoneInfo,
    org_id: str | None,
    org_name: str | None,
    target_ip: str,
    ip_field: str,
    role_label: str,
    export_coverage: dict[str, Any],
    progress_callback: Callable[[str], None] | None = None,
) -> None:
    """Write a styled workbook containing only the target IP's matched records."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError as exc:
        raise ApiError("Excel export requires openpyxl. Install it with: python -m pip install -r requirements.txt") from exc

    multi_aid = org_id is not None or len(selected) > 1
    summary = aggregate(records_by_group, multi_aid)
    coverage = export_coverage
    total_bytes = summary["client_bytes"] + summary["server_bytes"]
    counterparty_key = "servers" if ip_field == "clientIp" else "talkers"
    counterparty_header = "Destination IP" if ip_field == "clientIp" else "Source / client IP"
    counterparty_field = "serverIp" if ip_field == "clientIp" else "clientIp"
    distinct_counterparties = len({
        (str(group.get("aid")), str(flow.get(counterparty_field))) if multi_aid else str(flow.get(counterparty_field))
        for group, flow in summary["records"] if flow.get(counterparty_field)
    })
    if org_id is not None:
        scope = f"Organization {org_name or ''} · OrgID {org_id}"
    elif multi_aid:
        scope = "Selected AIDs · " + ", ".join(str(group.get("aid")) for group in selected)
    else:
        scope = f"{selected[0].get('accountGroupName') or 'Account group'} · AID {selected[0].get('aid')}"

    wb = Workbook()
    wb.properties.title = f"ThousandEyes Traffic Insights IP Investigation - {target_ip}"
    wb.properties.subject = scope
    wb.properties.creator = "TAM Alfonso Reyes"
    wb.properties.description = "Read-only Traffic Insights export and IP investigation workbook."
    navy_fill = PatternFill("solid", fgColor="FF071A2B")
    secondary_fill = PatternFill("solid", fgColor="FF0B2A45")
    orange_fill = PatternFill("solid", fgColor="FFF26B21")
    white_font = Font(name="Aptos", color="FFFFFFFF", size=10)
    gray_font = Font(name="Aptos", color="FFB8C4CF", size=10)
    title_font = Font(name="Aptos Display", color="FFF26B21", bold=True, size=15)
    header_alignment = Alignment(vertical="center", wrap_text=True)
    body_alignment = Alignment(vertical="top", wrap_text=False)

    def style_sheet(ws: Any, headers: list[str], rows: list[list[Any]], sheet_name: str) -> None:
        ws.sheet_view.showGridLines = False
        ws.sheet_properties.tabColor = "F26B21"
        ws.append(headers)
        row_total = len(rows)
        report_interval = max(1000, row_total // 20)
        for row_idx, row in enumerate(rows, start=2):
            ws.append([excel_safe(value) for value in row])
            fill = secondary_fill if row_idx % 2 == 0 else navy_fill
            for cell in ws[row_idx]:
                cell.fill = fill
                cell.font = white_font if row_idx % 2 else gray_font
                cell.alignment = body_alignment
                if isinstance(cell.value, (int, float)):
                    cell.number_format = "#,##0"
            completed = row_idx - 1
            if progress_callback and sheet_name == "Flow Detail" and (
                completed % report_interval == 0 or completed == row_total
            ):
                progress_callback(f"Formatting Flow Detail · {completed:,}/{row_total:,} rows")
        for cell in ws[1]:
            cell.fill = orange_fill
            cell.font = Font(name="Aptos", color="FF071A2B", bold=True, size=10)
            cell.alignment = header_alignment
        ws.row_dimensions[1].height = 25
        if ws.max_row > 1 and len(headers) > 1:
            ws.auto_filter.ref = ws.dimensions
        ws.freeze_panes = "A2"
        for column in range(1, len(headers) + 1):
            values = [str(ws.cell(row=row, column=column).value or "") for row in range(1, min(ws.max_row, 100) + 1)]
            width = min(48, max(12, max((len(value) for value in values), default=12) + 2))
            ws.column_dimensions[get_column_letter(column)].width = width

    summary_ws = wb.active
    summary_ws.title = "Summary"
    summary_ws.sheet_view.showGridLines = False
    summary_ws.sheet_properties.tabColor = "F26B21"
    summary_ws.append(["ThousandEyes Traffic Insights", "IP Investigation"])
    summary_ws["A1"].fill = navy_fill
    summary_ws["A1"].font = title_font
    summary_ws["B1"].fill = navy_fill
    summary_ws["B1"].font = title_font
    summary_rows = [
        ["Scope", scope],
        ["Investigation IP", target_ip],
        ["IP role", role_label],
        ["Filter field", ip_field],
        ["Coverage status", coverage["status"]],
        ["Requested start", format_time(start, zone)],
        ["Requested end", format_time(end, zone)],
        ["First returned flow", format_time(coverage["obs_start"], zone)],
        ["Last returned flow", format_time(coverage["obs_end"], zone)],
        ["Observed timestamp span", duration_label(coverage["observed_seconds"])],
        ["Requested window", duration_label(coverage["requested_seconds"])],
        ["Timestamp-span coverage", f"{coverage['coverage_pct']:.1f}%"],
        ["Uncovered time at window edges", duration_label(coverage["start_gap"] + coverage["end_gap"])],
        ["Coverage notes", coverage["message"]],
        ["Successfully queried AIDs", len(records_by_group)],
        ["Failed AIDs", coverage.get("failed_aids", 0)],
        ["Matching flow records", len(summary["records"])],
        ["Distinct counterparties", distinct_counterparties],
        ["Total traffic bytes", total_bytes],
        ["Client to server bytes", summary["client_bytes"]],
        ["Server to client bytes", summary["server_bytes"]],
        ["Retrieved", format_time(fetched_at, zone)],
        ["Time zone", zone.key],
        ["Credit", "Created by TAM Alfonso Reyes"],
    ]
    for row in summary_rows:
        summary_ws.append([excel_safe(value) for value in row])
    for row_idx in range(2, summary_ws.max_row + 1):
        fill = secondary_fill if row_idx % 2 == 0 else navy_fill
        for cell in summary_ws[row_idx]:
            cell.fill = fill
            cell.font = gray_font if cell.column == 1 else white_font
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    summary_ws.column_dimensions["A"].width = 32
    summary_ws.column_dimensions["B"].width = 90
    summary_ws.freeze_panes = "A2"
    summary_ws.sheet_properties.pageSetUpPr.fitToPage = True

    def add_rank_sheet(name: str, rows: list[tuple[str, list[int]]], entity_header: str) -> None:
        ws = wb.create_sheet(name)
        export_rows = [
            [rank, entity, values[0], traffic_size(values[0]), values[1]]
            for rank, (entity, values) in enumerate(rows, 1)
        ]
        style_sheet(ws, ["Rank", entity_header, "Traffic bytes", "Traffic", "Flow records"], export_rows, name)

    add_rank_sheet("Top Counterparties", summary[counterparty_key], counterparty_header)
    add_rank_sheet("Protocols", summary["protocols"], "Protocol")
    add_rank_sheet("Applications", summary["apps"], "Application")
    if multi_aid:
        account_rows = [
            [rank, f"{values[0]} · AID {aid}", values[1], traffic_size(values[1]), values[2]]
            for rank, (aid, values) in enumerate(summary["accounts"], 1)
        ]
        style_sheet(
            wb.create_sheet("Account Groups"),
            ["Rank", "Account group", "Traffic bytes", "Traffic", "Flow records"],
            account_rows,
            "Account Groups",
        )

    flow_headers = [
        "Timestamp UTC", "Account group", "AID", "Source / client IP", "Destination / server IP", "Server port", "Protocol",
        "Protocol name", "Application", "Application name", "Traffic bytes", "Client bytes", "Server bytes", "Client packets",
        "Server packets", "Exporter IP", "Device", "Interface", "Site ID", "Server country", "Server city", "Server ASN",
    ]
    flow_rows = []
    flow_total = len(summary["records"])
    flow_interval = max(1000, flow_total // 20)
    for flow_idx, (group, flow) in enumerate(summary["records"], start=1):
        flow_rows.append([
            flow.get("ts"), group.get("accountGroupName"), str(group.get("aid", "")), flow.get("clientIp"),
            flow.get("serverIp"), flow.get("serverPort"), flow.get("protocol"), protocol_label(flow.get("protocol")),
            flow.get("appName"), flow.get("appNameLong") or flow.get("finalAppName"),
            integer(flow.get("clientBytes")) + integer(flow.get("serverBytes")), flow.get("clientBytes"),
            flow.get("serverBytes"), flow.get("clientPkts"), flow.get("serverPkts"), flow.get("exporterIp"),
            flow.get("devId"), flow.get("ifName"), flow.get("siteId"), flow.get("serverGeoLocCountry"),
            flow.get("serverGeoLocCity"), flow.get("serverGeoLocAsn"),
        ])
        if progress_callback and (flow_idx % flow_interval == 0 or flow_idx == flow_total):
            progress_callback(f"Preparing Flow Detail · {flow_idx:,}/{flow_total:,} rows")
    style_sheet(wb.create_sheet("Flow Detail"), flow_headers, flow_rows, "Flow Detail")
    if progress_callback:
        progress_callback("Saving workbook to disk")
    wb.save(path)
    if progress_callback:
        progress_callback("Excel workbook saved")


def build_ip_report(
    selected: list[dict[str, Any]],
    matched_by_group: list[tuple[dict[str, Any], list[dict[str, Any]]]],
    failures: list[tuple[dict[str, Any], str]],
    start: datetime,
    end: datetime,
    fetched_at: datetime,
    zone: ZoneInfo,
    org_id: str | None,
    org_name: str | None,
    target_ip: str,
    ip_field: str,
    role_label: str,
    export_coverage: dict[str, Any],
    excel_filename: str,
) -> str:
    """Build an IP-focused report; coverage is measured before local filtering."""
    multi_aid = org_id is not None or len(selected) > 1
    summary = aggregate(matched_by_group, multi_aid)
    records = summary["records"]
    records_by_time = sorted(
        records,
        key=lambda pair: parse_flow_time(pair[1].get("ts")) or datetime.min.replace(tzinfo=timezone.utc),
        reverse=True,
    )
    matched_times = [parse_flow_time(flow.get("ts")) for _, flow in records]
    matched_times = [value for value in matched_times if value]
    matched_start = min(matched_times) if matched_times else None
    matched_end = max(matched_times) if matched_times else None
    total_bytes = summary["client_bytes"] + summary["server_bytes"]
    counterpart_key = "servers" if ip_field == "clientIp" else "talkers"
    counterpart_label = "DESTINATION IP" if ip_field == "clientIp" else "SOURCE / CLIENT IP"
    counterpart_title = "Top destinations" if ip_field == "clientIp" else "Top source clients"

    if org_id is not None:
        scope_title = f"Organization {org_name or ''} · OrgID {org_id}"
    elif multi_aid:
        scope_title = "Selected AIDs · " + ", ".join(str(group.get("aid")) for group in selected)
    else:
        scope_title = f"AID {selected[0].get('aid')}"

    coverage = export_coverage
    timeline = ""
    if coverage["obs_start"] and coverage["obs_end"]:
        left = max(0, min(100, (coverage["obs_start"] - start).total_seconds() / coverage["requested_seconds"] * 100))
        right = max(left, min(100, (coverage["obs_end"] - start).total_seconds() / coverage["requested_seconds"] * 100))
        timeline = (
            f"<div class='timeline-labels'><span>{format_time(start, zone)}</span><span>{format_time(end, zone)}</span></div>"
            f"<div class='timeline'><i style='left:{left:.3f}%;width:{max(.4, right-left):.3f}%'></i></div>"
            f"<div class='timeline-legend'><span>All returned flow timestamps, before IP filtering</span>"
            f"<strong>{coverage['coverage_pct']:.1f}% observed span</strong></div>"
        )
    observed_label = (
        f"{format_time(matched_start, zone)} — {format_time(matched_end, zone)}"
        if matched_start and matched_end else "No matching flows in this period"
    )
    failure_rows = "".join(
        f"<li>AID {html.escape(str(group.get('aid')))} · {html.escape(str(group.get('accountGroupName') or 'Account group'))}</li>"
        for group, _ in failures
    )
    failure_notice = (
        f"<div class='failure'><b>Some account groups could not be exported</b><ul>{failure_rows}</ul>"
        "Matching results may be incomplete for the selected scope.</div>" if failures else ""
    )
    account_table = ""
    if multi_aid:
        account_rows = [(f"{values[0]} · AID {aid}", [values[1], values[2]]) for aid, values in summary["accounts"]]
        account_table = render_table(account_rows, "Matched traffic by account group", "ACCOUNT GROUP")

    detail_limit = 500
    detail_rows = []
    for group, flow in records_by_time[:detail_limit]:
        values = [
            format_time(parse_flow_time(flow.get("ts")), zone), str(group.get("aid", "")),
            str(flow.get("clientIp") or "—"), str(flow.get("serverIp") or "—"),
            str(flow.get("serverPort") or "—"), protocol_label(flow.get("protocol")),
            str(flow.get("appNameLong") or flow.get("finalAppName") or flow.get("appName") or "—"),
            traffic_size(integer(flow.get("clientBytes")) + integer(flow.get("serverBytes"))),
        ]
        detail_rows.append("<tr>" + "".join(f"<td>{html.escape(value)}</td>" for value in values) + "</tr>")
    detail_note = (
        f"<p class='muted'>Showing the newest {len(detail_rows):,} of {len(records):,} matches. The Excel workbook contains every match.</p>"
        if len(records) > detail_limit else ""
    )
    detail_body = "".join(detail_rows) if detail_rows else "<tr><td colspan='8'>No matching flows.</td></tr>"
    detail_table = (
        f"<section class='panel'><div class='section-heading'><div><span class='section-label'>MATCHED RECORDS</span>"
        f"<h2>Flow detail · {len(records):,} matches</h2></div><span class='sort-label'>FILTERED LOCALLY</span></div>"
        f"{detail_note}<div class='table-wrap'><table><thead><tr>"
        f"{''.join(f'<th>{h}</th>' for h in ['Timestamp','AID','Source / client IP','Destination / server IP','Server port','Protocol','Application','Traffic'])}"
        f"</tr></thead><tbody>{detail_body}</tbody></table></div></section>"
    )

    logo_data = base64.b64encode(LOGO_PATH.read_bytes()).decode("ascii") if LOGO_PATH.exists() else ""
    logo_html = f'<div class="logo"><img src="data:image/png;base64,{logo_data}" alt="ThousandEyes"></div>' if logo_data else ""
    css = """<style>
:root{--navy:#071A2B;--navy2:#0B2A45;--orange:#F26B21;--white:#FFFFFF;--gray:#B8C4CF;--line:rgba(184,196,207,.2);--soft:rgba(242,107,33,.12)}
*{box-sizing:border-box}html{background:var(--navy)}body{margin:0;background:radial-gradient(ellipse at 88% 3%,rgba(11,42,69,.8),transparent 34%),var(--navy);color:var(--white);font:14px/1.55 Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}main{max-width:1240px;margin:auto;padding:26px 24px 50px}
.masthead,.page-credit{display:flex;justify-content:space-between;align-items:center;gap:12px}.masthead{border-bottom:1px solid var(--line);padding-bottom:15px;margin-bottom:16px}.brand{display:flex;align-items:center;gap:11px}.logo{width:43px;height:43px;display:grid;place-items:center;border-radius:50%;background:#fff}.logo img{width:37px;height:37px;object-fit:contain}.cisco,.tag,.eyebrow,.section-label,.sort-label,.kpi-label{font-size:9px;letter-spacing:.15em;text-transform:uppercase;font-weight:800;color:var(--gray)}.wordmark{font-size:19px;font-weight:750}.wordmark em{font-style:normal;color:var(--orange)}.tag,.pill,.sort-label{border:1px solid var(--line);border-radius:4px;padding:5px 8px}.hero{padding:25px 28px;margin:12px 0;background:linear-gradient(112deg,var(--navy2),rgba(11,42,69,.65));border:1px solid var(--line);border-left:4px solid var(--orange);border-radius:9px}.hero h1{color:var(--orange);font-size:32px;line-height:1.15;margin:6px 0}.hero p{color:var(--gray);margin:0}.meta{display:flex;flex-wrap:wrap;gap:7px;margin-top:13px}.pill{font-size:10px;color:var(--gray)}
.coverage,.panel,.kpi,.toolbar,.insight{background:var(--navy2);border:1px solid var(--line);border-radius:8px}.coverage{padding:13px 15px;margin:11px 0;border-left:3px solid var(--orange);background:var(--soft)}.coverage-title{color:var(--orange);font-size:10px;font-weight:850;letter-spacing:.12em}.coverage-copy,.muted{font-size:11px;color:var(--gray)}.timeline-labels,.timeline-legend{display:flex;justify-content:space-between;gap:8px;color:var(--gray);font-size:9px}.timeline{height:6px;position:relative;background:rgba(184,196,207,.18);border-radius:8px;margin:6px 0}.timeline i{position:absolute;top:0;bottom:0;background:var(--orange);border-radius:8px}.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:11px 0}.kpi{padding:13px 15px;border-top:2px solid var(--orange)}.kpi-value{font-size:21px;font-weight:750;margin:5px 0}.kpi-sub{font-size:10px;color:var(--gray)}.toolbar,.insight{display:flex;justify-content:space-between;align-items:center;gap:14px;padding:13px 15px;margin:11px 0}.btn{display:inline-block;border:0;border-radius:5px;background:var(--orange);color:var(--navy);font-weight:800;text-decoration:none;padding:8px 12px;cursor:pointer}.btn.secondary{background:transparent;border:1px solid var(--orange);color:var(--orange)}
.panel{padding:14px 15px;margin:11px 0}.two{display:grid;grid-template-columns:1fr 1fr;gap:11px}.section-heading{display:flex;justify-content:space-between;align-items:center;margin-bottom:9px}.section-heading h2{color:var(--orange);font-size:15px;margin:3px 0}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:11px}th{color:var(--gray);font-size:8px;text-align:left;text-transform:uppercase;letter-spacing:.1em;border-bottom:1px solid var(--line)}th,td{padding:7px;border-bottom:1px solid rgba(184,196,207,.11);white-space:nowrap}tbody tr:nth-child(even){background:rgba(7,26,43,.55)}.rank{color:var(--orange);font-weight:800}.num{text-align:right}.track{height:5px;background:rgba(184,196,207,.14);border-radius:8px;min-width:50px;overflow:hidden}.track i{display:block;height:100%;background:var(--orange)}.failure{padding:10px;border:1px solid var(--orange);margin:11px 0}.failure b{color:var(--orange)}.failure ul{margin:5px 0}.page-credit{border-top:1px solid var(--line);padding-top:9px;margin-top:17px;color:var(--gray);font-size:10px}.credit{color:var(--orange);font-weight:750}
@media(max-width:760px){main{padding:15px}.kpis{grid-template-columns:repeat(2,1fr)}.two{grid-template-columns:1fr}.toolbar,.insight{align-items:flex-start;flex-direction:column}.hero h1{font-size:27px}}
@media print{body,html{background:#fff;color:#111}main{max-width:none;padding:0 0 24px}.panel,.kpi,.coverage,.toolbar,.insight{background:#fff;color:#111;border:1px solid #bbb;break-inside:avoid}.toolbar .actions{display:none}th{color:#333;position:static}.page-credit{position:fixed;bottom:0;left:0;right:0;background:#fff;padding:5px 10px;border-top:1px solid #aaa}.credit{color:#9b410c}}
</style>"""
    export_count = sum(len(rows) for _, rows in matched_by_group)
    counterparty_field = "serverIp" if ip_field == "clientIp" else "clientIp"
    distinct_counterparties = len({
        (str(group.get("aid")), str(flow.get(counterparty_field))) if multi_aid else str(flow.get(counterparty_field))
        for group, flow in records if flow.get(counterparty_field)
    })
    failure_note = f" · {len(failures)} export failure(s)" if failures else ""

    return f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta name='color-scheme' content='dark'><title>IP Investigation · {html.escape(target_ip)}</title>{css}</head><body><main>
<div class='masthead'><div class='brand'>{logo_html}<div><span class='cisco'>CISCO</span><div class='wordmark'>Thousand<em>Eyes</em></div></div></div><span class='tag'>Traffic Insights · IP Investigation</span></div>
<header class='hero'><div class='eyebrow'>{html.escape(role_label)} · {html.escape(ip_field)}</div><h1>{html.escape(target_ip)}</h1><p>{html.escape(scope_title)}</p><div class='meta'><span class='pill'>{format_time(start, zone)} — {format_time(end, zone)}</span><span class='pill'>{html.escape(zone.key)}</span><span class='pill'>Generated {format_time(fetched_at, zone)}</span><span class='pill'>Exact local IP filter</span><span class='pill'>Traffic Insights Flows API · v7</span></div></header>
<section class='toolbar'><div><b>Share or investigate</b><div class='muted'>Print to PDF or download the filtered Excel workbook.</div></div><div class='actions'><button class='btn' onclick='window.print()'>Export PDF</button> <a class='btn secondary' href='{html.escape(excel_filename, quote=True)}' download>Export Excel</a></div></section>
<section class='coverage'><div class='coverage-title'>EXPORT COVERAGE · {html.escape(coverage['status'])}</div><div class='coverage-copy'>{html.escape(coverage['message'])}<br>Coverage is measured on all exported flows before filtering for the target IP.</div><div class='timeline-wrap'>{timeline}</div></section>
<section class='kpis'><div class='kpi'><div class='kpi-label'>Matching flows</div><div class='kpi-value'>{export_count:,}</div><div class='kpi-sub'>Exact match on {html.escape(ip_field)}</div></div><div class='kpi'><div class='kpi-label'>Matched traffic</div><div class='kpi-value'>{traffic_size(total_bytes)}</div><div class='kpi-sub'>clientBytes + serverBytes</div></div><div class='kpi'><div class='kpi-label'>Distinct counterparties</div><div class='kpi-value'>{distinct_counterparties:,}</div><div class='kpi-sub'>{html.escape(counterparty_label)}</div></div><div class='kpi'><div class='kpi-label'>Observed IP activity</div><div class='kpi-value' style='font-size:14px'>{html.escape(observed_label)}</div><div class='kpi-sub'>Matched timestamps, not continuous coverage</div></div></section>
<section class='insight'><div><span class='eyebrow'>TOP OBSERVED COUNTERPARTY</span><div>{html.escape(str(summary[counterpart_key][0][0])) if summary[counterpart_key] else 'No matching counterparties'}</div></div><div><span class='eyebrow'>LEADING PROTOCOL</span><div>{html.escape(str(summary['protocols'][0][0])) if summary['protocols'] else '—'}</div></div><div><span class='eyebrow'>LEADING APPLICATION</span><div>{html.escape(str(summary['apps'][0][0])) if summary['apps'] else '—'}</div></div><div class='muted'>Client → server {traffic_size(summary['client_bytes'])}<br>Server → client {traffic_size(summary['server_bytes'])}</div></section>
{account_table}{render_table(summary[counterpart_key],counterpart_title,counterpart_label)}<div class='two'>{render_table(summary['protocols'],'Traffic by protocol','PROTOCOL')}{render_table(summary['apps'],'Top applications','APPLICATION')}</div>{failure_notice}{detail_table}
<section class='panel'><div class='section-heading'><div><span class='section-label'>READING THE DATA</span><h2>Method & scope</h2></div><span class='sort-label'>LOCAL IP FILTER</span></div><p class='muted'>The API export is retrieved for the selected time range and AID scope, then filtered locally for an exact IP match. <code>clientIp</code> is shown as source/client; <code>serverIp</code> is shown as destination/server. Coverage describes the full export, while the matched activity span marks only timestamps where this IP appeared. It does not imply continuous activity. Traffic Insights flow records do not document a URL field.</p><p class='muted'>Matched traffic is calculated as <code>clientBytes + serverBytes</code> per record. Flow rows are preserved as returned; no deduplication or consolidation is applied. {len(selected)} AID(s) selected{failure_note}.</p></section>
<footer class='page-credit'><span>Custom internal analysis · Source: ThousandEyes Traffic Insights API v7</span><span class='credit'>Created by TAM Alfonso Reyes</span></footer></main></body></html>"""


def main() -> int:
    print("\nThousandEyes Traffic Insights — Single IP investigation")
    print("Read-only export. The token is entered through a hidden prompt and is never written to disk.\n")
    try:
        lookback = prompt_duration()
        zone = prompt_timezone()
        target_ip = prompt_ip_address()
        ip_field, role_label = prompt_ip_role()
        org_wide = prompt_yes_no("Include every accessible AID in an OrgID?", default_no=True)
        requested_aids = None if org_wide else prompt_aids()
        configure_ssl_context()
        print("TLS verification: system trust store" + (" + TE_CA_BUNDLE" if os.environ.get("TE_CA_BUNDLE") else ""))
        token = prompt_token()

        if org_wide:
            print("Status: Loading account groups for OrgID selection...", file=sys.stderr, flush=True)
            groups = get_account_groups(token)
            if not groups:
                raise ApiError("No account groups were returned for this token.")
            selected, org_id, org_name = select_account_groups(groups, True, requested_aids)
        else:
            # Direct AID mode queries only the AIDs entered by the user; it does not enumerate all accessible groups.
            selected, org_id, org_name = select_account_groups([], False, requested_aids)
        multi_scope = org_wide or len(selected) > 1

        end = datetime.now(timezone.utc).replace(microsecond=0)
        start = end - lookback
        print(f"\nInvestigating {target_ip} as {role_label}; querying {len(selected)} selected AID(s) from {start.isoformat()} to {end.isoformat()}.")
        print("Progress tracks only the selected AID scope.", file=sys.stderr, flush=True)
        raw_records_by_group: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
        failures: list[tuple[dict[str, Any], str]] = []
        total_aids = len(selected)
        for index, group in enumerate(selected, start=1):
            aid = str(group["aid"])
            name = str(group.get("accountGroupName") or f"AID {aid}")
            render_progress(index - 1, total_aids, f"Starting AID {index}/{total_aids}: {name}")

            def report_page_status(message: str) -> None:
                render_progress(index - 1, total_aids, message)

            try:
                account_records = get_flow_records(token, aid, start, end, report_page_status)
                raw_records_by_group.append((group, account_records))
                render_progress(index, total_aids, f"Finished AID {index}/{total_aids}: {name} · {len(account_records):,} records", newline=index == total_aids)
            except ApiError as exc:
                render_progress(index, total_aids, f"AID {index}/{total_aids} failed: {name}", newline=True)
                print(f"Could not complete AID {aid}: {exc}", file=sys.stderr)
                if not multi_scope:
                    raise
                failures.append((group, str(exc)))

        render_status(f"Filtering locally for {ip_field} = {target_ip}")
        raw_summary = aggregate(raw_records_by_group, multi_scope)
        export_coverage = analyze_coverage(raw_summary["records"], failures, start, end)
        export_coverage["failed_aids"] = len(failures)
        matched_by_group = filter_records_for_ip(raw_records_by_group, target_ip, ip_field)
        matched_count = sum(len(rows) for _, rows in matched_by_group)
        render_status(f"Local filter complete · {matched_count:,} matching flow(s)", newline=True)

        fetched_at = datetime.now(timezone.utc).replace(microsecond=0)
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        ip_slug = str(target_ip).replace(".", "-").replace(":", "-")
        role_slug = "source" if ip_field == "clientIp" else "destination"
        scope = f"org-{org_id}" if org_id else f"aids-{len(selected)}" if len(selected) > 1 else f"aid-{selected[0]['aid']}"
        stamp = fetched_at.strftime("%Y%m%d-%H%M%S")
        output = OUTPUT_DIR / f"traffic-insights-ip-{ip_slug}-{role_slug}-{scope}-{stamp}.html"
        excel_output = output.with_suffix(".xlsx")
        render_status("Starting Excel workbook")
        write_excel(
            excel_output,
            selected,
            matched_by_group,
            start,
            end,
            fetched_at,
            zone,
            org_id,
            org_name,
            str(target_ip),
            ip_field,
            role_label,
            export_coverage,
            progress_callback=render_status,
        )
        render_status("Excel workbook complete", newline=True)
        render_status("Writing HTML report")
        report = build_ip_report(
            selected, matched_by_group, failures, start, end, fetched_at, zone, org_id, org_name,
            str(target_ip), ip_field, role_label, export_coverage, excel_output.name,
        )
        output.write_text(report, encoding="utf-8")
        render_status("Report files complete", newline=True)
        print(f"\nHTML report created: {output}")
        print(f"Excel workbook created: {excel_output}")
        print("Both files are in reports/, which is excluded from Git to avoid publishing account telemetry.")
        return 0
    except (ApiError, OSError) as exc:
        print(f"\nError: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled by user.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
