# ThousandEyes Traffic Insights — Specific IP Report

Interactive, read-only Python utility that creates a branded report for one IPv4 or IPv6 address from ThousandEyes Traffic Insights flow records.

**Created by TAM Alfonso Reyes**

## What it does

- Prompts for the reporting period and time zone, then asks for an IP and whether to match it as source/client (`clientIp`) or destination/server (`serverIp`).
- Lets you query one AID, comma-separated AIDs, or all accessible AIDs in a selected OrgID.
- Retrieves flow records for the selected scope and period, then applies an exact IP match locally. The API does not offer a server-side IP filter.
- Creates a branded HTML report with ThousandEyes colors, embedded logo, a PDF print action, and the credit `Created by TAM Alfonso Reyes`.
- Creates an Excel workbook containing the coverage summary, top counterparties, protocols, applications, selected account groups when applicable, and every matching flow record.
- Shows one progress bar for the selected AID scope. Excel preparation and formatting report row counts in the status line.
- Requests the API token through hidden terminal input. The token is used in memory for requests and is never saved to a file, environment variable, report, or log.

The source/client selection matches the API's `clientIp`; the destination/server selection matches `serverIp`. These are the endpoint roles recorded by the flow exporter. They do not always prove a user's identity or the packet direction for every network architecture.

The report distinguishes **export coverage** from **observed IP activity**. Coverage is calculated from all successfully retrieved flow records before the IP filter and includes pagination failures. The matched IP's first and last timestamps show observed activity only; they do not prove continuous activity.

Traffic Insights Flows does not document a URL field. The report can show application classification, protocol, port, counterpart IPs, bytes, packets, and timestamps, but it cannot identify full URLs, paths, or query strings.

## Requirements

- Python 3.10 or newer
- A ThousandEyes API bearer token with permission to read Traffic Insights flows for the selected AID(s); OrgID mode also needs permission to list account groups
- Network access to `api.thousandeyes.com`
- Traffic Insights enabled in the ThousandEyes instance. Traffic Insights APIs are not available in ThousandEyes for Government.

The script uses `openpyxl` for Excel output, `tzdata` for consistent IANA time zones, and `truststore` for the operating system's certificate store on macOS, Windows, and Linux. The report period is capped at 30 days, matching the documented Traffic Insights view.

## Installation

From this directory, create a virtual environment and install dependencies:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell, activate with:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## TLS and corporate CA

TLS verification uses the system trust store by default; the script does not ask about the trust store. If your network intercepts TLS with a corporate CA, set `TE_CA_BUNDLE` to its PEM certificate path before running. The script adds that CA while keeping certificate and host-name validation enabled.

macOS/Linux:

```sh
export TE_CA_BUNDLE="/path/to/corporate-ca.pem"
```

Windows PowerShell:

```powershell
$env:TE_CA_BUNDLE = "C:\path\to\corporate-ca.pem"
```

## Run

```sh
python traffic_insights_specific_report.py
```

The prompts are:

1. Lookback period (default `24h`; maximum `30d`). Use `s`, `m`, `h`, or `d`, such as `1h`, `7d`, or `30d`. A bare number means hours.
2. Report time zone (default `America/Mexico_City`).
3. IP address to investigate, followed by its role: source/client or destination/server.
4. Whether to include every accessible AID in an OrgID. If no, enter one or more comma-separated AIDs. In OrgID mode, select an OrgID from the account groups available to the token.
5. ThousandEyes API token through hidden terminal input.

Generated files are saved in `reports/` with the investigated IP, role, scope, and time in their filenames. That directory is excluded from Git because reports contain customer traffic data. Only flows matching the selected IP are written to the reports; the broader API response remains in memory during the run.

The HTML **Export PDF** button opens the browser's print dialog; select **Save as PDF**. The HTML shows up to the newest 500 matched flow records. The Excel `Flow Detail` sheet includes every matched record.

## Interpretation

- Traffic volume is `clientBytes + serverBytes` per returned flow record; it is transferred volume, not instantaneous throughput.
- For a source/client IP, counterparties are ranked by `serverIp`. For a destination/server IP, counterparties are ranked by `clientIp`.
- Protocols, applications, counterparties, and account groups are ranked by the same summed bytes.
- Pagination is followed for each selected AID. The status bar shows only the selected scope, not unrelated account groups.
- The script preserves matching records as returned; it does not deduplicate or consolidate flows.

## API references

- [Export Traffic Insights flow records](https://developer.cisco.com/docs/thousandeyes/v7/export-traffic-insights-flow-records/)
- [List account groups](https://developer.cisco.com/docs/thousandeyes/list-account-groups/)
- [Traffic Insights views and settings](https://docs.thousandeyes.com/product-documentation/traffic-insights/traffic-insights-views-and-settings)
