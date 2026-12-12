#!/usr/bin/env python3
"""Lightweight live-site accuracy check for DownPayment Desk.

Fetches key pages + data JSON from the production Pages URL (no browser).
Fails the process (non-zero exit) on any problem so GitHub Actions emails the owner.
Writes a short markdown summary to $GITHUB_STEP_SUMMARY when set, else stdout.
"""
from __future__ import annotations

import json

import os
import re
import sys
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone

SITE = "https://downpaymentdesk.com"  # public live site

# Metals spot and crypto come from the daily refresh, which GitHub's scheduler can start 8-14h late.
SPOT_STALE_H = 36
BASE = os.environ.get("SITE_BASE", SITE).rstrip("/")
UA = {"User-Agent": "DownPaymentDesk-LightAccuracy/1.0"}
TIMEOUT = 20

PAGES = [
    "/",
    "/markets/",
    "/rates/",
    "/homes/",
    "/states/",
    "/blog/",
    "/tracker/",
    "/calculators/",
    "/states/texas/",
    "/states/california/",
]

DATA_PATHS = [
    "/data/fred.json",
    "/data/metals.json",
    "/data/crypto.json",
    "/data/crypto_top.json",
    "/data/stocks.json",
    "/data/commodities.json",
]

# Common stablecoin ids/symbols (static; do not call CoinGecko from this check).
STABLE_IDS = {
    "tether", "usd-coin", "binance-usd", "dai", "true-usd", "frax", "usdd", "gemini-dollar",
    "paxos-standard", "first-digital-usd", "ethena-usde", "paypal-usd", "usds",
    "ondo-us-dollar-yield", "blackrock-usd-institutional-digital-liquidity-fund",
    "hashnote-usyc", "usdai", "usual-usd", "resolv-usr", "sky-dollar",
}
STABLE_SYMS = {
    "usdt", "usdc", "busd", "dai", "tusd", "frax", "usdd", "gusd", "usdp", "fdusd",
    "usde", "pyusd", "usds", "usdy", "buidl", "usyc", "usdai", "usdf", "usdh", "usr",
    "usd0", "usda", "usdn", "usdl", "usdz", "usdg", "usdm", "susd", "lusd", "crvusd",
    "gho", "eurc", "eurs",
}

# Suspicious visible-content markers (ignore HTML placeholder= attrs and JS source).
BAD_VISIBLE = re.compile(
    r"(?i)(?:lorem ipsum|\bTODO\b|\bFIXME\b|\bTBD\b|\bPLACEHOLDER\b|"
    r">\s*NaN\s*<|>\s*undefined\s*<|"
    r"\bComing soon\b|\b\[insert |\bXXX\b)"
)
SCRIPT_RE = re.compile(r"(?is)<script\b[^>]*>.*?</script>")
PLACEHOLDER_ATTR_RE = re.compile(r'(?i)\splaceholder\s*=\s*("[^"]*"|\'[^\']*\')')
TAG_RE = re.compile(r"(?is)<[^>]+>")


def fetch(path: str) -> tuple[int, bytes, str]:
    req = urllib.request.Request(BASE + path, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            body = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            return resp.status, body, ctype
    except urllib.error.HTTPError as e:
        return e.code, e.read() if e.fp else b"", ""
    except Exception as e:
        return 0, str(e).encode(), ""


def parse_dt(s: str) -> datetime | None:
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def age_hours(dt: datetime | None) -> float | None:
    if dt is None:
        return None
    return (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0


def last_weekday_on_or_before(d: date) -> date:
    while d.weekday() >= 5:  # Sat/Sun
        d -= timedelta(days=1)
    return d


def strip_for_visible_check(html: str) -> str:
    html = SCRIPT_RE.sub(" ", html)
    html = PLACEHOLDER_ATTR_RE.sub(" ", html)
    # Keep tag text out; look at remaining text-ish content + a bit of markup for >NaN<
    return html


def check_pages(issues: list[str], notes: list[str]) -> None:
    for path in PAGES:
        status, body, _ = fetch(path)
        if status != 200:
            issues.append(f"page {path}: HTTP {status}")
            continue
        text = body.decode("utf-8", errors="replace")
        if len(text) < 200:
            issues.append(f"page {path}: body too small ({len(text)} bytes)")
        visible = strip_for_visible_check(text)
        m = BAD_VISIBLE.search(visible)
        if m:
            snippet = visible[max(0, m.start() - 40) : m.end() + 40].replace("\n", " ")
            issues.append(f"page {path}: suspicious text near {m.group(0)!r}: …{snippet}…")
        notes.append(f"OK page {path} ({len(body)} B)")


def check_json_text(path: str, raw: str, issues: list[str]) -> None:
    # Non-finite as JSON values only (not coin names like "Axie Infinity").
    if re.search(r"[:\[,]\s*(?:NaN|-?Infinity)\b", raw):
        issues.append(f"{path}: contains NaN/Infinity JSON value")
    if re.search(r"[:\[,]\s*undefined\b", raw):
        issues.append(f"{path}: contains undefined JSON value")
    if re.search(r"(?i)\b(TODO|FIXME|PLACEHOLDER|lorem ipsum)\b", raw):
        issues.append(f"{path}: placeholder-like text in JSON")


def crypto_items(data) -> list[tuple[str, str, str]]:
    """Return list of (id, symbol, name)."""
    out = []
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict):
                out.append((row.get("id") or "", (row.get("symbol") or "").lower(), row.get("name") or ""))
            elif isinstance(row, list) and len(row) >= 3:
                out.append((row[0] or "", (row[2] or "").lower(), row[1] or ""))
    return out


def check_stablecoins(path: str, data, issues: list[str], notes: list[str]) -> None:
    bad = []
    for cid, sym, name in crypto_items(data):
        nl = (name or "").lower()
        if cid in STABLE_IDS or sym in STABLE_SYMS:
            bad.append(f"{cid}/{sym}")
            continue
        if "stablecoin" in nl or nl.endswith(" usd") and "dollar" in nl:
            bad.append(f"{cid}/{sym} ({name})")
    if bad:
        issues.append(f"{path}: stablecoins present: {', '.join(bad[:8])}")
    else:
        n = len(crypto_items(data))
        notes.append(f"OK {path}: {n} coins, no known stables")


def check_data(issues: list[str], notes: list[str]) -> None:
    now = datetime.now(timezone.utc)
    today = now.date()

    # --- fred / rates ---
    st, body, _ = fetch("/data/fred.json")
    if st != 200:
        issues.append(f"/data/fred.json: HTTP {st}")
    else:
        raw = body.decode("utf-8", errors="replace")
        check_json_text("/data/fred.json", raw, issues)
        try:
            fred = json.loads(raw)
        except json.JSONDecodeError as e:
            issues.append(f"/data/fred.json: invalid JSON ({e})")
            fred = None
        if fred:
            upd = parse_dt(fred.get("updated") or "")
            ah = age_hours(upd)
            if ah is None:
                issues.append("/data/fred.json: missing updated timestamp")
            elif ah > 8 * 24:
                issues.append(f"/data/fred.json: updated stale ({ah:.1f}h > 8d)")
            else:
                notes.append(f"OK fred updated age {ah:.1f}h")
            series = fred.get("series") or {}
            for key in ("MORTGAGE30US", "MORTGAGE15US"):
                obs = (series.get(key) or {}).get("obs") or []
                if not obs:
                    issues.append(f"/data/fred.json: {key} has no observations")
                    continue
                last_d = date.fromisoformat(obs[-1][0])
                age_d = (today - last_d).days
                if age_d > 8:
                    issues.append(f"/data/fred.json: {key} last {last_d} is {age_d}d old (>8)")
                else:
                    notes.append(f"OK rates {key} last {last_d} ({age_d}d)")

    # --- metals ---
    st, body, _ = fetch("/data/metals.json")
    if st != 200:
        issues.append(f"/data/metals.json: HTTP {st}")
    else:
        raw = body.decode("utf-8", errors="replace")
        check_json_text("/data/metals.json", raw, issues)
        try:
            metals = json.loads(raw)
        except json.JSONDecodeError as e:
            issues.append(f"/data/metals.json: invalid JSON ({e})")
            metals = None
        if metals:
            spot = metals.get("spot") or {}
            if not spot:
                issues.append("/data/metals.json: empty spot")
            for k in ("XAU", "XAG"):
                s = spot.get(k) or {}
                price = s.get("price")
                at = parse_dt(s.get("at") or "")
                ah = age_hours(at)
                if price is None or not isinstance(price, (int, float)):
                    issues.append(f"/data/metals.json: {k} missing price")
                elif ah is None:
                    issues.append(f"/data/metals.json: {k} missing at")
                elif ah > SPOT_STALE_H:
                    issues.append(f"/data/metals.json: {k} stale ({ah:.1f}h > {SPOT_STALE_H}h)")
                else:
                    notes.append(f"OK metals {k} ${price} age {ah:.1f}h")

    # --- crypto ---
    for path in ("/data/crypto.json", "/data/crypto_top.json"):
        st, body, _ = fetch(path)
        if st != 200:
            issues.append(f"{path}: HTTP {st}")
            continue
        raw = body.decode("utf-8", errors="replace")
        check_json_text(path, raw, issues)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            issues.append(f"{path}: invalid JSON ({e})")
            continue
        if not data:
            issues.append(f"{path}: empty")
            continue
        check_stablecoins(path, data, issues, notes)
        # freshness from first coin last_updated when present
        if isinstance(data, list) and data and isinstance(data[0], dict):
            lu = parse_dt(data[0].get("last_updated") or "")
            ah = age_hours(lu)
            if ah is None:
                issues.append(f"{path}: missing last_updated")
            elif ah > SPOT_STALE_H:
                issues.append(f"{path}: stale ({ah:.1f}h > {SPOT_STALE_H}h)")
            else:
                notes.append(f"OK {path} age {ah:.1f}h")
        elif path == "/data/crypto_top.json":
            # crypto_top has no per-row timestamp; require file reachable + non-empty (freshness via crypto.json)
            notes.append(f"OK {path} rows={len(data)} (timestamp via crypto.json)")

    # --- stocks ---
    st, body, _ = fetch("/data/stocks.json")
    if st != 200:
        issues.append(f"/data/stocks.json: HTTP {st}")
    else:
        raw = body.decode("utf-8", errors="replace")
        check_json_text("/data/stocks.json", raw, issues)
        try:
            stocks = json.loads(raw)
        except json.JSONDecodeError as e:
            issues.append(f"/data/stocks.json: invalid JSON ({e})")
            stocks = None
        if stocks:
            # Latest session whose close is surely published: today's close only
            # after ~22:00 UTC (US close + data lag); otherwise the prior weekday.
            ref = today if now.hour >= 22 else today - timedelta(days=1)
            expected = last_weekday_on_or_before(ref)
            # Allow one extra trading day of lag (market holidays, late feeds).
            min_ok = last_weekday_on_or_before(expected - timedelta(days=1))
            book = stocks.get("stocks") or {}
            if not book:
                issues.append("/data/stocks.json: empty stocks")
            for sym, obs in book.items():
                if not obs:
                    issues.append(f"/data/stocks.json: {sym} empty")
                    continue
                last_d = date.fromisoformat(obs[-1][0])
                if last_d < min_ok:
                    issues.append(
                        f"/data/stocks.json: {sym} last {last_d} older than last trading day+1 "
                        f"(expected>={min_ok}, last weekday {expected})"
                    )
                else:
                    notes.append(f"OK stock {sym} last {last_d}")

    # --- commodities (HTTP + parse only; FRED weekly can lag) ---
    st, body, _ = fetch("/data/commodities.json")
    if st != 200:
        issues.append(f"/data/commodities.json: HTTP {st}")
    else:
        raw = body.decode("utf-8", errors="replace")
        check_json_text("/data/commodities.json", raw, issues)
        try:
            com = json.loads(raw)
        except json.JSONDecodeError as e:
            issues.append(f"/data/commodities.json: invalid JSON ({e})")
            com = None
        if com is not None:
            if "DCOILWTICO" not in com:
                issues.append("/data/commodities.json: missing DCOILWTICO")
            else:
                obs = com["DCOILWTICO"].get("obs") or []
                notes.append(f"OK commodities WTI last {obs[-1][0] if obs else '?'}")


def write_summary(ok: bool, issues: list[str], notes: list[str]) -> None:
    lines = [
        f"# Light accuracy check — {'PASS' if ok else 'FAIL'}",
        "",
        f"- Site: `{BASE}`",
        f"- When (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Issues: {len(issues)}",
        "",
    ]
    if issues:
        lines.append("## Failures")
        lines.extend(f"- {i}" for i in issues)
        lines.append("")
    lines.append("## Notes")
    lines.extend(f"- {n}" for n in notes[:40])
    if len(notes) > 40:
        lines.append(f"- …and {len(notes) - 40} more OK checks")
    text = "\n".join(lines) + "\n"
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text)
    print(text)


def main() -> int:
    issues: list[str] = []
    notes: list[str] = []
    check_pages(issues, notes)
    check_data(issues, notes)
    ok = not issues
    write_summary(ok, issues, notes)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
