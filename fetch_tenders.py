
 · PY
#!/usr/bin/env python3
"""
Daily UK Find a Tender Service (FTS) watcher for OSINT / link-analysis /
digital-forensics / data-fusion / criminal-intelligence / software tenders.
 
Source: the official FTS OCDS release-package API (no key needed, Open
Government Licence):
    https://www.find-tender.service.gov.uk/api/1.0/ocdsReleasePackages
Docs: https://www.find-tender.service.gov.uk/apidocumentation/1.0/GET-ocdsReleasePackages
 
Unlike TED, the FTS API has NO server-side keyword or CPV search. It only
filters by last-updated date and stage (planning / tender / award). So this
script downloads every tender-stage release updated in the lookback window,
then applies the CPV and keyword filters itself.
"""
 
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
 
API_URL = "https://www.find-tender.service.gov.uk/api/1.0/ocdsReleasePackages"
NOTICE_URL = "https://www.find-tender.service.gov.uk/Notice/{}"
 
# Which OCDS release tags count as a live opportunity. We do NOT use the API's
# own `stages=tender` filter: tested Nov 2026, it silently drops many releases
# whose tag is "tender". Instead we download every release in the window and
# filter on the release's own tag here.
# Add "planning" to also catch pipeline / preliminary market engagement notices.
WANTED_TAGS = {"tender", "tenderUpdate", "tenderAmendment"}
 
# How many days back to ask for on each run. Overlap is deliberate; real
# "new" filtering happens via data/seen.json.
LOOKBACK_DAYS = 5
 
# Safety caps.
PAGE_LIMIT = 100          # API maximum
MAX_PAGES = 200           # 200 x 100 = 20,000 releases per run, far above normal volume
MAX_RETRIES = 5
TEXT_FIELD_MAX_CHARS = 400
 
# ---------------------------------------------------------------------------
# Search criteria (same brief as the TED version)
# ---------------------------------------------------------------------------
 
# CPV codes are hierarchical: trailing zeros mean "this code and everything
# below it". A notice matches if ANY of its CPV codes starts with one of these
# prefixes.
#   7220 Software programming & consultancy   7221 Packaged software programming
#   7223 Custom software development          7226 Software-related services
#   7228 Data processing services             481  Industry-specific software
#   4873 Security software                    488  Information systems & servers
CPV_PREFIXES = ["7220", "7221", "7223", "7226", "7228", "481", "4873", "488"]
 
# Exact-only codes: 48000000 is the whole software division, so prefix-matching
# it ("48") would pull in every software purchase. Match the bare code only,
# as the TED version effectively did.
CPV_EXACT = ["48000000"]
 
# FTS notices are in English (some Welsh). Matched case-insensitively against
# the title and description of the tender and its lots.
KEYWORDS = [
    "software development", "custom software", "bespoke software",
    "web application development", "mobile application development",
    "API development", "system integration", "systems integration",
    "investigative intelligence", "OSINT", "open source intelligence",
    "link analysis", "criminal intelligence", "intelligence platform",
    "data fusion", "digital forensics", "digital forensic",
]
 
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
SEEN_PATH = os.path.join(DATA_DIR, "seen.json")
LATEST_PATH = os.path.join(DATA_DIR, "latest.json")
DEBUG_SAMPLE_PATH = os.path.join(DATA_DIR, "debug_last_raw_sample.json")
 
 
# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------
 
def _get(url: str) -> dict:
    """GET a URL, honouring 429/503 Retry-After as the FTS docs require."""
    for attempt in range(1, MAX_RETRIES + 1):
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json",
                     "User-Agent": "fts-tender-watch (GitHub Actions)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < MAX_RETRIES:
                wait = int(e.headers.get("Retry-After") or 30)
                print(f"HTTP {e.code}; waiting {wait}s (attempt {attempt})", file=sys.stderr)
                time.sleep(min(wait, 300))
                continue
            body = e.read().decode("utf-8", errors="replace")
            print(f"FTS API error {e.code} for {url}:\n{body[:2000]}", file=sys.stderr)
            raise
        except urllib.error.URLError as e:
            if attempt < MAX_RETRIES:
                print(f"Network error ({e}); retrying in 15s", file=sys.stderr)
                time.sleep(15)
                continue
            raise
    raise RuntimeError("unreachable")
 
 
def fetch_releases() -> list:
    now = datetime.now(timezone.utc).replace(microsecond=0, tzinfo=None)
    start = now - timedelta(days=LOOKBACK_DAYS)
    params = {
        "limit": PAGE_LIMIT,
        "updatedFrom": start.strftime("%Y-%m-%dT%H:%M:%S"),
        "updatedTo": now.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    url = f"{API_URL}?{urllib.parse.urlencode(params)}"
 
    releases, pages = [], 0
    while url and pages < MAX_PAGES:
        data = _get(url)
        batch = data.get("releases") or []
        releases.extend(batch)
        pages += 1
        url = (data.get("links") or {}).get("next")
        if not batch:
            break
        if url:
            time.sleep(1)  # be polite to the public API
    if url:
        print(f"WARNING: stopped at MAX_PAGES={MAX_PAGES}; results incomplete.", file=sys.stderr)
    wanted = [r for r in releases if WANTED_TAGS & set(r.get("tag") or [])]
    print(f"Fetched {len(releases)} releases over {pages} page(s); "
          f"{len(wanted)} are tender-stage.")
    return wanted
 
 
# ---------------------------------------------------------------------------
# Filtering
# ---------------------------------------------------------------------------
 
def _cpv_codes(release: dict) -> list:
    """Collect every CPV code on the tender, its items and its lots."""
    codes = []
    tender = release.get("tender") or {}
 
    def add(cls):
        if isinstance(cls, dict) and str(cls.get("scheme", "CPV")).upper() == "CPV" and cls.get("id"):
            codes.append(str(cls["id"]).split("-")[0])  # drop check digit e.g. 72000000-5
 
    add(tender.get("classification"))
    for item in tender.get("items") or []:
        add(item.get("classification"))
        for c in item.get("additionalClassifications") or []:
            add(c)
    for lot in tender.get("lots") or []:
        add(lot.get("classification"))
    return sorted(set(codes))
 
 
def _search_text(release: dict) -> str:
    tender = release.get("tender") or {}
    parts = [tender.get("title"), tender.get("description"), release.get("description")]
    for lot in tender.get("lots") or []:
        parts += [lot.get("title"), lot.get("description")]
    for item in tender.get("items") or []:
        parts.append(item.get("description"))
    return " ".join(p for p in parts if isinstance(p, str)).lower()
 
 
def match(release: dict):
    """Return (matched_via, matched_cpvs, matched_keywords)."""
    via = set()
    cpvs = _cpv_codes(release)
    hit_cpvs = [c for c in cpvs
                if c in CPV_EXACT or any(c.startswith(p) for p in CPV_PREFIXES)]
    if hit_cpvs:
        via.add("cpv")
    text = _search_text(release)
    hit_kws = sorted({kw for kw in KEYWORDS if kw.lower() in text})
    if hit_kws:
        via.add("keyword")
    return via, hit_cpvs, hit_kws
 
 
# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
 
def _trim(v):
    return v[:TEXT_FIELD_MAX_CHARS] if isinstance(v, str) else v
 
 
def _buyer(release: dict):
    buyer = release.get("buyer") or {}
    name, country = buyer.get("name"), None
    for p in release.get("parties") or []:
        if "buyer" in (p.get("roles") or []):
            name = name or p.get("name")
            country = (p.get("address") or {}).get("countryName")
            break
    return name, country
 
 
def compact(release: dict, via, cpvs, kws) -> dict:
    tender = release.get("tender") or {}
    name, country = _buyer(release)
    value = tender.get("value") or {}
    notice_id = release.get("id")
    return {
        "id": notice_id,
        "ocid": release.get("ocid"),
        "title": _trim(tender.get("title")),
        "description": _trim(tender.get("description")),
        "buyer": _trim(name),
        "country": country,
        "cpv": cpvs or _cpv_codes(release)[:10],
        "notice_type": ",".join(release.get("tag") or []),
        "status": tender.get("status"),
        "publication_date": release.get("date"),
        "deadline": (tender.get("tenderPeriod") or {}).get("endDate"),
        "value": f"{value.get('amount')} {value.get('currency')}" if value.get("amount") else None,
        "url": NOTICE_URL.format(notice_id) if notice_id else None,
        "matched_via": sorted(via),
        "matched_keywords": kws,
    }
 
 
def load_seen():
    if os.path.exists(SEEN_PATH):
        with open(SEEN_PATH) as f:
            return json.load(f)
    return {}
 
 
def save_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)
 
 
def main():
    releases = fetch_releases()
    if releases:
        save_json(DEBUG_SAMPLE_PATH, releases[0])
 
    # Keep only the newest release per procurement (ocid), so an amended
    # notice doesn't show up twice in one run.
    latest_by_ocid = {}
    for r in releases:
        key = r.get("ocid") or r.get("id")
        if key and (key not in latest_by_ocid or (r.get("date") or "") > (latest_by_ocid[key].get("date") or "")):
            latest_by_ocid[key] = r
 
    seen = load_seen()
    today = date.today().isoformat()
    matches, new = 0, []
    for ocid, r in latest_by_ocid.items():
        via, cpvs, kws = match(r)
        if not via:
            continue
        matches += 1
        # Dedupe on ocid: each procurement is reported once, not again on every amendment.
        if ocid not in seen:
            new.append(compact(r, via, cpvs, kws))
        seen[ocid] = today
 
    new.sort(key=lambda n: n.get("publication_date") or "", reverse=True)
 
    cutoff = (date.today() - timedelta(days=120)).isoformat()
    seen = {k: d for k, d in seen.items() if d >= cutoff}
 
    save_json(SEEN_PATH, seen)
    save_json(LATEST_PATH, {
        "run_date": today,
        "source": "UK Find a Tender Service",
        "lookback_days": LOOKBACK_DAYS,
        "releases_scanned": len(latest_by_ocid),
        "total_matches_this_run": matches,
        "new_notices": new,
    })
    print(f"{len(latest_by_ocid)} procurements scanned, {matches} matched, {len(new)} new since last run.")
 
 
if __name__ == "__main__":
    main()
