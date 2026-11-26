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
import re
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
TENDER_TAGS = {"tender", "tenderUpdate", "tenderAmendment"}

# Planning-stage notices = early warning, often months before the tender:
#   UK1 pipeline notice, UK2 preliminary market engagement, UK3 planned procurement.
# They go into a separate "upcoming_notices" list in latest.json.
PLANNING_TAGS = {"planning", "planningUpdate"}
INCLUDE_PLANNING = True

WANTED_TAGS = TENDER_TAGS | (PLANNING_TAGS if INCLUDE_PLANNING else set())

# How many days back to ask for on each run. Overlap is deliberate; real
# "new" filtering happens via data/seen.json.
LOOKBACK_DAYS = 5

# Safety caps.
PAGE_LIMIT = 100          # API maximum
MAX_PAGES = 200           # 200 x 100 = 20,000 releases per run, far above normal volume
MAX_RETRIES = 5
TEXT_FIELD_MAX_CHARS = 400      # short fields (titles, names)
DESCRIPTION_MAX_CHARS = 4000    # full tender description, for the AI steps
LOT_DESCRIPTION_MAX_CHARS = 1500
MAX_LOTS = 15

# ---------------------------------------------------------------------------
# Search criteria (same brief as the TED version)
# ---------------------------------------------------------------------------

# STAGE 1 = WIDE NET. This script's job is recall: let through anything that
# MIGHT be relevant. The AI triage step (reading profile.md) decides what
# actually fits, so false positives here are cheap; misses are not.
#
# CPV codes are hierarchical: a notice matches if ANY of its CPV codes starts
# with one of these prefixes.
#   48   Software packages & information systems (whole division)
#   72   IT services: consulting, software development, data, support (whole division)
#   7972 Investigation services
#   7524 Public security, law & order services
CPV_PREFIXES = ["48", "72", "7972", "7524"]

# Codes matched exactly (none needed while whole divisions are prefixes above).
CPV_EXACT = []

# Case-insensitive WHOLE-WORD matches against the tender + lot titles and
# descriptions (so "API" won't match "rapid"). A trailing * means "word
# starting with": "investigat*" catches investigation / investigative /
# investigator, "forensic*" catches forensics.
KEYWORDS = [
    # Core intelligence / investigation
    "OSINT", "open source intelligence", "open-source intelligence",
    "intelligence platform", "intelligence system", "intelligence analysis",
    "criminal intelligence", "investigat*", "link analysis", "network analysis",
    "entity resolution", "data fusion", "forensic*", "case management",
    "evidence management", "fraud*", "counter terrorism", "counter-terrorism",
    "safeguarding analytics", "social media monitoring",
    # Data / analytics platforms
    "analytics platform", "data platform", "data analytics", "data integration",
    "data warehouse", "data lake", "business intelligence", "dashboard*",
    "machine learning", "artificial intelligence",
    # Software build / integration
    "software development", "custom software", "bespoke software",
    "software solution", "software platform", "web application",
    "mobile application", "app development", "API*", "system integration",
    "systems integration", "digital platform", "digital transformation",
    # Crypto / blockchain
    "crypto*", "blockchain", "digital asset*", "virtual asset*", "bitcoin",
    "wallet tracing", "transaction tracing",
    # Financial crime
    "financial crime", "fincrime", "economic crime", "money laundering",
    "anti-money laundering", "AML", "sanction*", "asset recovery",
    "asset tracing", "proceeds of crime", "suspicious activity", "illicit finance",
    "financial intelligence",
    # Web / OSINT / single view
    "web intelligence", "social media intelligence", "SOCMINT", "dark web",
    "single view", "multiple data sources", "intelligence picture",
]

KEYWORD_RES = [
    (kw, re.compile(r"\b" + re.escape(kw.rstrip("*").lower()) + ("" if kw.endswith("*") else r"\b")))
    for kw in KEYWORDS
]

# Tender statuses that mean the opportunity is dead.
DEAD_STATUSES = {"cancelled", "unsuccessful", "complete", "withdrawn"}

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
          f"{len(wanted)} are tender or planning notices.")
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


def _cpv_details(release: dict) -> list:
    """Every CPV code with its plain-English name, e.g. '72000000 IT services'."""
    tender = release.get("tender") or {}
    found = {}

    def add(cls):
        if isinstance(cls, dict) and str(cls.get("scheme", "CPV")).upper() == "CPV" and cls.get("id"):
            code = str(cls["id"]).split("-")[0]
            found.setdefault(code, cls.get("description") or "")

    add(tender.get("classification"))
    for item in tender.get("items") or []:
        add(item.get("classification"))
        for c in item.get("additionalClassifications") or []:
            add(c)
    for lot in tender.get("lots") or []:
        add(lot.get("classification"))
    return [f"{code} {desc}".strip() for code, desc in sorted(found.items())]


def _money(v):
    v = v or {}
    if v.get("amount") is None:
        return None
    try:
        return f"{v.get('currency') or ''} {float(v['amount']):,.0f}".strip()
    except (TypeError, ValueError):
        return f"{v.get('amount')} {v.get('currency') or ''}".strip()


def _lots(release: dict) -> list:
    tender = release.get("tender") or {}
    out = []
    for lot in (tender.get("lots") or [])[:MAX_LOTS]:
        out.append({
            "id": lot.get("id"),
            "title": _trim(lot.get("title")),
            "description": (lot.get("description") or "")[:LOT_DESCRIPTION_MAX_CHARS] or None,
            "value": _money(lot.get("value")),
            "deadline": (lot.get("tenderPeriod") or {}).get("endDate"),
            "contract_start": (lot.get("contractPeriod") or {}).get("startDate"),
            "contract_end": (lot.get("contractPeriod") or {}).get("endDate"),
        })
    return out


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
    hit_kws = sorted({kw for kw, rx in KEYWORD_RES if rx.search(text)})
    if hit_kws:
        via.add("keyword")
    return via, hit_cpvs, hit_kws


def get_deadline(release: dict):
    """Return (deadline, deadline_type) or (None, None).

    Open procedures put the bid deadline in tender.tenderPeriod.endDate.
    Selective procedures (e.g. "Competitive flexible procedure") have no
    tenderPeriod; the live deadline is tender.expressionOfInterestDeadline
    (the date to apply to take part). Some notices only give per-lot periods,
    so fall back to the earliest lot deadline.
    """
    tender = release.get("tender") or {}
    end = (tender.get("tenderPeriod") or {}).get("endDate")
    if end:
        return end, "tender submission"
    eoi = tender.get("expressionOfInterestDeadline")
    if eoi:
        return eoi, "request to participate"
    lot_ends = [(lot.get("tenderPeriod") or {}).get("endDate") for lot in tender.get("lots") or []]
    lot_ends = [e for e in lot_ends if e]
    if lot_ends:
        return min(lot_ends), "tender submission (earliest lot)"
    return None, None


def _parse_dt(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def stage_of(release: dict) -> str:
    tags = set(release.get("tag") or [])
    return "tender" if tags & TENDER_TAGS else "planning"


def is_dead(release: dict) -> bool:
    """True if the tender is cancelled/finished or its deadline has passed.
    Planning notices are only dropped if cancelled/withdrawn: their dates are
    forecasts, and a passed date usually means the tender is imminent."""
    tender = release.get("tender") or {}
    if str(tender.get("status") or "").lower() in DEAD_STATUSES:
        return True
    if stage_of(release) == "planning":
        return False
    end, _ = get_deadline(release)
    deadline = _parse_dt(end) if end else None  # unparseable: keep, let the AI judge
    return bool(deadline and deadline < datetime.now(timezone.utc))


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


def _planning_info(release: dict) -> dict:
    """Extra fields for planning-stage (UK1/UK2/UK3) notices."""
    planning = release.get("planning") or {}
    tender = release.get("tender") or {}
    codes = sorted({d.get("noticeType") for d in planning.get("documents") or [] if d.get("noticeType")})
    engagement = [m.get("dueDate") for m in planning.get("milestones") or []
                  if (m.get("type") or m.get("id")) == "engagement" and m.get("dueDate")]
    names = {"UK1": "pipeline", "UK2": "preliminary market engagement", "UK3": "planned procurement"}
    return {
        "planning_notice": ", ".join(f"{c} {names.get(c, '')}".strip() for c in codes) or None,
        "engagement_deadline": min(engagement) if engagement else None,
        "expected_tender_date": (tender.get("communication") or {}).get("futureNoticeDate"),
    }


def _days_left(deadline):
    dt = _parse_dt(deadline) if deadline else None
    if not dt:
        return None
    return (dt - datetime.now(timezone.utc)).days


def compact(release: dict, via, cpvs, kws) -> dict:
    tender = release.get("tender") or {}
    name, country = _buyer(release)
    notice_id = release.get("id")
    deadline, deadline_type = get_deadline(release)
    techniques = tender.get("techniques") or {}
    is_framework = bool(techniques.get("hasFrameworkAgreement") or techniques.get("hasDynamicPurchasingSystem")
                        or "framework" in (tender.get("title") or "").lower())
    return {
        "id": notice_id,
        "ocid": release.get("ocid"),
        "url": NOTICE_URL.format(notice_id) if notice_id else None,
        "title": _trim(tender.get("title")),
        "buyer": _trim(name),
        "country": country,
        "publication_date": release.get("date"),
        "notice_type": ",".join(release.get("tag") or []),
        "status": tender.get("status"),
        "procedure": tender.get("procurementMethodDetails") or tender.get("procurementMethod"),
        "category": tender.get("mainProcurementCategory"),
        "framework_or_dps": is_framework,
        "deadline": deadline,
        "deadline_type": deadline_type,
        "days_left": _days_left(deadline),
        "enquiry_deadline": (tender.get("enquiryPeriod") or {}).get("endDate"),
        "value": _money(tender.get("value")),
        "description": (tender.get("description") or "")[:DESCRIPTION_MAX_CHARS] or None,
        "lots": _lots(release),
        "cpv": _cpv_details(release),
        "submission_details": _trim(tender.get("submissionMethodDetails")),
        **(_planning_info(release) if stage_of(release) == "planning" else {}),
        "matched_via": sorted(via),
        "matched_cpvs": cpvs,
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

    # Keep only the newest release per procurement (ocid) AND stage, so an
    # amended notice doesn't show up twice, but a tender that follows a
    # planning notice for the same procurement is still reported.
    latest = {}
    for r in releases:
        ocid = r.get("ocid") or r.get("id")
        if not ocid:
            continue
        key = (ocid, stage_of(r))
        if key not in latest or (r.get("date") or "") > (latest[key].get("date") or ""):
            latest[key] = r

    seen = load_seen()
    today = date.today().isoformat()
    counts = {"tender": 0, "planning": 0}
    dead = 0
    out = {"tender": [], "planning": []}
    for (ocid, stage), r in latest.items():
        if is_dead(r):
            dead += 1
            continue
        via, cpvs, kws = match(r)
        if not via:
            continue
        counts[stage] += 1
        # seen.json keys: "<ocid>" for tenders (kept for compatibility with
        # earlier runs) and "<ocid>:planning" for planning notices.
        seen_key = ocid if stage == "tender" else f"{ocid}:planning"
        if seen_key not in seen:
            n = compact(r, via, cpvs, kws)
            n["stage"] = stage
            out[stage].append(n)
        seen[seen_key] = today

    for lst in out.values():
        lst.sort(key=lambda n: n.get("publication_date") or "", reverse=True)

    cutoff = (date.today() - timedelta(days=120)).isoformat()
    seen = {k: d for k, d in seen.items() if d >= cutoff}

    save_json(SEEN_PATH, seen)
    save_json(LATEST_PATH, {
        "run_date": today,
        "source": "UK Find a Tender Service",
        "lookback_days": LOOKBACK_DAYS,
        "releases_scanned": len(latest),
        "dropped_closed_or_cancelled": dead,
        "total_matches_this_run": counts["tender"],
        "total_planning_matches_this_run": counts["planning"],
        "new_notices": out["tender"],
        "upcoming_notices": out["planning"],
    })
    print(f"{len(latest)} notices scanned, {dead} closed/cancelled dropped, "
          f"{counts['tender']} tenders matched ({len(out['tender'])} new), "
          f"{counts['planning']} planning notices matched ({len(out['planning'])} new).")


if __name__ == "__main__":
    main()
