"""EPSS exploit-likelihood enrichment via the FIRST EPSS API.

The FIRST EPSS API (https://api.first.org/data/v1/epss) is public and needs no
key. It accepts a comma-separated ``cve`` parameter (100 CVEs per request) and
returns the probability that a CVE will be exploited in the wild within the
next 30 days, plus its percentile rank among all scored CVEs.

Scores are cached in ``state/epss_cache.json`` keyed by CVE so repeated report
builds do not call the API again. EPSS is a statistical estimate, not proof of
exploitability; it complements CISA KEV (confirmed exploitation) and CVSS
(technical severity).
"""

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH_SIZE = 100
EPSS_COLUMNS = ["EPSS", "EPSS_Percentile", "EPSS_Date"]
HIGH_EPSS_THRESHOLD = 0.5


class EpssUnavailable(RuntimeError):
    """Raised when the EPSS API cannot be reached or parsed."""


def _load_cache(path):
    path = Path(path) if path else None
    if not path or not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(payload, dict):
        return {}
    scores = payload.get("scores")
    if not isinstance(scores, dict):
        return {}
    return {"fetched_at": payload.get("fetched_at") or "", "scores": scores}


def _save_cache(path, cache):
    if not path:
        return
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def _normalise_cves(cves):
    result = []
    for value in cves or []:
        cve = str(value or "").strip().upper()
        if cve.startswith("CVE-") and cve not in result:
            result.append(cve)
    return sorted(result)


def _format_score(value):
    try:
        return f"{float(value):.5f}"
    except (TypeError, ValueError):
        return ""


def _api_get(url, timeout=30):
    request = urllib.request.Request(
        url, headers={"User-Agent": "asn-recon/1.0 (authorized exposure checks)"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise EpssUnavailable(f"EPSS request failed: {exc}") from exc


def fetch_epss(cves, cache_path=None, timeout=30, batch_size=EPSS_BATCH_SIZE,
               force=False, sleep=time.sleep, min_interval=0.0, progress=None):
    """Return ``{CVE: {epss, percentile, date}}`` for the requested CVEs.

    Only CVEs not already in the cache are queried (unless ``force`` is true).
    Requests are sent in batches of at most ``batch_size`` (100) CVEs. The
    cache is saved after every successful batch, so a later failure does not
    discard already-fetched scores; the error is still raised to the caller.
    """
    cache = _load_cache(cache_path)
    scores = {
        str(key).strip().upper(): dict(value)
        for key, value in (cache.get("scores") or {}).items()
        if isinstance(value, dict)
    }
    wanted = _normalise_cves(cves)
    missing = [cve for cve in wanted if force or cve not in scores]
    batch_size = max(1, int(batch_size or EPSS_BATCH_SIZE))
    error = None
    first = True
    for start in range(0, len(missing), batch_size):
        chunk = missing[start:start + batch_size]
        if not first and min_interval:
            sleep(min_interval)
        first = False
        query = urllib.parse.urlencode({"cve": ",".join(chunk)})
        try:
            payload = _api_get(f"{EPSS_URL}?{query}", timeout=timeout)
        except EpssUnavailable as exc:
            error = exc
            break
        for item in payload.get("data") or []:
            cve = str(item.get("cve") or "").strip().upper()
            if not cve.startswith("CVE-"):
                continue
            scores[cve] = {
                "epss": _format_score(item.get("epss")),
                "percentile": _format_score(item.get("percentile")),
                "date": str(item.get("date") or "").strip(),
            }
        cache = {
            "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scores": scores,
        }
        _save_cache(cache_path, cache)
        if progress:
            progress(
                f"EPSS: {len(chunk)} CVE(s) queried, {len(scores)} score(s) cached"
            )
    if error is not None:
        raise error
    return {cve: scores[cve] for cve in wanted if cve in scores}


def annotate_rows(rows, scores):
    """Attach ``EPSS``, ``EPSS_Percentile`` and ``EPSS_Date`` to rows in place."""
    scores = scores if isinstance(scores, dict) else {}
    for row in rows or []:
        cve = str(row.get("CVE") or "").strip().upper()
        score = scores.get(cve)
        if not isinstance(score, dict):
            row["EPSS"] = ""
            row["EPSS_Percentile"] = ""
            row["EPSS_Date"] = ""
            continue
        row["EPSS"] = _format_score(score.get("epss"))
        row["EPSS_Percentile"] = _format_score(score.get("percentile"))
        row["EPSS_Date"] = str(score.get("date") or "").strip()
    return rows


def summarize(scores, threshold=HIGH_EPSS_THRESHOLD):
    """Return ``(scored, high, latest_date)`` for an EPSS score mapping."""
    scored = 0
    high = 0
    dates = Counter()
    for value in (scores or {}).values():
        if not isinstance(value, dict):
            continue
        try:
            score = float(value.get("epss"))
        except (TypeError, ValueError):
            continue
        scored += 1
        if score >= threshold:
            high += 1
        date = str(value.get("date") or "").strip()
        if date:
            dates[date] += 1
    return scored, high, (dates.most_common(1)[0][0] if dates else "")
