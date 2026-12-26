#!/usr/bin/env bash
# Run one authorized monthly attack-surface assessment for AS62367 and
# produce one consolidated PDF report. Passive inventory/DNS/exposure checks
# are followed by optional active validation: Nuclei HTTP templates and Nmap
# NSE vulnerability scripts, plus a version-based NVD CVE match covering all
# CVEs (not just CISA KEV). Extra arguments are passed through to
# src/asn_recon.py (for example --rate 1500 or --ptr-all).
#
# Usage:
#   ./monthly_report.sh
#   REPORT_EXPORT_DIR=/mnt/c/PHD/asn-recon-AS62367 ./monthly_report.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

PYTHON="$ROOT/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
    echo "[!] Missing virtualenv at $ROOT/.venv." >&2
    echo "    Create it with: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
    exit 1
fi

# asnmap, naabu and subfinder are commonly installed in ~/.local/bin.
export PATH="$HOME/.local/bin:$PATH"

ASN="${ASN:-AS62367}"
ASN="$(printf '%s' "$ASN" | tr '[:lower:]' '[:upper:]')"
case "$ASN" in
    AS*) ;;
    *) ASN="AS$ASN" ;;
esac

mkdir -p "$ROOT/logs" "$ROOT/reports/monthly"

"$PYTHON" "$ROOT/src/asn_recon.py" \
    --asn "$ASN" \
    --yes \
    --ptr-all \
    --refresh-vuln-csv \
    --nuclei \
    --nmap-vuln \
    --nvd \
    --pdf-report \
    "$@"

LATEST_PDF="$(ls -1t "$ROOT"/reports/monthly/"${ASN}"_Attack_Surface_Report_*.pdf 2>/dev/null | head -n 1 || true)"
if [[ -n "$LATEST_PDF" ]]; then
    echo "[+] Latest PDF report: $LATEST_PDF"
    if [[ -n "${REPORT_EXPORT_DIR:-}" ]]; then
        mkdir -p "$REPORT_EXPORT_DIR"
        cp -f "$LATEST_PDF" "$REPORT_EXPORT_DIR/"
        echo "[+] Exported PDF report: $REPORT_EXPORT_DIR/$(basename "$LATEST_PDF")"
    fi
fi
