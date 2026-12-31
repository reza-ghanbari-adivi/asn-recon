# ASN Recon

ASN Recon inventories services on the announced IPv4 ranges of **one ASN** and maps hostnames observed during that inventory. Enter the ASN, review its prefixes, and confirm once for the current run. **No scope files are required.**

After the initial scan, hostname enumeration, DNS enrichment, non-intrusive exposure checks, optional Nuclei active HTTP validation (`--nuclei`) and in-scope vulnerability CSV matching finish, the CLI saves its primary reports. It also captures one lightweight page fingerprint per in-scope HTTP(S) endpoint, runs a DNS-only dangling-CNAME (subdomain takeover) review on observed approved hostnames, and compares the scan with the previous tag for the same ASN (new/resolved findings, banner changes, new CVEs, page changes). If any mapped public IP has a confirmed different routing ASN, the CLI then offers to save those findings for review. **The final prompt saves a report; it never scans the other IP or ASN.**

## Try the offline example first

With Git and Python 3 installed:

    git clone https://github.com/reza-ghanbari-adivi/asn-recon.git
    cd asn-recon
    python3 src/review_external.py examples/demo_map.csv

A private repository requires GitHub access. If you already cloned it, run the last command from the project directory.

This example reads a synthetic CSV and reports one outside-range pair. Press Enter to leave everything unchanged. No API key, network lookup, or scanner is needed. The offline reviewer checks range flags in an existing file; it does not verify routing origin.

## Install the live CLI

From the repository root in Bash:

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt

Install these separate executables using their upstream instructions: [asnmap](https://github.com/projectdiscovery/asnmap), [naabu](https://github.com/projectdiscovery/naabu), [Nmap](https://nmap.org/download.html), and [subfinder](https://github.com/projectdiscovery/subfinder). Pip does not install them. Check that your shell can find all four:

    for tool in asnmap naabu nmap subfinder; do
        command -v "$tool" || printf 'Missing from PATH: %s\n' "$tool"
    done

ASN lookup requires `PDCP_API_KEY`. Run these lines **one at a time** and type your key only at the hidden prompt:

    read -rsp 'ProjectDiscovery API key: ' PDCP_API_KEY
    printf '\n'
    export PDCP_API_KEY

The CLI also supports a private project-root `.env`. `CHAOS_API_KEY` is optional for the Chaos discovery provider. Never commit credentials.

## Run one inventory

    source .venv/bin/activate
    python src/asn_recon.py

Enter the ASN number, with or without `AS`. Alternatively, supply it with `--asn` to skip the ASN question. Both forms still display the initial scope and ask for confirmation.

Useful options:

| Option | Effect |
| --- | --- |
| `--asn AS62367` | Skip the ASN entry prompt. |
| `--rate N` | Naabu packets per second (1-10000). Overrides `NAABU_RATE`; without either, 1000 is used. |
| `--ports VALUE` | Ports for Naabu: `top1000` (default), `top100`, `all` (every TCP port 1-65535), or a list/range such as `22,80,443,8000-8010`. |
| `--yes` | Answer the scope confirmation and the final save-review prompt with `y`. Use only for authorized, non-interactive runs. |
| `--ptr-all` | Also reverse-resolve every address in the confirmed scope (more DNS queries). Enabled by `monthly_report.sh`. |
| `--dns-servers LIST` | Comma-separated DNS resolver IPs for PTR and all other lookups. Defaults to Iranian public resolvers (Shecan `178.22.122.100`/`185.51.200.2`, Begzar `185.55.226.26`, TCI `217.218.155.155`/`217.218.127.127`). Overrides `IRAN_DNS_SERVERS`; the system resolver is only used if all configured resolvers time out. |
| `--skip-checks` | Skip the TLS/HTTP exposure checks and anonymous-access service probes but keep the inventory, DNS and vulnerability reports. |
| `--skip-service-probes` | Skip only the read-only protocol probes (Redis, Memcached, Docker, Elasticsearch, CouchDB, etcd, Kubelet, Kubernetes, VNC, SSH, SMB). |
| `--skip-web-probes` | Skip only the extra HTTP sensitive-path, admin-console and OPTIONS method probes. |
| `--vuln-csv PATH` | Match services against a local vulnerability CSV instead of the cached CISA KEV feed. |
| `--refresh-vuln-csv` | Re-download the CISA KEV CSV before matching. |
| `--skip-vuln-match` | Skip the vulnerability CSV matching report. |
| `--skip-cvss` | Skip the NVD CVSS score/severity lookup for matched CVEs. |
| `--nuclei` | Also run Nuclei active HTTP templates against in-scope HTTP(S) endpoints. Uses KEV-tagged templates and a conservative excluded-tag profile by default; skipped with a warning if Nuclei or its templates are missing. |
| `--nuclei-templates DIR` | Nuclei templates root (default: `~/nuclei-templates` or `NUCLEI_TEMPLATES_DIR`). |
| `--nuclei-tags TAGS` | Comma-separated Nuclei tags for `--nuclei` (default: `kev`; `all` removes the tag filter while keeping the excluded-tag profile). |
| `--nuclei-rate-limit N` | Maximum Nuclei requests per second (default: 50). |
| `--nuclei-concurrency N` | Nuclei template concurrency (default: 15). |
| `--nmap-vuln` | Run Nmap NSE vulnerability scripts on in-scope open ports (script category `vuln`, DoS scripts excluded). Records raw script output, including `vulners` version-to-CVE hits. |
| `--nmap-bin PATH` | Nmap executable for `--nmap-vuln` (default: `nmap` on PATH). |
| `--nmap-vuln-scripts EXPR` | Nmap `--script` expression for `--nmap-vuln` (default: `vuln and not dos`). |
| `--nmap-vuln-script-timeout`, `--nmap-vuln-host-timeout` | Per-script (default `90s`) and per-host (default `20m`) timeouts. |
| `--nvd` | Match every detected product/version pair to a CPE and query NVD for **all** CVEs in range (includes new CVEs, not just KEV). Cached in `state/nvd_cpe_cache.json`. |
| `--skip-nvd` | Explicitly skip the NVD version-based match. |
| `--skip-epss` | Skip FIRST EPSS exploit-likelihood enrichment of the CVE inventory and NVD CSV (scores are cached in `state/epss_cache.json`). |
| `--pdf-report` | Build one consolidated, management-ready PDF report from this run in `reports/monthly/` (requires `reportlab`). |
| `--skip-takeover` | Skip the DNS-only subdomain-takeover (dangling CNAME) screening of observed approved hostnames. Enabled by default when hostnames are observed. |
| `--no-drift` | Do not write `snapshot_<tag>.json` / `drift_<tag>.json` or compare with the previous scan tag. |
| `--notify-webhook URL` | After the PDF report is written, POST one JSON summary (counts, version-confirmed KEV, new high-priority findings/CVEs, takeover leads) to this webhook. Also read from `NOTIFY_WEBHOOK_URL`; optional `NOTIFY_WEBHOOK_TOKEN` is sent as a Bearer token. Delivery failure never fails the run. |

1. **Review the initial scope.** The CLI lists the announced IPv4 prefixes and address count. Answer `y` only if authorized to inventory **every listed prefix**. Enter or `n` cancels before port scanning. If your permission covers only a subset, do not use this whole-ASN mode. The default initial size limit is 9,999 addresses.

2. **Wait for inventory and enumeration.** Naabu checks its top 1,000 ports profile by default; use `--ports all` to scan every TCP port 1-65535 (much slower: 768 addresses × 65,535 ports is about 50 million probes, so think in hours even at high `--rate`), or pass a custom list/range. Nmap identifies services on discovered endpoints. The CLI extracts candidate domains from observed names, enumerates names through passive sources, and resolves DNS records. It does not port-scan those DNS answers.

3. **DNS enrichment of discovered IPs.** DNS lookups use Iranian public resolvers by default (Shecan, Begzar and TCI; override with `--dns-servers` or `IRAN_DNS_SERVERS`), falling back to the system resolver only if all of them fail. For every in-scope IP with an open port, the CLI records PTR names, forward-confirms each PTR name (A/AAAA), and adds routing origin ASN, prefix, country and AS name through Team Cymru DNS. With `--ptr-all` (enabled in `monthly_report.sh`), it reverse-resolves every address in the approved prefixes and records any PTR name found, so an IP with no open ports can still be identified. This is written to `dns_enrichment_<tag>.csv`.

4. **Non-intrusive exposure checks.** For in-scope endpoints only, the CLI performs safe checks that never authenticate, brute-force, or send exploit payloads:
   - flags open ports/services that deserve review (Telnet, FTP, SMB, RDP, databases, Redis, MongoDB, Elasticsearch, Docker/Kubernetes APIs, etc.);
   - reads TLS certificate metadata (expiry, self-signed, PTR-hostname mismatch) and tests whether legacy TLS 1.0/1.1 still negotiates;
   - makes one HTTP `GET /` to check security headers, server version banners, directory listing, and default/phpinfo pages; placeholder or obfuscated banner values (for example `no thanks` or `XXXXXXXX`) are ignored rather than reported as software disclosure;
   - makes one HTTP `GET` for each sensitive path (`/.git/HEAD`, `/.env`, `/server-status`, `/actuator/env`, `/manager/html`, `/host-manager/html`, `/phpmyadmin/`, `/solr/`, `/jenkins/`, `/grafana/`, `/v2/api-docs`, `/swagger-ui/index.html`) and one `OPTIONS /` to list advertised HTTP methods; write-capable methods that appear only in the `Allow` header are reported as a low-severity, not-exercised observation, and `TRACE` is reported only after one read-only `TRACE /` request confirms the server actually echoes it; a finding is reported only on a technology-specific positive response (reachable admin login pages are reported without attempting credentials);
   - sends one read-only, unauthenticated protocol request to non-web technologies to check configuration/anonymous access: Redis (`INFO server`), Memcached (`version`), Docker Engine API (`GET /version`), Elasticsearch (`GET /` over HTTPS when the plain-HTTP probe fails; an HTTP 401 `security_exception` is recorded as "authentication required" rather than anonymous access), CouchDB (`GET /`), etcd (`GET /version`), Kubelet (`GET /pods`), Kubernetes API (`GET /version`), VNC (RFB security-type negotiation only; `None` security is reported as unauthenticated), SSH (KEXINIT algorithm listing; legacy SHA-1/MD5/CBC/DH-group1 algorithms are flagged) and SMB (SMB2 negotiate; signing not required or disabled is flagged). A reply that requires authentication is not reported as anonymous access. Only in-scope endpoints are probed.

   Findings are review leads, not proof of a vulnerability. Authentication is not brute-forced or bypassed; no credentials are submitted. Results go to `findings_<tag>.csv`. Disable everything with `--skip-checks`, only the protocol probes with `--skip-service-probes`, or only the extra HTTP path/OPTIONS checks with `--skip-web-probes`.

5. **Active HTTP template validation (optional, `--nuclei`).** When enabled (and in `monthly_report.sh`), Nuclei runs only against HTTP(S) endpoints discovered on **in-scope** IPs. The default profile uses CISA KEV-tagged HTTP templates and always applies a conservative filter: `-pt http`, redirects disabled, interactsh/OAST disabled, raw request/response bodies omitted, and templates tagged `dos`, `fuzz`/`fuzzing`, `intrusive`, `bruteforce`/`brute-force`, `headless`, `file`, `code`, `oast`, `ssrf` or `default-login(s)` excluded. `--nuclei-tags` can widen the tag selection (default `kev`; `all` removes the tag filter but keeps the excluded-tag list), and `--nuclei-rate-limit` / `--nuclei-concurrency` bound request volume. Scope is enforced again when parsing results, and out-of-scope results are dropped. Results go to `nuclei_findings_<tag>.csv` and appear as `Active check` rows in the PDF; each is a validation lead, not proof of compromise. Template availability coverage for each version-gated candidate CVE (including CVEs with no Nuclei template and templates skipped by the safety profile) is saved to `nuclei_coverage_<tag>.json` and shown in the PDF so a 0-match result can be interpreted correctly. Product-family advisory leads are not included in active coverage because no affected version was observed.

5b. **Active service vulnerability checks with Nmap (optional, `--nmap-vuln`).** This is the second, template-independent active check. Nmap runs its `vuln` script category against the in-scope ports already discovered, with `--script "vuln and not dos"` so intrusive checks are allowed but denial-of-service scripts are always excluded. It records the raw NSE output, including the `vulners` script (detected version -> CVE list, with exploit references) and targeted `http-vuln-*`/`ssl-*`/`smb-vuln-*` probes. Results go to `nmap_vuln_<tag>.csv` with the raw XML kept next to it, and are shown in the PDF as review leads with a `Confidence` value (`High` for an explicit `VULNERABLE`, `Low (heuristic)` for `LIKELY VULNERABLE`, `Low (version reference)` for CVEs named only from a version banner). Outputs that mean "nothing found" (`NOT VULNERABLE`, `ERROR: Script execution failed`, timeouts, `could not negotiate`) are dropped automatically. Known false positives are filtered in `src/nmap_vuln.py` (`is_noise`): the `http-litespeed-sourcecode-download` HTML page, `http-phpmyadmin-dir-traversal` output that says the target file was `not found`, and `http-vuln-cve2010-0738` "authentication not required" unless the detected product is JBoss, WildFly or Tomcat (the script only checks for HTTP 200 on `/jmx-console/`, which a catch-all login page also returns). Tune it with `--nmap-vuln-scripts`, `--nmap-vuln-script-timeout` and `--nmap-vuln-host-timeout`.

5c. **Version-based CVE review with NVD (optional, `--nvd`).** Every detected `Product`/`Version` pair is mapped to a CPE 2.3 name and queried against the public NVD CVE API with `cpeName`, so NVD itself applies the published version ranges. The mapping covers common server software, including Microsoft Exchange Server (`microsoft:exchange_server`). This includes **all** non-rejected CVEs (recent ones too), not only CISA KEV entries, with CVSS (v4.0/3.1/3.0/2), CWE and references, and flags the ones that are also in KEV. When the exact version CPE returns nothing, the whole product is queried as a **product-level fallback**; those rows are marked `Version_Matched=no`, `Evidence_Level=product` and a `Coverage_Note`, are never version-confirmed, and are not scored. Each fallback row is then re-checked **locally against NVD's own `configurations[].nodes[].cpeMatch[]` version bounds** and given a `Version_Range_Check`: `in_range` (detected version is inside a published range), `unknown` (NVD states no usable version, e.g. `-`, so it cannot be ruled out), `out_of_range` (published ranges exclude the detected version; affects other versions only) or `not_applicable` (vulnerable criteria exist only for platform/other products). The report splits the fallback into a **review** bucket (`in_range`/`unknown`) and an **out-of-range** bucket that is kept in the CSV and inventory for audit; the **NVD coverage and gaps** table shows the same split. The report's **NVD coverage and gaps** table also lists every detected product/version entry, including endpoints with no version, no CPE mapping or no product at all - a gap is explicitly "cannot be ruled out", never "safe". Responses are cached in `state/nvd_cpe_cache.json`; without `NVD_API_KEY` the public rate limit is about one request every 6 seconds, with a key about 0.7 seconds. Results go to `nvd_matches_<tag>.csv` and are reported in the version-matched vulnerability tables and the coverage/validation section of the PDF assessment. These counts are deliberately kept separate from the CISA KEV version-gated scoring and remediation priorities because an exact build/patch can still be fixed. Every source (KEV, NVD version and product-level, Nmap NSE, Nuclei CVEs) is merged into `cve_inventory_<tag>.csv`, which is delivered as a machine-readable data file alongside the PDF.

5d. **Exploit-likelihood enrichment with FIRST EPSS (default on; `--skip-epss` to disable).** All unique CVEs in the merged inventory are scored through the free FIRST EPSS API (`https://api.first.org/data/v1/epss`) in batches of 100 and cached in `state/epss_cache.json` by CVE. `EPSS` (30-day probability of exploitation in the wild, 0-1) and `EPSS_Percentile` are written to both `cve_inventory_<tag>.csv` and `nvd_matches_<tag>.csv`, and shown in the PDF next to KEV and CVSS. EPSS is a statistical estimate, not proof of exploitability: the report guidance is to treat CISA KEV as absolute urgency, use EPSS to rank review order, and combine high EPSS with high CVSS severity. If the API is unreachable the scan continues with a warning and blank EPSS fields.

5e. **Page fingerprints, takeover screening, drift and webhook (default on, after the checks).**
   - **Web fingerprints (`web_fingerprints_<tag>.csv`).** For every in-scope HTTP(S) endpoint, the response already fetched by the `GET /` exposure check is recorded as a small comparable fingerprint: status, page title, content type, body length, SHA-256 of the first 64 KiB of the body, `Server` and `X-Powered-By`. No additional request is made and page bodies are not stored.
   - **Subdomain-takeover screening (`takeover_<tag>.csv`, `takeover_coverage_<tag>.json`).** Observed hostnames at or below the approved domains are checked with **DNS queries only**: the CNAME chain is followed (up to eight hops) and its final target is checked for A/AAAA records. A target that is NXDOMAIN or has no address records is reported as a review lead - High when the target belongs to a takeover-prone provider (a short curated heuristic list such as GitHub Pages, Heroku, Azure, CloudFront/S3, WordPress.com, Netlify, Vercel, Cloudflare Pages) and Medium otherwise; a CNAME loop is Low. **No HTTP request is ever sent to a CNAME target**, so a provider-side "unclaimed" page is not fetched and a lead is not proof of takeover. Hostnames whose target still resolves are not reported and are not counted as safe. Disable with `--skip-takeover`.
   - **Scan-to-scan drift (`snapshot_<tag>.json`, `drift_<tag>.json`).** Each report build stores a compact snapshot (endpoints, normalised findings, version-matched CVEs, page fingerprints, takeover leads) and compares it with the previous tag for the same ASN. New/resolved findings, added/removed endpoints, service/product/version banner changes, new version-matched CVEs, changed page fingerprints and takeover changes are reported in PDF section 5.7. The comparison is conservative: CVEs are compared only when both snapshots have NVD data, page fingerprints only when both have fingerprints, and capability differences between tags are shown as coverage changes, never as new exposure. Finding titles reworded between scanner versions (for example "Server banner discloses software" vs "... and version") are counted as relabelled, not new/resolved. Use `--previous-tag` to choose the baseline explicitly or `--no-drift` to disable.
   - **Webhook notification (optional, `--notify-webhook URL` or `NOTIFY_WEBHOOK_URL`).** After the PDF is written, one JSON POST is sent with an event name, tag, summary counts, version-confirmed KEV CVEs, new high-priority findings/CVEs from the drift and the report filename. `NOTIFY_WEBHOOK_TOKEN` adds an `Authorization: Bearer` header. Non-2xx responses and network errors are printed as warnings and never fail the scan or report.

   These change-monitoring features are inspired by ideas in [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) (subdomain-takeover checks, page monitoring, change views and notifications). They were implemented independently from this repository's own code and data model; the ScopeSentry repository has no licence file, so no ScopeSentry code or data is copied or vendored.

6. **Match services to a vulnerability CSV (in-scope IPs only).** Each in-scope service `Product`/`Version` is matched against the CISA Known Exploited Vulnerabilities (KEV) CSV by vendor and product name. Observed ASP.NET/IIS headers and banners are also matched to the relevant `.NET Framework`/IIS KEV entries; those technology-level matches are labelled in `Confidence` and `Match_Basis`. Because KEV lists no affected-version ranges, every match is then gated against the detected version and required components using the auditable rules in `src/cve_rules.py`, producing an `Applicability` of `Applicable`, `Needs validation` or `Not applicable` and an `Evidence_Level` of `version` or `family`. **Version-gated candidates** (`Evidence_Level=version`) are matches where the banner exposed a version that was checked against the affected range; only these are counted as vulnerability candidates in the PDF and in the `ip_summary`/`port_report` CVE counts. **Product-family advisories** (`Evidence_Level=family`) are matches where only the product or technology family was observed and the affected version or patch level could not be read from outside (for example ASP.NET/.NET, IIS or SQL Server); they are kept for owner verification in a clearly labelled PDF watchlist and are not counted as findings, scores or remediation priorities. Provably-inapplicable matches (for example the IIS 6.0-only CVE-2017-7269 on IIS 10.0, or fixed Tomcat CVEs on 9.0.91) are excluded from the report counts and listed separately in Appendix B of the PDF with the reason; unknown CVEs are never silently dropped. The feed is downloaded once to `state/cisa_kev.csv` and reused; pass `--vuln-csv PATH` to use another CSV or `--refresh-vuln-csv` to re-download. Services outside the confirmed ASN prefixes are never matched, and rows are written only for in-scope endpoints. If the CSV has an `affected_versions` column, version constraints are applied and failures are excluded. Matched CVEs without a severity in the CSV are scored through the NVD API (`Severity`, `CVSS`, `CVSS_Vector`, `Severity_Source`), and missing vulnerability details are filled from NVD (`Description`, `CWE`, `Published`, `Reference`), cached in `state/nvd_cvss_cache.json`. Without an `NVD_API_KEY` the lookup is rate-limited to about one CVE every 6 seconds; with the key it uses about 0.7 seconds per CVE. Results go to `vuln_matches_<tag>.csv` sorted by severity, with an `Evidence_Level` column on every row. Disable matching with `--skip-vuln-match` or only the CVSS lookup with `--skip-cvss`.

7. **Read the primary reports.** The service inventory, hostname/IP map, DNS enrichment, findings, active template results, vulnerability matches, and consolidated reports are written before the final review:
   - `ip_summary_<tag>.csv`: one row per in-scope address with PTR/forward-confirmed names, origin ASN/name/prefix/country, open ports, services, technologies, finding counts by severity, matched CVEs with CVSS, full `CVE_Details` (name, description, CWE, ransomware use, action, reference), and the highest severity for that IP;
   - `port_report_<tag>.csv`: one row per open in-scope port with its severity rating, findings, CVEs, max CVSS and vulnerability names;
   - `vulnerabilities_<tag>.csv`: one row per unique matched CVE with full details (severity, CVSS score/vector, CWE, description, required action, ransomware use, dates, reference, `Applicability` and `Applicability_Reason`) and every affected endpoint;
   - `nuclei_findings_<tag>.csv` (with `--nuclei`): in-scope active template matches with IP, port, severity, template ID/name, matcher, evidence, tags, remediation and reference;
   - `nuclei_coverage_<tag>.json` (with `--nuclei`): endpoint/template counts and per-candidate-CVE template availability (`eligible`, `excluded` by safety tag, `not_in_profile`, or `no_template`);
   - `web_fingerprints_<tag>.csv`: one page fingerprint per in-scope HTTP(S) endpoint when exposure checks ran (status, title, content type, body length, `Body_SHA256`, `Server`, `Powered_By`, `Captured_At`);
   - `takeover_<tag>.csv` and `takeover_coverage_<tag>.json`: DNS-only dangling-CNAME review leads (`Hostname`, `CNAME_Chain`, `Final_Target`, `Provider`, `Signal`, `Severity`, `Confidence`, `Evidence`, `Recommendation`) and the checked/with-CNAME/dangling/resolved/loop/error counts;
   - `snapshot_<tag>.json` and `drift_<tag>.json`: compact scan snapshot and the change document comparing it with the previous tag (written unless `--no-drift`);
   - with `--pdf-report`, `reports/monthly/<ASN>_Attack_Surface_Report_<YYYY-MM>.pdf`: one consolidated, consulting-style vulnerability assessment built from the CSVs above. It contains a cover page with the overall risk rating, executive summary, scope/methodology/limitations, risk rating and evidence definitions, prioritisation and remediation roadmap, DNS-only takeover section (3.6), detailed finding cards (ID, severity, assets, evidence, impact, remediation), a coverage/validation section (Nuclei zero-match explanation, Nmap triage, NVD coverage gaps, drift since the previous snapshot in 5.7) and compact appendices (asset inventory, excluded KEV entries, version-matching coverage ledger, reference data and reproduction steps).

   An outside-range flag alone is not evidence of another ASN.

8. **Decide at the end.** For mapped public IPs outside the initial ranges, the CLI queries routing origin using Team Cymru DNS. This discloses candidate IPs to the resolver/service. Same-ASN, unknown, ambiguous, and failed results do not trigger a prompt. If confirmed different-origin mappings remain, the CLI shows them together and asks **once** whether to save a separate review CSV. Enter or `n` skips; `y` saves. Neither answer starts another scan.

## Run the monthly report

`monthly_report.sh` runs one non-interactive authorized assessment, refreshes the CISA KEV feed, re-scores matched CVEs through NVD, runs optional Nuclei active HTTP validation, and writes **one** consolidated PDF:

    ./monthly_report.sh

It runs the equivalent of:

    .venv/bin/python src/asn_recon.py --asn AS62367 --yes --ptr-all --refresh-vuln-csv --nuclei --nmap-vuln --nvd --pdf-report

The PDF is written to `reports/monthly/AS62367_Attack_Surface_Report_<YYYY-MM>.pdf` (one file per month, replaced if you re-run in the same month). Set `REPORT_EXPORT_DIR` to also copy it elsewhere, for example the Windows folder used for this project:

    REPORT_EXPORT_DIR=/mnt/c/PHD/asn-recon-AS62367 ./monthly_report.sh

Extra arguments pass through to `src/asn_recon.py`, such as `--rate 1500`, `--dns-servers 178.22.122.100,185.51.200.2` or `--ports top1000`.

Rebuild the PDF from an existing scan without touching the network:

    .venv/bin/python src/report.py \
        --tag AS62367_20261224_162034 --asn AS62367 \
        --cidrs 87.107.134.0/23,87.107.145.0/24

The rebuild also writes `snapshot_<tag>.json`, compares with the latest earlier tag for the same ASN and writes `drift_<tag>.json` (use `--previous-tag TAG` to choose the baseline, `--no-drift` to skip). Pass `--notify-webhook URL` (or set `NOTIFY_WEBHOOK_URL`) to send one JSON summary after the PDF is written.

Re-check one or more newly published CVEs against an existing scan inventory **without re-scanning**:

    .venv/bin/python src/recheck.py \
        --tag AS62367_20261224_162034 \
        --cidrs 87.107.134.0/23,87.107.145.0/24 \
        --cve CVE-2026-12345 --cve CVE-2026-67890

`src/recheck.py` fetches each CVE from NVD (cached in `state/nvd_cpe_cache.json`), evaluates its CPE version ranges locally against the `Product`/`Version` pairs already recorded in `scan_report_<tag>.csv` and writes `recheck_<tag>.csv` (use `--output` / `--summary` to choose paths). Rows whose range is `unknown` are kept for manual validation; endpoints without a usable CPE mapping are counted as unmappable, not clean.

Schedule it monthly with WSL cron (the distro must be running at the scheduled time):

    crontab -e
    # m h dom mon dow command
    0 3 1 * * cd "$HOME/asn-recon-github" && REPORT_EXPORT_DIR=/mnt/c/PHD/asn-recon-AS62367 ./monthly_report.sh >> logs/monthly_cron.log 2>&1

On Windows you can instead use Task Scheduler to run:

    wsl.exe -d kali-linux -- bash -lc "cd ~/asn-recon-github && REPORT_EXPORT_DIR=/mnt/c/PHD/asn-recon-AS62367 ./monthly_report.sh"

## Local web dashboard

The repository also includes a self-hosted dashboard over the reports the CLI already writes. It runs on Flask, binds to `127.0.0.1` by default, and needs no external services, CDN or OAuth provider. The report pages only read `reports/` and refuse any dataset that fails the same scope check as the PDF report. The attack surface mapper (below) is DNS-only unless an operator explicitly enables active service discovery for an administrator-approved scope profile.

Start it from the project root:

    .venv/bin/pip install -r requirements.txt
    .venv/bin/python -m webapp
    # http://127.0.0.1:5000/  (use --port or ASN_RECON_WEB_PORT to change)

Open that address from a browser inside WSL. Keep the process in the foreground and press Ctrl+C to stop it.

**Open it from the Windows laptop.** By default the server binds to `127.0.0.1` inside WSL, which Windows cannot reach through the WSL virtual network IP. Start it on all WSL interfaces instead:

    .venv/bin/python -m webapp --host 0.0.0.0 --port 5000

Then browse to either of these in Windows:

- `http://localhost:5000/` - WSL 2 forwards Windows `localhost` to a WSL server bound to `0.0.0.0` (no need to look up the WSL IP).
- `http://172.19.12.249:5000/` - the WSL `eth0` address from `ip a`; it changes when WSL restarts. Use `hostname -I | awk '{print $1}'` inside WSL to print the current one.

If `localhost:5000` does not answer, allow Python through Windows Defender Firewall for the "vEthernet (WSL)" network or use the `172.x.x.x` address directly. Binding `0.0.0.0` is still confined to the WSL virtual network by default, but anyone on the same machine (or anyone you later port-forward to it) can load the login page, so keep registration approval enabled and do not forward the port from the router. To stop sharing, go back to the default `127.0.0.1` binding. `--host 0.0.0.0` prints the `localhost` and WSL-IP hints at startup.

**Accounts and roles**

- Open `/register` and create the first account. The first registered user becomes an active **administrator**; this is the only way to bootstrap the app.
- Later registrations are normal users. By default they are created **pending** and cannot sign in until an administrator approves them from `/admin/users`.
- Administrators can approve, disable, re-enable, promote/demote and delete users, change the site name, allow or close registration, turn approval on or off, and search the audit log. An administrator cannot disable, delete or demote their own account, and the last active administrator is never removed.
- Any signed-in user can change their own password from `/account`.
- Passwords need at least 10 characters with at least one letter and one number, are stored only as Werkzeug hashes (scrypt/PBKDF2), and are never logged. Five consecutive failures lock an account for 5 minutes.
- Sessions use an `HttpOnly`, `SameSite=Lax` cookie, are rotated on login, and are invalidated on the next request if the account is disabled or deleted. Every state-changing request is POST with a per-session CSRF token; logout is POST-only.
- The database lives in `state/webapp.db` and the generated secret in `state/webapp_secret.key` (or set `ASN_RECON_WEB_SECRET`). Both are git-ignored. Back up `state/webapp.db` if you want to keep accounts; delete it to start over. Use `python -m webapp --debug` only for local troubleshooting, never on an untrusted network.

**Pages**

| Path | What it shows |
| --- | --- |
| `/` | Security overview: risk rating and driver, host/endpoint counts, severity breakdown, confirmed KEV CVEs, EPSS-high CVEs, advisories to validate, priority issues and PDF download |
| `/assets` | Host inventory with search, severity and named-host filters; `/asset/<ip>` shows DNS names, technologies, open ports, findings and merged CVEs for one host |
| `/ports` | Endpoint/service table with search, service and severity filters |
| `/findings` | Grouped issues and raw observed findings with separate search/severity/category filters |
| `/cves` | Version-matched CVEs, product-level review CVEs and the KEV advisory watchlist, with KEV, EPSS, severity and text filters; `/cve/<CVE>` shows evidence, affected endpoints, references and remediation guidance |
| `/takeover` | DNS-only takeover screening results and coverage |
| `/fingerprints` | Captured HTTP(S) page fingerprints with scheme and search filters |
| `/drift` | Change since the previous snapshot (endpoints, findings, banners, CVEs, fingerprints, takeover) |
| `/report.pdf` | Downloads the latest PDF report for the selected tag (404 if it has not been generated) |
| `/account` | Change your own password |
| `/admin/users`, `/admin/settings`, `/admin/audit` | Administrator-only user management, site/registration settings and searchable audit log |

Every page carries the dataset selector (newest tag first for the configured ASN); `?tag=AS64500_20260115_120000` selects an older snapshot, and links keep the selection. Missing optional artefacts (no PDF yet, no takeover run, no drift baseline, no fingerprints) render an explicit empty state rather than an error. Verified counts stay separate from product-level or advisory rows everywhere: "not counted" is never shown as safe.

**Attack surface mapper**

The mapper turns user-supplied root domains and IPv4 ranges into a mapped attack surface: hostnames, IP addresses, URLs, optional open services, a derived vulnerability assessment, retests with job-to-job comparison, an interactive SVG graph, charts, tables and CSV exports.

| Path | What it does |
| --- | --- |
| `/mapper/` | Start a mapping job inside an approved scope profile, optionally narrowing domains, IP ranges and seed hostnames and opting into active vulnerability checks; lists recent jobs (with vulnerability-scan and Critical badges), a trend chart for the last ten completed jobs and the DNS resolvers in use |
| `/mapper/discover?domain=<root>` | Passive root-domain discovery for any signed-in user: resolves the apex, finds its origin ASN and announced IPv4 prefixes through RIPE Stat, enumerates subdomains through Subfinder and certificate transparency (`crt.sh`), resolves them through the configured DNS resolvers and shows ASN/prefix and hostname scope authorization. Sends no packets to discovered hosts |
| `/mapper/discover/authorize` (POST, admin) | Turn a discovered root and its ASN prefixes into a new scope profile or merge them into an existing one, re-running the ASN lookup server-side; optionally starts a full assessment job for the root (passive + active service discovery + Nuclei + Nmap NSE) after the explicit authorization checkbox. Audited as `mapper.scope_from_discovery` and `mapper.root_assessment_started` |
| `/mapper/job/<id>` | Live progress while queued/running (auto-refreshing), then KPI cards including Critical, domain → hostname → IP → service graph, risk donut, top-services/service-category/top-IP/findings/TLS charts, vulnerability assessment findings table, a vulnerability-scan callout with per-engine results/errors, hostname/IP/service/URL tables, run log, Hostnames/IPs/Services/URLs/Findings CSV exports, Compare and Retest actions |
| `/mapper/job/<id>/compare`, `/compare.csv`, `/diff.json` | Side-by-side diff against a baseline job: added/removed/changed hostnames, IPs, services, URLs and assessment findings, severity and risk deltas, comparison charts, configuration-change warnings and Diff CSV export |
| `/mapper/job/<id>/retest` (POST) | Clone a completed or failed job's targets and settings into a new job linked with `retest_of` after revalidating targets against the current scope profile |
| `/mapper/job/<id>/status.json`, `/data.json` | JSON status for polling and the complete stored result document |
| `/mapper/scopes` | Administrator-only scope profile management (create, edit, delete) |

**Authorization model.** Scope profiles are the boundary. A fresh database seeds one `"<ASN> default scope"` profile from `ASN_RECON_ASN` and `ASN_RECON_CIDRS`; after that, only administrators manage profiles (name plus root domains and IPv4 CIDRs, single addresses or `start-end` ranges). A job may target root domains equal to or under a profile root, IP ranges entirely inside a profile range, and seed hostnames under the targeted or profile root domains. Leaving all target fields empty maps the whole profile. Validation happens before any job row is created, and every job snapshots the profile and targets it ran with.

**What a job does.** DNS-only is the default and sends no packets to the targets: (1) PTR sweep of the targeted IP ranges; (2) candidate hostnames from root domains, `www.`, seeds and optionally passive subdomain enumeration (`subfinder`, which sends no traffic to the targets); (3) forward `A`/`CNAME` resolution; (4) URL derivation for every hostname with an IP and, when enabled, active service discovery on in-scope IPs only; (5) graph, risk ratings, tables and exports; (6) when active data exists, a vulnerability assessment deriving review leads from open-port exposure rules, TLS certificate metadata, HTTP titles, small version-banner candidates and unidentified open ports.

Lookups use Iranian public DNS resolvers (`178.22.122.100`, `185.51.200.2`, `185.55.226.26`, `217.218.155.155`, `217.218.127.127`, `185.55.225.25`; system resolver as fallback) unless `ASN_RECON_DNS_SERVERS` overrides them. DNS-derived URLs are candidates, not proof that a web server is live; a hostname linked only by PTR is marked unconfirmed in the graph and its URLs are not shown as observed.

**Active service discovery is opt-in.** The active checkbox plus the explicit authorization confirmation must both be set. Naabu finds open TCP ports and Nmap runs `-sV --version-light` plus the `ssl-cert,http-title` scripts against in-scope IPs inside the selected targets only (resolved in-scope IPs when no ranges are targeted, otherwise the targeted ranges). Any scanner row outside the authorized scope is discarded and counted in the run log; out-of-scope IPs and hostnames are shown for context only and never probed. Scanner failures are logged without failing the DNS results. Unidentified open ports are kept with an "observed open by Naabu" risk reason. Risk labels are heuristics (high-risk management/data ports and services, medium admin/alternate ports, low standard web, info otherwise).

**Assessment findings are review leads, not exploit proof.** For every observed service the mapper records what the scan saw (open port/service/product/version, TLS subject/issuer/validity/SAN names and whether the certificate is self-signed, HTTP page title) and applies small documented rule tables: exposed databases/management/file-sharing ports, expired or soon-expiring/self-signed/mismatched TLS certificates, risky default pages or directory listings, a short list of known-vulnerable version banners, informational unidentified ports, and optional scanner matches. Each finding carries a stable id, severity (`Critical`, `High`, `Medium`, `Low`, `Info`), category, target, confidence, evidence, impact, remediation and references, and is exported in `findings.csv`. The mapper never attempts authentication, brute force or exploit payloads, and a hit is only a prompt to verify.

**Root-domain discovery and full assessment.** Open **Root discovery** (or `/mapper/discover?domain=pna.co.ir`), enter an organizational root and press **Discover ASN, prefixes and subdomains**. The preview is passive: it resolves the root and `www.` through the configured resolvers, asks RIPE Stat (`network-info`, `announced-prefixes`, `as-overview`) which ASN originates the apex address and which IPv4 prefixes that ASN announces, enumerates hostnames with `subfinder` and certificate transparency (`crt.sh`), resolves them, collapses duplicate/overlapping IPv4 prefixes and marks each prefix and hostname against the existing scope profiles. Lookup failures from individual sources (for example `crt.sh` being unavailable) are shown as warnings and do not discard the other results; if the Subfinder preview hits its timeout, any partial names already printed are kept. Successful discovery results are cached for six hours so repeated previews open immediately and do not re-query third parties; cached entries always have their scope authorization recalculated against the current scope profiles, and the **Refresh passive discovery** link (`?refresh=1`) re-runs the passive lookups on demand. Any signed-in user can view this preview. An administrator can pick a new or existing profile and press **Save scope and run full assessment**: the ASN/prefix lookup is repeated server-side (browser-posted prefixes are never trusted), the root and all collapsed announced IPv4 prefixes are saved or merged into the scope profile, and a job is queued for the root with passive enumeration, active service discovery and both vulnerability engines enabled. Announced prefixes describe the whole ASN and may cover other customers, so only authorize a root and prefixes you own or are formally authorized to test. The job runs with `top1000` ports and rate `300`/s; the scope is revalidated before the job row is created, and the authorization checkbox is required for the active job. If no ASN/prefix can be discovered, nothing is saved.

**Vulnerability checks (opt-in, free OpenVAS alternatives).** The mapper uses two conservative active engines instead of a heavyweight OpenVAS/Greenbone stack: **Nuclei HTTP templates** (default tag selection `cve,kev`, template-root detection like the CLI, intrusive/fuzzing/DoS/bruteforce/headless/file/code/OAST tags excluded) and **Nmap NSE vulnerability scripts** (default expression `vuln and not dos`, script timeout `90s`, host timeout `20m`, overall timeout). Either or both engines can be selected per job with the **Vulnerability checks** toggle on `/mapper/`; requesting them forces active service discovery on and still requires the authorization checkbox. Engines run only against services actually observed on in-scope open ports: Nuclei against in-scope HTTP(S)/TLS endpoints and Nmap NSE against in-scope open ports. Scanner rows outside the scope or outside observed endpoints are discarded and counted (`dropped`). A missing binary/template checkout or scanner error is recorded per engine (`errors`) without failing the job or the other engine. Results appear as `Nuclei template` / `Nmap NSE check` findings with `Critical`-capable severities, evidence, references and the full `vuln_scan` section in `data.json`, and are compared across retests like any other finding. Nuclei and Nmap must be installed separately (for example `nuclei` on `PATH` plus templates from `nuclei-templates`, and `nmap` with its NSE scripts); the mapper reports the missing tool instead of installing it. Scanner matches are leads to validate, not proof of compromise; authentication, brute force and exploit payloads are never attempted. Retests clone the engine selection and require authorization again.

**Assessment coverage.** The assessment coverage block reports `scanner_matches`, `nuclei_matches` and `nmap_nse_matches` alongside the active-scan coverage. The dashboard and comparison charts include the `Critical` severity, and comparison settings show changes to `vuln_scan` and `vuln_engines`.

**Retest and comparison.** Retest clones a completed (or failed) job's targets/settings into a new job linked by `retest_of`, but only after revalidating those targets against the job's *current* scope profile, safety limits, ports and rate; if the profile was deleted or narrowed so targets fall outside it, the retest is refused. Retesting an active-scan job requires the authorization checkbox again; DNS-only jobs do not. Any signed-in user may retest a job, the new job records who ran it, and the action is audited as `mapper.job_retested`. The comparison page diffs the selected job against a baseline: the retest source first, otherwise the nearest earlier completed job in the same scope profile with identical targets, otherwise the nearest earlier completed job; `?against=<job-id>` on the compare page (or `diff.json`/`compare.csv`) selects any other completed job explicitly, with a warning when scope, targets or scan settings changed between runs. Comparisons cover added/removed/changed hostnames, IPs, services (including version/product/risk/TLS/HTTP-title changes), URLs and findings (new/resolved/severity-or-evidence changes), plus count and risk deltas and a Diff CSV. Results stored before the assessment existed still render with a "Not assessed" callout, and older jobs compare as having no findings until retested.

Jobs run in one background worker; restarting the server marks queued/running jobs as failed with an interruption message. Results are stored as JSON in `state/mapper/job_<id>.json` (git-ignored, like `state/`). The page uses only self-hosted assets and vanilla SVG under the strict CSP.

**Configuration**

Environment variables can be set in the shell or in `.env` (see `.env.example`); real environment variables win over `.env`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `ASN_RECON_ASN` | `AS62367` | ASN whose dataset tags are listed |
| `ASN_RECON_CIDRS` | `87.107.134.0/23,87.107.145.0/24` | Authorized prefixes; any scan/findings/matches/ports/Nuclei/Nmap/NVD/inventory/fingerprint row outside them makes the whole dataset fail with a scope error |
| `ASN_RECON_REPORTS_DIR` | `reports` | Folder with the CLI output files |
| `ASN_RECON_WEB_DB` | `state/webapp.db` | SQLite database for users, settings and audit log |
| `ASN_RECON_WEB_SECRET` | generated in `state/webapp_secret.key` | Flask session signing secret |
| `ASN_RECON_WEB_PORT` | `5000` | Listen port (bind address is still `127.0.0.1`) |
| `ASN_RECON_DNS_SERVERS` | six Iranian public resolvers | Comma/space-separated resolver IPs for mapper PTR/A/CNAME lookups; invalid input falls back to the Iranian defaults |
| `ASN_RECON_MAPPER_DIR` | `state/mapper` | Folder for per-job result JSON files |
| `ASN_RECON_MAPPER_SYNC` | unset | `1` runs mapping jobs inline in the request (used by the offline test suite; not for normal use) |
| `ASN_RECON_MAPPER_MAX_IPS` | `4096` | Maximum addresses a job's target ranges may expand to |
| `ASN_RECON_MAPPER_MAX_ACTIVE_IPS` | `1024` | Maximum addresses per job for active service discovery |
| `ASN_RECON_MAPPER_MAX_HOSTNAMES` | `1000` | Maximum candidate hostnames resolved per job |
| `ASN_RECON_MAPPER_MAX_SERVICES` | `3000` | Maximum Naabu endpoints passed to the Nmap stage |
| `ASN_RECON_DISCOVERY_CACHE_TTL` | `21600` | Seconds a root-domain discovery result is reused before passive lookups run again (`0` disables the cache) |
| `ASN_RECON_DISCOVERY_SUBFINDER_TIMEOUT` | `25` | Seconds the passive Subfinder preview may run before returning partial names or a warning |
| `ASN_RECON_NUCLEI_BIN` | `nuclei` on `PATH` | Nuclei executable for mapper vulnerability checks |
| `ASN_RECON_NUCLEI_TEMPLATES` | `~/nuclei-templates` (auto-detected) | Nuclei templates root |
| `ASN_RECON_NUCLEI_TAGS` | `cve,kev` | Comma-separated Nuclei tag selection (the excluded safety tags always apply) |
| `ASN_RECON_NUCLEI_RATE_LIMIT` | `50` | Maximum Nuclei requests per second |
| `ASN_RECON_NUCLEI_CONCURRENCY` | `15` | Nuclei template concurrency |
| `ASN_RECON_NUCLEI_REQUEST_TIMEOUT` | `10` | Per-request timeout in seconds |
| `ASN_RECON_NUCLEI_TIMEOUT` | `1800` | Overall Nuclei process timeout in seconds |
| `ASN_RECON_NMAP_BIN` | `nmap` on `PATH` | Nmap executable for mapper NSE checks |
| `ASN_RECON_NMAP_SCRIPTS` | `vuln and not dos` | Nmap `--script` expression for mapper vulnerability checks |
| `ASN_RECON_NMAP_SCRIPT_TIMEOUT` | `90s` | Nmap per-script timeout |
| `ASN_RECON_NMAP_HOST_TIMEOUT` | `20m` | Nmap per-host timeout |
| `ASN_RECON_NMAP_TIMEOUT` | `7200` | Overall Nmap process timeout in seconds |

**Tests**

`tests/test_webapp.py` covers registration, approval, login lockout, disabled sessions, CSRF, logout, password changes, admin permissions and self-protection, settings, audit search, every page and filter, tag selection, dataset scope rejection and the missing-dataset error. `tests/test_mapper.py` covers the mapper's parsing/scope rules, URL/graph derivation, active-scan row filtering, CSV exports, admin scope CRUD, job permissions, polling/status/data endpoints and failure states, plus the assessment rule engine and TLS/HTTP parsing, comparison diffing and Diff CSV, retest authorization/scope revalidation/limits/cross-user cloning, the compare routes and legacy-result rendering, passive root-domain discovery (RIPE Stat prefix collapsing, ASN lookup, `crt.sh`/Subfinder merging, scope authorization preview), the admin discovery-authorize flow (scope create/merge and full assessment job start), vulnerability-scan validation, per-engine error isolation, scanner-row filtering and engine adapters, using injected fake DNS, Subfinder, RIPE Stat, certificate-transparency, scanner and vulnerability-runner doubles (no network or scanner runs). Both are synthetic and offline, and run as part of:

    .venv/bin/python -m unittest discover -s tests -q

## Findings vs vulnerability candidates

The PDF merges both into one issue list so you do not need to know the difference:

- **Observed issue (finding)** - something the scan saw directly on the system, such as an open Telnet port, a missing security header or an expired certificate. It is a fact about configuration/exposure, already visible without matching any software.
- **Vulnerability candidate (KEV/CVE)** - a known exploited software flaw where the observed version was checked against the published affected range (`Evidence_Level=version`). CISA KEV lists these without version ranges, so the tool gates each match against the detected version and required components. A candidate is `Applicable` (detected version is inside the range and no prerequisite is needed) or `Needs validation` (version is inside the range but a configuration prerequisite cannot be seen from outside). Only version-gated candidates are counted as issues and priorities. Provably-inapplicable matches are excluded and listed in Appendix B with the reason.
- **Product-family advisory (unverified)** - a KEV match where only the product or technology family was observed and the affected version or patch level could not be read from outside (`Evidence_Level=family`), for example ASP.NET/.NET, IIS or SQL Server hosts. These are listed in a separate PDF watchlist for owner validation and are deliberately **not** counted as findings, scores or remediation priorities, so they cannot inflate the report.
- **Active check (Nuclei)** - a match returned by an active HTTP template (KEV-tagged by default) sent only to in-scope HTTP(S) endpoints under the conservative excluded-tag profile. Treat it as a validation lead: confirm the evidence manually before calling it exploitable.
- **Nmap NSE active check** (`--nmap-vuln`) - raw output from Nmap's `vuln` script category (DoS excluded), including the `vulners` version-to-CVE mapping. A review lead, not proof.
- **NVD version match** (`--nvd`) - every CVE NVD knows for the detected product/version (CPE + published ranges), including new CVEs and non-KEV entries. Reported separately from the KEV candidate counts and never used for host scoring, because a backported build can still be fixed. Versioned products whose exact CPE returns nothing are retried at product level and labelled product-level/unverified (never scored); each row carries `Version_Range_Check` so in-range/unknown rows form the review list while out-of-range rows are kept for audit. Products with no version, no CPE mapping or no detected product are listed as coverage gaps ("cannot be ruled out").
- **Exploit likelihood (EPSS)** - FIRST EPSS gives each CVE a 0-1 probability and percentile for exploitation in the next 30 days (for example 0.998 / 100.0%). It is displayed and exported with KEV and CVSS; it is a statistical estimate, not evidence of exploitability, and never changes KEV applicability or host scoring.
- **All-source CVE inventory** (`cve_inventory_<tag>.csv`) - one merged row per endpoint/CVE across KEV, NVD (version and product-level), Nmap NSE and Nuclei, with the union of sources, highest severity/CVSS, KEV flag, strongest evidence level, product-level range check, and EPSS score/percentile/date. KEV rows ruled `Not applicable` are excluded (Appendix B lists them with reasons). The report appendix orders actionable evidence first (version-matched, product-level in range/unknown, family watchlist) and keeps out-of-range product rows last for audit.

- **Subdomain-takeover review lead** (`takeover_<tag>.csv`, PDF section 3.6) - a hostname whose CNAME chain ends at a target with no A/AAAA address. DNS-only evidence: no HTTP request is sent to the target, so provider-side "unclaimed" status is not confirmed. High when the target is a recognised takeover-prone provider, Medium when it is not, Low for a CNAME loop. Validate with the provider before treating it as a takeover.
- **Web fingerprint / page drift** (`web_fingerprints_<tag>.csv`, PDF section 5.7) - per-endpoint status, title, body hash and server headers captured from the existing `GET /` response. Drift compares fingerprints only when both snapshots contain them; a changed body hash can come from dynamic page content and is a prompt to review, not proof of compromise.
- **Scan-to-scan drift** (`drift_<tag>.json`, PDF section 5.7) - new/resolved findings, added/removed endpoints, banner changes, new version-matched CVEs and page changes compared with the previous tag. Reworded finding titles (same observation, new wording) are reported separately as relabelled, not as new or resolved. Missing streams are coverage differences, never new exposure.
- **New-CVE recheck** (`recheck_<tag>.csv`, `src/recheck.py`) - offline evaluation of newly published CVE IDs against the Product/Version pairs already recorded, with the same "in range / unknown / no CPE mapping" caveats as NVD product-level review.

The assessment PDF is generated by `src/assessment.py` (ReportLab only) and lists the observed findings and the verified vulnerability candidates together as prioritised finding cards, each with its own ID (`VA-01`, `VA-02`, ...), severity, affected endpoints, evidence, impact and remediation. Observed issues (the raw rule severity can be adjusted by an analyst where the evidence warrants it, for example an expired certificate) and version-gated candidates (KEV and version-confirmed NVD) are both shown with the evidence behind them; product-family advisories appear only in the labelled watchlist and are never counted as safe or confirmed. The report also includes the asset inventory appendix (PTR and in-scope forward DNS names), coverage and validation tables for every evidence stream, and an appendix for excluded KEV entries. The gating rules and evidence classification live in `src/cve_rules.py`, the active-scan scope/filtering logic lives in `src/nuclei_scan.py`, and the PDF layout lives in `src/assessment.py` (`report.build_report` validates scope and delegates to `assessment.build_assessment_pdf`).

## Reports

| File under `reports/` | Contents |
| --- | --- |
| `scan_report_<tag>.csv` | Services and observed names from the initial ASN inventory |
| `subdomain_ip_map_<tag>.csv` | Hostname/IP pairs, DNS record types, sources, and initial-range membership |
| `dns_enrichment_<tag>.csv` | Per-IP PTR, forward-confirmed PTR, routing origin ASN/prefix/country/name |
| `findings_<tag>.csv` | Non-intrusive exposure findings (including anonymous-access probe results) with severity, evidence and recommendation |
| `vuln_matches_<tag>.csv` | In-scope services matched to vulnerability CSV rows (CISA KEV by default), with NVD CVSS severity and `Evidence_Level` (`version` or `family`) |
| `ip_summary_<tag>.csv` | One consolidated row per in-scope IP: DNS/origin, open ports, technologies, findings by severity, version-gated CVEs/CVSS, `CVE_Details` and highest severity |
| `port_report_<tag>.csv` | One row per open in-scope port: severity rating, findings, version-gated CVEs, max CVSS, vulnerability names |
| `vulnerabilities_<tag>.csv` | One row per unique matched CVE: severity, CVSS score/vector, CWE, description, action, ransomware use, dates, reference, applicability status/reason, `Evidence_Level` and affected endpoints |
| `nuclei_findings_<tag>.csv` | In-scope active Nuclei matches (with `--nuclei`): IP, port, protocol/service, severity, template ID/name, matcher, evidence, tags, description, remediation, reference, timestamp |
| `nuclei_coverage_<tag>.json` | Active-scan coverage (with `--nuclei`): endpoints scanned, templates loaded in the active profile, eligibility of each version-gated candidate CVE's Nuclei template, and excluded safety tags |
| `web_fingerprints_<tag>.csv` | Page-monitoring fingerprint per in-scope HTTP(S) endpoint when the exposure checks ran: status, title, content type, body length, `Body_SHA256` of the first 64 KiB, `Server`, `Powered_By`, `Captured_At` |
| `takeover_<tag>.csv` | DNS-only dangling-CNAME review leads for observed approved hostnames: chain, final target, provider heuristic, signal, severity, confidence, evidence and recommendation |
| `takeover_coverage_<tag>.json` | Takeover run coverage: checked, with-CNAME, dangling, resolved targets, loops, DNS errors and providers |
| `snapshot_<tag>.json` | Compact snapshot of endpoints, normalised findings, version-matched CVEs, page fingerprints and takeover leads (written unless `--no-drift`) |
| `drift_<tag>.json` | Drift versus the previous tag for the same ASN: endpoints/findings/banner changes, CVE changes (when both snapshots have NVD data), page-fingerprint changes (when both have fingerprints), takeover changes and coverage differences |
| `recheck_<tag>.csv` | Output of `src/recheck.py`: endpoints whose recorded version falls within a newly checked CVE's range (or cannot be determined), with KEV flag and evidence basis |
| `nmap_vuln_<tag>.csv` / `.xml` | Nmap NSE active-check results (with `--nmap-vuln`): endpoint, script, severity, CVEs in output and raw script output, plus the raw Nmap XML |
| `nvd_matches_<tag>.csv` | Version-based NVD matches (with `--nvd`): IP/port/product/version, CPE, CVE, severity, CVSS, CWE, KEV flag, EPSS score/percentile/date, `Version_Matched` (yes/no), `Version_Range_Check` (`exact` for version rows; `in_range`/`unknown`/`out_of_range`/`not_applicable` for fallback rows), `Coverage_Note`, `Evidence_Level` (`version` or `product` for the fallback), description and references |
| `cve_inventory_<tag>.csv` | All-source CVE inventory: one row per endpoint/CVE merging KEV, NVD (version and product-level), Nmap NSE and Nuclei, with sources, KEV flag, severity/CVSS, EPSS score/percentile/date, product-level `Range_Check`, evidence level, title and reference |
| `monthly/<ASN>_Attack_Surface_Report_<YYYY-MM>.pdf` | One consolidated vulnerability assessment PDF: cover page with overall risk rating, document control, contents with page numbers, executive summary and immediate priorities, scope/methodology/limitations, risk rating and evidence definitions, evidence-stream and prioritisation tables, KEV watchlist, remediation roadmap, DNS-only takeover section, detailed finding cards, coverage/validation and data-quality section (Nuclei zero-match explanation, Nmap triage, NVD coverage gaps, change since the previous snapshot), Appendix A asset inventory, Appendix B excluded KEV entries, Appendix C version-matching coverage ledger and Appendix D reference data/reproduction |
| `external_origin_review_<tag>.csv` | Hostname, IP, and different origin ASN; written only if you answer `y` at the end |

The tag includes the ASN and a UTC timestamp. The initial inventory is IPv4-only; DNS mappings can include IPv6. Routing origin is not proof of ownership. Results are observations, not a complete list of every service or subdomain.

## Troubleshooting and testing

- **No IPv4 prefixes:** Check the ASN, API key, connectivity, and whether the ASN announces IPv4 space.
- **Size limit reached:** The inventory stops before scanning. Check the displayed scope against your authorization rather than assuming a larger run is appropriate.
- **No final question:** Expected if no confirmed different-origin mappings were found. The primary reports are still available after a completed inventory.
- **Non-interactive runs:** Use `--yes` with `--asn`. Child tools (`asnmap`, `naabu`, `nmap`, `subfinder`) are run with stdin closed, so piped input is not consumed by them.
- **Vulnerability CSV format:** any CSV with CVE and product columns works (aliases include `cveID`/`cve`, `product`/`component`, `vendorProject`/`vendor`). Optional columns: `affected_versions`, `severity`, `cvss`, `description`, `dateAdded`, `dueDate`, `requiredAction`, `cwes`, `knownRansomwareCampaignUse`, `reference`/`url`/`notes`. Version specs accept `<=9.0.90`, `>=9.0,<9.1`, `9.0.0-9.0.90`, `9.0.x`, and `9.0` (prefix); separate alternatives with `;`.
- **All-ports scans are slow:** `--ports all` probes 65,535 TCP ports per address. Estimate roughly `addresses × 65535 / rate` seconds before starting and keep `--rate` within what your authorization allows. Prefer `--ports 22,80,443,...` or ranges for targeted coverage.
- **Vulnerability CSV download fails:** pass `--vuln-csv PATH` to use a local CSV (the tool falls back to the cached `state/cisa_kev.csv` when available).
- **NVD severity:** Set `NVD_API_KEY` in `.env` to speed up the CVSS lookup. Scores are cached in `state/nvd_cvss_cache.json`; CVEs without an NVD score keep an empty severity or `Unknown` in the IP summary. KEV is product-level, so verify candidates against the vendor advisory.
- **NVD version review (`--nvd`) is slow without a key:** the public NVD API allows about 5 requests per 30 seconds, so the matcher sleeps about 6 seconds per unique product/version. Set `NVD_API_KEY` to drop that to about 0.7 seconds. Responses are cached in `state/nvd_cpe_cache.json`; delete that file to force fresh data. Products with no version in the banner are not queried (no false precision) and are shown as coverage gaps in the PDF ("cannot be ruled out"), alongside products without a CPE mapping or without any detected product. Versioned products whose exact CPE query returns no CVE are retried at product level; those rows are labelled unverified (`Evidence_Level=product`, `Version_Matched=no`) and kept separate from version-matched counts. The local `Version_Range_Check` is a best-effort comparison against NVD's `cpeMatch` bounds, so treat `in_range`/`unknown` as a review list and confirm the installed build and patch level.
- **EPSS scores missing or stale:** EPSS is looked up in batches of 100 and cached by CVE in `state/epss_cache.json`; delete that file to refresh all scores. If the FIRST API is unreachable the scan/report still completes with blank EPSS cells. Use `--skip-epss` to skip the lookup entirely. EPSS estimates exploitation likelihood, not impact or confirmed exploitation - CISA KEV and CVSS remain separate.
- **Nmap active scan (`--nmap-vuln`) can take a long time:** the `vuln` script category includes hundreds of scripts. Bound it with `--nmap-vuln-script-timeout`/`--nmap-vuln-host-timeout` and narrow `--nmap-vuln-scripts`. DoS scripts are always excluded by the default `vuln and not dos` selector; intrusive scripts are allowed, so only run it within explicit authorization and preferably in a change window.
- **Anonymous-access probes:** These are single read-only requests and only positive unauthenticated answers become findings. A service that refuses or requires authentication produces no finding (VNC instead reports an Info finding listing the authentication type it requires). Use `--skip-service-probes` to disable them.
- **Sensitive-path probes:** Only technology-specific responses produce findings; generic 404/403 responses are ignored. Use `--skip-web-probes` to disable the path/OPTIONS checks.
- **PDF report missing:** `reportlab` is included in `requirements.txt`; run `pip install -r requirements.txt` and pass `--pdf-report`. Rebuild a report from an existing tag with `src/report.py --tag <tag> --asn <ASN> --cidrs <prefixes>`. The report reads existing `dns_enrichment`, `subdomain_ip_map`, `findings`, `vuln_matches` and, when present, `nuclei_findings`/`nuclei_coverage`, `nmap_vuln`, `nvd_matches`, `cve_inventory`, `takeover`/`takeover_coverage` and `web_fingerprints` outputs for the tag. `src/report.py` validates scope and delegates rendering to `src/assessment.py` (`build_assessment_pdf`), which runs a two-pass layout so the table of contents carries resolved page numbers and the footer reads "Page X of Y".
- **Takeover lead or missing takeover data:** screening is DNS-only and runs on hostnames observed during discovery and approved by the passive subdomain step; it never sends HTTP to a CNAME target. A lead means the chain ends at a name with no A/AAAA record, not that the resource is claimable - confirm with the provider before acting. A lead without a recognised provider suffix is Medium on purpose. Use `--skip-takeover` to opt out.
- **Drift says "not compared" or "baseline snapshot":** CVE change comparison needs `nvd_matches_<tag>.csv` in both tags, and page-change comparison needs `web_fingerprints_<tag>.csv` in both. The first scan for an ASN has no previous tag, and older tags may predate a stream; those differences are reported as coverage changes, never as new exposure. Use `--previous-tag TAG` to override the automatic choice.
- **Webhook not delivered:** delivery failure is non-fatal and printed as a warning; verify the URL, network path and optional `NOTIFY_WEBHOOK_TOKEN`. The payload carries summary counts and names of new high-priority items only - no credentials, page bodies or inventory rows. Use `--notify-webhook` or set `NOTIFY_WEBHOOK_URL`.
- **Recheck (`src/recheck.py`) finds nothing or reports unmappable endpoints:** a match requires the recorded `Product`/`Version` to map to an NVD CPE and fall inside the CVE's published range. Endpoints without a usable version or CPE mapping are counted as unmappable (not clean), and rows whose range cannot be determined are kept with `Version_Range_Check=unknown` for manual validation. The cache is `state/nvd_cpe_cache.json`; without `NVD_API_KEY`, checking several CVEs waits about 6 seconds between NVD requests.
- **Nuclei active scan skipped or failed:** `--nuclei` needs the `nuclei` binary (tested with v3.11.1, on `PATH` or in `~/.local/bin`) and a templates checkout (tested with v10.5.4). Install templates with `git clone --depth 1 --branch v10.5.4 https://github.com/projectdiscovery/nuclei-templates.git ~/nuclei-templates`, or set `NUCLEI_TEMPLATES_DIR`/`--nuclei-templates`. If Nuclei or templates are missing, the main scan continues with a printed warning and no `nuclei_findings` file. The default `--nuclei-tags kev` is intentionally narrow; widening it (for example `--nuclei-tags all`) runs far more templates and should only be used within explicit authorization and rate limits. A completed run with no matches still writes a header-only `nuclei_findings_<tag>.csv` and the PDF reports 0 active matches.
- **IP names look incomplete:** the PDF table combines reverse DNS (PTR) from `dns_enrichment_<tag>.csv` and in-scope forward names from `subdomain_ip_map_<tag>.csv`; out-of-scope DNS answers are excluded by design. Run with `--ptr-all` for monthly scans and `--dns-servers` to override the Iranian public resolvers.
- **A KEV match disappeared from the report:** it was probably gated as `Not applicable` (detected version outside the affected range, or a required component such as SQL Server Reporting Services was not detected). Such rows are excluded from report counts and the merged inventory, and listed with reasons in Appendix B of the PDF. Check `Applicability_Reason` in `vulnerabilities_<tag>.csv`. Update the rules in `src/cve_rules.py` if the environment differs, then re-run the post-processing/report.
- **Scope guarantee:** Naabu targets only the confirmed ASN prefixes, Nmap scans only Naabu-discovered addresses filtered by those prefixes, and findings, anonymous-access probes, vulnerability matching and Nuclei targets each re-check that the IP is inside the confirmed prefixes. Nuclei results are also dropped unless their IP is in scope. Subdomains that resolve outside the ASN (shown in `subdomain_ip_map_<tag>.csv` / `external_origin_review_<tag>.csv`) are passive DNS intelligence only and are never scanned, probed, or vulnerability-matched.
- **Rate setting:** Use `--rate` or `NAABU_RATE`; `--rate` wins when both are set.
- **Privacy:** Keep `.env`, `reports/`, and intermediate files under `state/` private. Use synthetic fixtures for demos.

Run the offline tests from the project root:

    .venv/bin/python -m unittest discover -s tests -v
