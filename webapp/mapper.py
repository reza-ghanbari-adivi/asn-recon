"""Attack surface mapper: scope profiles, background jobs, results and exports."""

from __future__ import annotations

import json
import queue
import threading
from datetime import datetime, timezone
from pathlib import Path

from flask import (Blueprint, Response, abort, current_app, flash, g, jsonify,
                   redirect, render_template, request, url_for)

from . import db
from . import intel
from . import recon
from . import vulnscan
from .auth import admin_required, client_ip, login_required

bp = Blueprint("mapper", __name__, url_prefix="/mapper")

EXPORT_KINDS = ("hostnames", "ips", "services", "urls", "findings")


def _lines(value) -> list[str]:
    return recon.split_terms(value)


class JobRunner:
    """Single background worker that executes mapping jobs in submission order."""

    def __init__(self, config):
        self.db_path = str(config["DATABASE"])
        self.result_dir = Path(config["MAPPER_DIR"])
        self.sync = bool(config.get("MAPPER_SYNC"))
        self.dns_factory = config.get("MAPPER_DNS_FACTORY")
        self.subfinder = config.get("MAPPER_SUBFINDER")
        self.active_scanner = config.get("MAPPER_ACTIVE_SCANNER")
        self.transparency = config.get("MAPPER_CRT_SH") or intel.crt_sh_lookup
        self.vuln_runner = config.get("MAPPER_VULN_RUNNER")
        self.vuln_options = vulnscan.options_from_config(config)
        self.max_services = int(config.get("MAPPER_MAX_SERVICES", 3000))
        self._queue: queue.Queue = queue.Queue()
        self._thread = None
        self._lock = threading.Lock()
        self.params_base = {
            "dns_servers": list(config.get("DNS_SERVERS") or recon.IRANIAN_DNS_SERVERS),
            "max_ips": int(config.get("MAPPER_MAX_IPS", 4096)),
            "max_active_ips": int(config.get("MAPPER_MAX_ACTIVE_IPS", 1024)),
            "max_hostnames": int(config.get("MAPPER_MAX_HOSTNAMES", 1000)),
        }

    def _active_scan(self, targets, ports, rate, progress=None):
        if self.active_scanner is not None:
            return self.active_scanner(targets, ports, rate, progress)
        return recon.scan_services_active(
            targets, ports=ports, rate=rate, progress=progress,
            max_services=self.max_services,
        )

    def _run_vuln_engine(self, engine, services, networks, progress=None):
        if self.vuln_runner is not None:
            return self.vuln_runner(engine, services, networks, progress)
        return vulnscan.run_engine(
            engine, services, networks, progress=progress, options=self.vuln_options,
        )

    def submit(self, job_id: int) -> None:
        job_id = int(job_id)
        if self.sync:
            self._process(job_id)
            return
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._loop, name="mapper-worker", daemon=True,
                )
                self._thread.start()
        self._queue.put(job_id)

    def _loop(self) -> None:
        while True:
            job_id = self._queue.get()
            try:
                self._process(job_id)
            except Exception as exc:  # pragma: no cover - worker safety net
                try:
                    db.update_job_at(
                        self.db_path, job_id, status="failed", stage="Failed",
                        progress=100, error=str(exc)[:1000] or exc.__class__.__name__,
                        finished_at=db.now_iso(),
                    )
                except Exception:
                    pass
            finally:
                self._queue.task_done()

    def _process(self, job_id: int) -> None:
        db.update_job_at(
            self.db_path, job_id, status="running", stage="Starting",
            progress=1, error="", started_at=db.now_iso(),
        )
        job = db.get_job_at(self.db_path, job_id)
        if job is None:
            return
        last = {"pct": -1, "stage": ""}

        def on_progress(pct, stage=None) -> None:
            pct = max(0, min(100, int(pct)))
            stage_text = str(stage)[:80] if stage else last["stage"]
            if pct != last["pct"] or stage_text != last["stage"]:
                last["pct"] = pct
                last["stage"] = stage_text
                db.update_job_at(
                    self.db_path, job_id, progress=pct, stage=stage_text,
                    status="running",
                )

        try:
            params = {
                "domains": _lines(job["domains"]),
                "networks": _lines(job["cidrs"]),
                "seeds": _lines(job["seeds"]),
                "scope_domains": _lines(job["scope_domains"]),
                "scope_networks": _lines(job["scope_cidrs"]),
                "active_scan": bool(job["active_scan"]),
                "passive_subdomains": bool(job["passive_subdomains"]),
                "vuln_scan": bool(job["vuln_scan"]) if "vuln_scan" in job.keys() else False,
                "vuln_engines": vulnscan.parse_engines(job["vuln_engines"]) if "vuln_engines" in job.keys() else [],
                "ports": job["ports"],
                "rate": job["rate"],
                **self.params_base,
            }
            result = recon.run_mapping_job(
                params,
                dns_factory=self.dns_factory,
                subfinder=self.subfinder,
                active_scanner=self._active_scan,
                transparency=self.transparency,
                vuln_runner=self._run_vuln_engine,
                progress=on_progress,
            )
            self.result_dir.mkdir(parents=True, exist_ok=True)
            result_path = self.result_dir / f"job_{job_id}.json"
            tmp_path = result_path.with_suffix(".json.tmp")
            tmp_path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
            tmp_path.replace(result_path)
            summary = {
                "counts": result.get("counts") or {},
                "risk": result.get("risk") or {},
                "active": result.get("active") or {},
                "vuln_scan": {
                    "requested": bool((result.get("vuln_scan") or {}).get("requested")),
                    "ran": bool((result.get("vuln_scan") or {}).get("ran")),
                    "engines_requested": (result.get("vuln_scan") or {}).get("engines_requested") or [],
                    "results": (result.get("vuln_scan") or {}).get("results") or {},
                },
                "generated_at": result.get("generated_at"),
            }
            db.update_job_at(
                self.db_path, job_id, status="done", stage="Done", progress=100,
                finished_at=db.now_iso(), result_file=str(result_path),
                summary_json=json.dumps(summary), error="",
            )
        except Exception as exc:
            db.update_job_at(
                self.db_path, job_id, status="failed", stage="Failed", progress=100,
                error=str(exc)[:1000] or exc.__class__.__name__,
                finished_at=db.now_iso(),
            )


# -- helpers ----------------------------------------------------------------

def _scope_view(row) -> dict:
    scope = dict(row)
    domains, _ = recon.parse_domain_list(_lines(scope.get("root_domains")))
    networks, _ = recon.parse_cidr_list(_lines(scope.get("cidrs")))
    scope["domains"] = domains
    scope["networks"] = [str(network) for network in networks]
    scope["network_count"] = len(networks)
    return scope


def _job_view(row) -> dict:
    job = dict(row)
    try:
        job["summary"] = json.loads(job.get("summary_json") or "{}")
    except ValueError:
        job["summary"] = {}
    job["domains_list"] = _lines(job.get("domains"))
    job["cidrs_list"] = _lines(job.get("cidrs"))
    job["seeds_list"] = _lines(job.get("seeds"))
    job["targets_summary"] = ", ".join(
        job["domains_list"] + job["cidrs_list"] + job["seeds_list"]
    ) or "whole scope profile"
    job["active_scan"] = bool(job.get("active_scan"))
    job["passive_subdomains"] = bool(job.get("passive_subdomains"))
    job["vuln_scan"] = bool(job.get("vuln_scan"))
    job["vuln_engines_list"] = vulnscan.parse_engines(job.get("vuln_engines"))
    if job["vuln_scan"] and not job["vuln_engines_list"]:
        job["vuln_engines_list"] = list(recon.DEFAULT_VULN_ENGINES)
    return job


def _load_result(job) -> dict | None:
    if job["status"] != "done":
        return None
    path_text = str(job["result_file"] or "")
    if not path_text:
        return None
    try:
        payload = json.loads(Path(path_text).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _limits() -> dict:
    return {
        "max_ips": int(current_app.config.get("MAPPER_MAX_IPS", 4096)),
        "max_active_ips": int(current_app.config.get("MAPPER_MAX_ACTIVE_IPS", 1024)),
        "max_hostnames": int(current_app.config.get("MAPPER_MAX_HOSTNAMES", 1000)),
    }


def _scope_form() -> dict:
    return {
        "name": (request.form.get("name") or "").strip(),
        "root_domains": (request.form.get("root_domains") or "").strip(),
        "cidrs": (request.form.get("cidrs") or "").strip(),
        "notes": (request.form.get("notes") or "").strip(),
    }


def _validate_scope_form(form: dict, existing_id=None):
    errors: list[str] = []
    if not 1 <= len(form["name"]) <= 60:
        errors.append("Scope name must be between 1 and 60 characters.")
    else:
        duplicate = db.find_scope_by_name(form["name"])
        if duplicate is not None and duplicate["id"] != existing_id:
            errors.append(f"A scope profile named {form['name']!r} already exists.")
    domains, domain_errors = recon.parse_domain_list(form["root_domains"])
    errors.extend(domain_errors)
    networks, cidr_errors = recon.parse_cidr_list(form["cidrs"])
    errors.extend(cidr_errors)
    if len(form["notes"]) > 500:
        errors.append("Notes must be at most 500 characters.")
    if not domains and not networks:
        errors.append("Add at least one authorized root domain or IP range to the scope profile.")
    return domains, networks, errors


def _job_meta(row) -> dict:
    return {
        "id": row["id"],
        "scope_id": row["scope_id"],
        "scope_name": row["scope_name"],
        "created_at": row["created_at"],
        "finished_at": row["finished_at"],
        "targets_summary": _job_view(row)["targets_summary"],
        "retest_of": row["retest_of"] if "retest_of" in row.keys() else None,
    }


def _same_targets(left, right) -> bool:
    return all(
        sorted(_lines(left[field])) == sorted(_lines(right[field]))
        for field in ("domains", "cidrs", "seeds")
    )


def _select_previous_job(job, explicit_id=None):
    """Pick the comparison baseline for a completed mapping job.

    Returns ``(row, error)``. With no explicit id the retest source is used
    first, then the nearest earlier completed job in the same scope profile
    (preferring jobs with identical targets).
    """
    if explicit_id not in (None, ""):
        try:
            previous_id = int(explicit_id)
        except (TypeError, ValueError):
            return None, "The comparison job id is not valid."
        previous = db.get_job(previous_id)
        if previous is None:
            return None, f"Comparison job #{previous_id} was not found."
        if previous["id"] == job["id"]:
            return None, "A mapping job cannot be compared with itself."
        if previous["status"] != "done":
            return None, f"Job #{previous_id} is not a completed mapping job."
        return previous, None

    retest_of = job["retest_of"] if "retest_of" in job.keys() else None
    if retest_of:
        previous = db.get_job(int(retest_of))
        if previous is not None and previous["status"] == "done":
            return previous, None
    if job["scope_id"] is None:
        return None, None
    candidates = db.list_done_jobs_for_scope(
        job["scope_id"], before_id=job["id"], exclude_id=job["id"], limit=50,
    )
    for previous in candidates:
        if _same_targets(previous, job):
            return previous, None
    return (candidates[0], None) if candidates else (None, None)


def _compare_jobs(job, explicit_id=None):
    """Load the baseline/current result pair and compute the diff document."""
    result = _load_result(job)
    if result is None:
        return None, None, "The stored result for this mapping job could not be loaded."
    previous, error = _select_previous_job(job, explicit_id)
    if error:
        return previous, None, error
    previous_result = _load_result(previous) if previous is not None else None
    if previous is not None and previous_result is None:
        return previous, None, "The stored result for the comparison job could not be loaded."
    if previous is None:
        return None, None, None
    diff = recon.compare_results(
        previous_result, result,
        previous_meta=_job_meta(previous), current_meta=_job_meta(job),
    )
    return previous, diff, None


# -- mapper workspace -------------------------------------------------------

@bp.route("/")
@login_required
def index():
    scopes = [_scope_view(row) for row in db.list_scopes()]
    jobs = [_job_view(row) for row in db.list_jobs(limit=30)]
    trend_points = []
    for job in reversed(jobs):
        counts = (job.get("summary") or {}).get("counts") or {}
        if job["status"] != "done" or not counts:
            continue
        trend_points.append({
            "id": job["id"],
            "scope": job["scope_name"],
            "targets": job["targets_summary"],
            "hostnames": int(counts.get("hostnames", 0)),
            "ips": int(counts.get("ips", 0)),
            "services": int(counts.get("services", 0)),
            "findings": int(counts.get("findings", 0)),
            "critical_findings": int(counts.get("critical_findings", 0)),
            "high_findings": int(counts.get("high_findings", 0)),
        })
    trend_points = trend_points[-10:]
    config = current_app.config
    return render_template(
        "mapper.html",
        scopes=scopes,
        jobs=jobs,
        trend_points=trend_points,
        dns_rows=recon.dns_server_rows(config.get("DNS_SERVERS") or recon.IRANIAN_DNS_SERVERS),
        limits=_limits(),
    )


def _create_job_from_inputs(scope, *, domains, cidrs, seeds, active_scan,
                            authorized, passive, vuln_scan, engines,
                            ports_text, rate_text, created_by, created_by_id,
                            audit_action="mapper.job_started", retest_of=None):
    """Validate job inputs against the scope and start a background job.

    Returns ``(job_id, errors)``.  The caller handles flashing/redirecting.
    """
    errors: list[str] = []
    vuln_scan = bool(vuln_scan)
    active_scan = bool(active_scan) or vuln_scan
    engines = vulnscan.parse_engines(engines) if vuln_scan else []
    if vuln_scan and not engines:
        errors.append(
            "Choose at least one vulnerability scanner (Nuclei or Nmap NSE), "
            "or turn vulnerability scanning off."
        )
    if active_scan and not authorized:
        errors.append(
            "Confirm you are authorized to actively scan the selected in-scope IPs, "
            "or leave active scanning off."
        )
    try:
        _, ports_label = recon.parse_ports(ports_text)
    except recon.MappingError as exc:
        errors.append(str(exc))
        ports_label = "top100"
    try:
        rate = recon.validate_rate(rate_text)
    except recon.MappingError as exc:
        errors.append(str(exc))
        rate = 300

    scope_roots, _ = recon.parse_domain_list(_lines(scope["root_domains"]))
    scope_nets, _ = recon.parse_cidr_list(_lines(scope["cidrs"]))
    resolved, target_errors = recon.resolve_targets(
        scope_roots, scope_nets, domains, cidrs, seeds,
    )
    errors.extend(target_errors)

    limits = _limits()
    if resolved and resolved["networks"]:
        total = recon.count_addresses(resolved["networks"])
        if total > limits["max_ips"]:
            errors.append(
                f"Target IP ranges expand to {total} addresses, above the limit of "
                f"{limits['max_ips']}. Narrow the ranges."
            )
        elif active_scan and total > limits["max_active_ips"]:
            errors.append(
                f"Active service discovery is limited to {limits['max_active_ips']} addresses "
                "per job; narrow the ranges or leave active scanning off."
            )
    if errors:
        return None, errors

    job_id = db.create_job(
        scope_id=scope["id"], scope_name=scope["name"],
        scope_domains="\n".join(scope_roots),
        scope_cidrs="\n".join(str(network) for network in scope_nets),
        domains="\n".join(resolved["domains"]),
        cidrs="\n".join(str(network) for network in resolved["networks"]),
        seeds="\n".join(resolved["seeds"]),
        active_scan=active_scan, passive_subdomains=bool(passive),
        vuln_scan=vuln_scan, vuln_engines=",".join(engines),
        ports=ports_label, rate=rate,
        created_by=created_by, created_by_id=created_by_id,
        retest_of=retest_of,
    )
    target_text = ", ".join(
        resolved["domains"] + [str(n) for n in resolved["networks"]] + resolved["seeds"]
    )
    detail = (
        f"job={job_id} scope={scope['name']} active={'yes' if active_scan else 'no'} "
        f"vuln_scan={'yes:' + ','.join(engines) if vuln_scan else 'no'} targets={target_text}"
    )
    if retest_of:
        detail += f" retest_of={retest_of}"
    db.record_audit(audit_action, detail, user=g.user, ip=client_ip())
    current_app.extensions["mapper_runner"].submit(job_id)
    return job_id, []


@bp.route("/jobs", methods=["POST"])
@login_required
def job_create():
    form = {
        "scope_id": (request.form.get("scope_id") or "").strip(),
        "domains": (request.form.get("domains") or "").strip(),
        "cidrs": (request.form.get("cidrs") or "").strip(),
        "seeds": (request.form.get("seeds") or "").strip(),
        "ports": (request.form.get("ports") or "top100").strip().lower(),
        "rate": (request.form.get("rate") or "300").strip(),
    }
    active_scan = request.form.get("active_scan") == "1"
    authorized = request.form.get("authorized") == "1"
    passive = request.form.get("passive_subdomains") == "1"
    vuln_scan = request.form.get("vuln_scan") == "1"
    engines = [
        engine for engine, field in (("nuclei", "vuln_nuclei"), ("nmap", "vuln_nmap"))
        if request.form.get(field) == "1"
    ]

    try:
        scope_id = int(form["scope_id"])
    except (TypeError, ValueError):
        scope_id = 0
    scope = db.get_scope(scope_id) if scope_id else None
    if scope is None:
        flash("Choose an authorized scope profile first.", "error")
        return redirect(url_for("mapper.index"))

    job_id, errors = _create_job_from_inputs(
        scope,
        domains=form["domains"], cidrs=form["cidrs"], seeds=form["seeds"],
        active_scan=active_scan, authorized=authorized, passive=passive,
        vuln_scan=vuln_scan, engines=engines,
        ports_text=form["ports"], rate_text=form["rate"],
        created_by=g.user["username"], created_by_id=g.user["id"],
    )
    if errors:
        for message in errors:
            flash(message, "error")
        return redirect(url_for("mapper.index"))
    return redirect(url_for("mapper.job_detail", job_id=job_id))


@bp.route("/job/<int:job_id>")
@login_required
def job_detail(job_id: int):
    row = db.get_job(job_id)
    if row is None:
        abort(404, description="Mapping job not found.")
    job = _job_view(row)
    result = _load_result(row)
    if row["status"] == "done" and result is None:
        flash("The stored result for this mapping job could not be loaded.", "error")
    can_delete = bool(
        g.user["role"] == "admin"
        or (row["created_by_id"] is not None and g.user["id"] == row["created_by_id"])
    )
    previous = None
    if row["status"] == "done" and result is not None:
        previous, _ = _select_previous_job(row)
    retest_source = None
    retest_of = row["retest_of"] if "retest_of" in row.keys() else None
    if retest_of:
        retest_source = db.get_job(int(retest_of))
    return render_template(
        "mapper_job.html", job=job, result=result,
        can_delete=can_delete, export_kinds=EXPORT_KINDS, limits=_limits(),
        previous=previous, retest_source=retest_source,
        can_retest=row["status"] not in ("queued", "running"),
    )


@bp.route("/job/<int:job_id>/status.json")
@login_required
def job_status(job_id: int):
    row = db.get_job(job_id)
    if row is None:
        return jsonify({"error": "Mapping job not found."}), 404
    try:
        summary = json.loads(row["summary_json"] or "{}")
    except ValueError:
        summary = {}
    return jsonify({
        "id": row["id"], "status": row["status"], "stage": row["stage"],
        "progress": row["progress"], "error": row["error"], "summary": summary,
    })


@bp.route("/job/<int:job_id>/data.json")
@login_required
def job_data(job_id: int):
    row = db.get_job(job_id)
    if row is None:
        return jsonify({"error": "Mapping job not found."}), 404
    if row["status"] != "done":
        return jsonify({
            "error": "Mapping results are not ready.", "status": row["status"],
        }), 409
    result = _load_result(row)
    if result is None:
        return jsonify({"error": "Mapping result file is missing."}), 404
    return jsonify(result)


@bp.route("/job/<int:job_id>/compare")
@login_required
def job_compare(job_id: int):
    row = db.get_job(job_id)
    if row is None:
        abort(404, description="Mapping job not found.")
    if row["status"] != "done":
        flash("Comparison is available once this mapping job has completed.", "error")
        return redirect(url_for("mapper.job_detail", job_id=job_id))
    previous, diff, error = _compare_jobs(row, request.args.get("against"))
    if error:
        flash(error, "error")
        if request.args.get("against"):
            return redirect(url_for("mapper.job_compare", job_id=job_id))
        return redirect(url_for("mapper.job_detail", job_id=job_id))
    current_job = _job_view(row)
    baseline_jobs = []
    for candidate in db.list_jobs(limit=200):
        if candidate["id"] == row["id"] or candidate["status"] != "done":
            continue
        baseline_jobs.append(_job_meta(candidate))
    return render_template(
        "mapper_compare.html",
        job=current_job,
        previous=_job_view(previous) if previous is not None else None,
        previous_meta=_job_meta(previous) if previous is not None else None,
        current_meta=_job_meta(row),
        diff=diff,
        baseline_jobs=baseline_jobs,
    )


@bp.route("/job/<int:job_id>/diff.json")
@login_required
def job_diff(job_id: int):
    row = db.get_job(job_id)
    if row is None:
        return jsonify({"error": "Mapping job not found."}), 404
    if row["status"] != "done":
        return jsonify({"error": "Mapping results are not ready.", "status": row["status"]}), 409
    previous, diff, error = _compare_jobs(row, request.args.get("against"))
    if error:
        return jsonify({"error": error}), 404 if "not found" in error.lower() else 400
    if diff is None:
        return jsonify({"error": "No previous completed mapping job in this scope profile."}), 404
    return jsonify(diff)


@bp.route("/job/<int:job_id>/compare.csv")
@login_required
def job_compare_export(job_id: int):
    row = db.get_job(job_id)
    if row is None:
        abort(404, description="Mapping job not found.")
    if row["status"] != "done":
        abort(409, description="Mapping results are not ready yet.")
    previous, diff, error = _compare_jobs(row, request.args.get("against"))
    if error:
        abort(400, description=error)
    if diff is None:
        abort(404, description="No previous completed mapping job in this scope profile.")
    filename, text = recon.export_diff_csv(diff)
    filename = f"mapper_compare_{previous['id']}_{row['id']}.csv"
    response = Response(text, mimetype="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/job/<int:job_id>/retest", methods=["POST"])
@login_required
def job_retest(job_id: int):
    row = db.get_job(job_id)
    if row is None:
        abort(404, description="Mapping job not found.")
    if row["status"] in ("queued", "running"):
        abort(409, description="This mapping job is still running. Retest it once it finishes or fails.")
    source = _job_view(row)
    scope = db.get_scope(row["scope_id"]) if row["scope_id"] is not None else None
    if scope is None:
        flash(
            "Cannot retest this job: its scope profile no longer exists. "
            "An administrator must recreate the scope profile before it can be retested.",
            "error",
        )
        return redirect(url_for("mapper.job_detail", job_id=job_id))

    errors: list[str] = []
    active_scan = bool(row["active_scan"]) or bool(row["vuln_scan"])
    vuln_scan = bool(row["vuln_scan"])
    engines = vulnscan.parse_engines(row["vuln_engines"]) if vuln_scan else []
    if vuln_scan and not engines:
        engines = list(recon.DEFAULT_VULN_ENGINES)
    authorized = request.form.get("authorized") == "1"
    if active_scan and not authorized:
        errors.append(
            "Confirm you are authorized to actively scan the selected in-scope IPs "
            "before retesting this active service discovery job."
        )
    try:
        _, ports_label = recon.parse_ports(row["ports"])
    except recon.MappingError as exc:
        errors.append(str(exc))
        ports_label = "top100"
    try:
        rate = recon.validate_rate(str(row["rate"]))
    except recon.MappingError as exc:
        errors.append(str(exc))
        rate = 300

    scope_roots, _ = recon.parse_domain_list(_lines(scope["root_domains"]))
    scope_nets, _ = recon.parse_cidr_list(_lines(scope["cidrs"]))
    resolved, target_errors = recon.resolve_targets(
        scope_roots, scope_nets,
        source["domains"], source["cidrs"], source["seeds"],
    )
    errors.extend(target_errors)
    limits = _limits()
    if resolved and resolved["networks"]:
        total = recon.count_addresses(resolved["networks"])
        if total > limits["max_ips"]:
            errors.append(
                f"Target IP ranges expand to {total} addresses, above the limit of "
                f"{limits['max_ips']}. Narrow the scope profile before retesting."
            )
        elif active_scan and total > limits["max_active_ips"]:
            errors.append(
                f"Active service discovery is limited to {limits['max_active_ips']} addresses "
                "per job; narrow the scope profile or retest with a DNS-only baseline."
            )
    if errors:
        for message in errors:
            flash(message, "error")
        return redirect(url_for("mapper.job_detail", job_id=job_id))

    new_job_id, job_errors = _create_job_from_inputs(
        scope,
        domains="\n".join(_lines(row["domains"])),
        cidrs="\n".join(_lines(row["cidrs"])),
        seeds="\n".join(_lines(row["seeds"])),
        active_scan=active_scan, authorized=authorized,
        passive=bool(row["passive_subdomains"]),
        vuln_scan=vuln_scan, engines=engines,
        ports_text=row["ports"], rate_text=str(row["rate"]),
        created_by=g.user["username"], created_by_id=g.user["id"],
        audit_action="mapper.job_retested", retest_of=job_id,
    )
    if job_errors:
        for message in job_errors:
            flash(message, "error")
        return redirect(url_for("mapper.job_detail", job_id=job_id))
    flash(f"Retest job #{new_job_id} queued for mapping job #{job_id}.", "success")
    return redirect(url_for("mapper.job_detail", job_id=new_job_id))


@bp.route("/job/<int:job_id>/export/<kind>.csv")
@login_required
def job_export(job_id: int, kind: str):
    kind = str(kind or "").lower()
    if kind not in EXPORT_KINDS:
        abort(404, description="Unknown export type.")
    row = db.get_job(job_id)
    if row is None:
        abort(404, description="Mapping job not found.")
    result = _load_result(row)
    if result is None:
        abort(409, description="Mapping results are not ready yet.")
    try:
        _, text = recon.export_csv(result, kind)
    except ValueError as exc:
        abort(404, description=str(exc))
    filename = f"mapper_job_{job_id}_{kind}.csv"
    response = Response(text, mimetype="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/job/<int:job_id>/delete", methods=["POST"])
@login_required
def job_delete(job_id: int):
    row = db.get_job(job_id)
    if row is None:
        abort(404, description="Mapping job not found.")
    if not (
        g.user["role"] == "admin"
        or (row["created_by_id"] is not None and g.user["id"] == row["created_by_id"])
    ):
        abort(403, description="Only the job owner or an administrator can delete this mapping job.")
    if row["status"] in ("queued", "running"):
        abort(409, description="This mapping job is still running. Delete it after it finishes or fails.")
    if row["result_file"]:
        path = Path(row["result_file"])
        try:
            base = Path(current_app.config["MAPPER_DIR"]).resolve()
            if path.is_file() and path.resolve().parent == base:
                path.unlink()
        except OSError:
            pass
    db.delete_job(job_id)
    db.record_audit(
        "mapper.job_deleted", f"job={job_id} scope={row['scope_name']}",
        user=g.user, ip=client_ip(),
    )
    flash(f"Deleted mapping job #{job_id}.", "success")
    return redirect(url_for("mapper.index"))


# -- root-domain discovery -> ASN/prefix -> full assessment ------------------

def _discovery_kwargs() -> dict:
    config = current_app.config
    return {
        "dns_servers": config.get("DNS_SERVERS"),
        "dns_factory": config.get("MAPPER_DNS_FACTORY"),
        "subfinder": config.get("MAPPER_SUBFINDER"),
        "transparency": config.get("MAPPER_CRT_SH"),
        "asn_lookup": config.get("MAPPER_ASN_LOOKUP"),
    }


def _discovery_cache_ttl() -> int:
    try:
        return max(0, int(current_app.config.get("MAPPER_DISCOVERY_CACHE_TTL", 21600)))
    except (TypeError, ValueError):
        return 21600


def _discovery_cache_fresh(updated_at, ttl: int) -> bool:
    if ttl <= 0:
        return False
    try:
        stamp = datetime.fromisoformat(str(updated_at))
    except (TypeError, ValueError):
        return False
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - stamp).total_seconds()
    return 0 <= age <= ttl


@bp.route("/discover")
@login_required
def discover():
    raw_domain = (request.args.get("domain") or "").strip()
    scopes = [_scope_view(row) for row in db.list_scopes()]
    discovery = None
    error = ""
    cached = False
    cache_updated_at = ""
    refresh = request.args.get("refresh") == "1"
    ttl = _discovery_cache_ttl()
    resolve_cap = max(
        1,
        min(
            int(_limits()["max_hostnames"]),
            int(current_app.config.get("MAPPER_PREVIEW_RESOLVE", intel.MAX_PREVIEW_RESOLVE)),
        ),
    )
    if raw_domain:
        try:
            root_name = recon.clean_hostname(raw_domain)
            if not root_name:
                raise recon.MappingError("Enter a valid root domain such as example.com.")
            if not refresh and ttl > 0:
                row = db.get_discovery(root_name)
                if row is not None and _discovery_cache_fresh(row["updated_at"], ttl):
                    try:
                        stored = json.loads(row["result_json"])
                    except (TypeError, ValueError):
                        stored = None
                    if isinstance(stored, dict):
                        discovery = intel.apply_scopes(stored, scopes)
                        cached = True
                        cache_updated_at = str(row["updated_at"])
            if discovery is None:
                kwargs = _discovery_kwargs()
                try:
                    subfinder_timeout = int(current_app.config.get(
                        "MAPPER_DISCOVERY_SUBFINDER_TIMEOUT", intel.SUBFINDER_PREVIEW_TIMEOUT
                    ))
                except (TypeError, ValueError):
                    subfinder_timeout = intel.SUBFINDER_PREVIEW_TIMEOUT
                discovery = intel.discover_domain(
                    raw_domain,
                    scopes=scopes,
                    max_resolve=resolve_cap,
                    subfinder_timeout=subfinder_timeout,
                    **kwargs,
                )
                try:
                    db.save_discovery(discovery["root"], discovery)
                    cache_updated_at = str(discovery.get("generated_at") or "")
                except Exception:
                    cache_updated_at = ""
        except recon.MappingError as exc:
            error = str(exc)
        except Exception as exc:  # pragma: no cover - upstream/network safety net
            error = f"Root discovery failed: {exc}"
    return render_template(
        "mapper_discover.html",
        domain=raw_domain,
        discovery=discovery,
        error=error,
        cached=cached,
        cache_updated_at=cache_updated_at,
        scopes=scopes,
        limits=_limits(),
        resolve_cap=resolve_cap,
        default_ports="top1000",
    )


@bp.route("/discover/authorize", methods=["POST"])
@admin_required
def discover_authorize():
    """Admin: turn discovered root + ASN prefixes into a scope profile.

    The ASN/prefix lookup is repeated server-side rather than trusting values
    posted by the browser.  When requested, a full root assessment job is
    started immediately after the scope has been saved.
    """
    root = recon.clean_hostname(request.form.get("root"))
    if not root:
        flash("Enter a valid root domain to authorize.", "error")
        return redirect(url_for("mapper.discover"))
    run_after = request.form.get("run") == "1"
    authorized = request.form.get("authorized") == "1"
    if run_after and not authorized:
        flash(
            "Confirm you are authorized to run active service discovery and vulnerability "
            "checks before starting the full assessment.",
            "error",
        )
        return redirect(url_for("mapper.discover", domain=root))

    try:
        info = intel.lookup_root_asns(
            root,
            dns_servers=current_app.config.get("DNS_SERVERS"),
            dns_factory=current_app.config.get("MAPPER_DNS_FACTORY"),
            asn_lookup=current_app.config.get("MAPPER_ASN_LOOKUP"),
        )
    except Exception as exc:
        flash(f"Could not resolve ASN information for {root}: {exc}", "error")
        return redirect(url_for("mapper.discover", domain=root))
    all_prefixes = []
    for asn in info.get("asns") or []:
        for prefix in asn.get("prefixes") or []:
            if prefix not in all_prefixes:
                all_prefixes.append(prefix)
    if not info.get("asns") or not all_prefixes:
        flash(
            f"No announced IPv4 ASN prefixes could be resolved for {root}; nothing was authorized.",
            "error",
        )
        return redirect(url_for("mapper.discover", domain=root))
    networks, network_errors = recon.parse_cidr_list("\n".join(all_prefixes))
    if network_errors or not networks:
        flash("The discovered ASN prefixes could not be parsed; nothing was authorized.", "error")
        return redirect(url_for("mapper.discover", domain=root))

    choice = (request.form.get("scope_choice") or "new").strip()
    asn_labels = ", ".join(asn["asn"] for asn in info["asns"] if asn.get("asn"))
    if choice == "new":
        name = (request.form.get("new_name") or "").strip()
        if not 1 <= len(name) <= 60:
            flash("Scope name must be between 1 and 60 characters.", "error")
            return redirect(url_for("mapper.discover", domain=root))
        if db.find_scope_by_name(name) is not None:
            flash(f"A scope profile named {name!r} already exists. Choose it in the list instead.", "error")
            return redirect(url_for("mapper.discover", domain=root))
        notes = f"Created from root discovery for {root} ({asn_labels})."
        scope_id = db.create_scope(
            name, root, "\n".join(str(network) for network in networks),
            notes[:500], g.user["username"],
        )
        db.record_audit(
            "mapper.scope_from_discovery",
            f"scope={name} root={root} asns={asn_labels} prefixes={','.join(str(n) for n in networks)}",
            user=g.user, ip=client_ip(),
        )
        flash(
            f"Created scope profile {name} with {root} and {len(networks)} ASN IPv4 prefix(es).",
            "success",
        )
    else:
        try:
            scope_id = int(choice)
        except (TypeError, ValueError):
            scope_id = 0
        existing = db.get_scope(scope_id) if scope_id else None
        if existing is None:
            abort(404, description="Scope profile not found.")
        existing_domains, _ = recon.parse_domain_list(existing["root_domains"])
        existing_networks, _ = recon.parse_cidr_list(existing["cidrs"])
        merged_domains = list(existing_domains)
        if root not in merged_domains:
            merged_domains.append(root)
        merged_networks, _ = recon.parse_cidr_list(
            "\n".join(str(network) for network in list(existing_networks) + list(networks))
        )
        db.update_scope(
            scope_id,
            root_domains="\n".join(merged_domains),
            cidrs="\n".join(str(network) for network in merged_networks),
        )
        db.record_audit(
            "mapper.scope_from_discovery",
            f"scope={existing['name']} action=update root={root} asns={asn_labels} "
            f"prefixes={','.join(str(n) for n in networks)}",
            user=g.user, ip=client_ip(),
        )
        flash(
            f"Added {root} and {len(networks)} ASN IPv4 prefix(es) to scope profile {existing['name']}.",
            "success",
        )

    scope = db.get_scope(scope_id)
    if not run_after:
        return redirect(url_for("mapper.scopes"))

    job_id, job_errors = _create_job_from_inputs(
        scope,
        domains=root, cidrs="", seeds="",
        active_scan=True, authorized=True, passive=True,
        vuln_scan=True, engines=list(recon.DEFAULT_VULN_ENGINES),
        ports_text="top1000", rate_text="300",
        created_by=g.user["username"], created_by_id=g.user["id"],
        audit_action="mapper.root_assessment_started",
    )
    if job_errors:
        for message in job_errors:
            flash(message, "error")
        flash(
            f"Scope profile {scope['name']} was saved, but the assessment job could not be started.",
            "error",
        )
        return redirect(url_for("mapper.discover", domain=root))
    flash(
        f"Started full assessment job #{job_id} for {root} against scope profile {scope['name']}.",
        "success",
    )
    return redirect(url_for("mapper.job_detail", job_id=job_id))


# -- authorized scope profiles (admin) -------------------------------------

@bp.route("/scopes")
@admin_required
def scopes():
    rows = [_scope_view(row) for row in db.list_scopes()]
    return render_template(
        "mapper_scopes.html", scopes=rows,
        default_cidrs=current_app.config.get("CIDRS", "") or "",
        limits=_limits(),
    )


@bp.route("/scopes", methods=["POST"])
@admin_required
def scope_create():
    form = _scope_form()
    domains, networks, errors = _validate_scope_form(form)
    if errors:
        for message in errors:
            flash(message, "error")
        return redirect(url_for("mapper.scopes"))
    db.create_scope(
        form["name"], "\n".join(domains),
        "\n".join(str(network) for network in networks),
        form["notes"], g.user["username"],
    )
    db.record_audit(
        "mapper.scope_created",
        f"name={form['name']} domains={','.join(domains)} "
        f"cidrs={','.join(str(n) for n in networks)}",
        user=g.user, ip=client_ip(),
    )
    flash(f"Created scope profile {form['name']}.", "success")
    return redirect(url_for("mapper.scopes"))


@bp.route("/scopes/<int:scope_id>", methods=["POST"])
@admin_required
def scope_update(scope_id: int):
    row = db.get_scope(scope_id)
    if row is None:
        abort(404, description="Scope profile not found.")
    form = _scope_form()
    domains, networks, errors = _validate_scope_form(form, existing_id=scope_id)
    if errors:
        for message in errors:
            flash(message, "error")
        return redirect(url_for("mapper.scopes"))
    db.update_scope(
        scope_id, name=form["name"], root_domains="\n".join(domains),
        cidrs="\n".join(str(network) for network in networks), notes=form["notes"],
    )
    db.record_audit(
        "mapper.scope_updated",
        f"name={form['name']} domains={','.join(domains)} "
        f"cidrs={','.join(str(n) for n in networks)}",
        user=g.user, ip=client_ip(),
    )
    flash(f"Saved scope profile {form['name']}.", "success")
    return redirect(url_for("mapper.scopes"))


@bp.route("/scopes/<int:scope_id>/delete", methods=["POST"])
@admin_required
def scope_delete(scope_id: int):
    row = db.get_scope(scope_id)
    if row is None:
        abort(404, description="Scope profile not found.")
    db.delete_scope(scope_id)
    db.record_audit(
        "mapper.scope_deleted", f"name={row['name']}", user=g.user, ip=client_ip(),
    )
    flash(f"Deleted scope profile {row['name']}.", "success")
    return redirect(url_for("mapper.scopes"))


__all__ = ["EXPORT_KINDS", "JobRunner", "bp"]
