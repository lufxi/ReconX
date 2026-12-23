import io
import json
from datetime import timedelta

from flask import (
    Blueprint, Response, abort, current_app, flash, jsonify, redirect,
    render_template, request, send_file, url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import func

from extensions import db
from models import Scan, utcnow
from recon import scanner
from recon.report_pdf import build_pdf
from recon.validators import TargetError, normalize_domain

bp = Blueprint("main", __name__)

STALE_AFTER = timedelta(minutes=10)


def _get_scan_or_404(scan_id: int) -> Scan:
    scan = db.session.get(Scan, scan_id)
    if scan is None or scan.user_id != current_user.id:
        abort(404)
    # A scan stuck "running" (e.g. server restarted) is marked as failed.
    if scan.is_active and utcnow() - scan.created_at > STALE_AFTER:
        scan.status = "failed"
        scan.error = "The scan timed out or the server restarted."
        scan.finished_at = utcnow()
        db.session.commit()
    return scan


@bp.route("/")
def index():
    return render_template("index.html")


@bp.route("/dashboard")
@login_required
def dashboard():
    mine = Scan.query.filter_by(user_id=current_user.id)
    total = mine.count()
    completed = mine.filter_by(status="completed")
    avg_score = (
        db.session.query(func.avg(Scan.score))
        .filter(Scan.user_id == current_user.id, Scan.status == "completed")
        .scalar()
    )

    today = utcnow().date()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]
    since = utcnow() - timedelta(days=7)
    per_day = {d: 0 for d in days}
    for (created,) in db.session.query(Scan.created_at).filter(
        Scan.user_id == current_user.id, Scan.created_at >= since
    ):
        if created.date() in per_day:
            per_day[created.date()] += 1

    grades = {g: 0 for g in "ABCDF"}
    for (g,) in db.session.query(Scan.grade).filter(
        Scan.user_id == current_user.id, Scan.status == "completed"
    ):
        if g in grades:
            grades[g] += 1

    chart = {
        "perDay": {"labels": [d.strftime("%d %b") for d in days], "values": list(per_day.values())},
        "grades": {"labels": list(grades.keys()), "values": list(grades.values())},
    }
    return render_template(
        "dashboard.html",
        total=total,
        completed=completed.count(),
        avg_score=round(avg_score) if avg_score is not None else None,
        recent=mine.order_by(Scan.created_at.desc()).limit(8).all(),
        chart=chart,
    )


@bp.route("/scan", methods=["GET", "POST"])
@login_required
def new_scan():
    if request.method == "POST":
        raw = request.form.get("domain", "")
        try:
            domain = normalize_domain(raw)
        except TargetError as exc:
            flash(str(exc), "danger")
            return render_template("new_scan.html", domain=raw), 400

        if not request.form.get("authorized"):
            flash("You must confirm that you own this domain or have permission to assess it.", "danger")
            return render_template("new_scan.html", domain=domain), 400

        hour_ago = utcnow() - timedelta(hours=1)
        recent = Scan.query.filter(
            Scan.user_id == current_user.id, Scan.created_at >= hour_ago
        ).count()
        if recent >= current_app.config["SCANS_PER_HOUR"]:
            flash("Scan limit reached for this hour. Please try again later.", "warning")
            return render_template("new_scan.html", domain=domain), 429

        active = Scan.query.filter(
            Scan.user_id == current_user.id, Scan.status.in_(["queued", "running"])
        ).count()
        if active >= current_app.config["MAX_ACTIVE_SCANS_PER_USER"]:
            flash("You already have scans running. Wait for them to finish first.", "warning")
            return render_template("new_scan.html", domain=domain), 429

        scan = Scan(
            user_id=current_user.id,
            domain=domain,
            status="queued",
            active_ports=bool(request.form.get("active_ports")),
        )
        db.session.add(scan)
        db.session.commit()
        scanner.start_scan(current_app._get_current_object(), scan.id)
        return redirect(url_for("main.scan_detail", scan_id=scan.id))

    return render_template("new_scan.html")


@bp.route("/scan/<int:scan_id>")
@login_required
def scan_detail(scan_id):
    scan = _get_scan_or_404(scan_id)
    chart = {}
    if scan.status == "completed" and scan.results:
        dns_counts = (scan.results.get("dns") or {}).get("record_counts") or {}
        sev = scan.severity_counts()
        chart = {
            "dns": {"labels": list(dns_counts.keys()), "values": list(dns_counts.values())},
            "severity": {"labels": [k.title() for k in sev], "values": list(sev.values())},
        }
    return render_template("scan_result.html", scan=scan, r=scan.results or {}, chart=chart)


@bp.route("/scan/<int:scan_id>/status")
@login_required
def scan_status(scan_id):
    scan = _get_scan_or_404(scan_id)
    return jsonify(
        status=scan.status, progress=scan.progress, stage=scan.stage, error=scan.error
    )


@bp.route("/scan/<int:scan_id>/pdf")
@login_required
def scan_pdf(scan_id):
    scan = _get_scan_or_404(scan_id)
    if scan.status != "completed":
        abort(409)
    pdf = build_pdf(scan)
    return send_file(
        io.BytesIO(pdf),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"reconx-{scan.domain}-{scan.created_at:%Y%m%d}.pdf",
    )


@bp.route("/scan/<int:scan_id>/json")
@login_required
def scan_json(scan_id):
    scan = _get_scan_or_404(scan_id)
    if scan.status != "completed":
        abort(409)
    payload = {
        "tool": "ReconX",
        "domain": scan.domain,
        "created_at": scan.created_at.isoformat() + "Z",
        "score": scan.score,
        "grade": scan.grade,
        "results": scan.results,
    }
    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="reconx-{scan.domain}.json"'},
    )


@bp.route("/scan/<int:scan_id>/delete", methods=["POST"])
@login_required
def scan_delete(scan_id):
    scan = _get_scan_or_404(scan_id)
    db.session.delete(scan)
    db.session.commit()
    flash("Scan deleted.", "info")
    return redirect(url_for("main.history"))


@bp.route("/history")
@login_required
def history():
    q = request.args.get("q", "").strip().lower()
    query = Scan.query.filter_by(user_id=current_user.id)
    if q:
        query = query.filter(Scan.domain.contains(q, autoescape=True))
    scans = query.order_by(Scan.created_at.desc()).limit(200).all()
    return render_template("history.html", scans=scans, q=q)
