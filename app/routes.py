from flask import Blueprint, current_app, jsonify, render_template, request
from .db import get_scan, get_stats, insert_scan, list_scans
from .detector import analyze_offer

bp = Blueprint("main", __name__)


@bp.get("/healthz")
def healthz():
    return jsonify({"status": "ok", "service": "offerguard"}), 200


@bp.get("/")
def index():
    db_path = current_app.config["DATABASE_PATH"]
    stats = get_stats(db_path)
    scans = list_scans(db_path, limit=25)
    return render_template("index.html", stats=stats, scans=scans)


@bp.post("/api/scan")
def api_scan():
    payload = request.get_json(silent=True) or request.form.to_dict() or {}
    offer_text = (payload.get("offer_text") or "").strip()
    sender_email = (payload.get("sender_email") or "").strip()
    title = (payload.get("title") or "").strip()

    if not offer_text:
        return jsonify({"error": "offer_text is required"}), 400

    result = analyze_offer(offer_text=offer_text, sender_email=sender_email, title=title)
    record = {
        **result,
        "offer_text": offer_text,
    }
    db_path = current_app.config["DATABASE_PATH"]
    scan_id = insert_scan(db_path, record)
    record["id"] = scan_id

    return jsonify(record), 201


@bp.get("/api/scans")
def api_scans():
    severity = (request.args.get("severity") or "").strip()
    query = (request.args.get("q") or "").strip()
    db_path = current_app.config["DATABASE_PATH"]
    scans = list_scans(db_path, severity=severity, query=query)
    stats = get_stats(db_path)
    return jsonify({"stats": stats, "scans": scans}), 200


@bp.get("/api/scans/<int:scan_id>")
def api_scan_detail(scan_id: int):
    db_path = current_app.config["DATABASE_PATH"]
    scan = get_scan(db_path, scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(scan), 200
