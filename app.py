import os
from datetime import datetime, timezone
from flask import Flask, render_template, request, redirect, url_for, flash, send_file
from dotenv import load_dotenv
from scanner import run_scan
from database import init_db, save_scan, list_scans, get_scan
from reports import create_pdf

load_dotenv()
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "change-this-development-secret")
init_db()

@app.route("/")
def index():
    latest = list_scans(limit=1)
    return render_template("index.html", latest=latest[0] if latest else None)

@app.route("/scan", methods=["GET", "POST"])
def scan():
    if request.method == "GET":
        return render_template("scan.html")
    mode = request.form.get("mode", "demo")
    region = request.form.get("region", os.getenv("AWS_DEFAULT_REGION", "us-east-1"))
    try:
        findings, resources, account = run_scan(mode=mode, region=region)
        scan_id = save_scan(mode, region, account, resources, findings)
        flash(f"Scan completed. {len(findings)} finding(s) recorded.", "success")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    except Exception as exc:
        app.logger.exception("Scan failed")
        flash(f"Scan failed: {exc}", "error")
        return redirect(url_for("scan"))

@app.route("/scans")
def scans():
    return render_template("scans.html", scans=list_scans(limit=100))

@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    data = get_scan(scan_id)
    if not data:
        flash("Scan not found.", "error")
        return redirect(url_for("scans"))
    return render_template("detail.html", scan=data)

@app.route("/report/<int:scan_id>.pdf")
def report(scan_id):
    data = get_scan(scan_id)
    if not data:
        flash("Scan not found.", "error")
        return redirect(url_for("scans"))
    path = create_pdf(data)
    return send_file(path, as_attachment=True, download_name=f"cloudguard_scan_{scan_id}.pdf")

@app.route("/health")
def health():
    return {"status": "ok", "application": "CloudGuard AI"}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=os.getenv("FLASK_DEBUG") == "1")
