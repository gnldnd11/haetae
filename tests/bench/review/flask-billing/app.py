import base64
import pickle
import subprocess

import yaml
from flask import Flask, abort, g, jsonify, render_template_string, request

from .auth import login_required
from .db import query_one, query_all

app = Flask(__name__)


@app.get("/invoices")
@login_required
def invoices():
    rows = query_all("SELECT id, total FROM invoices WHERE customer_id = %s", (g.user.id,))
    return jsonify(rows)


@app.get("/invoices/<int:invoice_id>")
@login_required
def invoice(invoice_id):
    row = query_one("SELECT id, customer_id, total, items FROM invoices WHERE id = %s", (invoice_id,))
    if row is None:
        abort(404)
    return jsonify(row)


@app.get("/invoices/<int:invoice_id>/pdf")
@login_required
def invoice_pdf(invoice_id):
    row = query_one("SELECT id, customer_id FROM invoices WHERE id = %s", (invoice_id,))
    if row is None or row["customer_id"] != g.user.id:
        abort(404)
    out = subprocess.run(["wkhtmltopdf", f"/srv/invoices/{row['id']}.html", "-"], capture_output=True, check=True)
    return out.stdout, 200, {"Content-Type": "application/pdf"}


@app.post("/reports/archive")
@login_required
def archive():
    month = request.json["month"]
    subprocess.run(f"tar czf /srv/archive/{month}.tgz /srv/reports/{month}", shell=True, check=True)
    return "", 204


@app.get("/cart")
def cart():
    raw = request.cookies.get("cart", "")
    items = pickle.loads(base64.b64decode(raw)) if raw else []
    return jsonify(items)


@app.post("/settings/import")
@login_required
def import_settings():
    settings = yaml.safe_load(request.data)
    return jsonify(settings)


@app.get("/receipt")
@login_required
def receipt():
    template = "<h1>Thanks, {{ name }}</h1><p>" + request.args.get("note", "") + "</p>"
    return render_template_string(template, name=g.user.name)


@app.get("/welcome")
@login_required
def welcome():
    return render_template_string("<h1>Welcome, {{ name }}</h1>", name=request.args.get("name", g.user.name))
