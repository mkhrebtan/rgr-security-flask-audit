"""Remediated version of the audit target (variant 24).

Security fixes applied (each tied to a confirmed finding):
  * CWE-502  insecure YAML deserialization  -> yaml.safe_load
  * CWE-798  hardcoded JWT signing key       -> key read from environment
  * CWE-347  signature not verified          -> every protected route verifies the JWT
  * CWE-89   SQL injection                    -> parameterised query (bound parameter)
  * CWE-916  weak MD5 password hashing        -> PBKDF2 via werkzeug
  * CWE-359  sensitive-data exposure (PAN)    -> card number masked in responses
Dependencies are upgraded to current, patched releases (see requirements.txt).
"""

import datetime
import json
import os

import jwt
import yaml
from flask import Flask, Response, jsonify, render_template, request, url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
from werkzeug.security import check_password_hash, generate_password_hash

app_port = int(os.environ.get("APP_PORT", 5050))

app = Flask(__name__, template_folder="templates")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///test.db"

# CWE-798: secrets come from the environment, never from source. A random
# per-process key is used as a last resort so the app never ships a known key.
_JWT_KEY = os.environ.get("JWT_SIGNING_KEY") or os.urandom(32).hex()
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(32).hex()
_JWT_ISS = "we45"

db = SQLAlchemy(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True)
    password = db.Column(db.String(255))


class Customer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(80))
    last_name = db.Column(db.String(80))
    email = db.Column(db.String(80))
    ccn = db.Column(db.String(80), nullable=True)
    username = db.Column(db.String(80))
    password = db.Column(db.String(255))


def mask_ccn(ccn):
    """CWE-359: never return a full primary account number."""
    if not ccn:
        return None
    digits = "".join(ch for ch in str(ccn) if ch.isdigit())
    return "****-****-****-" + digits[-4:] if len(digits) >= 4 else "****"


def seed():
    db.create_all()
    if not db.session.query(User).first():
        db.session.add(
            User(username="admin", password=generate_password_hash("admin123"))
        )
    if not db.session.query(Customer).first():
        db.session.add(
            Customer(
                first_name="Nathan",
                last_name="Young",
                email="nathan@example.test",
                username="millerjessica",
                password=generate_password_hash(os.urandom(8).hex()),
                ccn="6011759770900640",
            )
        )
    db.session.commit()


def issue_jwt(username):
    now = datetime.datetime.now(datetime.timezone.utc)
    return jwt.encode(
        {
            "user": username,
            "iss": _JWT_ISS,
            "iat": now,
            "nbf": now,
            "exp": now + datetime.timedelta(minutes=240),
        },
        _JWT_KEY,
        algorithm="HS256",
    )


def verify_jwt(token):
    """CWE-347: signature, issuer and expiry are always verified."""
    if not token:
        return False
    try:
        jwt.decode(token, _JWT_KEY, issuer=_JWT_ISS, leeway=10, algorithms=["HS256"])
        return True
    except jwt.InvalidTokenError:
        return False


@app.route("/", methods=["GET"])
def sitemap():
    links = []
    for rule in app.url_map.iter_rules():
        if "static" not in rule.endpoint and not rule.arguments:
            links.append(
                (url_for(rule.endpoint), rule.endpoint, ",".join(sorted(rule.methods)))
            )
    return render_template("index.html", urls=links)


@app.route("/login", methods=["POST"])
def login():
    content = request.get_json(silent=True) or {}
    username = content.get("username")
    password = content.get("password")
    user = db.session.query(User).filter_by(username=username).first()
    if user and password and check_password_hash(user.password, password):
        resp = Response(
            json.dumps({"Authenticated": True, "User": username}),
            mimetype="application/json",
        )
        resp.headers["Authorization"] = issue_jwt(username)
        return resp
    return jsonify({"Error": "No User here..."}), 403


@app.route("/fetch/customer", methods=["POST"])
def fetch_customer():
    if not verify_jwt(request.headers.get("Authorization")):
        return jsonify({"Error": "Invalid Token"}), 403
    content = request.get_json(silent=True) or {}
    rec = db.session.get(Customer, content.get("id"))
    if not rec:
        return jsonify({"Error": "No Customer Found"}), 404
    return jsonify(
        {
            "id": rec.id,
            "firstname": rec.first_name,
            "lastname": rec.last_name,
            "email": rec.email,
            "cc_num": mask_ccn(rec.ccn),
            "username": rec.username,
        }
    ), 200


@app.route("/get/<cust_id>", methods=["GET"])
def get_customer(cust_id):
    # CWE-347: the same real verification as every other protected route.
    if not verify_jwt(request.headers.get("Authorization")):
        return jsonify({"Error": "Invalid Token"}), 403
    rec = db.session.get(Customer, cust_id)
    if not rec:
        return jsonify({"Error": "No Customer Found"}), 404
    return jsonify(
        {
            "id": rec.id,
            "firstname": rec.first_name,
            "lastname": rec.last_name,
            "email": rec.email,
            "cc_num": mask_ccn(rec.ccn),
            "username": rec.username,
        }
    ), 200


@app.route("/search", methods=["POST"])
def search_customer():
    if not verify_jwt(request.headers.get("Authorization")):
        return jsonify({"Error": "Invalid Token"}), 403
    content = request.get_json(silent=True) or {}
    term = content.get("search")
    # CWE-89: bound parameter; the value never becomes part of the SQL text.
    rows = db.session.execute(
        text(
            "SELECT first_name, last_name, username FROM customer WHERE username = :u"
        ),
        {"u": term},
    ).fetchall()
    return jsonify([list(r) for r in rows]), 200


@app.route("/yaml_hammer", methods=["POST"])
def yaml_hammer():
    f = request.files.get("file")
    if not f:
        return jsonify({"Error": "No file"}), 400
    # CWE-502: safe_load refuses language-specific tags; only plain data is built.
    try:
        data = yaml.safe_load(f.read())
    except yaml.YAMLError:
        return jsonify({"Error": "Invalid YAML"}), 400
    return jsonify({"parsed": data}), 200


if __name__ == "__main__":
    with app.app_context():
        seed()
    from waitress import serve

    serve(app, host="0.0.0.0", port=app_port)
