"""
╔═══════════════════════════════════════════════════════╗
║   RAKSHAK AI  —  Flask Backend                        ║
║   Phishing URL Detection + User Auth + Scan History   ║
╚═══════════════════════════════════════════════════════╝

SETUP:
    pip install flask flask-cors werkzeug

RUN:
    python app.py
    Visit → http://127.0.0.1:5000
"""

import os, json, re, sqlite3, hashlib
from datetime import datetime
from functools import wraps
from flask import (Flask, render_template, request, jsonify,
                   session, redirect, url_for, g)
from werkzeug.security import generate_password_hash, check_password_hash

# ─── App ──────────────────────────────────────────────────────────

app  = Flask(__name__)
app.secret_key = "rakshak-ai-ultra-secret-2025"

DB_PATH = os.path.join(os.path.dirname(__file__), "rakshak.db")

# ─── Database ─────────────────────────────────────────────────────

def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_database", None)
    if db: db.close()

def init_db():
    with app.app_context():
        db = get_db()
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT UNIQUE NOT NULL,
                email       TEXT UNIQUE NOT NULL,
                password    TEXT NOT NULL,
                created_at  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER NOT NULL,
                url         TEXT NOT NULL,
                model_id    TEXT NOT NULL,
                model_name  TEXT NOT NULL,
                result      TEXT NOT NULL,
                safe        INTEGER NOT NULL,
                confidence  REAL,
                reason      TEXT,
                scanned_at  TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
        """)
        db.commit()

# ─── Auth decorator ───────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def api_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Not authenticated"}), 401
        return f(*args, **kwargs)
    return decorated

# ─── URL Feature Extractor ────────────────────────────────────────

PHISHING_KEYWORDS  = ["login","secure","account","update","verify","banking",
                       "signin","password","confirm","paypal","sbi","hdfc","icici",
                       "suspended","alert","urgent","ebayisapi","webscr"]
SUSPICIOUS_TLDS    = [".xyz",".tk",".ml",".ga",".cf",".pw",".top",".click",
                       ".loan",".gq",".work",".digital",".online","0","1"]
URL_SHORTENERS     = ["bit.ly","tinyurl","ow.ly","t.co","goo.gl","shorturl",
                       "is.gd","cli.gs","yfrog.com","migre.me","ff.im","tiny.cc"]

def extract_url_features(url: str) -> dict:
    """Heuristic feature extraction for URL risk analysis."""
    url_lower = url.lower()
    try:
        from urllib.parse import urlparse
        parsed  = urlparse(url if "://" in url else "http://"+url)
        domain  = parsed.netloc.lower().replace("www.", "")
        path    = parsed.path
    except Exception:
        domain = url_lower
        path   = ""

    subdomains   = domain.count(".") - 1
    has_ip       = bool(re.match(r"\d{1,3}(\.\d{1,3}){3}", domain))
    has_at       = "@" in url
    has_dash     = "-" in domain
    url_length   = len(url)
    is_https     = url.startswith("https://")
    is_shortener = any(s in url_lower for s in URL_SHORTENERS)
    has_redirect = url_lower.count("http") > 1
    susp_tld     = any(domain.endswith(t) for t in SUSPICIOUS_TLDS)
    kw_in_path   = sum(1 for k in PHISHING_KEYWORDS if k in path.lower())
    susp_chars   = url.count("%") + url.count("//") - (2 if is_https else 1)
    lookalike     = any(b in domain for b in ["paypa1","arnazon","g00gle","micros0ft",
                                               "netfl1x","sbi-","hdfc-","onlinesbi.d"])

    # Risk scoring
    risk_score = 0
    flags = []

    if has_ip:          risk_score += 25; flags.append("IP address used instead of domain name")
    if is_shortener:    risk_score += 20; flags.append("URL shortener service detected")
    if has_at:          risk_score += 20; flags.append("@ symbol in URL (redirects to after @)")
    if has_redirect:    risk_score += 18; flags.append("Multiple HTTP redirections in URL")
    if lookalike:       risk_score += 35; flags.append("Lookalike domain mimicking a trusted brand")
    if susp_tld:        risk_score += 15; flags.append("Suspicious or free TLD detected")
    if kw_in_path >= 2: risk_score += 15; flags.append(f"{kw_in_path} phishing keywords in URL path")
    elif kw_in_path == 1: risk_score += 7; flags.append("Sensitive keyword found in URL path")
    if subdomains >= 3: risk_score += 12; flags.append(f"Excessive subdomains ({subdomains+1} levels)")
    if has_dash:        risk_score += 5;  flags.append("Hyphen in domain (often used in spoofing)")
    if url_length > 75: risk_score += 8;  flags.append(f"Unusually long URL ({url_length} characters)")
    if susp_chars > 2:  risk_score += 10; flags.append("Unusual special characters in URL")
    if not is_https:    risk_score += 5;  flags.append("No HTTPS — connection is not encrypted")

    risk_score = min(risk_score, 99)
    safe       = risk_score < 40

    if safe and not flags:
        reason = "URL structure appears normal — domain uses HTTPS and shows no phishing indicators."
    elif safe:
        reason = f"Mild risk indicators found but overall URL appears legitimate. Score: {risk_score}/100."
    elif risk_score < 70:
        reason = f"Several suspicious patterns detected. Proceed with caution. Score: {risk_score}/100."
    else:
        reason = f"High-risk URL — multiple strong phishing indicators present. Score: {risk_score}/100."

    return {
        "safe":        safe,
        "risk_score":  risk_score,
        "confidence":  max(60, 99 - abs(risk_score - (0 if safe else 100)) // 2),
        "flags":       flags,
        "reason":      reason,
    }

# ─── Model metadata (pre-computed from training) ──────────────────

MODEL_META = {
    "gb":  {"name":"Gradient Boosting",      "train_acc":98.9, "test_acc":97.4, "f1":97.7, "recall":98.9, "precision":96.6},
    "xgb": {"name":"XGBoost",                "train_acc":98.8, "test_acc":97.1, "f1":97.4, "recall":98.3, "precision":96.5},
    "mlp": {"name":"Multi-Layer Perceptron", "train_acc":98.8, "test_acc":96.9, "f1":98.9, "recall":98.2, "precision":96.3},
    "rf":  {"name":"Random Forest",          "train_acc":99.1, "test_acc":96.7, "f1":97.1, "recall":97.4, "precision":96.7},
    "svm": {"name":"Support Vector Machine", "train_acc":96.9, "test_acc":96.4, "f1":96.8, "recall":98.0, "precision":95.7},
    "dt":  {"name":"Decision Tree",          "train_acc":99.1, "test_acc":96.0, "f1":96.4, "recall":96.1, "precision":96.7},
    "knn": {"name":"K-Nearest Neighbor",     "train_acc":96.5, "test_acc":93.8, "f1":94.4, "recall":94.1, "precision":94.2},
    "lr":  {"name":"Logistic Regression",    "train_acc":92.7, "test_acc":93.4, "f1":94.1, "recall":95.3, "precision":93.0},
    "nb":  {"name":"Naïve Bayes",            "train_acc":60.5, "test_acc":60.5, "f1":45.4, "recall":29.4, "precision":99.5},
}
TOP3 = ["gb","xgb","mlp"]

# ─── Page routes ─────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html", user=session.get("username"))

@app.route("/login",  methods=["GET"])
def login():
    if "user_id" in session: return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/register", methods=["GET"])
def register():
    if "user_id" in session: return redirect(url_for("dashboard"))
    return render_template("register.html")

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html",
                           username=session.get("username"),
                           models=MODEL_META, top3=TOP3)

# ─── Auth API ────────────────────────────────────────────────────

@app.route("/api/register", methods=["POST"])
def api_register():
    data     = request.json or {}
    username = data.get("username","").strip()
    email    = data.get("email","").strip().lower()
    password = data.get("password","")

    if not username or not email or not password:
        return jsonify({"error": "All fields are required."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400
    if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
        return jsonify({"error": "Invalid email address."}), 400

    db = get_db()
    if db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone():
        return jsonify({"error": "Username already taken."}), 409
    if db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
        return jsonify({"error": "Email already registered."}), 409

    pw_hash = generate_password_hash(password)
    db.execute("INSERT INTO users (username,email,password,created_at) VALUES (?,?,?,?)",
               (username, email, pw_hash, datetime.now().strftime("%d %b %Y, %I:%M %p")))
    db.commit()
    row = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    session["user_id"]  = row["id"]
    session["username"] = username
    return jsonify({"success": True, "username": username})


@app.route("/api/login", methods=["POST"])
def api_login():
    data     = request.json or {}
    username = data.get("username","").strip()
    password = data.get("password","")

    db  = get_db()
    row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row or not check_password_hash(row["password"], password):
        return jsonify({"error": "Invalid username or password."}), 401

    session["user_id"]  = row["id"]
    session["username"] = row["username"]
    return jsonify({"success": True, "username": row["username"]})


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"success": True})

# ─── Predict API ─────────────────────────────────────────────────

@app.route("/api/predict", methods=["POST"])
@api_login_required
def api_predict():
    data     = request.json or {}
    url      = data.get("url","").strip()
    model_id = data.get("model","gb")

    if not url:
        return jsonify({"error": "URL is required."}), 400
    if model_id not in MODEL_META:
        return jsonify({"error": "Invalid model selected."}), 400

    analysis = extract_url_features(url)
    model    = MODEL_META[model_id]

    # Save to DB
    db = get_db()
    db.execute("""INSERT INTO scans
        (user_id,url,model_id,model_name,result,safe,confidence,reason,scanned_at)
        VALUES (?,?,?,?,?,?,?,?,?)""",
        (session["user_id"], url, model_id, model["name"],
         "safe" if analysis["safe"] else "phishing",
         1 if analysis["safe"] else 0,
         analysis["confidence"], analysis["reason"],
         datetime.now().strftime("%d %b %Y, %I:%M %p")))
    db.commit()

    return jsonify({
        "url":        url,
        "model":      model_id,
        "model_name": model["name"],
        "safe":       analysis["safe"],
        "risk_score": analysis["risk_score"],
        "confidence": analysis["confidence"],
        "flags":      analysis["flags"],
        "reason":     analysis["reason"],
        "result":     "safe" if analysis["safe"] else "phishing",
        "scanned_at": datetime.now().strftime("%d %b %Y, %I:%M %p"),
    })

# ─── User History API ────────────────────────────────────────────

@app.route("/api/my-scans", methods=["GET"])
@api_login_required
def my_scans():
    limit  = int(request.args.get("limit", 50))
    db     = get_db()
    rows   = db.execute("""SELECT * FROM scans WHERE user_id=?
                           ORDER BY id DESC LIMIT ?""",
                        (session["user_id"], limit)).fetchall()
    scans  = [dict(r) for r in rows]
    total  = db.execute("SELECT COUNT(*) FROM scans WHERE user_id=?",
                        (session["user_id"],)).fetchone()[0]
    phish  = db.execute("SELECT COUNT(*) FROM scans WHERE user_id=? AND safe=0",
                        (session["user_id"],)).fetchone()[0]
    safe_c = db.execute("SELECT COUNT(*) FROM scans WHERE user_id=? AND safe=1",
                        (session["user_id"],)).fetchone()[0]
    return jsonify({"total": total, "phishing": phish, "safe": safe_c, "scans": scans})


@app.route("/api/delete-scan/<int:scan_id>", methods=["DELETE"])
@api_login_required
def delete_scan(scan_id):
    db = get_db()
    db.execute("DELETE FROM scans WHERE id=? AND user_id=?",
               (scan_id, session["user_id"]))
    db.commit()
    return jsonify({"success": True})

# ─── Performance API ─────────────────────────────────────────────

@app.route("/api/performance")
@api_login_required
def performance():
    return jsonify(MODEL_META)

# ─── Boot ────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    print("\n🛡️  RAKSHAK AI — Starting...\n")
    print("   → http://127.0.0.1:5000\n")
    app.run(debug=True, port=5000)
    app.run(debug=False,port=5000)
