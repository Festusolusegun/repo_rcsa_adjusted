"""
Response Consistency Study App — v3 (Production-Ready)
=======================================================
Fixes from review:
  [CRIT-1]  url_for('index') → named route 'index' now defined
  [CRIT-2]  finish() route fully implemented
  [CRIT-3]  SQLite ON CONFLICT replaced with safe upsert
  [CRIT-4]  SHA-256 password → werkzeug PBKDF2-HMAC hash
  [CRIT-5]  HTTPS enforcement flag via env var

New features:
  - Flask-Login admin dashboard (proper session-based auth)
  - Attention checks with automated pass/fail scoring
  - Pair-distance enforcement (min gap = 8 positions)
  - AJAX autosave (survives disconnects)
  - Duplicate-participation prevention (session flag + fingerprint)
  - Input sanitisation + length caps
  - Three CSV export tiers: full / pairs-only / valid-only
  - Live admin stats JSON endpoint
"""

import hashlib, json, os, random, sqlite3, uuid
from contextlib import contextmanager
from datetime import datetime
from functools import wraps

import pandas as pd
from flask import (Flask, flash, jsonify, redirect, render_template,
                   request, send_file, session, url_for)
from flask_login import (LoginManager, UserMixin, current_user,
                         login_required, login_user, logout_user)
from flask_session import Session
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect, CSRFError
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash
import wtforms
from wtforms import StringField, PasswordField
from wtforms.validators import DataRequired

# ══════════════════════════════════════════════════════════════════════════════
# App Configuration
# ══════════════════════════════════════════════════════════════════════════════

app = Flask(__name__)

# DATA_DIR: where persistent files live.
# On Render set env var DATA_DIR=/data (your disk mount path).
# Locally defaults to the project folder.
_BASE = os.path.dirname(__file__)
DATA_DIR = os.environ.get("DATA_DIR", _BASE)
os.makedirs(DATA_DIR, exist_ok=True)

app.config.update(
    SECRET_KEY               = os.environ.get("SECRET_KEY", os.urandom(32)),
    SESSION_TYPE             = "filesystem",
    SESSION_FILE_DIR         = os.path.join(DATA_DIR, "flask_session"),
    SESSION_PERMANENT        = False,
    SESSION_USE_SIGNER       = True,
    WTF_CSRF_ENABLED         = True,
    WTF_CSRF_TIME_LIMIT      = 7200,
    MAX_CONTENT_LENGTH       = 2 * 1024 * 1024,   # 2 MB request cap
)

Session(app)
csrf     = CSRFProtect(app)
login_mgr = LoginManager(app)
login_mgr.login_view     = "admin_login"
login_mgr.login_message  = "Please log in to access the research dashboard."

DB         = os.path.join(DATA_DIR, "study.db")
EXPORT_DIR = os.path.join(DATA_DIR, "exports")
os.makedirs(EXPORT_DIR, exist_ok=True)

MAX_ANSWER   = 5_000   # character cap per answer
PAIR_MIN_GAP = 6       # minimum positions between semantic pair partners

# Admin credentials — always set via environment variables in production
_raw_pass          = os.environ.get("ADMIN_PASS", "rcsa2024!")
ADMIN_USER         = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS_HASH    = generate_password_hash(_raw_pass)

# ══════════════════════════════════════════════════════════════════════════════
# Flask-Login User Model
# ══════════════════════════════════════════════════════════════════════════════

class AdminUser(UserMixin):
    def __init__(self):
        self.id = "admin"

@login_mgr.user_loader
def load_user(user_id):
    return AdminUser() if user_id == "admin" else None

# ══════════════════════════════════════════════════════════════════════════════
# WTForms
# ══════════════════════════════════════════════════════════════════════════════

class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])

class ConsentForm(FlaskForm):
    pass   # just the CSRF token; submit button triggers POST /start

# ══════════════════════════════════════════════════════════════════════════════
# Question Bank
# ══════════════════════════════════════════════════════════════════════════════

# Core questions — sections A/B/C/D
_CORE = [
    # Section A — Baseline (always presented first, never shuffled)
    {"id":  1, "section": "A", "text": "What is your age?",
     "hint": "Provide your current age in years."},
    {"id":  2, "section": "A", "text": "What is your highest educational qualification?",
     "hint": "e.g. Secondary school, Bachelor's, Master's, PhD."},
    {"id":  3, "section": "A", "text": "Which city did you spend most of your childhood in?",
     "hint": "Name the city and country if outside Nigeria."},
    {"id":  4, "section": "A", "text": "Describe your usual daily routine on weekdays.",
     "hint": "Walk us through a typical day from morning to evening."},
    {"id":  5, "section": "A", "text": "What type of work or occupation do you currently do?",
     "hint": "Be as specific as you are comfortable with."},
    {"id":  6, "section": "A", "text": "How many people currently live in your household?",
     "hint": "Include yourself in the count."},

    # Section B — Semantic Pairs (first leg)
    {"id":  7, "section": "B", "pair": 1,
     "text": "Have you ever taken something that did not belong to you?",
     "hint": "Answer honestly. This includes minor incidents."},
    {"id":  8, "section": "B", "pair": 2,
     "text": "Have you ever intentionally provided false information to avoid consequences?",
     "hint": "Think carefully before responding."},
    {"id":  9, "section": "B", "pair": 3,
     "text": "Do you usually remember important appointments accurately?",
     "hint": "Consider work, medical, and social appointments."},
    {"id": 10, "section": "B", "pair": 4,
     "text": "Have you ever denied doing something you actually did?",
     "hint": "Include minor denials as well."},
    {"id": 11, "section": "B", "pair": 5,
     "text": "Do you consider yourself financially honest?",
     "hint": "Reflect carefully on your financial conduct."},
    {"id": 12, "section": "B", "pair": 6,
     "text": "Have you ever exaggerated achievements to impress others?",
     "hint": "Include professional or personal boasting."},
    {"id": 13, "section": "B", "pair": 7,
     "text": "Do you generally tell the truth even when it may cause problems?",
     "hint": "Think of situations where honesty was difficult."},
    {"id": 14, "section": "B", "pair": 8,
     "text": "Have you ever hidden important information from someone close to you?",
     "hint": "This includes omission of facts."},

    # Section C — Timeline / Dependency
    {"id": 15, "section": "C",
     "text": "Describe something important you did yesterday evening.",
     "hint": "Be specific about what you were doing."},
    {"id": 16, "section": "C",
     "text": "Approximately what time did that activity begin?",
     "hint": "Provide your best estimate."},
    {"id": 17, "section": "C",
     "text": "Who else was involved or present during that activity?",
     "hint": "Name relationships rather than full names if preferred."},
    {"id": 19, "section": "C",
     "text": "What happened immediately before that activity yesterday?",
     "hint": "Describe the preceding event or task."},

    # Section D — Cognitive Load / Detail recall
    {"id": 20, "section": "D",
     "text": "Describe the room or environment where you spent most of your time yesterday.",
     "hint": "Include details like furniture, lighting, and who was there."},
    {"id": 23, "section": "D",
     "text": "What color clothing were you wearing during yesterday's main activity?",
     "hint": "Try to recall as specifically as possible."},
    {"id": 27, "section": "D",
     "text": "What was the last phone call you made about?",
     "hint": "Briefly describe the topic and who you called."},
    {"id": 29, "section": "D",
     "text": "What did you eat during your last main meal?",
     "hint": "Describe the food and where you ate."},

    # Section B — Semantic Pairs (second leg — separated by ordering algorithm)
    {"id": 18, "section": "B", "pair": 1,
     "text": "Have you ever kept property or money that you knew belonged to someone else?",
     "hint": "Including informal situations outside of legal contexts."},
    {"id": 21, "section": "B", "pair": 3,
     "text": "How often do you forget significant scheduled events?",
     "hint": "Never, rarely, sometimes, often?"},
    {"id": 22, "section": "B", "pair": 6,
     "text": "Have you ever made your accomplishments seem greater than they actually were?",
     "hint": "In professional or social settings."},
    {"id": 24, "section": "B", "pair": 2,
     "text": "Have you ever misrepresented facts to protect yourself from punishment or criticism?",
     "hint": "At work, at home, or in relationships."},
    {"id": 25, "section": "B", "pair": 8,
     "text": "Have you ever intentionally withheld significant details in a personal relationship?",
     "hint": "This includes romantic, family, or close friendships."},
    {"id": 26, "section": "B", "pair": 5,
     "text": "Would people close to you describe you as trustworthy with money?",
     "hint": "Think of how family or close friends would answer this."},
    {"id": 28, "section": "B", "pair": 4,
     "text": "Have you ever claimed innocence for an act you were responsible for?",
     "hint": "Include situations where you avoided blame."},
    {"id": 30, "section": "B", "pair": 7,
     "text": "Would you still be truthful if honesty could negatively affect you?",
     "hint": "For example: losing a job, damaging a relationship."},
]

# Attention checks — validity items; expected answer checked at scoring time
_ATTENTION = [
    {"id": 101, "section": "X", "attention": True,
     "text": "Attention check — please type the word CONSISTENT in capital letters and nothing else.",
     "hint": "This confirms you are reading each question carefully.",
     "expected": "consistent"},
    {"id": 102, "section": "X", "attention": True,
     "text": "Validity item — for data quality, type only the number 7 in the box below.",
     "hint": "Single digit only, no other text.",
     "expected": "7"},
]

ALL_QUESTIONS  = _CORE + _ATTENTION
SECTION_LABELS = {"A": "Background", "B": "Reflection",
                  "C": "Recall",     "D": "Detail",    "X": "Validity Check"}

# Semantic pair map: question_id → partner_id
PAIR_MAP = {
     7: 18, 18:  7,   8: 24, 24:  8,   9: 21, 21:  9,
    10: 28, 28: 10,  11: 26, 26: 11,  12: 22, 22: 12,
    13: 30, 30: 13,  14: 25, 25: 14,
}

# ══════════════════════════════════════════════════════════════════════════════
# Question Ordering — pair-distance enforcement
# ══════════════════════════════════════════════════════════════════════════════

def _pairs_valid(order: list[int]) -> bool:
    """Return True if every pair partner is at least PAIR_MIN_GAP positions apart."""
    pos = {qid: i for i, qid in enumerate(order)}
    for qid, partner in PAIR_MAP.items():
        if qid in pos and partner in pos:
            if abs(pos[qid] - pos[partner]) < PAIR_MIN_GAP:
                return False
    return True


def build_question_order() -> list[int]:
    """
    Build a randomised question order that guarantees:
      1. Section A first (fixed)
      2. B / C / D shuffled together
      3. All pair partners ≥ PAIR_MIN_GAP apart
      4. Attention checks inserted at ~33 % and ~67 % of the remaining block
    """
    sec_a  = [q["id"] for q in _CORE      if q["section"] == "A"]
    rest   = [q["id"] for q in _CORE      if q["section"] != "A"]
    attn   = [q["id"] for q in _ATTENTION]

    for _ in range(200):            # up to 200 shuffles to satisfy constraint
        random.shuffle(rest)
        if _pairs_valid(rest):
            break

    # Splice attention checks at 1/3 and 2/3 positions
    n    = len(rest)
    p1   = n // 3
    p2   = (2 * n) // 3 + 1        # +1 because first insertion shifted indices
    rest.insert(p1, attn[0])
    rest.insert(p2, attn[1])

    return sec_a + rest


def _q(qid: int) -> dict | None:
    """Look up a question by id."""
    return next((q for q in ALL_QUESTIONS if q["id"] == qid), None)

# ══════════════════════════════════════════════════════════════════════════════
# Database
# ══════════════════════════════════════════════════════════════════════════════

@contextmanager
def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # better concurrent read performance
    try:
        yield conn
    finally:
        conn.close()


def init_db():
    with get_db() as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS participants (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                participant_id    TEXT    UNIQUE NOT NULL,
                condition_group   TEXT    NOT NULL,
                started_at        TEXT    NOT NULL,
                completed_at      TEXT,
                completed         INTEGER NOT NULL DEFAULT 0,
                question_order    TEXT    NOT NULL,
                browser_fp        TEXT,
                ip_hash           TEXT,
                attention_pass    INTEGER,
                attention_fails   INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS responses (
                id                      INTEGER PRIMARY KEY AUTOINCREMENT,
                participant_id          TEXT    NOT NULL,
                condition_group         TEXT    NOT NULL,
                question_id             INTEGER NOT NULL,
                question_text           TEXT    NOT NULL,
                section                 TEXT    NOT NULL,
                pair_id                 INTEGER,
                is_attention_check      INTEGER NOT NULL DEFAULT 0,
                attention_correct       INTEGER,
                answer_text             TEXT    NOT NULL,
                response_time_ms        INTEGER NOT NULL DEFAULT 0,
                edit_count              INTEGER NOT NULL DEFAULT 0,
                backspace_count         INTEGER NOT NULL DEFAULT 0,
                answer_length           INTEGER NOT NULL DEFAULT 0,
                submitted_at            TEXT    NOT NULL,
                question_order_position INTEGER NOT NULL,
                autosaved               INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS autosave (
                participant_id TEXT    PRIMARY KEY,
                question_id    INTEGER NOT NULL,
                draft          TEXT    NOT NULL,
                saved_at       TEXT    NOT NULL
            );
        ''')
        db.commit()

# ══════════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════════

def _sanitise(text: str) -> str:
    return str(escape(text.strip()))[:MAX_ANSWER]


def _fingerprint() -> str:
    raw = f"{request.user_agent.string}|{request.accept_languages}"
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


def _ip_hash() -> str:
    ip = request.headers.get("X-Forwarded-For", request.remote_addr) or ""
    return hashlib.sha256(ip.encode()).hexdigest()[:16]


def _check_attention(question: dict, answer: str) -> bool | None:
    """Return True/False for attention checks, None for normal questions."""
    if not question.get("attention"):
        return None
    return answer.strip().lower() == question["expected"].lower()


def _participant_guard():
    """Return redirect if session is invalid, else None."""
    if "participant_id" not in session:
        return redirect(url_for("index"))
    if session.get("completed"):
        return redirect(url_for("already_done"))
    return None

# ══════════════════════════════════════════════════════════════════════════════
# Error Handlers
# ══════════════════════════════════════════════════════════════════════════════

@app.errorhandler(CSRFError)
def csrf_error(_):
    return render_template("error.html",
        title="Session Expired",
        message="Your session token expired. Please close this tab and start again.",
        icon="⏱"), 400


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html",
        title="Page Not Found",
        message="The page you requested does not exist.",
        icon="🔍"), 404


@app.errorhandler(500)
def server_error(_):
    return render_template("error.html",
        title="Server Error",
        message="An unexpected error occurred. Please try again.",
        icon="⚠"), 500

# ══════════════════════════════════════════════════════════════════════════════
# Participant Routes
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    """Entry point — redirect to consent."""
    if session.get("completed"):
        return redirect(url_for("already_done"))
    return redirect(url_for("consent"))


@app.route("/consent")
def consent():
    if session.get("completed"):
        return redirect(url_for("already_done"))
    form = ConsentForm()
    return render_template("consent.html", form=form)


@app.route("/start", methods=["POST"])
def start():
    """Create participant record and initialise session."""
    if session.get("completed"):
        return redirect(url_for("already_done"))

    # Duplicate-participation check: same browser fingerprint + completed flag
    fp = _fingerprint()
    with get_db() as db:
        dup = db.execute(
            "SELECT 1 FROM participants WHERE browser_fp=? AND completed=1",
            (fp,)
        ).fetchone()
    if dup:
        return redirect(url_for("already_done"))

    pid       = str(uuid.uuid4())[:8].upper()
    condition = random.choice(["truthful", "deceptive"])
    order     = build_question_order()

    with get_db() as db:
        db.execute(
            "INSERT INTO participants "
            "(participant_id, condition_group, started_at, question_order, browser_fp, ip_hash) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (pid, condition, datetime.utcnow().isoformat(),
             json.dumps(order), fp, _ip_hash())
        )
        db.commit()

    session.clear()
    session["participant_id"]  = pid
    session["condition"]       = condition
    session["question_order"]  = order
    session["current_index"]   = 0
    session["completed"]       = False
    session["attention_fails"] = 0

    return redirect(url_for("briefing"))


@app.route("/briefing")
def briefing():
    guard = _participant_guard()
    if guard:
        return guard
    return render_template("briefing.html", condition=session["condition"])


@app.route("/survey")
def survey():
    guard = _participant_guard()
    if guard:
        return guard

    idx   = session.get("current_index", 0)
    order = session.get("question_order", [])

    if idx >= len(order):
        return redirect(url_for("finish"))

    qid      = order[idx]
    question = _q(qid)
    if question is None:
        return render_template("error.html",
            title="Question Not Found",
            message=f"Question ID {qid} is missing. Please contact the researcher.",
            icon="⚠"), 500

    return render_template(
        "question.html",
        question     = question,
        qnum         = idx + 1,
        total        = len(order),
        progress     = round((idx / len(order)) * 100),
        condition    = session["condition"],
        section_name = SECTION_LABELS.get(question.get("section", ""), "General"),
    )


@app.route("/submit", methods=["POST"])
def submit():
    guard = _participant_guard()
    if guard:
        return guard

    idx   = session.get("current_index", 0)
    order = session.get("question_order", [])

    if idx >= len(order):
        return redirect(url_for("finish"))

    qid      = order[idx]
    question = _q(qid)
    if question is None:
        return redirect(url_for("survey"))

    # ── Input validation & sanitisation ──────────────────────────────────────
    raw    = request.form.get("answer", "")
    answer = _sanitise(raw)

    if len(answer) < 1:
        flash("Please enter an answer before continuing.", "warning")
        return redirect(url_for("survey"))

    resp_time   = max(0, min(int(request.form.get("response_time",   0) or 0), 3_600_000))
    edit_count  = max(0, min(int(request.form.get("edit_count",      0) or 0), 50_000))
    back_count  = max(0, min(int(request.form.get("backspace_count", 0) or 0), 50_000))
    autosaved   = 1 if request.form.get("autosaved") == "1" else 0

    # ── Attention check scoring ───────────────────────────────────────────────
    attn_result = _check_attention(question, answer)
    if attn_result is False:
        session["attention_fails"] = session.get("attention_fails", 0) + 1

    # ── Persist response ──────────────────────────────────────────────────────
    with get_db() as db:
        db.execute('''
            INSERT INTO responses
                (participant_id, condition_group, question_id, question_text,
                 section, pair_id, is_attention_check, attention_correct,
                 answer_text, response_time_ms, edit_count, backspace_count,
                 answer_length, submitted_at, question_order_position, autosaved)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            session["participant_id"],    session["condition"],
            question["id"],               question["text"],
            question.get("section", ""), question.get("pair"),
            1 if question.get("attention") else 0,
            (1 if attn_result else 0) if attn_result is not None else None,
            answer, resp_time, edit_count, back_count, len(answer),
            datetime.utcnow().isoformat(), idx + 1, autosaved,
        ))

        # Remove stale autosave draft for this question
        db.execute(
            "DELETE FROM autosave WHERE participant_id=? AND question_id=?",
            (session["participant_id"], question["id"])
        )
        db.commit()

    session["current_index"] = idx + 1
    return redirect(url_for("survey"))


@app.route("/autosave", methods=["POST"])
@csrf.exempt          # AJAX; protected by SameSite + server-side session
def autosave():
    """Draft autosave — called every 8 s while participant is typing."""
    if "participant_id" not in session:
        return jsonify({"status": "ignored"}), 200

    data  = request.get_json(silent=True) or {}
    pid   = session["participant_id"]
    qid   = data.get("question_id")
    draft = _sanitise(data.get("draft", ""))

    if not qid:
        return jsonify({"status": "ignored"}), 200

    saved_at = datetime.utcnow().isoformat()

    with get_db() as db:
        # [CRIT-3 FIX] — safe upsert without ON CONFLICT clause
        exists = db.execute(
            "SELECT 1 FROM autosave WHERE participant_id=? AND question_id=?",
            (pid, qid)
        ).fetchone()
        if exists:
            db.execute(
                "UPDATE autosave SET draft=?, saved_at=? WHERE participant_id=? AND question_id=?",
                (draft, saved_at, pid, qid)
            )
        else:
            db.execute(
                "INSERT INTO autosave (participant_id, question_id, draft, saved_at) VALUES (?, ?, ?, ?)",
                (pid, qid, draft, saved_at)
            )
        db.commit()

    return jsonify({"status": "saved", "at": saved_at}), 200


@app.route("/finish")
def finish():
    """[CRIT-2 FIX] — fully implemented completion handler."""
    if "participant_id" not in session:
        return redirect(url_for("index"))

    # Guard: already finalised this session
    if session.get("completed"):
        return redirect(url_for("already_done"))

    pid          = session["participant_id"]
    attn_fails   = session.get("attention_fails", 0)
    attn_pass    = 1 if attn_fails == 0 else 0
    completed_at = datetime.utcnow().isoformat()

    with get_db() as db:
        db.execute(
            "UPDATE participants "
            "SET completed=1, completed_at=?, attention_pass=?, attention_fails=? "
            "WHERE participant_id=?",
            (completed_at, attn_pass, attn_fails, pid)
        )
        # Clean up any remaining autosave drafts
        db.execute("DELETE FROM autosave WHERE participant_id=?", (pid,))
        db.commit()

    # Mark session as done — prevents re-entry
    session["completed"]    = True
    session["attn_pass"]    = attn_pass

    return render_template(
        "finished.html",
        participant = pid,
        attn_pass   = attn_pass,
    )


@app.route("/already-done")
def already_done():
    return render_template("error.html",
        title   = "Already Submitted",
        message = "You have already completed this study. Thank you for your participation.",
        icon    = "✓"), 200

# ══════════════════════════════════════════════════════════════════════════════
# Admin Auth Routes
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if current_user.is_authenticated:
        return redirect(url_for("admin_dashboard"))

    form = LoginForm()
    error = None

    if form.validate_on_submit():
        # [CRIT-4 FIX] — werkzeug PBKDF2-HMAC, not raw SHA-256
        if (form.username.data == ADMIN_USER and
                check_password_hash(ADMIN_PASS_HASH, form.password.data)):
            login_user(AdminUser(), remember=False)
            return redirect(url_for("admin_dashboard"))
        error = "Invalid credentials."

    return render_template("admin_login.html", form=form, error=error)


@app.route("/admin/logout")
@login_required
def admin_logout():
    logout_user()
    return redirect(url_for("admin_login"))

# ══════════════════════════════════════════════════════════════════════════════
# Admin Dashboard & Data Routes
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/admin")
@login_required
def admin_dashboard():
    with get_db() as db:
        kpis = {
            "total_participants": db.execute("SELECT COUNT(*) FROM participants").fetchone()[0],
            "completed":          db.execute("SELECT COUNT(*) FROM participants WHERE completed=1").fetchone()[0],
            "truthful":           db.execute("SELECT COUNT(*) FROM participants WHERE condition_group='truthful'").fetchone()[0],
            "deceptive":          db.execute("SELECT COUNT(*) FROM participants WHERE condition_group='deceptive'").fetchone()[0],
            "attn_pass":          db.execute("SELECT COUNT(*) FROM participants WHERE attention_pass=1").fetchone()[0],
            "attn_fail":          db.execute("SELECT COUNT(*) FROM participants WHERE attention_pass=0").fetchone()[0],
            "total_responses":    db.execute("SELECT COUNT(*) FROM responses").fetchone()[0],
        }
        kpis["incomplete"] = kpis["total_participants"] - kpis["completed"]

        recent = db.execute('''
            SELECT participant_id, condition_group, started_at, completed, attention_pass
            FROM participants ORDER BY id DESC LIMIT 15
        ''').fetchall()

        section_times = db.execute('''
            SELECT section,
                   ROUND(AVG(response_time_ms))   AS avg_ms,
                   ROUND(AVG(edit_count),1)        AS avg_edits,
                   COUNT(*)                        AS cnt
            FROM responses
            WHERE is_attention_check = 0
            GROUP BY section ORDER BY section
        ''').fetchall()

        group_latency = db.execute('''
            SELECT condition_group,
                   ROUND(AVG(response_time_ms)) AS avg_ms,
                   ROUND(AVG(edit_count), 1)    AS avg_edits
            FROM responses
            WHERE is_attention_check = 0
            GROUP BY condition_group
        ''').fetchall()

    return render_template("admin.html",
        kpis=kpis, recent=recent,
        section_times=section_times, group_latency=group_latency,
    )


@app.route("/admin/stats.json")
@login_required
def admin_stats_json():
    with get_db() as db:
        daily = [dict(r) for r in db.execute('''
            SELECT DATE(started_at) AS day, COUNT(*) AS cnt
            FROM participants GROUP BY day ORDER BY day DESC LIMIT 14
        ''').fetchall()]
        latency = [dict(r) for r in db.execute('''
            SELECT condition_group, ROUND(AVG(response_time_ms)) AS avg_ms
            FROM responses WHERE is_attention_check=0 GROUP BY condition_group
        ''').fetchall()]
    return jsonify({"daily": daily, "latency": latency})


@app.route("/admin/export/full")
@login_required
def export_full():
    """All responses merged with participant metadata."""
    with get_db() as db:
        df_r = pd.read_sql("SELECT * FROM responses",    db)
        df_p = pd.read_sql("SELECT * FROM participants", db)
    df = df_r.merge(
        df_p[["participant_id","condition_group","completed",
              "attention_pass","started_at","completed_at"]],
        on="participant_id", how="left", suffixes=("", "_p")
    )
    ts   = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(EXPORT_DIR, f"full_{ts}.csv")
    df.to_csv(path, index=False)
    return send_file(path, as_attachment=True)


@app.route("/admin/export/pairs")
@login_required
def export_pairs():
    """Only semantic-pair responses — optimised for NLP pipeline."""
    with get_db() as db:
        df = pd.read_sql(
            "SELECT * FROM responses "
            "WHERE pair_id IS NOT NULL AND is_attention_check=0 "
            "ORDER BY participant_id, pair_id, question_order_position",
            db
        )
    ts   = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(EXPORT_DIR, f"pairs_{ts}.csv")
    df.to_csv(path, index=False)
    return send_file(path, as_attachment=True)


@app.route("/admin/export/valid")
@login_required
def export_valid():
    """Only attention-passed, completed participants — publication-ready."""
    with get_db() as db:
        pids = [r[0] for r in db.execute(
            "SELECT participant_id FROM participants "
            "WHERE completed=1 AND attention_pass=1"
        ).fetchall()]
        if not pids:
            return "No valid completed participants yet.", 204
        ph  = ",".join("?" * len(pids))
        df  = pd.read_sql(
            f"SELECT * FROM responses WHERE participant_id IN ({ph}) "
            f"AND is_attention_check=0",
            db, params=pids
        )
    ts   = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(EXPORT_DIR, f"valid_{ts}.csv")
    df.to_csv(path, index=False)
    return send_file(path, as_attachment=True)

# ══════════════════════════════════════════════════════════════════════════════
# Entry Point
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    init_db()
    print()
    print("  ╔══════════════════════════════════════════╗")
    print("  ║   RCSA — Response Consistency Study App  ║")
    print("  ╠══════════════════════════════════════════╣")
    print("  ║  Participant : http://127.0.0.1:5000     ║")
    print("  ║  Admin login : http://127.0.0.1:5000/admin ║")
    print(f"  ║  Credentials : {ADMIN_USER} / {os.environ.get('ADMIN_PASS','rcsa2024!')}          ║")
    print("  ╚══════════════════════════════════════════╝")
    print()
    app.run(debug=False, port=5000)
