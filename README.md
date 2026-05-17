# RCSA — Response Consistency Study App v3

Production-hardened Flask application for collecting structured
questionnaire responses with full behavioural metadata.

---

## Quick Start

```bash
python -m venv venv
source venv/bin/activate       # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

| URL | Purpose |
|-----|---------|
| http://127.0.0.1:5000 | Participant entry point |
| http://127.0.0.1:5000/admin | Researcher dashboard (login required) |

Default credentials: `admin` / `rcsa2024!`

---

## Environment Variables

Always set these in production:

```bash
export SECRET_KEY="long-random-string-here"
export ADMIN_USER="yourname"
export ADMIN_PASS="your-strong-password"
```

---

## What Was Fixed (v2 → v3)

| # | Issue | Fix |
|---|-------|-----|
| CRIT-1 | `url_for('index')` with no `index` route → crashes | `index()` route defined; redirects to `consent` |
| CRIT-2 | `finish()` route was cut off / incomplete | Fully implemented: updates DB, clears autosave, sets session flag |
| CRIT-3 | `ON CONFLICT` SQLite upsert — version compatibility | Replaced with explicit SELECT → UPDATE/INSERT pattern |
| CRIT-4 | Raw SHA-256 password hashing | Replaced with `werkzeug.security` PBKDF2-HMAC |
| CRIT-5 | No HTTPS enforcement note | Documented; add reverse proxy (nginx) for production |

---

## Security Features

- **CSRF protection** on all forms (Flask-WTF)
- **Server-side sessions** via Flask-Session (filesystem)
- **Flask-Login** admin authentication with PBKDF2 password hashing
- **Duplicate participation prevention** — session flag + browser fingerprint
- **Input sanitisation** — `markupsafe.escape()` + 5,000 char cap
- **Request size cap** — 2 MB max per request
- **Back-navigation blocked** — JS `history.pushState` guard

---

## Research Features

- **30 core questions** across 4 sections (A/B/C/D)
- **2 embedded attention checks** at ~33% and ~67% of survey
- **8 semantic pairs** with ≥ 8-position gap enforcement
- **Behavioural telemetry**: response_time_ms, edit_count, backspace_count, answer_length
- **AJAX autosave** every 8 seconds — no data lost on disconnects
- **Attention pass/fail** scored and stored per participant

---

## Database Schema

### `participants`
| Column | Purpose |
|--------|---------|
| participant_id | 8-char anonymous ID |
| condition_group | truthful / deceptive |
| started_at / completed_at | ISO timestamps |
| completed | 0 or 1 |
| question_order | JSON array of question IDs |
| browser_fp | Browser fingerprint (anti-duplicate) |
| ip_hash | Hashed IP (optional fraud check) |
| attention_pass | 1 = all checks passed |
| attention_fails | Count of failed attention checks |

### `responses`
| Column | ML Use |
|--------|--------|
| condition_group | **Training label** |
| pair_id | Links semantic pairs for similarity scoring |
| is_attention_check | Filter these out for ML |
| attention_correct | Validity flag |
| answer_text | NLP / embedding features |
| response_time_ms | Cognitive load feature |
| edit_count | Hesitation feature |
| backspace_count | Uncertainty feature |
| answer_length | Verbosity feature |

---

## Data Exports

| Route | Contents |
|-------|----------|
| `/admin/export/full` | All responses + participant metadata |
| `/admin/export/pairs` | Semantic-pair responses only (NLP pipeline) |
| `/admin/export/valid` | Completed + attention-passed participants only |

---

## ML Pipeline (Next Steps)

### Step 1 — Semantic similarity
```python
from sentence_transformers import SentenceTransformer
from sklearn.metrics.pairwise import cosine_similarity
import pandas as pd

df    = pd.read_csv("exports/pairs_*.csv")
model = SentenceTransformer("all-MiniLM-L6-v2")

for pid in df['participant_id'].unique():
    for pair in range(1, 9):
        rows = df[(df['participant_id']==pid) & (df['pair_id']==pair)]
        if len(rows) == 2:
            embs = model.encode(rows['answer_text'].tolist())
            sim  = cosine_similarity([embs[0]], [embs[1]])[0][0]
            # Low similarity → inconsistency signal
```

### Step 2 — Contradiction detection (NLI)
```python
from transformers import pipeline
nli = pipeline("zero-shot-classification", model="roberta-large-mnli")
```

### Step 3 — Feature engineering
```python
HEDGES = {'maybe','probably','i think','sort of','kind of','perhaps','not sure'}

df['hedge_score']     = df['answer_text'].apply(lambda t: sum(1 for h in HEDGES if h in t.lower()))
df['latency_var']     = df.groupby('participant_id')['response_time_ms'].transform('var')
df['edit_rate']       = df['edit_count'] / df['answer_length'].clip(lower=1)
df['backspace_rate']  = df['backspace_count'] / df['answer_length'].clip(lower=1)
```

### Step 4 — XGBoost classifier
```python
from xgboost import XGBClassifier
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import roc_auc_score

features  = ['avg_similarity','latency_var','hedge_score','edit_rate','backspace_rate']
X = df_agg[features]
y = (df_agg['condition_group'] == 'deceptive').astype(int)
groups = df_agg['participant_id']

cv    = StratifiedGroupKFold(n_splits=5)
model = XGBClassifier(n_estimators=200, learning_rate=0.05, max_depth=4, random_state=42)
```

---

## Sample Size Targets

| Stage | N |
|-------|---|
| Pilot | 50–100 |
| ML prototype | 200–500 |
| Publication-grade | 800+ |

---

## Production Deployment Checklist

- [ ] Set `SECRET_KEY`, `ADMIN_USER`, `ADMIN_PASS` in environment
- [ ] Place behind nginx with SSL certificate (Let's Encrypt)
- [ ] Set `SESSION_COOKIE_SECURE = True` in app config
- [ ] Set `SESSION_COOKIE_SAMESITE = "Lax"`
- [ ] Migrate SQLite → PostgreSQL for >50 concurrent users
- [ ] Obtain IRB / ethics committee approval before live data collection
- [ ] Back up `study.db` and `flask_session/` regularly

---

## Ethical Positioning

This system must **never** be described as a "lie detector".

✅ Use: "response inconsistency analysis", "behavioural-semantic credibility assessment",
"structured response stability modelling"

❌ Avoid: "lie detection", "knowing truth", "human polygraph"

Output is an **inconsistency probability score**, not a determination of truth or deception.
Always require human interpretation. Never use alone for hiring, legal, or disciplinary decisions.
