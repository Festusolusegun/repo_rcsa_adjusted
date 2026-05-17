"""
wsgi.py — production entry point
Render / Railway / any WSGI host calls this instead of app.py
"""
from app import app, init_db

init_db()

if __name__ == "__main__":
    app.run()
