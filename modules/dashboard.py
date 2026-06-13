import sqlite3
from datetime import datetime

DB_NAME = "threat_intel.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS iocs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator TEXT UNIQUE,
        severity TEXT,
        sources TEXT,
        date_added TEXT
    )
    """)

    conn.commit()
    conn.close()

def save_ioc(indicator, severity, sources):
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    cur.execute("""
    INSERT OR REPLACE INTO iocs
    (indicator, severity, sources, date_added)
    VALUES (?, ?, ?, ?)
    """, (
        indicator,
        severity,
        sources,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()

def get_all_iocs():
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    cur.execute("SELECT indicator, severity, sources, date_added FROM iocs")
    rows = cur.fetchall()

    conn.close()
    return rows
