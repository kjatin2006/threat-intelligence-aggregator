import sqlite3

conn = sqlite3.connect("cyber.db")

cursor = conn.cursor()

# Investigations Table
cursor.execute("""
CREATE TABLE IF NOT EXISTS investigations(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url TEXT,
    domain TEXT,
    registrar TEXT,
    creation_date TEXT,
    expiration_date TEXT,
    scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
""")

# Evidence Table
cursor.execute("""
CREATE TABLE IF NOT EXISTS evidence(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER,
    evidence_type TEXT,
    evidence_value TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
""")

conn.commit()
conn.close()

print("Database initialized successfully!")
