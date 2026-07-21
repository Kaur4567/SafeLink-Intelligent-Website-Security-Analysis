import sqlite3

connection = sqlite3.connect("safelink.db")
cursor = connection.cursor()

# Users Table
cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    email TEXT UNIQUE,
    password TEXT
)
""")

# Scan History Table
cursor.execute("""
CREATE TABLE IF NOT EXISTS history(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website TEXT,
    score INTEGER,
    result TEXT
)
""")

connection.commit()
connection.close()

print("Database Created Successfully")