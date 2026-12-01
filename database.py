import sqlite3

connection = sqlite3.connect("safelink.db")
cursor = connection.cursor()

# Users Table
cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL
)
""")

# Scan History Table
cursor.execute("""
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    website TEXT NOT NULL,
    score INTEGER NOT NULL,
    status TEXT NOT NULL
)
""")

connection.commit()
connection.close()

print("Database Created Successfully")