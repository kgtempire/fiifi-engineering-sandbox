"""Synthetic wallet for the FEP proof of concept. Amounts are integer pesewas (never floats)."""
import sqlite3

def open_db(path=':memory:'):
    db = sqlite3.connect(path, isolation_level=None)
    db.execute('CREATE TABLE IF NOT EXISTS wallets (user_id INTEGER PRIMARY KEY, balance INTEGER NOT NULL DEFAULT 0)')
    return db

def balance(db, user_id):
    r = db.execute('SELECT balance FROM wallets WHERE user_id = ?', (user_id,)).fetchone()
    return r[0] if r else 0
