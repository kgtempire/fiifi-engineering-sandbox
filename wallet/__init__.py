"""Synthetic wallet for the FEP proof of concept. Amounts are integer pesewas (never floats)."""
import sqlite3

def open_db(path=':memory:'):
    db = sqlite3.connect(path, isolation_level=None)
    db.execute('CREATE TABLE IF NOT EXISTS wallets (user_id INTEGER PRIMARY KEY, balance INTEGER NOT NULL DEFAULT 0)')
    return db

def balance(db, user_id):
    r = db.execute('SELECT balance FROM wallets WHERE user_id = ?', (user_id,)).fetchone()
    return r[0] if r else 0

def top_up(db, user_id, amount, provider_ref):
    """Credits a wallet after the payment provider confirms a top-up. provider_ref is the provider's unique transaction reference."""
    db.execute('INSERT OR IGNORE INTO wallets (user_id, balance) VALUES (?, 0)', (user_id,))
    db.execute('UPDATE wallets SET balance = balance + ? WHERE user_id = ?', (amount, user_id))
    return balance(db, user_id)
