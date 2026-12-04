"""Operator-funded service credits; not deposits, transferable money, or seller settlement."""
import time,sqlite3

def configure(db):
 db.executescript('''CREATE TABLE IF NOT EXISTS credit_accounts(owner TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK(balance>=0));
 CREATE TABLE IF NOT EXISTS credit_entries(ref TEXT PRIMARY KEY, owner TEXT NOT NULL, delta INTEGER NOT NULL, kind TEXT NOT NULL, created INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS credit_owner ON credit_entries(owner,created);'''); db.commit()
def balance(db,owner):
 row=db.execute('SELECT balance FROM credit_accounts WHERE owner=?',(owner,)).fetchone(); return row[0] if row else 0
def grant(db,owner,amount,ref):
 if type(amount) is not int or not 0<amount<=100_000_000 or not ref or len(ref)>128: raise ValueError('Invalid grant')
 with db:
  db.execute('INSERT INTO credit_entries VALUES(?,?,?,?,?)',('grant:'+ref,owner,amount,'grant',int(time.time())))
  db.execute('INSERT INTO credit_accounts VALUES(?,?) ON CONFLICT(owner) DO UPDATE SET balance=balance+excluded.balance',(owner,amount))
def debit(db,owner,amount,obj):
 # caller owns transaction; debit and object reservation must commit together
 if db.execute('UPDATE credit_accounts SET balance=balance-? WHERE owner=? AND balance>=?',(amount,owner,amount)).rowcount!=1: return False
 db.execute('INSERT INTO credit_entries VALUES(?,?,?,?,?)',('charge:'+obj,owner,-amount,'charge',int(time.time())))
 return True
def charged(db,obj,owner):
 row=db.execute('SELECT delta FROM credit_entries WHERE ref=? AND owner=? AND kind=?',('charge:'+obj,owner,'charge')).fetchone(); return -row[0] if row else 0
