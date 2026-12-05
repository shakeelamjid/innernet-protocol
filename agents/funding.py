import live_activity
"""Explicit x402 purchase of non-transferable service credits. Single-worker DB lock."""
import os, json, secrets, time
from fastapi import Request
from fastapi.responses import JSONResponse
from payments import b64,unb64,Payments
import settlement_journal as journal
import credits

MIN=100_000; MAX=100_000_000

def enabled_for(pay):
 return os.getenv('AGENT_TOPUPS_ENABLED','false').lower()=='true' and (not isinstance(pay,Payments) or pay.enabled)

def configure(db):
 db.executescript('''CREATE TABLE IF NOT EXISTS credit_topups(id TEXT PRIMARY KEY, owner TEXT NOT NULL, idem TEXT NOT NULL, amount INTEGER NOT NULL, payment TEXT NOT NULL UNIQUE, state TEXT NOT NULL, result TEXT, UNIQUE(owner,idem));
 CREATE INDEX IF NOT EXISTS credit_topup_owner ON credit_topups(owner);'''); db.commit()

def install(app,db,lock,*,owner,fail,text,LABEL,canon,sha,signed,pay,available,origin):
 enabled=enabled_for(pay)
 def status(row):
  return journal.status(db,row['id'],row['state'],row['result'])
 def finish(row):
  with lock,db:
   current=db.execute('SELECT * FROM credit_topups WHERE id=?',(row['id'],)).fetchone()
   j=journal.get(db,row['id'])
   if current['state']=='done': return JSONResponse(json.loads(current['result']),headers={'PAYMENT-RESPONSE':b64(json.loads(j['settlement']))})
   if not j or j['state']!='confirmed': fail(409,'Funding pending; do not submit another payment')
   req=json.loads(j['requirements']); settled=json.loads(j['settlement'])
   if not journal.valid(settled,req) or int(req['amount'])!=current['amount']: fail(503,'Invalid confirmation')
   try: db.execute('INSERT INTO transactions VALUES(?,?)',(req['network'],settled['transaction']))
   except Exception as e:
    import sqlite3
    if isinstance(e,sqlite3.IntegrityError): fail(409,'Transaction already used; operator review required')
    raise
   db.execute('INSERT INTO credit_entries VALUES(?,?,?,?,?)',('topup:'+row['id'],row['owner'],row['amount'],'topup',int(time.time())))
   db.execute('INSERT INTO credit_accounts VALUES(?,?) ON CONFLICT(owner) DO UPDATE SET balance=balance+excluded.balance',(row['owner'],row['amount']))
   result={'id':row['id'],'funded_microusdc':row['amount'],'balance_after_microusdc':credits.balance(db,row['owner']),'receipt':signed({'id':row['id'],'operation':'fund_service_credits','amount_microusdc':row['amount'],'network':req['network'],'transaction':settled['transaction'],'issued_at':int(time.time())})}
   db.execute("UPDATE credit_topups SET state='done',result=? WHERE id=?",(json.dumps(result),row['id'])); journal.applied(db,row['id'])
  return JSONResponse(result,headers={'PAYMENT-RESPONSE':b64(settled)})
 @app.get('/v1/credits/funding-options')
 def options(): return {'enabled':enabled,'minimum_microusdc':MIN,'maximum_microusdc':MAX,'type':'nontransferable service credits','live_settlement_verified':False}
 @app.get('/v1/credits/topups/{idem}')
 @app.get('/mcp/funding/{idem}')
 def lookup(idem:str,r:Request):
  who=owner(r); text(idem,LABEL)
  with lock:
   row=db.execute('SELECT * FROM credit_topups WHERE owner=? AND idem=?',(who,idem)).fetchone()
   if not row: fail(404,'Funding request not found')
   return status(row)
 @app.post('/v1/credits/topups')
 @app.post('/mcp/funding')
 def topup(body:dict,r:Request):
  who=owner(r); idem=text(r.headers.get('idempotency-key',''),LABEL); live_activity.correlate(r,who,idem,'fund_service_credits')
  if r.url.path=='/mcp/funding' and (not getattr(r.state,'oauth_owner',None) or 'agents:write' not in r.state.scopes): fail(403,'OAuth agents:write required')
  amount=body.get('amount_microusdc')
  if set(body)!={'amount_microusdc'} or type(amount) is not int or not MIN<=amount<=MAX: fail(422,'Funding amount must be 0.10–100 USDC in integer micro-USDC')
  live_activity.note(r,quote_microusdc=amount,billing='x402',phase='validating')
  with lock:
   old=db.execute('SELECT * FROM credit_topups WHERE owner=? AND idem=?',(who,idem)).fetchone()
   if old:
    if old['amount']!=amount: fail(409,'Idempotency key reused with different amount')
    live_activity.note(r,journal_id=old['id'],replay=1)
    return finish(old)
  if not enabled: fail(503,'Credit funding disabled')
  accepts=available(amount)
  if not accepts: fail(503,'No payment network available')
  q={'x402Version':2,'resource':{'url':origin+r.url.path,'description':'Purchase nontransferable INNERNET service credits','mimeType':'application/json'},'accepts':accepts}
  sig=r.headers.get('payment-signature')
  if not sig: return JSONResponse(q,402,headers={'PAYMENT-REQUIRED':b64(q)})
  if len(sig)>65536: fail(400,'Payment header too large')
  try:
   p=unb64(sig); req=next(a for a in accepts if a==p['accepted'])
   if p['x402Version']!=2 or p['resource']['url']!=q['resource']['url'] or not isinstance(p['payload'],dict): raise ValueError()
  except (ValueError,KeyError,StopIteration,TypeError,AttributeError): fail(402,'Payment does not match quote')
  try: verified=pay.verify(p,req)
  except Exception: fail(503,'Payment verification unavailable')
  if verified.get('isValid') is not True: fail(402,'Payment verification failed')
  obj=secrets.token_hex(32); ph=sha(canon([req['network'],p['payload']]))
  with lock,db:
   if db.execute('SELECT 1 FROM credit_topups WHERE (owner=? AND idem=?) OR payment=?',(who,idem,ph)).fetchone() or db.execute('SELECT 1 FROM requests WHERE payment=?',(ph,)).fetchone() or db.execute('SELECT 1 FROM delivery_purchases WHERE payment=?',(ph,)).fetchone(): fail(409,'Payment or request already reserved; retry original key')
   if db.execute('SELECT count(*) FROM credit_topups').fetchone()[0]>=100000: fail(429,'Funding ledger quota reached; contact operator')
   db.execute('INSERT INTO credit_topups VALUES(?,?,?,?,?,?,?)',(obj,who,idem,amount,ph,'pending',None)); journal.reserve(db,obj,'credit_topup',req,ph)
  live_activity.note(r,journal_id=obj,phase='settling')
  try: settled=pay.settle(p,req)
  except Exception:
   with lock,db: journal.uncertain(db,obj)
   fail(503,'Settlement uncertain; contact operator, do not pay again')
  if not journal.valid(settled,req):
   with lock,db: journal.uncertain(db,obj,settled)
   fail(503,'Settlement not confirmed; operator review required')
  with lock,db: journal.confirm(db,obj,settled)
  with lock: row=db.execute('SELECT * FROM credit_topups WHERE id=?',(obj,)).fetchone()
  return finish(row)
 def recover():
  with lock: rows=db.execute("SELECT t.* FROM credit_topups t JOIN settlement_journal j ON t.id=j.id WHERE t.state='pending' AND j.state='confirmed'").fetchall()
  for row in rows:
   try: finish(row)
   except Exception:
    import logging
    logging.getLogger('innernet.recovery').exception('Confirmed credit activation failed; operator review required')
 return recover
