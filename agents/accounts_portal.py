"""Independent self-service agent accounts; no legacy account or provider mutations."""
import hashlib, os, re, secrets, time
from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pathlib import Path
import credits

def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def make(prefix): return prefix+secrets.token_urlsafe(32)
def enabled(): return os.getenv('AGENT_SELF_SERVICE_ENABLED','false').lower()=='true'
def configure(db):
 db.executescript('''CREATE TABLE IF NOT EXISTS portal_accounts(id TEXT PRIMARY KEY, secret_hash TEXT UNIQUE NOT NULL, created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS portal_agents(id TEXT PRIMARY KEY, account TEXT NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS portal_keys(id TEXT PRIMARY KEY, agent TEXT NOT NULL, secret_hash TEXT UNIQUE NOT NULL, scope TEXT NOT NULL, budget INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS portal_agents_account ON portal_agents(account);
 CREATE INDEX IF NOT EXISTS portal_keys_agent ON portal_keys(agent);'''); db.commit()
def root(db,r):
 raw=r.headers.get('authorization','').removeprefix('Bearer ')
 if not raw.startswith('ina_'): raise HTTPException(401,'Account recovery credential required')
 row=db.execute('SELECT id FROM portal_accounts WHERE secret_hash=?',(digest(raw),)).fetchone()
 if not row: raise HTTPException(401,'Invalid account credential')
 return row[0]
def managed(db,raw):
 if not raw.startswith('ink_'): return None
 row=db.execute('SELECT * FROM portal_keys WHERE secret_hash=? AND revoked=0',(digest(raw),)).fetchone()
 if not row: raise HTTPException(401,'Invalid or revoked agent key')
 return dict(row)
def debit_budget(db,r,amount):
 k=getattr(r.state,'managed_key',None)
 if k and db.execute('UPDATE portal_keys SET spent=spent+? WHERE id=? AND revoked=0 AND scope=\'write\' AND spent+?<=budget',(amount,k['id'],amount)).rowcount!=1: raise HTTPException(403,'Agent key spending limit reached or key revoked')
def install(app,db,lock):
 @app.get('/v1/onboarding')
 def onboarding(): return {'registration_enabled':enabled(),'free_credits':False,'account_recovery':'Save recovery credential offline; no reset service','agent_key_billing':'credit only; separate funding keys can buy credits'}
 @app.post('/v1/accounts/register')
 def register(body:dict):
  if not enabled(): raise HTTPException(503,'Self-service registration disabled')
  if body: raise HTTPException(422,'Empty JSON object required')
  with lock,db:
   if db.execute('SELECT count(*) FROM portal_accounts').fetchone()[0]>=int(os.getenv('AGENT_MAX_ACCOUNTS','1000')): raise HTTPException(429,'Account capacity reached')
   if db.execute('SELECT count(*) FROM portal_accounts WHERE created>?',(int(time.time())-3600,)).fetchone()[0]>=int(os.getenv('AGENT_SIGNUPS_PER_HOUR','20')): raise HTTPException(429,'Registration rate limit reached')
   account=secrets.token_hex(16); secret=make('ina_');db.execute('INSERT INTO portal_accounts VALUES(?,?,?)',(account,digest(secret),int(time.time())))
  return {'account_id':account,'recovery_credential':secret,'warning':'Save offline now. Cannot be retrieved or reset.'}
 @app.get('/v1/accounts/me')
 def profile(r:Request):
  with lock:
   account=root(db,r); rows=db.execute('SELECT * FROM portal_agents WHERE account=? ORDER BY created',(account,)).fetchall()
   return {'account_id':account,'agents':[{'id':a['id'],'label':a['label'],'balance_microusdc':credits.balance(db,a['id']),'requests':db.execute('SELECT count(*) FROM requests WHERE owner=?',(a['id'],)).fetchone()[0],'keys':[dict(k) for k in db.execute('SELECT id,scope,budget,spent,revoked,created FROM portal_keys WHERE agent=? ORDER BY created',(a['id'],))]} for a in rows]}
 @app.post('/v1/accounts/agents')
 def agent(body:dict,r:Request):
  label=body.get('label');
  if set(body)!={'label'} or not isinstance(label,str) or not re.fullmatch(r'[A-Za-z0-9 ._-]{1,64}',label): raise HTTPException(422,'Invalid agent label')
  with lock,db:
   account=root(db,r)
   if db.execute('SELECT count(*) FROM portal_agents WHERE account=?',(account,)).fetchone()[0]>=20: raise HTTPException(429,'Agent limit reached')
   aid=secrets.token_hex(32);db.execute('INSERT INTO portal_agents VALUES(?,?,?,?)',(aid,account,label,int(time.time())))
  return {'id':aid,'label':label}
 def own_agent(r,aid):
  a=root(db,r)
  if not db.execute('SELECT 1 FROM portal_agents WHERE id=? AND account=?',(aid,a)).fetchone(): raise HTTPException(404,'Agent not found')
 @app.post('/v1/accounts/agents/{aid}/keys')
 def issue(aid:str,body:dict,r:Request):
  scope=body.get('scope'); budget=body.get('budget_microusdc',0)
  if set(body)-{'scope','budget_microusdc'} or scope not in ('read','write','fund') or type(budget) is not int or not 0<=budget<=100_000_000 or (scope!='write' and budget!=0): raise HTTPException(422,'Invalid scope or lifetime budget')
  with lock,db:
   own_agent(r,aid)
   if db.execute('SELECT count(*) FROM portal_keys WHERE agent=?',(aid,)).fetchone()[0]>=100: raise HTTPException(429,'Key history limit reached')
   k=secrets.token_hex(16); raw=make('ink_');db.execute('INSERT INTO portal_keys VALUES(?,?,?,?,?,0,0,?)',(k,aid,digest(raw),scope,budget,int(time.time())))
  return {'id':k,'api_key':raw,'scope':scope,'budget_microusdc':budget,'warning':'Shown once. Store securely.'}
 @app.delete('/v1/accounts/agents/{aid}/keys/{kid}')
 def revoke(aid:str,kid:str,r:Request):
  with lock,db:
   own_agent(r,aid)
   if not db.execute('UPDATE portal_keys SET revoked=1 WHERE id=? AND agent=?',(kid,aid)).rowcount: raise HTTPException(404,'Key not found')
  return {'revoked':True}
 @app.get('/console',response_class=HTMLResponse,include_in_schema=False)
 def console():
  return HTMLResponse(Path(__file__).with_name('console.html').read_text(),headers={'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",'Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'})
 @app.get('/console.js',include_in_schema=False)
 def js(): return Response(Path(__file__).with_name('console.js').read_text(),media_type='application/javascript')
 @app.get('/console.css',include_in_schema=False)
 def css(): return Response(Path(__file__).with_name('console.css').read_text(),media_type='text/css')
