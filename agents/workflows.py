"""Capability-scoped workflows. No plaintext payloads or outbound network calls."""
import base64, json, time
from fastapi import Request
from fastapi.responses import HTMLResponse
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MODES={'workspace','mailbox','task','collection','upload','bidding','approval','quorum','escrow','checkin','identity','signature'}
PARTICIPANT={'workspace','mailbox','task','collection','upload','bidding','approval','quorum','escrow','signature'}
APPEND={'workspace','mailbox','collection','upload','bidding'}
DECISION={'approval','quorum','escrow'}

def configure(db):
 db.executescript('''CREATE TABLE IF NOT EXISTS workflow_events(id INTEGER PRIMARY KEY AUTOINCREMENT, object_id TEXT NOT NULL, actor TEXT NOT NULL, idem TEXT NOT NULL, action TEXT NOT NULL, body TEXT NOT NULL, receipt TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(object_id,actor,idem)); CREATE INDEX IF NOT EXISTS workflow_events_object ON workflow_events(object_id,id);'''); db.commit()

def fields(mode):
 f={}
 if mode in PARTICIPANT: f['participant_sha256s']={'type':'array','minItems':1,'maxItems':16,'uniqueItems':True,'items':{'type':'string','pattern':'^[0-9a-f]{64}$'}}
 if mode in {'task','escrow','checkin'}: f['envelope']={'type':'object','properties':{'alg':{'const':'A256GCM'},'nonce':{'type':'string'},'ciphertext':{'type':'string'}},'required':['alg','nonce','ciphertext'],'additionalProperties':False}
 if mode in {'approval','quorum','escrow','signature'}: f['sha256']={'type':'string','pattern':'^[0-9a-f]{64}$'}
 if mode in {'approval','quorum','escrow'}: f['summary']={'type':'string','minLength':1,'maxLength':500}
 if mode in {'quorum','escrow'}: f['threshold']={'type':'integer','minimum':1,'maximum':16}
 if mode in {'escrow','checkin'}: f['capability_sha256']={'type':'string','pattern':'^[0-9a-f]{64}$'}
 if mode in {'checkin','bidding'}: f['deadline']={'type':'integer','description':'Unix seconds, before expiry'}
 if mode in {'identity','signature'}: f['public_key']={'type':'string','description':'Base64 Ed25519 public key'}
 if mode=='identity': f['signature']={'type':'string','description':'Base64 signature over UTF-8 innernet-identity-v1:<owner token SHA-256>:<public_key>'}
 return f

def prepare(mode,b,now,ttl,who,*,text,HEX,integer,ciphertext,fail):
 f=fields(mode)
 if set(b)-set(f)-{'ttl_seconds'} or set(f)-set(b): fail(422,'Unexpected or missing workflow fields')
 p={}; cap=None; at=now
 if mode in PARTICIPANT:
  vals=b['participant_sha256s']
  if not isinstance(vals,list) or not 1<=len(vals)<=16: fail(422,'One to sixteen participant capability digests required')
  vals=[text(v,HEX) for v in vals]
  if len(set(vals))!=len(vals) or who in vals: fail(422,'Distinct non-owner participant capabilities required')
  if mode in {'task','approval','signature'} and len(vals)!=1: fail(422,'Exactly one participant required')
  p['participant_sha256s']=vals
 if 'envelope' in f: p['envelope']=ciphertext(b['envelope'])
 if 'sha256' in f: p['sha256']=text(b['sha256'],HEX)
 if 'summary' in f:
  v=b['summary']
  if not isinstance(v,str) or not 1<=len(v)<=500 or not v.strip(): fail(422,'Public approval summary required (1–500 characters)')
  p['summary']=v
 if 'threshold' in f: p['threshold']=integer(b['threshold'],1,len(p['participant_sha256s']))
 if mode=='approval': p['threshold']=1
 if 'capability_sha256' in f:
  cap=text(b['capability_sha256'],HEX)
  if cap==who or cap in p.get('participant_sha256s',[]): fail(422,'Separate recipient capability required')
 if 'deadline' in f: p['deadline']=integer(b['deadline'],now+1,now+ttl-1)
 if 'public_key' in f:
  v=b['public_key']; validate_key(v,fail); p['public_key']=v
 if mode=='identity':
  message=('innernet-identity-v1:'+who+':'+p['public_key']).encode()
  verify(p['public_key'],b['signature'],message,fail); p['signature']=b['signature']; p['owner_commitment']=who
 return p,now+ttl,at,cap

def validate_key(v,fail):
 try:
  if not isinstance(v,str) or len(v)!=44: raise ValueError()
  raw=base64.b64decode(v,validate=True)
  if base64.b64encode(raw).decode()!=v: raise ValueError()
  return Ed25519PublicKey.from_public_bytes(raw)
 except Exception: fail(422,'Invalid Ed25519 public key')

def verify(pub,sig,message,fail):
 k=validate_key(pub,fail)
 try:
  if not isinstance(sig,str) or len(sig)!=88: raise ValueError()
  k.verify(base64.b64decode(sig,validate=True),message)
 except Exception: fail(422,'Invalid Ed25519 signature')

def install(app,db,lock,*,owner,text,LABEL,fail,ciphertext,signed,canon,sha,fetch):
 def load(obj,actor):
  row=db.execute("SELECT * FROM objects WHERE id=? AND state='active' AND expires>?",(obj,int(time.time()))).fetchone()
  if not row or row['mode'] not in MODES: fail(404,'Workflow not found')
  p=json.loads(row['body']); isowner=actor==row['owner']
  if not isowner and actor not in p.get('participant_sha256s',[]): fail(404,'Workflow not found')
  return row,p,isowner
 def events(obj): return db.execute('SELECT * FROM workflow_events WHERE object_id=? ORDER BY id',(obj,)).fetchall()
 def state(row,p,ev):
  mode=row['mode']; now=int(time.time()); acts=[e['action'] for e in ev]
  if mode in DECISION:
   if acts.count('approve')>=p['threshold']: return 'approved'
   if acts.count('reject')>len(p['participant_sha256s'])-p['threshold']: return 'rejected'
   return 'pending'
  if mode=='task': return 'completed' if 'complete' in acts else 'accepted' if 'accept' in acts else 'pending'
  if mode=='signature': return 'signed' if 'sign' in acts else 'pending'
  if mode=='checkin': return 'released' if now>=p['deadline'] else 'armed'
  if 'close' in acts or (mode=='bidding' and now>=p['deadline']): return 'closed'
  return 'open'
 def display(row,p,ev,isowner,actor):
  status=state(row,p,ev); mode=row['mode']
  data={k:v for k,v in p.items() if k not in {'participant_sha256s','envelope','owner_commitment'}}
  if mode=='task' or (isowner and mode in {'escrow','checkin'}): data['envelope']=p['envelope']
  if mode=='identity': data['owner_commitment']=p['owner_commitment']
  if isowner: data['participant_sha256s']=p.get('participant_sha256s',[])
  visible=[]
  for e in ev:
   if mode=='bidding' and status!='closed' and e['actor']!=actor: continue
   if not isowner and mode not in {'workspace','task'} and e['actor']!=actor: continue
   visible.append({'action':e['action'],'data':json.loads(e['body']),'receipt':json.loads(e['receipt']),'created_at':e['created']})
  return {'id':row['id'],'operation':row['op'],'status':status,'data':data,'events':visible,'expires_at':row['expires']}
 @app.get('/v1/workflows/{obj}')
 def get_workflow(obj:str,r:Request):
  actor=owner(r)
  with lock:
   row,p,isowner=load(obj,actor); return display(row,p,events(obj),isowner,actor)
 @app.post('/v1/workflows/{obj}/actions/{action}')
 def act(obj:str,action:str,b:dict,r:Request):
  actor=owner(r); idem=text(getattr(r.state,'idem',None) or r.headers.get('idempotency-key',''),LABEL)
  with lock,db:
   row,p,isowner=load(obj,actor); mode=row['mode']; ev=events(obj); now=int(time.time()); status=state(row,p,ev)
   old=next((e for e in ev if e['actor']==actor and e['idem']==idem),None)
   # Store fingerprint separately in signed receipt, so replay never mutates state.
   fp=sha(canon([action,b]))
   if old:
    rec=json.loads(old['receipt']);
    if rec['record']['request_sha256']!=fp: fail(409,'Idempotency key reused')
    return {'receipt':rec,'status':status}
   payload={}
   if action=='append' and mode in APPEND:
    if status!='open' or (isowner and mode not in {'workspace','mailbox'}): fail(409,'Submission not allowed')
    if set(b)!={'envelope'}: fail(422,'Encrypted envelope required')
    payload={'envelope':ciphertext(b['envelope'])}
    if mode in {'upload','bidding'} and any(e['actor']==actor and e['action']=='append' for e in ev): fail(409,'One submission per participant')
   elif action=='close' and mode in APPEND and isowner:
    if b or status!='open': fail(409,'Cannot close workflow')
    if mode=='bidding': fail(409,'Bidding closes at the published deadline only')
   elif action in {'approve','reject'} and mode in DECISION and not isowner:
    if b or status!='pending' or any(e['actor']==actor for e in ev): fail(409,'Decision not allowed')
   elif mode=='task' and not isowner and action in {'accept','complete'}:
    if action=='accept':
     if b or status!='pending': fail(409,'Task cannot be accepted')
    else:
     if status!='accepted' or set(b)!={'envelope'}: fail(409,'Accepted task and encrypted result required')
     payload={'envelope':ciphertext(b['envelope'])}
   elif mode=='signature' and not isowner and action=='sign':
    if status!='pending' or set(b)!={'signature'}: fail(409,'Signature not allowed')
    msg=('innernet-document-v1:'+obj+':'+p['sha256']).encode(); verify(p['public_key'],b['signature'],msg,fail); payload={'signature':b['signature']}
   elif mode=='checkin' and isowner and action=='check_in':
    if status!='armed' or set(b)!={'deadline'} or type(b['deadline']) is not int or not p['deadline']<b['deadline']<row['expires']: fail(409,'New deadline must extend an armed check-in within expiry')
    p['deadline']=b['deadline']; payload={'deadline':b['deadline']}
   else: fail(403,'Action not authorized for workflow')
   if len(ev)>=128: fail(429,'Workflow event quota exceeded')
   # Bound event storage globally and per workflow owner, including participant writes.
   db.execute('DELETE FROM workflow_events WHERE NOT EXISTS (SELECT 1 FROM objects o WHERE o.id=workflow_events.object_id AND o.expires>?)',(now,))
   for where,args,cap in [('1=1',(),128*1048576),('o.owner=?',(row['owner'],),8*1048576)]:
    total=db.execute('SELECT coalesce(sum(length(e.body)+length(e.receipt)),0) FROM workflow_events e JOIN objects o ON o.id=e.object_id WHERE '+where,args).fetchone()[0]
    if total+len(canon(payload))+2048>cap: fail(429,'Workflow storage quota exceeded')
   receipt=signed({'workflow_id':obj,'actor_commitment':actor,'action':action,'request_sha256':fp,'issued_at':now,'payload_sha256':sha(canon(payload)),'subject_sha256':p.get('sha256')})
   db.execute('INSERT INTO workflow_events(object_id,actor,idem,action,body,receipt,created) VALUES(?,?,?,?,?,?,?)',(obj,actor,idem,action,json.dumps(payload),json.dumps(receipt),now))
   if mode=='checkin': db.execute('UPDATE objects SET body=? WHERE id=?',(json.dumps(p),obj))
   return {'receipt':receipt,'status':state(row,p,events(obj))}
 @app.get('/v1/identities/{obj}')
 def identity(obj:str):
  with lock:
   row=db.execute("SELECT body,expires FROM objects WHERE id=? AND mode='identity' AND state='active' AND expires>?",(obj,int(time.time()))).fetchone()
   if not row: fail(404,'Identity not found')
   return {'id':obj,'data':json.loads(row['body']),'expires_at':row['expires'],'assurance':'Self-asserted Ed25519 proof of possession; not verified legal identity'}
 @app.get('/approve/{obj}',response_class=HTMLResponse,include_in_schema=False)
 def approval_page(obj:str):
  # No capability in URL query, no third-party resources. Explicit human click required.
  if len(obj)!=64 or any(c not in '0123456789abcdef' for c in obj): fail(404,'Not found')
  html='''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>INNERNET Approval</title><style>body{background:#090909;color:#eee;font:16px system-ui;max-width:580px;margin:12vh auto;padding:24px}button{padding:12px 24px;margin:8px 8px 8px 0;border:1px solid #777;background:#181818;color:white;border-radius:5px}pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#bbb}</style><h2>INNERNET / Approval</h2><p id="summary">Loading request…</p><pre id="digest"></pre><p>Verify the requested action and digest with the sender. Your decision is recorded against this capability, not your legal identity.</p><button id="yes" disabled>Approve</button><button id="no" disabled>Reject</button><p id="status" role="status"></p><script>const id=location.pathname.split('/').pop(), cap=location.hash.slice(1);history.replaceState(null,'',location.pathname);const h={Authorization:'Bearer '+cap},s=document.getElementById('status'),a=document.getElementById('yes'),b=document.getElementById('no');let key=crypto.randomUUID();async function load(){const r=await fetch('../v1/workflows/'+id,{headers:h,credentials:'omit'});if(!r.ok)throw Error('Request unavailable');const x=await r.json();if(!['request_human_approval','request_multi_party_approval','create_conditional_escrow'].includes(x.operation))throw Error('Not an approval');document.getElementById('summary').textContent=x.data.summary;document.getElementById('digest').textContent='SHA-256: '+x.data.sha256;s.textContent=x.status;a.disabled=b.disabled=x.status!=='pending'}async function choose(action){a.disabled=b.disabled=true;try{const r=await fetch('../v1/workflows/'+id+'/actions/'+action,{method:'POST',credentials:'omit',headers:{...h,'Content-Type':'application/json','Idempotency-Key':key},body:'{}'});if(!r.ok)throw Error('Decision not confirmed; contact sender');s.textContent='Decision recorded: '+(await r.json()).status}catch(e){s.textContent=e.message}}a.onclick=()=>choose('approve');b.onclick=()=>choose('reject');load().catch(e=>s.textContent=e.message)</script></html>'''
  return HTMLResponse(html,headers={'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",'Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'})
 def can_redeem(row):
  mode=row['mode']; p=json.loads(row['body'])
  if mode=='escrow': return state(row,p,events(row['id']))=='approved'
  if mode=='checkin': return state(row,p,[])=='released'
  return mode not in MODES
 return can_redeem,get_workflow,act,identity
