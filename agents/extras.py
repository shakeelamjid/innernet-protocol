import live_activity
"""Three isolated staging services. No provider payments or storage access."""
import base64, hashlib, http.client, ipaddress, json, os, re, secrets, socket, ssl, threading, time
from urllib.parse import urlsplit
from fastapi import Request
from fastapi.responses import JSONResponse
from payments import b64, unb64
import settlement_journal as journal
MODES={'custody','paid_delivery','webhook'}

def fields(mode):
 digest={'type':'string','pattern':'^[0-9a-f]{64}$'}
 env={'type':'object','properties':{'alg':{'const':'A256GCM'},'nonce':{'type':'string'},'ciphertext':{'type':'string'}},'required':['alg','nonce','ciphertext'],'additionalProperties':False}
 if mode=='custody': return {'threshold':{'type':'integer','minimum':2,'maximum':16},'shares':{'type':'array','minItems':2,'maxItems':16,'items':{'type':'object','properties':{'participant_sha256':digest,'envelope':env},'required':['participant_sha256','envelope'],'additionalProperties':False}}}
 if mode=='paid_delivery': return {'envelope':env,'buyer_sha256':digest,'seller_id':{'type':'string'},'amount_microusdc':{'type':'integer','minimum':1000,'maximum':100000000}}
 return {'destination_id':{'type':'string'}}

def config():
 # Operator-managed exact destinations, not caller URLs. Fail closed on bad config.
 sellers=json.loads(os.getenv('AGENT_DELIVERY_SELLERS_JSON') or '{}'); hooks=json.loads(os.getenv('AGENT_WEBHOOK_DESTINATIONS_JSON') or '{}')
 from payments import ASSETS
 for name,entry in sellers.items():
  if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,96}',name) or set(entry)!={'owner_sha256','addresses'} or not re.fullmatch('[0-9a-f]{64}',entry['owner_sha256']) or not entry['addresses']: raise ValueError('Invalid seller configuration')
  for net,addr in entry['addresses'].items():
   if net not in ASSETS or not re.fullmatch(r'0x[0-9a-fA-F]{40}' if net.startswith('eip155:') else r'[1-9A-HJ-NP-Za-km-z]{32,44}',addr) or addr.lower()=='0x'+'0'*40: raise ValueError('Invalid seller address')
 for name,entry in hooks.items():
  u=urlsplit(entry['url'])
  if set(entry)!={'owner_sha256','url'} or not re.fullmatch('[0-9a-f]{64}',entry['owner_sha256']) or u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment or u.port not in (None,443): raise ValueError('Invalid webhook destination')
 return sellers,hooks

def prepare(mode,b,now,ttl,who,*,text,HEX,LABEL,integer,ciphertext,fail,sellers,hooks):
 f=fields(mode)
 if set(b)-set(f)-{'ttl_seconds'} or set(f)-set(b): fail(422,'Unexpected or missing service fields')
 if mode=='custody':
  shares=b['shares'];
  if not isinstance(shares,list) or not 2<=len(shares)<=16: fail(422,'Two to sixteen shares required')
  threshold=integer(b['threshold'],2,len(shares)); out=[]
  for s in shares:
   if not isinstance(s,dict) or set(s)!={'participant_sha256','envelope'}: fail(422,'Invalid share')
   out.append({'participant_sha256':text(s['participant_sha256'],HEX),'envelope':ciphertext(s['envelope'])})
  ids=[s['participant_sha256'] for s in out]
  if len(set(ids))!=len(ids) or who in ids: fail(422,'Distinct non-owner participants required')
  p={'threshold':threshold,'shares':out}
 elif mode=='paid_delivery':
  seller=text(b['seller_id'],LABEL); buyer=text(b['buyer_sha256'],HEX); entry=sellers.get(seller)
  if not entry or entry['owner_sha256']!=who or buyer==who: fail(403,'Seller not authorized or invalid buyer')
  p={'seller_id':seller,'addresses':entry['addresses'],'buyer_sha256':buyer,'envelope':ciphertext(b['envelope']),'amount_microusdc':integer(b['amount_microusdc'],1000,100000000)}
 else:
  dest=text(b['destination_id'],LABEL); entry=hooks.get(dest)
  if not entry or entry['owner_sha256']!=who: fail(403,'Webhook destination not authorized')
  p={'destination_id':dest,'url':entry['url']}
 return p,now+ttl,now,None

def configure(db):
 db.executescript('''CREATE TABLE IF NOT EXISTS delivery_purchases(object_id TEXT PRIMARY KEY, buyer TEXT NOT NULL, idem TEXT NOT NULL, payment TEXT UNIQUE NOT NULL, state TEXT NOT NULL, settlement TEXT, result TEXT);
 CREATE TABLE IF NOT EXISTS webhook_queue(id TEXT PRIMARY KEY, object_id TEXT NOT NULL, idem TEXT NOT NULL, fingerprint TEXT NOT NULL, body TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL, next_at INTEGER NOT NULL, UNIQUE(object_id,idem));'''); db.commit()

def post_https(url,body):
 """No redirects, proxies, private addresses or DNS rebinding: connect to validated IP, verify TLS hostname."""
 u=urlsplit(url); host=u.hostname
 infos=socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)
 ips=[ipaddress.ip_address(i[4][0]) for i in infos]
 if not ips or any(not i.is_global or i.is_multicast for i in ips): raise ValueError('Non-public destination')
 class Pinned(http.client.HTTPSConnection):
  def connect(self): self.sock=self._context.wrap_socket(socket.create_connection((str(ips[0]),443),timeout=5),server_hostname=host)
 conn=Pinned(host,443,timeout=5,context=ssl.create_default_context())
 try:
  conn.request('POST',(u.path or '/')+('?' + u.query if u.query else ''),body=body,headers={'Content-Type':'application/json','User-Agent':'INNERNET-Webhook/0.3','Content-Length':str(len(body))}); r=conn.getresponse(); return 200<=r.status<300
 finally: conn.close()

def install(app,db,lock,*,owner,fail,text,LABEL,HEX,canon,sha,signed,pay,available,origin,hooks,sellers):
 def load(obj,mode):
  row=db.execute("SELECT * FROM objects WHERE id=? AND mode=? AND state='active' AND expires>?",(obj,mode,int(time.time()))).fetchone()
  if not row: fail(404,'Resource unavailable')
  return row,json.loads(row['body'])
 @app.get('/v1/custody/{obj}/share')
 def share(obj:str,r:Request):
  actor=owner(r)
  with lock:
   _,p=load(obj,'custody'); s=next((s for s in p['shares'] if s['participant_sha256']==actor),None)
   if not s: fail(404,'Share unavailable')
   return {'threshold':p['threshold'],'envelope':s['envelope']}
 @app.post('/v1/delivery/{obj}/purchase')
 def purchase(obj:str,r:Request):
  buyer=owner(r); idem=text(r.headers.get('idempotency-key',''),LABEL); live_activity.correlate(r,buyer,idem,'purchase_paid_delivery')
  with lock:
   old=db.execute('SELECT * FROM delivery_purchases WHERE object_id=?',(obj,)).fetchone()
   if old:
    if old['buyer']!=buyer: fail(404,'Delivery unavailable')
    live_activity.note(r,journal_id='purchase:'+obj,replay=1)
    if old['state']=='done': return JSONResponse(json.loads(old['result']),headers={'PAYMENT-RESPONSE':b64(json.loads(old['settlement']))})
    j=journal.get(db,'purchase:'+obj)
    if j and j['state']=='confirmed': return finish_purchase(obj,buyer,json.loads(j['settlement']),json.loads(j['requirements']))
    fail(409,'Settlement pending; operator reconciliation required')
   row,p=load(obj,'paid_delivery')
   if p['buyer_sha256']!=buyer: fail(404,'Delivery unavailable')
   if sellers.get(p['seller_id'])!={'owner_sha256':row['owner'],'addresses':p['addresses']}: fail(403,'Seller configuration changed; request a new delivery')
  live_activity.note(r,quote_microusdc=p['amount_microusdc'],billing='x402',phase='validating')
  accepts=[dict(a,payTo=p['addresses'][a['network']]) for a in available(p['amount_microusdc']) if a['network'] in p['addresses']]
  if not accepts: fail(503,'Seller payment network unavailable')
  q={'x402Version':2,'resource':{'url':origin+'/v1/delivery/'+obj+'/purchase','description':'Purchase encrypted digital delivery from authorized seller','mimeType':'application/json'},'accepts':accepts}
  sig=r.headers.get('payment-signature')
  if not sig: return JSONResponse(q,402,headers={'PAYMENT-REQUIRED':b64(q)})
  if len(sig)>65536: fail(400,'Payment header too large')
  try:
   pp=unb64(sig); req=next(a for a in accepts if a==pp['accepted']); assert pp['x402Version']==2 and pp['resource']['url']==q['resource']['url'] and isinstance(pp['payload'],dict)
  except Exception: fail(402,'Invalid payment quote')
  try: valid=pay.verify(pp,req)
  except Exception: fail(503,'Payment verification unavailable')
  if valid.get('isValid') is not True: fail(402,'Payment verification failed')
  ph=sha(canon([req['network'],pp['payload']]))
  # Reserve in shared payment replay ledger before settlement. Prevent revocation once reserved.
  with lock,db:
   load(obj,'paid_delivery')
   if db.execute('SELECT 1 FROM credit_topups WHERE payment=?',(ph,)).fetchone() or db.execute('SELECT 1 FROM requests WHERE payment=?',(ph,)).fetchone() or db.execute('SELECT 1 FROM delivery_purchases WHERE object_id=? OR payment=?',(obj,ph)).fetchone(): fail(409,'Payment already reserved')
   if db.execute('SELECT count(*) FROM delivery_purchases').fetchone()[0]>=2000 or db.execute('SELECT coalesce(sum(length(result)),0) FROM delivery_purchases').fetchone()[0]+len(canon(p['envelope']))+4096>128*1048576: fail(429,'Delivery ledger quota exceeded; contact operator')
   db.execute('INSERT INTO delivery_purchases VALUES(?,?,?,?,?,?,?)',(obj,buyer,idem,ph,'pending',None,None))
   journal.reserve(db,'purchase:'+obj,'delivery',req,ph)
  live_activity.note(r,journal_id='purchase:'+obj,phase='settling')
  try: settlement=pay.settle(pp,req)
  except Exception:
   with lock,db: journal.uncertain(db,'purchase:'+obj)
   fail(503,'Settlement uncertain; operator reconciliation required')
  if not journal.valid(settlement,req):
   with lock,db: journal.uncertain(db,'purchase:'+obj,settlement)
   fail(503,'Settlement not confirmed; operator reconciliation required')
  with lock,db: journal.confirm(db,'purchase:'+obj,settlement)
  return finish_purchase(obj,buyer,settlement,req)
 def finish_purchase(obj,buyer,settlement,req):
  with lock,db:
   old=db.execute('SELECT * FROM delivery_purchases WHERE object_id=? AND buyer=?',(obj,buyer)).fetchone()
   if not old: fail(404,'Purchase not found')
   if old['state']=='done': return JSONResponse(json.loads(old['result']),headers={'PAYMENT-RESPONSE':b64(json.loads(old['settlement']))})
   row=db.execute("SELECT body FROM objects WHERE id=? AND mode='paid_delivery'", (obj,)).fetchone()
   if not row: fail(503,'Reserved delivery missing; operator review required')
   p=json.loads(row['body'])
   if db.execute('SELECT 1 FROM transactions WHERE network=? AND tx=?',(req['network'],settlement['transaction'])).fetchone(): fail(409,'Duplicate settlement; operator review required')
   db.execute('INSERT INTO transactions VALUES(?,?)',(req['network'],settlement['transaction']))
   result={'id':obj,'envelope':p['envelope'],'receipt':signed({'id':obj,'buyer':buyer,'amount_microusdc':p['amount_microusdc'],'pay_to':req['payTo'],'network':req['network'],'transaction':settlement['transaction'],'issued_at':int(time.time())})}
   db.execute("UPDATE delivery_purchases SET state='done',settlement=?,result=? WHERE object_id=?",(json.dumps(settlement),json.dumps(result),obj))
   journal.applied(db,'purchase:'+obj)
  return JSONResponse(result,headers={'PAYMENT-RESPONSE':b64(settlement)})
 @app.get('/v1/delivery/{obj}/purchase-status')
 def purchase_status(obj:str,r:Request):
  buyer=owner(r)
  with lock:
   old=db.execute('SELECT * FROM delivery_purchases WHERE object_id=? AND buyer=?',(obj,buyer)).fetchone()
   if not old: fail(404,'Purchase not found')
   return journal.status(db,'purchase:'+obj,old['state'],old['result'])
 @app.post('/v1/webhooks/{obj}/events')
 def enqueue(obj:str,b:dict,r:Request):
  who=owner(r); idem=text(r.headers.get('idempotency-key',''),LABEL)
  if set(b)!={'event','sha256'}: fail(422,'Event name and digest required; no plaintext data')
  event=text(b['event'],LABEL); digest=text(b['sha256'],HEX); fp=sha(canon(b)); now=int(time.time())
  with lock,db:
   row,p=load(obj,'webhook')
   if row['owner']!=who: fail(404,'Webhook unavailable')
   if hooks.get(p['destination_id'])!={'owner_sha256':who,'url':p['url']}: fail(403,'Destination disabled')
   old=db.execute('SELECT * FROM webhook_queue WHERE object_id=? AND idem=?',(obj,idem)).fetchone()
   if old:
    if old['fingerprint']!=fp: fail(409,'Idempotency key reused')
    return {'id':old['id'],'state':old['state']}
   if db.execute('SELECT count(*) FROM webhook_queue WHERE object_id=?',(obj,)).fetchone()[0]>=128 or db.execute('SELECT count(*) FROM webhook_queue').fetchone()[0]>=20000: fail(429,'Webhook quota exceeded')
   eid=secrets.token_hex(32); body=signed({'event_id':eid,'subscription_id':obj,'event':event,'sha256':digest,'issued_at':now})
   db.execute('INSERT INTO webhook_queue VALUES(?,?,?,?,?,?,?,?)',(eid,obj,idem,fp,json.dumps(body),'queued',0,now)); return {'id':eid,'state':'queued'}
 @app.get('/v1/webhooks/{obj}/events')
 def status(obj:str,r:Request):
  who=owner(r)
  with lock:
   row,_=load(obj,'webhook')
   if row['owner']!=who: fail(404,'Webhook unavailable')
   return {'events':[dict(e) for e in db.execute('SELECT id,state,attempts,next_at FROM webhook_queue WHERE object_id=? ORDER BY rowid',(obj,))]}
 stop=threading.Event()
 def tick():
  now=int(time.time())
  with lock,db:
   db.execute('DELETE FROM webhook_queue WHERE NOT EXISTS(SELECT 1 FROM objects o WHERE o.id=webhook_queue.object_id AND o.expires>?)',(now,))
   item=db.execute("SELECT q.*,o.body AS config,o.owner FROM webhook_queue q JOIN objects o ON o.id=q.object_id WHERE q.state='queued' AND q.next_at<=? AND o.state='active' AND o.expires>? ORDER BY q.next_at LIMIT 1",(now,now)).fetchone()
   if not item: return
   cfg=json.loads(item['config']); allowed=hooks.get(cfg['destination_id'])=={'owner_sha256':item['owner'],'url':cfg['url']}
  try: ok=allowed and post_https(cfg['url'],item['body'].encode())
  except Exception: ok=False
  n=item['attempts']+1
  with lock,db: db.execute('UPDATE webhook_queue SET state=?,attempts=?,next_at=? WHERE id=?',('delivered' if ok else 'failed' if n>=6 or not allowed else 'queued',n,now+min(3600,15*2**n),item['id']))
 def worker():
  while not stop.wait(1):
   try: tick()
   except Exception: pass # durable rows remain queued; operational monitoring required
 @app.on_event('startup')
 def start():
  stop.clear(); app.state.webhook_worker=threading.Thread(target=worker,daemon=True); app.state.webhook_worker.start()
 @app.on_event('shutdown')
 def shutdown():
  stop.set(); app.state.webhook_worker.join(timeout=12)
 app.state.webhook_tick=tick

 return share,enqueue,status
