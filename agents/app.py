"""Isolated agent-service preview. Run as a single worker; never touches registry DB."""
import base64, hashlib, json, os, re, secrets, sqlite3, time, threading
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, Response
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from payments import Payments, b64, unb64
import workflows
import extras
import settlement_journal
import access, credits, funding, discovery as discovery_meta
import operations, guard, accounts_portal, launch_control, live_activity, mcp_wire, mcp_metadata
from copy import deepcopy

CAT=json.loads(Path(__file__).with_name('catalog.json').read_text()); OPS={s['operation']:s for s in CAT['services'] if s['status']=='implemented'}
MAX=1_048_576; MAX_BODY=1_410_000; MAX_TTL=30*86400
TOKEN=re.compile(r'[A-Za-z0-9_-]{43,128}'); HEX=re.compile(r'[0-9a-f]{64}'); LABEL=re.compile(r'[a-zA-Z0-9_.:-]{1,96}')
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def fail(n,msg): raise HTTPException(n,msg)
def token(s):
 if not isinstance(s,str) or not TOKEN.fullmatch(s): fail(401,'A random 32-byte base64url bearer token is required')
 return sha(s.encode())
def owner(r):
 k=getattr(r.state,'managed_key',None)
 if k:
  live_activity.mark_owner(r,k['agent']); return k['agent']
 raw=r.headers.get('authorization','').removeprefix('Bearer ')
 if raw.startswith(('ina_','ink_')): fail(401,'Invalid credential for this resource')
 who=getattr(r.state,'oauth_owner',None) or token(raw)
 live_activity.mark_owner(r,who); return who
def idem_for(r): return getattr(r.state,'idem',None) or r.headers.get('idempotency-key','')
def integer(v,lo,hi):
 if type(v) is not int or not lo<=v<=hi: fail(422,'Invalid integer range')
 return v
def text(v,pattern):
 if not isinstance(v,str) or not pattern.fullmatch(v): fail(422,'Invalid field format')
 return v
def ciphertext(v):
 if not isinstance(v,dict) or set(v)!={'alg','nonce','ciphertext'} or v['alg']!='A256GCM': fail(422,'Client-side A256GCM envelope required')
 try:
  nonce=base64.b64decode(v['nonce'],validate=True); data=base64.b64decode(v['ciphertext'],validate=True)
 except (TypeError,ValueError): fail(422,'Invalid base64 envelope')
 if len(nonce)!=12 or not 16<=len(data)<=MAX+16: fail(422,'Invalid nonce or ciphertext size')
 return v

def create_app(path=None,payments=None,dev_token=None):
 root=Path(path or os.getenv('AGENT_DATA','./agent-data')); root.mkdir(parents=True,exist_ok=True,mode=0o700)
 policy=launch_control.load(root)
 CAT=deepcopy(globals()['CAT']); OPS={s['operation']:s for s in CAT['services'] if s['status']=='implemented'}
 for op,price in (policy or {}).get('prices',{}).items(): OPS[op]['price_microusdc']=price
 paused=set((policy or {}).get('disabled',[]))
 keyfile=root/'receipt.key'
 if not keyfile.exists():
  fd=os.open(keyfile,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,'wb') as f: f.write(Ed25519PrivateKey.generate().private_bytes_raw())
 key=Ed25519PrivateKey.from_private_bytes(keyfile.read_bytes()); public=base64.b64encode(key.public_key().public_bytes_raw()).decode()
 pay=payments or Payments(); dev=dev_token if dev_token is not None else os.getenv('AGENT_TEST_TOKEN',''); devhash=token(dev) if dev else None
 if isinstance(pay,Payments) and pay.enabled and devhash: raise ValueError('Disable test bypass before enabling payments')
 origin=os.getenv('AGENT_PUBLIC_URL','https://api.innernetcorp.com').rstrip('/')
 from urllib.parse import urlsplit
 u=urlsplit(origin); browser_origin=u.scheme+'://'+u.netloc; embedded=bool(u.path)

 lock=threading.RLock(); db=sqlite3.connect(root/'agents.db',check_same_thread=False); db.row_factory=sqlite3.Row
 db.executescript('''PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS objects(id TEXT PRIMARY KEY, owner TEXT, op TEXT, mode TEXT, body TEXT, expires INTEGER, available INTEGER, cap TEXT, used INTEGER DEFAULT 0, state TEXT, created INTEGER);
 CREATE INDEX IF NOT EXISTS owned ON objects(owner,state,expires);
 CREATE TABLE IF NOT EXISTS requests(owner TEXT, idem TEXT, fingerprint TEXT, payment TEXT UNIQUE, object_id TEXT, status TEXT, settlement TEXT, result TEXT, PRIMARY KEY(owner,idem));
 CREATE TABLE IF NOT EXISTS transactions(network TEXT, tx TEXT, PRIMARY KEY(network,tx));'''); db.commit()
 workflows.configure(db)
 extras.configure(db)
 settlement_journal.configure(db)
 credits.configure(db)
 funding.configure(db)
 accounts_portal.configure(db)
 live_activity.init(db)
 oauth=access.OAuth(origin)
 sellers,hooks=extras.config()
 app=FastAPI(telemetry={"tracing": False, "metrics": False, "logs": False, "operation_spans": False, "auto_configure": False, "exclude": lambda scope: True}, title='INNERNET Agent Services',version=CAT['version'],description='Independent agent data services. Preview: no CPU/GPU, no provider storage.', servers=[{'url':origin}], docs_url=None if embedded else '/docs', redoc_url=None if embedded else '/redoc')
 if embedded:
  @app.get('/docs',include_in_schema=False)
  def embedded_docs():
   from fastapi.responses import HTMLResponse
   return HTMLResponse('<!doctype html><meta charset=utf-8><title>INNERNET API reference</title><h1>INNERNET API reference</h1><p><a href="./openapi.json">OpenAPI schema</a> · <a href="./v1/services">Service catalog</a> · <a href="./console">Agent Console</a></p>',headers={'Content-Security-Policy':"default-src 'none'; base-uri 'none'; frame-ancestors 'none'"})
 def signed(data): return {'record':data,'signature':base64.b64encode(key.sign(canon(data))).decode(),'public_key':public,'algorithm':'Ed25519'}
 def available(amount):
  try: return pay.accepts(amount)
  except Exception: fail(503,'Payment facilitator unavailable')
 def prepare(s,b,who):
  if not isinstance(b,dict): fail(422,'JSON object required')
  mode=s['mode']; now=int(time.time()); ttl=integer(b.get('ttl_seconds',86400),60,MAX_TTL); cap=None; at=now
  if mode in extras.MODES: return extras.prepare(mode,b,now,ttl,who,text=text,HEX=HEX,LABEL=LABEL,integer=integer,ciphertext=ciphertext,fail=fail,sellers=sellers,hooks=hooks)
  if mode in workflows.MODES: return workflows.prepare(mode,b,now,ttl,who,text=text,HEX=HEX,integer=integer,ciphertext=ciphertext,fail=fail)
  if mode in ('proof','audit'):
   if set(b)-{'sha256','ttl_seconds'}: fail(422,'Only a digest and TTL are accepted')
   payload={'sha256':text(b.get('sha256'),HEX)}
  elif mode=='grant':
   if set(b)-{'object_id','capability_sha256','ttl_seconds'}: fail(422,'Unexpected fields')
   payload={'object_id':text(b.get('object_id'),HEX)}; cap=text(b.get('capability_sha256'),HEX)
  else:
   allowed={'envelope','ttl_seconds'}
   if mode in ('memory','state','checkpoint'): allowed|={'namespace','key'}
   if mode in ('share','once','schedule'): allowed|={'capability_sha256'}
   if mode=='schedule': allowed|={'release_at'}
   if set(b)-allowed: fail(422,'Unexpected fields')
   payload={'envelope':ciphertext(b.get('envelope'))}
   if mode in ('memory','state','checkpoint'): payload.update(namespace=text(b.get('namespace'),LABEL),key=text(b.get('key'),LABEL))
   if mode in ('share','once','schedule'): cap=text(b.get('capability_sha256'),HEX)
   if mode=='schedule': at=integer(b.get('release_at'),now,now+ttl-1)
  return payload,now+ttl,at,cap
 def schema(s):
  mode=s['mode']; props={'ttl_seconds':{'type':'integer','minimum':60,'maximum':MAX_TTL,'default':86400}}; req=[]
  def field(n,v): props[n]=v; req.append(n)
  if mode in extras.MODES:
   for n,v in extras.fields(mode).items(): field(n,v)
  elif mode in workflows.MODES:
   for n,v in workflows.fields(mode).items(): field(n,v)
  elif mode in ('proof','audit'): field('sha256',{'type':'string','pattern':'^[0-9a-f]{64}$'})
  elif mode=='grant': field('object_id',{'type':'string','pattern':'^[0-9a-f]{64}$'}); field('capability_sha256',{'type':'string','pattern':'^[0-9a-f]{64}$'})
  else:
   field('envelope',{'type':'object','properties':{'alg':{'const':'A256GCM'},'nonce':{'type':'string'},'ciphertext':{'type':'string'}},'required':['alg','nonce','ciphertext'],'additionalProperties':False})
   if mode in ('memory','state','checkpoint'):
    for n in ('namespace','key'): field(n,{'type':'string','maxLength':96})
   if mode in ('share','once','schedule'): field('capability_sha256',{'type':'string','pattern':'^[0-9a-f]{64}$'})
   if mode=='schedule': field('release_at',{'type':'integer'})
  return {'type':'object','properties':props,'required':req,'additionalProperties':False}
 def service_availability(s):
  if s['operation'] in paused:return 'paused'
  if s['mode']=='paid_delivery' and not sellers or s['mode']=='webhook' and not hooks:return 'configuration_required'
  return 'implemented'
 def public_mode():
  return not devhash and (policy or {}).get('mode','legacy') in ('legacy','public') and (not isinstance(pay,Payments) or pay.enabled)
 def public_service(s):
  # Operator-allowlisted seller/webhook operations are not general public offers.
  return public_mode() and s['operation'] not in paused and s['mode'] not in ('paid_delivery','webhook')
 def public_offers():
  services=[s for s in OPS.values() if public_service(s)]
  offers=available(1000) if services else []
  return (services if offers else []),offers
 paid_paths={s['path']:s for s in OPS.values()}
 @app.middleware('http')
 async def limits(r,call_next):
  if (r.url.path in ('/mcp','/a2a','/a2a/v1') or r.url.path.startswith(('/mcp/funding','/mcp/credits/'))) and r.headers.get('origin') not in (None,browser_origin): return JSONResponse({'detail':'Origin not allowed'},403)
  if r.method=='POST':
   size=r.headers.get('content-length')
   if size is None or not size.isdigit(): return JSONResponse({'detail':'Content-Length required'},411)
   if int(size)>MAX_BODY: return JSONResponse({'detail':'Body too large'},413)
  raw=r.headers.get('authorization','').removeprefix('Bearer ')
  if (policy or {}).get('mode')=='pilot' and r.method=='POST' and (r.url.path in {s['path'] for s in OPS.values()} or r.url.path in ('/v1/credits/topups','/mcp/funding','/a2a','/a2a/v1','/mcp') or (r.url.path.startswith('/v1/delivery/') and r.url.path.endswith('/purchase'))):
   if not secrets.compare_digest(sha(raw.encode()),policy.get('pilot_sha256','')): return JSONResponse({'detail':'Restricted payment pilot'},403)
  # An anonymous, unsigned POST is only a price inquiry. Never invoke
  # process(), parse inputs, reserve storage, or settle a payment here.
  if r.method=='POST' and r.url.path in paid_paths and not devhash and not any(h in r.headers for h in ('authorization','payment-signature','x-innernet-billing')) and public_mode():
   s=paid_paths[r.url.path]
   if not public_service(s):return JSONResponse({'detail':'Service not publicly offered'},503)
   from starlette.concurrency import run_in_threadpool
   try: res=await run_in_threadpool(quote_route(s),r)
   except HTTPException as e:res=JSONResponse({'detail':e.detail},e.status_code)
   res.headers['Cache-Control']='no-store'; res.headers['X-Content-Type-Options']='nosniff'; return res
  if raw.startswith('ink_'):
   try:
    with lock: k=accounts_portal.managed(db,raw)
   except HTTPException as e: return JSONResponse({'detail':e.detail},e.status_code)
   path=r.url.path; scope=k['scope']; r.state.managed_key=k
   funding_path=path=='/v1/credits/topups' or path.startswith('/v1/credits/topups/')
   if scope=='fund':
    if not (funding_path or (r.method=='GET' and path in ('/v1/credits','/v1/credits/history','/v1/credits/funding-options','/v1/networks','/v1/payment-readiness','/v1/onboarding-guide'))): return JSONResponse({'detail':'Funding-only key'},403)
   elif funding_path or path.startswith(('/v1/delivery/','/mcp/funding','/v1/accounts','/ops/','/v1/redeem/')):
    return JSONResponse({'detail':'This operation requires a separate authorized credential'},403)
   elif scope=='read' and r.method not in ('GET','HEAD') and path!='/mcp': return JSONResponse({'detail':'Read-only key'},403)
   elif scope=='write':
    if r.headers.get('payment-signature'): return JSONResponse({'detail':'Managed write keys use service credits only'},403)
    r.state.use_credit=True
  if not getattr(r.state,'managed_key',None) and oauth.client and (r.url.path=='/mcp' or r.url.path.startswith(('/mcp/funding','/mcp/credits/'))):
   raw=r.headers.get('authorization','').removeprefix('Bearer ')
   try: r.state.oauth_owner,r.state.scopes=await __import__('starlette.concurrency',fromlist=['run_in_threadpool']).run_in_threadpool(oauth.verify,raw)
   except HTTPException as e:
    return JSONResponse({'detail':e.detail},e.status_code,headers={'WWW-Authenticate':oauth.challenge(e.status_code, bool(r.headers.get('authorization'))), 'Cache-Control':'no-store'})
   r.state.use_credit=True
  res=await call_next(r); res.headers['Cache-Control']='no-store'; res.headers['X-Content-Type-Options']='nosniff'; return res
 @app.get('/.well-known/oauth-protected-resource/mcp')
 def oauth_metadata():
  if not oauth.client: fail(404,'External OAuth not configured')
  return oauth.metadata()
 @app.get('/v1/credits')
 def credit_status(r:Request):
  who=owner(r)
  with lock: return {'owner':who,'balance_microusdc':credits.balance(db,who),'type':'nontransferable service allowance'}
 @app.get('/healthz')
 def health(): return {'ok':True,'version':CAT['version'],'test_mode':bool(devhash)}
 @app.get('/v1/services')
 def catalog(): return {**CAT,'services':[dict(s, input_schema=mcp_metadata.document_schema(schema(s)), availability=service_availability(s), access=discovery_meta.access_requirements(s), example_input=discovery_meta.example(schema(s)), preview_url=origin+'/v1/preview?operation='+s['operation']) if s['status']=='implemented' else s for s in CAT['services']]}
 @app.get('/v1/preview')
 def preview(operation:str='create_timestamp_proof'):
  if operation not in OPS:fail(404,'Unknown service')
  s=OPS[operation]
  return {'free':True,'charged':False,'operation':operation,'name':s['name'],'description':s['description'],'price_microusdc':s['price_microusdc'],'availability':service_availability(s),'method':'POST','url':origin+s['path'],'access':discovery_meta.access_requirements(s),'example_input':discovery_meta.example(schema(s)),'result_fields':(['id','operation','proof','receipt','expires_at'] if s['mode']=='proof' else ['id','operation','receipt','expires_at']),'note':'Illustration only: does not create, sign, store, encrypt your data or settle anything. Example values are public.'}
 @app.get('/v1/onboarding-guide')
 def onboarding_guide():
  mode=(policy or {}).get('mode','legacy' if not isinstance(pay,Payments) or pay.enabled else 'off')
  return {'version':CAT['version'],'free':True,'payment_mode':mode,
   'registration_enabled':accounts_portal.enabled(),'credit_funding_enabled':funding.enabled_for(pay),
   'funding_minimum_microusdc':funding.MIN,'funding_maximum_microusdc':funding.MAX,
   'oauth_configured':bool(oauth.client),'oauth_metadata_url':origin+'/.well-known/oauth-protected-resource/mcp' if oauth.client else None,'oauth_funding_url':origin+'/mcp/funding' if oauth.client and funding.enabled_for(pay) else None,'mcp_protocol_versions':list(mcp_wire.SUPPORTED),
   'mcp_transport':'POST JSON-RPC over streamable HTTP; no server-initiated SSE stream. GET/HEAD can return 405.',
   'direct_x402':{'registration_required':False,'available':public_mode(),'credential':'Private services: generate locally with secrets.token_urlsafe(32); retain privately for later access. Send Authorization: Bearer <credential>. Public digest proofs need no bearer.','idempotency':'Optional for direct x402; recommended for private operations and status lookup, required for credit calls. Retain the same key if supplied, exact request body and signed payment for retries.','public_proofs':'Timestamp, integrity and signed receipt proofs support wallet-only payment without registration or bearer. Retain returned proof and receipt; no private retrieval credential is issued.','mcp_payment':'Retry tools/call with params._meta[x402/payment] containing the payment payload.','payment':'Use the current 402 quote and an authorized local wallet signer. Never send a wallet private key. For authenticated requests with a known idempotency key, check request status. For wallet-only proofs replay the exact same payment and body; never create another payment after an uncertain outcome.'},
   'managed_mcp':{'steps':['Create an account in the console and save recovery credential offline.','Create an agent and issue a separate funding key and a budgeted write key.','Fund the agent using a local wallet and funding key.','Configure MCP with the write key as Authorization: Bearer <key>; service calls debit credits.'],'oauth':'External OAuth issuer required for automatic OAuth onboarding; manual header clients can use a managed key. No automatic account linking.'},
   'links':{k:origin+v for k,v in {'console':'/console','catalog':'/v1/services','preview':'/v1/preview','payment_readiness':'/v1/payment-readiness','funding_options':'/v1/credits/funding-options','mcp':'/mcp','paid_openapi':'/discovery/openapi.json','a2a':'/a2a/v1/agent-card.json'}.items()},
   'recommended_first_purchase':{'operation':'create_timestamp_proof','reason':'Wallet-only; no account, bearer or encryption setup. Hash a non-sensitive test string locally, request a quote and pay only if authorized.','preview':origin+'/v1/preview?operation=create_timestamp_proof'},
   'available_service_count':sum(service_availability(x)=='implemented' for x in OPS.values()),
   'note':'Connectivity and configuration only. No payment or settlement is attempted.'}
 @app.get('/v1/networks')
 def networks(): return {'accepts':available(1000)}
 @app.get('/v1/requests/{idem}')
 def request_status(idem:str,r:Request):
  who=owner(r); text(idem,LABEL)
  with lock:
   row=db.execute('SELECT * FROM requests WHERE owner=? AND idem=?',(who,idem)).fetchone()
   if not row: fail(404,'Request not found')
   result=settlement_journal.status(db,row['object_id'],row['status'],row['result'])
   if credits.charged(db,row['object_id'],who): result.update(payment_status='credit_charged',retry_same_request=True)
   return result
 @app.get('/v1/payment-readiness')
 def readiness():
  if not isinstance(pay,Payments): return {'mode':'test','networks':[]}
  result=pay.readiness(); result['launch_mode']=(policy or {}).get('mode','legacy' if pay.enabled else 'off'); verified=(policy or {}).get('verified',{}); result['verified_networks']=list(verified); result['live_settlement_verified']=bool(result.get('available_networks')) and set(result['available_networks'])<=set(verified); return result
 @app.get('/v1/receipt-key')
 def receipt_key(): return {'algorithm':'Ed25519','public_key':public}
 @app.get('/discovery/openapi.json',include_in_schema=False)
 def paid_discovery_schema():
  services,offers=public_offers()
  return discovery_meta.paid_openapi(origin,CAT['version'],services,lambda s:mcp_metadata.document_schema(schema(s)),offers,os.getenv('AGENT_CONTACT_EMAIL','').strip())
 @app.get('/.well-known/x402')
 def discovery():
  services,offers=public_offers()
  return {'version':1,'x402Version':2,'name':'INNERNET Agent Services','resources':[origin+s['path'] for s in services],'catalog':origin+'/v1/services','openapi':origin+'/discovery/openapi.json','api_reference':origin+'/openapi.json','mcp':{'url':origin+'/mcp','transport':'streamable-http'},'onboarding':origin+'/v1/onboarding-guide','instructions':'Free quotes; wallet-only digest proofs. Private services require a locally generated bearer credential. Native x402 REST and MCP payment supported.'}
 def payment_quote(s):
  accepts=available(s['price_microusdc'])
  if not accepts: fail(503,'No configured payment network is available')
  required=discovery_meta.quote(origin,s,accepts,mcp_metadata.document_schema(schema(s)))
  return required
 def challenge(required):
  return JSONResponse(required,402,headers={'PAYMENT-REQUIRED':b64(required)})
 def process(op,b,r):
  if getattr(r.state,'managed_key',None) and r.state.managed_key['scope']!='write': fail(403,'Write key required')
  s=OPS[op]
  live_activity.note(r,phase='validating',operation=op,quote_microusdc=s['price_microusdc'],input_validated=0)
  sig=getattr(r.state,'mcp_payment',None) or r.headers.get('payment-signature')
  anonymous=not r.headers.get('authorization') and not getattr(r.state,'managed_key',None) and not getattr(r.state,'oauth_owner',None)
  direct=public_service(s) and not getattr(r.state,'use_credit',False) and r.headers.get('x-innernet-billing')!='credit'
  public_proof=anonymous and direct and s['mode']=='proof'
  if anonymous and direct and not sig and not public_proof:
   # Price discovery only. A signed private request still requires the owner's credential.
   q=payment_quote(s)
   q['error']='Private service: configure and retain Authorization: Bearer <random 32-byte base64url credential> BEFORE authorizing payment. No registration required. This is a price quote, not execution.'
   return challenge(q)
  p=req=None; payhash=None
  if sig and direct:
   if len(sig)>65536: fail(400,'Payment header too large')
   try:
    p=unb64(sig); network=p['accepted']['network']
    if not isinstance(network,str) or not isinstance(p['payload'],dict) or p['x402Version']!=2 or ('resource' in p and p['resource'] is not None and p['resource']['url']!=origin+s['path']):raise ValueError()
    payhash=sha(canon([network,p['payload']]))
   except (ValueError,KeyError,TypeError,AttributeError,AssertionError):fail(402,'Invalid payment authorization')
  if public_proof:
   # No persistent owner or private access credential is created for a wallet-only proof.
   # A payment payload may later be public on chain, so never use it as a bearer.
   if not sig:
    prepare(s,b,'public-proof')
    live_activity.note(r,input_validated=1)
    return challenge(payment_quote(s))
   who='public-proof:'+payhash
   idem='x402:'+payhash
  else:
   who=owner(r)
   explicit=idem_for(r)
   if not explicit and direct and not sig:
    if op in paused:fail(503,'Service paused for new requests')
    prepare(s,b,who)
    live_activity.note(r,input_validated=1)
    return challenge(payment_quote(s))
   idem=text(explicit or ('x402:'+payhash if payhash else ''),LABEL)
  if (policy or {}).get('mode')=='pilot' and not secrets.compare_digest(who,policy.get('pilot_sha256','')): fail(403,'Restricted payment pilot')
  live_activity.correlate(r,who,idem,op); fingerprint=sha(canon([op,b])); now=int(time.time()); bypass=bool(devhash and secrets.compare_digest(who,devhash))
  use_credit=bool(getattr(r.state,'use_credit',False) or r.headers.get('x-innernet-billing')=='credit') and not bypass
  live_activity.note(r,phase='validating',quote_microusdc=s['price_microusdc'],billing='credit' if use_credit else 'test' if bypass else 'x402')
  if getattr(r.state,'oauth_owner',None) and 'agents:write' not in r.state.scopes: fail(403,'agents:write scope required')
  with lock:
   old=db.execute('SELECT * FROM requests WHERE owner=? AND idem=?',(who,idem)).fetchone()
   if old:
    if old['fingerprint']!=fingerprint: fail(409,'Idempotency key reused with different request')
    live_activity.note(r,journal_id=old['object_id'],replay=1,phase='recovering')
    if old['status']=='done': return JSONResponse(json.loads(old['result']),headers={'PAYMENT-RESPONSE':b64(json.loads(old['settlement']))} if old['settlement'] else {})
    if credits.charged(db,old['object_id'],who): return finish(who,idem,None,None)
    recorded=settlement_journal.get(db,old['object_id'])
    if recorded and recorded['state']=='confirmed': return finish(who,idem,json.loads(recorded['settlement']),json.loads(recorded['requirements']))
    fail(409,'Request pending or settlement uncertain; check request status, do not use a new key.')
  if op in paused: fail(503,'Service paused for new requests')
  payload,expires,at,cap=prepare(s,b,who)
  live_activity.note(r,input_validated=1)
  if use_credit and sig: fail(400,'Choose credit or x402, not both')
  if not bypass and not use_credit:
   accepts=available(s['price_microusdc'])
   if not accepts: fail(503,'No configured payment network is available')
   required=discovery_meta.quote(origin,s,accepts,mcp_metadata.document_schema(schema(s)))
   if not sig: return challenge(required)
   if len(sig)>65536: fail(400,'Payment header too large')
   try:
    p=p or unb64(sig); req=next(a for a in accepts if a==p['accepted'])
    if p['x402Version']!=2 or ('resource' in p and p['resource'] is not None and p['resource']['url']!=required['resource']['url']) or not isinstance(p['payload'],dict): raise ValueError('Invalid payment')
   except (ValueError,KeyError,StopIteration,TypeError,AttributeError,AssertionError): fail(402,'Payment does not match the current quote')
   p['extensions']=required['extensions']
   live_activity.note(r,phase='verifying payment',payment_verified=0)
   try: verified=pay.verify(p,req)
   except Exception: fail(503,'Payment verification unavailable')
   if verified.get('isValid') is not True: fail(402,'Payment verification failed')
   live_activity.note(r,payment_verified=1)
  # Reserve storage and replay key before making any irreversible call.
  obj=secrets.token_hex(32); payhash=sha(canon([req['network'],p['payload']])) if p else None
  with lock,db:
   if db.execute('SELECT 1 FROM requests WHERE owner=? AND idem=?',(who,idem)).fetchone(): fail(409,'Concurrent request; retry same key')
   db.execute("DELETE FROM objects WHERE expires<=? AND state='active' AND mode NOT IN ('audit','proof') AND NOT EXISTS (SELECT 1 FROM delivery_purchases d WHERE d.object_id=objects.id AND d.state='pending')",(now,))
   db.execute('DELETE FROM workflow_events WHERE NOT EXISTS (SELECT 1 FROM objects o WHERE o.id=workflow_events.object_id)',())
   for scope,params,limit,countlim in [('owner=?',(who,),8*MAX,2000),('1=1',(),128*MAX,20000)]:
    count,size=db.execute('SELECT count(*),coalesce(sum(length(body)),0) FROM objects WHERE '+scope,params).fetchone()
    if count>=countlim or size+len(canon(payload))>limit: fail(429,'Storage quota exceeded')
   if payhash and (db.execute('SELECT 1 FROM delivery_purchases WHERE payment=?',(payhash,)).fetchone() or db.execute('SELECT 1 FROM credit_topups WHERE payment=?',(payhash,)).fetchone()): fail(409,'Payment already reserved')
   if s['mode']=='grant':
    target=db.execute("SELECT * FROM objects WHERE id=? AND owner=? AND state='active' AND expires>?",(payload['object_id'],who,now)).fetchone()
    if not target or target['mode'] in ('once','grant','schedule','proof','audit') or target['mode'] in workflows.MODES|extras.MODES: fail(404,'Shareable object not found')
    expires=min(expires,target['expires'])
   try: db.execute('INSERT INTO requests VALUES(?,?,?,?,?,?,?,?)',(who,idem,fingerprint,payhash,obj,'pending',None,None))
   except sqlite3.IntegrityError: fail(409,'Payment already reserved')
   db.execute('INSERT INTO objects VALUES(?,?,?,?,?,?,?,?,?,?,?)',(obj,who,op,s['mode'],json.dumps(payload),expires,at,cap,0,'pending',now))
   if use_credit:
    accounts_portal.debit_budget(db,r,s['price_microusdc'])
    if not credits.debit(db,who,s['price_microusdc'],obj): fail(402,'Insufficient service credits')
   if req: settlement_journal.reserve(db,obj,'service',req,payhash)
  live_activity.note(r,journal_id=obj,phase='settling' if req else 'executing')
  settlement=None
  if not bypass and not use_credit:
   try: settlement=pay.settle(p,req)
   except Exception:
    with lock,db: settlement_journal.uncertain(db,obj)
    fail(503,'Settlement uncertain; request reserved for operator reconciliation')
   if not settlement_journal.valid(settlement,req):
    with lock,db: settlement_journal.uncertain(db,obj,settlement)
    fail(503,'Settlement not confirmed; request reserved for reconciliation')
  if settlement:
   with lock,db: settlement_journal.confirm(db,obj,settlement)
  live_activity.note(r,phase='executing')
  return finish(who,idem,settlement,req)
 def finish(who,idem,settlement,req):
  with lock:
   pending=db.execute('SELECT * FROM requests WHERE owner=? AND idem=?',(who,idem)).fetchone()
   if not pending: fail(404,'Request not found')
   if pending['status']=='done': return JSONResponse(json.loads(pending['result']),headers={'PAYMENT-RESPONSE':b64(json.loads(pending['settlement']))} if pending['settlement'] else {})
   row=db.execute('SELECT * FROM objects WHERE id=? AND owner=?',(pending['object_id'],who)).fetchone()
   if not row: fail(503,'Reserved object missing; operator review required')
   obj=row['id']; op=row['op']; s=OPS[op]; payload=json.loads(row['body']); expires=row['expires']; at=row['available']; cap=row['cap']; fingerprint=pending['fingerprint']; bypass=settlement is None
  with lock,db:
   current=db.execute('SELECT * FROM requests WHERE owner=? AND idem=?',(who,idem)).fetchone()
   if current['status']=='done': return JSONResponse(json.loads(current['result']),headers={'PAYMENT-RESPONSE':b64(json.loads(current['settlement']))} if current['settlement'] else {})
   if settlement:
    try: db.execute('INSERT INTO transactions VALUES(?,?)',(settlement['network'],settlement['transaction']))
    except sqlite3.IntegrityError: fail(409,'Settlement transaction already used; operator review required')
   result={'id':obj,'operation':op,'expires_at':expires,'available_at':at}
   if s['mode'] in workflows.MODES: result['workflow_path']='/v1/workflows/'+obj
   if s['mode'] in workflows.DECISION: result['approval_path']='/approve/'+obj
   if s['mode']=='identity': result['identity_path']='/v1/identities/'+obj
   if s['mode']=='custody': result['share_path']='/v1/custody/'+obj+'/share'
   if s['mode']=='paid_delivery': result['purchase_path']='/v1/delivery/'+obj+'/purchase'
   if s['mode']=='webhook': result['events_path']='/v1/webhooks/'+obj+'/events'
   if cap: result['redeem_path']='/v1/redeem/'+obj
   for k,v in list(result.items()):
    if k.endswith('_path'): result[k[:-5]+'_url']=origin+v
   if s['mode'] in ('proof','audit'):
    record={'id':obj,'operation':op,'sha256':payload['sha256'],'issued_at':int(time.time()),'owner':who}
    if s['mode']=='audit':
     prev=db.execute("SELECT body FROM objects WHERE owner=? AND mode='audit' AND state='active' ORDER BY rowid DESC LIMIT 1",(who,)).fetchone(); record['previous']=sha(canon(json.loads(prev['body']))) if prev else None
    payload=signed(record); result['proof']=payload
   credit_amount=credits.charged(db,obj,who)
   result['receipt']=signed({'id':obj,'operation':op,'request_sha256':fingerprint,'issued_at':int(time.time()),'amount_microusdc':credit_amount if credit_amount else (0 if bypass else int(req['amount'])),'network':req['network'] if req else ('service-credit' if credit_amount else 'test'),'transaction':settlement['transaction'] if settlement else None})
   db.execute("UPDATE objects SET state='active',body=? WHERE id=?",(json.dumps(payload),obj)); db.execute("UPDATE requests SET status='done',settlement=?,result=? WHERE owner=? AND idem=?",(json.dumps(settlement) if settlement else None,json.dumps(result),who,idem))
   if settlement: settlement_journal.applied(db,obj)
  return JSONResponse(result,headers={'PAYMENT-RESPONSE':b64(settlement)} if settlement else {})
 def route(op):
  def endpoint(body:dict,r:Request): return process(op,body,r)
  return endpoint
 def quote_route(s):
  def quote(r:Request):
   live_activity.note(r,quote_microusdc=s['price_microusdc'],operation=s['operation'],billing='x402')
   if s['operation'] in paused: fail(503,'Service paused for new requests')
   if (s['mode']=='paid_delivery' and not sellers) or (s['mode']=='webhook' and not hooks): fail(503,'Service configuration required')
   if not r.headers.get('authorization') and not public_service(s): fail(403,'Service not publicly offered')
   accepts=available(s['price_microusdc'])
   if not accepts: fail(503,'No configured payment network is available')
   q=discovery_meta.quote(origin,s,accepts,mcp_metadata.document_schema(schema(s)))
   return JSONResponse(q,402,headers={'PAYMENT-REQUIRED':b64(q)})
  return quote
 for op,s in OPS.items(): app.add_api_route(s['path'],quote_route(s),methods=['GET'],include_in_schema=False)
 for op,s in OPS.items(): app.add_api_route(s['path'],route(op),methods=['POST'],operation_id=op,summary=s['name'],description=s['description'],openapi_extra={'parameters':[{'name':'Authorization','in':'header','required':s['mode']!='proof','schema':{'type':'string'}},{'name':'Idempotency-Key','in':'header','required':False,'schema':{'type':'string'}},{'name':'PAYMENT-SIGNATURE','in':'header','required':False,'schema':{'type':'string'}}],'requestBody':{'content':{'application/json':{'schema':schema(s)}}}})
 def fetch(who,obj):
  return db.execute("SELECT * FROM objects WHERE id=? AND owner=? AND state='active' AND expires>?",(obj,who,int(time.time()))).fetchone()
 can_redeem,get_workflow,workflow_action,resolve_identity=workflows.install(app,db,lock,owner=owner,text=text,LABEL=LABEL,fail=fail,ciphertext=ciphertext,signed=signed,canon=canon,sha=sha,fetch=fetch)
 custody_share,publish_event,webhook_status=extras.install(app,db,lock,owner=owner,fail=fail,text=text,LABEL=LABEL,HEX=HEX,canon=canon,sha=sha,signed=signed,pay=pay,available=available,origin=origin,hooks=hooks,sellers=sellers)
 def view(row): return {'id':row['id'],'operation':row['op'],'data':json.loads(row['body']),'expires_at':row['expires']}
 @app.get('/v1/objects/{obj}')
 def read(obj:str,r:Request):
  who=owner(r)
  with lock:
   row=fetch(who,obj)
   if not row: fail(404,'Object not found')
   return view(row)
 @app.get('/v1/latest/{kind}/{namespace}/{key_name}')
 def latest(kind:str,namespace:str,key_name:str,r:Request):
  who=owner(r)
  if kind not in ('memory','state','checkpoint'): fail(422,'Invalid kind')
  text(namespace,LABEL); text(key_name,LABEL)
  with lock:
   row=db.execute("SELECT * FROM objects WHERE owner=? AND mode=? AND state='active' AND expires>? AND json_extract(body,'$.namespace')=? AND json_extract(body,'$.key')=? ORDER BY rowid DESC LIMIT 1",(who,kind,int(time.time()),namespace,key_name)).fetchone()
   if not row: fail(404,'Object not found')
   return view(row)
 @app.get('/v1/audit')
 def audit(r:Request,offset:int=0,limit:int=100):
  who=owner(r); integer(offset,0,20000); integer(limit,1,200)
  with lock:
   rows=db.execute("SELECT * FROM objects WHERE owner=? AND mode='audit' AND state='active' ORDER BY rowid LIMIT ? OFFSET ?",(who,limit,offset)).fetchall()
   return {'records':[json.loads(row['body']) for row in rows],'offset':offset,'limit':limit}
 @app.delete('/v1/objects/{obj}')
 def revoke(obj:str,r:Request):
  who=owner(r)
  with lock,db:
   row=fetch(who,obj)
   if not row: fail(404,'Object not found')
   if row['mode']=='paid_delivery' and db.execute('SELECT 1 FROM delivery_purchases WHERE object_id=?',(obj,)).fetchone(): fail(409,'Purchased or reserved delivery cannot be revoked')
   if row['mode'] in ('audit','proof'): fail(409,'Signed evidence cannot be deleted via this endpoint')
   db.execute('DELETE FROM webhook_queue WHERE object_id=?',(obj,)); db.execute('DELETE FROM workflow_events WHERE object_id=?',(obj,)); db.execute('DELETE FROM objects WHERE id=?',(obj,)); return {'revoked':True}
 @app.post('/v1/redeem/{obj}')
 def redeem(obj:str,r:Request):
  cap=token(r.headers.get('authorization','').removeprefix('Bearer ')); now=int(time.time())
  with lock,db:
   row=db.execute("SELECT * FROM objects WHERE id=? AND cap=? AND state='active' AND expires>? AND available<=? AND used=0",(obj,cap,now,now)).fetchone()
   if not row or not can_redeem(row): fail(404,'Unavailable')
   if row['mode']=='grant':
    row=fetch(row['owner'],json.loads(row['body'])['object_id'])
    if not row: fail(404,'Unavailable')
   if row['mode']=='once': db.execute('UPDATE objects SET used=1 WHERE id=?',(obj,))
   return view(row)
 followups=[{'name':'innernet_get_workflow','description':'Read an authorized workflow and its visible events. Use your configured owner or participant capability.','inputSchema':{'type':'object','properties':{'id':{'type':'string','pattern':'^[0-9a-f]{64}$'}},'required':['id'],'additionalProperties':False}}, {'name':'innernet_resolve_identity','description':'Resolve a self-asserted Ed25519 agent identity by ID; not real-world identity verification.','inputSchema':{'type':'object','properties':{'id':{'type':'string','pattern':'^[0-9a-f]{64}$'}},'required':['id'],'additionalProperties':False}}, {'name':'innernet_workflow_action','description':'Append encrypted data, close a collection, accept or complete a task, or extend an armed check-in. Approval and signature actions are excluded; use explicit authorized interfaces.','inputSchema':{'type':'object','properties':{'idempotency_key':{'type':'string'},'id':{'type':'string','pattern':'^[0-9a-f]{64}$'},'action':{'enum':['append','close','accept','complete','check_in']},'body':{'type':'object'}},'required':['id','action','body','idempotency_key'],'additionalProperties':False}}]
 followups += [{'name':'innernet_credit_balance','description':'Read remaining operator-funded service allowance.','inputSchema':{'type':'object','properties':{},'additionalProperties':False}}, {'name':'innernet_read_object','description':'Retrieve your encrypted object; decrypt locally.','inputSchema':{'type':'object','properties':{'id':{'type':'string','pattern':'^[0-9a-f]{64}$'}},'required':['id'],'additionalProperties':False}}]
 followups += [{'name':'innernet_get_custody_share','description':'Retrieve only the encrypted key share assigned to the calling capability. Decrypt locally.','inputSchema':{'type':'object','properties':{'id':{'type':'string','pattern':'^[0-9a-f]{64}$'}},'required':['id'],'additionalProperties':False}}, {'name':'innernet_get_webhook_events','description':'List delivery status for an owned webhook subscription.','inputSchema':{'type':'object','properties':{'id':{'type':'string','pattern':'^[0-9a-f]{64}$'}},'required':['id'],'additionalProperties':False}}]
 @app.get('/v1/workflow-tools')
 def workflow_tools(): return {'tools':followups}
 def mcp_schema(s):
  base=schema(s)
  base['properties']['idempotency_key']={'type':'string','description':'Unique stable request ID. Reuse for retry.','maxLength':96}
  # Required for credits; optional for direct x402 where the payment supplies a replay key.
  base['properties']['idempotency_key']['description']+=' Required for credits; optional for direct x402.'
  return base
 @app.api_route('/mcp',methods=['GET','HEAD','DELETE'],include_in_schema=False)
 def mcp_get(): return Response(status_code=405,headers={'Allow':'POST'})
 @app.post('/mcp')
 async def mcp(r:Request):
  from starlette.concurrency import run_in_threadpool
  def reject(code,message):
   live_activity.note(r,rpc_error_code=code)
   return JSONResponse({'jsonrpc':'2.0','id':None,'error':{'code':code,'message':message}},400)
  try: body=await r.json()
  except (ValueError,UnicodeError,RecursionError):return reject(-32700,'Parse error')
  if not isinstance(body,dict):return reject(-32600,'Invalid request; MCP batches are not supported')
  return await run_in_threadpool(mcp_dispatch,body,r)
 def mcp_dispatch(body:dict,r:Request):
  method=body.get('method'); ident=body.get('id'); params=body.get('params',{})
  if body.get('jsonrpc')!='2.0' or not isinstance(method,str) or ('id' in body and not mcp_wire.valid_id(ident)):
   live_activity.note(r,rpc_error_code=-32600)
   return JSONResponse({'jsonrpc':'2.0','id':None,'error':{'code':-32600,'message':'Invalid request'}},400)
  if isinstance(method,str) and method in ('initialize','ping','tools/list','server/discover','notifications/initialized','notifications/roots/list_changed','resources/list','resources/templates/list','prompts/list','resources/read','prompts/get'):live_activity.note(r,operation='MCP '+method)
  if not isinstance(params,dict):
   live_activity.note(r,rpc_error_code=-32602)
   return JSONResponse({'jsonrpc':'2.0','id':ident,'error':{'code':-32602,'message':'Invalid parameters'}},400)
  live_activity.note(r,mcp_revision=mcp_wire.revision_label(params,r.headers))
  try: modern=mcp_wire.modern_request(method,params,r.headers)
  except mcp_wire.WireError as e:
   live_activity.note(r,app_status=400,rpc_error_code=e.code,mcp_diagnostic='routing header mismatch' if e.code==-32020 else None)
   return JSONResponse(e.payload(ident),400)
  if 'id' not in body:
   if not modern and method.startswith('notifications/'):return Response(status_code=202)
   if modern and method in ('notifications/initialized','notifications/roots/list_changed'):
    live_activity.note(r,mcp_diagnostic='retired lifecycle notification')
   return Response(status_code=400)
  info=mcp_wire.identity('innernet-agent-services',CAT['version'])
  instructions='Call innernet_onboarding for free connection and funding guidance. Managed write keys debit credits; direct wallet x402 works in REST and MCP. Public digest proofs need no credential; private services require a retained bearer. Encrypt data locally.'
  def reply(payload):
   # Finite, request-scoped SSE for legacy clients that request only event-stream.
   # No session, background stream or replay buffer is claimed.
   accept=set()
   for item in r.headers.get('accept','').split(','):
    parts=[v.strip().lower() for v in item.split(';')]
    try:quality=float(next((v[2:] for v in parts[1:] if v.startswith('q=')),'1'))
    except ValueError:continue
    if 0<quality<=1:accept.add(parts[0])
   if not modern and 'text/event-stream' in accept and not accept.intersection({'application/json','application/*','*/*'}):
    return Response('event: message\ndata: '+json.dumps(payload,separators=(',',':'),ensure_ascii=True)+'\n\n',media_type='text/event-stream')
   return payload
  def ok(result):
   if modern and method in ('server/discover','tools/list',*mcp_wire.EMPTY_LISTS):result={**result,'ttlMs':0,'cacheScope':'private'}
   return reply({'jsonrpc':'2.0','id':ident,'result':mcp_wire.complete(result,info,modern)})
  def err(code,msg,status=400):
   live_activity.note(r,app_status=status,rpc_error_code=code)
   body={'jsonrpc':'2.0','id':ident,'error':{'code':code,'message':msg}}
   return JSONResponse(body,404 if code==-32601 else 400) if modern else reply(body)
  if method=='server/discover' and modern:return ok(mcp_wire.discover(instructions))
  if method=='initialize' and not modern:return ok({'protocolVersion':mcp_wire.negotiate_legacy(params,r.headers),'capabilities':mcp_wire.capabilities(),'serverInfo':info,'instructions':instructions})
  if modern and method in ('initialize','ping'):
   live_activity.note(r,mcp_diagnostic='retired lifecycle method')
   return err(-32601,'Method not found; use server/discover for this protocol revision',404)
  if method=='ping': return ok({})
  if method in mcp_wire.EMPTY_LISTS:
   if 'cursor' in params:return err(-32602,'Invalid cursor; this collection has no further pages')
   return ok({mcp_wire.EMPTY_LISTS[method]:[]})
  if method=='prompts/get':return err(-32602,'Prompt not found')
  if method=='resources/read':
   if not isinstance(params.get('uri'),str):return err(-32602,'Invalid resource URI')
   return err(-32602 if modern else -32002,'Resource not found')
  if method=='tools/list':
   free=[{'name':'innernet_list_services','description':'List INNERNET services, prices, credential requirements and free sample-input preview URLs. Try create_timestamp_proof first for wallet-only payment.','inputSchema':{'type':'object','properties':{}}},{'name':'innernet_onboarding','description':'Free connection check and authentication, payment and funding setup instructions. Does not charge or create data.','inputSchema':{'type':'object','properties':{},'additionalProperties':False},'annotations':{'readOnlyHint':True,'openWorldHint':False}}]
   managed=getattr(r.state,'managed_key',None)
   read_only=bool(managed and managed['scope']=='read') or bool(getattr(r.state,'oauth_owner',None) and 'agents:write' not in r.state.scopes)
   creation=[] if read_only else [{'name':'innernet_'+op,'description':s['description']+' Cost: '+str(s['price_microusdc'])+' micro-USDC. Managed write keys use credits; direct x402 accepts MCP payment metadata. '+('Wallet-only: no registration or bearer; retain the signed result.' if s['mode']=='proof' else 'Private: configure a locally generated bearer BEFORE signing payment; retain it for retrieval. Encrypt locally where applicable.')+' Supply a stable idempotency_key for credit calls.','inputSchema':mcp_schema(s)} for op,s in sorted(OPS.items(),key=lambda item:item[1]['mode']!='proof') if service_availability(s)=='implemented' and s['mode'] not in ('paid_delivery','webhook')]
   return ok({'tools':[mcp_metadata.decorate(x) for x in free]+[mcp_metadata.decorate(x,x['name'][9:]) for x in creation]+[mcp_metadata.decorate(x) for x in followups if not read_only or x['name']!='innernet_workflow_action']})
  if method=='tools/call':
   name=params.get('name',''); args=params.get('arguments',{})
   if not isinstance(name,str):return err(-32602,'Invalid tool name')
   if name in {'innernet_list_services','innernet_onboarding',*(x['name'] for x in followups)}:live_activity.note(r,operation=name)
   elif isinstance(name,str) and name.startswith('innernet_') and name[9:] in OPS:live_activity.note(r,operation=name[9:])
   if getattr(r.state,'managed_key',None) and r.state.managed_key['scope']=='read' and name not in ('innernet_list_services','innernet_onboarding','innernet_credit_balance','innernet_read_object','innernet_get_workflow','innernet_resolve_identity','innernet_get_custody_share','innernet_get_webhook_events'): return err(-32602,'Read-only key',403)
   if not isinstance(args,dict): return err(-32602,'Arguments must be an object')
   args=dict(args)
   if 'idempotency_key' in args: r.state.idem=args.pop('idempotency_key')
   if name=='innernet_list_services': result=catalog()
   elif name=='innernet_onboarding': result=onboarding_guide()
   elif name in {x['name'] for x in followups}:
    try:
     obj=text(args.get('id'),HEX) if name!='innernet_credit_balance' else None
     if name=='innernet_credit_balance': result=credit_status(r)
     elif name=='innernet_read_object': result=read(obj,r)
     elif name=='innernet_get_workflow': result=get_workflow(obj,r)
     elif name=='innernet_resolve_identity': result=resolve_identity(obj)
     elif name=='innernet_get_custody_share': result=custody_share(obj,r)
     elif name=='innernet_get_webhook_events': result=webhook_status(obj,r)
     else:
      if getattr(r.state,'oauth_owner',None) and 'agents:write' not in r.state.scopes: fail(403,'agents:write scope required')
      if args.get('action') not in ('append','close','accept','complete','check_in') or not isinstance(args.get('body'),dict): fail(422,'Invalid or restricted workflow action')
      result=workflow_action(obj,args['action'],args['body'],r)
    except HTTPException as e: live_activity.note(r,app_status=e.status_code); return ok({'isError':True,'content':[{'type':'text','text':str(e.detail)}]})
   elif name.startswith('innernet_') and name[9:] in OPS:
    meta=params.get('_meta',{})
    if not isinstance(meta,dict):return err(-32602,'Invalid metadata')
    if 'x402/payment' in meta:
     payment=meta['x402/payment']
     if not isinstance(payment,dict) or r.headers.get('payment-signature'):return err(-32602,'Supply exactly one payment authorization')
     if getattr(r.state,'use_credit',False) or r.headers.get('x-innernet-billing')=='credit':return err(-32602,'Credit keys cannot submit wallet payments')
     encoded=b64(payment)
     if len(encoded)>65536:return err(-32602,'Payment authorization too large')
     r.state.mcp_payment=encoded;live_activity.note(r,payment_present=1)
    try: out=process(name[9:],args,r)
    except HTTPException as e: live_activity.note(r,app_status=e.status_code); return ok({'isError':True,'content':[{'type':'text','text':str(e.detail)}]})
    live_activity.note(r,app_status=out.status_code)
    result=json.loads(out.body)
    if out.status_code==402:
     r.state.mcp_quote_sent=True
     return ok({'isError':True,'structuredContent':result,'content':[{'type':'text','text':json.dumps(result,separators=(',',':'))}]})
    if out.headers.get('PAYMENT-RESPONSE'):
     return ok({'content':[{'type':'text','text':json.dumps(result)}],'structuredContent':result,'_meta':{'x402/payment-response':unb64(out.headers['PAYMENT-RESPONSE'])}})
   else: return err(-32602,'Unknown tool')
   return ok({'content':[{'type':'text','text':json.dumps(result)}],'structuredContent':result})
  return err(-32601,'Method not found')
 recover_topups=funding.install(app,db,lock,owner=owner,fail=fail,text=text,LABEL=LABEL,canon=canon,sha=sha,signed=signed,pay=pay,available=available,origin=origin)
 @app.on_event('startup')
 def recover_confirmed():
  # Only locally recorded successful confirmations; never invoke settle here.
  recover_topups()
  with lock:
   rows=db.execute("SELECT r.owner,r.idem,j.settlement,j.requirements FROM requests r JOIN settlement_journal j ON r.object_id=j.id WHERE r.status='pending' AND j.state='confirmed'").fetchall()
  for row in rows:
   try: finish(row['owner'],row['idem'],json.loads(row['settlement']),json.loads(row['requirements']))
   except Exception:
    import logging
    logging.getLogger('innernet.recovery').exception('Confirmed service activation failed; operator review required')
 import a2a_gateway
 a2a_gateway.install(app,origin,OPS,schema,process,owner,credit_status)
 operations.install(app,db,lock,root,owner)
 accounts_portal.install(app,db,lock)
 launch_control.install(app,root,db,lock,OPS,pay,policy)
 app.add_middleware(guard.Guard,max_body=MAX_BODY)
 app.state.activity_health={'dropped_writes':0}
 app.add_middleware(live_activity.Activity,health=app.state.activity_health,path=root/"agents.db",ops=tuple(OPS),key=hashlib.sha256(b"innernet-activity-v1"+keyfile.read_bytes()).digest())
 return app
