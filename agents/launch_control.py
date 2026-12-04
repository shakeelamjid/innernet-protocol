"""Private launch configuration; applied by graceful agent-only restart."""
import hashlib,json,os,re,secrets,time,tempfile,threading
from pathlib import Path
from fastapi import HTTPException,Request
from payments import Payments,ASSETS
from reconcile import RPC,evidence,SOL
from ops_report import report
from live_activity import snapshot
FILENAME='launch-policy.json'
RPCS={'eip155:8453':'https://mainnet.base.org',SOL:'https://api.mainnet-beta.solana.com','eip155:137':'https://polygon-rpc.com','eip155:42161':'https://arb1.arbitrum.io/rpc','eip155:10':'https://mainnet.optimism.io','eip155:43114':'https://api.avax.network/ext/bc/C/rpc','eip155:1':'https://ethereum-rpc.publicnode.com'}
def load(root):
 p=Path(root)/FILENAME
 if not p.exists():return None
 if p.is_symlink() or p.stat().st_mode & 0o077:raise ValueError('Private policy required')
 return json.loads(p.read_text())
def save(root,data):
 fd,tmp=tempfile.mkstemp(prefix='.launch-',dir=root)
 try:
  with os.fdopen(fd,'w') as f:json.dump(data,f,sort_keys=True);f.flush();os.fsync(f.fileno())
  os.replace(tmp,Path(root)/FILENAME)
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
def addresses(value):
 if not isinstance(value,dict):raise ValueError('Invalid treasury map')
 for net,addr in value.items():
  if net not in ASSETS or not isinstance(addr,str):raise ValueError('Unsupported network')
  if net.startswith('eip155:'):
   if not re.fullmatch('0x[0-9a-fA-F]{40}',addr) or int(addr,16)==0:raise ValueError('Invalid EVM address')
  else:
   alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';n=0
   if not 32<=len(addr)<=44 or any(c not in alphabet for c in addr):raise ValueError('Invalid Solana address')
   for c in addr:n=n*58+alphabet.index(c)
   raw=b'\0'*(len(addr)-len(addr.lstrip('1')))+n.to_bytes((n.bit_length()+7)//8,'big')
   if len(raw)!=32 or not any(raw):raise ValueError('Invalid Solana address')
 return value
def apply_env(root):
 p=load(root)
 if not p:return
 addresses(p['treasuries']);mode=p['mode']
 if mode not in ('off','pilot','public'):raise ValueError('Invalid launch mode')
 os.environ.update(AGENT_TREASURIES_JSON=json.dumps(p['treasuries']),AGENT_PAYMENTS_ENABLED=str(mode!='off').lower(),AGENT_TOPUPS_ENABLED=str(mode!='off' and p['topups']).lower(),AGENT_SELF_SERVICE_ENABLED=str(mode=='public' and p['registration']).lower())
 os.environ['AGENT_RPC_URLS_JSON']=json.dumps({**RPCS,**json.loads(os.getenv('AGENT_RPC_URLS_JSON','{}'))})
def probe(treasuries):
 p=Payments();p.enabled=True;p.treasuries=addresses(treasuries);p.cache=None
 try:
  offers=p.accepts(5000);return {'ok':bool(offers),'credentials_present':bool(p.key and p.secret),'networks':[a['network'] for a in offers]}
 except Exception as e:return {'ok':False,'credentials_present':bool(p.key and p.secret),'networks':[],'error':type(e).__name__,'http_status':getattr(getattr(e,'response',None),'status_code',None)}
def verify_networks(db,lock,treasuries,owner_hash):
 urls={**RPCS,**json.loads(os.getenv('AGENT_RPC_URLS_JSON','{}'))}
 with lock:rows=db.execute("SELECT j.requirements,j.settlement FROM settlement_journal j JOIN requests r ON r.object_id=j.id WHERE j.state='applied' AND j.kind='service' AND r.owner=? AND r.status='done' ORDER BY j.updated DESC LIMIT 50",(owner_hash,)).fetchall()
 verified={};attempted=set()
 for row in rows:
  req=json.loads(row[0]);settled=json.loads(row[1]);net=req['network']
  if net not in treasuries or net in attempted:continue
  a,b=req['payTo'],treasuries[net]
  if (a.lower()!=b.lower() if net.startswith('eip155:') else a!=b):continue
  attempted.add(net)
  try:
   ev=evidence(req,settled['transaction'],RPC(urls[net]))
   if ev['status']=='amount_matches' and ev.get('finalized'):verified[net]={'transaction':settled['transaction'],'treasury':b,'checked_at':int(time.time())}
  except Exception:pass
 return verified
def install(app,root,db,lock,ops,pay,policy):
 auth=os.getenv('AGENT_OPS_TOKEN','');update_lock=threading.Lock()
 def authorize(r):
  if not auth or not secrets.compare_digest(r.headers.get('authorization','').encode(),('Bearer '+auth).encode()):raise HTTPException(401,'Operator authorization required')
 def current():return load(root) or {'revision':'initial','mode':'off','treasuries':dict(getattr(pay,'treasuries',{})),'pilot_sha256':'','topups':False,'registration':False,'prices':{},'disabled':[],'verified':{}}
 def state():
  p=policy or {};return {'mode':p.get('mode','legacy' if getattr(pay,'enabled',False) else 'off'),'policy_revision':p.get('revision','initial'),'verified_networks':list(p.get('verified',{})),'registration_enabled':os.getenv('AGENT_SELF_SERVICE_ENABLED','false')=='true','topups_enabled':os.getenv('AGENT_TOPUPS_ENABLED','false')=='true'}
 @app.get('/v1/status')
 def status():return {**state(),'ok':True,'service_count':len(ops),'paused_services':len((policy or {}).get('disabled',[])),'note':'Configuration and health only; not a service-level guarantee.'}
 @app.get('/ops/control',include_in_schema=False)
 def read(r:Request):
  authorize(r);p=current();return {'saved':{k:v for k,v in p.items() if k!='pilot_sha256'},'active':state(),'pilot_configured':bool(p['pilot_sha256']),'services':[{'operation':s['operation'],'name':s['name'],'price_microusdc':s['price_microusdc']} for s in ops.values()],'supported_networks':list(ASSETS),'finance':report(Path(root)/'agents.db')}
 @app.get('/ops/control/live',include_in_schema=False)
 def live(r:Request):
  authorize(r)
  return {**snapshot(Path(root)/'agents.db',ops),'telemetry_health':dict(getattr(app.state,'activity_health',{})),'active':state(),'configured_networks':list((policy or {}).get('treasuries',getattr(pay,'treasuries',{}))),'facilitator_networks_at_apply':(policy or {}).get('supported_at_apply',[])}
 @app.post('/ops/control/probe',include_in_schema=False)
 def check(body:dict,r:Request):
  authorize(r)
  try:return probe(body.get('treasuries',current()['treasuries']))
  except (ValueError,TypeError):raise HTTPException(422,'Invalid treasury or facilitator configuration')
 @app.post('/ops/control',include_in_schema=False)
 def update(body:dict,r:Request):
  authorize(r)
  with update_lock:
   old=current()
   if body.get('revision')!=old['revision'] or old['revision']!=state()['policy_revision']:raise HTTPException(409,'Configuration changed or applying; reload')
   mode=body.get('mode');topups=body.get('topups',False);registration=body.get('registration',False);prices=body.get('prices',{});disabled=body.get('disabled',[])
   if mode not in ('off','pilot','public') or type(topups) is not bool or type(registration) is not bool or (mode!='public' and registration):raise HTTPException(422,'Invalid launch mode')
   if not isinstance(prices,dict) or any(k not in ops or type(v) is not int or not 1000<=v<=1000000 for k,v in prices.items()):raise HTTPException(422,'Invalid prices')
   if not isinstance(disabled,list) or any(not isinstance(k,str) or k not in ops for k in disabled):raise HTTPException(422,'Invalid paused services')
   try:treasuries=addresses(body.get('treasuries',{}))
   except ValueError as e:raise HTTPException(422,str(e))
   pilot=old['pilot_sha256'];new_token=None
   if mode=='pilot' and (not pilot or body.get('rotate_pilot') is True):new_token=secrets.token_urlsafe(32);pilot=hashlib.sha256(new_token.encode()).hexdigest()
   # Pilot evidence is retained as historical metadata, never an activation gate.
   verified={n:v for n,v in old.get('verified',{}).items() if pilot==old['pilot_sha256'] and n in treasuries and v.get('treasury')==treasuries[n]}
   supported=[]
   if mode!='off':
    if not treasuries or body.get('approve_treasury') is not True:raise HTTPException(422,'Explicit treasury approval required')
    result=probe(treasuries)
    supported=sorted(set(result.get('networks',[])) & set(treasuries))
    if not result['ok'] or not supported:raise HTTPException(409,{'message':'No selected network supported by facilitator','probe':result})
    if mode=='pilot' and set(supported)!=set(treasuries):raise HTTPException(409,{'message':'Facilitator does not support every selected pilot network','probe':result})
   if mode=='public' and body.get('approve_public') is not True:raise HTTPException(422,'Explicit public launch approval required')
   p={'revision':secrets.token_hex(12),'mode':mode,'treasuries':treasuries,'pilot_sha256':pilot,'topups':topups,'registration':registration,'prices':prices,'disabled':sorted(set(disabled)),'verified':verified,'supported_at_apply':supported,'updated_at':int(time.time())}
   save(root,p);return {'saved':True,'revision':p['revision'],'restart':'agent process only','pilot_token':new_token,'warning':'Save pilot token securely; shown once. Wait for active revision.'}
