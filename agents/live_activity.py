"""Private, bounded Agentic HTTP telemetry; payment data comes from the existing journal."""
import hashlib, hmac, json, logging, re, sqlite3, time, threading
from pathlib import Path
from collections import Counter
from starlette.concurrency import run_in_threadpool
from payments import ASSETS

LIMIT=50000
DAYS=30
LOG=logging.getLogger('innernet.activity')
# Never persist raw request paths, query strings, bodies, headers, IPs or credentials.
KNOWN={'/','/healthz','/v1/status','/v1/services','/v1/networks','/v1/payment-readiness','/openapi.json','/docs','/console','/mcp','/a2a','/a2a/v1','/.well-known/x402','/.well-known/oauth-protected-resource/mcp','/v1/credits','/v1/credits/history','/v1/credits/funding-options','/v1/credits/topups','/mcp/funding'}
INQUIRIES={'/','/v1/services','/v1/networks','/v1/payment-readiness','/openapi.json','/docs','/console','/.well-known/x402','/.well-known/oauth-protected-resource/mcp'}
TX=re.compile(r'(?:0x[0-9a-fA-F]{64}|[1-9A-HJ-NP-Za-km-z]{64,100})\Z')
ADDR=re.compile(r'(?:0x[0-9a-fA-F]{40}|[1-9A-HJ-NP-Za-km-z]{32,44})\Z')

def connect(path,readonly=False):
    db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode='+('ro' if readonly else 'rw'),uri=True,timeout=1.5)
    db.row_factory=sqlite3.Row
    return db

def init(db):
    db.executescript('''CREATE TABLE IF NOT EXISTS activity_events(
      id INTEGER PRIMARY KEY, started INTEGER NOT NULL, method TEXT NOT NULL,
      endpoint TEXT NOT NULL, category TEXT NOT NULL, credential TEXT NOT NULL,
      agent TEXT, status INTEGER, elapsed_ms INTEGER);
      CREATE INDEX IF NOT EXISTS activity_time ON activity_events(started);
      CREATE INDEX IF NOT EXISTS activity_journal_updated ON settlement_journal(updated DESC,id DESC);
    ''')
    db.commit()

def route_name(scope, ops):
    path=scope.get('path','')
    if path in KNOWN or path in {'/v1/'+op for op in ops}:return path
    route=scope.get('route'); pattern=getattr(route,'path',None)
    # Route templates are application-defined, never values from client paths.
    if isinstance(pattern,str) and pattern.startswith(('/v1/','/mcp/','/approve/','/a2a/','/.well-known/')) and len(pattern)<=120:return pattern
    # Early middleware rejections have no resolved route. Keep only fixed families.
    for prefix in ('/v1/requests/','/v1/objects/','/v1/workflows/','/v1/redeem/','/v1/identities/','/v1/custody/','/v1/delivery/','/v1/webhooks/','/v1/accounts/','/v1/credits/','/approve/'):
        if path.startswith(prefix):return prefix+'{redacted}'
    return '(unmatched)'

def category(endpoint,status):
    if status in (401,403,429):return 'security'
    if status==402:return 'payment_quote'
    if status is not None and status>=500:return 'error'
    if endpoint in INQUIRIES:return 'inquiry'
    if endpoint.startswith(('/v1/credits','/mcp/funding','/v1/delivery')):return 'billing'
    return 'access'

class Activity:
    def __init__(self,app,*,path,ops,key):
        self.app,self.path,self.ops,self.key=app,path,frozenset(ops),key
        self.dropped=0;self.count=0;self.lock=threading.Lock()
    def write(self,started,method,endpoint,credential,agent,status,elapsed):
        try:
            with self.lock:
                db=connect(self.path)
                try:
                    with db:
                        db.execute('INSERT INTO activity_events(started,method,endpoint,category,credential,agent,status,elapsed_ms) VALUES(?,?,?,?,?,?,?,?)',(started,method,endpoint,category(endpoint,status),credential,agent,status,elapsed))
                        self.count+=1
                        if self.count%64==1:
                            db.execute('DELETE FROM activity_events WHERE started<?',(int(time.time())-DAYS*86400,))
                            db.execute('DELETE FROM activity_events WHERE id <= (SELECT coalesce(max(id),0)-? FROM activity_events)',(LIMIT,))
                finally:db.close()
        except Exception:
            self.dropped+=1
            if self.dropped==1 or self.dropped%100==0:LOG.warning('Activity write failed; dropped events=%d',self.dropped)
    async def __call__(self,scope,receive,send):
        if scope['type']!='http' or scope.get('path','').startswith('/ops/'):
            return await self.app(scope,receive,send)
        started=int(time.time()); clock=time.monotonic(); status=None
        raw=next((v for k,v in scope.get('headers',[]) if k.lower()==b'authorization'),b'')
        credential='none';agent=None
        if raw:
            credential='bearer' if raw.startswith(b'Bearer ') else 'other'
            if raw.startswith(b'Bearer ink_'):credential='managed key'
            if raw.startswith(b'Bearer ') and 7<len(raw)<=8192:
                agent=hmac.new(self.key,b'activity-agent-v1\0'+raw[7:],hashlib.sha256).hexdigest()[:24]
        async def observe(message):
            nonlocal status
            if message['type']=='http.response.start':status=message['status']
            await send(message)
        try:await self.app(scope,receive,observe)
        finally:
            # One bounded record per HTTP request. No request/response body inspection.
            endpoint=route_name(scope,self.ops)
            method=scope.get('method','OTHER')
            if method not in ('GET','POST','HEAD','DELETE','OPTIONS','PUT','PATCH'):method='OTHER'
            await run_in_threadpool(self.write,started,method,endpoint,credential,agent,status,int((time.monotonic()-clock)*1000))

def snapshot(path,ops):
    db=connect(path,True);now=int(time.time());cut=now-86400
    try:
        db.execute('BEGIN')
        events=[dict(r) for r in db.execute('SELECT * FROM activity_events WHERE started>=? ORDER BY id DESC LIMIT 250',(now-DAYS*86400,))]
        stats=dict(db.execute('''SELECT count(*) requests,count(DISTINCT agent) agents,
          coalesce(sum(category='inquiry'),0) inquiries,coalesce(sum(status=402),0) quotes,
          coalesce(sum(status IN (401,403)),0) denials,coalesce(sum(status=429),0) throttled,
          coalesce(sum(status>=500 OR status IS NULL),0) errors,coalesce(round(avg(elapsed_ms)),0) avg_ms
          FROM activity_events WHERE started>=?''',(cut,)).fetchone())
        hours={r[0]:{'hour':r[0]*3600,'requests':r[1],'errors':r[2]} for r in db.execute('SELECT started/3600,count(*),sum(status>=500 OR status IS NULL) FROM activity_events WHERE started>=? GROUP BY started/3600',(cut,))}
        # No encrypted object body, request idempotency key, raw journal JSON or owner is returned.
        networks={};services={}; totals=Counter();recent=[]
        for r in db.execute('''SELECT j.id,j.kind,j.state,j.updated,j.requirements,j.settlement,o.op
          FROM settlement_journal j LEFT JOIN objects o ON o.id=j.id ORDER BY j.updated DESC,j.id DESC'''):
            try:
                q=json.loads(r['requirements']);s=json.loads(r['settlement']) if r['settlement'] else {}
                net=q['network'];amount=int(q['amount']);kind=r['kind'];state=r['state'];op=r['op'] if r['op'] in ops else kind
                if net not in ASSETS or not 0<amount<=10**12 or kind not in ('service','delivery','credit_topup'):continue
                if state not in ('reserved','uncertain','confirmed','applied','failed','rejected','cancelled'):state='other'
                if state=='applied':
                    totals[kind]+=amount;totals['applied_count']+=1
                    n=networks.setdefault(net,{'network':net,'service_microusdc':0,'funding_microusdc':0,'seller_microusdc':0,'applied_count':0});n['applied_count']+=1
                    n[{'service':'service_microusdc','credit_topup':'funding_microusdc','delivery':'seller_microusdc'}[kind]]+=amount
                    if kind=='service':
                        v=services.setdefault(op,{'operation':op,'count':0,'microusdc':0});v['count']+=1;v['microusdc']+=amount
                if state in ('reserved','uncertain','confirmed'):totals['unresolved']+=1
                if len(recent)<200:
                    tx=s.get('transaction');addr=q.get('payTo')
                    recent.append({'id':r['id'] if re.fullmatch('[0-9a-f]{64}',r['id'] or '') else None,'kind':kind,'operation':op,'network':net,'amount_microusdc':amount,'state':state,'updated':r['updated'],'transaction':tx if isinstance(tx,str) and TX.fullmatch(tx) else None,'treasury':addr if isinstance(addr,str) and ADDR.fullmatch(addr) else None})
            except (ValueError,TypeError,KeyError,AttributeError):continue
        return {'generated_at':now,'retention_days':DAYS,'retention_max_events':LIMIT,'events':events,'stats':stats,'hourly':list(hours.values()),'payments':recent,'totals':dict(totals),'networks':list(networks.values()),'services':sorted(services.values(),key=lambda x:x['microusdc'],reverse=True)}
    finally:db.close()
