"""Private, bounded Agentic HTTP telemetry; payment data comes from the existing journal."""
import hashlib, hmac, json, logging, re, sqlite3, time, threading, secrets
from pathlib import Path
from collections import Counter
from starlette.concurrency import run_in_threadpool
from payments import ASSETS

LIMIT=50000
DAYS=30
LOG=logging.getLogger('innernet.activity')
# Never persist raw request paths, query strings, bodies, headers, IPs or credentials.
KNOWN={'/','/healthz','/v1/status','/v1/services','/v1/networks','/v1/payment-readiness','/openapi.json','/discovery/openapi.json','/docs','/console','/mcp','/a2a','/a2a/v1','/.well-known/x402','/.well-known/oauth-protected-resource/mcp','/v1/credits','/v1/credits/history','/v1/credits/funding-options','/v1/credits/topups','/mcp/funding','/v1/receipt-key','/v1/workflow-tools','/.well-known/agent-card.json','/a2a/v1/agent-card.json'}
INQUIRIES={'/','/v1/services','/v1/networks','/v1/payment-readiness','/openapi.json','/discovery/openapi.json','/docs','/console','/.well-known/x402','/.well-known/oauth-protected-resource/mcp','/.well-known/agent-card.json','/a2a/v1/agent-card.json','/v1/workflow-tools'}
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
    columns={r[1] for r in db.execute('PRAGMA table_info(activity_events)')}
    for name,kind in {'call_id':'TEXT','phase':'TEXT','operation':'TEXT','request_tag':'TEXT','journal_id':'TEXT','auth_state':'TEXT','quote_microusdc':'INTEGER','billing':'TEXT','app_status':'INTEGER','client':'TEXT','updated_ms':'INTEGER','replay':'INTEGER','quote_sent':'INTEGER'}.items():
        if name not in columns:db.execute(f'ALTER TABLE activity_events ADD COLUMN {name} {kind}')
    db.execute('CREATE UNIQUE INDEX IF NOT EXISTS activity_call_id ON activity_events(call_id)')
    # Rows left open by a previous process are not successful requests.
    db.execute("UPDATE activity_events SET phase='interrupted' WHERE phase NOT IN ('complete','interrupted') AND call_id IS NOT NULL")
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
    if endpoint in ('/healthz','/v1/status'):return 'health'
    if endpoint in INQUIRIES:return 'inquiry'
    if endpoint.startswith(('/v1/credits','/mcp/funding','/v1/delivery')):return 'billing'
    return 'access'

def tag(key,domain,value):
    return hmac.new(key,domain+b'\0'+value,hashlib.sha256).hexdigest()[:24]

def note(r,**fields):
    """Only fixed, server-generated metadata. No request bodies or secrets."""
    ctx=getattr(r.state,'activity_context',None)
    if not ctx:return
    activity,call_id=ctx
    activity.update(call_id,fields)

def correlate(r,who,idem,operation):
    ctx=getattr(r.state,'activity_context',None)
    if not ctx:return
    activity,_=ctx
    if not isinstance(idem,str) or len(idem)>128:return
    note(r,operation=operation,request_tag=tag(activity.key,b'request-v1',(who+'\0'+idem).encode()),auth_state='credential parsed')

def mark_owner(r,who):
    ctx=getattr(r.state,'activity_context',None)
    if ctx:
        activity,_=ctx
        note(r,agent=tag(activity.key,b'owner-v1',who.encode()),auth_state='credential parsed')

class Activity:
    def __init__(self,app,*,path,ops,key,health=None):
        self.app,self.path,self.ops,self.key=app,path,frozenset(ops),key
        self.dropped=0;self.count=0;self.lock=threading.Lock();self.health=health if health is not None else {}
    def _write(self,sql,args,prune=False):
        try:
            with self.lock:
                db=connect(self.path)
                try:
                    with db:
                        db.execute(sql,args)
                        if prune:
                            self.count+=1
                            if self.count%64==1:
                                db.execute('DELETE FROM activity_events WHERE started<?',(int(time.time())-DAYS*86400,))
                                db.execute('DELETE FROM activity_events WHERE id <= (SELECT coalesce(max(id),0)-? FROM activity_events)',(LIMIT,))
                finally:db.close()
        except Exception:
            self.dropped+=1;self.health['dropped_writes']=self.dropped
            if self.dropped==1 or self.dropped%100==0:LOG.warning('Activity write failed; dropped events=%d',self.dropped)
    def update(self,call_id,fields):
        allowed={'phase','operation','request_tag','journal_id','auth_state','quote_microusdc','billing','app_status','agent','status','elapsed_ms','endpoint','category','replay','quote_sent'}
        fields={k:v for k,v in fields.items() if k in allowed}
        if not fields:return
        fields['updated_ms']=int(time.time()*1000)
        self._write('UPDATE activity_events SET '+','.join(k+'=?' for k in fields)+' WHERE call_id=?',(*fields.values(),call_id))
    async def __call__(self,scope,receive,send):
        if scope['type']!='http' or scope.get('path','').startswith('/ops/'):
            return await self.app(scope,receive,send)
        started=int(time.time()); clock=time.monotonic(); status=None; quote_sent=False
        headers=dict(scope.get('headers',[]));raw=headers.get(b'authorization',b'')
        credential='none';agent=None
        if raw:
            credential='bearer' if raw.startswith(b'Bearer ') else 'other'
            if raw.startswith(b'Bearer ink_'):credential='managed key'
            if raw.startswith(b'Bearer ') and 7<len(raw)<=8192:
                agent=tag(self.key,b'activity-agent-v1',raw[7:])
        ua=headers.get(b'user-agent',b'')[:512].lower()
        client=next((label for needle,label in ((b'python-httpx','Python HTTPX'),(b'python-requests','Python Requests'),(b'curl/','curl'),(b'mozilla/','Browser'),(b'node','Node'),(b'go-http-client','Go')) if needle in ua),'Other client' if ua else 'Not supplied')
        call_id=secrets.token_hex(12);endpoint=route_name(scope,self.ops)
        method=scope.get('method','OTHER')
        if method not in ('GET','POST','HEAD','DELETE','OPTIONS','PUT','PATCH'):method='OTHER'
        operation=endpoint[4:] if endpoint.startswith('/v1/') and endpoint[4:] in self.ops else None
        await run_in_threadpool(self._write,'INSERT INTO activity_events(started,method,endpoint,category,credential,agent,call_id,phase,operation,auth_state,client,updated_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(started,method,endpoint,category(endpoint,None),credential,agent,call_id,'received',operation,'not evaluated',client,int(time.time()*1000)),True)
        scope.setdefault('state',{})['activity_context']=(self,call_id)
        async def observe(message):
            nonlocal status,quote_sent
            if message['type']=='http.response.start':
                status=message['status'];quote_sent=any(k.lower()==b'payment-required' for k,v in message.get('headers',[]))
            await send(message)
        try:await self.app(scope,receive,observe)
        finally:
            endpoint=route_name(scope,self.ops)
            fields=dict(endpoint=endpoint,category=category(endpoint,status),status=status,quote_sent=int(quote_sent),elapsed_ms=int((time.monotonic()-clock)*1000),phase='complete' if status is not None else 'interrupted')
            if status in (401,403):fields['auth_state']='denied / forbidden'
            await run_in_threadpool(self.update,call_id,fields)

def snapshot(path,ops):
    db=connect(path,True);now=int(time.time());cut=now-86400
    try:
        db.execute('BEGIN')
        events=[]
        for r in db.execute("""SELECT a.*,j.state journal_state,j.requirements journal_requirements,j.settlement journal_settlement,c.delta credit_delta
          FROM activity_events a LEFT JOIN settlement_journal j ON a.journal_id=j.id LEFT JOIN credit_entries c ON c.ref='charge:'||a.journal_id AND c.kind='charge' WHERE a.started>=? ORDER BY a.id DESC LIMIT 250""",(now-DAYS*86400,)):
            event=dict(r);rawq=event.pop('journal_requirements');raws=event.pop('journal_settlement');event.pop('journal_id',None)
            event['phase']=event['phase'] or 'complete'
            if event['app_status'] in (401,403):event['auth_state']='denied / forbidden'
            credit=event.pop('credit_delta'); event['payment_state']=event.pop('journal_state') or ('credit charged' if credit is not None and credit<0 else 'quote issued / unpaid' if event['quote_sent'] else 'unpaid / 402' if event['status']==402 or event['app_status']==402 else 'no payment recorded')
            if credit is not None and credit<0:event['amount_microusdc']=-credit;event['network']='service-credit'
            try:
                q=json.loads(rawq) if rawq else {};st=json.loads(raws) if raws else {}
                if q.get('network') in ASSETS:
                    event['network']=q['network'];event['amount_microusdc']=int(q['amount'])
                for field,pattern,value in [('transaction',TX,st.get('transaction')),('payer',ADDR,st.get('payer')),('treasury',ADDR,q.get('payTo'))]:
                    if isinstance(value,str) and pattern.fullmatch(value):event[field]=value
            except (TypeError,ValueError,KeyError,AttributeError):pass
            events.append(event)
        stats=dict(db.execute('''SELECT count(*) requests,count(DISTINCT agent) agents,
          coalesce(sum(category='inquiry'),0) inquiries,coalesce(sum(status=402),0) quotes,
          coalesce(sum(status IN (401,403)),0) denials,coalesce(sum(status=429),0) throttled,
          coalesce(sum(status>=500 OR phase='interrupted'),0) errors,coalesce(round(avg(elapsed_ms)),0) avg_ms,coalesce(sum(phase NOT IN ('complete','interrupted')),0) in_flight
          FROM activity_events WHERE started>=?''',(cut,)).fetchone())
        hours={r[0]:{'hour':r[0]*3600,'requests':r[1],'errors':r[2]} for r in db.execute("SELECT started/3600,count(*),sum(status>=500 OR phase='interrupted') FROM activity_events WHERE started>=? GROUP BY started/3600",(cut,))}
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
