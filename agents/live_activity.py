"""Private, bounded Agentic HTTP telemetry; payment data comes from the existing journal."""
import hashlib, hmac, json, logging, re, sqlite3, time, threading, secrets
from pathlib import Path
from collections import Counter
from starlette.concurrency import run_in_threadpool
from payments import ASSETS

# Fixed labels only. User-Agent assertions are unverified.
MONITORS=((b'x402station','x402station'),(b'x402trust','x402trust'),(b'x402scan','x402scan'),(b'alalanet-prober','alalanet-prober'),(b'nitrograph-healthcheck','Nitrograph HealthCheck'),(b'sentineloracle','SentinelOracle'),(b'toolvetprobe','ToolVetProbe'),(b'uptimerobot','UptimeRobot'),(b'betteruptime','Better Uptime'))
def client_label(ua):
    ua=ua[:512].lower()
    for needle,label in MONITORS:
        if needle in ua:return 'Monitor: '+label
    if any(n in ua for n in (b'crawler',b'spider',b'indexer',b'healthcheck',b'googlebot',b'bingbot')):return 'Crawler / indexer'
    return next((label for needle,label in ((b'python-httpx','Python HTTPX'),(b'python-requests','Python Requests'),(b'curl/','curl'),(b'mozilla/','Browser'),(b'node','Node'),(b'go-http-client','Go')) if needle in ua),'Other client' if ua else 'Not supplied')

# Signed requests and problems must not be hidden as routine monitor traffic.
QUOTE_SQL = '(quote_sent=1 OR (payment_present IS NULL AND coalesce(app_status,status)=402))'
TRAFFIC_SQL = '''CASE WHEN payment_present=1 OR journal_id IS NOT NULL OR replay=1 THEN 'payment'
 WHEN endpoint='/mcp' AND method IN ('GET','HEAD','DELETE') AND status=405 AND app_status IS NULL THEN 'routine'
 WHEN status>=500 OR coalesce(app_status,status)>=500 OR phase='interrupted' THEN 'problem'
 WHEN endpoint='/mcp' AND coalesce(app_status,status) IN (400,404) AND (rpc_error_code=-32022 OR mcp_diagnostic IN ('retired lifecycle method','retired lifecycle notification')) THEN 'negotiation'
 WHEN coalesce(app_status,status) IN (401,403) THEN 'auth'
 WHEN category='security' OR category='error' OR coalesce(app_status,status)>=400 AND coalesce(app_status,status)!=402 THEN 'problem'
 WHEN coalesce(client,'') LIKE 'Monitor: %' OR category='health' THEN 'routine'
 WHEN '''+QUOTE_SQL+''' THEN 'quote'
 WHEN coalesce(app_status,status)=402 THEN 'problem'
 WHEN category='inquiry' OR operation IN ('MCP initialize','MCP server/discover','MCP tools/list','MCP prompts/list','MCP resources/list','MCP resources/templates/list','MCP ping','innernet_list_services','innernet_onboarding') THEN 'discovery'
 ELSE 'access' END'''

LIMIT=50000
DAYS=30
LOG=logging.getLogger('innernet.activity')
# Never persist raw request paths, query strings, bodies, headers, IPs or credentials.
KNOWN={'/','/healthz','/v1/status','/v1/services','/v1/networks','/v1/payment-readiness','/v1/onboarding','/v1/onboarding-guide','/v1/preview','/openapi.json','/discovery/openapi.json','/docs','/console','/mcp','/a2a','/a2a/v1','/.well-known/x402','/.well-known/oauth-protected-resource/mcp','/v1/credits','/v1/credits/history','/v1/credits/funding-options','/v1/credits/topups','/mcp/funding','/v1/receipt-key','/v1/workflow-tools','/.well-known/agent-card.json','/a2a/v1/agent-card.json'}
INQUIRIES={'/','/v1/services','/v1/networks','/v1/payment-readiness','/v1/onboarding','/v1/onboarding-guide','/v1/preview','/openapi.json','/discovery/openapi.json','/docs','/console','/.well-known/x402','/.well-known/oauth-protected-resource/mcp','/.well-known/agent-card.json','/a2a/v1/agent-card.json','/v1/workflow-tools'}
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
    for name,kind in {'call_id':'TEXT','phase':'TEXT','operation':'TEXT','request_tag':'TEXT','journal_id':'TEXT','auth_state':'TEXT','quote_microusdc':'INTEGER','billing':'TEXT','app_status':'INTEGER','client':'TEXT','updated_ms':'INTEGER','replay':'INTEGER','quote_sent':'INTEGER','payment_present':'INTEGER','payment_verified':'INTEGER','rpc_error_code':'INTEGER','mcp_revision':'TEXT','mcp_diagnostic':'TEXT','input_validated':'INTEGER'}.items():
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
        allowed={'phase','operation','request_tag','journal_id','auth_state','quote_microusdc','billing','app_status','agent','status','elapsed_ms','endpoint','category','replay','quote_sent','payment_present','payment_verified','rpc_error_code','mcp_revision','mcp_diagnostic','input_validated'}
        fields={k:v for k,v in fields.items() if k in allowed}
        if 'rpc_error_code' in fields and fields['rpc_error_code'] not in (-32700,-32600,-32601,-32602,-32002,-32020,-32022):fields.pop('rpc_error_code')
        if 'mcp_revision' in fields and fields['mcp_revision'] is not None and not (isinstance(fields['mcp_revision'],str) and (fields['mcp_revision']=='unrecognized' or re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',fields['mcp_revision']))):fields.pop('mcp_revision')
        if 'mcp_diagnostic' in fields and fields['mcp_diagnostic'] not in ('retired lifecycle method','retired lifecycle notification','routing header mismatch'):fields.pop('mcp_diagnostic')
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
        client=client_label(headers.get(b'user-agent',b''))
        payment_present=int(bool(headers.get(b'payment-signature')))
        call_id=secrets.token_hex(12);endpoint=route_name(scope,self.ops)
        method=scope.get('method','OTHER')
        if method not in ('GET','POST','HEAD','DELETE','OPTIONS','PUT','PATCH'):method='OTHER'
        operation=endpoint[4:] if endpoint.startswith('/v1/') and endpoint[4:] in self.ops else None
        await run_in_threadpool(self._write,'INSERT INTO activity_events(started,method,endpoint,category,credential,agent,call_id,phase,operation,auth_state,client,updated_ms,payment_present) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(started,method,endpoint,category(endpoint,None),credential,agent,call_id,'received',operation,'not evaluated',client,int(time.time()*1000),payment_present),True)
        scope.setdefault('state',{})['activity_context']=(self,call_id)
        async def observe(message):
            nonlocal status,quote_sent
            if message['type']=='http.response.start':
                status=message['status'];quote_sent=any(k.lower()==b'payment-required' for k,v in message.get('headers',[]))
            await send(message)
        try:await self.app(scope,receive,observe)
        finally:
            endpoint=route_name(scope,self.ops)
            fields=dict(endpoint=endpoint,category=category(endpoint,status),status=status,quote_sent=int(quote_sent or scope.get('state',{}).get('mcp_quote_sent',False)),elapsed_ms=int((time.monotonic()-clock)*1000),phase='complete' if status is not None else 'interrupted')
            if status in (401,403):fields['auth_state']='denied / forbidden'
            await run_in_threadpool(self.update,call_id,fields)

def snapshot(path,ops):
    db=connect(path,True);now=int(time.time());cut=now-86400
    try:
        db.execute('BEGIN')
        events=[]
        for r in db.execute("""SELECT a.*,""" + TRAFFIC_SQL + """ AS traffic_kind,j.state journal_state,j.requirements journal_requirements,j.settlement journal_settlement,c.delta credit_delta
          FROM activity_events a LEFT JOIN settlement_journal j ON a.journal_id=j.id LEFT JOIN credit_entries c ON c.ref='charge:'||a.journal_id AND c.kind='charge'
          WHERE a.id IN (
            SELECT id FROM (SELECT id FROM activity_events WHERE started>=? ORDER BY id DESC LIMIT 250)
            UNION SELECT id FROM (SELECT id FROM activity_events WHERE started>=? AND (""" + TRAFFIC_SQL + """)!='routine' ORDER BY id DESC LIMIT 250)
          ) ORDER BY a.id DESC""",(now-DAYS*86400,now-DAYS*86400)):
            event=dict(r);rawq=event.pop('journal_requirements');raws=event.pop('journal_settlement');event.pop('journal_id',None)
            event['phase']=event['phase'] or 'complete'
            if event['app_status'] is not None:event['category']=category(event['endpoint'],event['app_status'])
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
        # Aggregate retained calls, rather than the visible page of 250.
        traffic=dict(db.execute('SELECT ('+TRAFFIC_SQL+'),count(*) FROM activity_events WHERE started>=? GROUP BY 1',(cut,)))
        stats.update(dict(db.execute('''SELECT
          coalesce(sum('''+QUOTE_SQL+'''),0) quote_calls,
          coalesce(sum(payment_present=1),0) signed_calls,
          coalesce(sum(payment_verified=1),0) verified_calls,
          coalesce(sum(payment_present=1 AND coalesce(app_status,status) BETWEEN 400 AND 499),0) signed_rejected_calls,
          coalesce(sum(payment_present=1 AND coalesce(app_status,status)>=500),0) signed_error_calls,
          coalesce(sum(CASE WHEN payment_present IS NOT NULL THEN 1 ELSE 0 END),0) signature_observed_calls,
          coalesce(sum(('''+QUOTE_SQL+''') AND ('''+TRAFFIC_SQL+''')='quote'),0) nonroutine_quote_calls
          FROM activity_events WHERE started>=?''',(cut,)).fetchone()))
        # A non-routine quote is only a possible buying signal, not a verified buyer.
        candidate="("+QUOTE_SQL+") AND payment_present IS NOT 1 AND coalesce(client,'') NOT LIKE 'Monitor: %' AND coalesce(client,'') NOT IN ('Browser','Crawler / indexer')"
        conversion=dict(db.execute("SELECT "
            "coalesce(sum("+candidate+"),0) candidate_quotes,"
            "coalesce(sum(("+candidate+") AND method='POST'),0) candidate_post_quotes,"
            "coalesce(sum(("+candidate+") AND agent IS NULL),0) anonymous_candidate_quotes,"
            "count(DISTINCT CASE WHEN ("+candidate+") THEN agent END) candidate_credential_tags,"
            "coalesce(sum(operation IS NOT NULL AND quote_microusdc IS NOT NULL AND coalesce(app_status,status) IN (401,403)),0) service_access_denied,"
            "coalesce(sum(operation IS NOT NULL AND quote_microusdc IS NOT NULL AND coalesce(app_status,status)=422),0) service_invalid_input "
            "FROM activity_events WHERE started>=?",(cut,)).fetchone())
        conversion['known_routine_or_browser_quotes']=max(0,stats['quote_calls']-conversion['candidate_quotes'])
        conversion['repeat_quote_tags']=db.execute("SELECT count(*) FROM (SELECT agent FROM activity_events WHERE started>=? AND "+candidate+" AND agent IS NOT NULL GROUP BY agent HAVING count(*)>=2)",(cut,)).fetchone()[0]
        # Actual successful application validation is recorded separately from price-only probes.
        conversion['validated_quotes']=db.execute("SELECT count(*) FROM activity_events WHERE started>=? AND "+candidate+" AND input_validated=1",(cut,)).fetchone()[0]
        conversion['input_coverage_quotes']=db.execute("SELECT count(*) FROM activity_events WHERE started>=? AND "+candidate+" AND input_validated IS NOT NULL",(cut,)).fetchone()[0]
        conversion['price_only_quotes']=db.execute("SELECT count(*) FROM activity_events WHERE started>=? AND "+candidate+" AND (method IN ('GET','HEAD') OR input_validated=0)",(cut,)).fetchone()[0]
        conversion['unknown_input_quotes']=max(0,conversion['candidate_quotes']-conversion['validated_quotes']-conversion['price_only_quotes'])
        conversion['transports']=[dict(r) for r in db.execute("SELECT CASE WHEN endpoint='/mcp' OR endpoint LIKE '/mcp/%' THEN 'MCP' WHEN endpoint LIKE '/a2a%' THEN 'A2A' WHEN endpoint LIKE '/v1/%' THEN 'REST' ELSE 'Web / discovery' END transport,count(*) calls,coalesce(sum("+QUOTE_SQL+"),0) quotes,coalesce(sum("+candidate+"),0) candidates,coalesce(sum(payment_present=1),0) signed,coalesce(sum(payment_present IS NOT NULL),0) observed,coalesce(sum(coalesce(app_status,status) IN (404,405,422)),0) friction FROM activity_events WHERE started>=? GROUP BY 1",(cut,))]
        conversion['signed_calls']=stats['signed_calls']
        conversion['verified_calls']=stats['verified_calls']
        conversion['signed_rejected_calls']=stats['signed_rejected_calls']
        conversion['signed_error_calls']=stats['signed_error_calls']
        product_activity=[dict(r) for r in db.execute(
            "SELECT operation, count(*) calls, coalesce(sum("+candidate+"),0) candidate_quotes,"
            "coalesce(sum(payment_present=1),0) signed_calls,"
            "coalesce(sum(payment_present=1 AND coalesce(app_status,status) BETWEEN 400 AND 499),0) rejected,"
            "coalesce(sum(coalesce(app_status,status)>=500),0) errors "
            "FROM activity_events WHERE started>=? AND operation IS NOT NULL GROUP BY operation",(cut,)) if r['operation'] in ops]
        recent_wallets={}; service_counts=Counter()
        groups=[]
        # Anonymous clients are aggregates by fixed family, not individuals.
        for r in db.execute('''WITH recent AS (
          SELECT *, CASE WHEN agent IS NOT NULL AND agent!='' THEN 'tag:'||agent ELSE 'family:'||coalesce(client,'Unknown client') END AS caller_group,
          ('''+TRAFFIC_SQL+''') AS traffic_kind FROM activity_events WHERE started>=?
        ), grouped AS (
          SELECT caller_group,count(*) AS calls,max(id) AS latest_id, sum(CASE WHEN traffic_kind='payment' THEN 1 ELSE 0 END) AS payment_calls
          FROM recent GROUP BY caller_group
        ) SELECT g.caller_group,g.calls,g.payment_calls,r.agent,r.client,r.started,r.operation,r.endpoint,r.category,r.traffic_kind,r.status,r.app_status
        FROM grouped g JOIN recent r ON r.id=g.latest_id ORDER BY g.latest_id DESC LIMIT 30''',(now-300,)):
            groups.append(dict(r))
        active=dict(db.execute('''SELECT count(DISTINCT agent) credential_tags,
         count(DISTINCT CASE WHEN agent IS NULL OR agent='' THEN coalesce(client,'Unknown client') END) anonymous_families,
         count(*) calls FROM activity_events WHERE started>=?''',(now-300,)).fetchone())
        hours={r[0]:{'hour':r[0]*3600,'requests':r[1],'errors':r[2]} for r in db.execute("SELECT started/3600,count(*),sum(status>=500 OR phase='interrupted') FROM activity_events WHERE started>=? GROUP BY started/3600",(cut,))}
        # No encrypted object body, request idempotency key, raw journal JSON or owner is returned.
        networks={};services={}; totals=Counter();recent=[]; payer_counts=Counter(); missing_payer=0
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
                        if r['updated']>=cut:
                            totals['service_count_24h']+=1;totals['service_microusdc_24h']+=amount;service_counts[op]+=1
                            payer=s.get('payer')
                            if isinstance(payer,str) and ADDR.fullmatch(payer):
                                payer_counts[('evm',payer.lower()) if net.startswith('eip155:') else (net,payer)]+=1
                                key=(net,payer.lower() if net.startswith('eip155:') else payer)
                                if key not in recent_wallets and len(recent_wallets)<100:
                                    recent_wallets[key]={'network':net,'payer':key[1],'last_payment':r['updated'],'service':op,'transaction':s.get('transaction') if isinstance(s.get('transaction'),str) and TX.fullmatch(s['transaction']) else None}
                            else:missing_payer+=1
                        v=services.setdefault(op,{'operation':op,'count':0,'microusdc':0});v['count']+=1;v['microusdc']+=amount
                if state in ('reserved','uncertain','confirmed'):totals['unresolved']+=1
                if len(recent)<200:
                    tx=s.get('transaction');addr=q.get('payTo')
                    recent.append({'id':r['id'] if re.fullmatch('[0-9a-f]{64}',r['id'] or '') else None,'kind':kind,'operation':op,'network':net,'amount_microusdc':amount,'state':state,'updated':r['updated'],'transaction':tx if isinstance(tx,str) and TX.fullmatch(tx) else None,'treasury':addr if isinstance(addr,str) and ADDR.fullmatch(addr) else None})
            except (ValueError,TypeError,KeyError,AttributeError):continue
        conversion.update(applied_service_settlements=totals['service_count_24h'],payer_wallets=len(payer_counts),repeat_payer_wallets=sum(v>=2 for v in payer_counts.values()),settlements_without_payer=missing_payer)
        return {'service_counts_24h':dict(service_counts),'product_activity':product_activity,'known_wallets':list(recent_wallets.values()),'conversion':conversion,'generated_at':now,'retention_days':DAYS,'retention_max_events':LIMIT,'events':events,'stats':stats,'traffic':traffic,'recent_callers':groups,'active_callers':active,'hourly':list(hours.values()),'payments':recent,'totals':dict(totals),'networks':list(networks.values()),'services':sorted(services.values(),key=lambda x:x['microusdc'],reverse=True)}
    finally:db.close()
