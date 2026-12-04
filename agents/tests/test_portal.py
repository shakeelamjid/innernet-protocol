from test_agents import Fake,TestClient,create_app,hdr,BODY
from test_funding import quote
from payments import b64
import base64,json,sqlite3

def setup(c):
 r=c.post('/v1/accounts/register',json={});assert r.status_code==200,r.text
 root=r.json()['recovery_credential']; h=hdr(root); a=c.post('/v1/accounts/agents',json={'label':'Test agent'},headers=h).json()['id'];return root,a

def issue(c,root,a,scope,budget=0):
 r=c.post('/v1/accounts/agents/'+a+'/keys',headers=hdr(root),json={'scope':scope,'budget_microusdc':budget});assert r.status_code==200,r.text;return r.json()

def fund(c,key):
 path='/v1/credits/topups';body={'amount_microusdc':1000000};h=hdr(key,'fund1');q=c.post(path,json=body,headers=h);assert q.status_code==402,q.text;quote=json.loads(base64.b64decode(q.headers['payment-required']));p={'x402Version':2,'resource':quote['resource'],'accepted':quote['accepts'][1],'payload':{'signature':'portal-fund'}};r=c.post(path,json=body,headers={**h,'PAYMENT-SIGNATURE':b64(p)});assert r.status_code==200,r.text

def test_portal_end_to_end(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_SELF_SERVICE_ENABLED','true');monkeypatch.setenv('AGENT_TOPUPS_ENABLED','true');c=TestClient(create_app(tmp_path,Fake(),''));root,a=setup(c);root2,a2=setup(c);w=issue(c,root,a,'write',10000);read=issue(c,root,a,'read');f=issue(c,root,a,'fund');other=issue(c,root2,a2,'read')
 assert c.post('/v1/accounts/agents/'+a+'/keys',json={'scope':'read'},headers=hdr(root2)).status_code==404
 assert c.post('/v1/store_encrypted_object',json=BODY,headers=hdr(w['api_key'])).status_code==402
 with sqlite3.connect(tmp_path/'agents.db') as db:assert db.execute('SELECT spent FROM portal_keys WHERE id=?',(w['id'],)).fetchone()[0]==0
 assert c.post('/v1/credits/topups',json={'amount_microusdc':1000000},headers=hdr(w['api_key'])).status_code==403
 fund(c,f['api_key']);r=c.post('/v1/store_encrypted_object',json=BODY,headers=hdr(w['api_key']));assert r.status_code==200,r.text;obj=r.json()['id'];assert c.post('/v1/store_encrypted_object',json=BODY,headers=hdr(w['api_key'])).json()['id']==obj
 assert c.post('/v1/store_encrypted_object',json=BODY,headers=hdr(w['api_key'],'new')).status_code==403
 assert c.get('/v1/objects/'+obj,headers=hdr(read['api_key'])).status_code==200
 assert c.get('/v1/objects/'+obj,headers=hdr(other['api_key'])).status_code==404
 assert c.post('/v1/store_encrypted_object',json=BODY,headers=hdr(read['api_key'])).status_code==403
 assert c.delete('/v1/objects/'+obj,headers=hdr(read['api_key'])).status_code==403
 assert c.get('/v1/objects/'+obj,headers=hdr(f['api_key'])).status_code==403
 m={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'innernet_store_encrypted_object','arguments':{**BODY,'idempotency_key':'mcp'}}};assert 'error' in c.post('/mcp',json=m,headers=hdr(read['api_key'])).json()
 assert c.delete('/v1/accounts/agents/'+a+'/keys/'+w['id'],headers=hdr(root)).status_code==200
 assert c.get('/v1/credits',headers=hdr(w['api_key'])).status_code==401
 new=issue(c,root,a,'write',10000);assert c.get('/v1/objects/'+obj,headers=hdr(new['api_key'])).status_code==200
 p=c.get('/v1/accounts/me',headers=hdr(root)).json();assert p['agents'][0]['balance_microusdc']==990000 and w['api_key'] not in json.dumps(p)

def test_portal_disabled_and_csp(tmp_path,monkeypatch):
 monkeypatch.delenv('AGENT_SELF_SERVICE_ENABLED',raising=False);c=TestClient(create_app(tmp_path,Fake(),''));assert c.post('/v1/accounts/register',json={}).status_code==503
 r=c.get('/console');assert r.status_code==200 and "frame-ancestors 'none'" in r.headers['content-security-policy'];assert c.get('/console.js').status_code==200
 assert c.get('/v1/credits',headers=hdr('ink_'+'x'*43)).status_code==401

def test_signup_cap(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_SELF_SERVICE_ENABLED','true');monkeypatch.setenv('AGENT_SIGNUPS_PER_HOUR','1');c=TestClient(create_app(tmp_path,Fake(),''));setup(c);assert c.post('/v1/accounts/register',json={}).status_code==429

def test_a2a_v1(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_SELF_SERVICE_ENABLED','true');monkeypatch.setenv('AGENT_TOPUPS_ENABLED','true');c=TestClient(create_app(tmp_path,Fake(),''));root,a=setup(c);w=issue(c,root,a,'write',10000);f=issue(c,root,a,'fund');fund(c,f['api_key']);
 card=c.get('/a2a/v1/agent-card.json').json();assert card['supportedInterfaces'][0]['protocolVersion']=='1.0';assert c.get('/.well-known/agent-card.json').json()['protocolVersion']=='0.3.0'
 msg={'jsonrpc':'2.0','id':1,'method':'SendMessage','params':{'message':{'role':'ROLE_USER','messageId':'msg1','parts':[{'data':{'operation':'store_encrypted_object','arguments':BODY,'idempotency_key':'a2a1'}}]}}}
 r=c.post('/a2a/v1',json=msg,headers=hdr(w['api_key'])).json();assert r['result']['message']['role']=='ROLE_AGENT';assert r['result']['message']['parts'][0]['data']['id']
