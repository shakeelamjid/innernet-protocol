from test_agents import (A,B,BODY,Fake,OPS,create_app,TestClient,hdr,digest,pytest,time,json)
import sqlite3, jwt, access, credits
from cryptography.hazmat.primitives.asymmetric import rsa
from types import SimpleNamespace
from jsonschema import Draft202012Validator

def fund(path,owner,amount=20000,ref='test'):
 db=sqlite3.connect(path/'agents.db'); credits.grant(db,owner,amount,ref); db.close()
def test_credit_atomic_and_replay(tmp_path):
 f=Fake(); c=TestClient(create_app(tmp_path,f,'')); fund(tmp_path,digest(A),10000)
 h={**hdr(),'X-INNERNET-BILLING':'credit'}; op='/v1/store_encrypted_object'
 x=c.post(op,json=BODY,headers=h); assert x.status_code==200,x.text
 price=OPS['store_encrypted_object']['price_microusdc']; assert x.json()['receipt']['record']['amount_microusdc']==price
 assert x.json()['receipt']['record']['network']=='service-credit'; assert f.settles==0
 assert c.post(op,json=BODY,headers=h).json()==x.json(); assert c.get('/v1/credits',headers=hdr()).json()['balance_microusdc']==10000-price
 assert c.post(op,json=BODY,headers={**h,'Authorization':'Bearer '+B}).status_code==402
 assert c.get('/v1/requests/req1',headers=hdr(B)).status_code==404
 db=sqlite3.connect(tmp_path/'agents.db'); assert db.execute('SELECT count(*) FROM requests WHERE owner=?',(digest(B),)).fetchone()[0]==0
 with pytest.raises(sqlite3.IntegrityError): credits.grant(db,digest(A),100,'test')
 db.close()
def test_credit_recovery(tmp_path,monkeypatch):
 c=TestClient(create_app(tmp_path,Fake(),'')); fund(tmp_path,digest(A)); h={**hdr(),'X-INNERNET-BILLING':'credit'}
 # Simulate a process interruption after the debit and reservation, before final activation.
 orig=credits.charged
 def crash(*a): raise RuntimeError('interrupt')
 monkeypatch.setattr(credits,'charged',crash)
 with pytest.raises(RuntimeError): c.post('/v1/store_encrypted_object',json=BODY,headers=h)
 monkeypatch.setattr(credits,'charged',orig)
 x=c.post('/v1/store_encrypted_object',json=BODY,headers=h); assert x.status_code==200,x.text
 assert c.get('/v1/credits',headers=hdr()).json()['balance_microusdc']==20000-OPS['store_encrypted_object']['price_microusdc']
def test_bazaar(tmp_path):
 c=TestClient(create_app(tmp_path,Fake(),''))
 for s in OPS.values():
  r=c.get(s['path'])
  if s['mode'] in ('paid_delivery','webhook'):
   assert r.status_code==503; continue
  assert r.status_code==402
  ext=r.json()['extensions']['bazaar']; Draft202012Validator(ext['schema']).validate(ext['info']); assert ext['info']['input']['method']=='POST'

def rpc(c,name,args,headers=None):
 return c.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}},headers=headers)
def test_oauth_mcp(tmp_path,monkeypatch):
 issuer='https://id.example.org'; audience='https://api.innernetcorp.com/mcp'; monkeypatch.setenv('AGENT_OAUTH_ISSUER',issuer); monkeypatch.setenv('AGENT_OAUTH_JWKS_URL',issuer+'/jwks'); monkeypatch.setenv('AGENT_OAUTH_AUDIENCE',audience)
 k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
 monkeypatch.setattr(jwt.PyJWKClient,'get_signing_key_from_jwt',lambda self,raw:SimpleNamespace(key=k.public_key()))
 def auth(scope='agents:read agents:write',aud=audience,sub='alice',exp=None):
  raw=jwt.encode({'iss':issuer,'aud':aud,'sub':sub,'iat':int(time.time()),'exp':int(time.time())+300 if exp is None else exp,'scope':scope},k,algorithm='RS256',headers={'kid':'test'})
  return {'Authorization':'Bearer '+raw}
 c=TestClient(create_app(tmp_path,Fake(),'')); fund(tmp_path,access.principal(issuer,'alice'))
 assert c.get('/.well-known/oauth-protected-resource/mcp').json()['resource']==audience
 payload={'jsonrpc':'2.0','id':1,'method':'tools/list'}
 assert c.post('/mcp',json=payload).status_code==401
 assert c.post('/mcp',json=payload,headers=auth(aud='wrong')).status_code==401
 assert c.post('/mcp',json=payload,headers=auth(exp=1)).status_code==401
 assert c.post('/mcp',json=payload,headers=auth(scope='other')).status_code==403
 args={**BODY,'idempotency_key':'oauth-test'}
 assert rpc(c,'innernet_store_encrypted_object',args,auth('agents:read')).json()['result']['isError']
 x=rpc(c,'innernet_store_encrypted_object',args,auth()); assert not x.json()['result'].get('isError'),x.text
 o=json.loads(x.json()['result']['content'][0]['text'])['id']
 assert not rpc(c,'innernet_read_object',{'id':o},auth('agents:read')).json()['result'].get('isError')
 assert rpc(c,'innernet_read_object',{'id':o},auth(sub='bob')).json()['result']['isError']
 assert rpc(c,'innernet_store_encrypted_object',args,auth()).json()==x.json()
 assert c.get('/v1/objects/'+o,headers=auth()).status_code==401

def test_a2a(tmp_path):
 c=TestClient(create_app(tmp_path,Fake(),'')); fund(tmp_path,digest(A)); card=c.get('/.well-known/agent-card.json').json(); assert card['protocolVersion']=='0.3.0' and len(card['skills'])==30
 req={'jsonrpc':'2.0','id':'r','method':'message/send','params':{'message':{'kind':'message','role':'user','messageId':'m','parts':[{'kind':'data','data':{'operation':'store_encrypted_object','arguments':BODY,'idempotency_key':'a2a'}}]}}}
 x=c.post('/a2a',json=req,headers=hdr()).json(); assert x['result']['kind']=='message'; o=x['result']['parts'][0]['data']['id']
 assert c.post('/a2a',json=req,headers=hdr()).json()['result']['parts'][0]['data']['id']==o
 assert 'error' in c.post('/a2a',json=req,headers=hdr(B)).json()
 assert 'error' in c.post('/a2a',json={**req,'method':'tasks/get'},headers=hdr()).json()

def test_sdk_tools_and_ops_report(tmp_path):
 from innernet_agents import Innernet
 from innernet_agents.tools import Tools
 from ops_report import report
 c=TestClient(create_app(tmp_path,Fake(),'')); fund(tmp_path,digest(A)); sdk=Innernet(A,billing='credit'); sdk.http.close(); sdk.http=c; c.headers.update(hdr())
 kit=Tools(sdk,['create_timestamp_proof']); d=kit.definitions()[0]; assert d['name']=='innernet_create_timestamp_proof' and 'idempotency_key' in d['parameters']['required']
 result=kit.invoke(d['name'],{'sha256':'0'*64,'idempotency_key':'sdk'}); assert result['receipt']['record']['network']=='service-credit'
 with pytest.raises(ValueError): kit.invoke('innernet_store_encrypted_object',{})
 x=sdk.store_encrypted_object(BODY,idempotency_key='sdk2'); assert sdk.read(x['id'])['id']==x['id']; assert sdk.request_status('sdk2')['payment_status']=='credit_charged'
 assert report(tmp_path/'agents.db')['credit_usage_microusdc']==OPS['create_timestamp_proof']['price_microusdc']+OPS['store_encrypted_object']['price_microusdc']
