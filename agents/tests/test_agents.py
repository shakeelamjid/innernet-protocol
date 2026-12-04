import sys, pathlib, tempfile, secrets, hashlib, base64, json, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1])); sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'sdk/python'))
from app import create_app, OPS
from payments import b64, ASSETS
from innernet_agents import encrypt,decrypt,new_key,verify_record
from fastapi.testclient import TestClient
import pytest

A=secrets.token_urlsafe(32); B=secrets.token_urlsafe(32); CAP=secrets.token_urlsafe(32); KEY=new_key(); ENV=encrypt(b'test payload',KEY); BODY={'envelope':ENV,'ttl_seconds':600}
def hdr(t=A,idem='req1'): return {'Authorization':'Bearer '+t,'Idempotency-Key':idem}
class Fake:
 def __init__(self): self.settles=0; self.fail=False
 def accepts(self,amount): return [{'scheme':'exact','network':n,'amount':str(amount),'asset':ASSETS[n][0],'payTo':('0x'+'1'*40 if n.startswith('eip155:') else '11111111111111111111111111111111'),'maxTimeoutSeconds':60,'extra':{}} for n in list(ASSETS)[:2]]
 def verify(self,p,r): return {'isValid':True}
 def settle(self,p,r):
  self.settles+=1
  if self.fail: raise TimeoutError()
  return {'success':True,'network':r['network'],'transaction':'tx'+str(self.settles)}
@pytest.fixture
def dev(tmp_path): return TestClient(create_app(tmp_path,Fake(),A))
def test_catalog(dev):
 c=dev.get('/v1/services').json(); assert len(c['services'])==30; assert len(OPS)==15
 assert dev.post('/v1/request_human_approval',json={},headers=hdr()).status_code==404
 assert dev.get('/healthz').json()['test_mode']
def test_storage_and_replay(dev):
 r=dev.post('/v1/store_encrypted_object',json=BODY,headers=hdr()); assert r.status_code==200,r.text
 o=r.json()['id']; assert decrypt(dev.get('/v1/objects/'+o,headers=hdr()).json()['data']['envelope'],KEY)==b'test payload'
 assert dev.get('/v1/objects/'+o,headers=hdr(B)).status_code==404
 assert dev.post('/v1/store_encrypted_object',json=BODY,headers=hdr()).json()['id']==o
 assert dev.post('/v1/store_encrypted_object',json={**BODY,'ttl_seconds':900},headers=hdr()).status_code==409
 assert dev.delete('/v1/objects/'+o,headers=hdr()).status_code==200
 assert dev.get('/v1/objects/'+o,headers=hdr()).status_code==404
def test_one_time(dev):
 body={**BODY,'capability_sha256':hashlib.sha256(CAP.encode()).hexdigest()}; r=dev.post('/v1/send_one_time_secret',json=body,headers=hdr()); assert r.status_code==200,r.text; p=r.json()['redeem_path']
 assert dev.post(p,json={},headers=hdr(B)).status_code==404
 assert dev.post(p,json={},headers=hdr(CAP)).status_code==200
 assert dev.post(p,json={},headers=hdr(CAP)).status_code==404
def test_state_and_proof(dev):
 for i in range(2): assert dev.post('/v1/save_agent_state',json={**BODY,'namespace':'agent','key':'session'},headers=hdr(idem='s'+str(i))).status_code==200
 assert dev.get('/v1/latest/state/agent/session',headers=hdr()).status_code==200
 r=dev.post('/v1/create_timestamp_proof',json={'sha256':'0'*64},headers=hdr(idem='proof')).json(); pin=dev.get('/v1/receipt-key').json()['public_key']; assert verify_record(r['proof'],pin)['sha256']=='0'*64
 for i in range(2):
  r=dev.post('/v1/record_agent_action',json={'sha256':str(i)*64},headers=hdr(idem='audit'+str(i))).json(); rec=verify_record(r['proof'],pin); assert (rec['previous'] is None)==(i==0)
def test_schedule_and_validation(dev):
 r=dev.post('/v1/schedule_data_release',json={**BODY,'capability_sha256':hashlib.sha256(CAP.encode()).hexdigest(),'release_at':int(time.time())+200},headers=hdr()); assert r.status_code==200,r.text
 assert dev.post(r.json()['redeem_path'],json={},headers=hdr(CAP)).status_code==404
 assert dev.post('/v1/store_encrypted_secret',json={'plaintext':'unsafe'},headers=hdr(idem='unsafe')).status_code==422
 assert dev.post('/v1/store_encrypted_object',json=BODY).status_code==401
def paid(client,idem,chain=0):
 r=client.post('/v1/store_encrypted_object',json=BODY,headers=hdr(idem=idem)); assert r.status_code==402,r.text
 q=json.loads(base64.b64decode(r.headers['payment-required'])); p={'x402Version':2,'resource':q['resource'],'accepted':q['accepts'][chain],'payload':{'signature':'sig'+idem}}
 h={**hdr(idem=idem),'PAYMENT-SIGNATURE':b64(p)}; return h,client.post('/v1/store_encrypted_object',json=BODY,headers=h)
def test_multichain_settlement_and_replay(tmp_path):
 f=Fake(); c=TestClient(create_app(tmp_path,f,''));
 for chain in range(2):
  h,r=paid(c,'tx'+str(chain),chain); assert r.status_code==200,r.text; assert 'payment-response' in r.headers
  assert c.post('/v1/store_encrypted_object',json=BODY,headers=h).json()==r.json()
  assert c.post('/v1/store_encrypted_object',json=BODY,headers={**h,'Idempotency-Key':'replay'+str(chain)}).status_code==409
 assert f.settles==2
def test_uncertain_settlement(tmp_path):
 f=Fake(); f.fail=True; c=TestClient(create_app(tmp_path,f,'')); h,r=paid(c,'uncertain'); assert r.status_code==503
 assert c.post('/v1/store_encrypted_object',json=BODY,headers=h).status_code==409; assert f.settles==1
def test_mcp(dev):
 r=dev.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':'tools/list'}); assert r.status_code==200; assert len(r.json()['result']['tools'])==16
 r=dev.post('/mcp',json={'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'innernet_store_encrypted_object','arguments':BODY}},headers=hdr()); assert not r.json()['result'].get('isError'),r.text
