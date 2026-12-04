import base64,hashlib,json,secrets
from pathlib import Path
import httpx,jwt,pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric import ed25519,ec
from cryptography.hazmat.primitives import serialization
from app import create_app
from payments import Payments
import launch_control as lc
from test_agents import Fake,A,B,BODY,hdr
from agent_route import AgentRoute,PREFIX
BASE='eip155:8453';T={BASE:'0x'+'1'*40};OP='create_timestamp_proof';OPS_TOKEN='O'*48

def auth():return {'Authorization':'Bearer '+OPS_TOKEN}
def setup(monkeypatch,tmp_path):
 monkeypatch.setenv('AGENT_OPS_TOKEN',OPS_TOKEN);monkeypatch.setenv('AGENT_TREASURIES_JSON',json.dumps(T))
 monkeypatch.setattr(lc,'probe',lambda t:{'ok':True,'networks':list(t),'credentials_present':True})
 return TestClient(create_app(tmp_path,Fake(),''))
def body(mode='pilot',rev='initial',**kw):return {'revision':rev,'mode':mode,'treasuries':T,'approve_treasury':True,'prices':{},'disabled':[],**kw}
def test_private_and_public_gate(monkeypatch,tmp_path):
 c=setup(monkeypatch,tmp_path)
 assert c.get('/ops/control').status_code==401
 assert c.post('/ops/control',headers=auth(),json=body('public',approve_public=True)).status_code==422
 assert c.post('/ops/control',headers=auth(),json=body(approve_treasury=False)).status_code==422
 assert c.post('/ops/control',headers=auth(),json=body(treasuries={BASE:'0x'+'0'*40})).status_code==422
 r=c.post('/ops/control',headers=auth(),json=body());assert r.status_code==200,r.text
 token=r.json()['pilot_token'];p=lc.load(tmp_path);assert p['pilot_sha256']==hashlib.sha256(token.encode()).hexdigest() and token not in (tmp_path/lc.FILENAME).read_text()
 assert (tmp_path/lc.FILENAME).stat().st_mode&0o077==0
 assert c.post('/ops/control',headers=auth(),json=body()).status_code==409
 c=TestClient(create_app(tmp_path,Fake(),''));assert c.get('/v1/status').json()['mode']=='pilot'
 assert c.post('/v1/store_encrypted_object',headers=hdr(B),json=BODY).status_code==403
 assert c.post('/v1/store_encrypted_object',headers=hdr(token),json=BODY).status_code==402
 assert c.post('/v1/credits/topups',headers=hdr(B),json={'amount_microusdc':1000000}).status_code==403
 assert c.get('/.well-known/x402').json()['resources']==[]
 assert c.post('/ops/control',headers=auth(),json=body('public',p['revision'],approve_public=True)).status_code==409
 monkeypatch.setattr(lc,'verify_networks',lambda *a:{BASE:{'treasury':T[BASE],'transaction':'mock','checked_at':1}})
 r=c.post('/ops/control',headers=auth(),json=body('public',p['revision'],approve_public=True,registration=True,prices={OP:7000},disabled=['store_encrypted_object']));assert r.status_code==200,r.text
 c=TestClient(create_app(tmp_path,Fake(),''));assert c.get('/v1/status').json()['mode']=='public';assert c.get('/v1/store_encrypted_object').status_code==503
 assert c.post('/v1/store_encrypted_object',headers=hdr(),json=BODY).status_code==503
 r=c.get('/v1/'+OP);assert r.status_code==402 and r.json()['accepts'][0]['amount']=='7000'
 assert next(s for s in c.get('/v1/services').json()['services'] if s['operation']==OP)['price_microusdc']==7000

def test_public_proxy_hides_admin(monkeypatch,tmp_path):
 setup(monkeypatch,tmp_path);a=create_app(tmp_path,Fake(),'');h=FastAPI();c=TestClient(AgentRoute(h,'https://innernetcorp.com',transport=httpx.ASGITransport(app=a)),base_url='https://innernetcorp.com')
 assert c.get(PREFIX+'/ops/control',headers=auth()).status_code==404
 assert c.post(PREFIX+'/ops/control/probe',headers=auth(),json={}).status_code==404
 assert c.get(PREFIX+'/v1/status').status_code==200

@pytest.mark.parametrize('alg',['EdDSA','ES256'])
def test_cdp_jwt_formats(monkeypatch,alg):
 for k in ('AGENT_CDP_KEY_ID','AGENT_CDP_KEY_SECRET','AGENT_FACILITATOR'):monkeypatch.delenv(k,raising=False)
 if alg=='EdDSA':
  k=ed25519.Ed25519PrivateKey.generate();secret=base64.b64encode(k.private_bytes_raw()).decode()
 else:
  k=ec.generate_private_key(ec.SECP256R1());secret=k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()
 monkeypatch.setenv('AGENT_CDP_KEY_ID','test-key');monkeypatch.setenv('AGENT_CDP_KEY_SECRET',secret)
 def fake(method,url,**kwargs):
  assert method=='GET' and url.endswith('/supported');token=kwargs['headers']['Authorization'].split()[1];claims=jwt.decode(token,k.public_key(),algorithms=[alg],audience='cdp_service');assert claims['uri']=='GET '+url.split('://')[1];return httpx.Response(200,json={'kinds':[]},request=httpx.Request(method,url))
 monkeypatch.setattr(httpx,'request',fake);assert Payments().call('GET','supported')=={'kinds':[]}

def test_pilot_evidence_bound_to_applied_owner(monkeypatch,tmp_path):
 from payments import b64
 import sqlite3,threading
 c=setup(monkeypatch,tmp_path);r=c.post('/ops/control',headers=auth(),json=body());token=r.json()['pilot_token'];p=lc.load(tmp_path)
 c=TestClient(create_app(tmp_path,Fake(),''));data={'sha256':'a'*64};h=hdr(token,'pilot1');q=c.post('/v1/'+OP,headers=h,json=data).json();signed={'x402Version':2,'resource':q['resource'],'accepted':q['accepts'][0],'payload':{'signature':'testpilot'}}
 assert c.post('/v1/'+OP,headers={**h,'PAYMENT-SIGNATURE':b64(signed)},json=data).status_code==200
 monkeypatch.setattr(lc,'evidence',lambda *a:{'status':'amount_matches','finalized':True})
 with sqlite3.connect(tmp_path/'agents.db') as db:
  assert lc.verify_networks(db,threading.Lock(),T,p['pilot_sha256'])[BASE]['transaction']=='tx1'
  assert lc.verify_networks(db,threading.Lock(),T,'0'*64)=={}
  assert lc.verify_networks(db,threading.Lock(),{BASE:'0x'+'2'*40},p['pilot_sha256'])=={}
  monkeypatch.setattr(lc,'evidence',lambda *a:{'status':'not_finalized'})
  assert lc.verify_networks(db,threading.Lock(),T,p['pilot_sha256'])=={}

def test_bridge_uses_private_token(monkeypatch,tmp_path):
 import importlib.util,asyncio
 spec=importlib.util.spec_from_file_location('test_bridge',Path(__file__).resolve().parents[2]/'innernet2/registry_service/agent_admin.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 monkeypatch.setenv('AGENT_OPS_TOKEN',OPS_TOKEN);monkeypatch.setenv('AGENT_EMBEDDED_ENABLED','true')
 def fake(r):
  assert str(r.url)=='http://127.0.0.1:8081/ops/control/probe';assert r.headers['authorization']=='Bearer '+OPS_TOKEN;assert 'cookie' not in r.headers
  return httpx.Response(200,json={'ok':True})
 r=asyncio.run(m.call_agent('POST','/probe',{'treasuries':T},transport=httpx.MockTransport(fake)));assert r.status_code==200 and OPS_TOKEN not in r.body.decode()
