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
 c=dev.get('/v1/services').json(); assert len(c['services'])==30; assert len(OPS)==30
 assert dev.post('/v1/create_paid_delivery',json={},headers=hdr()).status_code==422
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
 r=dev.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':'tools/list'}); assert r.status_code==200; assert 'innernet_onboarding' in {t['name'] for t in r.json()['result']['tools']}; assert 'innernet_create_paid_delivery' not in {t['name'] for t in r.json()['result']['tools']}
 r=dev.post('/mcp',json={'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'innernet_store_encrypted_object','arguments':BODY}},headers=hdr()); assert not r.json()['result'].get('isError'),r.text

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import workflows
C=secrets.token_urlsafe(32)
def digest(t): return hashlib.sha256(t.encode()).hexdigest()
def make(dev,op,body):
 r=dev.post('/v1/'+op,json=body,headers=hdr(idem=secrets.token_hex(8))); assert r.status_code==200,r.text; return r.json()
def get(dev,o,t=A): return dev.get('/v1/workflows/'+o,headers=hdr(t))
def act(dev,o,action,body,t=B,idem=None): return dev.post('/v1/workflows/'+o+'/actions/'+action,json=body,headers=hdr(t,idem or secrets.token_hex(8)))
def participants(*ts): return {'participant_sha256s':[digest(t) for t in ts],'ttl_seconds':600}
@pytest.mark.parametrize('op',['create_agent_workspace','create_agent_mailbox','create_data_collection','request_document_upload'])
def test_append_workflows(dev,op):
 o=make(dev,op,participants(B))['id']; assert get(dev,o,C).status_code==404
 assert act(dev,o,'append',{'envelope':ENV},t=C).status_code==404
 r=act(dev,o,'append',{'envelope':ENV},idem='append'); assert r.status_code==200,r.text
 assert act(dev,o,'append',{'envelope':ENV},idem='append').json()==r.json()
 assert act(dev,o,'append',{'envelope':ENV,'x':1},idem='append').status_code==409
 assert decrypt(get(dev,o).json()['events'][0]['data']['envelope'],KEY)==b'test payload'
 assert len(get(dev,o).json()['events'])==1
 if op=='request_document_upload': assert act(dev,o,'append',{'envelope':ENV}).status_code==409
 assert act(dev,o,'close',{},t=A).json()['status']=='closed'
 assert act(dev,o,'append',{'envelope':ENV}).status_code==409
 assert dev.delete('/v1/objects/'+o,headers=hdr()).status_code==200
 assert get(dev,o,B).status_code==404

def test_task(dev):
 o=make(dev,'delegate_agent_task',{**participants(B),'envelope':ENV})['id']
 assert get(dev,o,B).json()['data']['envelope']==ENV
 assert act(dev,o,'complete',{'envelope':ENV}).status_code==409
 assert act(dev,o,'accept',{}).json()['status']=='accepted'
 assert act(dev,o,'complete',{'envelope':ENV}).json()['status']=='completed'
 assert get(dev,o).json()['events'][-1]['data']['envelope']==ENV

def test_approval(dev):
 o=make(dev,'request_human_approval',{**participants(B),'sha256':'0'*64,'summary':'Approve order'})['id']
 assert 'Approve' in dev.get('/approve/'+o).text
 assert act(dev,o,'approve',{},t=A).status_code==403
 assert act(dev,o,'approve',{},t=C).status_code==404
 result=act(dev,o,'approve',{}); assert result.json()['status']=='approved'
 assert verify_record(result.json()['receipt'],dev.get('/v1/receipt-key').json()['public_key'])['subject_sha256']=='0'*64
 assert act(dev,o,'reject',{}).status_code==409

def test_quorum(dev):
 o=make(dev,'request_multi_party_approval',{**participants(B,C),'threshold':2,'sha256':'0'*64,'summary':'Approve'})['id']
 assert act(dev,o,'approve',{}).json()['status']=='pending'
 assert act(dev,o,'approve',{}).status_code==409
 assert act(dev,o,'approve',{},t=C).json()['status']=='approved'
 o=make(dev,'request_multi_party_approval',{**participants(B,C),'threshold':2,'sha256':'0'*64,'summary':'Approve'})['id']
 assert act(dev,o,'reject',{}).json()['status']=='rejected'

def test_escrow(dev):
 o=make(dev,'create_conditional_escrow',{**participants(B),'threshold':1,'sha256':'0'*64,'summary':'Release','envelope':ENV,'capability_sha256':digest(C)})['id']; p='/v1/redeem/'+o
 assert dev.post(p,json={},headers=hdr(C)).status_code==404
 assert 'envelope' not in get(dev,o,B).json()['data']
 assert dev.post('/v1/grant_temporary_access',json={'object_id':o,'capability_sha256':digest(C)},headers=hdr(idem='bypass')).status_code==404
 assert act(dev,o,'approve',{}).json()['status']=='approved'
 assert dev.post(p,json={},headers=hdr(B)).status_code==404
 assert dev.post(p,json={},headers=hdr(C)).json()['data']['envelope']==ENV

def test_checkin(dev,monkeypatch):
 now=int(time.time()); o=make(dev,'create_check_in_deadline',{**BODY,'deadline':now+10,'capability_sha256':digest(C)})['id']; p='/v1/redeem/'+o
 assert dev.post(p,json={},headers=hdr(C)).status_code==404
 assert act(dev,o,'check_in',{'deadline':now+30},t=A).json()['status']=='armed'
 monkeypatch.setattr(workflows.time,'time',lambda:now+15); assert dev.post(p,json={},headers=hdr(C)).status_code==404
 monkeypatch.setattr(workflows.time,'time',lambda:now+31); assert dev.post(p,json={},headers=hdr(C)).status_code==200
 assert act(dev,o,'check_in',{'deadline':now+40},t=A).status_code==409

def test_sealed_bid(dev,monkeypatch):
 now=int(time.time()); o=make(dev,'create_sealed_bidding',{**participants(B,C),'deadline':now+15})['id']; assert act(dev,o,'append',{'envelope':ENV}).status_code==200
 assert get(dev,o).json()['events']==[]; assert get(dev,o,C).json()['events']==[]
 assert act(dev,o,'close',{},t=A).status_code==409
 monkeypatch.setattr(workflows.time,'time',lambda:now+16); assert len(get(dev,o).json()['events'])==1
 assert act(dev,o,'append',{'envelope':ENV},t=C).status_code==409

def test_identity_and_signature(dev):
 key=Ed25519PrivateKey.generate(); pub=base64.b64encode(key.public_key().public_bytes_raw()).decode(); sig=lambda m:base64.b64encode(key.sign(m.encode())).decode()
 o=make(dev,'register_agent_identity',{'public_key':pub,'signature':sig('innernet-identity-v1:'+digest(A)+':'+pub)})['id']; assert dev.get('/v1/identities/'+o).json()['data']['public_key']==pub
 assert dev.post('/v1/register_agent_identity',json={'public_key':pub,'signature':sig('wrong')},headers=hdr(idem='forged')).status_code==422
 o=make(dev,'request_document_signature',{**participants(B),'public_key':pub,'sha256':'1'*64})['id']
 assert act(dev,o,'sign',{'signature':sig('wrong')}).status_code==422
 assert act(dev,o,'sign',{'signature':sig('innernet-document-v1:'+o+':'+('1'*64))}).json()['status']=='signed'

def test_workflow_mcp(dev):
 o=make(dev,'create_agent_workspace',participants(B))['id']; body={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'innernet_get_workflow','arguments':{'id':o}}}
 assert not dev.post('/mcp',json=body,headers=hdr()).json()['result'].get('isError')
 body['params']={'name':'innernet_workflow_action','arguments':{'id':o,'action':'approve','body':{}}}; assert dev.post('/mcp',json=body,headers=hdr()).json()['result']['isError']

def test_paid_workflow_and_migration(tmp_path):
 f=Fake(); c=TestClient(create_app(tmp_path,f,'')); body=participants(B); path='/v1/create_agent_mailbox'; h=hdr(idem='mailbox-paid')
 quote=c.post(path,json=body,headers=h).json(); pay={'x402Version':2,'resource':quote['resource'],'accepted':quote['accepts'][1],'payload':{'signature':'mailbox-solana'}}
 r=c.post(path,json=body,headers={**h,'PAYMENT-SIGNATURE':b64(pay)}); assert r.status_code==200,r.text; o=r.json()['id']; assert f.settles==1
 assert act(c,o,'append',{'envelope':ENV}).status_code==200
 # Reopen existing data directory; additive schema is idempotent.
 c2=TestClient(create_app(tmp_path,f,'')); assert len(get(c2,o).json()['events'])==1
 assert c2.post(path,json=body,headers=h).json()==r.json(); assert f.settles==1

import extras

def test_custody(dev):
 o=make(dev,'create_multi_party_custody',{'threshold':2,'shares':[{'participant_sha256':digest(B),'envelope':ENV},{'participant_sha256':digest(C),'envelope':encrypt(b'other share',KEY)}]})['id']; path='/v1/custody/'+o+'/share'
 assert dev.get(path,headers=hdr(A)).status_code==404
 assert dev.get(path,headers=hdr(B)).json()['envelope']==ENV
 assert decrypt(dev.get(path,headers=hdr(C)).json()['envelope'],KEY)==b'other share'
 assert dev.get('/v1/objects/'+o,headers=hdr(B)).status_code==404
 assert dev.post('/v1/grant_temporary_access',json={'object_id':o,'capability_sha256':digest(C)},headers=hdr(idem='custody-bypass')).status_code==404
 assert dev.post('/v1/create_multi_party_custody',json={'threshold':3,'shares':[{'participant_sha256':digest(B),'envelope':ENV},{'participant_sha256':digest(C),'envelope':ENV}]},headers=hdr(idem='invalid-custody')).status_code==422

def test_threshold_round_trip():
 pytest.importorskip('Crypto.Protocol.SecretSharing')
 from innernet_agents import split_key,recover_key
 shares=split_key(KEY,3,5); assert recover_key([shares[0],shares[2],shares[4]],3)==KEY
 with pytest.raises(ValueError): recover_key(shares[:2],3)
 with pytest.raises(ValueError): recover_key([shares[0]]*3,3)

@pytest.mark.parametrize('chain',[0,1])
def test_delivery(tmp_path,monkeypatch,chain):
 addresses={list(ASSETS)[0]:'0x'+'2'*40,list(ASSETS)[1]:'22222222222222222222222222222222'}
 monkeypatch.setenv('AGENT_DELIVERY_SELLERS_JSON',json.dumps({'seller':{'owner_sha256':digest(A),'addresses':addresses}})); f=Fake(); c=TestClient(create_app(tmp_path,f,A))
 o=make(c,'create_paid_delivery',{'envelope':ENV,'buyer_sha256':digest(B),'seller_id':'seller','amount_microusdc':5000})['id']; path='/v1/delivery/'+o+'/purchase'
 assert c.post(path,json={},headers=hdr(C)).status_code==404
 assert c.get('/v1/objects/'+o,headers=hdr(B)).status_code==404
 r=c.post(path,json={},headers=hdr(B)); assert r.status_code==402; q=r.json(); req=q['accepts'][chain]; assert req['payTo']==addresses[req['network']]
 h={**hdr(B),'PAYMENT-SIGNATURE':b64({'x402Version':2,'resource':q['resource'],'accepted':req,'payload':{'signature':'buyer-payment'}})}
 r=c.post(path,json={},headers=h); assert r.status_code==200,r.text; assert r.json()['envelope']==ENV; assert f.settles==1
 assert c.post(path,json={},headers=hdr(B)).json()==r.json(); assert f.settles==1
 assert c.delete('/v1/objects/'+o,headers=hdr(A)).status_code==409
 assert c.post(path,json={},headers=hdr(C)).status_code==404

def test_webhook(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_WEBHOOK_DESTINATIONS_JSON',json.dumps({'callback':{'owner_sha256':digest(A),'url':'https://example.com/callback'}})); app=create_app(tmp_path,Fake(),A); c=TestClient(app)
 o=make(c,'register_persistent_webhook',{'destination_id':'callback','ttl_seconds':600})['id']; path='/v1/webhooks/'+o+'/events'; body={'event':'task_done','sha256':'a'*64}
 assert c.post(path,json=body,headers=hdr(B)).status_code==404
 r=c.post(path,json=body,headers=hdr(A)); assert r.status_code==200; assert c.post(path,json=body,headers=hdr(A)).json()==r.json()
 assert c.post(path,json={**body,'event':'different'},headers=hdr(A)).status_code==409
 calls=[]
 def send(url,body): calls.append((url,json.loads(body))); return len(calls)>1
 monkeypatch.setattr(extras,'post_https',send); app.state.webhook_tick(); status=c.get(path,headers=hdr()).json()['events'][0]; assert status['attempts']==1 and status['state']=='queued'
 now=int(time.time()); monkeypatch.setattr(extras.time,'time',lambda:now+31); app.state.webhook_tick(); status=c.get(path,headers=hdr()).json()['events'][0]; assert status['state']=='delivered' and status['attempts']==2; assert calls[0]==calls[1]
 assert verify_record(calls[0][1],c.get('/v1/receipt-key').json()['public_key'])['sha256']=='a'*64

def test_webhook_private_ip_blocked(monkeypatch):
 import socket
 monkeypatch.setattr(extras.socket,'getaddrinfo',lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))])
 with pytest.raises(ValueError): extras.post_https('https://example.com/x',b'{}')

# v0.4 payment safety and recovery.
def test_confirmation_survives_interrupted_activation(tmp_path,monkeypatch):
 import settlement_journal as j
 f=Fake(); c=TestClient(create_app(tmp_path,f,''),raise_server_exceptions=False)
 orig=j.applied
 def crash(*args): raise RuntimeError('simulated activation failure')
 monkeypatch.setattr(j,'applied',crash)
 h,r=paid(c,'crash-after-confirm'); assert r.status_code==500
 st=c.get('/v1/requests/crash-after-confirm',headers=hdr()).json(); assert st['payment_status']=='confirmed' and st['retry_same_request']
 assert c.get('/v1/requests/crash-after-confirm',headers=hdr(B)).status_code==404
 monkeypatch.setattr(j,'applied',orig)
 # Restart with the same database and no second facilitator settlement.
 c=TestClient(create_app(tmp_path,f,'')); r=c.post('/v1/store_encrypted_object',json=BODY,headers=h)
 assert r.status_code==200,r.text; assert f.settles==1
 assert c.get('/v1/requests/crash-after-confirm',headers=hdr()).json()['payment_status']=='applied'

def test_uncertain_status_no_rebroadcast(tmp_path):
 f=Fake(); f.fail=True; c=TestClient(create_app(tmp_path,f,'')); h,r=paid(c,'uncertain-status'); assert r.status_code==503
 st=c.get('/v1/requests/uncertain-status',headers=hdr()).json(); assert st['payment_status']=='uncertain' and not st['retry_same_request']
 assert c.post('/v1/store_encrypted_object',json=BODY,headers=h).status_code==409 and f.settles==1

def test_live_payment_gate_and_network_filter(monkeypatch):
 from payments import Payments
 import json
 monkeypatch.setenv('AGENT_TREASURIES_JSON',json.dumps({'eip155:8453':'0x'+'1'*40,'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp':'11111111111111111111111111111111'}))
 monkeypatch.setenv('AGENT_PAYMENTS_ENABLED','false'); monkeypatch.delenv('AGENT_CDP_KEY_ID',raising=False); monkeypatch.delenv('AGENT_CDP_KEY_SECRET',raising=False)
 assert Payments().accepts(1000)==[]
 monkeypatch.setenv('AGENT_PAYMENTS_ENABLED','true'); p=Payments(); monkeypatch.setattr(p,'call',lambda *a:{'kinds':[{'x402Version':2,'scheme':'exact','network':n,'extra':{'feePayer':'11111111111111111111111111111111'}} for n in ASSETS]})
 assert len(p.accepts(1000))==2; assert p.readiness()['mode']=='configured'
 assert p.accepts(1000)[0]['extra']['assetTransferMethod']=='eip3009'

def test_sdk_usdc_allowlist():
 from innernet_agents import allowed_option
 a=Fake().accepts(1000)[0]; net=a['network']; addresses={net:a['payTo']}
 assert allowed_option(a,1000,[net],addresses)
 assert not allowed_option({**a,'asset':'0x'+'2'*40},1000,[net],addresses)
 assert not allowed_option({**a,'amount':'1001'},1000,[net],addresses)
 assert not allowed_option({**a,'payTo':'0x'+'2'*40},1000,[net],addresses)
 assert not allowed_option({**a,'extra':{'paymentFlow':'upfront'}},1000,[net],addresses)

def test_delivery_confirmation_recovery(tmp_path,monkeypatch):
 import settlement_journal as j
 from payment_report import report
 net=list(ASSETS)[0]; addresses={net:'0x'+'2'*40}
 monkeypatch.setenv('AGENT_DELIVERY_SELLERS_JSON',json.dumps({'seller':{'owner_sha256':digest(A),'addresses':addresses}})); f=Fake(); c=TestClient(create_app(tmp_path,f,A),raise_server_exceptions=False)
 o=make(c,'create_paid_delivery',{'envelope':ENV,'buyer_sha256':digest(B),'seller_id':'seller','amount_microusdc':5000})['id']; path='/v1/delivery/'+o+'/purchase'
 q=c.post(path,json={},headers=hdr(B)).json(); h={**hdr(B),'PAYMENT-SIGNATURE':b64({'x402Version':2,'resource':q['resource'],'accepted':q['accepts'][0],'payload':{'signature':'buyer-crash'}})}
 orig=j.applied
 def crash(*args): raise RuntimeError('simulated interrupted delivery')
 monkeypatch.setattr(j,'applied',crash)
 assert c.post(path,json={},headers=h).status_code==500
 assert c.get(path+'-status',headers=hdr(B)).json()['payment_status']=='confirmed'
 assert c.get(path+'-status',headers=hdr(C)).status_code==404
 assert report(tmp_path/'agents.db')['unresolved'][0]['kind']=='delivery'
 monkeypatch.setattr(j,'applied',orig)
 c=TestClient(create_app(tmp_path,f,A)); r=c.post(path,json={},headers=hdr(B)); assert r.status_code==200,r.text; assert r.json()['envelope']==ENV and f.settles==1
 assert report(tmp_path/'agents.db')['unresolved']==[]
