from test_agents import A,B,Fake,create_app,TestClient,hdr,b64,pytest,json,base64,digest
from backup import backup
from ops_report import report
import sqlite3

def quote(c,idem='fund',chain=0,amount=1000000):
 path='/v1/credits/topups'; body={'amount_microusdc':amount}; h=hdr(idem=idem)
 r=c.post(path,json=body,headers=h); assert r.status_code==402,r.text
 q=json.loads(base64.b64decode(r.headers['payment-required'])); p={'x402Version':2,'resource':q['resource'],'accepted':q['accepts'][chain],'payload':{'signature':'topup'+idem}}
 return path,body,{**h,'PAYMENT-SIGNATURE':b64(p)}

def test_funding_disabled(tmp_path,monkeypatch):
 monkeypatch.delenv('AGENT_TOPUPS_ENABLED',raising=False); c=TestClient(create_app(tmp_path,Fake(),''))
 assert c.post('/v1/credits/topups',json={'amount_microusdc':1000000},headers=hdr()).status_code==503

def test_funding_two_networks_and_backup(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_TOPUPS_ENABLED','true'); src=tmp_path/'data'; f=Fake(); c=TestClient(create_app(src,f,''))
 for i in range(2):
  path,body,h=quote(c,idem='fund'+str(i),chain=i); r=c.post(path,json=body,headers=h); assert r.status_code==200,r.text
  assert c.post(path,json=body,headers=h).json()==r.json()
  assert c.post(path,json=body,headers={**h,'Idempotency-Key':'different'+str(i)}).status_code==409
  assert c.get('/v1/credits/topups/fund'+str(i),headers=hdr(B)).status_code==404
  assert c.post(path,json={'amount_microusdc':2000000},headers=h).status_code==409
 assert f.settles==2
 assert c.get('/v1/credits',headers=hdr()).json()['balance_microusdc']==2000000
 assert report(src/'agents.db')['credit_funding_microusdc']==2000000
 dest=backup(src,tmp_path/'backup'); assert (dest/'receipt.key').read_bytes()==(src/'receipt.key').read_bytes()
 with sqlite3.connect(dest/'agents.db') as db: assert db.execute('SELECT sum(balance) FROM credit_accounts').fetchone()[0]==2000000

def test_uncertain_funding(tmp_path,monkeypatch):
 monkeypatch.setenv('AGENT_TOPUPS_ENABLED','true'); f=Fake(); f.fail=True; c=TestClient(create_app(tmp_path,f,'')); path,body,h=quote(c)
 assert c.post(path,json=body,headers=h).status_code==503
 assert c.post(path,json=body,headers=h).status_code==409
 assert c.get('/v1/credits/topups/fund',headers=hdr()).json()['payment_status']=='uncertain'
 assert c.get('/v1/credits',headers=hdr()).json()['balance_microusdc']==0 and f.settles==1
