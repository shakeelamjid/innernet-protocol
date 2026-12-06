import base64, json, sqlite3
from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
from app import create_app
from test_agents import Fake, hdr
from agent_route import AgentRoute, PREFIX
from launch_control import save
from payments import b64

ORIGIN='https://innernetcorp.com'
OP='create_timestamp_proof'

def setup(monkeypatch,tmp_path,mode='public',disabled=(),prices=None,fake=None):
    monkeypatch.setenv('AGENT_PUBLIC_URL',ORIGIN+PREFIX)
    monkeypatch.setenv('AGENT_CONTACT_EMAIL','operator@example.org')
    monkeypatch.setenv('AGENT_OPS_TOKEN','O'*48)
    monkeypatch.delenv('AGENT_DELIVERY_SELLERS_JSON',raising=False)
    monkeypatch.delenv('AGENT_WEBHOOK_DESTINATIONS_JSON',raising=False)
    save(tmp_path,{'mode':mode,'revision':'test','treasuries':{},'pilot_sha256':'f'*64,'topups':False,'registration':False,'prices':prices or {},'disabled':list(disabled),'verified':{}})
    f=fake or Fake()
    app=create_app(tmp_path,f,'')
    return TestClient(AgentRoute(FastAPI(),ORIGIN,transport=httpx.ASGITransport(app=app)),base_url=ORIGIN),f,TestClient(app)

def test_paid_discovery_and_every_probe(monkeypatch,tmp_path):
    c,f,internal=setup(monkeypatch,tmp_path,prices={OP:7000},disabled=['save_agent_state'])
    spec=c.get(PREFIX+'/discovery/openapi.json').json()
    paths=spec['paths']; assert len(paths)==27
    assert spec['info']['version']=='1.0.0-rc.15'
    assert c.get(PREFIX+'/healthz').json()['version']=='1.0.0-rc.15'
    assert spec['info']['contact']['email']=='operator@example.org'
    assert spec['servers']==[{'url':ORIGIN}]
    assert paths[PREFIX+'/v1/'+OP]['post']['x-payment-info']['price']['amount']=='0.007'
    assert all(p.startswith(PREFIX+'/v1/') for p in paths)
    d=c.get(PREFIX+'/.well-known/x402').json(); assert d['version']==1 and d['x402Version']==2
    assert set(d['resources'])=={ORIGIN+p for p in paths}
    for p,methods in paths.items():
        spec_op=methods['post'];assert spec_op['requestBody']['required'] and '402' in spec_op['responses']
        for method in ['GET','POST']:
            r=c.request(method,p);assert r.status_code==402,(p,r.text)
            q=json.loads(base64.b64decode(r.headers['payment-required']))
            assert q['resource']['url']==ORIGIN+p and q['accepts']
            from decimal import Decimal
            assert all(int(a['amount'])==int(Decimal(spec_op['x-payment-info']['price']['amount'])*1000000) for a in q['accepts'])
    for op in ['save_agent_state','create_paid_delivery','register_persistent_webhook']:
        assert c.post(PREFIX+'/v1/'+op).status_code==503
    assert f.settles==0
    with sqlite3.connect(tmp_path/'agents.db') as db:
        for table in ['objects','requests','settlement_journal']:assert db.execute('SELECT count(*) FROM '+table).fetchone()[0]==0
    events=internal.get('/ops/control/live',headers={'Authorization':'Bearer '+'O'*48}).json()['events']
    assert any(e['endpoint']=='/discovery/openapi.json' and e['category']=='inquiry' for e in events)
    assert any(e['payment_state']=='quote issued / unpaid' and e['operation']==OP for e in events)
    assert c.get(PREFIX+'/ops/control/live').status_code==404

def test_signed_execution_still_validates_and_replays(monkeypatch,tmp_path):
    c,f,_=setup(monkeypatch,tmp_path);path=PREFIX+'/v1/'+OP
    q=c.post(path).json();sig=b64({'x402Version':2,'resource':q['resource'],'accepted':q['accepts'][0],'payload':{'signature':'test'}})
    h={**hdr(idem='rc7-test'),'PAYMENT-SIGNATURE':sig}
    assert c.post(PREFIX+'/v1/store_encrypted_object',json={},headers={'PAYMENT-SIGNATURE':b64({'x402Version':2,'resource':{'url':ORIGIN+PREFIX+'/v1/store_encrypted_object'},'accepted':q['accepts'][0],'payload':{'signature':'test'}})}).status_code==401
    assert c.post(path,json={},headers=h).status_code==422
    assert f.settles==0
    r=c.post(path,json={'sha256':'a'*64},headers=h);assert r.status_code==200,r.text
    assert c.post(path,json={'sha256':'a'*64},headers=h).json()==r.json() and f.settles==1
    assert c.post(path,json={'sha256':'b'*64},headers=h).status_code==409

def test_off_pilot_and_no_facilitator_not_advertised(monkeypatch,tmp_path):
    for mode in ['pilot','off','public']:
        class Unavailable(Fake):
            def accepts(self,amount):return []
        root=tmp_path/mode;root.mkdir()
        c,f,_=setup(monkeypatch,root,mode=mode,fake=Unavailable())
        assert c.get(PREFIX+'/discovery/openapi.json').json()['paths']=={}
        assert c.get(PREFIX+'/.well-known/x402').json()['resources']==[]
        assert c.post(PREFIX+'/v1/'+OP).status_code in (401,403,422,503)
        assert f.settles==0
