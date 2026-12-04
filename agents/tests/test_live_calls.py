import threading
from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient
from app import create_app
from payments import b64
from test_agents import Fake,A,hdr
from test_launch_control import auth,OPS_TOKEN,BASE,OP

def test_live_call_before_during_after_settlement(monkeypatch,tmp_path):
    monkeypatch.setenv('AGENT_OPS_TOKEN',OPS_TOKEN)
    entered=threading.Event();release=threading.Event()
    class Slow(Fake):
        def settle(self,p,r):
            self.settles+=1;entered.set()
            assert release.wait(10)
            return {'success':True,'network':r['network'],'transaction':'0x'+'a'*64,'payer':'0x'+'b'*40}
    f=Slow();app=create_app(tmp_path,f,'');c=TestClient(app);d=TestClient(app)
    h={**hdr(A,'SENSITIVE-IDEMPOTENCY'),'User-Agent':'python-httpx/0.28 SENSITIVE-UA'};data={'sha256':'c'*64};path='/v1/'+OP
    q=c.post(path,headers=h,json=data);assert q.status_code==402
    quote=q.json();p={'x402Version':2,'resource':quote['resource'],'accepted':quote['accepts'][0],'payload':{'signature':'SENSITIVE-SIG'}}
    signed={**h,'payment-signature':b64(p)}
    with ThreadPoolExecutor() as pool:
        future=pool.submit(c.post,path,headers=signed,json=data)
        try:
            assert entered.wait(5)
            live=d.get('/ops/control/live',headers=auth());assert live.status_code==200,live.text
            event=live.json()['events'][0];call=event['call_id']
            assert event['phase']=='settling' and event['status'] is None and event['payment_state']=='reserved'
            assert event['operation']==OP and event['amount_microusdc']==5000
            quote_event=live.json()['events'][1];assert quote_event['payment_state']=='quote issued / unpaid';assert quote_event['request_tag']==event['request_tag']
            assert live.json()['stats']['in_flight']==1
        finally:release.set()
        assert future.result(timeout=5).status_code==200
    live=d.get('/ops/control/live',headers=auth());e=live.json()['events'][0]
    assert e['call_id']==call and e['phase']=='complete' and e['status']==200
    assert e['payment_state']=='applied' and e['transaction']=='0x'+'a'*64 and e['payer']=='0x'+'b'*40
    assert e['client']=='Python HTTPX' and e['agent']
    assert 'SENSITIVE-' not in live.text and A not in live.text
    assert c.post(path,headers=signed,json=data).status_code==200 and f.settles==1
    retry=d.get('/ops/control/live',headers=auth()).json()['events'][0]
    assert retry['replay']==1 and retry['request_tag']==e['request_tag'] and retry['transaction']==e['transaction']
    assert d.get('/ops/control/live').status_code==401

def test_legacy_row_migration(monkeypatch,tmp_path):
    import sqlite3
    from live_activity import init
    monkeypatch.setenv('AGENT_OPS_TOKEN',OPS_TOKEN)
    create_app(tmp_path,Fake(),'')
    with sqlite3.connect(tmp_path/'agents.db') as db:
        db.execute("INSERT INTO activity_events(started,method,endpoint,category,credential,status,elapsed_ms) VALUES(999,'GET','/v1/services','inquiry','none',200,1)")
        db.execute("INSERT INTO activity_events(started,method,endpoint,category,credential,call_id,phase) VALUES(999,'POST','/v1/services','access','none','interrupted-id','received')")
        db.commit();init(db)
        assert db.execute('SELECT phase FROM activity_events WHERE call_id=?',('interrupted-id',)).fetchone()[0]=='interrupted'
        assert db.execute('SELECT count(*) FROM activity_events').fetchone()[0]==2
