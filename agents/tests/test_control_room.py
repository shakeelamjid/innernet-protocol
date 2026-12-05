"""Offline control-room integration smoke. Never signs or sends a real payment."""
import os, sys, json, sqlite3, tempfile, unittest, secrets, time
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from app import create_app, OPS
from payments import ASSETS, b64
import live_activity

BASE='eip155:8453'
OP='create_timestamp_proof'
class Fake:
    def __init__(self):self.settles=0
    def accepts(self, amount):
        return [{'scheme':'exact','network':BASE,'amount':str(amount),'asset':ASSETS[BASE][0],'payTo':'0x'+'1'*40,'maxTimeoutSeconds':60,'extra':{}}]
    def verify(self,p,r):return {'isValid':True}
    def settle(self,p,r):
        self.settles+=1
        return {'success':True,'network':BASE,'transaction':'0x'+'a'*64,'payer':'0x'+'b'*40}
class RoomTests(unittest.TestCase):
    def test_live_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{'AGENT_OPS_TOKEN':'O'*48},clear=False):
            f=Fake()
            c=TestClient(create_app(tmp,f,''))
            auth={'Authorization':'Bearer '+'O'*48}
            bearer=secrets.token_urlsafe(32)
            hdr={'Authorization':'Bearer '+bearer,'Idempotency-Key':'secret-idem','User-Agent':'x402scan SECRET-UA'}
            body={'sha256':'c'*64}
            url='/v1/'+OP
            self.assertEqual(c.get('/healthz').status_code,200)
            self.assertEqual(c.get(url,headers={'User-Agent':'x402station SECRET-UA'}).status_code,402)
            self.assertEqual(c.get(url,headers={'User-Agent':'Go-http-client/1.1'}).status_code,402)
            q=c.post(url,headers=hdr,json=body)
            self.assertEqual(q.status_code,402,q.text)
            quote=q.json()
            p={'x402Version':2,'resource':quote['resource'],'accepted':quote['accepts'][0],'payload':{'signature':'SECRET-SIGNATURE'}}
            signed={**hdr,'payment-signature':b64(p)}
            self.assertEqual(c.post(url,headers=signed,json=body).status_code,200)
            self.assertEqual(c.post(url,headers=signed,json=body).status_code,200)
            self.assertEqual(f.settles,1)
            self.assertEqual(c.get('/ops/control/live').status_code,401)
            res=c.get('/ops/control/live',headers=auth)
            self.assertEqual(res.status_code,200,res.text)
            d=res.json()
            self.assertEqual(d['stats']['requests'],6)
            self.assertEqual(d['stats']['quote_calls'],3)
            self.assertEqual(d['stats']['nonroutine_quote_calls'],1)
            self.assertEqual(d['stats']['signed_calls'],2)
            self.assertEqual(d['traffic'],{'payment':2,'quote':1,'routine':3})
            self.assertEqual(d['totals']['service_count_24h'],1)
            self.assertEqual(d['totals']['service'],5000)
            self.assertEqual(d['events'][0]['payment_state'],'applied')
            self.assertEqual(d['events'][0]['replay'],1)
            self.assertEqual(d['events'][0]['traffic_kind'],'payment')
            self.assertEqual(d['active_callers']['credential_tags'],1)
            self.assertEqual(d['active_callers']['anonymous_families'],3)
            self.assertNotIn('SECRET-',res.text)
            self.assertNotIn(bearer,res.text)
            self.assertNotIn('secret-idem',res.text)
            with sqlite3.connect(Path(tmp)/'agents.db') as db:
                # Old events remain readable; signature status is unknown, not false.
                db.execute("INSERT INTO activity_events(started,method,endpoint,category,credential,status,elapsed_ms) VALUES(?,?,?,?,?,?,?)",(int(time.time()),'GET','/v1/services','inquiry','none',200,1))
            d=c.get('/ops/control/live',headers=auth).json()
            self.assertIsNone(d['events'][0]['payment_present'])
            self.assertEqual(d['stats']['signature_observed_calls'],6)
    def test_classification_priority_and_bounded_recent_view(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{'AGENT_OPS_TOKEN':'O'*48},clear=False):
            create_app(tmp,Fake(),'')
            path=Path(tmp)/'agents.db'
            now=int(time.time())
            with sqlite3.connect(path) as db:
                db.execute("INSERT INTO activity_events(started,method,endpoint,category,credential,client,status,phase,payment_present,quote_sent) VALUES(?,?,?,?,?,?,?,?,?,?)",(now,'POST','/v1/'+OP,'payment_quote','none','Go',402,'complete',0,1))
                db.executemany("INSERT INTO activity_events(started,method,endpoint,category,credential,client,status,phase,payment_present) VALUES(?,?,?,?,?,?,?,?,?)",[(now,'POST','/v1/'+OP,'payment_quote','none','Monitor: x402scan',402,'complete',0)]*275)
                db.execute("INSERT INTO activity_events(started,method,endpoint,category,credential,client,status,phase,payment_present) VALUES(?,?,?,?,?,?,?,?,?)",(now,'POST','/v1/'+OP,'security','bearer','Monitor: x402scan',403,'complete',1))
            d=live_activity.snapshot(path,OPS)
            self.assertEqual(len(d['events']),251)
            self.assertEqual(d['events'][-1]['traffic_kind'],'quote')
            self.assertEqual(d['stats']['requests'],277)
            self.assertEqual(d['traffic'],{'payment':1,'routine':275,'quote':1})
            self.assertEqual(d['recent_callers'][0]['calls'],276)
            self.assertEqual(d['active_callers']['anonymous_families'],2)
            self.assertEqual(live_activity.client_label(b'x402station secret raw data'),'Monitor: x402station')
if __name__=='__main__':unittest.main()
