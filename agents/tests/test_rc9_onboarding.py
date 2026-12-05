"""No live wallet, network or settlement. Tests local API with simulated facilitator."""
import os, json, sqlite3, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from test_control_room import Fake, TestClient, create_app, OPS, b64
import live_activity

def rpc(c, method, params=None, headers=None):
    return c.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':method,'params':params or {}},headers=headers).json()
def auth(token):
    return {'Authorization':'Bearer '+token}

class Onboarding(unittest.TestCase):
    def test_discovery_and_telemetry(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{'AGENT_OAUTH_ISSUER':'','AGENT_OAUTH_JWKS_URL':'','AGENT_TOPUPS_ENABLED':'true','AGENT_SELF_SERVICE_ENABLED':'true','AGENT_DELIVERY_SELLERS_JSON':'{}','AGENT_WEBHOOK_DESTINATIONS_JSON':'{}'},clear=False):
            fake=Fake();c=TestClient(create_app(tmp,fake,''))
            guide=c.get('/v1/onboarding-guide').json()
            self.assertTrue(guide['registration_enabled'])
            self.assertTrue(guide['credit_funding_enabled'])
            self.assertFalse(guide['oauth_configured'])
            self.assertEqual(guide['funding_minimum_microusdc'],100000)
            self.assertEqual(guide['available_service_count'],28)
            for m in ('GET','HEAD'):
                resp=c.request(m,'/mcp')
                self.assertEqual(resp.status_code,405)
                self.assertEqual(resp.headers['allow'],'POST')
            init=rpc(c,'initialize',{'protocolVersion':'2025-11-25'})['result']
            self.assertEqual(init['protocolVersion'],'2025-11-25')
            names={t['name'] for t in rpc(c,'tools/list')['result']['tools']}
            self.assertIn('innernet_onboarding',names)
            self.assertNotIn('innernet_create_paid_delivery',names)
            self.assertNotIn('innernet_register_persistent_webhook',names)
            tool=rpc(c,'tools/call',{'name':'innernet_onboarding','arguments':{}})
            self.assertEqual(json.loads(tool['result']['content'][0]['text']),guide)
            self.assertIn('error',rpc(c,'unknown-method'))
            self.assertEqual(fake.settles,0)
            d=live_activity.snapshot(Path(tmp)/'agents.db',OPS)
            for e in d['events']:
                if e['endpoint']=='/mcp' and e['method'] in ('GET','HEAD'):
                    self.assertEqual(e['traffic_kind'],'routine')
            self.assertTrue(any(e['app_status']==400 and e['traffic_kind']=='problem' for e in d['events']))
            with sqlite3.connect(Path(tmp)/'agents.db') as db:
                self.assertEqual(db.execute('SELECT count(*) FROM requests').fetchone()[0],0)
    def test_managed_small_funding_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{'AGENT_SELF_SERVICE_ENABLED':'true','AGENT_TOPUPS_ENABLED':'true','AGENT_OAUTH_ISSUER':'','AGENT_OAUTH_JWKS_URL':''},clear=False):
            fake=Fake();c=TestClient(create_app(tmp,fake,''))
            root=c.post('/v1/accounts/register',json={}).json()['recovery_credential']
            agent=c.post('/v1/accounts/agents',json={'label':'RC9 test'},headers=auth(root)).json()['id']
            keys={}
            for scope in ('read','write','fund'):
                r=c.post('/v1/accounts/agents/'+agent+'/keys',headers=auth(root),json={'scope':scope,'budget_microusdc':5000 if scope=='write' else 0})
                self.assertEqual(r.status_code,200,r.text)
                keys[scope]=r.json()['api_key']
            read_names={t['name'] for t in rpc(c,'tools/list',headers=auth(keys['read']))['result']['tools']}
            self.assertIn('innernet_onboarding',read_names)
            self.assertNotIn('innernet_create_timestamp_proof',read_names)
            self.assertEqual(c.get('/v1/onboarding-guide',headers=auth(keys['fund'])).status_code,200)
            path='/v1/credits/topups';body={'amount_microusdc':100000};h={**auth(keys['fund']),'Idempotency-Key':'fund-rc9'}
            self.assertEqual(c.post(path,json=body,headers=auth(keys['write'])).status_code,403)
            self.assertEqual(c.post(path,json={'amount_microusdc':99999},headers=h).status_code,422)
            q=c.post(path,json=body,headers=h)
            self.assertEqual(q.status_code,402,q.text)
            quote=q.json();p={'x402Version':2,'resource':quote['resource'],'accepted':quote['accepts'][0],'payload':{'signature':'simulated'}}
            signed={**h,'PAYMENT-SIGNATURE':b64(p)}
            paid=c.post(path,json=body,headers=signed)
            self.assertEqual(paid.status_code,200,paid.text)
            self.assertEqual(c.post(path,json=body,headers=signed).json(),paid.json())
            self.assertEqual(fake.settles,1)
            args={'sha256':'a'*64,'idempotency_key':'create-rc9'}
            result=rpc(c,'tools/call',{'name':'innernet_create_timestamp_proof','arguments':args},auth(keys['write']))['result']
            self.assertFalse(result.get('isError'),result)
            self.assertEqual(c.get('/v1/credits',headers=auth(keys['read'])).json()['balance_microusdc'],95000)
            self.assertEqual(fake.settles,1)
            self.assertTrue(rpc(c,'tools/call',{'name':'innernet_create_timestamp_proof','arguments':{**args,'idempotency_key':'second'}},auth(keys['write']))['result']['isError'])
            self.assertEqual(fake.settles,1)

if __name__=='__main__':unittest.main()
