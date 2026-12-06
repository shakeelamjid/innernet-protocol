"""Compatibility matrix and simulated sentinel probes; never send real payments."""
import json, os, tempfile, unittest, sqlite3, io, sys
from pathlib import Path
from unittest.mock import patch
from test_control_room import Fake, TestClient, create_app, OPS
from test_rc10_mcp import modern
from mcp_wire import LEGACY, MODERN, VERSION, CAPABILITIES
import live_activity

class Compatibility(unittest.TestCase):
    def test_remote_matrix(self):
        with tempfile.TemporaryDirectory() as root,patch.dict(os.environ,{'AGENT_OAUTH_ISSUER':'','AGENT_OAUTH_JWKS_URL':''}):
            f=Fake();c=TestClient(create_app(root,f,''))
            def send(method,params=None,h=None):
                return c.post('/mcp',json={'jsonrpc':'2.0','id':5,'method':method,'params':params or {}},headers=h)
            for version in LEGACY:
                h={'MCP-Protocol-Version':version}
                self.assertEqual(send('initialize',{'protocolVersion':version},h).json()['result']['protocolVersion'],version)
                self.assertEqual(send('ping',h=h).json()['result'],{})
                self.assertTrue(send('tools/list',h=h).json()['result']['tools'])
                self.assertEqual(c.post('/mcp',json={'jsonrpc':'2.0','method':'notifications/initialized'},headers=h).status_code,202)
            self.assertEqual(send('initialize',{'protocolVersion':'2030-01-01'}).json()['result']['protocolVersion'],LEGACY[-1])
            self.assertEqual(send('tools/list').status_code,200)
            r=send('tools/list',h={'accept':'text/event-stream'})
            self.assertEqual(r.status_code,200);self.assertIn('text/event-stream',r.headers['content-type'])
            self.assertTrue(json.loads(r.text.split('data: ',1)[1])['result']['tools'])
            r=send('tools/list',h={'accept':'application/json, text/event-stream'})
            self.assertTrue(r.json()['result']['tools'])
            # Malformed, non-object and unsupported batch requests return actual JSON-RPC errors.
            for raw,code in [('{',-32700),('[]',-32600),('null',-32600),('{"jsonrpc":"2.0"}',-32600)]:
                r=c.post('/mcp',content=raw,headers={'Content-Type':'application/json'})
                self.assertEqual((r.status_code,r.json()['error']['code']),(400,code))
            # Same results for monitoring and ordinary clients. Neither gets a bypass.
            for ua in ('SentinelOracle/1','IndependentMCP/1'):
                r=send('tools/list',h={'MCP-Protocol-Version':'2030-01-01','User-Agent':ua})
                self.assertEqual((r.status_code,r.json()['error']['code']),(400,-32022))
                self.assertIn(MODERN,r.json()['error']['data']['supported'])
                for method in ('server/discover','tools/list'):
                    b,h=modern(method);self.assertEqual(c.post('/mcp',json=b,headers={**h,'User-Agent':ua}).status_code,200)
                for method in ('initialize','ping'):
                    b,h=modern(method);r=c.post('/mcp',json=b,headers={**h,'User-Agent':ua})
                    self.assertEqual((r.status_code,r.json()['error']['code']),(404,-32601))
                b,h=modern('notifications/initialized');b.pop('id')
                self.assertEqual(c.post('/mcp',json=b,headers={**h,'User-Agent':ua}).status_code,400)
                b,h=modern('tools/call',{'name':'innernet_store_encrypted_object','arguments':{'idempotency_key':'unpaid'}})
                r=c.post('/mcp',json=b,headers={**h,'User-Agent':ua})
                self.assertTrue(r.json()['result']['isError'])
                self.assertIn('accepts',r.json()['result']['structuredContent'])
                # A malformed/missing credential still fails before execution.
                r=c.post('/mcp',json=b,headers={**h,'User-Agent':ua,'Authorization':'Bearer invalid'})
                self.assertIn('bearer token',r.json()['result']['content'][0]['text'])
            # Unknown version strings must not become stored client text.
            secret='arbitrary-client-text-that-must-not-be-stored'
            r=send('tools/list',h={'MCP-Protocol-Version':secret})
            self.assertEqual(r.status_code,400)
            snap=live_activity.snapshot(Path(root)/'agents.db',OPS)
            self.assertNotIn(secret,json.dumps(snap))
            self.assertTrue(any(e['mcp_revision']=='2030-01-01' and e['traffic_kind']=='negotiation' for e in snap['events']))
            self.assertTrue(any(e['mcp_diagnostic']=='retired lifecycle method' and e['traffic_kind']=='negotiation' for e in snap['events']))
            self.assertTrue(any(e['rpc_error_code']==-32700 and e['traffic_kind']=='problem' for e in snap['events']))
            self.assertTrue(any(e['traffic_kind']=='auth' for e in snap['events']))
            self.assertEqual(f.settles,0)
            with sqlite3.connect(Path(root)/'agents.db') as db:self.assertEqual(db.execute('SELECT count(*) FROM requests').fetchone()[0],0)
    def test_local_stdio_old_and_modern(self):
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'sdk/python'))
        from innernet_agents import mcp
        reqs=[{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2024-11-05'}},modern('server/discover')[0],modern('ping')[0]]
        out=io.StringIO()
        with patch.dict(os.environ,{'INNERNET_TOKEN':'test-token'}),patch.object(mcp,'Innernet'),patch.object(sys,'stdin',io.StringIO('not-json\n[]\n'+'\n'.join(map(json.dumps,reqs)))),patch.object(sys,'stdout',out):
            mcp.main()
        replies=list(map(json.loads,out.getvalue().splitlines()))
        self.assertEqual(replies[0]['error']['code'],-32700);self.assertEqual(replies[1]['error']['code'],-32600)
        self.assertEqual(replies[2]['result']['protocolVersion'],'2024-11-05');self.assertIn(MODERN,replies[3]['result']['supportedVersions'])
        self.assertEqual(replies[4]['error']['code'],-32601)

if __name__=='__main__': unittest.main()
