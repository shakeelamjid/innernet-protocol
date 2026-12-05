"""Offline MCP wire and authorization regression. No live network or payment."""
import base64, json, os, sqlite3, tempfile, unittest, sys, io
from pathlib import Path
from unittest.mock import patch
from test_control_room import Fake, TestClient, create_app, OPS
from test_rc9_onboarding import auth
from mcp_wire import MODERN, VERSION, CAPABILITIES, SERVER
from deploy.agent_route import AgentRoute, PREFIX
import httpx
from starlette.responses import JSONResponse

def modern(method,params=None,version=MODERN):
    p=dict(params or {});p['_meta']={VERSION:version,CAPABILITIES:{}}
    h={'MCP-Protocol-Version':version,'Mcp-Method':method,'Accept':'application/json, text/event-stream'}
    if method=='tools/call':h['Mcp-Name']=p['name']
    return {'jsonrpc':'2.0','id':7,'method':method,'params':p},h

class Wire(unittest.TestCase):
    def setup_app(self,tmp,fake):
        return create_app(tmp,fake,'')
    def test_modern_via_ingress(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{'AGENT_PUBLIC_URL':'https://innernetcorp.com'+PREFIX,'AGENT_OAUTH_ISSUER':'','AGENT_OAUTH_JWKS_URL':''},clear=False):
            f=Fake();app=self.setup_app(tmp,f)
            async def other(scope,receive,send):
                await JSONResponse({'detail':'not found'},404)(scope,receive,send)
            c=TestClient(AgentRoute(other,'https://innernetcorp.com',transport=httpx.ASGITransport(app=app)),base_url='https://innernetcorp.com')
            path=PREFIX+'/mcp'
            b,h=modern('server/discover');r=c.post(path,json=b,headers=h)
            self.assertEqual(r.status_code,200,r.text)
            d=r.json()['result'];self.assertIn(MODERN,d['supportedVersions']);self.assertEqual(d['resultType'],'complete');self.assertEqual(d['_meta'][SERVER]['version'],'1.0.0-rc.11')
            b,h=modern('tools/list');r=c.post(path,json=b,headers=h);self.assertEqual(r.status_code,200,r.text)
            self.assertIn('innernet_onboarding',[t['name'] for t in r.json()['result']['tools']])
            b,h=modern('tools/call',{'name':'innernet_onboarding','arguments':{}})
            r=c.post(path,json=b,headers=h);self.assertEqual(r.status_code,200,r.text);self.assertEqual(r.json()['result']['resultType'],'complete')
            h['Mcp-Name']='=?base64?'+base64.b64encode(b'innernet_onboarding').decode()+'?='
            self.assertEqual(c.post(path,json=b,headers=h).status_code,200)
            h['Mcp-Name']='wrong';r=c.post(path,json=b,headers=h);self.assertEqual((r.status_code,r.json()['error']['code']),(400,-32020))
            b,h=modern('ping');h.pop('Mcp-Method');r=c.post(path,json=b,headers=h);self.assertEqual((r.status_code,r.json()['error']['code']),(400,-32020))
            b,h=modern('ping');del b['params']['_meta'][CAPABILITIES];r=c.post(path,json=b,headers=h);self.assertEqual((r.status_code,r.json()['error']['code']),(400,-32602))
            b,h=modern('ping',version='2030-01-01');r=c.post(path,json=b,headers=h);self.assertEqual((r.status_code,r.json()['error']['code']),(400,-32022));self.assertIn(MODERN,r.json()['error']['data']['supported'])
            b,h=modern('resources/list');r=c.post(path,json=b,headers=h);self.assertEqual((r.status_code,r.json()['error']['code']),(404,-32601))
            self.assertEqual(c.post(path,json=b,headers={**h,'Origin':'https://untrusted.example'}).status_code,403)
            self.assertEqual(c.delete(path).status_code,405)
            r=c.post(path,json={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}})
            self.assertEqual(r.json()['result']['protocolVersion'],'2025-11-25');self.assertNotIn('resultType',r.json()['result'])
            self.assertEqual(f.settles,0)
            with sqlite3.connect(Path(tmp)/'agents.db') as db:self.assertEqual(db.execute('SELECT count(*) FROM requests').fetchone()[0],0)

    def test_payment_scope_and_replay(self):
        env={'AGENT_OAUTH_ISSUER':'','AGENT_OAUTH_JWKS_URL':'','AGENT_TOPUPS_ENABLED':'true','AGENT_SELF_SERVICE_ENABLED':'true'}
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,env,clear=False):
            f=Fake();c=TestClient(self.setup_app(tmp,f));root=c.post('/v1/accounts/register',json={}).json()['recovery_credential'];ag=c.post('/v1/accounts/agents',json={'label':'RC10'},headers=auth(root)).json()['id']
            keys={s:c.post('/v1/accounts/agents/'+ag+'/keys',json={'scope':s,'budget_microusdc':5000 if s=='write' else 0},headers=auth(root)).json()['api_key'] for s in ('read','write','fund')}
            from test_control_room import b64
            path='/v1/credits/topups';body={'amount_microusdc':100000};h={**auth(keys['fund']),'Idempotency-Key':'fund-rc10'}
            q=c.post(path,json=body,headers=h).json();p={'x402Version':2,'resource':q['resource'],'accepted':q['accepts'][0],'payload':{'signature':'simulated'}}
            self.assertEqual(c.post(path,json=body,headers={**h,'PAYMENT-SIGNATURE':b64(p)}).status_code,200)
            b,h=modern('tools/call',{'name':'innernet_create_timestamp_proof','arguments':{'sha256':'a'*64,'idempotency_key':'rc10-proof'}})
            denied=c.post('/mcp',json=b,headers={**h,**auth(keys['read'])});self.assertEqual(denied.status_code,400)
            mismatch=c.post('/mcp',json=b,headers={**h,**auth(keys['write']),'Mcp-Name':'wrong'});self.assertEqual(mismatch.status_code,400)
            for _ in range(2):
                r=c.post('/mcp',json=b,headers={**h,**auth(keys['write'])});self.assertEqual(r.status_code,200,r.text);self.assertFalse(r.json()['result'].get('isError'))
            self.assertEqual(c.get('/v1/credits',headers=auth(keys['read'])).json()['balance_microusdc'],95000)
            self.assertEqual(f.settles,1)

    def test_external_oauth_boundary(self):
        import time, jwt
        from types import SimpleNamespace
        from cryptography.hazmat.primitives.asymmetric import rsa
        origin='https://innernetcorp.com'+PREFIX
        issuer='https://issuer.example'
        env={'AGENT_PUBLIC_URL':origin,'AGENT_OAUTH_ISSUER':issuer,'AGENT_OAUTH_JWKS_URL':issuer+'/jwks','AGENT_OAUTH_AUDIENCE':origin+'/mcp'}
        private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        def token(**kw):
            claims={'iss':issuer,'aud':origin+'/mcp','sub':'agent-example','iat':int(time.time()),'exp':int(time.time())+300,'scope':'agents:read'}
            return jwt.encode({**claims,**kw},private,algorithm='RS256',headers={'kid':'offline'})
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,env,clear=False),patch('jwt.PyJWKClient.get_signing_key_from_jwt',return_value=SimpleNamespace(key=private.public_key())):
            f=Fake();c=TestClient(self.setup_app(tmp,f))
            b,h=modern('tools/list')
            r=c.post('/mcp',json=b,headers=h);self.assertEqual(r.status_code,401);self.assertIn('resource_metadata=',r.headers['www-authenticate'])
            md=c.get('/.well-known/oauth-protected-resource/mcp').json();self.assertEqual(md['resource'],origin+'/mcp');self.assertEqual(md['authorization_servers'],[issuer])
            r=c.post('/mcp',json=b,headers={**h,**auth(token())});self.assertEqual(r.status_code,200,r.text)
            self.assertNotIn('innernet_create_timestamp_proof',[t['name'] for t in r.json()['result']['tools']])
            for invalid in (token(aud='https://wrong.example'),token(exp=int(time.time())-100)):
                r=c.post('/mcp',json=b,headers={**h,**auth(invalid)});self.assertEqual(r.status_code,401);self.assertIn('invalid_token',r.headers['www-authenticate'])
            r=c.post('/mcp',json=b,headers={**h,**auth(token(scope='wrong'))});self.assertEqual(r.status_code,403)
            self.assertEqual(f.settles,0)

    def test_stdio_discovery(self):
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'sdk/python'))
        from innernet_agents import mcp
        reqs=[modern('server/discover')[0],{'jsonrpc':'2.0','id':2,'method':'initialize','params':{'protocolVersion':'2025-11-25'}},modern('ping')[0]]
        out=io.StringIO()
        with patch.dict(os.environ,{'INNERNET_TOKEN':'test-token'},clear=False),patch.object(mcp,'Innernet'),patch.object(sys,'stdin',io.StringIO('\n'.join(map(json.dumps,reqs)))),patch.object(sys,'stdout',out):
            mcp.main()
        replies=list(map(json.loads,out.getvalue().splitlines()))
        self.assertIn(MODERN,replies[0]['result']['supportedVersions']);self.assertEqual(replies[1]['result']['protocolVersion'],'2025-11-25');self.assertEqual(replies[2]['result']['resultType'],'complete')

if __name__=='__main__':unittest.main()
