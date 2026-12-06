"""RC13 tests for legacy version mixed with forward-compatible routing hints."""
import io,json,os,sqlite3,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_control_room import Fake, TestClient, create_app, OPS
from test_rc10_mcp import modern
from mcp_wire import LEGACY,MODERN,VERSION,CAPABILITIES,EMPTY_LISTS
import live_activity

class Compatibility(unittest.TestCase):
 def test_probe_and_discovery(self):
  with tempfile.TemporaryDirectory() as root,patch.dict(os.environ,{'AGENT_OAUTH_ISSUER':'','AGENT_OAUTH_JWKS_URL':''}):
   f=Fake();c=TestClient(create_app(root,f,''))
   for ua in ('SentinelOracle/1','IndependentClient/1'):
    for version in LEGACY:
     b,h=modern('initialize',{'protocolVersion':version},version=version)
     r=c.post('/mcp',json=b,headers={**h,'User-Agent':ua})
     self.assertEqual(r.status_code,200,r.text)
     self.assertEqual(r.json()['result']['protocolVersion'],version)
     self.assertNotIn('resultType',r.json()['result'])
     self.assertEqual(set(r.json()['result']['capabilities']),{'tools','prompts','resources'})
     b,h=modern('notifications/initialized',version=version);b.pop('id')
     self.assertEqual(c.post('/mcp',json=b,headers={**h,'User-Agent':ua}).status_code,202)
     b,h=modern('tools/list',version=version);r=c.post('/mcp',json=b,headers={**h,'User-Agent':ua})
     self.assertTrue(r.json()['result']['tools'])
     self.assertNotIn('resultType',r.json()['result'])
    for version in (*LEGACY,MODERN):
     for method,key in EMPTY_LISTS.items():
      b,h=modern(method,version=version);r=c.post('/mcp',json=b,headers=h)
      self.assertEqual(r.status_code,200,r.text);self.assertEqual(r.json()['result'][key],[])
      if version==MODERN:
       self.assertEqual(r.json()['result']['resultType'],'complete');self.assertEqual(r.json()['result']['cacheScope'],'private')
     b,h=modern('resources/read',{'uri':'file:///etc/passwd'},version=version);h['Mcp-Name']='file:///etc/passwd'
     r=c.post('/mcp',json=b,headers=h);self.assertEqual(r.json()['error']['code'],-32602 if version==MODERN else -32002)
     self.assertNotIn('contents',r.json());self.assertNotIn('passwd',r.text)
     b,h=modern('prompts/get',{'name':'absent'},version=version);h['Mcp-Name']='absent'
     self.assertEqual(c.post('/mcp',json=b,headers=h).json()['error']['code'],-32602)
    r=c.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':'server/discover'});self.assertEqual(r.status_code,200)
    b,h=modern('server/discover');r=c.post('/mcp',json=b,headers=h)
    self.assertEqual(set(r.json()['result']['capabilities']),{'tools','prompts','resources'})
    b,h=modern('initialize');self.assertEqual(c.post('/mcp',json=b,headers=h).status_code,404)
    b,h=modern('notifications/initialized');b.pop('id');self.assertEqual(c.post('/mcp',json=b,headers=h).status_code,400)
    # Mixed revisions cannot slip through, nor can mismatched routing or a paid call.
    b,h=modern('tools/list',version='2025-06-18');h['MCP-Protocol-Version']=MODERN
    self.assertEqual(c.post('/mcp',json=b,headers=h).json()['error']['code'],-32020)
    b,h=modern('tools/list',version='2025-06-18');h['Mcp-Method']='tools/call'
    self.assertEqual(c.post('/mcp',json=b,headers=h).json()['error']['code'],-32020)
    b,h=modern('tools/call',{'name':'innernet_create_timestamp_proof','arguments':{'sha256':'a'*64,'idempotency_key':'unpaid'}},version='2025-06-18')
    bad={**h,'Mcp-Name':'wrong'};self.assertEqual(c.post('/mcp',json=b,headers=bad).json()['error']['code'],-32020)
    self.assertTrue(c.post('/mcp',json=b,headers=h).json()['result']['isError'])
    b,h=modern('tools/list',version='2030-01-01');self.assertEqual(c.post('/mcp',json=b,headers=h).json()['error']['code'],-32022)
   snap=live_activity.snapshot(Path(root)/'agents.db',OPS)
   self.assertTrue(any(e['operation']=='MCP prompts/list' and e['traffic_kind']=='discovery' and e['status']==200 for e in snap['events']))
   self.assertNotIn('file:///etc/passwd',json.dumps(snap))
   self.assertEqual(f.settles,0)
   with sqlite3.connect(Path(root)/'agents.db') as db:self.assertEqual(db.execute('select count(*) from requests').fetchone()[0],0)
 def test_stdio_empty_discovery(self):
  sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'sdk/python'))
  from innernet_agents import mcp
  reqs=[modern('initialize',{'protocolVersion':'2025-06-18'},version='2025-06-18')[0],*(modern(method)[0] for method in EMPTY_LISTS)]
  out=io.StringIO()
  with patch.dict(os.environ,{'INNERNET_TOKEN':'test-token'}),patch.object(mcp,'Innernet'),patch.object(sys,'stdin',io.StringIO('\n'.join(map(json.dumps,reqs)))),patch.object(sys,'stdout',out):mcp.main()
  replies=list(map(json.loads,out.getvalue().splitlines()))
  self.assertEqual(replies[0]['result']['protocolVersion'],'2025-06-18')
  for result,key in zip(replies[1:],EMPTY_LISTS.values()):self.assertEqual(result['result'][key],[])
if __name__=='__main__':unittest.main()
