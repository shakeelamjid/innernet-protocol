"""Offline buyer compatibility matrix, no wallet or network access."""
import os, secrets, tempfile, unittest, json
from pathlib import Path
from unittest.mock import patch
from test_control_room import Fake, TestClient, create_app, OPS
from test_rc10_mcp import modern
from payments import b64, unb64
from launch_control import save
import live_activity

class CountingFake(Fake):
    def __init__(self):super().__init__();self.verifies=0
    def verify(self,p,r):self.verifies+=1;return {'isValid':True}
    def settle(self,p,r):
        self.settles+=1
        return {'success':True,'network':r['network'],'transaction':'mock-'+str(self.settles)}

def payment(q, label):
    return {'x402Version':2,'resource':q['resource'],'accepted':q['accepts'][0],'payload':{'signature':label}}

class Buyer(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.env=patch.dict(os.environ,{'AGENT_PUBLIC_URL':'https://innernetcorp.com/registry/agent-api','AGENT_OAUTH_ISSUER':'','AGENT_OAUTH_JWKS_URL':'','AGENT_OPS_TOKEN':'O'*48},clear=False)
        self.env.start();self.addCleanup(self.env.stop)
        self.f=CountingFake();self.c=TestClient(create_app(self.tmp.name,self.f,''))
    def rpc(self,name,args,p=None,version='2025-06-18',headers=None):
        b,h=modern('tools/call',{'name':'innernet_'+name,'arguments':args},version=version)
        if p is not None:b['params']['_meta']['x402/payment']=p
        return self.c.post('/mcp',json=b,headers={**h,**(headers or {})}).json()['result']
    def test_rest_generic_buyer_all_proofs(self):
        for op,s in OPS.items():
            if s['mode']!='proof':continue
            path=s['path'];body={'sha256':'a'*64};q=self.c.post(path,json=body)
            self.assertEqual(q.status_code,402)
            sig=payment(q.json(),op);sig.pop('resource');h={'PAYMENT-SIGNATURE':b64(sig)}
            count=self.f.settles
            a=self.c.post(path,json=body,headers=h);self.assertEqual(a.status_code,200,a.text)
            self.assertEqual(a.json(),self.c.post(path,json=body,headers=h).json())
            self.assertEqual(self.f.settles,count+1)
            self.assertEqual(self.c.post(path,json={'sha256':'b'*64},headers=h).status_code,409)
            self.assertEqual(self.c.get('/v1/objects/'+a.json()['id'],headers={'Authorization':'Bearer '+secrets.token_urlsafe(32)}).status_code,404)
            self.assertNotIn('credential',a.json())
        self.assertEqual(self.f.settles,3)
    def test_mcp_payment_and_private_boundary(self):
        op='create_timestamp_proof';body={'sha256':'b'*64}
        for version in ('2025-06-18','2026-07-28'):
            q=self.rpc(op,body,version=version)
            self.assertTrue(q['isError']);self.assertEqual(json.loads(q['content'][0]['text']),q['structuredContent'])
            p=payment(q['structuredContent'],version)
            r=self.rpc(op,body,p,version);self.assertFalse(r.get('isError'),r)
            self.assertTrue(r['_meta']['x402/payment-response']['success'])
            if version=='2026-07-28': self.assertIn('io.modelcontextprotocol/serverInfo', r['_meta'])
            self.assertEqual(r,self.rpc(op,body,p,version))
        self.assertEqual(self.f.settles,2)
        private=self.rpc('store_encrypted_object',{},version='2025-06-18')
        self.assertTrue(private['isError']);self.assertIn('BEFORE authorizing payment',private['structuredContent']['error'])
        h={'Authorization':'Bearer '+secrets.token_urlsafe(32)}
        # Authenticated direct wallet purchase needs no manually supplied idempotency key.
        q=self.rpc(op,body,headers=h)
        p=payment(q['structuredContent'],'private-owner')
        r=self.rpc(op,body,p,headers=h)
        self.assertFalse(r.get('isError'),r)
        self.assertEqual(self.c.get('/v1/objects/'+r['structuredContent']['id'],headers=h).status_code,200)
        self.assertEqual(self.f.settles,3)
        snap=live_activity.snapshot(Path(self.tmp.name)/'agents.db',OPS)
        self.assertEqual(snap['stats']['signed_calls'],5)
        self.assertEqual(snap['stats']['verified_calls'],3)
        self.assertEqual(snap['stats']['signed_rejected_calls'],0)
        self.assertTrue(any(e['quote_sent'] and e['endpoint']=='/mcp' for e in snap['events']))
    def test_no_unauthorized_or_malformed_settlement(self):
        body={'sha256':'a'*64};q=self.rpc('create_timestamp_proof',body)
        p=payment(q['structuredContent'],'x')
        p['accepted']['amount']='1'
        self.assertTrue(self.rpc('create_timestamp_proof',body,p)['isError'])
        self.assertTrue(self.rpc('create_timestamp_proof',{},payment(q['structuredContent'],'bad'))['isError'])
        self.assertEqual(self.f.verifies,0);self.assertEqual(self.f.settles,0)
        # Caller-supplied public wallet/payment must never bypass a restricted pilot.
        with tempfile.TemporaryDirectory() as root:
            save(root,{'mode':'pilot','revision':'test','treasuries':{},'pilot_sha256':'f'*64,'topups':False,'registration':False,'prices':{},'disabled':[],'verified':{}})
            c=TestClient(create_app(root,self.f,''))
            self.assertEqual(c.post('/v1/create_timestamp_proof',json=body,headers={'PAYMENT-SIGNATURE':b64(p)}).status_code,403)
        self.assertEqual(self.f.settles,0)
if __name__=='__main__':unittest.main()
