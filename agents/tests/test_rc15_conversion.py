"""Free discovery, protected execution, valid examples and aggregate conversion telemetry."""
import json, secrets, tempfile, unittest, sqlite3, os
from pathlib import Path
from unittest.mock import patch
from jsonschema import Draft202012Validator
from test_rc14_payment import Buyer, payment, CountingFake, TestClient, create_app, OPS
from payments import b64
import live_activity

class Conversion(Buyer):
    def test_preview_all_and_boundary(self):
        catalog=self.c.get('/v1/services').json()['services']
        for s in catalog:
            if s['status']!='implemented':continue
            op=s['operation']
            preview=self.c.get('/v1/preview',params={'operation':op}).json()
            self.assertTrue(preview['free'])
            self.assertFalse(preview['charged'])
            Draft202012Validator(s['input_schema']).validate(preview['example_input'])
            if s['availability']!='implemented':continue
            q=self.c.get(s['path'])
            self.assertEqual(q.status_code,402,q.text)
            extension=q.json()['extensions']['bazaar']
            Draft202012Validator(extension['schema']).validate(extension['info'])
        # Validate actual application-level inputs too, not only JSON Schema.
        for s in catalog:
            if s.get('availability')!='implemented' or s['mode'] in ('identity','grant','paid_delivery','webhook'):continue
            q=self.c.post(s['path'],json=s['example_input'],headers={'Authorization':'Bearer '+secrets.token_urlsafe(32)})
            self.assertEqual(q.status_code,402,(s['operation'],q.text))
        self.assertEqual(self.f.settles,0)
        op='store_encrypted_object'
        preview=self.c.get('/v1/preview',params={'operation':op}).json()
        args=preview['example_input'];self.assertTrue(preview['access']['bearer_required_for_direct_execution'])
        quote=self.rpc(op,args)
        self.assertTrue(quote['isError']);self.assertIn('BEFORE authorizing payment',quote['structuredContent']['error'])
        p=payment(quote['structuredContent'],'private-boundary')
        # Signed request without credential cannot verify, settle, or reserve storage.
        denied=self.rpc(op,args,p)
        self.assertIn('bearer token',denied['content'][0]['text'])
        self.assertEqual(self.c.post('/v1/'+op,json=args,headers={'PAYMENT-SIGNATURE':b64(p)}).status_code,401)
        self.assertEqual((self.f.verifies,self.f.settles),(0,0))
        with sqlite3.connect(Path(self.tmp.name)/'agents.db') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM requests').fetchone()[0],0)
        h={'Authorization':'Bearer '+secrets.token_urlsafe(32)}
        result=self.rpc(op,args,p,headers=h)
        self.assertFalse(result.get('isError'),result)
        obj=result['structuredContent']['id']
        self.assertEqual(self.c.get('/v1/objects/'+obj,headers=h).status_code,200)
        self.assertEqual(self.c.get('/v1/objects/'+obj,headers={'Authorization':'Bearer '+secrets.token_urlsafe(32)}).status_code,404)
        self.assertEqual(self.f.settles,1)
        self.c.get('/v1/'+op,headers={'User-Agent':'SentinelOracle'})
        snap=live_activity.snapshot(Path(self.tmp.name)/'agents.db',OPS)
        cv=snap['conversion'];self.assertGreater(cv['validated_quotes'],0);self.assertGreater(cv['input_coverage_quotes'],0);self.assertTrue(any(t['transport']=='MCP' for t in cv['transports']));self.assertGreater(cv['candidate_quotes'],0);self.assertGreater(cv['known_routine_or_browser_quotes'],0)
        self.assertEqual(cv['signed_calls'],3);self.assertEqual(cv['verified_calls'],1)
        self.assertEqual(cv['applied_service_settlements'],1);self.assertEqual(cv['settlements_without_payer'],1)
if __name__=='__main__':unittest.main()
