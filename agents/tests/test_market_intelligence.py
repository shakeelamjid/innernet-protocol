import importlib.util,json,unittest
from pathlib import Path
from unittest.mock import patch
import httpx
P=Path(__file__).resolve().parent
if P.parent.name=='agents': target=P.parent.parent/'innernet2/registry_service/market_intelligence.py'
elif P.name=='tests': target=P.parent/'backend/agentreeve/market_intelligence.py'
else: target=P/'market.py'
spec=importlib.util.spec_from_file_location('market_intelligence',target);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class MarketTests(unittest.TestCase):
 def setUp(self):
  m._cache=None;m._transfers.clear();m._last_calls.clear()
 def mocked(self,handler):
  client=httpx.Client(transport=httpx.MockTransport(handler))
  return patch.object(m.httpx,'Client',return_value=client)
 def test_catalog_only_public_metadata_and_cache(self):
  def handler(r):
   self.assertEqual(r.method,'GET');self.assertEqual(r.url.host,'api.cdp.coinbase.com')
   self.assertEqual(r.url.params['limit'],'100');self.assertNotIn('authorization',r.headers)
   return httpx.Response(200,json={'items':[{'resource':'https://other.example/a','accepts':[{'network':'eip155:8453','amount':'1000','scheme':'exact','secret':'ignore'}]}]})
  with self.mocked(handler):
   d=m.catalog_snapshot();self.assertTrue(d['ok']);self.assertNotIn('secret',d['items'][0]['accepts'][0]);self.assertEqual(d,m.catalog_snapshot())
 def test_external_failure_is_cached(self):
  with self.mocked(lambda r:httpx.Response(401)):
   d=m.catalog_snapshot();self.assertFalse(d['ok']);self.assertEqual(d,m.catalog_snapshot())
 def test_base_filters_actual_native_outgoing_transfer(self):
  address='0x'+'a'*40; dest='0x'+'b'*40
  good={'token':{'address_hash':m.BASE_USDC},'from':{'hash':address},'to':{'hash':dest},'total':{'value':'5000'},'transaction_hash':'0x'+'c'*64}
  rows=[good,dict(good,token={'address_hash':'0x'+'d'*40}),dict(good,**{'from':{'hash':dest}})]
  def handler(r):
   self.assertEqual(r.url.host,'base.blockscout.com');self.assertEqual(r.method,'GET')
   return httpx.Response(200,json={'items':rows,'next_page_params':{'page':2}})
  with self.mocked(handler):
   result=m.base_transfers(address);self.assertTrue(result['ok']);self.assertTrue(result['partial']);self.assertEqual(len(result['items']),1);self.assertEqual(result['items'][0]['amount'],.005)
  self.assertFalse(m.base_transfers('https://evil.example')['ok'])
if __name__=='__main__': unittest.main()
