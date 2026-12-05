"""MCP discovery/metadata and privacy regression, simulated payments only."""
import json, os, tempfile, secrets, sqlite3
from pathlib import Path
from unittest.mock import patch
from test_control_room import Fake, TestClient, create_app, OPS
from test_rc10_mcp import modern
import live_activity

def rpc(c, method, params=None, headers=None):
    r=c.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':method,'params':params or {}},headers=headers)
    assert r.status_code==200,r.text
    return r.json()

def test_readiness():
    from jsonschema import Draft202012Validator as V
    with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{'AGENT_OAUTH_ISSUER':'','AGENT_OAUTH_JWKS_URL':'','AGENT_DELIVERY_SELLERS_JSON':'{}','AGENT_WEBHOOK_DESTINATIONS_JSON':'{}'},clear=False):
        fake=Fake(); bearer=secrets.token_urlsafe(32); c=TestClient(create_app(d,fake,bearer))
        h={'User-Agent':'SentinelOracle/0.1'}
        for version in ('2025-03-26','2025-06-18','2025-11-25'):
            assert rpc(c,'initialize',{'protocolVersion':version},h)['result']['protocolVersion']==version
        b,m=modern('server/discover'); assert c.post('/mcp',json=b,headers={**h,**m}).status_code==200
        tools=rpc(c,'tools/list',headers=h)['result']['tools']
        assert len(tools)==37
        assert len({t['description'] for t in tools})==37
        for t in tools:
            V.check_schema(t['inputSchema']);V.check_schema(t['outputSchema'])
            assert {'readOnlyHint','destructiveHint','idempotentHint','openWorldHint'}<=t['annotations'].keys()
            def check(s):
                for p in s.get('properties',{}).values():
                    assert p.get('description'),(t['name'],p)
                    check(p)
                if isinstance(s.get('items'),dict):check(s['items'])
            check(t['inputSchema'])
        assert fake.settles==0
        with sqlite3.connect(Path(d)/'agents.db') as db:assert db.execute('select count(*) from requests').fetchone()[0]==0
        by_name={t['name']:t for t in tools}
        def call(name,args,headers=None):
            res=rpc(c,'tools/call',{'name':name,'arguments':args},headers)['result']
            assert not res.get('isError'),res
            assert json.loads(res['content'][0]['text'])==res['structuredContent']
            V(by_name[name]['outputSchema']).validate(res['structuredContent'])
            return res['structuredContent']
        for name in ('innernet_onboarding','innernet_list_services'):call(name,{})
        auth={'Authorization':'Bearer '+bearer}
        out=call('innernet_create_timestamp_proof',{'sha256':'a'*64,'idempotency_key':'rc11-proof'},auth)
        call('innernet_read_object',{'id':out['id']},auth)
        call('innernet_credit_balance',{},auth)
        assert fake.settles==0
        # No exception for user-agent: modern initialize is not a valid method.
        b,m=modern('initialize');r=c.post('/mcp',json=b,headers={**h,**m})
        assert r.status_code==404 and r.json()['error']['code']==-32601
        b,m=modern('ping');m.pop('Mcp-Method');r=c.post('/mcp',json=b,headers={**h,**m})
        assert r.status_code==400 and r.json()['error']['code']==-32020
        assert c.post('/mcp',json=b,headers={**h,**m,'Origin':'https://untrusted.example'}).status_code==403
        data=live_activity.snapshot(Path(d)/'agents.db',OPS)
        assert {-32601,-32020}<={e['rpc_error_code'] for e in data['events']}
        assert bearer not in json.dumps(data)
        assert all(e['traffic_kind']==('negotiation' if e['rpc_error_code']==-32601 else 'problem') for e in data['events'] if e['rpc_error_code'] is not None)
