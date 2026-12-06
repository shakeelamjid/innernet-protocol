"""Exercise the real HTTP health handlers in each installed Python environment.
Uses temporary databases, no network, no credentials, and no payments.
"""
import asyncio
import importlib.metadata as md
import json
import os
from pathlib import Path
import sys
import tempfile
import httpx

async def run(kind):
    with tempfile.TemporaryDirectory(prefix='innernet-build-smoke-') as temp:
        root = Path(temp)
        if kind == 'registry':
            from innernet2.registry_service.app import create_app
            from innernet2.registry_service.config import Settings
            app = create_app(Settings(db_path=str(root/'registry.db'), key_file='', workers=False))
            path = '/registry/healthz'
        elif kind == 'agent':
            app_dir = Path(os.getenv('INNERNET_BUILD_APP_DIR','/app'))
            expected_version = json.loads((app_dir/'agents'/'catalog.json').read_text())['version']
            assert isinstance(expected_version, str) and expected_version, 'Missing catalog release version'
            sys.path.insert(0, str(app_dir/'agents'))
            from app import create_app
            # Force a no-payment, no-test-token smoke configuration.
            os.environ.update(AGENT_PAYMENTS_ENABLED='false', AGENT_TOPUPS_ENABLED='false', AGENT_TEST_TOKEN='', AGENT_DELIVERY_SELLERS_JSON='{}', AGENT_WEBHOOK_DESTINATIONS_JSON='{}')
            app = create_app(root, dev_token='')
            path = '/healthz'
        else:
            raise ValueError(kind)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://localhost') as client:
            resp=await client.get(path)
            resp.raise_for_status()
            assert resp.json().get('ok') is True, resp.text
            if kind=='agent':
                assert resp.json()['version']==expected_version, resp.text
                resp=await client.get('/v1/services')
                resp.raise_for_status()
                assert len(resp.json()['services'])==30
                assert resp.json()['version']==expected_version
                resp=await client.get('/discovery/openapi.json')
                resp.raise_for_status()
                spec=resp.json()
                assert spec['info']['version']==expected_version, spec
                assert spec['paths']=={}, 'Payments must be off during build smoke'
                sys.path.insert(0, str(Path(os.getenv('INNERNET_BUILD_APP_DIR','/app'))/'deploy'))
                from agent_route import AgentRoute, PREFIX
                origin='https://innernetcorp.com'
                gateway=AgentRoute(app,origin,transport=httpx.ASGITransport(app=app))
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway),base_url=origin) as routed:
                    resp=await routed.get(PREFIX+'/discovery/openapi.json')
                    resp.raise_for_status()
                    assert resp.json()['info']['version']==expected_version
                    resp=await routed.get(PREFIX+'/.well-known/x402')
                    resp.raise_for_status()
                    assert resp.json()['resources']==[]
                    guide=await routed.get(PREFIX+'/v1/onboarding-guide')
                    assert guide.status_code==200 and guide.json()['free'] and not guide.json()['credit_funding_enabled']
                    probe=await routed.get(PREFIX+'/mcp')
                    assert probe.status_code==405 and probe.headers['allow']=='POST'
                    rpc=await routed.post(PREFIX+'/mcp',json={'jsonrpc':'2.0','id':1,'method':'tools/list'})
                    assert rpc.status_code==200 and 'innernet_onboarding' in {t['name'] for t in rpc.json()['result']['tools']}
                    from mcp_wire import MODERN, VERSION, CAPABILITIES
                    rpc=await routed.post(PREFIX+'/mcp',headers={'MCP-Protocol-Version':MODERN,'Mcp-Method':'server/discover'},json={'jsonrpc':'2.0','id':2,'method':'server/discover','params':{'_meta':{VERSION:MODERN,CAPABILITIES:{}}}})
                    assert rpc.status_code==200 and MODERN in rpc.json()['result']['supportedVersions'], rpc.text

                    sse=await routed.post(PREFIX+'/mcp',headers={'Accept':'text/event-stream'},json={'jsonrpc':'2.0','id':3,'method':'ping'})
                    assert sse.status_code==200 and 'text/event-stream' in sse.headers['content-type'] and 'data: ' in sse.text
                    bad=await routed.post(PREFIX+'/mcp',headers={'MCP-Protocol-Version':'2030-01-01'},json={'jsonrpc':'2.0','id':4,'method':'tools/list'})
                    assert bad.status_code==400 and bad.json()['error']['code']==-32022
                    legacy=await routed.post(PREFIX+'/mcp',headers={'MCP-Protocol-Version':'2025-06-18','Mcp-Method':'initialize'},json={'jsonrpc':'2.0','id':5,'method':'initialize','params':{'protocolVersion':'2025-06-18','_meta':{VERSION:'2025-06-18',CAPABILITIES:{}}}})
                    assert legacy.status_code==200 and legacy.json()['result']['protocolVersion']=='2025-06-18'
                    prompts=await routed.post(PREFIX+'/mcp',headers={'MCP-Protocol-Version':'2025-06-18'},json={'jsonrpc':'2.0','id':6,'method':'prompts/list'})
                    assert prompts.status_code==200 and prompts.json()['result']['prompts']==[]
                print(expected_version, 'paid discovery + MCP ingress smoke PASS')
        print(kind, 'health smoke PASS; FastAPI', md.version('fastapi'))

if __name__=='__main__':
    asyncio.run(run(sys.argv[1]))
