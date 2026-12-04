"""Exercise the real HTTP health handlers in each installed Python environment.
Uses temporary databases, no network, no credentials, and no payments.
"""
import asyncio
import importlib.metadata as md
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
            sys.path.insert(0, '/app/agents')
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
                resp=await client.get('/v1/services')
                resp.raise_for_status()
                assert len(resp.json()['services'])==30
        print(kind, 'health smoke PASS; FastAPI', md.version('fastapi'))

if __name__=='__main__':
    asyncio.run(run(sys.argv[1]))
