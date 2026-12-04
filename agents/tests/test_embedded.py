import sys, pathlib, json, os
import httpx, pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]/'deploy'))
from agent_route import AgentRoute, PREFIX
from runtime_config import configure
from app import create_app
from innernet_agents import Innernet
from test_agents import Fake, A, BODY, hdr

ORIGIN='https://innernetcorp.com'
def test_routing_and_cookie_isolation():
    human=FastAPI(); agent=FastAPI()
    @human.get('/registry/healthz')
    def health():return {'human':True}
    @human.get('/registry/v1/services')
    def services():return {'human':True}
    @agent.post('/v1/test')
    async def test(r:Request):
        return JSONResponse({'cookie':r.headers.get('cookie'),'authorization':r.headers.get('authorization'),'payload':await r.json(),'query':r.query_params.get('a')},headers={'Set-Cookie':'human=bad','PAYMENT-RESPONSE':'simulated'})
    c=TestClient(AgentRoute(human,ORIGIN,transport=httpx.ASGITransport(app=agent)),base_url=ORIGIN)
    assert c.get('/registry/healthz').json()=={'human':True}
    assert c.get('/registry/v1/services').json()=={'human':True}
    for prefix in [PREFIX,'/agent-api']:
        r=c.post(prefix+'/v1/test?a=hello',json={'test':1},headers={'Cookie':'human=private','Authorization':'Bearer agent'})
        assert r.json()=={'cookie':None,'authorization':'Bearer agent','payload':{'test':1},'query':'hello'}
        assert 'set-cookie' not in r.headers and r.headers['payment-response']=='simulated'
    assert c.post(PREFIX+'/v1/test',headers={'Host':'ads.innernetcorp.com'},json={}).status_code==404
    assert c.post(PREFIX+'/v1/test',content=b'a'*1500001).status_code==413

def test_runtime_existing_env(monkeypatch,tmp_path):
    for key in list(os.environ):
        if key.startswith('AGENT_'):monkeypatch.delenv(key,raising=False)
    for key,value in {'AGENT_EMBEDDED_ENABLED':'true','AGENT_DATA':str(tmp_path),'CDP_API_KEY_ID':'legacy-id','CDP_API_KEY_SECRET':'legacy-secret','INNERNET_FEE_PAYTO_BASE':'0x'+'1'*40,'INNERNET_REGISTRY_ORIGIN':ORIGIN}.items():monkeypatch.setenv(key,value)
    configure(); assert os.environ['AGENT_PUBLIC_URL']==ORIGIN+PREFIX
    assert os.environ['AGENT_CDP_KEY_ID']=='legacy-id' and os.environ['AGENT_CDP_KEY_SECRET']=='legacy-secret'
    assert json.loads(os.environ['AGENT_TREASURIES_JSON'])=={'eip155:8453':'0x'+'1'*40}
    assert os.environ['AGENT_PAYMENTS_ENABLED']=='false' and os.environ['AGENT_TOPUPS_ENABLED']=='false'
    assert os.environ['AGENT_SELF_SERVICE_ENABLED']=='false'
    token=os.environ.pop('AGENT_OPS_TOKEN'); configure();assert os.environ['AGENT_OPS_TOKEN']==token
    assert (tmp_path/'ops.token').stat().st_mode & 0o077 == 0
    # configure() uses os.environ directly; undo generated test settings to avoid leaks.
    for key in list(os.environ):
        if key.startswith('AGENT_') and key not in ('AGENT_EMBEDDED_ENABLED','AGENT_DATA'):os.environ.pop(key,None)

def test_live_asgi_routes(monkeypatch,tmp_path):
    monkeypatch.setenv('AGENT_PUBLIC_URL',ORIGIN+PREFIX)
    human=FastAPI(); agent=create_app(tmp_path,Fake(),'')
    c=TestClient(AgentRoute(human,ORIGIN,transport=httpx.ASGITransport(app=agent)),base_url=ORIGIN)
    assert c.get(PREFIX+'/healthz').json()['ok']
    assert len(c.get(PREFIX+'/v1/services').json()['services'])==30
    assert c.get(PREFIX+'/openapi.json').json()['servers'][0]['url']==ORIGIN+PREFIX
    assert c.get(PREFIX+'/a2a/v1/agent-card.json').json()['supportedInterfaces'][0]['url']==ORIGIN+PREFIX+'/a2a/v1'
    r=c.post(PREFIX+'/v1/store_encrypted_object',json=BODY,headers=hdr());assert r.status_code==402,r.text
    assert r.json()['resource']['url']==ORIGIN+PREFIX+'/v1/store_encrypted_object'
    assert 'payment-required' in r.headers
    assert './console.js' in c.get(PREFIX+'/console').text
    assert c.get(PREFIX+'/console.js').status_code==200
    assert c.get(PREFIX+'/docs').status_code==200
    assert c.post(PREFIX+'/mcp',headers={'Origin':'https://attacker.example'},json={}).status_code==403
    sdk=Innernet(A);assert str(sdk.http.build_request('GET','/healthz').url)==ORIGIN+PREFIX+'/healthz'

def test_unavailable_does_not_break_human():
    human=FastAPI()
    @human.get('/registry/healthz')
    def health():return {'ok':True}
    def fail(request):raise httpx.ConnectError('down',request=request)
    c=TestClient(AgentRoute(human,ORIGIN,transport=httpx.MockTransport(fail)),base_url=ORIGIN)
    assert c.get(PREFIX+'/healthz').status_code==503
    assert c.get('/registry/healthz').json()['ok']
