"""Read-only public deployment checks: never authenticates, creates data, or makes payments."""
import sys,json,httpx,os
from urllib.parse import urlsplit

def check(origin):
 origin=origin.rstrip('/'); u=urlsplit(origin)
 if u.scheme!='https' or not u.hostname or u.username or u.password or (u.path not in ('','/registry/agent-api')) or u.query or u.fragment: raise ValueError('HTTPS origin required')
 tests={'/healthz':lambda d:d.get('ok') is True and not d.get('test_mode'),'/v1/services':lambda d:len(d.get('services',[]))==30,'/v1/status':lambda d:d.get('ok') is True,'/v1/onboarding':lambda d:'registration_enabled' in d,'/v1/payment-readiness':lambda d:'mode' in d,'/a2a/v1/agent-card.json':lambda d:d['supportedInterfaces'][0]['protocolVersion']=='1.0','/.well-known/agent-card.json':lambda d:d['protocolVersion']=='0.3.0','/openapi.json':lambda d:bool(d.get('paths')),'/.well-known/x402':lambda d:isinstance(d.get('resources'),list) and len(d['resources'])<=30}
 result=[]
 with httpx.Client(base_url=origin,timeout=10,follow_redirects=False) as c:
  for path,validate in tests.items():
   try:
    r=c.get(path); result.append({'path':path,'status':r.status_code,'ok':r.is_success and bool(validate(r.json()))})
   except Exception as e:result.append({'path':path,'ok':False,'error':type(e).__name__})
 return {'checks':result,'ok':all(x['ok'] for x in result),'live_payments_tested':False}
if __name__=='__main__':
 from runtime_config import configure
 configure()
 r=check(sys.argv[1] if len(sys.argv)>1 else os.getenv('AGENT_PUBLIC_URL','https://innernetcorp.com/registry/agent-api'));print(json.dumps(r,indent=2));raise SystemExit(0 if r['ok'] else 1)
