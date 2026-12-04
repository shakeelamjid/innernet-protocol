"""Read-only post-deployment x402 discovery smoke test; no wallet, secrets or payment."""
import argparse,base64,json,sys
from decimal import Decimal
from urllib.parse import urlsplit
from urllib.request import Request,urlopen
from urllib.error import HTTPError

def fetch(url,method='GET'):
    req=Request(url,method=method,data=b'' if method=='POST' else None,headers={'User-Agent':'INNERNET-RC7-discovery-check/1','Accept':'application/json'})
    try: response=urlopen(req,timeout=30)
    except HTTPError as e:response=e
    with response:
        return response.status,json.loads(response.read()),response.headers

def main():
    p=argparse.ArgumentParser();p.add_argument('--origin',default='https://innernetcorp.com');a=p.parse_args();origin=a.origin.rstrip('/')
    status,spec,_=fetch(origin+'/openapi.json');assert status==200,f'OpenAPI HTTP {status}'
    status,disc,_=fetch(origin+'/.well-known/x402');assert status==200,f'discovery HTTP {status}'
    paths=spec['paths'];assert paths,'No public offers. Check active payment mode, wallets, and facilitator readiness.'
    assert all(path.startswith('/registry/agent-api/v1/') for path in paths),'Unexpected legacy paths'
    assert set(disc['resources'])=={origin+path for path in paths},'Discovery and OpenAPI disagree'
    for path,methods in paths.items():
        meta=methods['post'];assert '402' in meta['responses'];expected=int(Decimal(meta['x-payment-info']['price']['amount'])*1_000_000)
        for method in ('GET','POST'):
            code,body,headers=fetch(origin+path,method);assert code==402,(method,path,code)
            quote=json.loads(base64.b64decode(headers['PAYMENT-REQUIRED'],validate=True));assert quote['x402Version']==2 and quote['resource']['url']==origin+path
            assert quote['accepts'] and all(int(r['amount'])==expected for r in quote['accepts'])
        print('PASS',path,expected,'micro-USDC',flush=True)
    print('PASS:',len(paths),'public services; GET/POST challenges valid. No payment signed or sent.')
    if not spec['info'].get('contact',{}).get('email'):print('NOTE: AGENT_CONTACT_EMAIL not set; ownership email still optional/unconfigured.')
if __name__=='__main__':
    try:main()
    except Exception as e:print('FAIL:',e,file=sys.stderr);sys.exit(1)
