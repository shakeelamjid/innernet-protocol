"""Local MCP stdio adapter. Signer plugin is imported only from explicit local configuration."""
import importlib, json, os, sys, uuid
from . import Innernet

def main():
 signer=None
 if os.getenv('INNERNET_SIGNER'):
  mod,name=os.environ['INNERNET_SIGNER'].split(':',1); signer=getattr(importlib.import_module(mod),name)
 c=Innernet(os.environ['INNERNET_TOKEN'],base_url=os.getenv('INNERNET_API','https://api.innernetcorp.com'),signer=signer,max_microusdc=int(os.getenv('INNERNET_MAX_MICROUSDC','10000')),networks=json.loads(os.getenv('INNERNET_NETWORKS','[]')),treasuries=json.loads(os.getenv('INNERNET_TREASURIES','{}')))
 for line in sys.stdin:
  ident=None
  try:
   m=json.loads(line); ident=m.get('id'); method=m.get('method'); p=m.get('params',{})
   if 'id' not in m: continue
   if method=='initialize': result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'innernet-agent-sdk','version':'0.1.0'}}
   elif method=='ping': result={}
   elif method=='tools/list':
    result={'tools':[]}
    for s in c.services()['services']:
     if s['status']!='implemented': continue
     schema=s['input_schema']; schema['properties']['idempotency_key']={'type':'string','description':'Persist and reuse this key and the same encrypted request on retries.'}; schema['required'].append('idempotency_key')
     result['tools'].append({'name':'innernet_'+s['operation'],'description':s['description']+' Cost: '+str(s['price_microusdc'])+' micro-USDC.','inputSchema':schema})
   elif method=='tools/call':
    args=dict(p['arguments']); idem=args.pop('idempotency_key'); name=p['name']; assert name.startswith('innernet_'); out=c.call(name[9:],args,idempotency_key=idem); result={'content':[{'type':'text','text':json.dumps(out)}]}
   else:
    print(json.dumps({'jsonrpc':'2.0','id':ident,'error':{'code':-32601,'message':'Method not found'}}),flush=True); continue
   reply={'jsonrpc':'2.0','id':ident,'result':result}
  except Exception as e:
   # Never echo exception bodies, bearer tokens or wallet errors into tool logs.
   reply={'jsonrpc':'2.0','id':ident,'error':{'code':-32000,'message':'INNERNET request failed: '+type(e).__name__+'. Check configuration and reuse the same idempotency key for retries.'}}
  print(json.dumps(reply),flush=True)
if __name__=='__main__': main()
