"""Local MCP stdio adapter. Signer plugin is imported only from explicit local configuration."""
import importlib, json, os, sys, uuid
from . import Innernet, local_wallet_signer

def main():
 signer=None
 if os.getenv('INNERNET_SIGNER'):
  mod,name=os.environ['INNERNET_SIGNER'].split(':',1); signer=getattr(importlib.import_module(mod),name)
 elif os.getenv('INNERNET_EVM_PRIVATE_KEY') or os.getenv('INNERNET_SOLANA_PRIVATE_KEY'):
  signer=local_wallet_signer(evm_private_key=os.getenv('INNERNET_EVM_PRIVATE_KEY'),solana_private_key=os.getenv('INNERNET_SOLANA_PRIVATE_KEY'))
 c=Innernet(os.environ['INNERNET_TOKEN'],base_url=os.getenv('INNERNET_API','https://innernetcorp.com/registry/agent-api'),signer=signer,max_microusdc=int(os.getenv('INNERNET_MAX_MICROUSDC','10000')),networks=json.loads(os.getenv('INNERNET_NETWORKS','[]')),treasuries=json.loads(os.getenv('INNERNET_TREASURIES','{}')),billing=os.getenv('INNERNET_BILLING','x402'))
 for line in sys.stdin:
  ident=None
  try:
   m=json.loads(line); ident=m.get('id'); method=m.get('method'); p=m.get('params',{})
   if 'id' not in m: continue
   if method=='initialize': result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'innernet-agent-sdk','version':'1.0.0rc1'}}
   elif method=='ping': result={}
   elif method=='tools/list':
    result={'tools':[]}
    for s in c.services()['services']:
     if s['status']!='implemented': continue
     schema=s['input_schema']; schema['properties']['idempotency_key']={'type':'string','description':'Persist and reuse this key and the same encrypted request on retries.'}; schema['required'].append('idempotency_key')
     result['tools'].append({'name':'innernet_'+s['operation'],'description':s['description']+' Cost: '+str(s['price_microusdc'])+' micro-USDC.','inputSchema':schema})
    for t in c.workflow_tools():
     if t['name']=='innernet_workflow_action':
      t['inputSchema']['properties']['idempotency_key']={'type':'string'}; 
      if 'idempotency_key' not in t['inputSchema']['required']: t['inputSchema']['required'].append('idempotency_key')
     result['tools'].append(t)
   elif method=='tools/call':
    args=dict(p['arguments']); name=p['name']
    if name=='innernet_credit_balance': out=c.credit_balance()
    elif name=='innernet_read_object': out=c.read(args['id'])
    elif name=='innernet_get_workflow': out=c.workflow(args['id'])
    elif name=='innernet_resolve_identity': out=c.resolve_identity(args['id'])
    elif name=='innernet_get_custody_share': out=c.custody_share(args['id'])
    elif name=='innernet_get_webhook_events': out=c.webhook_events(args['id'])
    elif name=='innernet_workflow_action':
     if args['action'] not in ('append','close','accept','complete','check_in'): raise ValueError('Restricted action')
     out=c.workflow_action(args['id'],args['action'],args['body'],idempotency_key=args['idempotency_key'])
    else:
     idem=args.pop('idempotency_key'); assert name.startswith('innernet_'); out=c.call(name[9:],args,idempotency_key=idem)
    result={'content':[{'type':'text','text':json.dumps(out)}]}
   else:
    print(json.dumps({'jsonrpc':'2.0','id':ident,'error':{'code':-32601,'message':'Method not found'}}),flush=True); continue
   reply={'jsonrpc':'2.0','id':ident,'result':result}
  except Exception as e:
   # Never echo exception bodies, bearer tokens or wallet errors into tool logs.
   reply={'jsonrpc':'2.0','id':ident,'error':{'code':-32000,'message':'INNERNET request failed: '+type(e).__name__+'. Check configuration and reuse the same idempotency key for retries.'}}
  print(json.dumps(reply),flush=True)
if __name__=='__main__': main()
