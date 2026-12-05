"""Local MCP stdio adapter. Signer plugin is imported only from explicit local configuration."""
import importlib, json, os, sys, uuid
from . import Innernet, local_wallet_signer, mcp_wire

def main():
 signer=None
 if os.getenv('INNERNET_SIGNER'):
  mod,name=os.environ['INNERNET_SIGNER'].split(':',1); signer=getattr(importlib.import_module(mod),name)
 elif os.getenv('INNERNET_EVM_PRIVATE_KEY') or os.getenv('INNERNET_SOLANA_PRIVATE_KEY'):
  signer=local_wallet_signer(evm_private_key=os.getenv('INNERNET_EVM_PRIVATE_KEY'),solana_private_key=os.getenv('INNERNET_SOLANA_PRIVATE_KEY'))
 c=Innernet(os.environ['INNERNET_TOKEN'],base_url=os.getenv('INNERNET_API','https://innernetcorp.com/registry/agent-api'),signer=signer,max_microusdc=int(os.getenv('INNERNET_MAX_MICROUSDC','10000')),networks=json.loads(os.getenv('INNERNET_NETWORKS','[]')),treasuries=json.loads(os.getenv('INNERNET_TREASURIES','{}')),billing=os.getenv('INNERNET_BILLING','x402'))
 for line in sys.stdin:
  ident=None;modern=False
  try:
   try:m=json.loads(line)
   except (ValueError,RecursionError):raise mcp_wire.WireError(-32700,'Parse error')
   if not isinstance(m,dict):raise mcp_wire.WireError(-32600,'Invalid request')
   ident=m.get('id'); method=m.get('method'); p=m.get('params',{})
   if m.get('jsonrpc')!='2.0' or not isinstance(method,str) or ('id' in m and not mcp_wire.valid_id(ident)):raise mcp_wire.WireError(-32600,'Invalid request')
   if not isinstance(p,dict):raise mcp_wire.WireError(-32602,'Invalid parameters')
   if 'id' not in m: continue
   modern=mcp_wire.modern_request(method,p)
   info=mcp_wire.identity('innernet-agent-sdk','1.0.0rc13')
   if method=='server/discover' and modern:result=mcp_wire.discover('Use the configured local credential and wallet signer. Store idempotency keys and encrypted request bodies for retries.')
   elif method=='initialize' and not modern: result={'protocolVersion':mcp_wire.negotiate_legacy(p),'capabilities':mcp_wire.capabilities(),'serverInfo':info}
   elif method=='ping' and not modern: result={}
   elif method in mcp_wire.EMPTY_LISTS:
    if 'cursor' in p:raise mcp_wire.WireError(-32602,'Invalid cursor; this collection has no further pages')
    result={mcp_wire.EMPTY_LISTS[method]:[]}
   elif method=='prompts/get':raise mcp_wire.WireError(-32602,'Prompt not found')
   elif method=='resources/read':
    if not isinstance(p.get('uri'),str):raise mcp_wire.WireError(-32602,'Invalid resource URI')
    raise mcp_wire.WireError(-32602 if modern else -32002,'Resource not found')
   elif method=='tools/list':
    result={'tools':[{'name':'innernet_onboarding','description':'Free onboarding guide; no payment or data creation.','inputSchema':{'type':'object','properties':{},'additionalProperties':False}}]}
    for s in c.services()['services']:
     if s['status']!='implemented' or s.get('availability','implemented')!='implemented' or s.get('mode') in ('paid_delivery','webhook'): continue
     schema=s['input_schema']; schema['properties']['idempotency_key']={'type':'string','description':'Persist and reuse this key and the same encrypted request on retries.'}; schema['required'].append('idempotency_key')
     result['tools'].append({'name':'innernet_'+s['operation'],'description':s['description']+' Cost: '+str(s['price_microusdc'])+' micro-USDC.','inputSchema':schema})
    for t in c.workflow_tools():
     if t['name']=='innernet_workflow_action':
      t['inputSchema']['properties']['idempotency_key']={'type':'string'}; 
      if 'idempotency_key' not in t['inputSchema']['required']: t['inputSchema']['required'].append('idempotency_key')
     result['tools'].append(t)
   elif method=='tools/call':
    args=dict(p['arguments']); name=p['name']
    if name=='innernet_onboarding':out=c.http.get('/v1/onboarding-guide').raise_for_status().json()
    elif name=='innernet_credit_balance': out=c.credit_balance()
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
   if modern and method in ('server/discover','tools/list',*mcp_wire.EMPTY_LISTS):result={**result,'ttlMs':0,'cacheScope':'private'}
   reply={'jsonrpc':'2.0','id':ident,'result':mcp_wire.complete(result,info,modern)}
  except mcp_wire.WireError as e:
   reply=e.payload(ident)
  except Exception as e:
   # Never echo exception bodies, bearer tokens or wallet errors into tool logs.
   reply={'jsonrpc':'2.0','id':ident,'error':{'code':-32603 if modern else -32000,'message':'INNERNET request failed: '+type(e).__name__+'. Check configuration and reuse the same idempotency key for retries.'}}
  print(json.dumps(reply),flush=True)
if __name__=='__main__': main()
