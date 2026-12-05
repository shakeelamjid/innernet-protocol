"""Explicitly allowlisted function tools. No model or framework required for base adapter."""
from copy import deepcopy
import asyncio,json
class Tools:
 def __init__(self,client,allowed):
  self.client=client; self.allowed=set(allowed); self.catalog={s['operation']:s for s in client.services()['services'] if s['status']=='implemented' and s.get('availability','implemented')=='implemented' and s['operation'] in self.allowed}
  if self.allowed!=set(self.catalog): raise ValueError('Unknown or unavailable operation')
 def definitions(self):
  out=[]
  for op,s in self.catalog.items():
   schema=deepcopy(s['input_schema']); schema['properties']['idempotency_key']={'type':'string','description':'Stable ID, reused for identical retries','maxLength':96}; schema['required'].append('idempotency_key')
   out.append({'type':'function','name':'innernet_'+op,'description':s['description']+' Price: '+str(s['price_microusdc'])+' micro-USDC. Encrypted inputs only.','parameters':schema,'strict':False})
  return out
 def invoke(self,name,arguments):
  if not name.startswith('innernet_') or name[9:] not in self.catalog: raise ValueError('Tool not authorized')
  if not isinstance(arguments,dict): raise ValueError('Arguments must be an object')
  args=dict(arguments); idem=args.pop('idempotency_key'); return self.client.call(name[9:],args,idempotency_key=idem)
 def openai_agents(self):
  from agents import FunctionTool
  out=[]
  for d in self.definitions():
   def bind(name):
    async def invoke(ctx,raw):
     return json.dumps(await asyncio.to_thread(self.invoke,name,json.loads(raw)))
    return invoke
   out.append(FunctionTool(name=d['name'],description=d['description'],params_json_schema=d['parameters'],on_invoke_tool=bind(d['name']),strict_json_schema=False))
  return out
 def langchain(self):
  from langchain_core.tools import StructuredTool
  def bind(name):
   def run(**kwargs): return self.invoke(name,kwargs)
   return run
  return [StructuredTool.from_function(func=bind(d['name']),name=d['name'],description=d['description'],args_schema=d['parameters'],infer_schema=False) for d in self.definitions()]
