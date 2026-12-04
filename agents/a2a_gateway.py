import live_activity
"""A2A v0.3 synchronous JSON-RPC subset; no streaming, task persistence or push notifications."""
import json,uuid
from fastapi import Request,HTTPException

def install(app,origin,ops,schema,process,owner,credit_status):
 @app.get('/.well-known/agent-card.json')
 def card(version:str='0.3'):
  if version=='1.0': return card_v1()
  return {'protocolVersion':'0.3.0','name':'INNERNET Agent Services','description':'Encrypted data exchange and trust primitives; client-encrypted payloads only. Operator-funded credit access.','url':origin+'/a2a','preferredTransport':'JSONRPC','version':app.version,'capabilities':{'streaming':False,'pushNotifications':False,'stateTransitionHistory':False},'defaultInputModes':['application/json'],'defaultOutputModes':['application/json'],'securitySchemes':{'bearer':{'type':'http','scheme':'bearer'}},'security':[{'bearer':[]}],'skills':[{'id':op,'name':s['name'],'description':s['description'],'tags':['secure-data','agent-infrastructure'],'inputModes':['application/json'],'outputModes':['application/json']} for op,s in ops.items()]}
 @app.post('/a2a')
 def rpc(body:dict,r:Request):
  ident=body.get('id')
  def err(code,msg): return {'jsonrpc':'2.0','id':ident,'error':{'code':code,'message':msg}}
  if body.get('jsonrpc')!='2.0' or 'id' not in body: return err(-32600,'Invalid request')
  if body.get('method')!='message/send': return err(-32601,'Only synchronous message/send is supported')
  try:
   owner(r); msg=body['params']['message']; parts=msg['parts']
   if msg.get('kind')!='message' or msg.get('role')!='user' or not msg.get('messageId') or len(parts)!=1 or parts[0].get('kind')!='data': return err(-32602,'Expected one DataPart in a user message')
   data=parts[0]['data']; op=data['operation']; args=data['arguments']; idem=data['idempotency_key']
   if op not in ops or not isinstance(args,dict): return err(-32602,'Unknown operation or invalid arguments')
   r.state.idem=idem; r.state.use_credit=True
   out=process(op,args,r); result=json.loads(out.body)
   live_activity.note(r,app_status=out.status_code)
   if out.status_code!=200: return err(-32000,'Service unavailable')
  except HTTPException as e: live_activity.note(r,app_status=e.status_code); return err(-32000,str(e.detail))
  except (KeyError,TypeError,ValueError,AttributeError): return err(-32602,'Invalid message data')
  return {'jsonrpc':'2.0','id':ident,'result':{'kind':'message','role':'agent','messageId':str(uuid.uuid4()),'parts':[{'kind':'data','data':result}]}}

 @app.get('/a2a/v1/agent-card.json')
 def card_v1():
  return {'name':'INNERNET Agent Services','description':'Synchronous encrypted data operations using service credits. No inference or arbitrary code execution.','version':app.version,'supportedInterfaces':[{'url':origin+'/a2a/v1','protocolBinding':'JSONRPC','protocolVersion':'1.0'}],'capabilities':{'streaming':False,'pushNotifications':False,'extendedAgentCard':False},'defaultInputModes':['application/json'],'defaultOutputModes':['application/json'],'securitySchemes':{'bearer':{'httpAuthSecurityScheme':{'scheme':'bearer'}}},'securityRequirements':[{'schemes':{'bearer':{'scopes':[]}}}],'skills':[{'id':op,'name':s['name'],'description':s['description'],'tags':['secure-data','agent-infrastructure'],'inputModes':['application/json'],'outputModes':['application/json']} for op,s in ops.items()]}
 @app.post('/a2a/v1')
 def rpc_v1(body:dict,r:Request):
  ident=body.get('id')
  def err(code,msg): return {'jsonrpc':'2.0','id':ident,'error':{'code':code,'message':msg}}
  if body.get('jsonrpc')!='2.0' or 'id' not in body: return err(-32600,'Invalid request')
  if r.headers.get('a2a-version','1.0')!='1.0': return err(-32602,'Unsupported protocol version; use 1.0')
  if body.get('method')!='SendMessage': return err(-32601,'Only synchronous SendMessage is supported')
  try:
   owner(r); params=body['params'];msg=params['message'];parts=msg['parts']
   if params.get('tenant') or params.get('configuration',{}).get('taskPushNotificationConfig') or msg.get('taskId') or msg.get('role')!='ROLE_USER' or not msg.get('messageId') or len(parts)!=1 or set(parts[0])-{'data','mediaType'}: return err(-32602,'Expected one structured data part; no task or push configuration')
   data=parts[0]['data'];op=data['operation'];args=data['arguments'];idem=data['idempotency_key']
   if op not in ops or not isinstance(args,dict): return err(-32602,'Unknown operation or invalid arguments')
   r.state.idem=idem;r.state.use_credit=True;out=process(op,args,r)
   live_activity.note(r,app_status=out.status_code)
   if out.status_code!=200: return err(-32000,'Service unavailable')
   result=json.loads(out.body)
  except HTTPException as e: live_activity.note(r,app_status=e.status_code); return err(-32000,str(e.detail))
  except (KeyError,TypeError,ValueError,AttributeError): return err(-32602,'Invalid message data')
  return {'jsonrpc':'2.0','id':ident,'result':{'message':{'role':'ROLE_AGENT','messageId':str(uuid.uuid4()),'parts':[{'data':result,'mediaType':'application/json'}]}}}
