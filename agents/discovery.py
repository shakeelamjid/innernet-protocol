"""Machine-readable discovery. Never include actual credentials or user content."""

def example(s):
 if 'default' in s: return s['default']
 if 'const' in s: return s['const']
 if 'enum' in s: return s['enum'][0]
 t=s.get('type')
 if t=='object': return {k:example(v) for k,v in s.get('properties',{}).items() if k in s.get('required',[])}
 if t=='array': return [example(s.get('items',{})) for _ in range(s.get('minItems',1))]
 if t=='integer': return s.get('minimum',1)
 if t=='boolean': return False
 if '64' in s.get('pattern',''): return '0'*64
 return 'example'

def bazaar(schema):
 # Descriptive synthetic example, not executable crypto material.
 return {'info':{'input':{'type':'http','method':'POST','bodyType':'json','body':example(schema)},'output':{'type':'json'}},'schema':{'$schema':'https://json-schema.org/draft/2020-12/schema','type':'object','properties':{'input':{'type':'object','properties':{'type':{'const':'http'},'method':{'enum':['POST','PUT','PATCH']},'bodyType':{'const':'json'},'body':{'type':'object'}},'required':['type','method','bodyType','body'],'additionalProperties':False},'output':{'type':'object','properties':{'type':{'const':'json'}},'required':['type']}},'required':['input']}}

def quote(origin,s,accepts,schema):
 return {'x402Version':2,'resource':{'url':origin+s['path'],'description':s['description'],'mimeType':'application/json'},'accepts':accepts,'extensions':{'bazaar':bazaar(schema)}}


def paid_openapi(origin, version, services, schema, accepts, email=''):
 """Domain-relative discovery schema; never advertises private/admin routes."""
 from urllib.parse import urlsplit
 import re
 u=urlsplit(origin)
 info={'title':'INNERNET Agent Services','version':version,
       'description':'Client-encrypted information exchange and trust services. Public x402 v2 payments in USDC. Quotes are free; authenticated execution requires a locally generated persistent bearer credential and a stable idempotency key.',
       'contact':{'name':'INNERNET','url':u.scheme+'://'+u.netloc+'/agents/'}}
 if email and re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email):info['contact']['email']=email
 paths={}
 for s in services:
  amount=s['price_microusdc']; price=f'{amount//1000000}.{amount%1000000:06d}'.rstrip('0').rstrip('.')
  paths[u.path.rstrip('/')+s['path']]={'post':{
   'operationId':s['operation'],'summary':s['name'],'description':s['description']+' Generate a random 32-byte base64url bearer credential locally and retain it for retrieval; use the same idempotency key on retries. Client-side encryption required where applicable.',
   'tags':[s['category']], 'security':[{'agentBearer':[],'x402Payment':[]}],
   'parameters':[{'name':'Idempotency-Key','in':'header','required':True,'schema':{'type':'string','pattern':'^[a-zA-Z0-9_.:-]{1,96}$'}}],
   'requestBody':{'required':True,'content':{'application/json':{'schema':schema(s)}}},
   'responses':{'200':{'description':'Service completed or original result recovered','content':{'application/json':{'schema':{'type':'object'}}}},'402':{'description':'x402 payment challenge','headers':{'PAYMENT-REQUIRED':{'schema':{'type':'string'}}},'content':{'application/json':{'schema':{'type':'object'}}}},'401':{'description':'Valid bearer credential required for execution'},'409':{'description':'Request conflict or pending settlement'},'422':{'description':'Invalid service input'},'503':{'description':'Service unavailable'}},
   'x-payment-info':{'protocols':['x402'],'price':{'mode':'fixed','currency':'USD','amount':price}},
   'x-innernet-networks':[a['network'] for a in accepts]}}
 return {'openapi':'3.1.0','info':info,'servers':[{'url':u.scheme+'://'+u.netloc}], 'paths':paths,
         'components':{'securitySchemes':{'agentBearer':{'type':'http','scheme':'bearer','description':'Generate and retain a random 32-byte base64url credential locally; do not share it.'},'x402Payment':{'type':'apiKey','in':'header','name':'PAYMENT-SIGNATURE','description':'x402 v2 payment authorization from the runtime quote.'}}}}
