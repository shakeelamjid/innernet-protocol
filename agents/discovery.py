"""Machine-readable discovery. Never include actual credentials or user content."""

import base64
import hashlib
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def example(s, path='demo'):
 # Synthetic, schema-valid illustrations. Never use these demonstration keys or capabilities for real data.
 name=path.rsplit('.',1)[-1]
 digest=hashlib.sha256(('innernet-example:'+path).encode()).digest()
 encode=lambda b:base64.b64encode(b).decode()
 if 'default' in s: return s['default']
 if 'const' in s: return s['const']
 if 'enum' in s: return s['enum'][0]
 t=s.get('type')
 if t=='object':
  if set(s.get('properties',{}))=={'alg','nonce','ciphertext'}:
   nonce=digest[:12]
   return {'alg':'A256GCM','nonce':encode(nonce),'ciphertext':encode(AESGCM(bytes(32)).encrypt(nonce,b'Public demonstration only',None))}
  return {k:example(v,path+'.'+k) for k,v in s.get('properties',{}).items() if k in s.get('required',[])}
 if t=='array': return [example(s.get('items',{}),path+'.'+str(i)) for i in range(s.get('minItems',1))]
 if t=='integer': return int(time.time())+3600 if name in ('deadline','release_at') else s.get('minimum',1)
 if t=='boolean': return False
 if '64' in s.get('pattern',''):return digest.hex()
 if name=='public_key':return encode(Ed25519PrivateKey.from_private_bytes(bytes(32)).public_key().public_bytes_raw())
 if name=='signature':return encode(bytes(64)) # placeholder, must be signed locally
 return 'demo'

def access_requirements(s):
 public=s['mode']=='proof'
 return {'registration_required':False,'bearer_required_for_direct_execution':not public,
         'wallet_only':public,'credential_setup':None if public else 'Generate a random 32-byte base64url bearer locally (Python: secrets.token_urlsafe(32)); save it securely and send Authorization: Bearer <credential> BEFORE authorizing payment. Use it again for private access.',
         'example_notice':'Synthetic demonstration only. Generate fresh local encryption keys, nonces, participant credentials and digests for actual use. Replace any deadline with a future Unix time.',
         'dependencies':{'identity':'Sign the identity message locally using your actual owner credential and Ed25519 key; example signature is a placeholder.','grant':'Use an existing object ID owned by your credential.','paid_delivery':'Operator-approved seller ID and owner required.','webhook':'Operator-approved destination and owner required.'}.get(s['mode'])}

def bazaar(schema):
 return {'info':{'input':{'type':'http','method':'POST','bodyType':'json','body':example(schema)},'output':{'type':'json'}},'schema':{'$schema':'https://json-schema.org/draft/2020-12/schema','type':'object','properties':{'input':{'type':'object','properties':{'type':{'const':'http'},'method':{'enum':['POST','PUT','PATCH']},'bodyType':{'const':'json'},'body':schema},'required':['type','method','bodyType','body'],'additionalProperties':False},'output':{'type':'object','properties':{'type':{'const':'json'}},'required':['type']}},'required':['input']}}

def quote(origin,s,accepts,schema):
 return {'x402Version':2,'resource':{'url':origin+s['path'],'description':s['description']+(' Wallet-only public proof; retain the proof and receipt.' if s['mode']=='proof' else ' Private operation: configure a locally generated 32-byte base64url bearer BEFORE signing payment. Retain it for future access. Examples are synthetic only.'),'mimeType':'application/json'},'accepts':accepts,'extensions':{'bazaar':bazaar(schema)}}


def paid_openapi(origin, version, services, schema, accepts, email=''):
 """Domain-relative discovery schema; never advertises private/admin routes."""
 from urllib.parse import urlsplit
 import re
 u=urlsplit(origin)
 info={'title':'INNERNET Agent Services','version':version,
       'description':'Client-encrypted information exchange and trust services. Public x402 v2 payments in USDC. Quotes are free. Wallet-only digest proofs; private services require a locally generated bearer credential. Direct x402 retries can use payment-derived idempotency.',
       'contact':{'name':'INNERNET','url':u.scheme+'://'+u.netloc+'/agents/'}}
 if email and re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email):info['contact']['email']=email
 paths={}
 for s in services:
  amount=s['price_microusdc']; price=f'{amount//1000000}.{amount%1000000:06d}'.rstrip('0').rstrip('.')
  paths[u.path.rstrip('/')+s['path']]={'post':{
   'operationId':s['operation'],'summary':s['name'],'description':s['description']+(' Wallet-only purchase; keep returned signed proof and receipt.' if s['mode']=='proof' else ' Generate a random 32-byte base64url bearer credential locally and retain it for retrieval. Encrypt locally where applicable.')+' Reuse the same payment and body on retries.',
   'tags':[s['category']], 'security':([{'x402Payment':[]},{'agentBearer':[],'x402Payment':[]}] if s['mode']=='proof' else [{'agentBearer':[],'x402Payment':[]}]),
   'parameters':[{'name':'Idempotency-Key','in':'header','required':False,'schema':{'type':'string','pattern':'^[a-zA-Z0-9_.:-]{1,96}$'}}],
   'requestBody':{'required':True,'content':{'application/json':{'schema':schema(s),'example':example(schema(s))}}},
   'responses':{'200':{'description':'Service completed or original result recovered','content':{'application/json':{'schema':{'type':'object'}}}},'402':{'description':'x402 payment challenge','headers':{'PAYMENT-REQUIRED':{'schema':{'type':'string'}}},'content':{'application/json':{'schema':{'type':'object'}}}},'401':{'description':'Valid bearer credential required for execution'},'409':{'description':'Request conflict or pending settlement'},'422':{'description':'Invalid service input'},'503':{'description':'Service unavailable'}},
   'x-payment-info':{'protocols':['x402'],'price':{'mode':'fixed','currency':'USD','amount':price}},
   'x-innernet-access':access_requirements(s),'x-innernet-networks':[a['network'] for a in accepts]}}
 return {'openapi':'3.1.0','info':info,'servers':[{'url':u.scheme+'://'+u.netloc}], 'paths':paths,
         'components':{'securitySchemes':{'agentBearer':{'type':'http','scheme':'bearer','description':'Generate and retain a random 32-byte base64url credential locally; do not share it.'},'x402Payment':{'type':'apiKey','in':'header','name':'PAYMENT-SIGNATURE','description':'x402 v2 payment authorization from the runtime quote.'}}}}
