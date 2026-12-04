"""Local encryption + bounded x402 negotiation. Wallet signer is supplied by the caller."""
import base64, hashlib, json, secrets, uuid
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def new_token(): return secrets.token_urlsafe(32)
def new_key(): return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode()
def sha256(data): return hashlib.sha256(data).hexdigest()
def encrypt(data: bytes, key: str):
 nonce=secrets.token_bytes(12); ct=AESGCM(base64.b64decode(key)).encrypt(nonce,data,None)
 return {'alg':'A256GCM','nonce':base64.b64encode(nonce).decode(),'ciphertext':base64.b64encode(ct).decode()}
def decrypt(envelope,key): return AESGCM(base64.b64decode(key)).decrypt(base64.b64decode(envelope['nonce']),base64.b64decode(envelope['ciphertext']),None)
def verify_record(record,pinned_public_key):
 if record['public_key']!=pinned_public_key: raise ValueError('Untrusted receipt key')
 Ed25519PublicKey.from_public_bytes(base64.b64decode(pinned_public_key)).verify(base64.b64decode(record['signature']),json.dumps(record['record'],sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()); return record['record']
class PaymentRequired(Exception):
 def __init__(self,quote): self.quote=quote; super().__init__('Payment signer required')
class Innernet:
 def __init__(self,token,base_url='https://api.innernetcorp.com',signer=None,max_microusdc=10000,networks=None,treasuries=None):
  self.http=httpx.Client(base_url=base_url,headers={'Authorization':'Bearer '+token},timeout=60,follow_redirects=False); self.signer=signer; self.max=max_microusdc; self.networks=set(networks or []); self.treasuries=treasuries or {}
 def services(self): return self.http.get('/v1/services').raise_for_status().json()
 def call(self,op,body,*,idempotency_key):
  if not op.isidentifier(): raise ValueError('Invalid operation')
  h={'Idempotency-Key':idempotency_key}; path='/v1/'+op; r=self.http.post(path,json=body,headers=h)
  if r.status_code==402 and 'payment-required' in r.headers:
   q=json.loads(base64.b64decode(r.headers['payment-required'])); options=[a for a in q['accepts'] if a['scheme']=='exact' and 0<int(a['amount'])<=self.max and a['network'] in self.networks and self.treasuries.get(a['network'])==a['payTo']]
   if not self.signer or not options: raise PaymentRequired(q)
   q=dict(q,accepts=options); payment=self.signer(q)
   if payment.get('accepted') not in options or payment.get('resource')!=q['resource']: raise ValueError('Signer selected an unauthorized payment')
   h['PAYMENT-SIGNATURE']=base64.b64encode(json.dumps(payment).encode()).decode(); r=self.http.post(path,json=body,headers=h)
  return r.raise_for_status().json()
 def read(self,object_id): return self.http.get('/v1/objects/'+object_id).raise_for_status().json()
 def latest(self,kind,namespace,key): return self.http.get(f'/v1/latest/{kind}/{namespace}/{key}').raise_for_status().json()
 def revoke(self,object_id): return self.http.delete('/v1/objects/'+object_id).raise_for_status().json()
 def redeem(self,object_id,capability): return self.http.post('/v1/redeem/'+object_id,content=b'',headers={'Authorization':'Bearer '+capability}).raise_for_status().json()
 def workflow(self,object_id): return self.http.get('/v1/workflows/'+object_id).raise_for_status().json()
 def workflow_action(self,object_id,action,body,*,idempotency_key):
  if action not in ('append','close','accept','complete','approve','reject','sign','check_in'): raise ValueError('Invalid action')
  return self.http.post('/v1/workflows/'+object_id+'/actions/'+action,json=body,headers={'Idempotency-Key':idempotency_key}).raise_for_status().json()
 def resolve_identity(self,object_id): return self.http.get('/v1/identities/'+object_id).raise_for_status().json()
 def workflow_tools(self): return self.http.get('/v1/workflow-tools').raise_for_status().json()['tools']
 def close(self): self.http.close()
