"""Local encryption + bounded x402 negotiation. Wallet signer is supplied by the caller."""
import base64, hashlib, json, secrets, uuid
import httpx
from urllib.parse import quote, urlsplit
USDC_ASSETS={'eip155:8453': '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', 'eip155:137': '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359', 'eip155:42161': '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', 'eip155:10': '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85', 'eip155:43114': '0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E', 'eip155:1': '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48'}
def allowed_option(a,maximum,networks,addresses):
 try:
  net=a['network']; asset=USDC_ASSETS[net]; actual=a['asset']; amount=a['amount']
  return (a['scheme']=='exact' and isinstance(amount,str) and amount.isascii() and amount.isdigit() and 0<int(amount)<=maximum and net in networks and addresses.get(net)==a['payTo'] and (actual.lower()==asset.lower() if net.startswith('eip155:') else actual==asset) and a.get('extra',{}).get('paymentFlow','authorization')=='authorization')
 except (KeyError,TypeError,ValueError,AttributeError): return False

def x402_signer(client):
 """Adapt an explicitly configured official synchronous x402 client."""
 from x402.schemas import PaymentRequired
 def sign(q):
  return client.create_payment_payload(PaymentRequired.model_validate(q)).model_dump(mode='json',by_alias=True,exclude_none=True)
 return sign

def local_wallet_signer(*,evm_private_key=None,solana_private_key=None):
 """Optional official x402 package; keys remain local. Never pass them to tools."""
 from x402 import x402ClientSync
 client=x402ClientSync()
 if evm_private_key:
  from eth_account import Account
  from x402.mechanisms.evm.exact import ExactEvmScheme
  client.register('eip155:*',ExactEvmScheme(signer=Account.from_key(evm_private_key)))
 if solana_private_key:
  from x402.mechanisms.svm import KeypairSigner
  from x402.mechanisms.svm.exact import ExactSvmScheme
  client.register('solana:*',ExactSvmScheme(signer=KeypairSigner.from_base58(solana_private_key)))
 if not evm_private_key and not solana_private_key: raise ValueError('At least one local wallet required')
 return x402_signer(client)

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
 def __init__(self,token,base_url='https://innernetcorp.com/registry/agent-api',signer=None,max_microusdc=10000,networks=None,treasuries=None,billing="x402"):
  self.base_url=base_url.rstrip('/')
  parsed=urlsplit(self.base_url)
  if parsed.username or parsed.password or parsed.path not in ('','/registry/agent-api') or parsed.query or parsed.fragment or not parsed.hostname or (parsed.scheme!='https' and not (parsed.scheme=='http' and parsed.hostname in ('127.0.0.1','localhost','::1'))): raise ValueError('HTTPS API origin required (HTTP loopback allowed for local tests)')
  if billing not in ('x402','credit'): raise ValueError('Invalid billing mode')
  self.billing=billing
  self.http=httpx.Client(base_url=self.base_url,headers={'Authorization':'Bearer '+token},timeout=60,follow_redirects=False); self.signer=signer; self.max=max_microusdc; self.networks=set(networks or []); self.treasuries=treasuries or {}
 def request_status(self,idempotency_key): return self.http.get('/v1/requests/'+quote(idempotency_key,safe='')).raise_for_status().json()
 def purchase_status(self,object_id): return self.http.get('/v1/delivery/'+quote(object_id,safe='')+'/purchase-status').raise_for_status().json()
 def credit_history(self,limit=50,before=0):
  return self.http.get('/v1/credits/history',params={'limit':limit,'before':before}).raise_for_status().json()
 def credit_balance(self): return self.http.get('/v1/credits').raise_for_status().json()
 def funding_options(self): return self.http.get('/v1/credits/funding-options').raise_for_status().json()
 def topup_status(self,idempotency_key): return self.http.get('/v1/credits/topups/'+quote(idempotency_key,safe='')).raise_for_status().json()
 def fund_credits(self,amount_microusdc,*,idempotency_key):
  if type(amount_microusdc) is not int or not 1000000<=amount_microusdc<=100000000 or amount_microusdc>self.max or not idempotency_key: raise ValueError('Explicit funding amount, idempotency key and sufficient spending limit required')
  path='/v1/credits/topups'; body={'amount_microusdc':amount_microusdc}; h={'Idempotency-Key':idempotency_key}; r=self.http.post(path,json=body,headers=h)
  if r.status_code==402 and 'payment-required' in r.headers:
   q=json.loads(base64.b64decode(r.headers['payment-required'])); options=[a for a in q['accepts'] if allowed_option(a,self.max,self.networks,self.treasuries) and int(a['amount'])==amount_microusdc]
   if q.get('x402Version')!=2 or q.get('resource',{}).get('url')!=self.base_url+path: raise ValueError('Untrusted funding quote resource')
   if not self.signer or not options: raise PaymentRequired(q)
   payment=self.signer(dict(q,accepts=options))
   if payment.get('accepted') not in options or payment.get('resource')!=q['resource']: raise ValueError('Unauthorized funding payment')
   h['PAYMENT-SIGNATURE']=base64.b64encode(json.dumps(payment).encode()).decode(); r=self.http.post(path,json=body,headers=h)
  return r.raise_for_status().json()
 def agent_card(self): return self.http.get('/.well-known/agent-card.json').raise_for_status().json()
 def a2a_call(self,op,body,*,idempotency_key):
  message={'jsonrpc':'2.0','id':str(uuid.uuid4()),'method':'message/send','params':{'message':{'kind':'message','role':'user','messageId':str(uuid.uuid4()),'parts':[{'kind':'data','data':{'operation':op,'arguments':body,'idempotency_key':idempotency_key}}]}}}
  result=self.http.post('/a2a',json=message).raise_for_status().json()
  if 'error' in result: raise RuntimeError(result['error']['message'])
  return result['result']['parts'][0]['data']
 def account_profile(self): return self.http.get('/v1/accounts/me').raise_for_status().json()
 def create_agent(self,label): return self.http.post('/v1/accounts/agents',json={'label':label}).raise_for_status().json()
 def issue_agent_key(self,agent_id,scope,budget_microusdc=0): return self.http.post('/v1/accounts/agents/'+quote(agent_id,safe='')+'/keys',json={'scope':scope,'budget_microusdc':budget_microusdc}).raise_for_status().json()
 def revoke_agent_key(self,agent_id,key_id): return self.http.delete('/v1/accounts/agents/'+quote(agent_id,safe='')+'/keys/'+quote(key_id,safe='')).raise_for_status().json()
 def a2a_v1_card(self): return self.http.get('/a2a/v1/agent-card.json').raise_for_status().json()
 def a2a_v1_call(self,op,body,*,idempotency_key):
  message={'jsonrpc':'2.0','id':str(uuid.uuid4()),'method':'SendMessage','params':{'message':{'role':'ROLE_USER','messageId':str(uuid.uuid4()),'parts':[{'data':{'operation':op,'arguments':body,'idempotency_key':idempotency_key},'mediaType':'application/json'}]}}}
  result=self.http.post('/a2a/v1',json=message,headers={'A2A-Version':'1.0'}).raise_for_status().json()
  if 'error' in result: raise RuntimeError(result['error']['message'])
  return result['result']['message']['parts'][0]['data']
 def readiness(self): return self.http.get('/v1/payment-readiness').raise_for_status().json()
 def services(self): return self.http.get('/v1/services').raise_for_status().json()
 def call(self,op,body,*,idempotency_key):
  if not op.isidentifier(): raise ValueError('Invalid operation')
  h={'Idempotency-Key':idempotency_key,'X-INNERNET-BILLING':self.billing}; path='/v1/'+op; r=self.http.post(path,json=body,headers=h)
  if r.status_code==402 and 'payment-required' in r.headers:
   q=json.loads(base64.b64decode(r.headers['payment-required'])); options=[a for a in q['accepts'] if allowed_option(a,self.max,self.networks,self.treasuries)]
   if q.get('x402Version')!=2 or q.get('resource',{}).get('url')!=self.base_url+path: raise ValueError('Untrusted quote resource')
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
 def custody_share(self,object_id): return self.http.get('/v1/custody/'+object_id+'/share').raise_for_status().json()
 def webhook_events(self,object_id): return self.http.get('/v1/webhooks/'+object_id+'/events').raise_for_status().json()
 def publish_event(self,object_id,event,digest,*,idempotency_key): return self.http.post('/v1/webhooks/'+object_id+'/events',json={'event':event,'sha256':digest},headers={'Idempotency-Key':idempotency_key}).raise_for_status().json()
 def purchase_delivery(self,object_id,*,idempotency_key,seller_addresses):
  # Separate explicit seller allowlist; never substitute company treasury policy.
  path='/v1/delivery/'+object_id+'/purchase'; h={'Idempotency-Key':idempotency_key}; r=self.http.post(path,json={},headers=h)
  if r.status_code==402 and 'payment-required' in r.headers:
   q=json.loads(base64.b64decode(r.headers['payment-required'])); options=[a for a in q['accepts'] if allowed_option(a,self.max,self.networks,seller_addresses)]
   if q.get('x402Version')!=2 or q.get('resource',{}).get('url')!=self.base_url+path: raise ValueError('Untrusted quote resource')
   if not self.signer or not options: raise PaymentRequired(q)
   payment=self.signer(dict(q,accepts=options))
   if payment.get('accepted') not in options or payment.get('resource')!=q['resource']: raise ValueError('Unauthorized seller payment')
   h['PAYMENT-SIGNATURE']=base64.b64encode(json.dumps(payment).encode()).decode(); r=self.http.post(path,json={},headers=h)
  return r.raise_for_status().json()
 def store_encrypted_object(self,body,*,idempotency_key): return self.call('store_encrypted_object',body,idempotency_key=idempotency_key)
 def store_agent_memory(self,body,*,idempotency_key): return self.call('store_agent_memory',body,idempotency_key=idempotency_key)
 def save_agent_state(self,body,*,idempotency_key): return self.call('save_agent_state',body,idempotency_key=idempotency_key)
 def save_agent_checkpoint(self,body,*,idempotency_key): return self.call('save_agent_checkpoint',body,idempotency_key=idempotency_key)
 def create_agent_workspace(self,body,*,idempotency_key): return self.call('create_agent_workspace',body,idempotency_key=idempotency_key)
 def send_encrypted_file(self,body,*,idempotency_key): return self.call('send_encrypted_file',body,idempotency_key=idempotency_key)
 def send_encrypted_message(self,body,*,idempotency_key): return self.call('send_encrypted_message',body,idempotency_key=idempotency_key)
 def create_agent_mailbox(self,body,*,idempotency_key): return self.call('create_agent_mailbox',body,idempotency_key=idempotency_key)
 def delegate_agent_task(self,body,*,idempotency_key): return self.call('delegate_agent_task',body,idempotency_key=idempotency_key)
 def transfer_agent_context(self,body,*,idempotency_key): return self.call('transfer_agent_context',body,idempotency_key=idempotency_key)
 def send_one_time_secret(self,body,*,idempotency_key): return self.call('send_one_time_secret',body,idempotency_key=idempotency_key)
 def store_encrypted_secret(self,body,*,idempotency_key): return self.call('store_encrypted_secret',body,idempotency_key=idempotency_key)
 def grant_temporary_access(self,body,*,idempotency_key): return self.call('grant_temporary_access',body,idempotency_key=idempotency_key)
 def create_multi_party_custody(self,body,*,idempotency_key): return self.call('create_multi_party_custody',body,idempotency_key=idempotency_key)
 def register_agent_identity(self,body,*,idempotency_key): return self.call('register_agent_identity',body,idempotency_key=idempotency_key)
 def request_human_approval(self,body,*,idempotency_key): return self.call('request_human_approval',body,idempotency_key=idempotency_key)
 def request_multi_party_approval(self,body,*,idempotency_key): return self.call('request_multi_party_approval',body,idempotency_key=idempotency_key)
 def create_data_collection(self,body,*,idempotency_key): return self.call('create_data_collection',body,idempotency_key=idempotency_key)
 def request_document_upload(self,body,*,idempotency_key): return self.call('request_document_upload',body,idempotency_key=idempotency_key)
 def request_document_signature(self,body,*,idempotency_key): return self.call('request_document_signature',body,idempotency_key=idempotency_key)
 def create_timestamp_proof(self,body,*,idempotency_key): return self.call('create_timestamp_proof',body,idempotency_key=idempotency_key)
 def create_integrity_record(self,body,*,idempotency_key): return self.call('create_integrity_record',body,idempotency_key=idempotency_key)
 def create_signed_receipt(self,body,*,idempotency_key): return self.call('create_signed_receipt',body,idempotency_key=idempotency_key)
 def record_agent_action(self,body,*,idempotency_key): return self.call('record_agent_action',body,idempotency_key=idempotency_key)
 def create_conditional_escrow(self,body,*,idempotency_key): return self.call('create_conditional_escrow',body,idempotency_key=idempotency_key)
 def schedule_data_release(self,body,*,idempotency_key): return self.call('schedule_data_release',body,idempotency_key=idempotency_key)
 def create_check_in_deadline(self,body,*,idempotency_key): return self.call('create_check_in_deadline',body,idempotency_key=idempotency_key)
 def create_paid_delivery(self,body,*,idempotency_key): return self.call('create_paid_delivery',body,idempotency_key=idempotency_key)
 def create_sealed_bidding(self,body,*,idempotency_key): return self.call('create_sealed_bidding',body,idempotency_key=idempotency_key)
 def register_persistent_webhook(self,body,*,idempotency_key): return self.call('register_persistent_webhook',body,idempotency_key=idempotency_key)
 def close(self): self.http.close()

# Optional vetted threshold primitive, installed with innernet-agent-sdk[custody].
# Two independent 128-bit Shamir secrets encode a 256-bit AES key.
def split_key(key,threshold,count):
 from Crypto.Protocol.SecretSharing import Shamir
 raw=base64.b64decode(key,validate=True)
 if len(raw)!=32 or not 2<=threshold<=count<=16: raise ValueError('Invalid AES key or threshold')
 a=Shamir.split(threshold,count,raw[:16]); b=Shamir.split(threshold,count,raw[16:])
 return [base64.b64encode(bytes([i])+x+y).decode() for (i,x),(j,y) in zip(a,b)]
def recover_key(shares,threshold):
 from Crypto.Protocol.SecretSharing import Shamir
 rows=[base64.b64decode(s,validate=True) for s in shares]
 if not 2<=threshold<=len(rows)<=16 or any(len(r)!=33 or not 1<=r[0]<=16 for r in rows) or len({r[0] for r in rows})!=len(rows): raise ValueError('Insufficient or invalid shares')
 return base64.b64encode(Shamir.combine([(r[0],r[1:17]) for r in rows])+Shamir.combine([(r[0],r[17:]) for r in rows])).decode()
