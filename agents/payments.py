"""Independent exact x402 v2 facilitator client. No legacy provider payout code."""
import base64, json, os, re, time, secrets
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ASSETS={
 'eip155:8453':('0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913','USD Coin','2'),
 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp':('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',None,None),
 'eip155:137':('0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359','USD Coin','2'),
 'eip155:42161':('0xaf88d065e77c8cC2239327C5EDb3A432268e5831','USD Coin','2'),
 'eip155:10':('0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85','USD Coin','2'),
 'eip155:43114':('0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E','USD Coin','2'),
 'eip155:1':('0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48','USD Coin','2'),
}
def b64(x): return base64.b64encode(json.dumps(x,separators=(',',':')).encode()).decode()
def unb64(x): return json.loads(base64.b64decode(x,validate=True))
def url64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
class Payments:
 def __init__(self):
  self.url=os.getenv('AGENT_FACILITATOR','https://api.cdp.coinbase.com/platform/v2/x402').rstrip('/')
  if not self.url.startswith('https://'): raise ValueError('HTTPS facilitator required')
  self.key=os.getenv('AGENT_CDP_KEY_ID',''); self.secret=os.getenv('AGENT_CDP_KEY_SECRET','')
  self.treasuries=json.loads(os.getenv('AGENT_TREASURIES_JSON') or '{}')
  for net,addr in self.treasuries.items():
   if net not in ASSETS or not isinstance(addr,str) or not re.fullmatch(r'0x[0-9a-fA-F]{40}' if net.startswith('eip155:') else r'[1-9A-HJ-NP-Za-km-z]{32,44}',addr) or addr.lower()=='0x'+'0'*40: raise ValueError('Invalid treasury/network: '+net)
  self.cache=None
 def call(self,method,op,body=None):
  url=self.url+'/'+op; headers={}
  if self.key:
   raw=base64.b64decode(self.secret,validate=True)
   if len(raw) not in (32,64): raise ValueError('Invalid CDP key')
   now=int(time.time()); head={'alg':'EdDSA','kid':self.key,'typ':'JWT','nonce':secrets.token_hex(16)}; claims={'sub':self.key,'iss':'cdp','aud':['cdp_service'],'nbf':now,'exp':now+120,'uri':method+' '+url.split('://',1)[1]}
   msg=url64(json.dumps(head).encode())+'.'+url64(json.dumps(claims).encode()); headers['Authorization']='Bearer '+msg+'.'+url64(Ed25519PrivateKey.from_private_bytes(raw[:32]).sign(msg.encode()))
  r=httpx.request(method,url,json=body,headers=headers,timeout=20); r.raise_for_status(); return r.json()
 def accepts(self,amount):
  if not self.treasuries: return []
  if not self.cache or time.monotonic()-self.cache[0]>60: self.cache=(time.monotonic(),self.call('GET','supported'))
  result=[]
  for k in self.cache[1].get('kinds',[]):
   net=k.get('network')
   if k.get('x402Version')!=2 or k.get('scheme')!='exact' or net not in self.treasuries: continue
   asset,name,version=ASSETS[net]; extra=dict(k.get('extra') or {})
   if name: extra.update(name=name,version=version)
   elif not extra.get('feePayer'): continue
   result.append(dict(scheme='exact',network=net,amount=str(amount),asset=asset,payTo=self.treasuries[net],maxTimeoutSeconds=60,extra=extra))
  return result
 def verify(self,p,r): return self.call('POST','verify',dict(x402Version=2,paymentPayload=p,paymentRequirements=r))
 def settle(self,p,r): return self.call('POST','settle',dict(x402Version=2,paymentPayload=p,paymentRequirements=r))
