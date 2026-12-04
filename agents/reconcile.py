"""Read-only independent chain evidence. Never allocates credits or broadcasts transactions."""
import argparse,json,os,re,sqlite3,time
from pathlib import Path
from urllib.parse import urlsplit
import httpx
from payments import ASSETS
TRANSFER='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
SOL='solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
class RPC:
 def __init__(self,url):
  u=urlsplit(url)
  if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment: raise ValueError('Operator HTTPS RPC required')
  self.url=url
 def __call__(self,method,params):
  r=httpx.post(self.url,json={'jsonrpc':'2.0','id':1,'method':method,'params':params},timeout=15,follow_redirects=False); r.raise_for_status(); b=r.json()
  if b.get('id')!=1 or 'error' in b: raise ValueError('RPC error')
  return b['result']
def evidence(req,tx,rpc):
 net=req['network']; amount=int(req['amount']); asset=req['asset']; dest=req['payTo']
 if net not in ASSETS or amount<=0 or (asset.lower()!=ASSETS[net][0].lower() if net.startswith('eip155:') else asset!=ASSETS[net][0]): raise ValueError('Unsupported asset')
 result={'network':net,'transaction':tx,'expected_microusdc':amount,'status':'not_found','request_binding_verified':False}
 if net.startswith('eip155:'):
  if not re.fullmatch(r'0x[0-9a-fA-F]{64}',tx): raise ValueError('Invalid transaction hash')
  if int(rpc('eth_chainId',[]),16)!=int(net.split(':')[1]): raise ValueError('Wrong RPC chain')
  r=rpc('eth_getTransactionReceipt',[tx])
  if not r:return result
  if r['transactionHash'].lower()!=tx.lower(): raise ValueError('Wrong receipt')
  if r['status']!='0x1':return {**result,'status':'failed'}
  final=rpc('eth_getBlockByNumber',['finalized',False]); block=rpc('eth_getBlockByNumber',[r['blockNumber'],False])
  if not final or not block or block['hash']!=r['blockHash'] or int(final['number'],16)<int(r['blockNumber'],16): return {**result,'status':'not_finalized'}
  target='0x'+'0'*24+dest[2:].lower(); matches=[]
  for log in r['logs']:
   topics=log.get('topics',[])
   if log.get('address','').lower()==asset.lower() and len(topics)==3 and topics[0].lower()==TRANSFER and topics[2].lower()==target and not log.get('removed',False): matches.append(int(log['data'],16))
  received=sum(matches)
 elif net==SOL:
  if not re.fullmatch(r'[1-9A-HJ-NP-Za-km-z]{64,88}',tx): raise ValueError('Invalid signature')
  if rpc('getGenesisHash',[])!='5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2dJ3d': raise ValueError('Wrong Solana cluster')
  r=rpc('getTransaction',[tx,{'commitment':'finalized','encoding':'jsonParsed','maxSupportedTransactionVersion':0}])
  if not r:return result
  if r['transaction']['signatures'][0]!=tx: raise ValueError('Wrong signature')
  meta=r['meta']
  if not meta or meta['err'] is not None:return {**result,'status':'failed'}
  def total(rows):
   if not isinstance(rows,list):raise ValueError('Missing token balance evidence')
   return sum(int(x['uiTokenAmount']['amount']) for x in rows if x.get('owner')==dest and x.get('mint')==asset and x['uiTokenAmount']['decimals']==6)
  received=total(meta['postTokenBalances'])-total(meta['preTokenBalances'])
 else: raise ValueError('Unsupported network')
 return {**result,'status':'amount_matches' if received==amount else 'amount_mismatch','received_microusdc':received,'finalized':True}
def scan(path,urls,rpc_factory=RPC,limit=100):
 with sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True) as db:
  db.row_factory=sqlite3.Row
  rows=db.execute("SELECT id,kind,requirements,state,settlement FROM settlement_journal WHERE state IN ('reserved','uncertain','confirmed') ORDER BY updated LIMIT ?",(limit,)).fetchall()
  out=[]
  for row in rows:
   req=json.loads(row['requirements']); s=json.loads(row['settlement'] or '{}'); tx=s.get('transaction'); net=req['network']; base={'id':row['id'],'kind':row['kind'],'journal_state':row['state']}
   if not tx: out.append({**base,'status':'no_transaction_reference'});continue
   if net not in urls:out.append({**base,'status':'rpc_not_configured','network':net});continue
   try:
    e=evidence(req,tx,rpc_factory(urls[net])); used=db.execute('SELECT 1 FROM transactions WHERE network=? AND tx=?',(net,tx)).fetchone();out.append({**base,**e,'already_applied':bool(used)})
   except Exception:out.append({**base,'status':'evidence_unavailable','network':net})
 return {'generated_at':int(time.time()),'read_only':True,'warning':'Matching funds do not establish binding to an authorization. Never auto-credit or rebroadcast unresolved payments.','items':out}
if __name__=='__main__':
 from runtime_config import configure
 configure()
 p=argparse.ArgumentParser();p.add_argument('--db',default=str(Path(os.getenv('AGENT_DATA','/data'))/'agents.db'));p.add_argument('--limit',type=int,default=100);a=p.parse_args();print(json.dumps(scan(a.db,json.loads(os.getenv('AGENT_RPC_URLS_JSON') or '{}'),limit=max(1,min(1000,a.limit))),indent=2))
