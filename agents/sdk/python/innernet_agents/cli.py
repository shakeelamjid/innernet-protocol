"""Local CLI; reads encrypted JSON request from file/stdin and uses env credentials."""
import argparse,json,os,sys
from . import Innernet,local_wallet_signer

def main():
 p=argparse.ArgumentParser(prog='innernet-agents'); p.add_argument('command',choices=['services','readiness','credits','call','status','agent-card','a2a','a2a-v1','account','fund','fund-status','history']); p.add_argument('--amount-microusdc',type=int); p.add_argument('--operation'); p.add_argument('--input',default='-'); p.add_argument('--idempotency-key'); a=p.parse_args()
 try:
  signer=None
  if os.getenv('INNERNET_EVM_PRIVATE_KEY') or os.getenv('INNERNET_SOLANA_PRIVATE_KEY'): signer=local_wallet_signer(evm_private_key=os.getenv('INNERNET_EVM_PRIVATE_KEY'),solana_private_key=os.getenv('INNERNET_SOLANA_PRIVATE_KEY'))
  c=Innernet(os.environ['INNERNET_TOKEN'],base_url=os.getenv('INNERNET_API','https://innernetcorp.com/registry/agent-api'),billing=os.getenv('INNERNET_BILLING','x402'),signer=signer,max_microusdc=int(os.getenv('INNERNET_MAX_MICROUSDC','10000')),networks=json.loads(os.getenv('INNERNET_NETWORKS','[]')),treasuries=json.loads(os.getenv('INNERNET_TREASURIES','{}')))
  try:
   if a.command in ('call','a2a','a2a-v1'):
    if not a.operation or not a.idempotency_key: p.error('Operation and stable idempotency key required')
    if a.input=='-': data=json.load(sys.stdin)
    else:
     with open(a.input) as f: data=json.load(f)
    out=({'call':c.call,'a2a':c.a2a_call,'a2a-v1':c.a2a_v1_call}[a.command])(a.operation,data,idempotency_key=a.idempotency_key)
   elif a.command=='fund':
    if not a.idempotency_key or not a.amount_microusdc: p.error('Explicit funding amount and stable idempotency key required')
    out=c.fund_credits(a.amount_microusdc,idempotency_key=a.idempotency_key)
   elif a.command=='fund-status':
    if not a.idempotency_key: p.error('Stable idempotency key required')
    out=c.topup_status(a.idempotency_key)
   elif a.command=='status':
    if not a.idempotency_key: p.error('Idempotency key required')
    out=c.request_status(a.idempotency_key)
   else: out={'services':c.services,'readiness':c.readiness,'credits':c.credit_balance,'agent-card':c.agent_card,'account':c.account_profile,'history':c.credit_history}[a.command]()
   print(json.dumps(out,indent=2))
  finally: c.close()
 except Exception as e:
  print('INNERNET request failed: '+type(e).__name__+'. Check configuration; reuse the same idempotency key.',file=sys.stderr); return 1
 return 0
if __name__=='__main__': raise SystemExit(main())
