"""Run on a trusted LOCAL workstation with the wallet-enabled SDK installed.
Real payment, not a mock. Never put wallet keys in prompts, CLI args or logs.
"""
import argparse,getpass,hashlib,json,re
from innernet_agents import Innernet,local_wallet_signer

def main():
 p=argparse.ArgumentParser();p.add_argument('--network',required=True,choices=['base','solana']);p.add_argument('--treasury',required=True);p.add_argument('--idempotency-key',required=True);p.add_argument('--status-only',action='store_true');a=p.parse_args()
 net={'base':'eip155:8453','solana':'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'}[a.network]
 token=getpass.getpass('Pilot credential: ')
 kwargs=dict(token=token,networks=[net],treasuries={net:a.treasury},max_microusdc=5000)
 if a.status_only:
  c=Innernet(**kwargs)
  try: print(json.dumps(c.request_status(a.idempotency_key),indent=2))
  finally:c.close()
  return
 c=Innernet(**kwargs)
 try:
  service=next(s for s in c.services()['services'] if s['operation']=='create_timestamp_proof')
  if service['price_microusdc']!=5000 or service.get('availability')=='paused':raise SystemExit('Pilot requires timestamp service enabled at 5000 micro-USDC.')
 finally:c.close()
 print('Real payment: exactly 0.005 USDC on',net,'to',a.treasury)
 print('Use a disposable, low-balance funded wallet. Do not repeat with a new idempotency key after an uncertain result.')
 if input('Type PAY to authorize this one payment: ')!='PAY':return
 key=getpass.getpass('Local wallet private key (never sent to INNERNET): ')
 wallet_signer=local_wallet_signer(**({'evm_private_key':key} if a.network=='base' else {'solana_private_key':key}));del key
 def signer(q):
  if not q.get('accepts') or any(x.get('amount')!='5000' for x in q['accepts']):raise ValueError('Unexpected pilot price')
  return wallet_signer(q)
 c=Innernet(**kwargs,signer=signer)
 try:
  digest=hashlib.sha256(('innernet-pilot:'+a.idempotency_key+':'+net).encode()).hexdigest()
  result=c.call('create_timestamp_proof',{'sha256':digest},idempotency_key=a.idempotency_key)
  print(json.dumps(result,indent=2))
 except Exception as e:raise SystemExit('Payment request did not complete: '+type(e).__name__+'. Use --status-only and SAME idempotency key; do not blindly retry.')
 finally:c.close()
if __name__=='__main__':main()
