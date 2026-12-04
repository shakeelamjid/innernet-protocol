"""Run inside agents container as operator. Never accepts or settles blockchain deposits."""
import argparse,hashlib,os,sqlite3
from pathlib import Path
from access import principal
from credits import configure,grant,balance

def main():
 p=argparse.ArgumentParser(); p.add_argument('--db',default=str(Path(os.getenv('AGENT_DATA','/data'))/'agents.db')); p.add_argument('--owner-hash'); p.add_argument('--subject'); p.add_argument('--amount',type=int,default=0); p.add_argument('--reference'); a=p.parse_args()
 if bool(a.owner_hash)==bool(a.subject): p.error('Choose owner hash OR OAuth subject')
 issuer=os.getenv('AGENT_OAUTH_ISSUER','')
 if a.subject and not issuer: p.error('OAuth issuer not configured')
 owner=a.owner_hash or principal(issuer,a.subject)
 if len(owner)!=64 or any(x not in '0123456789abcdef' for x in owner): p.error('Invalid owner hash')
 if not Path(a.db).is_file(): p.error('Existing agent database required')
 db=sqlite3.connect(a.db,timeout=20); configure(db)
 if a.amount:
  if not a.reference: p.error('Unique audited reference required')
  grant(db,owner,a.amount,a.reference)
 print('owner:',owner,'balance_microusdc:',balance(db,owner))
if __name__=='__main__': main()
