"""Non-mutating release/production preflight. Never signs or broadcasts payments."""
import argparse,json,os,sqlite3,shutil,stat
from pathlib import Path
from payments import Payments
from access import OAuth
from extras import config
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def check(root,online=False):
 root=Path(root); checks=[]
 def add(name,ok,detail):checks.append({'check':name,'ok':bool(ok),'detail':detail})
 try:
  pay=Payments();add('payment_configuration',pay.enabled and bool(pay.treasuries),'Enabled and treasury configured; no settlement attempted')
  if online:
   ready=pay.readiness();add('facilitator_networks',bool(ready.get('available_networks')),','.join(ready.get('available_networks',[])) or ready['mode'])
 except Exception:add('payment_configuration',False,'Invalid payment configuration')
 try:
  o=OAuth(os.getenv('AGENT_PUBLIC_URL','https://api.innernetcorp.com').rstrip('/'));add('hosted_oauth',bool(o.client),'External issuer and JWKS configuration; not a hosted client test')
 except Exception:add('hosted_oauth',False,'Invalid OAuth configuration')
 try: sellers,hooks=config();add('seller_configuration',bool(sellers),'Operator-approved destinations');add('webhook_configuration',bool(hooks),'Operator-approved destinations')
 except Exception:add('destination_configuration',False,'Invalid destination configuration')
 try:
  key=root/'receipt.key';Ed25519PrivateKey.from_private_bytes(key.read_bytes());add('receipt_key',stat.S_IMODE(key.stat().st_mode)&0o077==0,'Signing key exists and is private')
 except Exception:add('receipt_key',False,'Signing key missing or invalid')
 try:
  with sqlite3.connect((root/'agents.db').resolve().as_uri()+'?mode=ro',uri=True) as db:
   add('database_integrity',db.execute('PRAGMA quick_check').fetchone()[0]=='ok','Read-only SQLite quick check')
   mismatch=db.execute('''WITH totals AS (SELECT owner,sum(delta) AS total FROM credit_entries GROUP BY owner), owners AS (SELECT owner FROM totals UNION SELECT owner FROM credit_accounts) SELECT count(*) FROM owners LEFT JOIN totals USING(owner) LEFT JOIN credit_accounts USING(owner) WHERE coalesce(total,0)!=coalesce(balance,0)''').fetchone()[0]
   add('credit_ledger_consistency',mismatch==0,f'{mismatch} inconsistent accounts')
   pending=db.execute("SELECT count(*) FROM settlement_journal WHERE state IN ('reserved','uncertain','confirmed')").fetchone()[0];add('pending_settlements',pending==0,f'{pending} unsettled or unapplied journal entries')
 except Exception:add('database_checks',False,'Database missing or schema/check unavailable')
 add('test_bypass_disabled',not os.getenv('AGENT_TEST_TOKEN'),'No test token configured');add('ops_token',len(os.getenv('AGENT_OPS_TOKEN',''))>=43,'Private operator metrics configured')
 add('disk_space',root.exists() and shutil.disk_usage(root).free>=1024**3,'At least 1 GiB free on data filesystem')
 return {'checks':checks,'all_checks_pass':all(x['ok'] for x in checks),'live_settlement_verified':False,'note':'Preflight is not a certification. Optional service integrations are included as checklist items.'}
if __name__=='__main__':
 from runtime_config import configure
 configure()
 p=argparse.ArgumentParser();p.add_argument('--data',default=os.getenv('AGENT_DATA','/data'));p.add_argument('--online',action='store_true');a=p.parse_args();r=check(a.data,a.online);print(json.dumps(r,indent=2));raise SystemExit(0 if r['all_checks_pass'] else 1)
