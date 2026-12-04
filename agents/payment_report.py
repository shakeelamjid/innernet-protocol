"""Read-only operator reconciliation report. No settlement, no mutation."""
import argparse,json,sqlite3
from pathlib import Path

def report(path):
 db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True);db.row_factory=sqlite3.Row
 try:
  result=[]
  for row in db.execute("SELECT id,kind,requirements,state,settlement,updated FROM settlement_journal WHERE state!='applied' ORDER BY updated"):
   req=json.loads(row['requirements']); result.append({'id':row['id'],'kind':row['kind'],'state':row['state'],'network':req['network'],'amount':req['amount'],'asset':req['asset'],'pay_to':req['payTo'],'facilitator_result':json.loads(row['settlement']) if row['settlement'] else None,'updated':row['updated']})
  legacy=db.execute("SELECT count(*) FROM requests r WHERE r.status='pending' AND NOT EXISTS (SELECT 1 FROM settlement_journal j WHERE j.id=r.object_id)").fetchone()[0]
  legacy+=db.execute("SELECT count(*) FROM delivery_purchases p WHERE p.state='pending' AND NOT EXISTS (SELECT 1 FROM settlement_journal j WHERE j.id='purchase:'||p.object_id)").fetchone()[0]
  return {'unresolved':result,'legacy_pending_count':legacy,'warning':'No payment was submitted or retried. Verify unknown settlements independently; do not create replacement charges.'}
 finally: db.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--db',default='/data/agents.db');a=p.parse_args();print(json.dumps(report(a.db),indent=2))
