"""Read-only local operational snapshot; no secrets or customer payloads."""
import argparse,json,os,sqlite3,time
from pathlib import Path

def report(path):
 db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)
 try:
  def groups(q): return [{'state':row[0],'count':row[1]} for row in db.execute(q)]
  return {'generated_at':int(time.time()),'requests':groups('SELECT status,count(*) FROM requests GROUP BY status'),'objects':groups('SELECT state,count(*) FROM objects GROUP BY state'),'settlement_journal':groups('SELECT state,count(*) FROM settlement_journal GROUP BY state'),'credit_topups':groups('SELECT state,count(*) FROM credit_topups GROUP BY state'),'credit_funding_microusdc':db.execute("SELECT coalesce(sum(delta),0) FROM credit_entries WHERE kind='topup'").fetchone()[0],'credit_grants_microusdc':db.execute("SELECT coalesce(sum(delta),0) FROM credit_entries WHERE kind='grant'").fetchone()[0],'credit_usage_microusdc':-db.execute("SELECT coalesce(sum(delta),0) FROM credit_entries WHERE kind='charge'").fetchone()[0],'credit_outstanding_microusdc':db.execute('SELECT coalesce(sum(balance),0) FROM credit_accounts').fetchone()[0]}
 finally: db.close()
def main():
 p=argparse.ArgumentParser(); p.add_argument('--db',default=str(Path(os.getenv('AGENT_DATA','/data'))/'agents.db')); a=p.parse_args(); print(json.dumps(report(a.db),indent=2))
if __name__=='__main__': main()
