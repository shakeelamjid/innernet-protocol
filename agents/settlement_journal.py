"""Durable facilitator confirmation journal. Never rebroadcast uncertain payments."""
import json,time

def configure(db):
 db.execute("""CREATE TABLE IF NOT EXISTS settlement_journal(id TEXT PRIMARY KEY, kind TEXT NOT NULL, requirements TEXT NOT NULL, payment_hash TEXT NOT NULL, state TEXT NOT NULL, settlement TEXT, updated INTEGER NOT NULL)"""); db.commit()
def reserve(db,obj,kind,req,payment_hash):
 db.execute('INSERT INTO settlement_journal VALUES(?,?,?,?,?,?,?)',(obj,kind,json.dumps(req),payment_hash,'reserved',None,int(time.time())))
def get(db,obj): return db.execute('SELECT * FROM settlement_journal WHERE id=?',(obj,)).fetchone()
def valid(result,req):
 return isinstance(result,dict) and result.get('success') is True and result.get('network')==req['network'] and isinstance(result.get('transaction'),str) and 0<len(result['transaction'])<=256

def confirm(db,obj,result):
 row=get(db,obj)
 if not row or row['state'] not in ('reserved','uncertain') or not valid(result,json.loads(row['requirements'])): raise ValueError('Invalid confirmation')
 db.execute("UPDATE settlement_journal SET state='confirmed',settlement=?,updated=? WHERE id=?",(json.dumps(result),int(time.time()),obj))
def uncertain(db,obj,result=None):
 # Keep a reported transaction for investigation, never treat a failed/pending response as confirmation.
 evidence=None
 if isinstance(result,dict):
  evidence={k:str(result[k])[:256] for k in ('network','transaction','errorReason') if isinstance(result.get(k),str)}
 db.execute("UPDATE settlement_journal SET state='uncertain',settlement=?,updated=? WHERE id=? AND state='reserved'",(json.dumps(evidence) if evidence else None,int(time.time()),obj))
def applied(db,obj): db.execute("UPDATE settlement_journal SET state='applied',updated=? WHERE id=? AND state='confirmed'",(int(time.time()),obj))
def status(db,obj,state,result):
 row=get(db,obj)
 return {'id':obj,'status':state,'payment_status':row['state'] if row else ('legacy_or_test' if state=='done' else 'untracked_pending'),'retry_same_request':bool(row and row['state']=='confirmed') or state=='done','result':json.loads(result) if state=='done' and result else None}
