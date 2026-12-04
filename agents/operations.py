"""Private aggregate metrics and authenticated owner credit history."""
import os,secrets,time,sqlite3
from fastapi import Request,HTTPException
from fastapi.responses import PlainTextResponse
from ops_report import report

def install(app,db,lock,root,owner):
 secret=os.getenv('AGENT_OPS_TOKEN','')
 if secret and len(secret)<43:raise ValueError('AGENT_OPS_TOKEN must be at least 43 characters')
 def authorize(r):
  if not secret:raise HTTPException(404,'Not found')
  if not secrets.compare_digest(r.headers.get('authorization','').encode(),('Bearer '+secret).encode()):raise HTTPException(401,'Operator authentication required')
 @app.get('/ops/summary',include_in_schema=False)
 def summary(r:Request):
  authorize(r);return report(root/'agents.db')
 @app.get('/ops/metrics',include_in_schema=False)
 def metrics(r:Request):
  authorize(r);s=report(root/'agents.db'); lines=[]
  for k,v in s.items():
   if isinstance(v,int):lines.append(f'innernet_{k} {v}')
   if isinstance(v,list):
    for x in v:
     if x['state'] in ('pending','done','active','revoked','expired','reserved','uncertain','confirmed','applied'):lines.append(f'innernet_{k}{{state="{x["state"]}"}} {x["count"]}')
  return PlainTextResponse('\n'.join(lines)+'\n',media_type='text/plain; version=0.0.4')
 @app.get('/v1/credits/history')
 @app.get('/mcp/credits/history')
 def history(r:Request,limit:int=50,before:int=0):
  who=owner(r)
  if not 1<=limit<=100 or before<0:raise HTTPException(422,'Invalid pagination')
  with lock:
   rows=db.execute('SELECT rowid AS cursor,delta,kind,created FROM credit_entries WHERE owner=? AND (?=0 OR rowid<?) ORDER BY rowid DESC LIMIT ?',(who,before,before,limit)).fetchall()
  return {'entries':[dict(x) for x in rows],'next_cursor':rows[-1]['cursor'] if len(rows)==limit else None}
