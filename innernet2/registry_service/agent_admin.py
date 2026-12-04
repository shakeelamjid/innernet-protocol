"""Authenticated bridge from the existing registry admin session to the loopback agent operator API."""
import os
from pathlib import Path
import httpx
from fastapi import HTTPException
from fastapi.responses import JSONResponse

async def call_agent(method,action,body=None,*,transport=None):
    if (method,action) not in {('GET',''),('GET','/live'),('POST',''),('POST','/probe')}:
        raise HTTPException(404,'Unknown operator action')
    if os.getenv('AGENT_EMBEDDED_ENABLED','true').lower() not in ('1','true','yes'):
        raise HTTPException(503,'Embedded agent service disabled')
    token=os.getenv('AGENT_OPS_TOKEN','')
    if not token:
        try:
            path=Path(os.getenv('AGENT_DATA','/var/lib/innernet-registry/agents'))/'ops.token'
            if path.is_symlink() or path.stat().st_mode & 0o077:raise ValueError()
            token=path.read_text().strip()
        except (OSError,ValueError):raise HTTPException(503,'Agent operator configuration unavailable')
    if len(token)<43:raise HTTPException(503,'Agent operator configuration unavailable')
    try:
        async with httpx.AsyncClient(transport=transport,trust_env=False,follow_redirects=False,timeout=httpx.Timeout(180,connect=3)) as client:
            result=await client.request(method,'http://127.0.0.1:8081/ops/control'+action,json=body,headers={'Authorization':'Bearer '+token})
        data=result.json()
    except (httpx.HTTPError,ValueError):raise HTTPException(503,'Agent operator API unavailable; reload status before retrying')
    if not isinstance(data,dict) or 300<=result.status_code<400:raise HTTPException(503,'Invalid agent operator response')
    return JSONResponse(data,status_code=result.status_code,headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})
