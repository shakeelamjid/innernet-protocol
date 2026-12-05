"""Route only the dedicated agent prefix via the existing registry ingress.
No new public listener, cookies, redirects, or caller-selected upstreams.
"""
import asyncio
from urllib.parse import urlsplit
import httpx
from starlette.responses import JSONResponse, Response

PREFIX = '/registry/agent-api'
STRIPPED = '/agent-api'
MAX_BODY = 1500000
MAX_INFLIGHT = 32
REQUEST_HEADERS = {b'authorization', b'content-type', b'accept', b'origin', b'idempotency-key',
                   b'payment-signature', b'x-innernet-billing', b'a2a-version', b'mcp-protocol-version',
                   b'mcp-session-id', b'last-event-id', b'user-agent', b'mcp-method', b'mcp-name'}
RESPONSE_HEADERS = {b'content-type', b'cache-control', b'content-security-policy', b'x-content-type-options',
                    b'referrer-policy', b'x-frame-options', b'www-authenticate', b'payment-required',
                    b'payment-response', b'allow', b'retry-after', b'mcp-session-id', b'mcp-protocol-version'}

class AgentRoute:
    def __init__(self, app, origin, *, upstream='http://127.0.0.1:8081', transport=None, enabled=True):
        self.app, self.enabled = app, enabled
        self.host = urlsplit(origin).netloc.lower()
        self.upstream, self.transport = upstream, transport
        self.inflight = 0

    async def __call__(self, scope, receive, send):
        path = scope.get('path','')
        prefix = next((p for p in (PREFIX, STRIPPED) if path == p or path.startswith(p + '/')), None)
        if scope['type'] != 'http' or not prefix or not self.enabled:
            return await self.app(scope, receive, send)
        headers = scope.get('headers', [])
        hosts = [v.decode('latin-1').lower() for k,v in headers if k == b'host']
        if hosts != [self.host]:
            return await JSONResponse({'detail':'Not found'},404)(scope,receive,send)
        if self.inflight >= MAX_INFLIGHT:
            return await JSONResponse({'detail':'Agent API busy'},503,headers={'Retry-After':'1'})(scope,receive,send)
        if scope['method'] not in ('GET','HEAD','POST','DELETE','OPTIONS'):
            return await JSONResponse({'detail':'Method not allowed'},405)(scope,receive,send)
        # Restrict to a fixed prefix, reject ambiguous path encodings/traversal.
        tail = path[len(prefix):] or '/'
        if any(x in tail for x in ('\\','%','\x00','//')) or any(s in ('.','..') for s in tail.split('/')):
            return await JSONResponse({'detail':'Invalid path'},400)(scope,receive,send)
        if tail == '/ops/control' or tail.startswith('/ops/control/'):
            return await JSONResponse({'detail':'Not found'},404)(scope,receive,send)
        self.inflight += 1
        try:
            body = bytearray()
            async def read_body():
                while True:
                    msg = await receive()
                    if msg['type'] == 'http.disconnect': raise ConnectionError()
                    body.extend(msg.get('body',b''))
                    if len(body) > MAX_BODY: raise OverflowError()
                    if not msg.get('more_body'): break
            try: await asyncio.wait_for(read_body(),15)
            except OverflowError: return await JSONResponse({'detail':'Body too large'},413)(scope,receive,send)
            except (TimeoutError,ConnectionError): return await JSONResponse({'detail':'Request timeout'},408)(scope,receive,send)
            forwarded = [(k,v) for k,v in headers if k in REQUEST_HEADERS or k.startswith(b'mcp-param-')]
            # No human session cookies, forwarding headers, or caller-controlled host.
            forwarded.append((b'host',self.host.encode('ascii')))
            forwarded.append((b'x-forwarded-proto',b'https'))
            target = httpx.URL(self.upstream).copy_with(path=tail,query=scope.get('query_string',b''))
            try:
                async with httpx.AsyncClient(transport=self.transport, timeout=httpx.Timeout(120,connect=3),follow_redirects=False,trust_env=False) as client:
                    result = await client.request(scope['method'],target,content=bytes(body),headers=forwarded)
            except httpx.HTTPError:
                return await JSONResponse({'detail':'Agent API temporarily unavailable; check request status before retrying paid operations'},503)(scope,receive,send)
            # Never expose internal redirects or allow agent responses to set Human cookies.
            if 300 <= result.status_code < 400:
                return await JSONResponse({'detail':'Use the canonical endpoint path'},400)(scope,receive,send)
            response = Response(result.content,status_code=result.status_code)
            response.raw_headers += [(k,v) for k,v in result.headers.raw if k.lower() in RESPONSE_HEADERS]
            return await response(scope,receive,send)
        finally:
            self.inflight -= 1
