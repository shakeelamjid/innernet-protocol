"""Optional external OAuth resource server. No token forwarding or implicit account linking."""
import hashlib,json,os
from urllib.parse import urlsplit
import jwt
from fastapi import HTTPException

def principal(issuer,subject):
 return hashlib.sha256(json.dumps(['oauth',issuer,subject],separators=(',',':'),ensure_ascii=True).encode()).hexdigest()

class OAuth:
 def __init__(self,origin):
  self.issuer=os.getenv('AGENT_OAUTH_ISSUER',''); self.jwks=os.getenv('AGENT_OAUTH_JWKS_URL',''); self.audience=os.getenv('AGENT_OAUTH_AUDIENCE',origin+'/mcp'); self.origin=origin
  if bool(self.issuer)!=bool(self.jwks): raise ValueError('Configure both OAuth issuer and JWKS URL')
  for url in (self.issuer,self.jwks):
   if url:
    u=urlsplit(url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment or u.query: raise ValueError('OAuth URLs must be HTTPS without credentials or query')
  if self.issuer and self.audience!=origin+'/mcp': raise ValueError('OAuth audience must be the MCP resource URL')
  self.client=jwt.PyJWKClient(self.jwks,cache_jwk_set=True,lifespan=300,timeout=5) if self.issuer else None
 def challenge(self,status,has_token):
  value='Bearer resource_metadata="'+self.origin+'/.well-known/oauth-protected-resource/mcp"'
  if status==401 and has_token:value+=', error="invalid_token"'
  if status==403:value+=', error="insufficient_scope"'
  return value+', scope="agents:read"'
 def metadata(self):
  return {'resource':self.audience,'authorization_servers':[self.issuer],'scopes_supported':['agents:read','agents:write'],'bearer_methods_supported':['header']}
 def verify(self,raw):
  if not self.client or len(raw)>8192: raise HTTPException(401,'Invalid access token')
  try:
   header=jwt.get_unverified_header(raw)
   if header.get('alg')!='RS256' or not isinstance(header.get('kid'),str) or not header['kid']: raise ValueError('Unsupported JWT')
   key=self.client.get_signing_key_from_jwt(raw).key
   claims=jwt.decode(raw,key,algorithms=['RS256'],issuer=self.issuer,audience=self.audience,options={'require':['exp','iat','iss','aud','sub']},leeway=10)
   if not isinstance(claims['sub'],str) or not claims['sub'] or len(claims['sub'])>512: raise ValueError('Invalid subject')
   scopes=claims.get('scope','')
   if not isinstance(scopes,str): raise ValueError('Invalid scope')
   scopes=set(scopes.split())
   if 'agents:read' not in scopes: raise HTTPException(403,'agents:read scope required')
   return principal(self.issuer,claims['sub']),scopes
  except HTTPException: raise
  except Exception: raise HTTPException(401,'Invalid or expired access token')
