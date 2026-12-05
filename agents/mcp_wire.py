"""Stateless, dual-era MCP wire helpers. No credentials, I/O, or payment handling."""
import base64
MODERN='2026-07-28'
LEGACY=('2025-03-26','2025-06-18','2025-11-25')
SUPPORTED=(*LEGACY,MODERN)
PFX='io.modelcontextprotocol/'
VERSION=PFX+'protocolVersion'
CAPABILITIES=PFX+'clientCapabilities'
CLIENT=PFX+'clientInfo'
SERVER=PFX+'serverInfo'
class WireError(Exception):
 def __init__(self,code,message,data=None):
  self.code=code;self.message=message;self.data=data
 def payload(self,ident):
  e={'code':self.code,'message':self.message}
  if self.data is not None:e['data']=self.data
  return {'jsonrpc':'2.0','id':ident,'error':e}
def valid_id(ident):return type(ident) in (int,str)
def single_header(headers,name):
 values=headers.getlist(name)
 if len(values)>1:raise WireError(-32020,'Duplicate MCP header')
 return values[0] if values else None
def decode_name(value):
 if value is None:return None
 if value.startswith('=?base64?') and value.endswith('?='):
  try:return base64.b64decode(value[9:-2],validate=True).decode('utf-8')
  except (ValueError,UnicodeError):raise WireError(-32020,'Invalid MCP name encoding')
 if value!=value.strip() or any(ord(c)<32 and c!='\t' or ord(c)>126 for c in value):
  raise WireError(-32020,'Invalid MCP name header')
 return value
def modern_request(method,params,headers=None):
 """Return whether this is modern; reject invalid modern requests before dispatch."""
 meta=params.get('_meta') if isinstance(params,dict) else None
 version=meta.get(VERSION) if isinstance(meta,dict) else None
 hv=single_header(headers,'mcp-protocol-version') if headers is not None else None
 modern=(method=='server/discover' or isinstance(meta,dict) and VERSION in meta or hv is not None and hv not in LEGACY or headers is not None and ('mcp-method' in headers or 'mcp-name' in headers))
 if not modern:return False
 if not isinstance(meta,dict) or not isinstance(version,str) or not isinstance(meta.get(CAPABILITIES),dict):
  raise WireError(-32602,'Modern MCP request requires version and client capabilities')
 if CLIENT in meta:
  info=meta[CLIENT]
  if not isinstance(info,dict) or not isinstance(info.get('name'),str) or not isinstance(info.get('version'),str):
   raise WireError(-32602,'Invalid client information')
 if headers is not None:
  if hv!=version or single_header(headers,'mcp-method')!=method:
   raise WireError(-32020,'MCP version or method header mismatch')
  if method in ('tools/call','prompts/get','resources/read'):
   name=params.get('uri' if method=='resources/read' else 'name')
   if not isinstance(name,str) or decode_name(single_header(headers,'mcp-name'))!=name:raise WireError(-32020,'MCP name header mismatch')
 if version!=MODERN:
  raise WireError(-32022,'Unsupported protocol version',{'supported':list(SUPPORTED),'requested':version})
 return True
def identity(name,version):return {'name':name,'version':version}
def discover(instructions):return {'supportedVersions':list(SUPPORTED),'capabilities':{'tools':{}},'instructions':instructions}
def complete(result,info,modern):
 return {**result,'resultType':'complete','_meta':{SERVER:info}} if modern else result
