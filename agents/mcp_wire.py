"""Stateless, dual-era MCP wire helpers. No credentials, I/O, or payment handling."""
import base64, re
MODERN='2026-07-28'
LEGACY=('2024-11-05','2025-03-26','2025-06-18','2025-11-25')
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
def revision_label(params,headers=None):
 # Store only known versions or a calendar-shaped version, never arbitrary client text.
 meta=params.get('_meta')
 version=meta.get(VERSION) if isinstance(meta,dict) else None
 version=version or (headers.get('mcp-protocol-version') if headers is not None else None) or params.get('protocolVersion')
 if version is None:return None
 return version if isinstance(version,str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',version) else 'unrecognized'
def modern_request(method,params,headers=None):
 """Return whether this is modern; reject invalid modern requests before dispatch."""
 meta=params.get('_meta') if isinstance(params,dict) else None
 version=meta.get(VERSION) if isinstance(meta,dict) else None
 hv=single_header(headers,'mcp-protocol-version') if headers is not None else None
 # Explicit negotiated versions decide the dialect, not optional metadata/routing hints.
 # A legacy client may supply forward-compatible hints without opting into modern MCP.
 if hv is not None and hv not in SUPPORTED:
  raise WireError(-32022,'Unsupported protocol version',{'supported':list(SUPPORTED),'requested':hv})
 if isinstance(meta,dict) and VERSION in meta:
  if not isinstance(version,str):
   raise WireError(-32602,'Invalid protocol version metadata')
  if version not in SUPPORTED:
   raise WireError(-32022,'Unsupported protocol version',{'supported':list(SUPPORTED),'requested':version})
 if hv is not None and version is not None and hv!=version:
  raise WireError(-32020,'MCP version header mismatch')
 explicit=version or hv
 if explicit in LEGACY:
  # Legacy requests may omit routing headers; if provided they must agree.
  if headers is not None:
   mh=single_header(headers,'mcp-method');nh=single_header(headers,'mcp-name')
   if mh is not None and mh!=method:
    raise WireError(-32020,'MCP method header mismatch')
   if nh is not None and method in ('tools/call','prompts/get','resources/read'):
    name=params.get('uri' if method=='resources/read' else 'name')
    if not isinstance(name,str) or decode_name(nh)!=name:raise WireError(-32020,'MCP name header mismatch')
  return False
 modern=(explicit==MODERN or method=='server/discover' or headers is not None and ('mcp-method' in headers or 'mcp-name' in headers))
 if not modern:return False
 # An unversioned server/discover is a free, legacy-style probe. No tool execution is eligible.
 if method=='server/discover' and explicit is None and (headers is None or not any(h in headers for h in ('mcp-method','mcp-name'))):return True
 if not isinstance(meta,dict) or not isinstance(version,str) or not isinstance(meta.get(CAPABILITIES),dict):
  raise WireError(-32602,'Modern MCP request requires version and client capabilities')
 if CLIENT in meta:
  info=meta[CLIENT]
  if not isinstance(info,dict) or not isinstance(info.get('name'),str) or not isinstance(info.get('version'),str):
   raise WireError(-32602,'Invalid client information')
 if headers is not None:
  if hv!=version or single_header(headers,'mcp-method')!=method:
   raise WireError(-32020,'MCP version or method header mismatch',{'required_headers':{'MCP-Protocol-Version':version,'Mcp-Method':method}})
  if method in ('tools/call','prompts/get','resources/read'):
   name=params.get('uri' if method=='resources/read' else 'name')
   if not isinstance(name,str) or decode_name(single_header(headers,'mcp-name'))!=name:raise WireError(-32020,'MCP name header mismatch')
 return True
def identity(name,version):return {'name':name,'version':version}
def capabilities():return {'tools':{},'prompts':{},'resources':{}}
EMPTY_LISTS={'prompts/list':'prompts','resources/list':'resources','resources/templates/list':'resourceTemplates'}
def negotiate_legacy(params,headers=None):
 version=params.get('protocolVersion')
 if version is None:
  # No explicit initialize proposal: prefer the known version supplied in routing metadata.
  version=revision_label(params,headers)
 return version if version in LEGACY else LEGACY[-1]
def discover(instructions):return {'supportedVersions':list(SUPPORTED),'capabilities':capabilities(),'instructions':instructions}
def complete(result,info,modern):
 return {**result,'resultType':'complete','_meta':{**result.get('_meta',{}),SERVER:info}} if modern else result
