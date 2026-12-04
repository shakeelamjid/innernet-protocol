"""Embedded registry defaults; explicit settings win for payment controls.
No secrets in source, logs or public configuration. Never activate payments by inference.
"""
import json, os, re, secrets
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_PUBLIC = 'https://innernetcorp.com/registry/agent-api'
PREFIX = '/registry/agent-api'

def configure():
    if os.getenv('AGENT_EMBEDDED_ENABLED','false').lower() not in ('1','true','yes'):
        return
    origin = os.getenv('INNERNET_REGISTRY_ORIGIN','https://innernetcorp.com').strip().rstrip('/')
    u = urlsplit(origin)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.path or u.query or u.fragment:
        raise ValueError('Embedded agent API requires HTTPS registry origin')
    # The embedded API has one canonical URL, not a separately routed host.
    os.environ['AGENT_PUBLIC_URL'] = origin + PREFIX
    # Old deployment may have explicitly set the former default audience.
    if os.getenv('AGENT_OAUTH_AUDIENCE') == 'https://api.innernetcorp.com/mcp':
        os.environ['AGENT_OAUTH_AUDIENCE'] = origin + PREFIX + '/mcp'
    if not os.getenv('AGENT_CDP_KEY_ID') and not os.getenv('AGENT_CDP_KEY_SECRET'):
        key, secret = os.getenv('CDP_API_KEY_ID',''), os.getenv('CDP_API_KEY_SECRET','')
        if key and secret and os.getenv('AGENT_FACILITATOR','https://api.cdp.coinbase.com/platform/v2/x402').rstrip('/') == 'https://api.cdp.coinbase.com/platform/v2/x402':
            os.environ['AGENT_CDP_KEY_ID'], os.environ['AGENT_CDP_KEY_SECRET'] = key, secret
    if not os.getenv('AGENT_TREASURIES_JSON'):
        base = os.getenv('INNERNET_FEE_PAYTO_BASE','').strip()
        if re.fullmatch(r'0x[0-9a-fA-F]{40}',base) and base.lower() != '0x'+'0'*40:
            os.environ['AGENT_TREASURIES_JSON'] = json.dumps({'eip155:8453':base})
    if not os.getenv('AGENT_RPC_URLS_JSON'):
        os.environ['AGENT_RPC_URLS_JSON'] = json.dumps({'eip155:8453':os.getenv('INNERNET_RPC_BASE') or 'https://mainnet.base.org'})
    for k,v in {'AGENT_PAYMENTS_ENABLED':'false','AGENT_TOPUPS_ENABLED':'false','AGENT_SELF_SERVICE_ENABLED':'false',
                'AGENT_MAX_ACCOUNTS':'1000','AGENT_SIGNUPS_PER_HOUR':'20','AGENT_MAX_INFLIGHT':'32',
                'AGENT_REQUESTS_PER_MINUTE':'600','AGENT_DATA':'/var/lib/innernet-registry/agents'}.items():
        os.environ.setdefault(k,v)
    if os.getenv('AGENT_TEST_TOKEN'):
        raise ValueError('Test bypass prohibited in embedded registry')
    if not os.getenv('AGENT_OPS_TOKEN'):
        root=Path(os.environ['AGENT_DATA']); root.mkdir(parents=True,exist_ok=True,mode=0o700)
        path=root/'ops.token'
        if not path.exists():
            try:
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'w') as f: f.write(secrets.token_urlsafe(48))
            except FileExistsError: pass
        if path.is_symlink() or path.stat().st_mode & 0o077:
            raise ValueError('Operator token file must be private')
        token=path.read_text().strip()
        if len(token)<43: raise ValueError('Operator token file invalid')
        os.environ['AGENT_OPS_TOKEN']=token

    from launch_control import apply_env
    apply_env(os.environ["AGENT_DATA"])
