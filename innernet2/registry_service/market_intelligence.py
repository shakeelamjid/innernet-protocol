"""Read-only, bounded public catalog lookup. No signing, secrets or transfers."""
import json, time, threading
import httpx

SOURCE = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources"
_lock = threading.Lock()
_cache = None
def catalog_snapshot():
    global _cache
    with _lock:
        if _cache and time.time()-_cache["fetched_at"]<(300 if _cache["ok"] else 60):
            return _cache
        try:
            with httpx.Client(timeout=httpx.Timeout(10,connect=4),follow_redirects=False,trust_env=False) as client:
                with client.stream("GET", SOURCE, params={"limit":100}) as res:
                    if res.status_code != 200:
                        raise ValueError("Catalog HTTP "+str(res.status_code))
                    buf=bytearray()
                    for chunk in res.iter_bytes():
                        buf.extend(chunk)
                        if len(buf)>4_000_000: raise ValueError("Catalog response too large")
            data=json.loads(buf)
            items=data.get("items")
            if not isinstance(items,list):raise ValueError("Unexpected catalog format")
            # Only resource metadata, not remote HTML, request templates or opaque extensions.
            clean=[]
            for item in items[:100]:
                if not isinstance(item,dict):continue
                accepts=[]
                for a in (item.get("accepts") or [])[:20]:
                    if isinstance(a,dict):
                        accepts.append({k:a[k] for k in ("scheme","asset","network","amount","maxAmountRequired","payTo") if isinstance(a.get(k),(str,int))})
                clean.append({"resource":str(item.get("resource",""))[:500],"description":str(item.get("description",""))[:500],"lastUpdated":str(item.get("lastUpdated",""))[:80],"accepts":accepts})
            _cache={"ok":True,"source":SOURCE,"fetched_at":time.time(),"items":clean,"note":"First 100 catalog listings only; advertised prices, not transactions."}
            return _cache
        except (httpx.HTTPError,ValueError,TypeError,AttributeError) as e:
            _cache={"ok":False,"source":SOURCE,"fetched_at":time.time(),"items":[],"note":"Public catalog unavailable ("+type(e).__name__+"). Import a catalog JSON or add evidence manually; no payment made."}
            return _cache

# Base public explorer: no paid API, no private identifiers, no arbitrary host.
import re
from collections import OrderedDict
BASE_USDC="0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
_transfers=OrderedDict()
_last_calls=[]
def base_transfers(address):
    if not isinstance(address,str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}",address):
        return {"ok":False,"note":"Invalid Base wallet address."}
    address=address.lower()
    source="https://base.blockscout.com/api/v2/addresses/"+address+"/token-transfers"
    with _lock:
        now=time.time()
        cached=_transfers.get(address)
        if cached and now-cached["fetched_at"]<300:return cached
        _last_calls[:]=[t for t in _last_calls if now-t<60]
        if len(_last_calls)>=10:return {"ok":False,"note":"Explorer lookup limit reached; retry in a minute."}
        _last_calls.append(now)
        try:
            with httpx.Client(timeout=httpx.Timeout(10,connect=4),follow_redirects=False,trust_env=False) as client:
                with client.stream("GET",source,params={"type":"ERC-20","filter":"from","token":BASE_USDC}) as res:
                    if res.status_code!=200:raise ValueError("Explorer HTTP "+str(res.status_code))
                    buf=bytearray()
                    for chunk in res.iter_bytes():
                        buf.extend(chunk)
                        if len(buf)>2_000_000:raise ValueError("Explorer response too large")
            data=json.loads(buf); items=data.get("items")
            if not isinstance(items,list):raise ValueError("Unexpected explorer response")
            rows=[]
            for r in items[:100]:
                if not isinstance(r,dict):continue
                try:
                    tx=r.get("transaction_hash") or r.get("tx_hash")
                    token=r["token"].get("address_hash") or r["token"].get("address")
                    sender=r["from"]["hash"];dest=r["to"]["hash"];raw=str(r["total"]["value"])
                    if token.lower()!=BASE_USDC or sender.lower()!=address or not re.fullmatch(r"0x[0-9a-fA-F]{40}",dest) or not re.fullmatch(r"0x[0-9a-fA-F]{64}",tx) or not re.fullmatch(r"[0-9]{1,18}",raw):continue
                    rows.append({"transaction":tx,"recipient":dest.lower(),"amount":int(raw)/1e6,"timestamp":str(r.get("timestamp",""))[:40],"index":r.get("log_index")})
                except (KeyError,AttributeError,TypeError,ValueError):continue
            result={"ok":True,"items":rows,"source":source,"fetched_at":now,"partial":bool(data.get("next_page_params")),"note":"Outgoing native USDC transfers only; not necessarily x402 purchases."}
            _transfers[address]=result
            while len(_transfers)>100:_transfers.popitem(last=False)
            return result
        except (httpx.HTTPError,ValueError,TypeError,AttributeError):
            return {"ok":False,"note":"Public explorer unavailable. Use the wallet explorer link; no payment made."}
