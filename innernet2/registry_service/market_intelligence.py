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
            clean=[];seen=set();pages=0;total=None;partial=True;deadline=time.monotonic()+24
            with httpx.Client(timeout=httpx.Timeout(5,connect=3),follow_redirects=False,trust_env=False) as client:
                for offset in range(0,1000,100):
                    if time.monotonic()>deadline:break
                    try:
                        with client.stream("GET", SOURCE, params={"limit":100,"offset":offset}) as res:
                            if res.status_code != 200:raise ValueError("Catalog HTTP "+str(res.status_code))
                            buf=bytearray()
                            for chunk in res.iter_bytes():
                                buf.extend(chunk)
                                if len(buf)>4_000_000:raise ValueError("Catalog response too large")
                        data=json.loads(buf);items=data.get("items")
                        if not isinstance(items,list):raise ValueError("Unexpected catalog format")
                    except (httpx.HTTPError,ValueError,TypeError,AttributeError):
                        if not pages:raise
                        break
                    pages+=1
                    pagination=data.get("pagination") or {}
                    if isinstance(pagination,dict) and type(pagination.get("total")) is int:total=pagination["total"]
                    for item in items[:100]:
                        if not isinstance(item,dict):continue
                        accepts=[]
                        for a in (item.get("accepts") or [])[:20]:
                            if isinstance(a,dict):accepts.append({k:a[k] for k in ("scheme","asset","network","amount","maxAmountRequired","payTo") if isinstance(a.get(k),(str,int))})
                        row={"resource":str(item.get("resource",""))[:500],"description":str(item.get("description",""))[:500],"lastUpdated":str(item.get("lastUpdated",""))[:80],"accepts":accepts}
                        fingerprint=json.dumps(row,sort_keys=True)
                        if fingerprint not in seen:seen.add(fingerprint);clean.append(row)
                    if len(items)<100 or total is not None and offset+len(items)>=total:
                        partial=False;break
                    if not pagination:break
            _cache={"ok":True,"source":SOURCE,"fetched_at":time.time(),"items":clean,"pages":pages,"total":total,"partial":partial,"note":"Bounded catalog pages; advertised prices, not transactions."}
            return _cache
        except (httpx.HTTPError,ValueError,TypeError,AttributeError) as e:
            _cache={"ok":False,"source":SOURCE,"fetched_at":time.time(),"items":[],"note":"Public catalog unavailable ("+type(e).__name__+"). Import a catalog JSON or add evidence manually; no payment made."}
            return _cache

# Base public explorer: no paid API, no private identifiers, no arbitrary host.
import re
from collections import OrderedDict
BASE_USDC="0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
_transfer_lock=threading.Lock()
_transfers=OrderedDict()
_last_calls=[]
def base_transfers(address):
    if not isinstance(address,str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}",address):
        return {"ok":False,"note":"Invalid Base wallet address."}
    address=address.lower()
    source="https://base.blockscout.com/api/v2/addresses/"+address+"/token-transfers"
    with _transfer_lock:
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
            result=rpc_transfers(address,now)
            _transfers[address]=result
            while len(_transfers)>100:_transfers.popitem(last=False)
            return result

RPCS=("https://mainnet.base.org","https://base-rpc.publicnode.com")
TRANSFER="0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
def rpc_transfers(address,now):
    # Only fixed public Base RPCs. Query finalized logs for native USDC, never broadcast.
    for endpoint in RPCS:
        try:
            with httpx.Client(timeout=httpx.Timeout(5,connect=3),follow_redirects=False,trust_env=False) as client:
                def rpc(method,params):
                    with client.stream("POST",endpoint,json={"jsonrpc":"2.0","id":1,"method":method,"params":params}) as res:
                        res.raise_for_status();buf=bytearray()
                        for chunk in res.iter_bytes():
                            buf.extend(chunk)
                            if len(buf)>2_000_000:raise ValueError("RPC response too large")
                    d=json.loads(buf)
                    if "error" in d:raise ValueError("RPC error")
                    return d["result"]
                end=int(rpc("eth_getBlockByNumber",["finalized",False])["number"],16)
                start=max(0,end-1999)
                sender="0x"+address[2:].zfill(64)
                logs=rpc("eth_getLogs",[{"address":BASE_USDC,"fromBlock":hex(start),"toBlock":hex(end),"topics":[TRANSFER,sender]}])
                if not isinstance(logs,list):raise ValueError("Invalid logs")
                rows=[]
                for r in logs[:1000]:
                    try:
                        topics=r["topics"];tx=r["transactionHash"];block=int(r["blockNumber"],16)
                        if r.get("removed") or r["address"].lower()!=BASE_USDC or len(topics)!=3 or topics[0].lower()!=TRANSFER or topics[1].lower()!=sender or not start<=block<=end:continue
                        if not re.fullmatch("0x0{24}[0-9a-fA-F]{40}",topics[2]) or not re.fullmatch("0x[0-9a-fA-F]{64}",tx) or not re.fullmatch("0x[0-9a-fA-F]{64}",r["data"]):continue
                        amount=int(r["data"],16)
                        if amount>10**18:continue
                        rows.append({"transaction":tx,"recipient":"0x"+topics[2][-40:].lower(),"amount":amount/1e6,"timestamp":"Block "+str(block),"index":int(r["logIndex"],16),"block":block})
                    except (ValueError,TypeError,KeyError,AttributeError):continue
                rows.sort(key=lambda r:(r["block"],r["index"]),reverse=True)
                return {"ok":True,"items":rows[:100],"source":endpoint,"fetched_at":now,"partial":True,"note":"RPC fallback: latest 2,000 finalized Base blocks only; outgoing native USDC transfers, not necessarily x402 purchases."}
        except (httpx.HTTPError,ValueError,TypeError,KeyError,AttributeError):continue
    return {"ok":False,"items":[],"fetched_at":now,"note":"Explorer and public Base RPCs unavailable. No payment made; inspect the wallet explorer link."}
