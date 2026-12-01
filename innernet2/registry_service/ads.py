"""Ads on the receiver's page of free sends, run by the operator only.

The operator adds their own ads in admin (one 300 x 250 image, a headline and an https link) and switches each on or off,
and/or pastes an ad network's code. Ads that are on rotate; when none is on, the network's code fills the slot.

Everything an ad shows is served from the separate ad address (INNERNET_SEND_AD_ORIGIN), framed by the receiver's page
in a sandbox: it cannot read the page, its storage, the link, the PIN or the file. The operator's own ads carry no
script at all. Views and clicks are counted for each.
"""
from __future__ import annotations

import base64
import html
import random
import re
import secrets
import time

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse, Response

SCHEMA = """
CREATE TABLE IF NOT EXISTS ad_own (id TEXT PRIMARY KEY, created INTEGER NOT NULL, title TEXT NOT NULL, url TEXT NOT NULL,
  image TEXT NOT NULL, on_ INTEGER NOT NULL DEFAULT 1, shown INTEGER NOT NULL DEFAULT 0, clicks INTEGER NOT NULL DEFAULT 0)
"""
W, H = 300, 250
IMAGE_MOST = 200 << 10
TITLE = re.compile(r"^[^\x00-\x1f<>]{3,60}$")
URL = re.compile(r"^https://[a-z0-9.-]+\.[a-z]{2,63}(:\d{1,5})?(/[^\s<>\"']*)?$", re.I)
MAGIC = {"png": b"\x89PNG\r\n\x1a\n", "jpeg": b"\xff\xd8\xff", "webp": b"RIFF"}


def register(app, *, store, settings, api: str, client_ip, limiter, kv, ad_origin: str):
    for stmt in SCHEMA.strip().split(";"):
        if stmt.strip():
            store.x(stmt)

    def row(r) -> dict:
        d = dict(r)
        return {"id": d["id"], "title": d["title"], "url": d["url"], "image": d["image"], "on": bool(d["on_"]),
                "shown": d["shown"], "clicks": d["clicks"], "created": d["created"]}

    def live() -> list[str]:
        return [r["id"] for r in store.q("SELECT id FROM ad_own WHERE on_=1")]

    def image_in(data: str) -> str:
        m = re.fullmatch(r"data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)", data or "")
        if not m:
            raise HTTPException(422, "the image is a PNG, JPEG or WebP file")
        raw = base64.b64decode(m.group(2))
        if len(raw) > IMAGE_MOST:
            raise HTTPException(422, f"the image is at most {IMAGE_MOST >> 10} KB")
        if not raw.startswith(MAGIC[m.group(1)]) or (m.group(1) == "webp" and raw[8:12] != b"WEBP"):
            raise HTTPException(422, "that file is not the image type it says it is")
        return f"data:image/{m.group(1)};base64,{base64.b64encode(raw).decode()}"

    # ---- admin (routes in admin_web.py) --------------------------------------------------------------------

    def admin_list() -> list[dict]:
        return [row(r) for r in store.q("SELECT * FROM ad_own ORDER BY on_ DESC, created DESC")]

    def add(d: dict) -> dict:
        title = re.sub(r"\s+", " ", str(d.get("title") or "")).strip()
        url = str(d.get("url") or "").strip()
        if not TITLE.match(title):
            raise HTTPException(422, "a headline of 3 to 60 characters")
        if not URL.match(url):
            raise HTTPException(422, "the link is a full https address, such as https://example.com/offer")
        image = image_in(str(d.get("image") or ""))
        cid = secrets.token_hex(8)
        store.x("INSERT INTO ad_own(id, created, title, url, image) VALUES (?,?,?,?,?)", (cid, int(time.time()), title, url, image))
        return row(store.one("SELECT * FROM ad_own WHERE id=?", (cid,)))

    def change(cid: str, action: str) -> dict | None:
        if store.one("SELECT 1 FROM ad_own WHERE id=?", (cid,)) is None:
            raise HTTPException(404, "no such ad")
        if action == "delete":
            store.x("DELETE FROM ad_own WHERE id=?", (cid,))
            return None
        if action not in ("on", "off"):
            raise HTTPException(422, "action: on, off or delete")
        store.x("UPDATE ad_own SET on_=? WHERE id=?", (1 if action == "on" else 0, cid))
        return row(store.one("SELECT * FROM ad_own WHERE id=?", (cid,)))

    # ---- serving: the frame on the ad address, and the click ---------------------------------------------

    def network() -> dict | None:
        a = kv("ads") or {}
        return a if a.get("on") and a.get("code") else None

    def slot() -> dict | None:
        """What the receiver's page frames, or None: a booked ad when one is live, else the network's code."""
        if not ad_origin:
            return None
        if live():
            return {"src": ad_origin + api + "/ad-frame?k=own", "w": W, "h": H}
        n = network()
        return {"src": ad_origin + api + "/ad-frame", "w": n.get("w", W), "h": n.get("h", H)} if n else None

    def on_ad_host(request: Request) -> bool:
        return bool(ad_origin) and request.headers.get("host", "").lower() == ad_origin.split("://", 1)[1]

    def frame_headers(csp: str) -> dict:
        return {"Content-Security-Policy": csp + f"; frame-ancestors {settings.origin}", "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"}

    def own_ad() -> Response | None:
        pool = live()
        if not pool:
            return None
        cid = random.choice(pool)
        store.x("UPDATE ad_own SET shown=shown+1 WHERE id=?", (cid,))
        c = dict(store.one("SELECT * FROM ad_own WHERE id=?", (cid,)))
        host = re.sub(r"^https://([^/:]+).*$", r"\1", c["url"])
        page = ('<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                '<meta name="referrer" content="no-referrer"><title>Advertisement</title><style>'
                'html,body{margin:0;background:#0a0a0a;font:14px/1.35 system-ui,sans-serif;color:#ededed;overflow:hidden}'
                f'a{{display:block;position:relative;width:{W}px;height:{H}px;color:inherit;text-decoration:none}}'
                f'img{{width:{W}px;height:{H}px;object-fit:cover;display:block}}'
                '.t{position:absolute;left:0;right:0;bottom:0;padding:22px 10px 8px;background:linear-gradient(transparent,rgba(0,0,0,.85))}'
                '.t b{display:block;font-weight:600}.t span{color:#bbb;font-size:12px}'
                '.ad{position:absolute;top:6px;left:6px;background:rgba(0,0,0,.7);color:#ddd;font-size:10px;padding:1px 5px;letter-spacing:.04em}'
                '</style></head><body>'
                f'<a href="{html.escape(ad_origin + api + "/ad-click/" + c["id"])}" target="_blank" rel="noopener noreferrer sponsored">'
                f'<img src="{html.escape(c["image"])}" alt=""><span class="ad">Ad</span>'
                f'<span class="t"><b>{html.escape(c["title"])}</b><span>{html.escape(host)}</span></span></a></body></html>')
        return Response(page, media_type="text/html",
                        headers=frame_headers("default-src 'none'; img-src data:; style-src 'unsafe-inline'"))

    def frame(request: Request, k: str, count) -> Response:
        """On the ad address only. A booked ad (no script at all), or the network's code when none is live."""
        if not on_ad_host(request):
            raise HTTPException(404, "no ad")
        if k == "own":
            r = own_ad()
            if r is not None:
                return r
        n = network()
        if n is None:
            raise HTTPException(404, "no ad")
        count()
        page = ('<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                '<meta name="referrer" content="no-referrer"><title>Advertisement</title>'
                '<style>html,body{margin:0;padding:0;background:transparent;overflow:hidden}</style></head><body>' + n["code"] + '</body></html>')
        return Response(page, media_type="text/html", headers={"Content-Security-Policy": f"frame-ancestors {settings.origin}",
                                                                "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

    @app.get(api + "/ad-click/{cid}")
    def click(cid: str, request: Request):
        if not on_ad_host(request) or not re.fullmatch(r"[0-9a-f]{16}", cid):
            raise HTTPException(404, "no ad")
        c = store.one("SELECT url FROM ad_own WHERE id=?", (cid,))
        if c is None:
            raise HTTPException(404, "no ad")
        limiter.check("ad-click", client_ip(request), 60, 3600)
        store.x("UPDATE ad_own SET clicks=clicks+1 WHERE id=?", (cid,))
        return RedirectResponse(c["url"], status_code=302, headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})

    out = type("Ads", (), {})()
    out.slot, out.frame, out.admin_list, out.add, out.change = slot, frame, admin_list, add, change
    return out
