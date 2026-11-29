"""Settings from environment variables. Secrets are read from mounted files, never env values."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

# Circle-issued USDC (6 decimals).
USDC = {
    "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",  # Base Sepolia
    "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",   # Base
}
CHAIN_IDS = {"eip155:84532": 84532, "eip155:8453": 8453}
EXPLORER_TX = {
    "eip155:84532": "https://sepolia.basescan.org/tx/",
    "eip155:8453": "https://basescan.org/tx/",
}
NETWORK_NAMES = {"eip155:84532": "Base Sepolia", "eip155:8453": "Base"}
_EVM = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


@dataclass
class Settings:
    db_path: str = "/var/lib/innernet-registry/registry.db"
    key_file: str = ""
    fee_bps: int = 250                                  # 2.5% network fee
    fee_payto: dict = field(default_factory=dict)       # caip2 -> fee wallet
    rpc: dict = field(default_factory=dict)             # caip2 -> JSON-RPC URL
    split_factory: dict = field(default_factory=dict)  # caip2 -> INNERNETSplitFactory address
    ad_origin: str = ""                                 # a separate address (another host) the ad box is served from
    sale_factory: dict = field(default_factory=dict)   # caip2 -> the factory INNERNET Send sales go through (its own share); falls back to split_factory
    walletconnect_project_id: str = ""                 # public WalletConnect (Reown) project id: phone wallets
    origin: str = "https://innernetcorp.com"
    rp_id: str = "innernetcorp.com"
    login_host: str = "innernetcorp.com"
    prefix: str = "/registry"
    cookie_secure: bool = True
    trust_proxy: bool = False
    workers: bool = True                                 # probe and chain loops
    probe_interval: int = 300
    chain_interval: int = 120
    document_ttl: int = 3600
    release_repo: str = "shakeelamjid/innernet-protocol"   # where provider releases are published (GitHub owner/repo)
    relays: list = field(default_factory=list)          # [{"addr": "host:port", "key": hex}] ST81 relays (RLY-0)
    limits: dict = field(default_factory=dict)          # optional mainnet limits; none by default

    @classmethod
    def from_env(cls) -> "Settings":
        s = cls()
        s.db_path = _env("INNERNET_REGISTRY_DB", s.db_path)
        s.key_file = _env("INNERNET_REGISTRY_KEY_FILE")
        s.fee_bps = int(_env("INNERNET_FEE_BPS", "250"))
        if not 0 <= s.fee_bps <= 10_000:
            raise SystemExit("INNERNET_FEE_BPS must be 0-10000")
        for var, net in (("INNERNET_FEE_PAYTO_BASE_SEPOLIA", "eip155:84532"), ("INNERNET_FEE_PAYTO_BASE", "eip155:8453")):
            addr = _env(var)
            if addr:
                if not _EVM.match(addr):
                    raise SystemExit(f"{var} is not an EVM address")
                s.fee_payto[net] = addr
        # Public Base endpoints by default, so payout checks and payment tracking always work.
        for var, net, default in (("INNERNET_RPC_BASE_SEPOLIA", "eip155:84532", "https://sepolia.base.org"),
                                  ("INNERNET_RPC_BASE", "eip155:8453", "https://mainnet.base.org")):
            s.rpc[net] = _env(var) or default
        # Optional limits (USDC) on mainnet: the most one payment / one client's credit may be. Off unless set.
        for key, var in (("max_payment_usdc", "INNERNET_MAX_PAYMENT_USDC"), ("max_credit_usdc", "INNERNET_MAX_CREDIT_USDC")):
            if _env(var):
                s.limits[key] = _env(var)
        for var, net in (("INNERNET_SPLIT_FACTORY_BASE_SEPOLIA", "eip155:84532"), ("INNERNET_SPLIT_FACTORY_BASE", "eip155:8453")):
            addr = _env(var)
            if addr:
                if not _EVM.match(addr):
                    raise SystemExit(f"{var} is not an EVM address")
                s.split_factory[net] = addr
        for var, net in (("INNERNET_SALE_FACTORY_BASE_SEPOLIA", "eip155:84532"), ("INNERNET_SALE_FACTORY_BASE", "eip155:8453")):
            addr = _env(var)
            if addr:
                if not _EVM.match(addr):
                    raise SystemExit(f"{var} is not an EVM address")
                s.sale_factory[net] = addr
        s.walletconnect_project_id = _env("INNERNET_WALLETCONNECT_PROJECT_ID")
        if s.walletconnect_project_id and not re.fullmatch(r"[0-9a-f]{32}", s.walletconnect_project_id):
            raise SystemExit("INNERNET_WALLETCONNECT_PROJECT_ID must be the 32-character project id from Reown")
        s.origin = _env("INNERNET_REGISTRY_ORIGIN", s.origin).rstrip("/")
        ad = _env("INNERNET_SEND_AD_ORIGIN").rstrip("/")
        if ad:
            m = re.fullmatch(r"(https?)://([a-z0-9.-]+)(:\d+)?", ad.lower())
            if not m or (m.group(1) == "http" and m.group(2) not in ("127.0.0.1", "localhost")):
                raise SystemExit("INNERNET_SEND_AD_ORIGIN must be an https address with no path, such as https://ads.innernetcorp.com")
            if ad.lower() == s.origin.lower():
                raise SystemExit("INNERNET_SEND_AD_ORIGIN must be a different address from INNERNET_REGISTRY_ORIGIN, so ads never run on the app's own pages")
            s.ad_origin = ad.lower()
        s.rp_id = _env("INNERNET_REGISTRY_RP_ID", s.rp_id)
        s.login_host = _env("INNERNET_REGISTRY_HOST", s.rp_id)
        s.trust_proxy = _env("INNERNET_TRUST_PROXY", "1") == "1"
        s.release_repo = _env("INNERNET_RELEASE_REPO") or s.release_repo
        # INNERNET_RELAYS="relay.innernetcorp.com:9444=<relay key hex>,host2:9444=<key>"
        for item in filter(None, (x.strip() for x in _env("INNERNET_RELAYS").split(","))):
            addr, _, key = item.partition("=")
            host, _, port = addr.rpartition(":")
            if not (host and port.isdigit() and re.match(r"^[0-9a-f]{64}$", key)):
                raise SystemExit("INNERNET_RELAYS entries look like host:port=<64 hex relay key>")
            s.relays.append({"addr": addr, "key": key})
        return s
