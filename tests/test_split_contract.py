"""INNERnetSplit / INNERnetSplitFactory on a local EVM (py-evm). Skipped when the EVM stack is not installed."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("eth_tester")
web3 = pytest.importorskip("web3")
from web3 import EthereumTesterProvider, Web3  # noqa: E402
from web3.exceptions import ContractLogicError  # noqa: E402

from innernet2.registry_service import chain  # noqa: E402

FEE_BPS = 250  # 2.5%
ART = json.loads((Path(__file__).resolve().parents[1] / "contracts" / "build" / "contracts.json").read_text())


def deploy(w3, name, *args, sender=None):
    c = ART["contracts"][name]
    tx = w3.eth.contract(abi=c["abi"], bytecode=c["bytecode"]).constructor(*args).transact({"from": sender or w3.eth.accounts[0]})
    return w3.eth.contract(address=w3.eth.get_transaction_receipt(tx).contractAddress, abi=c["abi"])


def at(w3, name, address):
    return w3.eth.contract(address=address, abi=ART["contracts"][name]["abi"])


@pytest.fixture
def env():
    w3 = Web3(EthereumTesterProvider())
    deployer, fee_wallet, provider, client, stranger = w3.eth.accounts[:5]
    factory = deploy(w3, "INNERnetSplitFactory", fee_wallet, FEE_BPS)
    usdc = deploy(w3, "MockUSDC")
    usdt = deploy(w3, "MockUSDT")
    return w3, factory, usdc, usdt, dict(deployer=deployer, fee=fee_wallet, provider=provider, client=client, stranger=stranger)


def test_create_predict_and_registry_checks(env):
    w3, factory, usdc, usdt, a = env
    predicted = factory.functions.predict(a["provider"]).call()
    factory.functions.create(a["provider"]).transact({"from": a["stranger"]})       # anyone may create it
    split_addr = factory.functions.splitOf(a["provider"]).call()
    assert split_addr == predicted
    assert factory.functions.isSplit(split_addr).call() is True
    assert factory.functions.isSplit(a["provider"]).call() is False
    split = at(w3, "INNERnetSplit", split_addr)
    assert split.functions.provider().call() == a["provider"]
    assert split.functions.feeRecipient().call() == a["fee"]
    assert split.functions.feeBps().call() == FEE_BPS
    assert split.functions.factory().call() == factory.address
    with pytest.raises((ContractLogicError, Exception), match="0x6b04142c|k\\x04\\x14|AlreadyCreated|reverted"):
        factory.functions.create(a["provider"]).transact({"from": a["provider"]})   # one per provider


@pytest.mark.parametrize("amount", [2_500_000, 1_000_001, 99, 1, 0])
def test_release_matches_registry_math(env, amount):
    w3, factory, usdc, usdt, a = env
    factory.functions.create(a["provider"]).transact()
    split = at(w3, "INNERnetSplit", factory.functions.splitOf(a["provider"]).call())
    usdc.functions.mint(split.address, amount).transact()
    expected_provider, expected_fee = chain.split(amount, FEE_BPS)
    assert tuple(split.functions.preview(usdc.address).call()) == (expected_provider, expected_fee)
    split.functions.release(usdc.address).transact({"from": a["stranger"]})        # anyone may trigger it
    assert usdc.functions.balanceOf(a["provider"]).call() == expected_provider
    assert usdc.functions.balanceOf(a["fee"]).call() == expected_fee
    assert usdc.functions.balanceOf(split.address).call() == 0


def test_tokens_without_return_value_and_no_ether(env):
    w3, factory, usdc, usdt, a = env
    factory.functions.create(a["provider"]).transact()
    split = at(w3, "INNERnetSplit", factory.functions.splitOf(a["provider"]).call())
    usdt.functions.mint(split.address, 10_000).transact()
    split.functions.release(usdt.address).transact()
    assert usdt.functions.balanceOf(a["provider"]).call() == 9_750
    assert usdt.functions.balanceOf(a["fee"]).call() == 250
    with pytest.raises(Exception):
        w3.eth.send_transaction({"from": a["client"], "to": split.address, "value": 1})


def test_constructor_guards(env):
    w3, factory, usdc, usdt, a = env
    with pytest.raises(Exception):
        deploy(w3, "INNERnetSplitFactory", "0x" + "00" * 20, FEE_BPS)
    with pytest.raises(Exception):
        deploy(w3, "INNERnetSplitFactory", a["fee"], 1001)


def test_registry_reads_contract_over_rpc(env):
    """The registry's own eth_call helpers agree with the contract."""
    w3, factory, usdc, usdt, a = env
    factory.functions.create(a["provider"]).transact()
    split_addr = factory.functions.splitOf(a["provider"]).call()

    def rpc(url, method, params):
        if method == "eth_call":
            return w3.eth.call(params[0]).to_0x_hex() if hasattr(w3.eth.call(params[0]), "to_0x_hex") else "0x" + w3.eth.call(params[0]).hex()
        if method == "eth_getCode":
            return "0x" + bytes(w3.eth.get_code(Web3.to_checksum_address(params[0]))).hex()
        raise AssertionError(method)

    from innernet2.registry_service.config import Settings
    s = Settings(rpc={"eip155:84532": "x"}, fee_payto={"eip155:84532": a["fee"]}, fee_bps=FEE_BPS,
                 split_factory={"eip155:84532": factory.address})
    assert chain.payout_check(s, "eip155:84532", split_addr, rpc) == (True, "")
    ok, why = chain.payout_check(s, "eip155:84532", a["provider"], rpc)            # a plain wallet
    assert not ok and "not a payout contract" in why
    other = deploy(w3, "INNERnetSplitFactory", a["stranger"], FEE_BPS)                  # look-alike factory
    other.functions.create(a["provider"]).transact()
    fake = other.functions.splitOf(a["provider"]).call()
    ok, why = chain.payout_check(s, "eip155:84532", fake, rpc)
    assert not ok and "not created by the INNERNET payout factory" in why
    s.fee_bps = 100
    ok, why = chain.payout_check(s, "eip155:84532", split_addr, rpc)
    assert not ok and "fee share" in why


# ---- INNERnetTermFactory: the owner sets the share at any time; work already begun keeps its own ----

@pytest.fixture
def terms():
    w3 = Web3(EthereumTesterProvider())
    owner, fee_wallet, seller, other, stranger = w3.eth.accounts[:5]
    f = deploy(w3, "INNERnetTermFactory", owner, fee_wallet, 500, sender=stranger)   # the owner is named, whoever deploys
    usdc = deploy(w3, "MockUSDC")
    return w3, f, usdc, dict(owner=owner, fee=fee_wallet, seller=seller, other=other, stranger=stranger)


def test_the_first_term_starts_at_once_and_answers_like_the_fixed_factory(terms):
    w3, f, usdc, a = terms
    assert f.functions.owner().call() == a["owner"] and f.functions.termCount().call() == 1 and f.functions.termIndex().call() == 0
    assert f.functions.feeBps().call() == 500 and f.functions.feeRecipient().call() == a["fee"]
    predicted = f.functions.predict(a["seller"]).call()
    assert predicted == f.functions.predictAt(0, a["seller"]).call()
    f.functions.create(a["seller"]).transact({"from": a["stranger"]})               # anyone may create it
    assert f.functions.splitOf(a["seller"]).call() == predicted and f.functions.isSplit(predicted).call() is True
    split = at(w3, "INNERnetSplit", predicted)
    assert split.functions.feeBps().call() == 500 and split.functions.provider().call() == a["seller"]
    usdc.functions.mint(predicted, 20_000_000).transact()
    split.functions.release(usdc.address).transact({"from": a["stranger"]})
    assert usdc.functions.balanceOf(a["seller"]).call() == 19_000_000 and usdc.functions.balanceOf(a["fee"]).call() == 1_000_000
    with pytest.raises(Exception):
        f.functions.create(a["seller"]).transact()                                  # one per receiver and term


def test_only_the_owner_sets_a_share_and_never_over_the_cap(terms):
    w3, f, usdc, a = terms
    with pytest.raises(Exception):
        f.functions.publish(400, a["fee"]).transact({"from": a["stranger"]})        # only the owner
    with pytest.raises(Exception):
        f.functions.publish(1001, a["fee"]).transact({"from": a["owner"]})          # over the 10% cap
    with pytest.raises(Exception):
        f.functions.publish(400, "0x" + "00" * 20).transact({"from": a["owner"]})
    with pytest.raises(Exception):
        f.functions.term(1).call()
    assert f.functions.termCount().call() == 1 and f.functions.feeBps().call() == 500
    f.functions.publish(1000, a["fee"]).transact({"from": a["owner"]})              # exactly the cap is allowed
    assert f.functions.feeBps().call() == 1000


def test_a_new_share_is_for_new_work_only_and_old_contracts_never_change(terms):
    w3, f, usdc, a = terms
    old = f.functions.predict(a["seller"]).call()
    f.functions.publish(300, a["other"]).transact({"from": a["owner"]})             # in force at once, no waiting
    assert f.functions.termCount().call() == 2 and f.functions.termIndex().call() == 1
    assert f.functions.feeBps().call() == 300 and f.functions.feeRecipient().call() == a["other"]
    assert tuple(f.functions.term(0).call())[1:] == (500, a["fee"]) and tuple(f.functions.term(1).call())[1:] == (300, a["other"])
    new = f.functions.predict(a["seller"]).call()
    assert new != old and new == f.functions.predictAt(1, a["seller"]).call() and old == f.functions.predictAt(0, a["seller"]).call()
    f.functions.create(a["seller"]).transact()
    f.functions.createAt(0, a["seller"]).transact({"from": a["stranger"]})          # the contract of an earlier term can always be created, to collect from it
    assert f.functions.splitAt(0, a["seller"]).call() == old and f.functions.splitAt(1, a["seller"]).call() == new
    usdc.functions.mint(old, 10_000_000).transact(); usdc.functions.mint(new, 10_000_000).transact()   # noqa: E702
    at(w3, "INNERnetSplit", old).functions.release(usdc.address).transact()
    at(w3, "INNERnetSplit", new).functions.release(usdc.address).transact()
    assert usdc.functions.balanceOf(a["seller"]).call() == 9_500_000 + 9_700_000    # each payment split at the share its job began with
    assert usdc.functions.balanceOf(a["fee"]).call() == 500_000 and usdc.functions.balanceOf(a["other"]).call() == 300_000
    f.functions.publish(500, a["fee"]).transact({"from": a["owner"]})               # the same share again is still a new term with its own contracts
    assert f.functions.predict(a["seller"]).call() not in (old, new)


def test_ownership_moves_in_two_steps(terms):
    w3, f, usdc, a = terms
    f.functions.proposeOwner(a["other"]).transact({"from": a["owner"]})
    with pytest.raises(Exception):
        f.functions.acceptOwner().transact({"from": a["stranger"]})
    assert f.functions.owner().call() == a["owner"]
    f.functions.acceptOwner().transact({"from": a["other"]})
    assert f.functions.owner().call() == a["other"]
    with pytest.raises(Exception):
        f.functions.publish(100, a["fee"]).transact({"from": a["owner"]})           # the old owner has no power left
    f.functions.publish(100, a["fee"]).transact({"from": a["other"]})
    assert f.functions.feeBps().call() == 100


# The deterministic deployment proxy that Base carries at 0x4e59b44847b379578588920cA78FbF26c0B4956C. Phone wallets that
# refuse a transaction without a "to" deploy the factory through it: data = 32-byte salt + the factory's creation code.
PROXY_CREATION = ("0x604580600e600039806000f350fe7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0"
                  "3601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3")


def test_the_factory_can_be_deployed_through_the_deployment_proxy(terms):
    w3, f, usdc, a = terms
    tx = w3.eth.send_transaction({"from": a["stranger"], "data": PROXY_CREATION})
    proxy = w3.eth.get_transaction_receipt(tx).contractAddress
    c = ART["contracts"]["INNERnetTermFactory"]
    init = w3.eth.contract(abi=c["abi"], bytecode=c["bytecode"]).constructor(a["owner"], a["fee"], 500).data_in_transaction
    salt = "ab" * 32
    r = w3.eth.get_transaction_receipt(w3.eth.send_transaction({"from": a["stranger"], "to": proxy, "data": "0x" + salt + init[2:], "gas": 3_000_000}))
    assert r.contractAddress is None and len(r.logs) == 2                           # no address in the receipt: it is read from the new contract's first event
    made = at(w3, "INNERnetTermFactory", r.logs[0]["address"])
    assert made.functions.owner().call() == a["owner"] and made.functions.feeBps().call() == 500 and made.functions.feeRecipient().call() == a["fee"]
    made.functions.publish(400, a["fee"]).transact({"from": a["owner"]})            # the named owner, not the proxy, holds the power
    assert made.functions.feeBps().call() == 400
