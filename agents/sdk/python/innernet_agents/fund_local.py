"""Interactive funding utility. Never sends a wallet private key or silently signs."""
import getpass
import re
import sys
import json
import uuid
from decimal import Decimal, InvalidOperation
from . import Innernet, USDC_ASSETS, local_wallet_signer

def main():
    token = getpass.getpass('Funding key (not account recovery/write key): ').strip()
    if not token.startswith('ink_'):
        print('A managed funding key is required.', file=sys.stderr)
        return 1
    c = Innernet(token)
    try:
        if input('Check an existing funding request only? [y/N] ').strip().lower() == 'y':
            idem = input('Original funding request ID: ').strip()
            print(json.dumps(c.topup_status(idem), indent=2))
            return 0
        limits = c.funding_options()
        if not limits['enabled']:
            print('Funding is disabled.')
            return 1
        print('Range:', Decimal(limits['minimum_microusdc'])/1000000, 'to', Decimal(limits['maximum_microusdc'])/1000000, 'USDC')
        amount = Decimal(input('Exact USDC amount: ').strip()) * 1000000
        if not amount.is_finite() or amount != amount.to_integral_value() or not limits['minimum_microusdc'] <= amount <= limits['maximum_microusdc']:
            raise ValueError('Invalid amount')
        amount = int(amount)
        net = input('Network CAIP-2 ID (e.g. eip155:8453): ').strip()
        if net not in USDC_ASSETS:
            raise ValueError('Unsupported network')
        treasury = input('Independently verified INNERNET receiving address: ').strip()
        if not treasury:
            raise ValueError('A verified destination is required')
        idem = input('Existing request ID (leave blank for a NEW request only): ').strip() or 'fund-'+uuid.uuid4().hex
        if not re.fullmatch(r'[a-zA-Z0-9_.:-]{1,96}', idem):
            raise ValueError('Invalid request ID')
        print('Save this request ID:', idem, flush=True)
        print('Maximum authorized amount:', Decimal(amount)/1000000, 'USDC on', net, 'to', treasury)
        if input('Type PAY to authorize this one funding request: ') != 'PAY':
            print('Cancelled. No payment signed.')
            return 0
        # SDK restricts quote to this network, recipient, exact amount and USDC asset.
        def sign(q):
            key = getpass.getpass('Local wallet private key (never sent to INNERNET): ')
            signer = local_wallet_signer(**({'evm_private_key':key} if net.startswith('eip155:') else {'solana_private_key':key}))
            return signer(q)
        with_client = Innernet(token, signer=sign, max_microusdc=amount, networks=[net], treasuries={net:treasury})
        try:
            print(json.dumps(with_client.fund_credits(amount,idempotency_key=idem),indent=2))
        finally:
            with_client.close()
    except (Exception, KeyboardInterrupt) as e:
        print('Funding did not complete: '+type(e).__name__+'. Check the original request ID before retrying; never use a new ID for an uncertain payment.',file=sys.stderr)
        return 1
    finally:
        c.close()
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
