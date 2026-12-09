<img src="logo.webp" width="300" alt="NHC logo">

# NHC (Non Human Control)

**EXPERIMENTAL TESTNET:** not audited. Coins have no value and will not carry over to any launch.

No person or company controls NHC. Its rules are enforced by the software every node runs.
The included genesis.json is for TESTING (NHC-testnet-1). For mainnet use seed `NHC-mainnet-<Bitcoin block hash>`.

    pip install -r requirements.txt && python -m pytest -q
    python wallet.py new                          # prints your address
    python node.py --mine ADDRESS                 # first node
    python node.py --peer HOST:9333 --mine ADDR   # others
    python wallet.py balance ADDRESS
    python wallet.py send TO 12.5

## Fair launch
Edit genesis.json before launch. Set `timestamp` slightly in the future and `seed` to something
nobody could know early (e.g. a Bitcoin block hash from launch time), publish both, then start.
Every node must use an identical file. A seed chosen in secret allows secret premining.

## Rules
Cap 1,234,567,899; 1,000 per block, 899 at block 1,234,568, then fees only. Minimum fee 0.001.
60 s target, LWMA retarget every block. Argon2id (16 MiB, 1 pass). No admin keys.
Code is licensed MIT-0: use, copy and modify freely, without warranty.

## Prototype limits (not ready to hold value)
- No security audit. Weak DoS protection: no peer scoring or rate limits, side blocks kept in memory.
- Argon2id raises the cost of ASICs/GPUs but does not rule them out. RandomX is stronger for CPUs.
- A small network is easy to 51% attack. Wait for many confirmations.
- Blocks are replayed and re-verified at startup, which gets slow on long chains.
- Traffic is unencrypted. The wallet trusts the node it asks, so use your own.
- Mining uses one thread. Peer discovery needs at least one known peer.
