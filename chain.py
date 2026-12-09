"""Consensus rules and ledger. Changing anything here forks the network."""
import hashlib, json, time
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

COIN = 10**8
MAX_SUPPLY = 1_234_567_899 * COIN
REWARD = 1000 * COIN
MIN_FEE = COIN // 1000
BLOCK_TIME, WINDOW = 60, 30
MAX_TXS, MAX_FUTURE = 500, 120
ARGON_KIB = 16 * 1024
MAX_TARGET = 2**256 - 1

def subsidy(height):
    if height <= 0: return 0
    return max(0, min(REWARD, MAX_SUPPLY - (height - 1) * REWARD))

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()
def sha(b): return hashlib.sha256(b).hexdigest()

def address(pub: bytes):
    body = hashlib.sha256(pub).digest()[:20]
    return (body + hashlib.sha256(body).digest()[:4]).hex()

def valid_address(a):
    try:
        b = bytes.fromhex(a)
        return len(b) == 24 and a == b.hex() and hashlib.sha256(b[:20]).digest()[:4] == b[20:]
    except (ValueError, TypeError): return False

def need(cond, why):
    if not cond: raise ValueError(why)

def uint(x): return type(x) is int and 0 <= x <= MAX_SUPPLY

def check_tx(tx, chain_id):
    need(type(tx) is dict and set(tx) == {"chain", "pub", "to", "amount", "fee", "nonce", "sig"}, "tx fields")
    need(tx["chain"] == chain_id, "wrong chain")
    need(uint(tx["amount"]) and tx["amount"] > 0, "bad amount")
    need(uint(tx["fee"]) and tx["fee"] >= MIN_FEE, "fee below minimum")
    need(uint(tx["nonce"]) and valid_address(tx["to"]), "bad nonce or address")
    pub, sig = bytes.fromhex(tx["pub"]), bytes.fromhex(tx["sig"])
    need(pub.hex() == tx["pub"] and sig.hex() == tx["sig"], "non-canonical hex")
    body = {k: v for k, v in tx.items() if k != "sig"}
    try: Ed25519PublicKey.from_public_bytes(pub).verify(sig, canon(body))
    except Exception: raise ValueError("bad signature")

class State:
    def __init__(self):
        self.bal, self.nonce, self.supply = {}, {}, 0

    def apply(self, height, miner, txs, chain_id):
        """Atomically apply a block's effects; return undo data."""
        need(valid_address(miner), "bad miner address")
        bal, non, fees = {}, {}, 0
        get = lambda a: bal.get(a, self.bal.get(a, 0))
        for tx in txs:
            check_tx(tx, chain_id)
            src = address(bytes.fromhex(tx["pub"]))
            n = non.get(src, self.nonce.get(src, 0))
            need(tx["nonce"] == n, "wrong nonce")
            cost = tx["amount"] + tx["fee"]
            need(get(src) >= cost, "insufficient funds")
            bal[src] = get(src) - cost
            bal[tx["to"]] = get(tx["to"]) + tx["amount"]
            non[src] = n + 1
            fees += tx["fee"]
        new = subsidy(height)
        need(self.supply + new <= MAX_SUPPLY, "supply cap")
        bal[miner] = get(miner) + new + fees
        undo = ({a: self.bal.get(a, 0) for a in bal}, {a: self.nonce.get(a, 0) for a in non}, self.supply)
        self.bal.update(bal); self.nonce.update(non); self.supply += new
        return undo

    def revert(self, undo):
        self.bal.update(undo[0]); self.nonce.update(undo[1]); self.supply = undo[2]

def block_hash(b): return sha(canon(b["header"]))

def pow_value(header):
    return int.from_bytes(hash_secret_raw(canon(header), bytes.fromhex(header["prev"]),
        time_cost=1, memory_cost=ARGON_KIB, parallelism=1, hash_len=32, type=Type.ID), "big")

class Chain:
    def __init__(self, genesis):
        need(set(genesis) == {"seed", "timestamp", "difficulty"}, "genesis fields")
        need(genesis["difficulty"] >= 1, "difficulty")
        self.genesis, self.id = genesis, sha(canon(genesis))
        self.initial = MAX_TARGET // genesis["difficulty"]
        self.blocks = {self.id: {"parent": None, "height": 0, "time": genesis["timestamp"],
                                 "target": self.initial, "work": 0}}
        self.main, self.state, self.undo = [self.id], State(), []

    @property
    def tip(self): return self.main[-1]

    def ancestors(self, h, n):
        out = []
        while h is not None and len(out) < n:
            out.append(self.blocks[h]); h = out[-1]["parent"]
        return out[::-1]

    def next_target(self, parent):
        """LWMA retarget every block, using integer math only."""
        a = self.ancestors(parent, WINDOW + 1)
        n = len(a) - 1
        if n < 1: return self.initial
        weighted = sum(i * min(a[i]["time"] - a[i-1]["time"], 6 * BLOCK_TIME) for i in range(1, n + 1))
        weighted = max(weighted, BLOCK_TIME * n * (n + 1) // 20)
        avg = sum(x["target"] for x in a[1:]) // n
        return max(1, min(MAX_TARGET, avg * weighted // (BLOCK_TIME * n * (n + 1) // 2)))

    def candidate(self, miner, txs):
        p = self.blocks[self.tip]
        return {"header": {"height": p["height"] + 1, "prev": self.tip, "miner": miner,
                "time": max(int(time.time()), p["time"] + 1), "target": f"{self.next_target(self.tip):064x}",
                "tx_root": sha(canon(txs)), "nonce": 0}, "txs": txs}

    def add(self, block):
        """Validate and store a block. True if new; ValueError if invalid."""
        need(type(block) is dict and set(block) == {"header", "txs"}, "block fields")
        h, txs = block["header"], block["txs"]
        need(set(h) == {"height", "prev", "miner", "time", "target", "tx_root", "nonce"}, "header fields")
        bh = block_hash(block)
        if bh in self.blocks: return False
        need(h["prev"] in self.blocks, "orphan")
        p = self.blocks[h["prev"]]
        need(type(h["height"]) is int and h["height"] == p["height"] + 1, "height")
        need(type(h["time"]) is int and p["time"] < h["time"] <= time.time() + MAX_FUTURE, "timestamp")
        need(type(h["nonce"]) is int and 0 <= h["nonce"] < 2**64, "nonce")
        target = self.next_target(h["prev"])
        need(h["target"] == f"{target:064x}", "difficulty")
        need(type(txs) is list and len(txs) <= MAX_TXS and h["tx_root"] == sha(canon(txs)), "transactions")
        need(valid_address(h["miner"]), "miner")
        need(pow_value(h) <= target, "insufficient proof of work")
        for tx in txs: check_tx(tx, self.id)
        self.blocks[bh] = {"parent": h["prev"], "height": h["height"], "time": h["time"], "target": target,
                           "work": p["work"] + 2**256 // (target + 1), "block": block}
        if self.blocks[bh]["work"] > self.blocks[self.tip]["work"]: self._switch(bh)
        return True

    def _switch(self, new):
        """Move to the heaviest branch, rolling back if it proves invalid."""
        path, h, on_main = [], new, set(self.main)
        while h not in on_main: path.append(h); h = self.blocks[h]["parent"]
        fork, old = self.main.index(h), self.main[self.main.index(h) + 1:]
        def rewind():
            while len(self.main) > fork + 1: self.main.pop(); self.state.revert(self.undo.pop())
        def push(x):
            b = self.blocks[x]["block"]
            self.undo.append(self.state.apply(b["header"]["height"], b["header"]["miner"], b["txs"], self.id))
            self.main.append(x)
        rewind()
        try:
            for x in reversed(path): push(x)
        except ValueError:
            bad = x
            rewind()
            for y in old: push(y)
            dead = {bad}  # also drop every descendant; parents precede children
            for k, v in self.blocks.items():
                if v["parent"] in dead: dead.add(k)
            for k in dead: del self.blocks[k]
            raise
