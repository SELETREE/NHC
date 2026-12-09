"""P2P node and CPU miner. Protocol: one JSON object per line over TCP."""
import argparse, asyncio, json, os, random
from chain import *

class Node:
    def __init__(self, a):
        self.a, self.chain = a, Chain(json.load(open(a.genesis)))
        self.peers, self.pool = {}, {}
        self.known = set(a.peer)
        os.makedirs(a.data, exist_ok=True)
        self.path = os.path.join(a.data, self.chain.id[:16] + ".jsonl")
        if os.path.exists(self.path):
            for line in open(self.path):
                try: self.chain.add(json.loads(line))
                except ValueError as e: print("skipped stored block:", e)

    def send(self, w, **m):
        if not w.is_closing():
            if w.transport.get_write_buffer_size() > 32_000_000: w.close()
            else: w.write(canon(m) + b"\n")

    def broadcast(self, skip=None, **m):
        for w in list(self.peers):
            if w is not skip: self.send(w, **m)

    def locator(self):
        m, i, step, out = self.chain.main, len(self.chain.main) - 1, 1, []
        while i > 0:
            out.append(m[i]); i -= step
            if len(out) >= 10: step *= 2
        return out + [m[0]]

    def pending(self):
        """State after applying the mempool, used to validate new transactions."""
        s = State(); s.bal, s.nonce = dict(self.chain.state.bal), dict(self.chain.state.nonce)
        s.supply = self.chain.state.supply
        return s

    def refill(self, txs):
        self.pool, s = {}, self.pending()
        burn = address(bytes(32))  # scratch fee recipient for simulation only
        for tx in sorted(txs, key=lambda t: t["nonce"]):
            try:
                s.apply(MAX_SUPPLY // REWARD + 2, burn, [tx], self.chain.id)
                self.pool[sha(canon(tx))] = tx
            except ValueError: pass

    def add_tx(self, tx, source=None):
        check_tx(tx, self.chain.id)
        tid = sha(canon(tx))
        if tid in self.pool: return
        need(len(self.pool) < 5000, "mempool full")
        self.refill([*self.pool.values(), tx])
        need(tid in self.pool, "bad nonce or insufficient funds")
        self.broadcast(source, t="tx", tx=tx)

    def add_block(self, block, source=None):
        old = list(self.chain.main)
        if not self.chain.add(block): return
        with open(self.path, "a") as f: f.write(canon(block).decode() + "\n")
        now = set(self.chain.main)
        dropped = [t for h in old if h not in now for t in self.chain.blocks[h]["block"]["txs"]]
        self.refill([*dropped, *self.pool.values()])
        if self.chain.tip == block_hash(block):
            print(f"NHC height {block['header']['height']}  supply {self.chain.state.supply / COIN:,.0f} NHC")
        self.broadcast(source, t="block", block=block)

    def handle(self, m, w):
        t = m["t"]
        if t == "hello":
            need(m["chain"] == self.chain.id, "different chain")
            if m["port"]: self.known.add(f"{w.get_extra_info('peername')[0]}:{int(m['port'])}")
            self.send(w, t="getpeers"); self.send(w, t="getblocks", locator=self.locator())
            for tx in list(self.pool.values())[:1000]: self.send(w, t="tx", tx=tx)
        elif t == "getpeers": self.send(w, t="peers", peers=random.sample(list(self.known), min(20, len(self.known))))
        elif t == "peers":
            for p in m["peers"][:20]:
                if len(self.known) < 500: self.known.add(str(p))
        elif t == "getblocks":
            main = self.chain.main
            index = {h: i for i, h in enumerate(main)}
            start = next((index[h] for h in m["locator"][:100] if h in index), 0)
            if m["locator"][0] in self.chain.blocks and m["locator"][0] not in index:
                start = next((index[h] for h in m["locator"][1:100] if h in index), 0)
            chunk = main[start + 1:start + 51]
            for h in chunk: self.send(w, t="block", block=self.chain.blocks[h]["block"])
            if chunk and start + 51 < len(main): self.send(w, t="more", last=chunk[-1])
        elif t == "more": self.send(w, t="getblocks", locator=[m["last"], *self.locator()])
        elif t == "block":
            try: self.add_block(m["block"], w)
            except ValueError as e:
                if str(e) != "orphan": raise
                self.send(w, t="getblocks", locator=self.locator())
        elif t == "tx": self.add_tx(m["tx"], w)
        elif t == "query":
            a, s = m["address"], self.chain.state
            queued = sum(address(bytes.fromhex(x["pub"])) == a for x in self.pool.values())
            self.send(w, t="account", chain=self.chain.id, balance=s.bal.get(a, 0), nonce=s.nonce.get(a, 0) + queued)
        elif t == "submit":
            try: self.add_tx(m["tx"]); self.send(w, t="result", ok=True, info=sha(canon(m["tx"])))
            except ValueError as e: self.send(w, t="result", ok=False, info=str(e))

    async def serve(self, r, w, addr=None):
        if len(self.peers) >= 64: return w.close()
        self.peers[w] = addr
        self.send(w, t="hello", chain=self.chain.id, port=self.a.port)
        try:
            while line := await r.readline():
                self.handle(json.loads(line), w)
                await w.drain()
                await asyncio.sleep(0)
        except Exception as e: print("peer dropped:", e)
        finally: self.peers.pop(w, None); w.close()

    async def connect(self):
        tasks = set()
        while True:
            for p in random.sample(list(self.known), len(self.known)):
                if len(self.peers) >= 8: break
                if p in self.peers.values(): continue
                try:
                    host, port = p.rsplit(":", 1)
                    r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port), limit=2**20), 5)
                    task = asyncio.create_task(self.serve(r, w, p)); tasks.add(task)
                    task.add_done_callback(tasks.discard)
                except Exception: pass
            self.broadcast(t="getblocks", locator=self.locator())
            await asyncio.sleep(15)

    async def mine(self):
        def search(b):
            target = int(b["header"]["target"], 16)
            for _ in range(8):
                if pow_value(b["header"]) <= target: return True
                b["header"]["nonce"] += 1
        while True:
            if time.time() < self.chain.genesis["timestamp"]:
                await asyncio.sleep(1); continue
            b = self.chain.candidate(self.a.mine, list(self.pool.values())[:MAX_TXS])
            b["header"]["nonce"] = random.getrandbits(48)
            if await asyncio.to_thread(search, b):
                try: self.add_block(b)
                except ValueError as e: print("mined block rejected:", e)

    async def run(self):
        server = await asyncio.start_server(self.serve, self.a.host, self.a.port, limit=2**20)
        jobs = [self.connect(), server.serve_forever()]
        if self.a.mine:
            need(valid_address(self.a.mine), "invalid mining address")
            jobs.append(self.mine())
        await asyncio.gather(*jobs)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--genesis", default="genesis.json"); p.add_argument("--data", default="data")
    p.add_argument("--host", default="0.0.0.0"); p.add_argument("--port", type=int, default=9333)
    p.add_argument("--peer", action="append", default=[], help="host:port")
    p.add_argument("--mine", help="reward address")
    asyncio.run(Node(p.parse_args()).run())
