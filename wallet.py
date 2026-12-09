"""new | balance ADDRESS | send TO AMOUNT --fee F   (add --node host:port, --key file)"""
import argparse, getpass, json, os, socket
from decimal import Decimal
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chain import *

def raw_pub(k): return k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)

def units(s):
    v = Decimal(s) * COIN
    need(v > 0 and v == int(v), "amount must be positive, max 8 decimals")
    return int(v)

def make_tx(key, chain_id, to, amount, fee, nonce):
    tx = {"chain": chain_id, "pub": raw_pub(key).hex(), "to": to, "amount": amount, "fee": fee, "nonce": nonce}
    tx["sig"] = key.sign(canon(tx)).hex()
    return tx

def ask(node, msg, reply):
    host, port = node.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=30) as s:
        s.sendall(canon(msg) + b"\n")
        for line in s.makefile("rb"):
            m = json.loads(line)
            if m["t"] == reply: return m
    raise SystemExit("no reply from node")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cmd", choices=["new", "balance", "send"]); p.add_argument("args", nargs="*")
    p.add_argument("--key", default="wallet.pem"); p.add_argument("--node", default="127.0.0.1:9333")
    p.add_argument("--fee", default="0.001"); a = p.parse_args()
    if a.cmd == "new":
        k, pw = Ed25519PrivateKey.generate(), getpass.getpass("Passphrase: ").encode()
        need(pw and pw == getpass.getpass("Repeat: ").encode(), "passphrases empty or different")
        pem = k.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.BestAvailableEncryption(pw))
        with os.fdopen(os.open(a.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f: f.write(pem)
        print(address(raw_pub(k)))
    elif a.cmd == "balance":
        need(len(a.args) == 1 and valid_address(a.args[0]), "give a valid address")
        m = ask(a.node, {"t": "query", "address": a.args[0]}, "account")
        print(Decimal(m["balance"]) / COIN, "NHC")
    else:
        need(len(a.args) == 2 and valid_address(a.args[0]), "usage: send TO AMOUNT")
        k = S.load_pem_private_key(open(a.key, "rb").read(), getpass.getpass("Passphrase: ").encode())
        m = ask(a.node, {"t": "query", "address": address(raw_pub(k))}, "account")
        tx = make_tx(k, m["chain"], a.args[0], units(a.args[1]), units(a.fee), m["nonce"])
        r = ask(a.node, {"t": "submit", "tx": tx}, "result")
        print("sent" if r["ok"] else "rejected", r["info"])

if __name__ == "__main__": main()
