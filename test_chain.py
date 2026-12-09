import time, pytest
from chain import *
from wallet import make_tx, raw_pub, Ed25519PrivateKey

KEY = Ed25519PrivateKey.generate()
ME, YOU = address(raw_pub(KEY)), address(bytes(32))

def new_chain(): return Chain({"seed": "test", "timestamp": int(time.time()) - 1000, "difficulty": 1})

def test_genesis_is_zero():
    c = new_chain()
    assert c.state.supply == 0 and c.state.bal == {} and subsidy(0) == 0

def test_blocks_pay_1000():
    c = new_chain()
    for n in (1, 2, 3):
        assert c.add(c.candidate(ME, []))
        assert c.state.bal[ME] == c.state.supply == n * 1000 * COIN

@pytest.mark.parametrize("height,coins", [(1, 1000), (1_234_567, 1000), (1_234_568, 899),
                                          (1_234_569, 0), (9_999_999, 0)])
def test_reward_plus_fees(height, coins):
    s = State(); s.bal[ME] = 10 * COIN
    s.supply = min(MAX_SUPPLY, (height - 1) * REWARD)
    before = s.supply
    s.apply(height, YOU, [make_tx(KEY, "x", ME, COIN, MIN_FEE, 0)], "x")
    assert s.bal[YOU] == coins * COIN + MIN_FEE
    assert s.supply - before == coins * COIN

def test_schedule_hits_cap_exactly():
    assert sum(subsidy(h) for h in range(1, 1_234_600)) == MAX_SUPPLY

def test_transfer_replay_and_low_fee():
    c = new_chain(); c.add(c.candidate(ME, []))
    tx = make_tx(KEY, c.id, YOU, 5 * COIN, MIN_FEE, 0)
    c.add(c.candidate(ME, [tx]))
    assert c.state.bal[YOU] == 5 * COIN
    for bad in (tx, make_tx(KEY, c.id, YOU, COIN, MIN_FEE - 1, 1), {**tx, "nonce": 1}):
        with pytest.raises(ValueError): c.state.apply(3, ME, [bad], c.id)

def test_heavier_branch_wins():
    a, b = new_chain(), new_chain()
    b.genesis, b.id = a.genesis, a.id
    b.blocks, b.main = {a.id: dict(a.blocks[a.id])}, [a.id]
    a.add(a.candidate(ME, []))
    branch = []
    for _ in range(3):
        branch.append(b.candidate(YOU, [])); b.add(branch[-1])
    for block in branch: a.add(block)
    assert a.tip == b.tip and a.state.bal.get(ME, 0) == 0 and a.state.supply == 3 * REWARD

def test_invalid_branch_is_discarded():
    c = new_chain()
    bad = c.candidate(ME, [make_tx(KEY, c.id, YOU, COIN, MIN_FEE, 0)])  # no funds
    with pytest.raises(ValueError): c.add(bad)
    assert c.tip == c.id and c.state.supply == 0 and len(c.blocks) == 1
