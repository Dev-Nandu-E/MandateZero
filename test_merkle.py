"""RFC 6962 Merkle tree: roots, inclusion proofs, tamper evidence."""
import hashlib

from mandatezero.merkle import MerkleTree, leaf_hash, node_hash, verify_inclusion


def _alt_root(leaves):
    """Independent (naive recursive) root computation for cross-checking."""
    def build(items):
        n = len(items)
        if n == 1:
            return leaf_hash(items[0])
        k = 1 << ((n - 1).bit_length() - 1)
        while k * 2 >= n and k > 1:
            k >>= 1
        k = 1
        while k * 2 < n:
            k *= 2
        return node_hash(build(items[:k]), build(items[k:]))
    if not leaves:
        return hashlib.sha256(b"").digest()
    return build(leaves)


def test_domain_separation():
    data = b"hello"
    assert leaf_hash(data) != hashlib.sha256(data).digest()
    assert leaf_hash(data) == hashlib.sha256(b"\x00" + data).digest()
    assert node_hash(leaf_hash(b"a"), leaf_hash(b"b")) == hashlib.sha256(
        b"\x01" + leaf_hash(b"a") + leaf_hash(b"b")
    ).digest()


def test_empty_root():
    assert MerkleTree().root().hex() == hashlib.sha256(b"").hexdigest()


def test_all_inclusion_proofs_sizes_1_to_20():
    for n in range(1, 21):
        tree = MerkleTree()
        datas = [f"leaf-{i}:mandatezero".encode() for i in range(n)]
        for d in datas:
            tree.append(d)
        root = tree.root().hex()
        assert root == _alt_root(datas).hex(), f"root mismatch at n={n}"
        for i in range(n):
            lh = leaf_hash(datas[i]).hex()
            path = tree.inclusion_path(i)
            assert verify_inclusion(lh, i, n, path, root), f"proof failed n={n} i={i}"
            # tampered leaf data must not verify
            bad = leaf_hash(b"tampered:" + datas[i]).hex()
            assert not verify_inclusion(bad, i, n, path, root)
            # tampered proof hash must not verify
            bad_path = [dict(p) for p in path]
            if bad_path:
                bad_path[-1]["hash"] = "00" * 32
                assert not verify_inclusion(lh, i, n, bad_path, root)


def test_append_only_monotonic_roots():
    tree = MerkleTree()
    roots = []
    for i in range(10):
        tree.append(f"entry-{i}".encode())
        roots.append(tree.root().hex())
    # every append changes the root; older roots never reappear
    assert len(set(roots)) == 10
    # a historical leaf still proves against the CURRENT root with the current path
    assert verify_inclusion(
        leaf_hash(b"entry-0").hex(), 0, 10, tree.inclusion_path(0), roots[-1]
    )
    # a leaf that was never appended does not verify
    assert not verify_inclusion(
        leaf_hash(b"entry-99").hex(), 9, 10, tree.inclusion_path(9), roots[-1]
    )


def test_index_out_of_range():
    tree = MerkleTree()
    tree.append(b"only")
    try:
        tree.inclusion_path(5)
        assert False, "expected IndexError"
    except IndexError:
        pass
    assert not verify_inclusion(leaf_hash(b"x").hex(), 5, 1, [], tree.root().hex())
