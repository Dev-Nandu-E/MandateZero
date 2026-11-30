"""Append-only Merkle Tree per RFC 6962 (Certificate Transparency).

Domain separation (critical for unambiguity):
    leaf hash = SHA-256(0x00 || leaf_data)
    node hash = SHA-256(0x01 || left || right)
    empty-tree root = SHA-256("")          # RFC 6962 §2.1.1

Inclusion proofs are generated bottom-up with explicit sibling positions so a
verifier (including the browser-side JS auditor) can replay them with a plain
SHA-256 — no trust in the server required.
"""
from __future__ import annotations

import hashlib


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(data: bytes) -> bytes:
    return _h(b"\x00" + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)


def _pow2_lt(n: int) -> int:
    """Largest power of two strictly less than n (RFC 6962 split point)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


class MerkleTree:
    def __init__(self) -> None:
        self._leaves: list[bytes] = []

    def __len__(self) -> int:
        return len(self._leaves)

    def append(self, data: bytes) -> int:
        """Append raw leaf data; returns the leaf index."""
        self._leaves.append(data)
        return len(self._leaves) - 1

    def root(self) -> bytes:
        n = len(self._leaves)
        if n == 0:
            return _h(b"")
        if n == 1:
            return leaf_hash(self._leaves[0])
        k = _pow2_lt(n)
        return node_hash(self._subroot(0, k), self._subroot(k, n))

    def _subroot(self, lo: int, hi: int) -> bytes:
        n = hi - lo
        if n == 1:
            return leaf_hash(self._leaves[lo])
        k = _pow2_lt(n)
        return node_hash(self._subroot(lo, lo + k), self._subroot(lo + k, hi))

    def inclusion_path(self, index: int) -> list[dict]:
        """Bottom-up sibling path: [{'position': 'left'|'right', 'hash': hex}, ...].

        'position' is the sibling's side: 'right' => r = NODE(r || sib),
        'left' => r = NODE(sib || r).
        """
        if index < 0 or index >= len(self._leaves):
            raise IndexError(index)
        return self._path(index, 0, len(self._leaves))

    def _path(self, idx: int, lo: int, hi: int) -> list[dict]:
        n = hi - lo
        if n == 1:
            return []
        k = _pow2_lt(n)
        if idx - lo < k:
            return self._path(idx, lo, lo + k) + [
                {"position": "right", "hash": self._subroot(lo + k, hi).hex()}
            ]
        return self._path(idx, lo + k, hi) + [
            {"position": "left", "hash": self._subroot(lo, lo + k).hex()}
        ]


def verify_inclusion(
    leaf_hash_hex: str, index: int, tree_size: int, path: list[dict], root_hex: str
) -> bool:
    """Replay an inclusion path against the signed tree head. Fail-closed."""
    if index < 0 or index >= tree_size:
        return False
    r = bytes.fromhex(leaf_hash_hex)
    for step in path:
        sib = bytes.fromhex(step["hash"])
        if step["position"] == "right":
            r = node_hash(r, sib)
        else:
            r = node_hash(sib, r)
    return r.hex() == root_hex
