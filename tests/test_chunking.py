"""Check the public chunk manifest against independent SHA-256 digests."""

import hashlib

import pytest

from pipernet import chunk_to_cids


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b"", []),
        (b"ab", [b"ab"]),
        (b"abcdef", [b"abc", b"def"]),
        (b"abcdefabc!", [b"abc", b"def", b"abc", b"!"]),
    ],
    ids=["empty", "short", "exact-boundary", "repeated-with-tail"],
)
def test_chunk_to_cids_preserves_positions(payload, expected):
    chunks, cids = chunk_to_cids(payload, chunk_size=3)

    assert chunks == expected
    assert cids == [hashlib.sha256(part).hexdigest() for part in expected]
