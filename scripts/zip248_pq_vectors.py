#!/usr/bin/env python3
"""Regenerate the amended ZIP 248 fixtures from the pinned Python companion.

Usage: python3 scripts/zip248_pq_vectors.py /path/to/zcash-test-vectors
The companion must be at 9442c6032b8693671c531b20ecddf5bbbbf4c43b.
Requires Python's standard library and rustfmt. No Rust digest output is read.
"""

import contextlib
import io
from pathlib import Path
import subprocess
import sys

SOURCE_REVISION = "9442c6032b8693671c531b20ecddf5bbbbf4c43b"
SPEC_REVISION = "a63a018340c2b7fd0c5e8022f6dc3603951764a8"


def main():
    source = Path(sys.argv[1]).resolve()
    if subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip() != SOURCE_REVISION:
        raise ValueError("unexpected companion revision")
    if subprocess.check_output(["git", "-C", str(source), "status", "--porcelain"], text=True):
        raise ValueError("companion checkout must be clean")
    sys.path.insert(0, str(source))
    from zcash_test_vectors import zip_0248 as fixed

    fixed.checked_nodes(fixed.generate())
    fixed.BRANCH_ID = 0x42E13092
    h, le, vector = fixed.h, fixed.le, fixed.vector
    empty_pq_effects = h(b"ZTxIdPqTrnspHash", b"\0\0")
    empty_pq_auth = h(b"ZTxAuthPqTrnHash")
    empty_pq_coins = h(b"ZTxPqSpentOutHsh")
    assert empty_pq_coins.hex() == "a75ca9c4c29a38765ce37eeae16602daa650c1b1e89c2b08373602761da37aa9"

    def transparent_effects(inputs, outputs, lock_time=fixed.LOCK_TIME):
        return h(
            b"ZTxIdTranspaH_v7",
            h(b"ZTxIdPrevoutHash", b"".join(p for p, _ in inputs))
            + h(b"ZTxIdSequencHash", b"".join(le(s, 4) for _, s in inputs))
            + h(b"ZTxIdOutputsHash", b"".join(le(v, 8, signed=True) + vector(s) for v, s in outputs))
            + empty_pq_effects
            + (le(lock_time, 4) if inputs else b""),
        )

    def transparent_auth(scripts):
        return h(
            b"ZTxAuthTransHash",
            b"".join(fixed.SIGHASH_INFO + vector(s) for s in scripts) + empty_pq_auth,
        )

    def signature_vectors(txid, values, scripts, contexts):
        amounts = h(b"ZTxTrAmountsHash", b"".join(le(v, 8, signed=True) for v in values))
        scriptkeys = h(b"ZTxTrScriptsHash", b"".join(vector(s) for s in scripts))
        nodes = {"txid-input": txid, "amounts": amounts, "scriptpubkeys": scriptkeys}
        for name, kind, context in contexts:
            nodes[name] = h(
                b"ZcashSigHash_v7_",
                b"\0" + txid + amounts + scriptkeys + empty_pq_coins
                + fixed.compact_size(kind) + b"\0" + context,
            )
        return nodes

    fixed.transparent_effects = transparent_effects
    fixed.transparent_auth = transparent_auth
    fixed.signature_vectors = signature_vectors

    def pq_nodes():
        def prevout(byte, index):
            return bytes([byte]) * 32 + le(index, 4)

        def coin(value, byte):
            return le(value, 8, signed=True) + b"\0\1" + bytes([byte]) * 32

        legacy = prevout(0x11, 2)
        pq_inputs = [(prevout(0x22, 4), 5), (prevout(0x33, 6), 7)]
        coins = [coin(4000, 0x44), coin(5000, 0x55)]
        pq_effects = h(
            b"ZTxIdPqTrnspHash",
            b"\2" + b"".join(p + le(s, 4) for p, s in pq_inputs) + b"\1" + coin(7000, 0x66),
        )
        effects = h(
            b"ZTxIdTranspaH_v7",
            h(b"ZTxIdPrevoutHash", legacy) + h(b"ZTxIdSequencHash", le(3, 4))
            + h(b"ZTxIdOutputsHash", le(4000, 8) + vector(b"\x51"))
            + pq_effects + le(8, 4),
        )
        pq_auth = h(b"ZTxAuthPqTrnHash", (b"\1\0" + vector(b"\x51")) * 2)
        auth = h(b"ZTxAuthTransHash", b"\1\0" + vector(b"\x51") + pq_auth)
        nodes = fixed.transaction(
            deltas=[(0, 0, 1000), (5, 0, -1000)],
            effects=[(0, 0, effects)], auth=[(0, 0, auth)],
        )
        spent = h(b"ZTxPqSpentOutHsh", b"".join(coins))
        nodes.update({"effects": effects, "pq-effects": pq_effects, "pq-auth": pq_auth,
                      "pq-spent": spent})
        common = (
            b"\0" + nodes["txid"]
            + h(b"ZTxTrAmountsHash", le(3000, 8))
            + h(b"ZTxTrScriptsHash", vector(b"")) + spent
        )
        nodes["legacy-signature"] = h(
            b"ZcashSigHash_v7_", common + b"\0\0"
            + legacy + le(3000, 8) + vector(b"") + le(3, 4) + le(0, 2),
        )
        for index, ((prev, sequence), spent_coin) in enumerate(zip(pq_inputs, coins)):
            nodes[f"pq-signature-{index}"] = h(
                b"ZcashSigHash_v7_", common + b"\0\0"
                + b"ZTxPqSigContext_" + prev + spent_coin + le(sequence, 4) + le(index, 2),
            )
        for kind in (2, 3, 4):
            nodes[f"binding-{kind}"] = h(b"ZcashSigHash_v7_", common + bytes([kind, 0]))
        return nodes

    sys.argv = ["regenerate", "-t", "rust"]
    out = Path(__file__).resolve().parent.parent / "zcash_primitives/src/transaction/tests/data/zip_0248"
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        nodes = [
            {"name": f"{fixture}.{node}", "digest": digest}
            for fixture, values in {**fixed.generate(), "pq-mixed": pq_nodes()}.items()
            for node, digest in values.items()
        ]
        fixed.render_tv(
            fixed.render_args(), "scripts/zip248_pq_vectors.py",
            (("name", "&'static str"), ("digest", "[u8; 32]")),
            sorted(nodes, key=lambda node: node["name"]),
        )
    text = (
        f"// ZIP 248 specification revision: {SPEC_REVISION}\n"
        "// Generated with scripts/zip248_pq_vectors.py.\n" + stream.getvalue()
    )
    formatted = subprocess.run(
        ["rustfmt", "--edition", "2021"], input=text,
        text=True, check=True, capture_output=True,
    ).stdout
    (out / "zip_0248.rs").write_text(formatted)


if __name__ == "__main__":
    main()
