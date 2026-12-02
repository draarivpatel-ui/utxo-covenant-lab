# UTXO Covenant Lab

A local workbench for writing and attacking Bitcoin Cash covenant scripts. It ships a deterministic CashVM style interpreter with transaction introspection and CashTokens fields, a script assembler and disassembler, pure JavaScript SHA-256, SHA-1, RIPEMD-160, HMAC-SHA256 and secp256k1 ECDSA, a BIP-341 Taproot MAST explorer with live Merkle inclusion proofs, a BIP-141 weight and fee analyzer, a step by step script debugger with breakpoints, a SHA-256 audit exporter, and five covenant templates with adversarial fixture batteries.

**Live demo:** [https://aariv.xyz/utxo-covenant-lab/](https://aariv.xyz/utxo-covenant-lab/)

## Workbench

- Choose a covenant template: a rate limited vault, a constant product pool, a crowdfund with refunds, a CashToken minting baton, or an oracle attested escrow.
- Edit the locking script in assembler form and see the compiled bytes, size, operation and signature operation counts update live.
- Load an adversarial fixture, edit its unlocking script and transaction fields (locktime, sequence, input and output values, token amount, output bytecode), and evaluate the spend.
- Read the per instruction trace: opcode, source script, stack contents, altstack and whether the containing branch was executing.
- Run the whole fixture battery to check that valid spends pass and every attack variant fails.
- Build a Taproot MAST: edit up to eight tapscript leaves over a BIP-340 internal key, watch the binary TapLeaf and TapBranch tagged hash Merkle tree draw as SVG, click any leaf to highlight its inclusion path, read the control block and tweaked output key, and flip the tamper switch to see a forged leaf fail verification against the honest root.
- Compare spending costs with the BIP-141 analyzer: base bytes, witness bytes, weight units and virtual bytes side by side for Legacy P2SH, SegWit P2WSH, Taproot script path and Taproot key path, with a sat per vByte fee slider and per input and per output counts.
- Debug a spend step by step: move forward and back through every recorded stack state, double click a trace row to set a breakpoint, run to the next breakpoint, or scrub the slider.
- Export a deterministic audit bundle: canonical JSON of the scripts, verdict, fixture and trace digest plus a plain text hex report, sealed with a pure JavaScript SHA-256 checksum.
- Run the in page self test battery covering the SHA-256 vectors, BIP-341 tagged hashes, control block encoding, MAST tamper detection, BIP-141 formulas, covenant acceptance and audit determinism.
- Bookmark the whole workbench state (template, scripts, transaction fields, MAST leaves, selected leaf, fee rate, trace step) in the URL hash and restore it on load.

## Templates

Each template lists its attack surface as fixtures with expected outcomes, so a regression in the interpreter or the covenant shows up as an unexpected result:

- **vault**: rate limited withdrawals must keep the covenant bytecode and a floor on output value, wait for locktime, and carry the owner key hash. A clawback key bypasses the wait.
- **amm**: a constant product pool reads real input and output reserves from token amount, value and mutable NFT commitment state, requires the output product not to fall below the input product, keeps the covenant bytecode and pool NFT capability, and requires the liquidity provider key hash.
- **crowdfund**: pledges must aggregate to the target in a continuing covenant with the campaign key; refunds open after the expiry locktime under the contributor key.
- **baton**: a CashToken covenant keeps the category and NFT commitment, can consolidate but never burn the fungible amount held by the baton, keeps the covenant bytecode, and requires the minter key hash.
- **oracle**: an escrow settles only on a `OP_CHECKDATASIGVERIFY` attestation from the pinned oracle key; the covenant parses the attested price out of the signed message with `OP_SPLIT` and `OP_BIN2NUM` and routes to the seller or buyer refund key.

## Interpreter scope

Consensus style bounds: 10,000 byte scripts, 520 byte pushed elements, 1,000 combined stack and altstack items, 201 non push operations, 8 byte script numbers, balanced conditionals, push-only unlocking scripts, exactly one truthy final stack item, BIP112 sequence checks, BCH BIP143 ForkID signature preimages with CashTokens serialization, CashTokens fungible and NFT capability conservation, capability-aware token category introspection, rejected negative shifts and truncated pushes, and a configurable step limit (default 4,000). Scripts in non executed branches are still scanned for conditional balance but never touch the stack.

Shift opcode scope: the legacy names OP_LSHIFT and OP_RSHIFT at 0x98/0x99 are an educational arithmetic model retained by this lab, not the CashTokens era consensus behavior at those bytes. Current BCH arithmetic shifts are OP_LSHIFTNUM and OP_RSHIFTNUM at 0x8d/0x8e, while post-upgrade binary shifts use 0x98/0x99.

## Run and verify

Node 18.1.0 or newer, without installing packages.

```bash
npm test
python3 -m http.server 8000
```

The suite is 445 tests, all passing: crypto and BIP-341 vectors, opcode and consensus bounds, template fixtures, Taproot trees and control blocks, BIP-141 weight math, audit determinism, debugger helpers, bookmarking, UI and hygiene checks.

Open the server URL. The page is all classic scripts and also runs from `file://`. All evaluation stays local; fonts are self hosted with their license in `fonts/OFL.txt`.

## Files

- `src/crypto.js` hashing and secp256k1 signing and verification.
- `src/opcodes.js` opcode tables, script numbers, bytecode parser, assembler and disassembler.
- `src/vm.js` the deterministic interpreter and transaction model.
- `src/templates.js` the five covenant templates and their fixture batteries.
- `src/taproot.js` BIP-341 tagged hashes, TapLeaf and TapBranch Merkle trees, inclusion proofs, control blocks and x-only key tweaking.
- `src/fees.js` BIP-141 base and witness byte accounting, weight units, virtual bytes and fee profiles.
- `src/audit.js` canonical audit bundles, SHA-256 checksums, trace digests, breakpoint helpers and URL hash bookmarks.
- `src/selftests.js` the in page self test battery.
- `src/studio.js`, `index.html`, `styles.css` the offline lab UI.
- `test/` regression, consensus, crypto vector, Taproot, fee, audit, UI and hygiene suites.

MIT. See `LICENSE`.
