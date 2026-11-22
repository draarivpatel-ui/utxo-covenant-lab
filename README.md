# UTXO Covenant Lab

A local workbench for writing and attacking Bitcoin Cash covenant scripts. It ships a deterministic CashVM style interpreter with transaction introspection and CashTokens fields, a script assembler and disassembler, pure JavaScript SHA-256, SHA-1, RIPEMD-160, HMAC-SHA256 and secp256k1 ECDSA, and five covenant templates with adversarial fixture batteries.

**Live demo:** [https://aariv.me/utxo-covenant-lab/](https://aariv.me/utxo-covenant-lab/)

## Workbench

- Choose a covenant template: a rate limited vault, a constant product pool, a crowdfund with refunds, a CashToken minting baton, or an oracle attested escrow.
- Edit the locking script in assembler form and see the compiled bytes, size, operation and signature operation counts update live.
- Load an adversarial fixture, edit its unlocking script and transaction fields (locktime, sequence, input and output values, token amount, output bytecode), and evaluate the spend.
- Read the per instruction trace: opcode, source script, stack contents, altstack and whether the containing branch was executing.
- Run the whole fixture battery to check that valid spends pass and every attack variant fails.

## Templates

Each template lists its attack surface as fixtures with expected outcomes, so a regression in the interpreter or the covenant shows up as an unexpected result:

- **vault**: rate limited withdrawals must keep the covenant bytecode and a floor on output value, wait for locktime, and carry the owner key hash. A clawback key bypasses the wait.
- **amm**: a constant product pool requires `x * y >= K`, keeps the covenant bytecode and pool balance, and requires the liquidity provider key hash.
- **crowdfund**: pledges must aggregate to the target in a continuing covenant with the campaign key; refunds open after the expiry locktime under the contributor key.
- **baton**: a CashToken covenant keeps the category and NFT commitment, can mint but never burn the fungible amount, keeps the covenant bytecode, and requires the minter key hash.
- **oracle**: an escrow settles only on a `OP_CHECKDATASIGVERIFY` attestation from the pinned oracle key; the covenant parses the attested price out of the signed message with `OP_SPLIT` and `OP_BIN2NUM` and routes to the seller or buyer refund key.

## Interpreter scope

Consensus style bounds: 10,000 byte scripts, 520 byte pushed elements, 1,000 combined stack and altstack items, 201 non push operations, 8 byte script numbers, balanced conditionals, rejected negative shifts and truncated pushes, and a configurable step limit (default 4,000). Scripts in non executed branches are still scanned for conditional balance but never touch the stack.

## Run and verify

Node 18 or newer, without installing packages.

```bash
npm test
python3 -m http.server 8000
```

Open the server URL. The page is all classic scripts and also runs from `file://`. All evaluation stays local; fonts are self hosted with their license in `fonts/OFL.txt`.

## Files

- `src/crypto.js` hashing and secp256k1 signing and verification.
- `src/opcodes.js` opcode tables, script numbers, bytecode parser, assembler and disassembler.
- `src/vm.js` the deterministic interpreter and transaction model.
- `src/templates.js` the five covenant templates and their fixture batteries.
- `src/studio.js`, `index.html`, `styles.css` the offline lab UI.
- `test/` regression, consensus, crypto vector, UI and hygiene suites.

MIT. See `LICENSE`.
