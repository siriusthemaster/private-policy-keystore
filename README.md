# Private policy keystore

One authorization policy can control many stealth accounts without publishing the policy or linking the accounts. Each account stores only a salted commitment. A spend carries a Groth16 proof that the current policy approved that exact action.

## Run

Clone the repository with submodules, then run:

```bash
bash demo.sh
```

That command builds the prover, runs the local setup if the proving key is missing, and executes the demo on a local chain. It needs Go 1.27, Foundry with the Prague hardfork, and Python 3. If `pycryptodome` is missing, the command installs it.

## Numbers

Measured on an Intel Xeon Processor with 4 cores. These are local numbers.

| Item | Value |
| --- | --- |
| Proof | 576 bytes |
| Proving time, median of 7 runs after warmup | 7050 ms |
| Proving time range | 5993 to 8022 ms |
| Groth16 verification | 433300 gas |
| Private account spend | 531890 gas |

The proof is hiding. It is not hash-based, and a public spend with this verifier is not post-quantum.

## Limits

- The private path proves a depth-16 indexed tree kept by the store, not an Ethereum state branch. Depth 16 holds at most 65535 rotated policies.
- The policy is a fixed threshold encoding, and approval keys are EdDSA keys.
- Notes, EIP-8141, and EIP-8288 are not implemented.
- The trusted setup is local.
- A replaced policy can still spend for 64 blocks. An update takes effect at once.
- Spend, update, and guardian roles need disjoint keys.

This follows the draft ERC Private Policy Keystore at commit `b17f7a06bac755084d5754d37ee1e22674d8dd0a` of [ethereum/ERCs pull 2413](https://github.com/ethereum/ERCs/pull/2413), and the discussion in [Private account abstraction](https://ethresear.ch/t/private-account-abstraction/26517).
Choices the draft leaves open are in [protocol/docs/PARAMETERS.md](protocol/docs/PARAMETERS.md).
Findings for the draft authors are in [protocol/docs/FINDINGS.md](protocol/docs/FINDINGS.md).
The full measurement note is [protocol/docs/MEASUREMENTS.md](protocol/docs/MEASUREMENTS.md).

## What works

- `PolicyStore` keeps `policyCommitments` and `nonces` with the draft encodings.
- An unset entry means the location key itself is the active commitment.
- A stealth account stores only `sender_policy_hash`.
- `AccountFactory.create` is idempotent and does not publish the derivation index.
- `createAndSpend` can deploy a funded counterfactual account and pay a relayer in the same call.
- A private spend proves indexed-tree membership, or low-leaf non-membership when the policy has never been written, and a k-of-n approval.
- When the public policy key is set, the proof takes the public path and reads the current store entry. Otherwise it takes the tree path.
- Each approval is an EdDSA signature over a digest of the sender commitment and the sighash.
- An update and the public escape hatch read the store directly.
- Guardian recovery can replace the policy when the guardians also hold the location secret.
- One rotation changes the commitment used by every account that shares the location key.
- A spend can pay a relayer. The fee, the fee recipient, and an expiry are bound into the sighash.
- A root stays valid while it is current, and for 64 blocks after it is replaced.

The demo creates three accounts under one policy, spends, pays a relayer, rotates the policy, uses the escape hatch, recovers with guardians, and recovers addresses from the secret after 2001 blocks, including a funded account that has not been deployed.

The proving key is about 210 MB and is not stored in git. A clean checkout regenerates it. The regenerated verifying key can differ from the committed one, because the local setup is not a ceremony.

## Leakage and anonymity set

A private spend publishes the account, the recipient, the amount, the calldata, the fee recipient, the fee amount, the expiry, the cited root, and `sender_policy_hash`.
It does not publish the policy, the signer keys, the salt, or the location key.

`sender_policy_hash` is unique per account because each account has its own salt.
Two spends do not share that hash.

The cited root is shared by every private spend that uses the same tree state.
If only one policy has ever been written, that root identifies the tree that contains it.
The anonymity set of a private spend is the set of accounts that could have produced a spend against that root.
With one policy in the store, that set is the accounts of that policy, not the whole chain.

The submitter pays gas from the submitting account.
That address is public and is not hidden by the proof.
A relayer can submit the spend. The account then pays the bound fee.

An update publishes the location key.
The escape hatch publishes the location key.
Salt stays inside the proof.
Every account that takes the escape hatch and reveals the same location key becomes linkable to the others that did the same.

Spends that cite the same root share that root.
A burst of spends from one policy, or a rotation followed at once by spends, gives an observer a timing link.
A wallet can reduce that link by not batching those actions together.

Inside the 64-block window, a spend against a pre-rotation root can still succeed.
The old policy therefore remains usable for spending until that root ages out.
An update itself is checked against the current store entry, so the right to rotate changes immediately.

A sender who wants to pay an account needs the account address and `sender_policy_hash`.
The factory derives the address from `sender_policy_hash` alone.

## What is simplified

- The private path proves a Poseidon2 indexed tree maintained by the store, not an Ethereum state branch.
- The policy is a fixed k-of-n encoding, not a LeanVM program.
- Approval keys are EdDSA keys on the BLS12-381 companion twisted Edwards curve, not leanSPHINCS.
- Notes are omitted.
- `MAX_ROOT_AGE` counts blocks.
- The trusted setup is local and is not a ceremony.
- Frame transactions, EIP-8272, and EIP-8288 are not implemented.
- Depth 16 caps the store at 65535 rotated policies.
- Spend, update, and guardian roles need disjoint keys.

## What proofs and tests do not cover

- They do not cover a production trusted setup, toxic-waste deletion, or a multi-party ceremony.
- They do not cover BN254, LeanVM, leanPCS, or a hash-based on-chain verifier.
- They do not cover Ethereum state-trie proofs, tree upgrades, or a missing policy-store account.
- They do not cover EIP-8141 frames, EIP-7702 delegation, or key retirement.
- They do not cover a relayer market, fee estimation, or replacement of a pending relayed transaction.
- They do not cover side channels in the prover, including proving time that depends on the machine.
- They do not cover a wallet that reuses a salt, publishes the secret, or submits an update from an account it wants to keep unlinked.
- They do not cover guardian recovery when the guardians do not hold the location secret. The draft commitment cannot be opened without that secret.
- They do not cover mainnet deployment, and they do not claim that a public spend with this verifier is post-quantum.
- Foundry tests that use an accepting verifier check contract guards only. The Groth16 verifier is exercised by the smoke test, the proof test, and the demo.
- Halmos checks the store and account guards with an accepting verifier, because the pairing verifier is outside that checker. Each check is repeated with the guard removed and must fail.
- The signature gadget rejects small-order keys. The circuit also requires every policy key to lie in the prime-order subgroup. It does not separately require the signature point R to lie in that subgroup.
- The host rejects the identity public key. The circuit does not separately reject that point, so a witness built outside the host helper could still include it.
- Two inserts that cite the same predecessor cannot both land. The later insert reverts and has to be retried with the predecessor read again.

## Tests

```bash
cd protocol
bash scripts/test.sh
bash scripts/halmos-mutation.sh
slither contracts --exclude-dependencies
```

`scripts/test.sh` sets the fuzz seed from the commit hash.
