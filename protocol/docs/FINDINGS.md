# Findings for the draft authors

This note is for the authors of ethereum/ERCs pull 2413, pinned at
`b17f7a06bac755084d5754d37ee1e22674d8dd0a`.
The pull request was rechecked on 29 December 2026.
It was still open, with the same head commit `b17f7a06bac755084d5754d37ee1e22674d8dd0a`, 3 commits, and 25 issue comments.
The conversation on that page has 27 comments, including the editor's number assignment and the author's reply.
Comment numbers below are those conversation numbers.
The latest comment was from 29 December 2026.
The editor suggestion on the pull request assigns number 8580.
The ethresear.ch thread was rechecked the same day. Its last post was still from 27 December 2026.

The useful result of this reference is a contract-level path that can be exercised before EIP-8288.
Measurements are in [MEASUREMENTS.md](MEASUREMENTS.md).
They are local numbers, not mainnet measurements.

## Already discussed

These points are already in the draft or in the pull request comments.
They are listed so a later reader can find the earlier discussion.

- NULL encoded as zero is unsound. See pull request comments 13 to 15, from mzf11125 and KBryan.
- The mapping slot is `KECCAK256(A, 0)`, not the raw policy key. See pull request comments 17, 18, and 21, from CruzMolina and Anirudh-712, and the matching note on the ethresear.ch thread.
- `MAX_ROOT_AGE` is the revocation delay for spending. The draft security considerations already say this.
- An unset entry is the default policy, so a spend needs no prior write. The draft rationale already says this.
- Opening a commitment `KECCAK256(secret, policy)` needs the secret. The draft security considerations already separate knowledge of the secret from knowledge of the signing keys.
- An account upgrade should use the update approval level. See pull request comments 25 and 26, from douglasborthwick-crypto and KBryan.

## Points from this reference

The proof has to hide the witness.
A LeanVM proof that publishes its witness is not enough for the privacy claim.
This reference uses Groth16 over BLS12-381 because that proof is hiding.
It is not hash-based, and a public spend with it is not post-quantum.

A hash-based backend could in principle prove the same statement.
Plonky3 has hiding commitments.
Pull request 2591, which masks the lookup terminals that broke zero knowledge, was still open and unmerged on 29 December 2026.
No hiding Plonky3 proof of this statement was produced here.
leanPCS version 1 is documented by its own draft as not zero knowledge.

The verifier identifier has to name the verifier the account actually calls.
khemiriwalid raised the identifier in pull request comment 22.
In this reference the identifier is the runtime code hash of the generated verifier.
Writing a new identifier into a policy does not change that verifier.
A new proof system needs a new deployment and new accounts, unless the account itself can change verifier.

The application sighash is left to the account.
A spend in this reference binds chain id, account, recipient, amount, calldata, nonce, fee recipient, fee amount, and expiry.
Without the fee fields, a relayer cannot be paid by a proof the owner already signed.
The update sighash stays the draft encoding.

The draft rationale says the escape hatch takes `policy_key` in the clear.
Salt stays a private input.
The ethresear.ch post describes the same hatch as revealing `(salt, H)`.
This reference follows the draft text.
Publishing salt as well is unnecessary for the check, because the proof already binds salt to `sender_policy_hash`.

Pull request comment 27 proposes that the third program check select its path from the public input.
If `policy_key_public` is not NULL, the check compares the private policy key and the stored commitment with those public values.
Otherwise the check uses the branch.
This reference already behaves that way.
The account and the store set the public inputs.
A set public policy key forces the public path, and the root must be zero.
An absent public policy key forces the tree path.
An update and the escape hatch both set the public policy key, so both read the current store entry.

Recovery from the secret alone has to find a funded address that has not been deployed yet.
The draft derives `salt = KECCAK256(secret, index)`, so a wallet can scan indexes.
A scan that looks only for code misses ETH sent to the counterfactual address.

## Deviations from the draft

| Draft | This reference |
| --- | --- |
| LeanVM program and leanPCS verifier | Fixed k-of-n policy and a Groth16 verifier |
| Merkle branch from an Ethereum state root | Depth-16 indexed Poseidon2 tree kept by the store |
| Recent-root frame and `MAX_ROOT_AGE` in slots | Local root, age counted in blocks |
| EIP-8141 and EIP-8288 | Ordinary calls on a local chain |
| leanSPHINCS or another policy-internal scheme | EdDSA on the BLS12-381 companion curve |
| Notes and accounts | Accounts only |
| Escape hatch reveals the policy key | Same, and salt stays private |

Depth 16 caps this store at 65535 rotated policies.
That cap is a demonstration limit.

## Wallet guidance

Send an update from an account that is not one of the accounts being protected.
The draft already warns that the submitter is tied to the location key.

Spends that cite the same root share that root in public.
Spending from many accounts of one policy in a short time, or rotating and then spending at once, gives an observer a timing link that the proofs themselves do not publish.
Waiting, and avoiding a burst of spends right after a rotation, reduces that link.
The size of the wait is a wallet choice.
This note does not assign a number to it.

A wallet that scans for accounts should treat a positive balance and no code as a funded account that still needs deployment.
`createAndSpend` lets a relayer deploy that account and submit the spend together.

## Hash-based proving

See the proof-system note above.
The honest conclusion is that a hash-based backend could prove this statement, and that no such hiding proof was built here.
