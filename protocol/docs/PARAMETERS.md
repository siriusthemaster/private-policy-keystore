# Parameters and choices

This reference follows the draft ERC Private Policy Keystore at commit
`b17f7a06bac755084d5754d37ee1e22674d8dd0a` of
https://github.com/ethereum/ERCs/pull/2413 (`ERCS/erc-9999.md`).
The draft authors are Vitalik Buterin and Nicolas Consigny.
Where the draft leaves a value open, this file records the choice.

## Draft values that are still TBD

| Draft name | Draft value | Choice in this reference |
| --- | --- | --- |
| `POLICY_STORE_ADDRESS` | TBD | The locally deployed `PolicyStore`. The update sighash uses that address. |
| `POLICY_KEYSTORE_PROGRAM` | TBD | A fixed 328-byte policy, hashed with keccak256. This is not a LeanVM program. |
| `LEANVM_VERIFICATION_ADDRESS` | TBD | Not used. Verification goes through `PolicyVerifier`, whose identifier is the runtime code hash of the generated verifier. |
| `MAX_ROOT_AGE` | 64 slots, placeholder | 64 blocks on the local chain. A root stays valid while it is current, and for 64 blocks after it is replaced. |

## Proof system

The draft expects a LeanVM proof verified through leanPCS.
The leanPCS draft states that version 1 of that commitment scheme is not zero knowledge.
This reference does not call such a proof zero knowledge.

The Ethereum Foundation warned on 6 December 2026 that BN254 should be treated as insecure:
https://blog.ethereum.org/2026/12/06/bn254-security-warning
This reference does not use BN254.

The working proof is Groth16 over BLS12-381, generated with gnark v0.17.0 and verified on chain with the EIP-2537 precompiles.
Groth16 is zero knowledge and hiding.
It is pairing-based, it uses a trusted setup generated locally for this circuit, and it is not post-quantum.
Spending on a public network with this verifier is not post-quantum.

`PolicyVerifier.verifierId()` is `address(inner).codehash` of the generated Groth16 verifier.
That bytecode embeds the verifying key, so a new setup changes the identifier.
The circuit requires the last 32 bytes of the policy to equal that identifier, and the identifier is a public input supplied by the contract.

Migration is not automatic.
Each account stores the verifier address it was created with.
Rotating the policy identifier does not change the verifier that account calls.
A new proof system needs a new verifier deployment and new accounts, or an account upgrade that this reference does not implement.

## Approval

Approval is an EdDSA signature, not knowledge of a hash preimage.
Each signer signs independently.
The prover is given the signatures and the public keys.
It is not given the signing keys.

The curve is the twisted Edwards curve whose base field is the BLS12-381 scalar field, which is the curve gnark uses for in-circuit EdDSA on BLS12-381.
The signature hash is MiMC over that field.
The signed message is `MiMC(domain, senderHi, senderLo, sighashHi, sighashLo)`.
The domain is the ASCII string `PPK_EDDSA_V1` interpreted as an integer, `0x50504b5f45444453415f5631`.

A hash-based signature was measured and rejected for this circuit.
One EdDSA verification compiled to 7838 constraints.
One WOTS+ verification with w=16, a 256-bit digest, and 67 Poseidon2 chains compiled to 958368 constraints.
A reusable policy key would also need explicit one-time or few-time state.
This reference does not implement that state.

The circuit requires every policy public key to lie in the prime-order subgroup.
gnark EdDSA otherwise accepts a mixed-order key, and one secret could then occupy two slots under two encodings.
The host prover also rejects a public key outside the subgroup.
The signature point R is checked to be on the curve, and S is checked to be below the subgroup order.

## Policy encoding

The draft leaves the policy program open.
This reference uses one encoding for a k-of-n policy with an optional guardian set.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | version, must be 1 |
| 1 | 1 | kind: 0 for spend and update keys only, 1 when guardians may recover |
| 2 | 1 | spend threshold |
| 3 | 1 | update threshold |
| 4 | 1 | guardian threshold |
| 5 | 1 | spend key count, at most 3 |
| 6 | 1 | update key count, at most 3 |
| 7 | 1 | guardian key count, at most 3 |
| 8 | 96 | three spend public keys, 32-byte compressed Edwards points |
| 104 | 96 | three update public keys |
| 200 | 96 | three guardian public keys |
| 296 | 32 | verifier identifier |

Unused key slots are zero.
Used key slots are nonzero.
The same compressed key cannot appear twice among the used slots.
Spend, update, and guardian roles therefore need disjoint keys.

The program hash is `keccak256(policyBytes)`.
The location key before any rotation is `keccak256(secret || programHash)`, matching the draft rule `A = keccak256(secret, defaultPolicy)` when `defaultPolicy` is the program hash.
After a rotation the location key stays `A`.
The stored commitment becomes `keccak256(secret || newProgramHash)`.

Each approval slot belongs to one policy key.
Slot i is key i of the active role.
A spend uses the spend keys.
An update uses the update keys.
A recovery update sets the recovery flag, uses the guardian keys, and is allowed only for kind 1.

## Commitment and salt

These encodings match the draft and the published vectors:

- `salt = keccak256(secret || bytes8(index))`
- `sender_policy_hash = keccak256(salt || A)`
- `sender_commitment = keccak256(bytes8(chainid) || address)` for an account
- draft update sighash = `keccak256(bytes8(chainid) || store || A || bytes8(nonce) || newCommitment)`

The published nonce encoding is 8 bytes, not 32.
`policyCommitments` is the first storage variable, so the slot of `A` is `keccak256(A || uint256(0))`.

`set` uses that draft update sighash.
It does not take a fee or an expiry.
A spend still binds both, because a relayer needs them.

## NULL values

The draft uses NULL for an omitted public field.
Encoding NULL as zero is unsound, because zero is a possible hash.
This reference uses public presence flags:

- `senderPolicyPresent = 0` means the sender policy hash is absent, and the public limbs must be zero
- `publicPath = 1` means the policy key and the stored commitment are public
- `isUpdate = 1` exactly when the sender policy hash is absent

The path is selected by the public policy key.
If that key is set, the proof must take the public path, the private policy key must equal the public key, and the root must be zero.
If that key is absent, the proof must take the tree path, and the public policy key and public policy hash must be zero.
The account and the store set these inputs.
Pull request comment 27 proposes the same selection rule for the draft.

A zero `sender_policy_hash` is rejected by the account constructor.
An update always takes the public path, because the store checks the current entry.

## Private membership

The draft proves a branch from a recent Ethereum state root to the store slot.
A keccak Merkle-Patricia branch inside this circuit is too large for a practical local proof.
The private path instead proves membership in a depth-16 indexed Poseidon2 tree maintained by `PolicyStore`.

The tree is indexed by the full 256-bit policy key.
Index 0 is a sentinel leaf with key 0.
A policy key of zero is rejected.
Two keys that share a prefix can both be inserted.
An unset policy is absent from the tree.
The proof opens the low leaf and shows that the policy key lies strictly between that leaf key and the leaf's successor, or that the successor is zero.
That keeps the draft default-policy rule: an unset entry means the location key itself is the active commitment.

- Leaf: `Compress(Compress(3, Compress(keyHi, keyLo)), Compress(Compress(nextHi, nextLo), Compress(valHi, valLo)))`
- Internal node: `Compress(left, right)`
- Empty subtree at level i: the repeated compression of zero
- A stored node of zero is treated as the empty subtree. A Poseidon2 output of zero is negligible.
- Path bits are taken from the least significant bit upward
- Hash: gnark-crypto Poseidon2-BLS12_381 with width 2, the default parameter set
- Capacity: depth 16 holds 65536 indexes, including the sentinel, so at most 65535 rotated policies. That cap is a demonstration limit of this reference.

The mapping remains the source of truth for updates and for the escape hatch.
Those paths read the current store entry, so a rotation takes effect immediately there.
A private spend reads a recent tree root, so a replaced policy can still spend until that root is older than `MAX_ROOT_AGE`.
The rotation window is the revocation delay.

An insert names the current low leaf.
If another insert lands before it and changes that leaf, the later insert reverts with `BadLowLeaf`.
The caller reads the predecessor again and retries.
The failed insert does not reserve the key.

The current root is valid with no checkpoint.
When a write replaces the root, the store records the replacement block.
The replaced root stays valid for 64 blocks after that replacement.

## Application sighash

The draft leaves the application sighash to the account or the privacy protocol.
This reference binds:

`keccak256("PPK_SPEND_V2" || bytes8(chainid) || account || recipient || amount || keccak256(calldata) || bytes8(nonce) || feeRecipient || feeAmount || bytes8(expiry))`

The domain string is encoded as a left-aligned `bytes32`.
The account nonce increments only after a successful proof.
The account pays the recipient and, when the fee amount is nonzero, the fee recipient.
A zero fee recipient with a nonzero fee is rejected.
An update uses the draft sighash and does not bind a fee.

## Other choices

- `set(A, A)` is rejected. Restoring the location key would restore the default policy, which the draft forbids by refusing a return to zero. The location key is the default commitment, so writing it back is the same restoration.
- `set` cannot write zero, matching the draft.
- The store has no owner.
- Anyone may submit `set` or a spend. The proof binds the action. The submitter's address is public.
- The escape hatch reveals the location key and reads the current store entry. Salt stays inside the proof. The policy bytes stay inside the proof.
- Spend keys, update keys, and guardian keys must be disjoint. The circuit rejects a compressed key that appears in two live slots.
- The host rejects the identity public key. The identity is in the prime-order subgroup, so the subgroup check alone would accept it.
- `AccountFactory.create` is idempotent. The account address depends on `senderPolicyHash` only. `createAndSpend` deploys a funded counterfactual account if needed and spends in the same call.
- Block number stands in for slot.
- A missing store entry is the zero mapping value, not a missing account. The store contract must exist.
- Notes are omitted.

## Guardian recovery

Guardians can replace the policy without the spend keys and without the update keys.
They cannot do it without the location secret.
The commitment is `keccak256(secret || programHash)`, so opening the current commitment requires the secret.

Guardians must hold:

- the guardian signing keys
- the location secret
- the current policy bytes
- the location key

They do not need the spend signing keys or the update signing keys.
A recovery that presents spend-key signatures is rejected.
A recovery proof built with the wrong location secret is rejected.

## Public inputs

The generated verifier takes 17 public inputs:

1. sender commitment, high and low 128-bit limbs
2. sighash, high and low limbs
3. root, high and low limbs
4. sender policy hash, high and low limbs
5. public policy key, high and low limbs
6. public policy hash, high and low limbs
7. verifier identifier, high and low limbs
8. sender policy present flag
9. public path flag
10. update flag

The account and the store recompute these inputs.
The sender does not supply them.
The generated verifier rejects a public input that is not reduced modulo the BLS12-381 scalar field.
