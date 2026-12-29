# Measurements

These numbers come from local runs on an Intel Xeon Processor with 4 cores and 1 thread per core.
The reported clock was 2400 MHz.
They are not mainnet measurements.

## Proof

| Item | Value |
| --- | --- |
| Proof system | Groth16 over BLS12-381 |
| Constraints | 692506 |
| Public inputs | 17 |
| Proof size | 576 bytes |
| Circuit compile | 5.328 s |
| Local setup | 1 min 55.474 s |
| Setup wall time, including compile | 123.110 s |
| Proving key | 209919837 bytes |
| Constraint system | 64140300 bytes |
| Verifying key | 1552 bytes |
| Resident prover load | 40.459 s |
| Proving time, median of 7 runs after warmup | 7050 ms |
| Proving time range | 5993 to 8022 ms |
| Groth16 verification gas | 433300 |
| Private account spend gas | 531890 |

Circuit compile, local setup, and key sizes were measured when this circuit was set up.

The proving-time series used one private-spend request and a resident prover.
Five proofs were discarded as warmup.
The next seven proofs, in order, took 6907, 5993, 7050, 7291, 7328, 6881, and 8022 ms.

An earlier record on this same circuit reported resident proving times of 5443 to 6862 ms.
A later demo on the same circuit reported 15378 to 20137 ms.
The circuit and the constraint count did not change between those records.
The series above is the current measurement.
One further proof, taken while four busy loops occupied the four cores, took 13186 ms.
The following proof, after those loops stopped, took 7304 ms.
That loaded sample is slower than the quiet series and faster than the later 15378 to 20137 ms record.

## Store writes

| Item | Gas |
| --- | --- |
| One Poseidon2 compression | 24473 |
| `set` insert, accepting verifier | 1508219 |
| `set` update, accepting verifier | 793620 |
| `set` insert, real recovery proof | 1942382 |

The accepting-verifier figures measure the tree write and the storage write.
The real recovery figure also pays proof verification.

## Signature cost used to choose EdDSA

| Circuit | Constraints |
| --- | --- |
| One EdDSA verification, MiMC, BLS12-381 companion curve | 7838 |
| One WOTS+ verification, w=16, 67 Poseidon2 chains | 958368 |

The WOTS+ figure is a constraint count for a variable-length chain walk.
It is not a production WOTS+ implementation.
It is already larger than the whole policy circuit, and a WOTS+ key is not reusable.

## Demo outcome

The local demo created three accounts under one policy.
Two private spends succeeded, and the second paid a relayer.
A proof from account 0 was rejected by account 2.
One rotation changed the stored commitment.
The replaced root stayed usable immediately after the rotation.
After 65 further blocks, the replaced root was rejected.
The old policy could not prove against the new commitment.
The new policy spent, the escape hatch spent, and guardians rotated the same location again.
A guardian proof without the location secret was rejected.
Addresses were recovered from the secret after 2001 further blocks, including a funded account that had not been deployed, and a foreign secret did not recover them.

The committed setup produced verifier identifier
`0x9450f6d73d0599d634d76afcc265184e61ab56f12cb738beafb1640ea41c1ed4`.

## Fork recovery

`protocol/scripts/recovery-fork.sh` repeated the key recovery on a fork of Ethereum mainnet from `https://ethereum.publicnode.com`, pinned at block 26737212.
After 2001 mined blocks, the three deployed accounts and one funded undeployed account were recovered from the secret, and a foreign secret recovered an address with no code.
