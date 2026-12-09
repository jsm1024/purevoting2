// D-30: the ballot is sealed in the browser with the election's public key: one ElGamal ciphertext per candidate with
// proofs (elgamal.ts); only the organizations together decrypt, and only the sums. (The earlier D-08 libsodium sealed
// box was removed on 2026-12-09; it is kept only at the sealedbox-baseline tag.)
import type { PublicElection } from "../api/types";
import { encryptBallot } from "./elgamal";
import { base64ToBytes, bytesToBase64 } from "./hashing";

/** returns the sealed ballot as standard base64 (core-api submitBallot.sealed_ballot); nullifier_hash = H(credential) */
export async function sealBallot(e: PublicElection, candidate_id: string, nullifier_hash: string): Promise<string> {
  if (e.ballot_scheme !== undefined && e.ballot_scheme !== "ELGAMAL_ED25519_V1") {
    throw new Error("지원하지 않는 투표 암호 방식이에요");
  }
  // candidates are numbered in candidate_id order (contracts/ballot-elgamal.md)
  const ids = e.candidates.map((c) => c.candidate_id).sort();
  const pk = base64ToBytes(e.public_key);
  return bytesToBase64(await encryptBallot(pk, e.election_id, nullifier_hash, ids.length, ids.indexOf(candidate_id)));
}
