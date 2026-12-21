//// @hidden

use aiken/cbor
use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{Signature, VerificationKeyHash}
use aiken_design_patterns/global_bits
use aiken_design_patterns/parameter_validation.{apply_prehashed_param_2}
use cardano/address.{Address, VerificationKey}
use cardano/assets.{PolicyId}
use cardano/certificate.{Certificate}
use cardano/transaction.{Output, Transaction}

// Regenerate this prefix whenever the compiled `revocation_bit` changes.
// Apply two distinct 28-byte hashes to the validator in the blueprint and
// keep the bytes before the first hash in the single-CBOR encoding.
const revocation_bit_prefix: ByteArray =
  #"5903a6010100332229800aba2aba1aab9faab9eaab9dab9a9bae0039bae0024888888896600264646644b30013370e900318041baa0018cc004c024dd5000cdc3a4001300c300c300c300c300c300937546016009370e9001244453001375a601e009300f3010004acc004c00cc030dd50034566002601a6ea801a29345900e45900b4dd61807980818081808001488888c8cc004004018896600200300589919912cc004c03400a2b30013375e6032602e6ea800c0262600c00313300500500140551598009805801456600266ebcc064c05cdd5001804c4c01c00626600a00a00280aa2b30013370e9002001456600330013375e6032602e6ea800c02694294501544cc0140140062c80aa2b30013370e9003001456600330013375e6032602e6ea800c02694294501544cc0140140062c80aa2b30013370e9004001456600330013375e6032602e6ea800c02694294501544cc0140140062c80aa2b30013370e9005001456600330013375e6032602e6ea800c02694294501544cc0140140062c80aa2b30013370e9006001456600330013375e6032602e6ea800c02694294501544cc0140140062c80aa2b30013370e9009001456600330013375e6032602e6ea800c02694294501544cc0140140062c80aa2b30013370e900a001456600330013375e6032602e6ea800c02694294501544cc0140140062c80aa2b30013370e900700144cc01401400626600a00a00280a9015202a405480a9015202a405480a9015180a1baa0013018002301600140553758601e0049111114c004888a600200900389801000c9a4c803246530011330010050128a50899800802808a0042232330010010032259800800c528456600266e3cdd7180d000801c528c4cc008008c06c005016203298091baa0054889660026018003132598009805980b1baa0018cc0040160031693496600264b3001002800c4c966002601c60326ea8006266ebcc070c068dd50008024009018180d801203414a114a319800800c00a0092225003401480b1006459015180c180b1baa0088acc004c028006264b3001300b3016375400319800802c0062d29800800c00a0092225002401525980099baf301a00100a8cc004c06c0060050049112800a00a8b202c40191640546030602c6ea80222c80a101408b200e30090013009300a001300900130053754013149a26cac801898011e581c"

/// The issuer applies `revocation_bit` to the issuer and investor key hashes
/// and signs (policy, investor, bit hash) once off-chain. The investor can
/// reuse this approval to buy one share per ADA until the issuer revokes it.
/// The policy verifies on-chain that the unset proof uses the `revocation_bit`
/// instance for this issuer and the investor receiving the shares.
validator fund_shares(issuer: crypto.VerificationKey, fund: Address) {
  mint(approval: Signature, own_policy: PolicyId, tx: Transaction) {
    let Transaction { certificates, outputs, mint, .. } = tx

    let bit_hash <- global_bits.validate_unset_at(certificates, 0)

    expect [payment, receipt, ..] = outputs
    let Output { address, value: deposit, .. } = payment
    let Output { address: recipient, value: payout, .. } = receipt
    expect VerificationKey(investor) = recipient.payment_credential

    // The investor's payment credential already contains the key hash.
    expect
      bit_hash == apply_prehashed_param_2(
        version: 3,
        prefix: revocation_bit_prefix,
        param_0: crypto.blake2b_224(issuer),
        param_1: investor,
      )

    expect [Pair("SHARE", shares)] = assets.tokens(mint, own_policy)
      |> dict.to_pairs

    and {
      address == fund,
      assets.expect_lovelace_of(deposit) == shares * 1_000_000,
      assets.expect_quantity_of(payout, own_policy, "SHARE") == shares,
      crypto.verify_ed25519_signature(
        issuer,
        cbor.serialise((own_policy, investor, bit_hash)),
        approval,
      ),
    }
  }

  else(_) {
    fail
  }
}

/// This example relies on post-Conway rules that require this script to run
/// whenever its stake credential is registered. Only the issuer can revoke
/// approval with a standalone registration.
///
/// The investor can prove the bit is unset by registering and immediately
/// unregistering it. Once the bit is set, the ledger rejects that registration.
validator revocation_bit(
  issuer: VerificationKeyHash,
  investor: VerificationKeyHash,
) {
  publish(_redeemer: Void, certificate: Certificate, tx: Transaction) {
    let Transaction { certificates, extra_signatories, .. } = tx

    let select <- global_bits.bit_publish_handler(certificate, certificates)
    select(
      fn() { list.has(extra_signatories, issuer) },
      fn() { False },
      fn() { list.has(extra_signatories, investor) },
    )
  }

  else(_) {
    fail
  }
}
