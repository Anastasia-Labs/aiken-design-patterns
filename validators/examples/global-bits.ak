//// @hidden

use aiken/cbor
use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{Signature, VerificationKeyHash}
use aiken_design_patterns/global_bits
use cardano/address.{Address, Script, VerificationKey}
use cardano/assets.{PolicyId}
use cardano/certificate.{Certificate, RegisterCredential, UnregisterCredential}
use cardano/transaction.{Output, Transaction}

/// The issuer applies `revocation_bit` to the issuer and investor key hashes
/// and signs (policy, investor, bit hash) once off-chain. The investor can
/// reuse this approval to buy one share per ADA until the issuer revokes it.
validator fund_shares(issuer: crypto.VerificationKey, fund: Address) {
  mint(approval: Signature, own_policy: PolicyId, tx: Transaction) {
    let Transaction { certificates, outputs, mint, .. } = tx

    // Start with the certificate pair. The bit's unregistration handler
    // checks the preceding registration and the investor's signature.
    expect [_, proof, ..] = certificates
    expect UnregisterCredential { credential: Script(bit_hash), .. } = proof

    expect [payment, receipt, ..] = outputs
    let Output { address, value: deposit, .. } = payment
    let Output { address: recipient, value: payout, .. } = receipt
    expect VerificationKey(investor) = recipient.payment_credential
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

/// In Dijkstra, the issuer revokes approval with a standalone registration.
/// Every unregistration requires a fresh registration immediately before it,
/// which the ledger rejects once the bit is set.
validator revocation_bit(
  issuer: VerificationKeyHash,
  investor: VerificationKeyHash,
) {
  publish(_redeemer: Void, certificate: Certificate, tx: Transaction) {
    let Transaction { certificates, extra_signatories, .. } = tx
    when certificate is {
      RegisterCredential { .. } -> or {
          list.has(extra_signatories, issuer),
          global_bits.register_to_prove_not_registered(
            certificate,
            certificates,
          ),
        }
      UnregisterCredential { .. } -> and {
          list.has(extra_signatories, investor),
          global_bits.unregister_to_prove_not_registered(
            certificate,
            certificates,
          ),
        }
      _ -> False
    }
  }

  else(_) {
    fail
  }
}
