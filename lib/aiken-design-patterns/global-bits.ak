//// A script stake credential stores one bit in its registration status.
//// The bit is set while registered and unset while unregistered.
////
//// This pattern requires a post-Conway ledger that runs `publish` separately
//// for each registration and unregistration of the script credential.
//// Without that guarantee, someone could set the bit without authorization.
////
//// Registration requires an unregistered credential. Unregistration requires
//// a registered credential with a zero reward balance.
////
//// A withdrawal, even for zero Lovelace, requires a registered account and
//// runs its script's `withdraw` handler. The ledger applies withdrawals
//// before processing certificates in order, so the same transaction can
//// drain the rewards and clear the bit.
////
//// Pass the complete lists from the same transaction in ledger order.
//// The indexed proofs cover the state immediately before and after that
//// transaction's certificate processing.

use aiken/collection/list
use aiken/collection/pairs
use aiken/crypto.{ScriptHash}
use cardano/address.{Credential, Script}
use cardano/assets.{Lovelace}
use cardano/certificate.{
  AuthorizeConstitutionalCommitteeProxy, Certificate, DelegateCredential,
  RegisterAndDelegateCredential, RegisterCredential,
  RegisterDelegateRepresentative, RegisterStakePool,
  RetireFromConstitutionalCommittee, RetireStakePool, UnregisterCredential,
  UnregisterDelegateRepresentative, UpdateDelegateRepresentative,
}

/// Call `select(on_set, on_clear, on_prove_unset)` with three zero-argument
/// functions. Only the selected function runs.
pub type PublishSelector<a> =
  fn(fn() -> a, fn() -> a, fn() -> a) -> a

/// Call this from the bit validator's `publish` endpoint for every certificate
/// it authorizes. Pass the current certificate and all of `tx.certificates`.
/// In `authorize`, call the selector with your three authorization rules and
/// return its result.
///
/// A standalone registration selects `on_set`. A standalone unregistration
/// selects `on_clear`. An adjacent registration and unregistration for this
/// script prove the bit stays unset. The registration defers to the matching
/// unregistration, which checks the whole list and selects `on_prove_unset`
/// once. No other certificate may require this script's authorization.
pub fn bit_publish_handler(
  certificate: Certificate,
  certificates: List<Certificate>,
  authorize: fn(PublishSelector<Bool>) -> Bool,
) -> Bool {
  when certificate is {
    RegisterCredential { credential: Script(_) as target, .. } -> {
      // The first transition for this credential must be the registration.
      let rest <- scan(certificates, target, fn() { fail }, fn(_) { fail })

      let paired = when rest is {
        [UnregisterCredential { credential, .. }, ..] -> credential == target
        _ -> False
      }

      if paired {
        // The ledger also runs this script for the adjacent unregistration.
        True
      } else {
        let on_set, _, _ <- authorize_if_last(rest, target, authorize)
        on_set()
      }
    }
    UnregisterCredential { credential: Script(_) as target, .. } -> {
      let after_registration <- scan(
        certificates,
        target,
        fn() { fail },
        fn(after_clear) {
          let _, on_clear, _ <- authorize_if_last(
            after_clear,
            target,
            authorize,
          )
          on_clear()
        },
      )

      // The current unregistration must immediately follow that registration.
      expect [second, ..after_pair] = after_registration
      expect second == certificate
      let _, _, on_prove_unset <- authorize_if_last(
        after_pair,
        target,
        authorize,
      )
      on_prove_unset()
    }
    _ -> fail
  }
}

// Authorize only at the end of the scan. Either transition in the suffix
// would be a second action by this script.
fn authorize_if_last(
  rest: List<Certificate>,
  target: Credential,
  authorize: fn(PublishSelector<Bool>) -> Bool,
  select: PublishSelector<Bool>,
) -> Bool {
  let _ <- scan(rest, target, fn() { authorize(select) }, fn(_) { fail })
  fail
}

// Stop at the first transition for this script and pass the untouched tail
// to its handler so that the caller can check adjacency. Reject any other
// certificate requiring this script, including governance certificates.
fn scan(
  certificates: List<Certificate>,
  target: Credential,
  on_end: fn() -> Bool,
  on_unregister: fn(List<Certificate>) -> Bool,
  on_register: fn(List<Certificate>) -> Bool,
) -> Bool {
  when certificates is {
    [] -> on_end()
    [certificate, ..rest] ->
      when certificate is {
        RegisterCredential { credential, .. } ->
          if credential == target {
            on_register(rest)
          } else {
            scan(rest, target, on_end, on_unregister, on_register)
          }
        UnregisterCredential { credential, .. } ->
          if credential == target {
            on_unregister(rest)
          } else {
            scan(rest, target, on_end, on_unregister, on_register)
          }
        DelegateCredential { credential, .. } |
        RegisterAndDelegateCredential { credential, .. } |
        RegisterDelegateRepresentative {
          delegate_representative: credential,
          ..
        } |
        UpdateDelegateRepresentative { delegate_representative: credential } |
        UnregisterDelegateRepresentative {
          delegate_representative: credential,
          ..
        } |
        AuthorizeConstitutionalCommitteeProxy {
          constitutional_committee_member: credential,
          ..
        } |
        RetireFromConstitutionalCommittee {
          constitutional_committee_member: credential,
        } -> {
          expect credential != target
          scan(rest, target, on_end, on_unregister, on_register)
        }
        RegisterStakePool { .. } | RetireStakePool { .. } ->
          scan(rest, target, on_end, on_unregister, on_register)
      }
  }
}

/// Call this from the bit validator's `withdraw` endpoint with the current
/// credential and `tx.withdrawals`. Authorize the amount in Lovelace, which
/// may be zero. The ledger checks the balance.
///
/// Withdrawing the full balance allows a separately authorized clear in the
/// same transaction. Use `validate_set_at` to require that the bit stays set.
pub fn bit_withdraw_handler(
  credential: Credential,
  withdrawals: Pairs<Credential, Lovelace>,
  authorize: fn(Lovelace) -> Bool,
) -> Bool {
  expect Script(_) = credential
  authorize(pairs.expect_get_first(withdrawals, credential))
}

/// Read an unset bit from any handler. `proof_index` is the zero-based index
/// of the registration in `tx.certificates`. Check the adjacent unregistration
/// for the same script, then authenticate the script hash against the expected
/// bit validator. That validator must use `bit_publish_handler` to check the
/// complete certificate list and authorize the proof.
pub fn validate_unset_at(
  certificates: List<Certificate>,
  proof_index: Int,
  authenticate: fn(ScriptHash) -> Bool,
) -> Bool {
  expect proof_index >= 0
  expect [first, second, ..] = list.drop(certificates, proof_index)
  expect RegisterCredential { credential: Script(hash) as target, .. } = first
  expect UnregisterCredential { credential, .. } = second
  expect credential == target
  authenticate(hash)
}

/// Read a set bit from any handler. Select the script withdrawal at the
/// zero-based `withdrawal_index` in `tx.withdrawals` and rule out any
/// unregistration of that credential in `tx.certificates`. Authenticate the
/// hash against the expected bit validator, which uses `bit_withdraw_handler`
/// to authorize the withdrawal.
pub fn validate_set_at(
  withdrawals: Pairs<Credential, Lovelace>,
  certificates: List<Certificate>,
  withdrawal_index: Int,
  authenticate: fn(ScriptHash) -> Bool,
) -> Bool {
  expect withdrawal_index >= 0
  expect [Pair(Script(hash) as target, _), ..] = list.drop(
    withdrawals,
    withdrawal_index,
  )
  let remains_set = {
    let certificate <- list.all(certificates)
    when certificate is {
      UnregisterCredential { credential, .. } -> credential != target
      _ -> True
    }
  }
  expect remains_set
  authenticate(hash)
}
