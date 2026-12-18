//// Contracts in Cardano cannot retrieve global state as arbitrary data. One
//// global state indirectly accessible on-chain is the registration state of
//// reward address. However, this is not as straight forward as a "boolean
//// flag."
////
//// In Dijkstra, a single registration or unregistration flips the bit.
//// Unregistration requires a zero reward balance. The same transaction can
//// withdraw the full balance before the ledger applies its certificates.
////
//// A withdrawal for the script credential proves it was registered before
//// certificate processing. To keep the bit set, reject any unregistration
//// of that credential.
////
//// To prove the bit was clear and keep it clear, scan the entire certificate
//// list. Require `RegisterCredential` immediately followed by
//// `UnregisterCredential`, both for the target script hash. Reject any other
//// certificate authorized by that script.

use aiken/collection/list
use cardano/address.{Credential, Script}
use cardano/certificate.{
  AuthorizeConstitutionalCommitteeProxy, Certificate, DelegateCredential,
  RegisterAndDelegateCredential, RegisterCredential,
  RegisterDelegateRepresentative, RegisterStakePool,
  RetireFromConstitutionalCommittee, RetireStakePool, UnregisterCredential,
  UnregisterDelegateRepresentative, UpdateDelegateRepresentative,
}

/// Pass the current registration certificate from `publish` and the complete
/// `tx.certificates` list in ledger order.
pub fn register_to_prove_not_registered(
  certificate: Certificate,
  certificates: List<Certificate>,
) -> Bool {
  expect RegisterCredential { credential, .. } = certificate
  validate_pair(credential, certificates)
}

/// Pass the current unregistration certificate from `publish` and the complete
/// `tx.certificates` list in ledger order.
pub fn unregister_to_prove_not_registered(
  certificate: Certificate,
  certificates: List<Certificate>,
) -> Bool {
  expect UnregisterCredential { credential, .. } = certificate
  validate_pair(credential, certificates)
}

type PairState {
  BeforeRegistration
  AwaitingUnregistration
  AfterUnregistration
}

fn validate_pair(target: Credential, certificates: List<Certificate>) -> Bool {
  expect Script(_) = target
  let final_state = {
    let certificate, state <- list.foldl(certificates, BeforeRegistration)

    if state == AwaitingUnregistration {
      expect UnregisterCredential { credential, .. } = certificate
      expect credential == target
      AfterUnregistration
    } else {
      when certificate is {
        RegisterCredential { credential, .. } ->
          if credential == target {
            expect BeforeRegistration = state
            AwaitingUnregistration
          } else {
            state
          }
        UnregisterCredential { credential, .. } |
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
          state
        }
        RegisterStakePool { .. } | RetireStakePool { .. } -> state
      }
    }
  }
  expect AfterUnregistration = final_state
  True
}
