use aiken/builtin
use aiken_design_patterns/global_bits.{
  register_to_prove_not_registered, unregister_to_prove_not_registered,
}
use cardano/address.{Script, VerificationKey}
use cardano/certificate.{
  AuthorizeConstitutionalCommitteeProxy, DelegateBlockProduction,
  DelegateCredential, RegisterAndDelegateCredential, RegisterCredential,
  RegisterDelegateRepresentative, RegisterStakePool,
  RetireFromConstitutionalCommittee, RetireStakePool, UnregisterCredential,
  UnregisterDelegateRepresentative, UpdateDelegateRepresentative,
}

const hash = builtin.replicate_byte(28, 1)

const target = Script(hash)

const other = Script(builtin.replicate_byte(28, 2))

const register = RegisterCredential { credential: target, deposit: Never }

const unregister = UnregisterCredential { credential: target, refund: Never }

const pair = [register, unregister]

const other_register = RegisterCredential { credential: other, deposit: Never }

const other_unregister =
  UnregisterCredential { credential: other, refund: Never }

const key_register =
  RegisterCredential { credential: VerificationKey(hash), deposit: Never }

const key_unregister =
  UnregisterCredential { credential: VerificationKey(hash), refund: Never }

const delegate = DelegateBlockProduction { stake_pool: hash }

const surrounded_pair =
  [
    other_register, key_register, register, unregister, key_unregister,
    other_unregister,
  ]

const other_authorizers =
  [
    RegisterStakePool { stake_pool: hash, vrf: builtin.replicate_byte(32, 3) },
    AuthorizeConstitutionalCommitteeProxy {
      constitutional_committee_member: other,
      proxy: target,
    },
    register,
    unregister,
    RetireStakePool { stake_pool: hash, at_epoch: 10 },
  ]

const delegation = DelegateCredential { credential: target, delegate }

const register_and_delegate =
  RegisterAndDelegateCredential {
    credential: target,
    delegate,
    deposit: 2_000_000,
  }

const register_drep =
  RegisterDelegateRepresentative {
    delegate_representative: target,
    deposit: 500_000_000,
  }

const update_drep =
  UpdateDelegateRepresentative { delegate_representative: target }

const unregister_drep =
  UnregisterDelegateRepresentative {
    delegate_representative: target,
    refund: 500_000_000,
  }

const authorize_proxy =
  AuthorizeConstitutionalCommitteeProxy {
    constitutional_committee_member: target,
    proxy: other,
  }

const retire_member =
  RetireFromConstitutionalCommittee { constitutional_committee_member: target }

test register__adjacent_pair() {
  register_to_prove_not_registered(register, pair)
}

test unregister__adjacent_pair() {
  unregister_to_prove_not_registered(unregister, pair)
}

test register__ignores_other_scripts_and_keys_with_identical_bytes() {
  register_to_prove_not_registered(register, surrounded_pair)
}

test unregister__ignores_other_scripts_and_keys_with_identical_bytes() {
  unregister_to_prove_not_registered(unregister, surrounded_pair)
}

test register__ignores_pool_keys_and_proxy_named_by_another_credential() {
  register_to_prove_not_registered(register, other_authorizers)
}

test register__wrong_current_certificate() fail {
  register_to_prove_not_registered(unregister, pair)
}

test unregister__wrong_current_certificate() fail {
  unregister_to_prove_not_registered(register, pair)
}

test register__key_credential() fail {
  register_to_prove_not_registered(key_register, [key_register, key_unregister])
}

test unregister__another_scripts_pair() fail {
  unregister_to_prove_not_registered(other_unregister, pair)
}

test register__empty_list() fail {
  register_to_prove_not_registered(register, [])
}

test register__missing_unregistration() fail {
  register_to_prove_not_registered(register, [other_register, register])
}

test unregister__reversed_pair() fail {
  unregister_to_prove_not_registered(unregister, [unregister, register])
}

test register__unrelated_certificate_between_pair() fail {
  register_to_prove_not_registered(
    register,
    [register, other_register, unregister],
  )
}

test register__wrong_unregistration_credential() fail {
  register_to_prove_not_registered(register, [register, other_unregister])
}

test unregister__earlier_unregistration() fail {
  unregister_to_prove_not_registered(
    unregister,
    [unregister, register, unregister],
  )
}

test register__second_registration_after_unrelated_certificate() fail {
  register_to_prove_not_registered(
    register,
    [register, unregister, other_register, register],
  )
}

test unregister__extra_delegation() fail {
  unregister_to_prove_not_registered(unregister, [delegation, ..pair])
}

test register__extra_registration_with_delegation() fail {
  register_to_prove_not_registered(
    register,
    [register, unregister, register_and_delegate],
  )
}

test register__extra_drep_registration() fail {
  register_to_prove_not_registered(register, [register_drep, ..pair])
}

test unregister__extra_drep_update() fail {
  unregister_to_prove_not_registered(
    unregister,
    [register, unregister, update_drep],
  )
}

test unregister__extra_drep_unregistration() fail {
  unregister_to_prove_not_registered(unregister, [unregister_drep, ..pair])
}

test register__extra_committee_authorization() fail {
  register_to_prove_not_registered(register, [authorize_proxy, ..pair])
}

test register__extra_committee_retirement() fail {
  register_to_prove_not_registered(
    register,
    [register, unregister, retire_member],
  )
}
