use aiken/builtin
use aiken_design_patterns/global_bits.{
  bit_publish_handler, bit_withdraw_handler, validate_set_at, validate_unset_at,
}
use cardano/address.{Script, VerificationKey}
use cardano/certificate.{
  AuthorizeConstitutionalCommitteeProxy, Certificate, DelegateBlockProduction,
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

const pair_with_delegation = [register, unregister, delegation]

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

const zero_withdrawal = [Pair(target, 0)]

const rewards = [Pair(target, 2_000_000), Pair(other, 0)]

const key_withdrawal = [Pair(VerificationKey(hash), 0)]

// Structural failures must reject even if the application allows every action.
fn allow_any_action(
  current: Certificate,
  certificates: List<Certificate>,
) -> Bool {
  let _select <- bit_publish_handler(current, certificates)
  True
}

fn proof_registration(certificates: List<Certificate>) -> Bool {
  let _select <- bit_publish_handler(register, certificates)
  fail @"The registration must delegate authorization"
}

fn proof_unregistration(certificates: List<Certificate>) -> Bool {
  let select <- bit_publish_handler(unregister, certificates)
  select(fn() { fail }, fn() { fail }, fn() { True })
}

test publish__standalone_set() {
  let select <- bit_publish_handler(register, [register])
  select(fn() { True }, fn() { fail }, fn() { fail })
}

test publish__standalone_clear() {
  let select <- bit_publish_handler(unregister, [unregister])
  select(fn() { fail }, fn() { True }, fn() { fail })
}

test publish__other_unregistration_does_not_form_a_pair() {
  let select <- bit_publish_handler(register, [register, other_unregister])
  select(fn() { True }, fn() { fail }, fn() { fail })
}

test publish__other_registration_does_not_form_a_pair() {
  let select <- bit_publish_handler(unregister, [other_register, unregister])
  select(fn() { fail }, fn() { True }, fn() { fail })
}

test publish__set_denied() {
  let accepted = {
    let select <- bit_publish_handler(register, [register])
    select(fn() { False }, fn() { fail }, fn() { fail })
  }
  !accepted
}

test publish__clear_denied() {
  let accepted = {
    let select <- bit_publish_handler(unregister, [unregister])
    select(fn() { fail }, fn() { False }, fn() { fail })
  }
  !accepted
}

test publish__proof_denied_by_unregistration() {
  expect proof_registration(pair)
  let accepted = {
    let select <- bit_publish_handler(unregister, pair)
    select(fn() { fail }, fn() { fail }, fn() { False })
  }
  !accepted
}

test register__adjacent_pair() {
  proof_registration(pair)
}

test unregister__adjacent_pair() {
  proof_unregistration(pair)
}

test register__ignores_other_scripts_and_keys_with_identical_bytes() {
  proof_registration(surrounded_pair)
}

test unregister__ignores_other_scripts_and_keys_with_identical_bytes() {
  proof_unregistration(surrounded_pair)
}

test publish__both_adjacent() {
  expect proof_registration(pair)
  expect proof_unregistration(pair)

  True
}

test publish__both_surrounded() {
  expect proof_registration(surrounded_pair)
  expect proof_unregistration(surrounded_pair)

  True
}

test publish__ignores_pool_keys_and_proxy_named_by_another_credential() {
  expect proof_registration(other_authorizers)
  expect proof_unregistration(other_authorizers)

  True
}

test publish__unsupported_current_certificate() fail {
  allow_any_action(delegation, [delegation])
}

test register__wrong_current_certificate() fail {
  allow_any_action(register, [unregister])
}

test unregister__wrong_current_certificate() fail {
  allow_any_action(unregister, [register])
}

test register__key_credential() fail {
  allow_any_action(key_register, [key_register, key_unregister])
}

test unregister__key_credential() fail {
  allow_any_action(key_unregister, [key_register, key_unregister])
}

test unregister__another_scripts_pair() fail {
  allow_any_action(other_unregister, pair)
}

test register__empty_list() fail {
  allow_any_action(register, [])
}

test register__missing_unregistration_requires_set_authorization() {
  let accepted = {
    let select <- bit_publish_handler(register, [other_register, register])
    select(fn() { False }, fn() { fail }, fn() { True })
  }
  !accepted
}

test register__wrong_unregistration_requires_set_authorization() {
  let accepted = {
    let select <- bit_publish_handler(register, [register, other_unregister])
    select(fn() { False }, fn() { fail }, fn() { True })
  }
  !accepted
}

test unregister__reversed_pair() fail {
  allow_any_action(unregister, [unregister, register])
}

test register__unrelated_certificate_between_pair() fail {
  allow_any_action(register, [register, other_register, unregister])
}

test unregister__unrelated_certificate_between_pair() fail {
  allow_any_action(unregister, [register, other_register, unregister])
}

test unregister__earlier_unregistration() fail {
  allow_any_action(unregister, [unregister, register, unregister])
}

test unregister__second_registration_after_unrelated_certificate() fail {
  allow_any_action(unregister, [register, unregister, other_register, register])
}

test register__delegates_the_suffix_check() {
  proof_registration(pair_with_delegation)
}

test unregister__rejects_conflict_after_pair() fail {
  allow_any_action(unregister, pair_with_delegation)
}

test unregister__another_scripts_unregistration_between_pair() fail {
  allow_any_action(unregister, [register, other_unregister, unregister])
}

test publish__repeated_registration() fail {
  allow_any_action(register, [register, register])
}

test publish__repeated_unregistration() fail {
  allow_any_action(unregister, [unregister, unregister])
}

test publish__repeated_pair() fail {
  allow_any_action(unregister, [register, unregister, ..pair])
}

test publish__delegation_after_set() fail {
  allow_any_action(register, [register, delegation])
}

test publish__delegation_before_clear() fail {
  allow_any_action(unregister, [delegation, unregister])
}

test unregister__extra_delegation() fail {
  allow_any_action(unregister, [delegation, ..pair])
}

test unregister__extra_registration_with_delegation() fail {
  allow_any_action(unregister, [register, unregister, register_and_delegate])
}

test unregister__extra_drep_registration() fail {
  allow_any_action(unregister, [register_drep, ..pair])
}

test unregister__extra_drep_update() fail {
  allow_any_action(unregister, [register, unregister, update_drep])
}

test unregister__extra_drep_unregistration() fail {
  allow_any_action(unregister, [unregister_drep, ..pair])
}

test unregister__extra_committee_authorization() fail {
  allow_any_action(unregister, [authorize_proxy, ..pair])
}

test unregister__extra_committee_retirement() fail {
  allow_any_action(unregister, [register, unregister, retire_member])
}

test unset_at__first_pair() {
  let bit_hash <- validate_unset_at(pair, 0)
  bit_hash == hash
}

test unset_at__pair_at_offset() {
  let bit_hash <- validate_unset_at(surrounded_pair, 2)
  bit_hash == hash
}

test unset_at__authentication_denied() {
  let accepted = {
    let bit_hash <- validate_unset_at([other_register, other_unregister], 0)
    bit_hash == hash
  }
  !accepted
}

test unset_at__full_list_check_belongs_to_the_bit_validator() {
  let bit_hash <- validate_unset_at(pair_with_delegation, 0)
  bit_hash == hash
}

test unset_at__negative_index() fail {
  let _hash <- validate_unset_at(pair, -1)
  True
}

test unset_at__index_past_end() fail {
  let _hash <- validate_unset_at(pair, 2)
  True
}

test unset_at__wrong_index() fail {
  let _hash <- validate_unset_at(surrounded_pair, 3)
  True
}

test unset_at__missing_second_certificate() fail {
  let _hash <- validate_unset_at([register], 0)
  True
}

test unset_at__reversed_pair() fail {
  let _hash <- validate_unset_at([unregister, register], 0)
  True
}

test unset_at__separated_pair() fail {
  let _hash <- validate_unset_at([register, other_register, unregister], 0)
  True
}

test unset_at__different_scripts() fail {
  let _hash <- validate_unset_at([register, other_unregister], 0)
  True
}

test unset_at__key_with_same_bytes() fail {
  let _hash <- validate_unset_at([register, key_unregister], 0)
  True
}

test unset_at__key_pair() fail {
  let _hash <- validate_unset_at([key_register, key_unregister], 0)
  True
}

test withdraw__zero() {
  let amount <- bit_withdraw_handler(target, zero_withdrawal)
  amount == 0
}

test withdraw__positive() {
  let amount <- bit_withdraw_handler(target, rewards)
  amount == 2_000_000
}

test withdraw__selects_current_script() {
  let amount <- bit_withdraw_handler(other, rewards)
  amount == 0
}

test withdraw__authorization_denied() {
  let accepted = {
    let amount <- bit_withdraw_handler(target, rewards)
    amount == 0
  }
  !accepted
}

test withdraw__missing() fail {
  let _amount <- bit_withdraw_handler(target, [])
  True
}

test withdraw__different_script() fail {
  let _amount <- bit_withdraw_handler(other, zero_withdrawal)
  True
}

test withdraw__key_with_same_bytes() fail {
  let _amount <- bit_withdraw_handler(target, key_withdrawal)
  True
}

test withdraw__key_credential() fail {
  let _amount <- bit_withdraw_handler(VerificationKey(hash), key_withdrawal)
  True
}

test withdraw__drain_rewards_and_clear() {
  let authorized = {
    let amount <- bit_withdraw_handler(target, rewards)
    amount == 2_000_000
  }
  expect authorized
  let select <- bit_publish_handler(unregister, [unregister])
  select(fn() { fail }, fn() { True }, fn() { fail })
}

test set_at__zero_withdrawal() {
  let bit_hash <- validate_set_at(zero_withdrawal, [], 0)
  bit_hash == hash
}

test set_at__positive_withdrawal_with_unrelated_clears() {
  let bit_hash <- validate_set_at(
    rewards,
    [key_unregister, other_unregister],
    0,
  )
  bit_hash == hash
}

test set_at__second_withdrawal() {
  let bit_hash <- validate_set_at(rewards, [unregister], 1)
  Script(bit_hash) == other
}

test set_at__authentication_denied() {
  let accepted = {
    let bit_hash <- validate_set_at(rewards, [], 1)
    bit_hash == hash
  }
  !accepted
}

test set_at__negative_index() fail {
  let _hash <- validate_set_at(zero_withdrawal, [], -1)
  True
}

test set_at__index_past_end() fail {
  let _hash <- validate_set_at(rewards, [], 2)
  True
}

test set_at__key_credential() fail {
  let _hash <- validate_set_at(key_withdrawal, [], 0)
  True
}

test set_at__draining_rewards_and_clearing_is_not_a_proof() fail {
  let _hash <- validate_set_at(rewards, [unregister], 0)
  True
}

test set_at__zero_withdrawal_with_later_clear() fail {
  let _hash <- validate_set_at(
    zero_withdrawal,
    [other_unregister, unregister],
    0,
  )
  True
}
