//// Each wallet spend uses `Pair(own_input_index, withdrawal_index)` with
//// zero-based positions in `tx.inputs` and `tx.withdrawals`. Each input must
//// identify itself, but all spends from one wallet can share its withdrawal.
//// The withdrawal redeemer is the guard NFT's zero-based spending input index.

use aiken/collection/dict
use aiken/collection/list
use aiken_design_patterns/stake_validator
use aiken_design_patterns/utils
use cardano/address.{Credential, Script}
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{Input, OutputReference, Transaction}

/// Spending delegates to this script's withdrawal, which authorizes the
/// transaction when the indexed spending input carries the guard NFT.
validator own_nft(nonce: OutputReference, asset_name: AssetName) {
  mint(_redeemer: Data, own_policy: PolicyId, tx: Transaction) {
    let Transaction { inputs, mint, .. } = tx
    and {
      utils.utxo_is_spent(inputs, nonce),
      assets.tokens(mint, own_policy) == dict.singleton(asset_name, 1),
    }
  }

  spend(
    _datum: Option<Data>,
    redeemer: Pair<Int, Int>,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    validate_wallet_withdrawal(own_ref, redeemer, tx)
  }

  withdraw(input_index: Int, own_credential: Credential, tx: Transaction) {
    expect Script(own_policy) = own_credential
    let input = list.expect_at(tx.inputs, input_index)
    assets.has_nft(input.output.value, own_policy, asset_name)
  }

  else(_) {
    fail
  }
}

/// Spending requires this wallet's withdrawal and a spending input carrying
/// the supplied NFT. Its external minting policy must guarantee uniqueness.
validator supplied_nft(nft_policy_id: PolicyId, nft_asset_name: AssetName) {
  spend(
    _datum: Option<Data>,
    redeemer: Pair<Int, Int>,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    validate_wallet_withdrawal(own_ref, redeemer, tx)
  }

  withdraw(input_index: Int, _own_credential: Credential, tx: Transaction) {
    let input = list.expect_at(tx.inputs, input_index)
    assets.has_nft(input.output.value, nft_policy_id, nft_asset_name)
  }

  else(_) {
    fail
  }
}

fn validate_wallet_withdrawal(
  own_ref: OutputReference,
  redeemer: Pair<Int, Int>,
  tx: Transaction,
) -> Bool {
  let Transaction { inputs, withdrawals, .. } = tx
  let Pair(own_input_index, withdrawal_index) = redeemer
  let Input { output_reference, output: own_output } = list.expect_at(
    inputs,
    own_input_index,
  )
  expect output_reference == own_ref
  expect Script(own_hash) = own_output.address.payment_credential
  stake_validator.validate_withdraw_minimal(
    own_hash,
    withdrawals,
    withdrawal_index,
  )
}
