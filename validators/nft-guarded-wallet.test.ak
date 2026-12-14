use aiken/builtin
use cardano/address.{Script}
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{Input, NoDatum, Output, OutputReference, Transaction}
use nft_guarded_wallet as wallet

const wallet_policy = builtin.replicate_byte(28, 2)

const other_policy = builtin.replicate_byte(28, 1)

const guard_name = "Guard"

const nonce = OutputReference(builtin.replicate_byte(32, 1), 0)

const funding_input =
  Input {
    output_reference: OutputReference(transaction.placeholder.id, 0),
    output: Output {
      address: address.from_verification_key(builtin.replicate_byte(28, 3)),
      value: assets.from_lovelace(3_000_000),
      datum: NoDatum,
      reference_script: None,
    },
  }

const nonce_input =
  Input {
    output_reference: nonce,
    output: Output {
      ..funding_input.output,
      value: assets.add(funding_input.output.value, other_policy, "Burn", 2),
    },
  }

const wallet_input =
  Input {
    output_reference: OutputReference(transaction.placeholder.id, 1),
    output: Output {
      ..funding_input.output,
      address: address.from_script(wallet_policy),
    },
  }

const second_wallet_input =
  Input {
    ..wallet_input,
    output_reference: OutputReference(transaction.placeholder.id, 3),
  }

fn holder_input(policy: PolicyId, name: AssetName, quantity: Int) -> Input {
  Input {
    output_reference: OutputReference(transaction.placeholder.id, 2),
    output: Output {
      ..funding_input.output,
      value: funding_input.output.value
        |> assets.add(other_policy, "Additional", 3)
        |> assets.add(policy, name, quantity),
    },
  }
}

const nft_input = holder_input(wallet_policy, guard_name, 1)

const supplied_nft_input = holder_input(other_policy, guard_name, 1)

const guard_mint = assets.from_asset(wallet_policy, guard_name, 1)

const mint_tx =
  Transaction {
    ..transaction.placeholder,
    inputs: [nonce_input],
    mint: guard_mint
      |> assets.add(other_policy, "Additional", 3)
      |> assets.add(other_policy, "Burn", -2),
    outputs: [nft_input.output],
  }

const spend_tx =
  Transaction {
    ..transaction.placeholder,
    inputs: [funding_input, wallet_input, nft_input],
    withdrawals: [Pair(Script(other_policy), 0), Pair(Script(wallet_policy), 0)],
  }

const supplied_spend_tx =
  Transaction {
    ..transaction.placeholder,
    inputs: [funding_input, wallet_input, supplied_nft_input],
    withdrawals: [Pair(Script(wallet_policy), 0)],
  }

const batch_tx =
  Transaction {
    ..transaction.placeholder,
    inputs: [wallet_input, nft_input, second_wallet_input],
    withdrawals: [Pair(Script(wallet_policy), 0)],
  }

const supplied_batch_tx =
  Transaction {
    ..batch_tx,
    inputs: [wallet_input, supplied_nft_input, second_wallet_input],
  }

fn mint(tx: Transaction) -> Bool {
  wallet.own_nft.mint(nonce, guard_name, #"abcd", wallet_policy, tx)
}

fn spend(input: Input, redeemer: Pair<Int, Int>, tx: Transaction) -> Bool {
  wallet.own_nft.spend(
    nonce,
    guard_name,
    None,
    redeemer,
    input.output_reference,
    tx,
  )
}

fn withdraw(index: Int, tx: Transaction) -> Bool {
  wallet.own_nft.withdraw(nonce, guard_name, index, Script(wallet_policy), tx)
}

fn supplied_spend(
  input: Input,
  redeemer: Pair<Int, Int>,
  tx: Transaction,
) -> Bool {
  wallet.supplied_nft.spend(
    other_policy,
    guard_name,
    None,
    redeemer,
    input.output_reference,
    tx,
  )
}

fn supplied_withdraw(index: Int, tx: Transaction) -> Bool {
  wallet.supplied_nft.withdraw(
    other_policy,
    guard_name,
    index,
    Script(wallet_policy),
    tx,
  )
}

test mint_allows_other_policies_and_external_destination() {
  mint(mint_tx)
}

test mint_requires_nonce_among_spending_inputs() fail {
  mint(
    Transaction {
      ..mint_tx,
      inputs: [wallet_input],
      reference_inputs: [nonce_input],
    },
  )
}

test mint_rejects_wrong_policy() fail {
  mint(
    Transaction {
      ..mint_tx,
      mint: assets.from_asset(other_policy, guard_name, 1),
    },
  )
}

test mint_rejects_wrong_name() fail {
  mint(
    Transaction {
      ..mint_tx,
      mint: assets.from_asset(wallet_policy, "Other", 1),
    },
  )
}

test mint_rejects_second_name_under_own_policy() fail {
  mint(
    Transaction {
      ..mint_tx,
      mint: assets.add(guard_mint, wallet_policy, "Other", 1),
    },
  )
}

test mint_rejects_two_copies() fail {
  mint(
    Transaction {
      ..mint_tx,
      mint: assets.from_asset(wallet_policy, guard_name, 2),
    },
  )
}

test mint_rejects_burn() fail {
  mint(
    Transaction {
      ..mint_tx,
      mint: assets.from_asset(wallet_policy, guard_name, -1),
    },
  )
}

test spend_accepts_zero_withdrawal_at_given_index() {
  spend(wallet_input, Pair(1, 1), spend_tx)
}

test spend_accepts_positive_withdrawal() {
  spend(
    wallet_input,
    Pair(1, 1),
    Transaction {
      ..spend_tx,
      withdrawals: [
        Pair(Script(other_policy), 0),
        Pair(Script(wallet_policy), 42),
      ],
    },
  )
}

test spends_share_one_withdrawal() {
  and {
    spend(wallet_input, Pair(0, 0), batch_tx),
    spend(second_wallet_input, Pair(2, 0), batch_tx),
    withdraw(1, batch_tx),
  }
}

test spend_rejects_another_input_of_the_same_wallet() fail {
  spend(wallet_input, Pair(2, 0), batch_tx)
}

test spend_rejects_guard_as_own_input() fail {
  spend(wallet_input, Pair(2, 1), spend_tx)
}

test spend_rejects_negative_input_index() fail {
  spend(wallet_input, Pair(-1, 1), spend_tx)
}

test spend_rejects_out_of_range_input_index() fail {
  spend(wallet_input, Pair(3, 1), spend_tx)
}

test spend_rejects_another_credential_at_withdrawal_index() fail {
  spend(wallet_input, Pair(1, 0), spend_tx)
}

test spend_requires_a_withdrawal() fail {
  spend(wallet_input, Pair(1, 0), Transaction { ..spend_tx, withdrawals: [] })
}

test spend_rejects_out_of_range_withdrawal_index() fail {
  spend(wallet_input, Pair(1, 2), spend_tx)
}

test withdraw_accepts_nft_alongside_other_assets() {
  withdraw(2, spend_tx)
}

test withdraw_rejects_nft_only_at_another_index() fail {
  withdraw(1, spend_tx)
}

test withdraw_rejects_nft_only_in_reference_inputs() fail {
  withdraw(
    0,
    Transaction {
      ..spend_tx,
      inputs: [wallet_input],
      reference_inputs: [nft_input],
    },
  )
}

test withdraw_rejects_wrong_policy() fail {
  withdraw(
    0,
    Transaction {
      ..spend_tx,
      inputs: [holder_input(other_policy, guard_name, 1)],
    },
  )
}

test withdraw_rejects_wrong_name() fail {
  withdraw(
    0,
    Transaction {
      ..spend_tx,
      inputs: [holder_input(wallet_policy, "Other", 1)],
    },
  )
}

test withdraw_rejects_negative_index() fail {
  withdraw(-1, spend_tx)
}

test withdraw_rejects_out_of_range_index() fail {
  withdraw(3, spend_tx)
}

test supplied_nft_authorizes_spend_with_external_guard() {
  and {
    supplied_spend(wallet_input, Pair(1, 0), supplied_spend_tx),
    supplied_withdraw(2, supplied_spend_tx),
  }
}

test supplied_spends_share_one_withdrawal() {
  and {
    supplied_spend(wallet_input, Pair(0, 0), supplied_batch_tx),
    supplied_spend(second_wallet_input, Pair(2, 0), supplied_batch_tx),
    supplied_withdraw(1, supplied_batch_tx),
  }
}

test supplied_spend_rejects_another_input_of_the_same_wallet() fail {
  supplied_spend(wallet_input, Pair(2, 0), supplied_batch_tx)
}

test supplied_spend_rejects_guard_as_own_input() fail {
  supplied_spend(wallet_input, Pair(2, 0), supplied_spend_tx)
}

test supplied_spend_rejects_negative_input_index() fail {
  supplied_spend(wallet_input, Pair(-1, 0), supplied_spend_tx)
}

test supplied_spend_rejects_out_of_range_input_index() fail {
  supplied_spend(wallet_input, Pair(3, 0), supplied_spend_tx)
}

test supplied_spend_rejects_withdrawal_under_nft_policy() fail {
  supplied_spend(
    wallet_input,
    Pair(1, 0),
    Transaction {
      ..supplied_spend_tx,
      withdrawals: [Pair(Script(other_policy), 0)],
    },
  )
}

test supplied_withdraw_rejects_wrong_input_index() fail {
  supplied_withdraw(1, supplied_spend_tx)
}

test supplied_withdraw_rejects_nft_only_in_reference_inputs() fail {
  supplied_withdraw(
    0,
    Transaction {
      ..supplied_spend_tx,
      inputs: [wallet_input],
      reference_inputs: [supplied_nft_input],
    },
  )
}

test supplied_withdraw_rejects_wallet_policy_token() fail {
  supplied_withdraw(2, spend_tx)
}

test supplied_withdraw_rejects_wrong_name() fail {
  supplied_withdraw(
    0,
    Transaction {
      ..supplied_spend_tx,
      inputs: [holder_input(other_policy, "Other", 1)],
    },
  )
}

test supplied_withdraw_rejects_two_units() fail {
  supplied_withdraw(
    0,
    Transaction {
      ..supplied_spend_tx,
      inputs: [holder_input(other_policy, guard_name, 2)],
    },
  )
}
