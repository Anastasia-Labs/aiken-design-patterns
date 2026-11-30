//// # Multisig-controlled parameters
////
//// Store application parameters in the inline datum of a singleton NFT UTxO.
//// A bootstrap nonce permits its one-time mint. A quorum of distinct authorized
//// signers approves the mint and each spend from the multisig. The application
//// chooses the NFT asset name and can validate the output datum and destination
//// through a callback.
////
//// Use `validate_mint` and `validate_spend` in the same concrete validator, so
//// its applied hash is both the NFT policy ID and the initial spending-script hash.
//// Fix the nonce, signer list, threshold, and asset name for that deployment.
//// Route every mint and spend of this validator through the corresponding
//// helper and reject unsupported purposes.
//// Pass the handler's actual transaction and own policy ID or output reference.
////
//// Bootstrap consumes the nonce. Updates authenticate the consumed NFT.
//// Both count configured keys listed in the transaction's required signers
//// (`Transaction.extra_signatories` in Plutus). A nonce owner who is also
//// an authorized signer counts when their key is declared there.
//// Produced outputs contain only ADA and the NFT, have an inline datum, and
//// carry no reference script. Bootstrap places the NFT at the multisig. A
//// spend may change the ADA amount and send the NFT to any key or script
//// address. The recipient's payment credential governs the next spend.
////
//// The final callback receives the indexed output's inline datum as raw `Data`,
//// followed by its `Address` including the optional staking credential. Use
//// backpassing to decode the datum and check the destination when required.
//// Each helper invokes the callback once after its checks. Returning `False`
//// or failing rejects the transaction.

use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use cardano/address.{Address, Script}
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction,
}

/// Bootstrap the parameters UTxO with exactly one NFT and no other minting.
/// The nonce must be consumed, the authorized signers must be unique, and the
/// transaction must declare at least `threshold` of those signers. The
/// threshold must be positive. `output_index` selects the actual transaction
/// output at the policy's own payment script. After these checks,
/// `validate_parameters_output` receives the output's inline datum and address.
pub fn validate_mint(
  bootstrap_nonce: OutputReference,
  authorized_signers: List<VerificationKeyHash>,
  threshold: Int,
  asset_name: AssetName,
  output_index: Int,
  own_policy: PolicyId,
  tx: Transaction,
  validate_parameters_output: fn(Data, Address) -> Bool,
) -> Bool {
  let Transaction { inputs, outputs, mint, extra_signatories, .. } = tx

  expect
    inputs
      |> list.any(fn(input) { input.output_reference == bootstrap_nonce })
  expect mint == assets.from_asset(own_policy, asset_name, 1)
  expect has_quorum(authorized_signers, threshold, extra_signatories)

  let datum, destination <- validate_output(
    outputs |> list.expect_at(output_index),
    own_policy,
    asset_name,
  )
  expect destination.payment_credential == Script(own_policy)
  validate_parameters_output(datum, destination)
}

/// Update the authenticated parameters UTxO with threshold authorization.
/// `own_outref` selects the consumed input by its full output reference, and
/// `continuation_output_index` selects the output receiving the NFT at any
/// address. Both must carry exactly the configured NFT apart from ADA. The
/// callback receives that output's inline datum and address. The ADA amount
/// may change. Additional signatories and unrelated-policy minting are allowed.
pub fn validate_spend(
  authorized_signers: List<VerificationKeyHash>,
  threshold: Int,
  asset_name: AssetName,
  continuation_output_index: Int,
  own_outref: OutputReference,
  tx: Transaction,
  validate_parameters_output: fn(Data, Address) -> Bool,
) -> Bool {
  let Transaction { inputs, outputs, extra_signatories, .. } = tx

  expect  
      Input {
        output: Output {
          address: Address { payment_credential: Script(own_policy), .. },
          value: input_value,
          ..
        },
        ..
      }
    = inputs
    |> list.expect_find(fn(input) { input.output_reference == own_outref })

  expect input_value |> assets.has_nft_strict(own_policy, asset_name)
  expect has_quorum(authorized_signers, threshold, extra_signatories)

  let datum, destination <- validate_output(
    outputs |> list.expect_at(continuation_output_index),
    own_policy,
    asset_name,
  )

  validate_parameters_output(datum, destination)
}

fn has_quorum(
  authorized_signers: List<VerificationKeyHash>,
  threshold: Int,
  extra_signatories: List<VerificationKeyHash>,
) -> Bool {
  and {
    threshold > 0,
    authorized_signers == list.unique(authorized_signers),
    list.foldl(
      authorized_signers,
      0,
      fn(signer, count) {
        if list.has(extra_signatories, signer) {
          count + 1
        } else {
          count
        }
      },
    ) >= threshold,
  }
}

fn validate_output(
  output: Output,
  own_policy: PolicyId,
  asset_name: AssetName,
  validate_parameters_output: fn(Data, Address) -> Bool,
) -> Bool {
  expect  
      Output {
        address,
        value,
        datum: InlineDatum(datum),
        reference_script: None,
      }
    = output
  expect value |> assets.has_nft_strict(own_policy, asset_name)

  validate_parameters_output(datum, address)
}
