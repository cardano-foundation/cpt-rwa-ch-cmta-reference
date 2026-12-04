# Practical integration guide

This guide is for a transaction builder integrating the validators in this repository with a
deployed CIP-113 programmable-token base layer. The [README](../README.md) explains the protocol
and lists the exact script parameter order. The base layer supplies token custody, registry
transactions and owner authorisation; its transaction builder and redeemers depend on the deployed
base-layer version. The examples below describe **this repository's** witnesses and data. They are
Aiken-shaped sketches, not a ready-to-submit SDK or CLI implementation.

## Before building transactions

1. Build and apply every validator's parameters in [README: Parameter
   order](../README.md#parameter-order). The minting proxy takes `global_state_policy_id` only, so
   the issuance policy ID depends on the GlobalState policy alone, not on the name. The name is
   built into the GlobalState logic, the transfer and seizure scripts and the minting authority. It
   must be byte-identical in all four, and must pass the registration rules; see [README: Deployment
   checklist](../README.md#deployment-checklist). Record the applied script hashes, the issuance
   policy ID, the selected `security_asset_name`, the CIP-113 registry policy ID and the deployed
   base-layer commit. Keep list **policy IDs** distinct from list **spend validator hashes**: apply
   each list's spend validator first (it takes only `global_state_policy_id`), then its mint, whose
   third parameter, `list_script_hash`, is that spend validator's hash. The mint's hash is the
   list's policy ID.
2. Select three spendable one-shot inputs: one for GlobalState, one for the power-users root and
   one for the denylist root. The list mint validators' `init_input_out_ref` values and the
   GlobalState mint validator's `tx0`/`index0` must match the inputs actually spent at genesis.
3. Choose the admin credential, initial minting authority script hash, cap, network ID and KYC
   settings. The initial datum must have `transfers_paused = False`, `deactivated = False`,
   `upgrades_locked = False`, a non-negative `mintable_amount`, a 28-byte admin hash, a 28-byte
   authority hash, a network ID from 0 to 255 and an empty or 32-byte `member_root_hash`.
   Trusted-entity vkeys are 32 bytes, sorted and unique. See
   [`GlobalStateDatum`](../lib/types/global_state.ak) and the genesis checks in
   [`global_state.ak`](../validators/global_state.ak).
4. Publish large applied scripts as reference scripts and keep their reference UTxOs available to
   the builder. Register every withdraw-0 script's stake credential before a transaction invokes
   it; see [README: Deployment](../README.md#deployment-reference-scripts).

All `*_index` fields below are **zero-based positions in the final transaction**, after coin
selection and output ordering. Recompute them after a builder inserts change outputs, collateral,
reference inputs or other witnesses. In particular, an index into `inputs` is not an index into
`reference_inputs`; GlobalState must never appear in both lists in one transaction.

## Bootstrap a token

### 0. Before genesis

Register the applied stake credential of `global_state_logic` (its `publish` handler accepts
`RegisterCredential`): the genesis transaction runs its withdraw-0, and a withdrawal from an
unregistered credential fails at ledger phase 1. Publish `global_state_logic` and both list `mint`
validators as reference-script UTxOs too. Genesis runs those three and the GlobalState mint,
≈ 17.0 KB of scripts (unapplied), so they cannot all be inlined under the 16 KiB transaction limit.
No transaction before genesis may spend one of the three reserved one-shot inputs, so exclude them
from coin selection: their output references are baked into the mint parameters, and spending one
means choosing a new input and re-applying every parameter that depends on it.

### 1. Mint GlobalState and both list roots together

Spend the three reserved inputs in **one transaction**. Mint exactly one GlobalState NFT under
`global_state.global_state_mint_validator` and initialise both linked lists with the `Init` mint
redeemer from their respective [`MintRedeemer` types](../lib/types/power_users.ak) and [`denylist`
type](../lib/types/denylist.ak). Each `Init { root_output_index }` points to its own root output.
The GlobalState mint validator checks that both list policies its datum names mint in this same
transaction. `Init` itself is gated only by the list's one-shot nonce, `init_input_out_ref`: it
reads no GlobalState and needs no admin signature, and once the nonce is spent that instance's root
can never be created again. A new instance of either list is created at any later time with the same
`Init`, from that list's mint applied with a fresh nonce, which gives it a new policy ID;
`InitAfterGenesis` no longer exists (see [Migrating the lists](#migrating-the-lists)).

Output the GlobalState NFT with an inline `GlobalStateDatum` at
`global_state_proxy.global_state_proxy` (unparameterised; the GlobalState mint takes its hash as
`global_state_proxy_hash` and rejects any other payment credential). Datum **field 0**,
`global_state_script_credential_hash`, is the hash of `global_state_logic.global_state_logic`
applied with this deployment's parameters; it must be 28 bytes and differ from the admin, the
minting authority and the proxy. The fields, by position: the core — 0
`global_state_script_credential_hash`, 1 `deactivated`, 2 `admin_credential_hash`, 3
`power_user_linked_list_policy_id`, 4 `minting_script_credential_hash` — then 5 `transfers_paused`,
6 `mintable_amount`, 7 `denylist_linked_list_policy_id`, 8 `security_info`, 9
`trusted_entity_vkeys`, 10 `member_root_hash`, 11 `requires_sender_kyc`, 12 `requires_receiver_kyc`,
13 `network_id` and 14 `upgrades_locked`. Apply the same `max_global_state_datum_bytes` (recommended
8192) to the mint and the logic; the serialised genesis datum must fit under it, and later actions
that grow the datum are refused beyond it. Nothing on chain ties the two values together: assert in
the deployment script that they are equal and positive. A logic cap below the genesis datum's size
would refuse every write that grows the datum (adding trusted entities, larger security info,
setting the member root, raising the supply cap, and burns that lengthen `mintable_amount`'s
encoding) until a rotation, which `LockUpgrades` makes impossible. Before locking, check it with a
write that grows the datum, such as adding and then removing a trusted entity; a same-size write
passes whatever the cap. In operation, keep headroom below the cap: a datum sitting exactly at it
refuses even a burn that adds a byte to `mintable_amount`, until the admin shrinks it. Output each
root at its corresponding list spend validator address: each list's `Init` requires the root's
payment credential to be `Script(list_script_hash)`, the spend hash that list's mint was applied
with, so a root anywhere else is refused (the stake part is free). Nothing on chain can bind field 0
to the compiled logic hash, or a list mint's `list_script_hash` to the real spend validator, so
compare the applied hashes and field 0 **before signing**. The GlobalState mint does require the
logic field 0 names to run: add its withdrawal, with a `GlobalStateSpendRedeemer` whose
`global_state_output_index` points at the GlobalState output (the action is ignored at genesis), so
its stake credential must be registered first (§0). That proves the script runs and that its own
`max_global_state_datum_bytes` accepts the genesis datum, not that it is the right script: rebuild
`global_state_logic` from source at a pinned commit with every parameter and compare its hash with
field 0 before signing. Each list's `Init` reads no GlobalState, so nothing on chain ties fields 3
and 9 to this repository's list mints: the GlobalState mint requires that the two policy IDs they
name are 28 bytes long and differ, and that both policies mint in this transaction, which any policy
can do. So the off-chain check is load-bearing: assert that the two list policy IDs are distinct and
equal the hashes of the list mints applied with their own spend hashes. The datum's
`minting_script_credential_hash` must identify the intended current minting authority, not the
permanent proxy.

### 2. Register the other four withdrawal credentials

With `global_state_logic` registered in §0, register the applied stake credentials for
`minting_logic_validator` (proxy),
`minting_authority_validator`, `transfer_logic_validator` and
`third_party_transfer_logic_validator`. The first two **must** be registered before the CIP-113
registry insert, because registration runs both withdraw-0 scripts. The latter two must be
registered before transfers or seizures. Each validator's `publish` handler accepts
`RegisterCredential` and refuses deregistration.

### 3. Register the CIP-113 node

Insert this token's CIP-113 registry node with `key` = the issuance policy ID derived from the
permanent **proxy** hash (README, What the derived parameters must equal), fields 3 and 4 = exactly
the transfer and third-party logic script credentials the minting authority was built with
(`transfer_logic_script_hash`, `third_party_transfer_logic_script_hash`; anything else, or the two
swapped, is rejected — F08), the deployment's GlobalState policy ID, and the disabled unfracking
credential. The admin signs. GlobalState is a reference input, never spent, and must not be
deactivated.

The insert runs two zero-value withdrawals: the minting proxy and the minting authority. The
authority's redeemer is `Register`, constructor 1 of `MintingAuthorityWithdrawRedeemer`:

```aiken
Register { registry_node_output_index, global_state_ref_input_index }
```

The proxy's redeemer is a `GlobalStateLocation`:

```aiken
GlobalStateReferenced { global_state_ref_input_index }
```

The authority reads GlobalState only from `self.reference_inputs`, so a registration that spends
GlobalState is refused; the proxy's redeemer names the same reference input as the authority's
`Register`. The authority's `registry_node_output_index` must identify **this token's new node**,
not the covering node that the CIP-113 insert also outputs; the authority rejects the covering
node, which names another proxy.

Under this issuance policy, a plain `security_asset_name` mints nothing. A CIP-68 name mints
exactly its reference NFT, quantity 1, into one output: a programmable-base output (the base
layer's custody rule) carrying the metadata authority's inline stake credential, ADA plus that one
token only, and an inline `Constr 0 [metadata, version, extra]` datum (`metadata` a map, `version`
an integer) within the base layer's `max_inline_datum_bytes`. For choosing the metadata authority,
see [README: CIP-68 metadata tokens](../README.md#cip-68-metadata-tokens). No supply is minted in
this transaction. The registry's base-layer redeemers and covering node proof are version-specific;
construct them using the deployed CIP-113 implementation.

### 4. Create an operator and issue the first supply

Add a power-user node with `can_mint = True`. The admin grants the role through the power-users
list. Keep a reference to the new node for mint transactions.

The first issuance is a normal mint (see
[Mint, burn and forced transfer](#mint-burn-and-forced-transfer)), in a later transaction than the
registration: a registry insert spends the covering registry node, and the authority's `MintBurn`
refuses any transaction that spends a registry node.

## Build a normal transfer

The CIP-113 base layer spends the programmable-base token UTxOs and invokes the registered
`transfer_logic_validator` as a zero-value withdrawal. Include GlobalState as a reference input
for an ordinary transfer, plus a genuine denylist reference input for every unique sender and
receiver: a covering node, or a partially frozen holder's own node (below). A covering node's key must be below the holder's hash and its `next` link
above it; the root covers the initial empty list. The node must still sit at the denylist spend
validator address. One node can cover several holders.

A **partially frozen** holder (denylist entry with `frozen_amount: Some(f)`) has no covering node:
its action cites **its own node** in the same index field. As a destination that is enough. As a
sender, the transaction must also pay to outputs whose inline stake credential hash equals the node
key (either credential form counts) either at least `f` of the security token, or at least as much
of it as the transaction spends from that hash. To send tokens out, select enough of the holder's
own token UTxOs as inputs to pay `f` back. If the holder's balance is below `f` — the validators
never check `f` against it, so an admin can set it higher — no send can lower its balance, but the
holder can still consolidate (pay back everything it spends); surface that to the holder instead of
building a send that will fail. A balance spread over too many small UTxOs to reach `f` in one
transaction can be consolidated the same way first. The pay-back output makes the holder one of the transaction's destinations, so when
`requires_receiver_kyc` is set its destination action needs a valid KYC proof, even if
`requires_sender_kyc` is off: a partially frozen holder with lapsed KYC must renew it first. A fully frozen holder (`None`) cannot appear on either side.

For one sender and one destination, the repository's withdrawal redeemer has this shape:

```aiken
TransferLogicScriptWithdrawRedeemer {
  global_state_location: GlobalStateReferenced { global_state_ref_input_index },
  actions_for_each_input: [PartyAction {
    proof: sender_proof,
    denylist_ref_input_index: sender_denylist_ref_input_index,
  }],
  destination_actions: [PartyAction {
    proof: destination_proof,
    denylist_ref_input_index: destination_denylist_ref_input_index,
  }],
}
```

For example, with `reference_inputs = [GlobalState, denylist_root]`, set
`global_state_ref_input_index = 0` and both covering indices to `1` if the empty denylist root
covers both parties. With one token-bearing sender input and one token-bearing receiver output,
the two action lists each have one entry. Recalculate these positions after finalising the
transaction; the example does not apply once another reference input is inserted ahead of them.

For multiple parties, build one source action per unique **full stake credential** among token
inputs, and one destination action per unique full stake credential among token outputs. Preserve
the first-occurrence order in the transaction input and output lists; the validator matches
actions positionally. Both sides always need the denylist gate (absence, or a partially frozen
holder's own node). The corresponding KYC proof is
checked only when `requires_sender_kyc` or `requires_receiver_kyc` is true. The transaction fails
while paused or deactivated. See the actual schemas in
[`types/transfer_logic_script.ak`](../lib/types/transfer_logic_script.ak).

### The KYC claim

An attestation (`KycProof` variant `Cip30Attestation`, below) is an issuer's signature over exactly
this 67-byte claim; the issuer's 32-byte Ed25519 vkey must be in GlobalState's
`trusted_entity_vkeys`:

```text
credential_hash(28) | tier(1) | valid_until_ms(8, big-endian) |
issuance_policy_id(28) | network_id(1) | credential_type(1)
```

Use credential type `0x00` for a verification-key stake credential or `0x01` for a script stake
credential, and a nonzero tier. The transaction validity range must have a finite upper bound no
later than `valid_until_ms`. The signature must be over the CIP-30 COSE `Sig_structure` wrapping
the claim (next section). A raw Ed25519 signature over the bare claim is **not** accepted — that
format was removed on 2026-10-15.

The alternative `Membership` proof uses an MPF leaf with key
`credential_type(1) | credential_hash(28)` and value
`valid_until_ms(8) | issuance_policy_id(28) | network_id(1)`. Use
[`membership_leaf_key` and `membership_leaf_value`](../lib/kyc/verify.ak) as the encoding reference
and publish its tree root through `UpdateMemberRootHash`. Revoking a tree leaf does not invalidate
an independently issued attestation before that attestation expires.

### Construct an attestation (CIP-30)

`Cip30Attestation` lets an **already trusted issuer** sign the 67-byte claim with any CIP-30
wallet, hardware wallets included. A backend issuer needs no wallet: it can sign the same
`Sig_structure` bytes directly with its key (see the end of this section). The issuer's 32-byte public key must be in GlobalState's
`trusted_entity_vkeys`; a holder signing their own claim grants nothing. The transaction builder
never needs the issuer's private key.

**Keep issuer keys dedicated to issuance.** The validator does not look at the COSE headers
(address, algorithm, kid): the trusted key *is* the authorisation, and the claim binds holder,
policy, network and expiry. So *any* `signData` by a trusted key over a valid claim — or, in
hashed mode, over the BLAKE2b-224 of one — counts as an attestation. Never connect an issuer
wallet to other dApps, and treat the tool that builds the claim as trusted: in hashed mode a
Ledger shows only the hash, so the device cannot confirm what is being attested.

Build the claim as described above, then ask the issuer's wallet to sign it:

```js
const api = await window.cardano[walletName].enable();
// The address whose payment key (or stake key, for a reward address) IS the vkey registered in
// trusted_entity_vkeys. Do not rely on getChangeAddress(): multi-address/HD wallets derive a
// different key per address, and a change address can rotate — every proof would then fail as
// "untrusted issuer".
const addressHex = issuerAddressHex;
const claimHex = buildKycPayload({ /* see "The KYC claim" */ });   // 67 bytes
const { signature, key } = await api.signData(addressHex, claimHex);
```

`signature` is a hex CBOR `COSE_Sign1`, `key` a hex CBOR `COSE_Key`. Extract four parts **off
chain** (any CBOR library):

| Redeemer field | Where it comes from |
|---|---|
| `protected_header` | `COSE_Sign1[0]` — the bytes *inside* the protected bstr, verbatim, never re-encoded |
| `hashed` | the unprotected map (`COSE_Sign1[1]`) entry `"hashed"`; absent means `False` |
| `signature` | `COSE_Sign1[3]` (64 bytes) |
| `issuer_vkey` | `COSE_Key` label `-2` (32 bytes) |
| `payload` | **always your own 67-byte claim** — not `COSE_Sign1[2]` |

`COSE_Sign1` may be wrapped in CBOR tag 18. In hashed mode (`hashed: true`, which Ledger
requires) `COSE_Sign1[2]` holds `blake2b_224(claim)`, not the claim; check off chain that it equals
the hash of the claim you asked to be signed, and put the claim itself in `payload`. If the wallet
returns a detached (`nil`) payload, treat it the same way.

Before submitting, check off chain that `issuer_vkey` is in `trusted_entity_vkeys`; a key mismatch
otherwise surfaces only as a rejected transaction. None of this extraction is trusted. The validator rebuilds the COSE `Sig_structure`
`["Signature1", protected_header, h'', claim or blake2b_224(claim)]` and verifies the issuer's
Ed25519 signature over it, so a wrong extraction can only make the proof fail. Bounds: the protected
header must be 1–255 bytes (wallets produce ≈ 40–60).

```aiken
Cip30Attestation {
  cip30_proof: Cip30AttestationProof {
    protected_header, payload, hashed, signature, issuer_vkey,
  },
}
```

At the Plutus Data boundary this is `Constr(1, [Constr(0, [B(protected_header), B(payload),
Bool(hashed), B(signature), B(issuer_vkey)])])` (`Bool` is `Constr 0 []` / `Constr 1 []`;
`Membership` is `Constr(0, …)` — the indices moved when the raw `Attestation` was removed).

**Backend issuers (no wallet).** Sign the bytes the validator rebuilds,
`["Signature1", protected_header, h'', claim]` as CBOR, with the issuer's Ed25519 key, and submit
`hashed: False`. The protected header is not interpreted on chain beyond its length (1–255 bytes);
a minimal standard header is `a10127` (`{1: -8}`, alg EdDSA), which keeps the proof ≈ 40 bytes
smaller than a wallet's.
The genuine vectors in the test suites were generated off-repository with a fixed **test-only**
seed, unhashed and hashed; the hashed ones were cross-checked against Emurgo's
`cardano-message-signing` 1.1.0 (`hash_payload()`), which produced byte-identical signatures — an
independent check of the CIP-8 hashing and of the `Sig_structure` encoding. To produce vectors of
your own, sign the `Sig_structure` above with any Ed25519 library.

## Mint, burn and forced transfer

For every mint (the first included), spend the GlobalState UTxO at `global_state_proxy` (any spend redeemer; it is
ignored) and continue it at the same address, with its NFT and non-ADA value preserved. Add the
withdrawal of the GlobalState logic named in datum field 0, with redeemer
`GlobalStateSpendRedeemer { global_state_output_index, action: MintSecurity }`. `MintSecurity` is
constructor 0 and has no fields. Include the `can_mint` power-user node as a reference input,
signed by that operator, and this token's CIP-113 registry node as a reference input too: the
base layer's issuance logic needs a registry proof. The minting proxy does not read it, and it is
referenced, not spent. Besides the GlobalState logic, invoke the minting proxy and the minting
authority as zero-value withdrawals — three withdrawals in all.

**The continuing GlobalState datum.** Write it as the input datum's Data with only field 8,
`mintable_amount`, replaced by `in − minted`, where `in` is the input's `mintable_amount` and
`minted` the signed ledger quantity of `security_asset_name` minted under the issuance policy; a
burn's negative amount raises it. The minting authority's `MintBurn` refuses a different value or a
result below zero, any other changed field (fields a later logic added after field 14 included),
and a changed address or non-ADA value. Lovelace may change. A builder that round-trips the datum
through a typed v1 record drops any field after field 14 and is refused. `MintSecurity` accepts
only a transaction that mints or burns the security token, and in which field 8 alone changed; it
permits that write and does not check the amount.

```aiken
// Minting proxy withdraw redeemer (a GlobalStateLocation)
GlobalStateSpent { global_state_input_index }

// Minting authority withdraw redeemer
MintBurn {
  global_state_input_index,
  global_state_output_index,
  power_user_node_ref_input_index,
  minted_amount,
  destination_actions: [PartyAction {
    proof: destination_proof,
    denylist_ref_input_index: destination_denylist_ref_input_index,
  }],
}
```

At the Plutus Data boundary the proxy's redeemer is the `GlobalStateLocation` itself:
`GlobalStateSpent { global_state_input_index }` is `Constr(0, [Int])` and
`GlobalStateReferenced { global_state_ref_input_index }` is `Constr(1, [Int])`. `MintBurn` is
constructor 0 of `MintingAuthorityWithdrawRedeemer`, with fields `[global_state_input_index,
global_state_output_index, power_user_node_ref_input_index, minted_amount, destination_actions]`.
The proxy's and the authority's `global_state_input_index` name the same spent GlobalState input,
and `global_state_output_index` names its continuing output.

`minted_amount` must equal the actual signed quantity under `security_asset_name`, and it must not
be zero: a `MintBurn` that changes no supply is rejected, because it
would let any `can_mint` operator run the authority and the proxy beside an unrelated action. Supply
increases require one action per unique token destination, with the denylist gate (a covering
node, or a partially frozen holder's own node) and receiver KYC when enabled. The authenticated,
signing `can_mint` operator may mint to their own stake credential without a separate KYC proof;
their destination still needs the denylist gate. Only the security
asset name can be minted in a steady-state `MintBurn` transaction;
the CIP-68 reference NFT is a registration-time artefact.

A burn uses the same GlobalState, proxy and authority shape with a **negative** `minted_amount`,
an operator with `can_burn`, and no mint destination actions. Burning returns cap headroom. It
also spends a programmable-base token UTxO, so satisfy the CIP-113 base layer's required movement
path. During a pause or when the holder cannot pass the ordinary sender gates, route the burn
through `ThirdPartyAct` with a `can_force_transfer` operator as well; `can_burn` alone does not
make that base-layer path buildable. Use `GlobalStateSpent` in any accompanying transfer or
third-party withdrawal redeemer, since GlobalState is spent in this transaction.

A forced transfer invokes `third_party_transfer_logic_validator` with
`ThirdPartyTransferLogicScriptWithdrawRedeemer { global_state_location,
power_user_node_ref_input_index, destination_actions }`. The `can_force_transfer` operator signs;
destinations supply the denylist gate (a covering node, or a partially frozen holder's own node)
and enabled receiver KYC. Source KYC and denylist status — a partial freeze's floor included — are
deliberately overridden, and pause does not block seizure. Against a fully frozen or expired
holder, drain whole UTxOs: the base layer returns a partial UTxO residual to its source, which
then fails this deployment's destination checks. See
[`types/third_party_transfer_logic_script.ak`](../lib/types/third_party_transfer_logic_script.ak).

## Upgrades and operator checks

The admin can change `minting_script_credential_hash` with GlobalState's `RotateMintingScript`.
The permanent proxy delegates every mint, burn and registration decision to the new authority,
the supply debit included: it checks only the delegation. Register its stake
credential first. The new hash must differ from the admin, from the current authority and from the
GlobalState logic; nothing on chain checks that it names a working authority. Rebuild it from
source at a pinned commit with every parameter and compare its hash before signing. The supply cap
depends on the authority: verify that the replacement keeps the debit (GlobalState spent, and its
continuing output carrying `mintable_amount − minted`, never below zero), allowed asset names (only
`security_asset_name` is debited, and the "only these names" rule is the authority's), registration
structure and deactivation rules described at the top of
[`minting_authority.ak`](../validators/minting_authority.ak), and its
invariants 7 and 8: **a `MintBurn` that changes no supply authorises nothing**, and role
signatures refuse the scripts that run in the authority's own transactions.
Test an unsigned mint, a mint whose GlobalState output is not debited, and each
power-user role without its authorised signature; each should reject. **No power-user credential,
admin or minting authority may ever equal GlobalState datum field 0** (the GlobalState logic hash):
every GlobalState spend carries that logic's withdrawal, and `must_be_signed_by_credential` accepts
a withdrawal as a signature, so such a role would be exercisable by anyone. All three are guarded
on chain — the admin and minting authority when written, an operator wherever its role is used
(pause, mint/burn, seizure, sanctions) — so a misconfigured role fails closed; still avoid granting one.
The same holds for the other scripts whose withdrawal someone else can produce, where
the role is checked: the admin never equals the minting authority (genesis, `RotateAdmin`,
`RotateMintingScript`); the minting authority refuses, as operator or admin, its own hash, the
minting proxy and the transfer and seizure scripts it pins; the seizure logic refuses, as
`can_force_transfer` operator, its own hash and the current minting authority.

**Operator checklist — what is not refused on chain.** Keep these out of every role by procedure:

* any script but the rebuilt authority as the **minting authority** (`RotateMintingScript`): beyond
  the admin, the current authority and the GlobalState logic, the new value is not checked. A typo
  or an unregistered hash blocks minting, the transfer logic lets anyone mint, and an earlier
  authority build brings back what it lacked;
* this deployment's **transfer logic**, for any role outside the minting authority (GlobalState
  admin, pause, sanctions, seizure): its withdraw-0 passes for anyone when no token moves;
* this deployment's **seizure logic**, as the admin of the power-users list or as a denylist
  `is_admin` operator: any `can_force_transfer` operator can put a list write into a seizure that
  references GlobalState;
* **superseded scripts** of this deployment (a previous authority, GlobalState logic or seizure
  logic): the refusals name only the current ones, and an older authority that still accepts a
  zero-amount `MintBurn` runs for any `can_mint` operator through it;
* the CIP-113 base layer's own scripts (programmable-logic-global, issuance logic), for roles
  checked in transfers, seizures and mints;
* the **minting proxy** as a `can_force_transfer` operator: a seizure that also mints or burns
  carries the proxy's withdrawal;
* the minting proxy as **admin**: no longer a takeover, since the proxy runs without the admin only
  in `MintSecurity` transactions, but it locks the admin out of every admin action.

Before granting a role, rotating the admin or rotating the authority, compare the credential
against every script hash of this deployment, current and superseded, and of the base layer. A
match is never legitimate. A behavioural smoke test misses some of these (a seizure test that
mints nothing never runs the proxy), so do the comparison as well as the smoke test.

To change transfer or third-party logic, first `RotateMintingScript` to a minting authority built
with the new script hash (register its stake credential), because the continuing node must name
exactly the scripts the active authority was built with (F08). Then, in a **separate** transaction
(the proxy reads the spent GlobalState, so during the rotation it still delegates to the outgoing
authority), update this token's CIP-113
registry node with
`UpgradeRegistryNode { registry_node_input_index, registry_node_output_index,
global_state_location }` on the minting authority withdrawal. The base layer's in-place update
also requires the minting proxy's withdraw-0; its redeemer is the same `global_state_location` as
the authority's. The admin signs. The authority
requires the spent and continuing nodes to name this deployment's proxy and derive the same
issuance policy (it relies on CIP-113's key binding for that policy being this token's, and does not
compare it with `security_policy_id`), retains this deployment's GlobalState and disabled
unfracking setting, and checks `upgrades_locked == False`. Register replacement logic stake
credentials before their first use. This transaction cannot change the token supply.

**How a GlobalState action is submitted.** GlobalState is never governed by its spend script
alone. Spend the GlobalState UTxO at `global_state_proxy` with any redeemer (it is ignored), and add a
withdrawal from the credential in datum field 0 — the current `global_state_logic` — carrying the
`GlobalStateSpendRedeemer { global_state_output_index, action }` described below. Withdraw the
credential's whole reward balance (normally 0, but anyone can top a reward account up). The logic
finds the GlobalState input by its NFT. The proxy's address is shared by every deployment, so
locate GlobalState by the NFT, never by address.

To adjust the supply cap, spend GlobalState with `GlobalStateSpendRedeemer {
global_state_output_index, action: SetMintableAmount { new_mintable_amount } }` (constructor
index 13), signed by the admin. The continuing output must equal the input datum with only
`mintable_amount` replaced by `new_mintable_amount`, which must be non-negative; there is no upper
bound, so decode it as an arbitrary-precision integer. The value
is absolute remaining headroom, not a delta and not total supply. The transaction must not mint,
burn or spend the security token, so a raise followed by a mint takes two transactions.

To replace the GlobalState logic, rebuild the new `global_state_logic` from source at a pinned
commit with every parameter and check that its hash equals the `new_global_state_script_hash` you
will sign — on chain, the current logic proves only that the new script runs with the rotation
redeemer, not that it is a correct GlobalState logic. Register its stake credential in an
**earlier** transaction (registering and withdrawing in one transaction does not work), and dry-run
the rotation, one `MintSecurity` and a rotation back on an emulator or preprod. A rotation back to
this version needs an input it can decode: its incoming side accepts only that input with field 0
rewritten, so a logic that reshaped fields 7 onward must first restore this version's layout
through its own action, or rotate through a bridge logic that does; until then the rotation back
is refused (it fails closed). Then spend GlobalState, signed by the admin, with one
`GlobalStateSpendRedeemer { global_state_output_index, action: RotateGlobalStateScript {
new_global_state_script_hash } }` (action constructor index 14) as the redeemer of **both**
withdrawals, the current logic's (old field 0) and the new one's: the current logic requires the two
to be identical, index included. The continuing output stays at the proxy with the same non-ADA
value; its datum has field 0 set to the new hash. The datum has three zones, and the current logic
requires the output datum to be constructor 0 and its first 7 fields, the core and the pinned zone,
to equal the input's except field 0:

| Zone | Fields | Rotation |
|---|---|---|
| Core | 0 logic hash, 1 `deactivated`, 2 admin, 3 power-users list policy, 4 minting-authority hash | Kept, apart from field 0; position and type fixed forever, because the proxy, the minting proxy and both lists read it and can never be redeployed |
| Pinned | 5 `network_id`, 6 `upgrades_locked` | Kept: `network_id` binds every KYC proof to its network, and the GlobalState logic and the minting authority read the lock by position |
| Free | 7 `transfers_paused`, 8 `mintable_amount`, 9 denylist policy, 10 `security_info`, 11 trusted entities, 12 member root, 13/14 sender/receiver KYC flags | The new logic's to accept, whether edited, shortened or extended |

The current logic enforces this in the rotation transaction only; each later version must carry the
check into its own rotation, so the rule is absolute only after `LockUpgrades`. This version, as the
new logic, accepts exactly the input datum with field 0 rewritten. The new hash must differ from the
admin and the minting authority. No security token may be minted, burned or spent in the same
transaction.

The minting authority's `MintBurn` mint path and the transfer and seizure logic decode all 15
fields strictly and ignore anything after field 14; a `MintBurn` burn reads fields 0, 1, 3 and 8 by
position. So a successor that retypes, reorders or shortens any of fields 7–14 needs those readers
replaced first, before `LockUpgrades`. `Register` and
`UpgradeRegistryNode` decode only fields 0–6. The upgrade takes two transactions:

1. `RotateMintingScript` to an authority built with the new transfer and seizure hashes. Until step
   2 the datum keeps the old layout, and that authority reads it.
2. One transaction carrying `RotateGlobalStateScript` and that authority's `UpgradeRegistryNode`,
   which re-points the registry node at the new transfer and seizure scripts. They can share a
   transaction because `UpgradeRegistryNode` reads only fields 0–6, which the rotation keeps.

While this version is installed, off-chain readers can read every v1 field by position. After a
rotation only fields 0–6 keep their v1 meaning: read fields 7 onward by the installed logic's
layout, and ignore fields after field 14 unless they know the installed logic's use of them. The v1
layout is `GlobalStateDatum`; `decode_global_state_core` is the on-chain core reader and
`decode_global_state_pinned` reads fields 0–6.

`LockUpgrades` irreversibly closes the authority-rotation, registry-upgrade,
GlobalState-logic-rotation and list-migration paths, and admin changes to the supply cap, for
**later** transactions. A registry upgrade bundled into the same transaction can still read the
unlocked input state and succeed; inspect all redeemers in the locking transaction. Admin-only
GlobalState actions similarly expose their pre-state to a bundled registry operation. The lock is
enforced by the installed GlobalState logic itself, so after it the cap is final only if that logic
is a reviewed build of this repository. The lock also makes the installed minting authority
permanent, and that authority enforces the registry-upgrade lock itself. Before locking, check datum
fields 0 and 4 against rebuilds (see [README: Deployment
checklist](../README.md#deployment-checklist)). Record the active script hashes, operator
credentials, base-layer version and lock transaction as deployment artifacts. For final retirement,
follow the ordered [decommissioning
runbook](security/security-fixes.md#the-decommissioning-runbook-in-order).

### Migrating the lists

`MigrateLists` replaces either list, or both, before `LockUpgrades`. It rewrites datum fields 3
(power-users policy ID) and 9 (denylist policy ID) together and nothing else; readers authenticate
list elements by these policy IDs alone, so the switch takes effect for every later transaction. Its
redeemer has two fields, the two new policy IDs. Beyond the guards every GlobalState action shares,
it checks only five things: the admin's signature, upgrades not locked, both ids 28 bytes, at least
one id different from its current value, and the output datum equal to the input with fields 3 and 9
replaced. It does not check the new lists' roots, addresses, contents or code, nor any relation
between the ids: a swap of the two lists, or two equal ids, passes. The admin is trusted for this
choice. On chain, a check cannot prove that a policy ID runs this repository's list code, so the new
ids are verified off-chain before signing (step 4).

A list is created with its mint's `Init`, at genesis or at any later time; `InitAfterGenesis` no
longer exists. `Init` is gated only by the instance's one-shot nonce, `init_input_out_ref`, so a
fresh nonce gives a new policy ID even with identical code. It needs no GlobalState and no admin
signature: whoever creates the root gains no control, because every change to a list's contents is
gated through GlobalState — by the GlobalState admin for the power-users list, and by an `is_admin`
power user under the current field 3 for the denylist. Genesis wiring is still forced by the
GlobalState mint, which requires both list policies its datum names to mint in the genesis
transaction.

First **pause transfers** (`PauseTransfers`, a `can_pause` operator), so no transfer runs while the
lists are copied. Mints, burns and seizures stay available during a pause, and the old lists stay
writable (see the drift note below). Then, in order:

1. **Compile each new list mint with a fresh nonce.** Reserve a fresh one-shot UTxO and apply the
   list mint with the same `global_state_policy_id`, that UTxO as `init_input_out_ref`, and its
   spend validator's hash as `list_script_hash` (unchanged list code reuses the current spend
   validator). The new nonce gives the new instance its own policy ID even with identical code.
   Register and publish whatever new code needs.
2. **Create the root with `Init`.** Submit the mint with `Init { root_output_index }` (constructor
   index 0 in both `MintRedeemer` types): spend the nonce and mint the root alone to
   `Script(list_script_hash)`. No GlobalState and no admin signature are needed.
3. **Populate the new list** through the normal gated actions while the old list stays in force:
   copy every operator node into the new power-users list and every entry into the new denylist,
   with the new instance's mint.
4. **Verify off-chain.** Recompute each new policy ID from this repository's list mint, applied with
   its `global_state_policy_id`, the chosen nonce and its `list_script_hash`, and compare it with
   the id you will submit. Confirm the contents: the new denylist has every entry of the old, each
   with the same `frozen_amount`, and the new power-users list grants exactly the intended roles.
   `MigrateLists` checks none of this.
5. **Submit `MigrateLists`**, admin-signed: spend GlobalState with `GlobalStateSpendRedeemer {
   global_state_output_index, action: MigrateLists { new_power_user_linked_list_policy_id,
   new_denylist_linked_list_policy_id } }` (action constructor index 15). An unchanged list keeps
   its current id. No reference input is needed. The continuing output is the input datum with
   fields 3 and 9 replaced, nothing else changed or appended. Both ids must be 28 bytes, and at
   least one must change. No security token may be minted, burned or spent in the same transaction.

Then **unpause** (`PauseTransfers`, under an operator node of the list now in field 3).

**Drift.** An entry added to or removed from the old list during the copy must be copied too. Freeze
sanction and operator changes during the copy, or re-check both lists immediately before the switch.

**Reclaim.** Once the switch is done the old list is inert, and its nodes' min-ADA can be reclaimed
through the normal gated Remove actions, which do not require GlobalState to name that list (pinned
by `power_users_remove_succeeds_on_a_list_global_state_no_longer_names` and
`denylist_remove_succeeds_on_a_list_global_state_no_longer_names`).

Old and new elements never mix: after the switch every reader authenticates under the new policy
IDs, so a transaction citing an old node is refused, and before it a new node is refused. The
failure is closed. Switching only the power-users list leaves the permanent denylist code reading
operators under field 3, so the new power-users list must keep the `PowerUser` datum shape (and the
library's `"Node"` key layout). The old lists stay on chain, still mutable under their own rules but
read by nothing. Their roots can be deinitialised only after `DeactivateContract`. A new instance
built from the same code shares its spend address with the old list. Do not mix old-list and
new-list spends in one transaction: each list mint checks only its own policy. `Init` does not read
the upgrade lock, so a list can still be created after `LockUpgrades`, but it stays inert:
`MigrateLists` is closed then, so no reader ever authenticates under its policy.
