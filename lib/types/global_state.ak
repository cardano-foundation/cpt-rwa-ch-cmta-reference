use aiken/builtin
use aiken/collection/list
use cardano/address.{Address, Script}
use cardano/assets.{Assets, from_asset}
use cardano/transaction.{
  Datum, InlineDatum, Input, NoDatum, Output, OutputReference,
}
use cardano/value
use constants
use utils

/// Free-form metadata attached to a trusted entity (e.g. jurisdiction, provider
/// URL, etc.). Unused by on-chain logic; kept for forward-compat.
pub type TrustedEntityMetadata =
  Data

/// Where in a transaction the GlobalState UTxO is to be found.
///
/// A UTxO cannot be both spent and referenced — Conway rejects a transaction
/// whose `inputs` and `reference_inputs` overlap — so any validator that only
/// needs to READ the GlobalState datum must let the caller say which list it
/// is in, or it silently dictates the shape of every transaction it takes part
/// in. That is not hypothetical: a burn MUST spend GlobalState (the minting
/// authority's `MintBurn` reads it from the spent inputs, and debits or
/// credits `mintable_amount` in its continuing output), and any co-running
/// validator hard-wired to `reference_inputs` makes that burn unbuildable.
///
/// Both forms are equally authentic: authenticity comes from the single
/// GlobalState NFT, which is present wherever the UTxO appears. What the two
/// forms do NOT share is whether the GlobalState logic ran — so a caller that
/// needs the datum's constraints ENFORCED (rather than merely read) must
/// require `GlobalStateSpent` itself; this type deliberately does not decide
/// that for anyone.
pub type GlobalStateLocation {
  /// Index into `transaction.inputs`.
  GlobalStateSpent { global_state_input_index: Int }
  /// Index into `transaction.reference_inputs`.
  GlobalStateReferenced { global_state_ref_input_index: Int }
}

/// GlobalState datum — authenticated by the single global_state NFT.
///
/// INVARIANT: field ORDER is load-bearing. Every getter and setter below
/// addresses the datum positionally through the shared `idx_*` constants, and
/// `global_state_logic` rewrites exactly one field by index on every branch
/// (the outgoing side of `RotateGlobalStateScript` rewrites field 0 and keeps
/// fields 0–6; `MigrateLists` rewrites fields 3 and 9 together). Reordering,
/// inserting or removing a field silently reads or writes the wrong one — the
/// tripwire test `gs_getters_read_correct_fields` exists to turn that into a
/// build failure.
///
/// The datum has three zones.
///
/// CORE (0–4). The `GlobalStateCore`: what the permanent scripts, which can
/// never be redeployed (the GlobalState proxy, the minting proxy, the
/// power-users and denylist lists), read after genesis. Their position and
/// type are fixed forever.
///
/// PINNED (5–6). Kept, with the core, by the outgoing side of every rotation
/// (`GlobalStatePinned`). `network_id` is the only field after the core with
/// no setter, and it is bound into every KYC proof against cross-network
/// replay, so a rotation free to rewrite it would add a power over it that no
/// action grants. `upgrades_locked` is read by position by two scripts, the
/// GlobalState logic and the minting authority's `UpgradeRegistryNode`, so a
/// successor that moved it could leave the authority reading False after
/// `LockUpgrades`.
///
/// FREE (7–14). Admin-owned configuration. A rotation may edit, drop or
/// extend these fields; the incoming logic vets what it is handed (this
/// version's incoming side accepts only the datum with field 0 rewritten).
/// The replaceable readers (minting authority, transfer and third-party
/// logic) decode all 15 fields strictly and ignore anything after them
/// (`decode_global_state`), so a successor that retypes, reorders or drops a
/// field from 7 onward needs those readers rotated first, in a coordinated
/// redeploy.
///
/// THE LIMIT. The outgoing logic enforces the pinned zone in the rotation
/// transaction only: the outgoing side of `RotateGlobalStateScript` requires
/// the output's first 7 fields to equal the input's except field 0. After
/// that, the installed logic's own code governs, so a successor must carry
/// fields 0–6 forward in its own rotation. It is absolute only after
/// `LockUpgrades`.
pub type GlobalStateDatum {
  // ── CORE (0–4) — read by the permanent scripts; see `GlobalStateCore` ──────
  // Credential hash of the GlobalState LOGIC script (a withdraw validator,
  // `global_state_logic` in validators/global_state_logic.ak). FIELD 0 FOREVER: the
  // permanent spend proxy (`global_state_proxy`) that holds the NFT reads only
  // this field and requires this credential's withdraw-0 in every spend, so
  // every GlobalState rule lives in the script named here. Rotatable through
  // `RotateGlobalStateScript` (admin-signed, until `upgrades_locked`). Must never
  // equal the admin, the minting authority or any power-user credential: every
  // GlobalState transaction carries this withdrawal, and
  // `must_be_signed_by_credential` accepts a withdrawal as a signature.
  global_state_script_credential_hash: ByteArray,
  // If true, the protocol is deactivated and no action can be executed
  // This flag is irreversible and can only be set to true. It is meant to be used in case of decimissioning the protocol or in case of a critical bug that requires the protocol to be deactivated.
  // Can only be set if transfers are paused. Once set to true, it cannot be reverted back to false.
  deactivated: Bool,
  //Key-hash of the protocol administrator. Rotatable via RotateAdmin action.
  // Never the minting authority (field 4): genesis and `RotateAdmin` refuse
  // it, and `RotateMintingScript` refuses an authority equal to it. Use a key
  // or a native multisig, never a script of this deployment: such a script
  // runs in transactions its holder does not sign.
  admin_credential_hash: ByteArray,
  //PowerUsers linked list minting policy
  power_user_linked_list_policy_id: ByteArray,
  // Credential hash of the currently-active minting authority script (see
  // validators/minting_authority.ak). `minting_logic_script.ak` — the
  // permanent, CIP-113-registered proxy every registry node's
  // `minting_logic_script` field is frozen to forever — never encodes mint/
  // burn business rules (KYC, denylist, power-user roles) itself; for every
  // steady-state mint/burn it instead requires THIS credential's withdraw-0
  // to also be present in the same transaction, delegating the entire "is
  // this mint authorised" decision to whatever script this field currently
  // names. Rotatable in place via `RotateMintingScript`, admin-signed only —
  // this is the CIP-113 upgrade path: swap the authority implementation
  // (different KYC integration, different compliance rules, a bugfix)
  // without ever touching the registry or redeploying the proxy.
  //
  // DEPLOYMENT REQUIREMENT, not enforced on-chain: this must name a script
  // whose withdraw-0 genuinely decides whether a mint is allowed. Pointing
  // it at any OTHER withdraw-capable script in this deployment silently
  // disables every mint control — `transfer_logic_script` is the worst case,
  // since its withdraw-0 needs no signature at all, so anyone could then
  // mint up to the supply cap with no KYC, denylist or power-user checks.
  //
  // This is deliberately left to off-chain tooling rather than guarded here.
  // An on-chain reserved-hash list would not stop a malicious admin (who
  // would simply deploy their own permissive authority), and it would go
  // STALE the moment `transfer_logic_script` is upgraded through
  // `UpgradeRegistryNode` — the list is fixed at compile time, while the
  // scripts it names are not, and refreshing it would mean migrating
  // the GlobalState logic itself (`RotateGlobalStateScript`) for every such change.
  //
  // Verify instead at deployment and after every rotation, with a smoke test
  // that a mint lacking a power-user signature is REJECTED. The failure mode
  // is silent and fails OPEN, so it will not surface on its own.
  //
  // EXTEND THAT SMOKE TEST TO ALL FIVE POWER-USER ROLES. The warning
  // above is written about this field, but the mechanism is
  // `utils.must_be_signed_by_credential`, which gates `is_admin`, `can_mint`,
  // `can_burn`, `can_pause` and `can_force_transfer` identically. Any of those
  // credentials set to a permissive script hash is satisfiable by a stranger.
  // The always-present ones are refused where the role is checked:
  // the minting authority refuses its own hash, the minting proxy and the
  // transfer and seizure scripts it pins, as operator and as admin; the
  // seizure logic refuses its own hash and this field's authority as
  // operator. Every other script stays an operator rule (see the security
  // notes' residuals table). After granting or rotating any role, assert that
  // an operation exercising it without that operator's signature is REJECTED.
  minting_script_credential_hash: ByteArray,
  // ── PINNED (5–6) — kept by every rotation; see above ───────────────────────
  // Network this deployment targets. Field 5, pinned.
  // Bound into every KYC proof payload to prevent cross-network
  // replay. Set once at genesis and IMMUTABLE under this logic: no action has
  // a setter for it, every branch carries it forward unchanged, and the
  // outgoing side of `RotateGlobalStateScript` keeps it with the rest of the
  // pinned zone, so a rotation cannot change it either. A replacement logic's
  // own actions are its own (see THE LIMIT above).
  network_id: Int,
  // Field 6, pinned. ONE-WAY upgrade lock. While False (the genesis value) all
  // five paths below are open; once set True by `LockUpgrades` it can never be
  // cleared — no branch writes it back, and every branch reproduces the datum
  // wholesale, so there is no path that unsets it. Setting it permanently
  // freezes:
  //
  //   * `RotateMintingScript` — the minting authority can no longer be
  //     swapped, so the mint/burn rules in force become final;
  //   * the CIP-113 registry-node upgrade — `transfer_logic_script` and
  //     `third_party_transfer_logic_script` can no longer be re-pointed, so
  //     the transfer rules in force become final; and
  //   * `SetMintableAmount` — the admin can no longer reset the supply
  //     headroom, so `mintable_amount` moves only through mint and burn;
  //   * `MigrateLists` — the power-users and denylist lists can no longer be
  //     replaced, so the two list policy ids become final; and
  //   * `RotateGlobalStateScript` — the GlobalState logic itself can no longer
  //     be replaced, so the rules of every GlobalState action become final.
  //
  // This is the on-chain form of "this token's rules can no longer change",
  // meaningful to holders and regulators precisely BECAUSE an admin key
  // compromise cannot undo it.
  //
  // CONSEQUENCE OF IT BEING ONE FLAG: locking gives up the
  // ability to patch a buggy or compromised minting authority as well. After
  // this is set, the only remaining lever over the token is
  // `DeactivateContract`. Lock only when the deployment is considered final.
  //
  // Pinned because two scripts read it by position: the GlobalState logic and
  // the minting authority's `UpgradeRegistryNode`, which reads it through the
  // pinned decode (`resolve_global_state_pinned`). A successor's lock must
  // write this field and its rotation keep it, or the authority would keep
  // reading False.
  upgrades_locked: Bool,
  // ── FREE (7–14) — the incoming logic's to vet across a rotation; see above ─
  //If true, no transfer can be executed
  transfers_paused: Bool,
  //Remaining supply HEADROOM, not total supply. The minting authority's
  //`MintBurn` debits it on every mint and credits it on every burn, in the
  //same transaction; `MintSecurity` is the GlobalState action that permits
  //that one write. The admin may also set it to an absolute value via
  //`SetMintableAmount` until `upgrades_locked`. Field 8, free: no permanent
  //script reads it. Before the lock, a rotation the incoming logic accepts is
  //a second path that can amend it; this version's incoming side refuses
  //that, accepting only the datum with field 0 rewritten.
  mintable_amount: Int,
  //Denylist linked list minting policy (presence = frozen: fully, or partially
  //when the entry carries `frozen_amount: Some(f)`)
  denylist_linked_list_policy_id: ByteArray,
  //Regulation (eg. BaFin) compliancy info, not directly used in the contracts
  security_info: Data,
  //Trusted Entity List — sorted ascending by vkey. Key = 32-byte Ed25519 vkey
  //used to verify KYC proofs. Value = free-form metadata (operator-defined).
  trusted_entity_vkeys: Pairs<ByteArray, TrustedEntityMetadata>,
  /// Root hash of the MPF membership tree (32 bytes); empty = no members yet
  member_root_hash: ByteArray,
  // Whether KYC is required for sending transfers.
  requires_sender_kyc: Bool,
  // Whether KYC is required for receiving transfers.
  requires_receiver_kyc: Bool,
}

// ============================================================================
// Field accessors
// ============================================================================
// Field indices into the GlobalStateDatum Constr — the single source of truth
// for on-chain field order, shared by the getters below and by the GlobalState
// logic's `replace_data_field` write path. Guarded by
// `gs_getters_read_correct_fields` (see Tests): reorder/insert/remove a field
// in GlobalStateDatum and that test fails, flagging every index user.

pub const idx_global_state_script_credential_hash = 0

pub const idx_deactivated = 1

pub const idx_admin_credential_hash = 2

pub const idx_power_user_linked_list_policy_id = 3

pub const idx_minting_script_credential_hash = 4

pub const idx_network_id = 5

pub const idx_upgrades_locked = 6

pub const idx_transfers_paused = 7

pub const idx_mintable_amount = 8

pub const idx_denylist_linked_list_policy_id = 9

pub const idx_security_info = 10

pub const idx_trusted_entity_vkeys = 11

pub const idx_member_root_hash = 12

pub const idx_requires_sender_kyc = 13

pub const idx_requires_receiver_kyc = 14

// Getters take the already-unconstr'd field list (`builtin.unconstr_fields`),
// hiding the index + builtin unwrap behind a typed name. Reading several fields?
// Call `builtin.unconstr_fields` once and pass the list to each getter.

pub fn get_global_state_script_credential_hash(fields: List<Data>) -> ByteArray {
  builtin.un_b_data(
    utils.safe_list_at(fields, idx_global_state_script_credential_hash),
  )
}

pub fn get_deactivated(fields: List<Data>) -> Bool {
  utils.data_to_bool(utils.safe_list_at(fields, idx_deactivated))
}

pub fn get_transfers_paused(fields: List<Data>) -> Bool {
  utils.data_to_bool(utils.safe_list_at(fields, idx_transfers_paused))
}

pub fn get_mintable_amount(fields: List<Data>) -> Int {
  builtin.un_i_data(utils.safe_list_at(fields, idx_mintable_amount))
}

pub fn get_admin_credential_hash(fields: List<Data>) -> ByteArray {
  builtin.un_b_data(utils.safe_list_at(fields, idx_admin_credential_hash))
}

pub fn get_power_user_linked_list_policy_id(fields: List<Data>) -> ByteArray {
  builtin.un_b_data(
    utils.safe_list_at(fields, idx_power_user_linked_list_policy_id),
  )
}

pub fn get_denylist_linked_list_policy_id(fields: List<Data>) -> ByteArray {
  builtin.un_b_data(
    utils.safe_list_at(fields, idx_denylist_linked_list_policy_id),
  )
}

pub fn get_security_info(fields: List<Data>) -> Data {
  utils.safe_list_at(fields, idx_security_info)
}

pub fn get_trusted_entity_vkeys(
  fields: List<Data>,
) -> Pairs<ByteArray, TrustedEntityMetadata> {
  expect entries: Pairs<ByteArray, TrustedEntityMetadata> = utils.safe_list_at(
    fields,
    idx_trusted_entity_vkeys,
  )
  entries
}

pub fn get_member_root_hash(fields: List<Data>) -> ByteArray {
  builtin.un_b_data(utils.safe_list_at(fields, idx_member_root_hash))
}

pub fn get_requires_sender_kyc(fields: List<Data>) -> Bool {
  utils.data_to_bool(utils.safe_list_at(fields, idx_requires_sender_kyc))
}

pub fn get_requires_receiver_kyc(fields: List<Data>) -> Bool {
  utils.data_to_bool(utils.safe_list_at(fields, idx_requires_receiver_kyc))
}

pub fn get_network_id(fields: List<Data>) -> Int {
  builtin.un_i_data(utils.safe_list_at(fields, idx_network_id))
}

pub fn get_minting_script_credential_hash(fields: List<Data>) -> ByteArray {
  builtin.un_b_data(
    utils.safe_list_at(fields, idx_minting_script_credential_hash),
  )
}

pub fn get_upgrades_locked(fields: List<Data>) -> Bool {
  utils.data_to_bool(utils.safe_list_at(fields, idx_upgrades_locked))
}

// Setters mirror the getters: each rebuilds the GlobalStateDatum `Data` from the
// field list with exactly one field replaced, hiding the constructor index, the
// index, and the typed->Data conversion. Aiken inlines these, so there's no
// runtime cost over the raw builtins. Guarded by `gs_setters_round_trip`.

pub fn set_global_state_script_credential_hash(
  fields: List<Data>,
  value: ByteArray,
) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      fields,
      idx_global_state_script_credential_hash,
      builtin.b_data(value),
    ),
  )
}

pub fn set_deactivated(fields: List<Data>, value: Bool) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(fields, idx_deactivated, utils.bool_to_data(value)),
  )
}

pub fn set_transfers_paused(fields: List<Data>, value: Bool) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      fields,
      idx_transfers_paused,
      utils.bool_to_data(value),
    ),
  )
}

pub fn set_mintable_amount(fields: List<Data>, value: Int) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(fields, idx_mintable_amount, builtin.i_data(value)),
  )
}

pub fn set_admin_credential_hash(fields: List<Data>, value: ByteArray) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      fields,
      idx_admin_credential_hash,
      builtin.b_data(value),
    ),
  )
}

pub fn set_security_info(fields: List<Data>, value: Data) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(fields, idx_security_info, value),
  )
}

pub fn set_trusted_entity_vkeys(
  fields: List<Data>,
  value: Pairs<ByteArray, TrustedEntityMetadata>,
) -> Data {
  let value_data: Data = value
  builtin.constr_data(
    0,
    utils.replace_data_field(fields, idx_trusted_entity_vkeys, value_data),
  )
}

pub fn set_member_root_hash(fields: List<Data>, value: ByteArray) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      fields,
      idx_member_root_hash,
      builtin.b_data(value),
    ),
  )
}

pub fn set_requires_sender_kyc(fields: List<Data>, value: Bool) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      fields,
      idx_requires_sender_kyc,
      utils.bool_to_data(value),
    ),
  )
}

pub fn set_requires_receiver_kyc(fields: List<Data>, value: Bool) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      fields,
      idx_requires_receiver_kyc,
      utils.bool_to_data(value),
    ),
  )
}

pub fn set_upgrades_locked(fields: List<Data>, value: Bool) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      fields,
      idx_upgrades_locked,
      utils.bool_to_data(value),
    ),
  )
}

pub fn set_minting_script_credential_hash(
  fields: List<Data>,
  value: ByteArray,
) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      fields,
      idx_minting_script_credential_hash,
      builtin.b_data(value),
    ),
  )
}

// The one setter that replaces two fields: `MigrateLists` switches both list
// policy ids (fields 3 and 9) in one write.
pub fn set_list_policy_ids(
  fields: List<Data>,
  power_user_linked_list_policy_id: ByteArray,
  denylist_linked_list_policy_id: ByteArray,
) -> Data {
  builtin.constr_data(
    0,
    utils.replace_data_field(
      utils.replace_data_field(
        fields,
        idx_power_user_linked_list_policy_id,
        builtin.b_data(power_user_linked_list_policy_id),
      ),
      idx_denylist_linked_list_policy_id,
      builtin.b_data(denylist_linked_list_policy_id),
    ),
  )
}

/// Resolves GlobalState from wherever the caller says it is, authenticates it
/// via the GS NFT, and returns its parsed inline datum in the full v1 layout.
/// FOR THE REPLACEABLE READERS ONLY: a permanent script must use
/// `gs_core_from_output` / `gs_core_from_ref_input`, which read only the
/// core, so it never depends on a field it does not need.
///
/// Use this in any validator that merely READS the datum. Pinning such a validator to reference inputs forbids every
/// transaction that must also spend GlobalState — see `GlobalStateLocation`.
///
/// Fails (UPLC error) if: index out of range, NFT missing, datum non-inline,
/// or datum shape invalid.
pub fn resolve_global_state(
  inputs: List<Input>,
  reference_inputs: List<Input>,
  location: GlobalStateLocation,
  global_state_policy_id: ByteArray,
) -> GlobalStateDatum {
  gs_datum_from_output(
    gs_output_at(inputs, reference_inputs, location),
    global_state_policy_id,
  )
}

/// The output `location` names: the one place either resolver finds the
/// GlobalState UTxO. Fails (UPLC error) if the index is out of range.
fn gs_output_at(
  inputs: List<Input>,
  reference_inputs: List<Input>,
  location: GlobalStateLocation,
) -> Output {
  when location is {
    GlobalStateSpent { global_state_input_index } ->
      utils.safe_list_at(inputs, global_state_input_index).output
    GlobalStateReferenced { global_state_ref_input_index } ->
      utils.safe_list_at(reference_inputs, global_state_ref_input_index).output
  }
}

/// The raw inline datum of `gs_output`, once the single GlobalState NFT has
/// authenticated it (see `gs_datum_from_output`): the one place the
/// replaceable readers check the NFT. `gs_core_from_output` keeps its own copy
/// of the check, because calling this helper changes the compiled bytes, and
/// so the hashes, of the permanent scripts. Fails (UPLC error) if the NFT is
/// missing or the datum is not inline.
fn authenticated_gs_datum(
  gs_output: Output,
  global_state_policy_id: ByteArray,
) -> Data {
  expect
    value.quantity_of(
      assets.to_value(gs_output.value),
      global_state_policy_id,
      constants.global_state_asset_name,
    ) == 1
  expect InlineDatum(gs_raw) = gs_output.datum
  gs_raw
}

/// Authenticates a UTxO as the real GlobalState and returns its datum.
///
/// Holding the single GlobalState NFT is what proves authenticity: it is
/// minted exactly once, at genesis, against a one-shot UTxO reference that
/// can never be consumed again, and `global_state_logic` preserves
/// it in the continuing output on every branch. So a UTxO carrying it IS the
/// GlobalState, wherever it appears — spent as an input or merely
/// referenced. The supply cap is enforced by the minting authority's
/// `MintBurn`, which itself requires GlobalState SPENT for any mint or burn;
/// this function alone does not distinguish the two.
pub fn gs_datum_from_output(
  gs_output: Output,
  global_state_policy_id: ByteArray,
) -> GlobalStateDatum {
  decode_global_state(authenticated_gs_datum(gs_output, global_state_policy_id))
}

/// Number of `GlobalStateDatum` fields this version defines and reads.
pub const gs_field_count = 15

/// Decode a GlobalState datum, IGNORING any fields after the first
/// `gs_field_count`. The strict-decode choke point for the v1 readers.
///
/// The v1 reader, used by this version's replaceable scripts (the GlobalState
/// logic, minting authority, transfer and third-party logic). The permanent
/// scripts use `decode_global_state_core` instead, and a reader that needs
/// only fields 0–6 uses `decode_global_state_pinned`.
///
/// Why lenient: a later GlobalState logic may extend the datum after field
/// 14, and a plain `expect gs: GlobalStateDatum = raw` rejects ANY extra field
/// (measured). Fields 7–14 are still decoded strictly, so a logic that
/// retypes, reorders or drops one of them needs these readers rotated first;
/// see `GlobalStateDatum`.
///
/// Nothing is lost by ignoring the tail: the datum is authenticated by the
/// NFT and only ever written by genesis (strictly sanitised) and by GlobalState
/// branches. The 15 known fields are still decoded strictly — a wrong type or
/// a short datum traps, and the constructor must be 0.
pub fn decode_global_state(raw: Data) -> GlobalStateDatum {
  let constr = builtin.un_constr_data(raw)
  expect builtin.fst_pair(constr) == 0
  let known = list.take(builtin.snd_pair(constr), gs_field_count)
  expect gs: GlobalStateDatum = builtin.constr_data(0, known)
  gs
}

/// The core of every GlobalState datum: fields 0–4, what the permanent scripts
/// read after genesis. The GlobalState proxy reads field 0, the minting proxy
/// 1 and 4, the power-users list 1 and 2, the denylist list 1, 2 and 3. Their
/// position and type are fixed forever. Fields 5–6 are pinned across a
/// rotation too (see `GlobalStateDatum`), but only these five are read by
/// code that can never be redeployed.
pub type GlobalStateCore {
  global_state_script_credential_hash: ByteArray,
  deactivated: Bool,
  admin_credential_hash: ByteArray,
  power_user_linked_list_policy_id: ByteArray,
  minting_script_credential_hash: ByteArray,
}

/// Number of fields in `GlobalStateCore`.
pub const gs_core_field_count = 5

/// Decode only the core of a GlobalState datum, IGNORING every field after
/// it — whatever its number, order or types. The decoder for every permanent
/// script. Still strict where it reads: the constructor must be 0, all five
/// core fields must exist, and each must have its type (a typed
/// `expect`, never `utils.data_to_bool`, which would read a malformed flag as
/// False and fail open on `deactivated`).
pub fn decode_global_state_core(raw: Data) -> GlobalStateCore {
  let constr = builtin.un_constr_data(raw)
  expect builtin.fst_pair(constr) == 0
  let core = list.take(builtin.snd_pair(constr), gs_core_field_count)
  expect gs: GlobalStateCore = builtin.constr_data(0, core)
  gs
}

/// `gs_datum_from_output` for the permanent scripts: authenticates the UTxO by
/// the GlobalState NFT and decodes only the core.
pub fn gs_core_from_output(
  gs_output: Output,
  global_state_policy_id: ByteArray,
) -> GlobalStateCore {
  expect
    value.quantity_of(
      assets.to_value(gs_output.value),
      global_state_policy_id,
      constants.global_state_asset_name,
    ) == 1
  expect InlineDatum(gs_raw) = gs_output.datum
  decode_global_state_core(gs_raw)
}

/// Resolves a GlobalState reference input for the permanent scripts (core only).
pub fn gs_core_from_ref_input(
  reference_inputs: List<Input>,
  ref_index: Int,
  global_state_policy_id: ByteArray,
) -> GlobalStateCore {
  gs_core_from_output(
    utils.safe_list_at(reference_inputs, ref_index).output,
    global_state_policy_id,
  )
}

/// The pinned zone of every GlobalState datum: the core (fields 0–4) and
/// fields 5–6, `network_id` and `upgrades_locked`. The outgoing side of every
/// rotation keeps these seven (see `GlobalStateDatum`), so a reader that needs
/// no free field (7–14) decodes only them and keeps working whatever a later
/// logic writes after them.
pub type GlobalStatePinned {
  global_state_script_credential_hash: ByteArray,
  deactivated: Bool,
  admin_credential_hash: ByteArray,
  power_user_linked_list_policy_id: ByteArray,
  minting_script_credential_hash: ByteArray,
  network_id: Int,
  upgrades_locked: Bool,
}

/// Number of fields in `GlobalStatePinned`.
pub const gs_pinned_field_count = 7

/// Decode only the pinned zone of a GlobalState datum, IGNORING every field
/// after it — whatever its number, order or types. Strict where it reads, as
/// `decode_global_state_core`: the constructor must be 0, all seven pinned
/// fields must exist, and each must have its type.
pub fn decode_global_state_pinned(raw: Data) -> GlobalStatePinned {
  let constr = builtin.un_constr_data(raw)
  expect builtin.fst_pair(constr) == 0
  let pinned = list.take(builtin.snd_pair(constr), gs_pinned_field_count)
  expect gs: GlobalStatePinned = builtin.constr_data(0, pinned)
  gs
}

/// `gs_datum_from_output` for the pinned zone: authenticates the UTxO by the
/// GlobalState NFT and decodes only fields 0–6.
fn gs_pinned_from_output(
  gs_output: Output,
  global_state_policy_id: ByteArray,
) -> GlobalStatePinned {
  decode_global_state_pinned(
    authenticated_gs_datum(gs_output, global_state_policy_id),
  )
}

/// `resolve_global_state` for the pinned zone: resolves GlobalState from
/// wherever the caller says it is, authenticates it via the GS NFT, and
/// decodes only fields 0–6. For a replaceable reader that needs no free
/// field, so a later logic may reshape fields 7 onward without it.
///
/// Fails (UPLC error) if: index out of range, NFT missing, datum non-inline,
/// or the pinned zone's shape invalid.
pub fn resolve_global_state_pinned(
  inputs: List<Input>,
  reference_inputs: List<Input>,
  location: GlobalStateLocation,
  global_state_policy_id: ByteArray,
) -> GlobalStatePinned {
  gs_pinned_from_output(
    gs_output_at(inputs, reference_inputs, location),
    global_state_policy_id,
  )
}

/// Read the admin credential from an authenticated GlobalState reference
/// input, rejecting (trapping) if the protocol is `deactivated`.
///
/// Every admin-gated caller uses this one. A plain "read the admin" variant
/// without the deactivation check existed alongside it and was removed as dead
/// code — deliberately, so there is no second reader for a future caller to
/// pick up by mistake. A decommissioned protocol must execute no further
/// administrative action, matching the `deactivated` field contract ("no
/// action can be executed").
pub fn active_admin_from_ref_input(
  reference_inputs: List<Input>,
  ref_index: Int,
  global_state_policy_id: ByteArray,
) -> ByteArray {
  let gs = gs_core_from_ref_input(
    reference_inputs,
    ref_index,
    global_state_policy_id,
  )
  expect !gs.deactivated
  gs.admin_credential_hash
}

/// Spend actions on the global_state UTxO. Admin-gated actions read the
/// current admin credential hash from the input datum — which means the
/// compile-time owner parameter is gone. Rotation happens via `RotateAdmin`
/// with dual-signature (old + new admin).
pub type GlobalStateSpendAction {
  /// Permits the one write a security-token mint or burn makes: field 8,
  /// `mintable_amount`, and nothing else, in a transaction that mints or
  /// burns the security token under the issuance policy. It does not count:
  /// the amount written is checked by the minting authority's debit.
  MintSecurity
  PauseTransfers {
    transfers_paused: Bool,
    power_user_node_ref_input_index: Int,
  }
  ModifySecurityInfo { new_security_info: Data }
  AddTrustedEntity { vkey: ByteArray, metadata: TrustedEntityMetadata }
  RemoveTrustedEntity { vkey: ByteArray }
  UpdateTrustedEntity {
    old_vkey: ByteArray,
    new_vkey: ByteArray,
    new_metadata: TrustedEntityMetadata,
  }
  SetRequiresSenderKyc { enabled: Bool }
  SetRequiresReceiverKyc { enabled: Bool }
  UpdateMemberRootHash { new_member_root_hash: ByteArray }
  RotateAdmin { new_admin_credential_hash: ByteArray }
  /// Swaps which script's withdraw-0 minting_logic_script.ak (the permanent
  /// CIP-113 proxy) delegates mint/burn authorisation to. Admin-signed only
  /// — deliberately single-signature, unlike RotateAdmin/dual-sig patterns
  /// elsewhere: the outgoing authority's own consent is not required, since
  /// an authority being replaced (e.g. because it is buggy or compromised)
  /// is exactly the scenario this action needs to handle even when that
  /// script itself can no longer be trusted to co-sign.
  ///
  /// The new value must differ from the admin, from the current authority and
  /// from the GlobalState logic.
  RotateMintingScript { new_minting_script_credential_hash: ByteArray }
  /// ONE-WAY upgrade lock — see `upgrades_locked`; closes `RotateMintingScript`,
  /// registry-node upgrades, `SetMintableAmount`, `RotateGlobalStateScript` and
  /// `MigrateLists`. Admin-signed, and
  /// deliberately not reversible: a lock an admin can lift is not a
  /// commitment. Rejected if already locked, so the action is not a silent
  /// no-op.
  ///
  /// ONE NUANCE, recorded rather than blocked. Since `UpgradeRegistryNode`
  /// takes a `GlobalStateLocation`, an admin may put the lock and a final
  /// upgrade in the SAME transaction: the upgrade reads GlobalState as a spent
  /// input, and a spent input is the pre-state, so it sees
  /// `upgrades_locked == False` and proceeds. The lock still takes effect —
  /// every LATER transaction is refused.
  ///
  /// Not treated as a defect: it needs the admin's own signature, and the same
  /// admin can always upgrade first and lock second in two transactions, so it
  /// grants no power that did not already exist. What it does mean is that
  /// "locked at slot N" does not imply "no upgrade at slot N", only "none after
  /// it" — worth knowing when auditing the chain.
  ///
  /// THE SAME SHAPE RECURS BEYOND LockUpgrades, for the identical structural
  /// reason: any admin-only action paired, in the SAME transaction, with a
  /// registry-node upgrade or other structural registration that reads
  /// GlobalState as a spent input sees the pre-state datum. `RotateAdmin` plus
  /// an upgrade signed by the OUTGOING admin in that same transaction still
  /// succeeds, because the upgrade's read of `admin_credential_hash` happens
  /// against the value before this spend's write takes effect.
  /// `DeactivateContract` plus a final upgrade in the same transaction is the
  /// same LockUpgrades-shaped case again. All of these are admin-only and are
  /// recorded on-chain as accepted at the exact moment they happen — nothing
  /// is hidden, only foreclosed one transaction later than a naive reading of
  /// "already locked/rotated/deactivated" would suggest. What none of this
  /// reopens is token movement: that path is closed independently, by the
  /// GlobalState logic's security-token guard, applied once before the action
  /// dispatch to every action except MintSecurity, whichever field it touches.
  LockUpgrades
  /// One-way decommissioning switch. Sets `deactivated = True`. Requires the
  /// contract to already be paused and the admin to sign. Irreversible: no
  /// action sets it back to False, and once set every spend of the
  /// global_state UTxO is rejected (see the terminal guard in
  /// `global_state_logic`), which permanently freezes transfers (stays paused) and
  /// mint/burn (MintSecurity can no longer run).
  DeactivateContract
  /// Sets `mintable_amount` to an ABSOLUTE value. Admin-signed only, and
  /// closed by `LockUpgrades`. Any non-negative value: there is no upper
  /// bound, so off-chain readers must decode it as an arbitrary-precision
  /// integer.
  ///
  /// The field is remaining headroom, not total supply: setting it below the
  /// supply already minted is allowed and simply means "no further minting".
  /// Absolute rather than a delta because the single GlobalState UTxO
  /// serialises writes — a transaction built against a stale value cannot
  /// land after a mint, since its input would already be spent. It cannot
  /// share a transaction with `MintSecurity` (one GlobalState spend, one
  /// redeemer), so raise-then-mint takes two transactions.
  ///
  /// APPENDED LAST on purpose: constructor indices are the on-chain redeemer
  /// encoding, so inserting it earlier would renumber every action after it.
  SetMintableAmount { new_mintable_amount: Int }
  /// Replaces the GlobalState LOGIC: rewrites field 0
  /// (`global_state_script_credential_hash`), the credential whose withdraw-0
  /// the permanent `global_state_proxy` requires on every spend. The NFT never
  /// moves — the proxy holds it forever.
  ///
  /// Runs on BOTH logics in one transaction. The current one (the input's
  /// field 0) checks the admin signature, the one-way lock, credential
  /// distinctness, that the output keeps the input's fields 0–6 unchanged
  /// except field 0, and that the new logic runs with this same redeemer.
  /// Fields 7 onward are the new logic's to accept, whether edited, dropped
  /// or extended. The new one (the output's field 0) runs because the current
  /// logic demands it, and checks the datum it is handed is one it can govern.
  /// That run rules out a hash whose script nobody can produce, an
  /// unregistered stake credential, and a script that cannot decode a
  /// GlobalState rotation — but not a script that ignores its redeemer, so the
  /// new hash must still be re-derived from source and every parameter before
  /// signing.
  ///
  /// Admin-signed and closed by `LockUpgrades`, like `RotateMintingScript`, and
  /// with the same trust: until the lock, the admin chooses the code. Rotating
  /// to a permissive logic hands control of GlobalState to anyone — off-chain
  /// tooling must pin the target to a reviewed build. Appended last: the
  /// constructor index is the redeemer encoding.
  RotateGlobalStateScript { new_global_state_script_hash: ByteArray }
  /// Points the token at new lists: rewrites field 3
  /// (`power_user_linked_list_policy_id`) and field 9
  /// (`denylist_linked_list_policy_id`), and nothing else. Readers authenticate
  /// list elements by these policy ids alone, so this is the only way to
  /// replace a list with a bug.
  ///
  /// Admin-signed and closed by `LockUpgrades`. Both new ids are 28 bytes and
  /// at least one differs from its current value; nothing else is checked.
  /// The admin is trusted with the new ids: no on-chain check could prove a
  /// new list runs this repository's code, so which code a new id runs, and
  /// that it is not the other list or another policy of this deployment, is
  /// verified off-chain. A list built from this repository is created with
  /// its mint's `Init`, at genesis or after it.
  ///
  /// It does not check what the new lists contain: copying the operators and
  /// the sanctions over is the off-chain migration's duty. Appended last: the
  /// constructor index is the redeemer encoding.
  MigrateLists {
    new_power_user_linked_list_policy_id: ByteArray,
    new_denylist_linked_list_policy_id: ByteArray,
  }
}

/// The redeemer of every `global_state_logic` withdraw-0. A rotation passes
/// the SAME value to the current and the new logic — the current one compares
/// them, index included. At genesis only `global_state_output_index` is read
/// (it names the GlobalState output); the action is ignored.
pub type GlobalStateSpendRedeemer {
  global_state_output_index: Int,
  action: GlobalStateSpendAction,
}

// ============================================================================
// Tests
// ============================================================================

const test_gs_policy_id: ByteArray =
  #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const test_admin_pkh: ByteArray =
  #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

fn test_gs_input_with(transfers_paused: Bool, deactivated: Bool) -> Input {
  let datum = GlobalStateDatum {
    global_state_script_credential_hash: #"9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a",
    transfers_paused,
    deactivated,
    mintable_amount: 1_000_000,
    admin_credential_hash: test_admin_pkh,
    power_user_linked_list_policy_id: #"",
    denylist_linked_list_policy_id: #"",
    security_info: builtin.constr_data(0, []),
    trusted_entity_vkeys: [],
    member_root_hash: #"",
    requires_sender_kyc: False,
    requires_receiver_kyc: False,
    network_id: 1,
    minting_script_credential_hash: #"",
    upgrades_locked: False,
  }
  Input {
    output_reference: OutputReference {
      transaction_id: #"0000000000000000000000000000000000000000000000000000000000000000",
      output_index: 0,
    },
    output: Output {
      address: Address {
        payment_credential: Script(test_gs_policy_id),
        stake_credential: None,
      },
      value: from_asset(test_gs_policy_id, constants.global_state_asset_name, 1),
      datum: InlineDatum(datum),
      reference_script: None,
    },
  }
}

// active_admin_from_ref_input returns the admin when the protocol is live…
test active_admin_returns_admin_when_not_deactivated() {
  active_admin_from_ref_input(
    [test_gs_input_with(True, False)],
    0,
    test_gs_policy_id,
  ) == test_admin_pkh
}

// …and traps (blocking all admin-gated list actions) once deactivated.
test active_admin_traps_when_deactivated() fail {
  let admin = active_admin_from_ref_input(
    [test_gs_input_with(True, True)],
    0,
    test_gs_policy_id,
  )
  admin == admin
}

// Shared fixture with a distinct value per field, so a mis-indexed read/write
// is detectable.
fn test_layout_datum() -> GlobalStateDatum {
  GlobalStateDatum {
    global_state_script_credential_hash: #"9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a",
    transfers_paused: True,
    deactivated: False,
    mintable_amount: 42,
    admin_credential_hash: #"a2",
    power_user_linked_list_policy_id: #"a3",
    denylist_linked_list_policy_id: #"a4",
    security_info: builtin.i_data(5),
    trusted_entity_vkeys: [Pair(#"a6", builtin.i_data(60))],
    member_root_hash: #"a7",
    requires_sender_kyc: True,
    requires_receiver_kyc: True,
    network_id: 9,
    minting_script_credential_hash: #"a8",
    upgrades_locked: True,
  }
}

// Tripwire for the field-index layer. Each getter (index access) is compared to
// the same field accessed BY NAME. Index access is order-dependent; name access
// is not — so reordering, inserting or removing a GlobalStateDatum field breaks
// this test, flagging every index user (the getters AND the GlobalState logic's
// write branches, which go through the setters that share the `idx_*` constants).
test gs_getters_read_correct_fields() {
  let d = test_layout_datum()
  let fields = builtin.unconstr_fields(d)
  and {
    get_transfers_paused(fields) == d.transfers_paused,
    get_deactivated(fields) == d.deactivated,
    get_mintable_amount(fields) == d.mintable_amount,
    get_admin_credential_hash(fields) == d.admin_credential_hash,
    get_power_user_linked_list_policy_id(fields) == d.power_user_linked_list_policy_id,
    get_denylist_linked_list_policy_id(fields) == d.denylist_linked_list_policy_id,
    builtin.equals_data(get_security_info(fields), d.security_info),
    get_trusted_entity_vkeys(fields) == d.trusted_entity_vkeys,
    get_member_root_hash(fields) == d.member_root_hash,
    get_requires_sender_kyc(fields) == d.requires_sender_kyc,
    get_requires_receiver_kyc(fields) == d.requires_receiver_kyc,
    get_network_id(fields) == d.network_id,
    get_minting_script_credential_hash(fields) == d.minting_script_credential_hash,
    get_upgrades_locked(fields) == d.upgrades_locked,
  }
}

// Each setter must equal the same datum rebuilt BY NAME with one field changed —
// pinning the constructor index, the field index, and (for Bools) the 0/1
// encoding that getter tests alone don't cover. New values differ from `d` so
// the change is actually exercised.
// Field 0 — the one the permanent proxy reads by hand — on the same tripwire.
test gs_field_0_reads_and_writes_the_global_state_logic() {
  let d = test_layout_datum()
  let fields = builtin.unconstr_fields(d)
  and {
    get_global_state_script_credential_hash(fields) == d.global_state_script_credential_hash,
    builtin.equals_data(
      set_global_state_script_credential_hash(fields, #"01"),
      GlobalStateDatum { ..d, global_state_script_credential_hash: #"01" },
    ),
  }
}

test gs_setters_round_trip() {
  let d = test_layout_datum()
  let fields = builtin.unconstr_fields(d)
  and {
    builtin.equals_data(
      set_transfers_paused(fields, False),
      GlobalStateDatum { ..d, transfers_paused: False },
    ),
    builtin.equals_data(
      set_deactivated(fields, True),
      GlobalStateDatum { ..d, deactivated: True },
    ),
    builtin.equals_data(
      set_mintable_amount(fields, 999),
      GlobalStateDatum { ..d, mintable_amount: 999 },
    ),
    builtin.equals_data(
      set_admin_credential_hash(fields, #"de"),
      GlobalStateDatum { ..d, admin_credential_hash: #"de" },
    ),
    builtin.equals_data(
      set_security_info(fields, builtin.i_data(77)),
      GlobalStateDatum { ..d, security_info: builtin.i_data(77) },
    ),
    builtin.equals_data(
      set_trusted_entity_vkeys(fields, [Pair(#"bb", builtin.i_data(1))]),
      GlobalStateDatum {
        ..d,
        trusted_entity_vkeys: [Pair(#"bb", builtin.i_data(1))],
      },
    ),
    builtin.equals_data(
      set_member_root_hash(fields, #"cd"),
      GlobalStateDatum { ..d, member_root_hash: #"cd" },
    ),
    builtin.equals_data(
      set_requires_sender_kyc(fields, False),
      GlobalStateDatum { ..d, requires_sender_kyc: False },
    ),
    builtin.equals_data(
      set_requires_receiver_kyc(fields, False),
      GlobalStateDatum { ..d, requires_receiver_kyc: False },
    ),
    builtin.equals_data(
      set_minting_script_credential_hash(fields, #"ef"),
      GlobalStateDatum { ..d, minting_script_credential_hash: #"ef" },
    ),
    builtin.equals_data(
      set_upgrades_locked(fields, False),
      GlobalStateDatum { ..d, upgrades_locked: False },
    ),
    builtin.equals_data(
      set_list_policy_ids(fields, #"f3", #"f7"),
      GlobalStateDatum {
        ..d,
        power_user_linked_list_policy_id: #"f3",
        denylist_linked_list_policy_id: #"f7",
      },
    ),
  }
}

// ── decode_global_state: the v1 reader, lenient after field 14 ───────────────

fn layout_with_tail(tail: List<Data>) -> Data {
  let raw: Data = test_layout_datum()
  builtin.constr_data(0, list.concat(builtin.unconstr_fields(raw), tail))
}

test decode_global_state_reads_the_exact_layout() {
  let raw: Data = test_layout_datum()
  decode_global_state(raw) == test_layout_datum()
}

// A future version's fields after field 14 are ignored, and the 15 known ones
// read exactly as before — what keeps the v1 replaceable readers working when
// a later logic only extends the datum.
test decode_global_state_ignores_trailing_fields() {
  decode_global_state(
    layout_with_tail([builtin.i_data(1), builtin.b_data(#"ff")]),
  ) == test_layout_datum()
}

test decode_global_state_rejects_a_short_datum() fail {
  let raw: Data = test_layout_datum()
  expect [_, ..thirteen] = list.reverse(builtin.unconstr_fields(raw))
  let x = builtin.constr_data(0, list.reverse(thirteen))
  decode_global_state(x) == decode_global_state(x)
}

test decode_global_state_rejects_another_constructor() fail {
  let raw: Data = test_layout_datum()
  let x = builtin.constr_data(1, builtin.unconstr_fields(raw))
  decode_global_state(x) == decode_global_state(x)
}

// Leniency covers the TAIL only: a wrong type in a known field still traps
// (here mintable_amount, as bytes).
test decode_global_state_rejects_a_wrong_type_in_a_known_field() fail {
  let raw: Data = test_layout_datum()
  let fields = utils.replace_data_field(
    builtin.unconstr_fields(raw),
    idx_mintable_amount,
    builtin.b_data(#"00"),
  )
  let x = builtin.constr_data(0, fields)
  decode_global_state(x) == decode_global_state(x)
}

// ── decode_global_state_core: the core, whatever follows it ──────────────────

fn test_layout_core() -> GlobalStateCore {
  let d = test_layout_datum()
  GlobalStateCore {
    global_state_script_credential_hash: d.global_state_script_credential_hash,
    deactivated: d.deactivated,
    admin_credential_hash: d.admin_credential_hash,
    power_user_linked_list_policy_id: d.power_user_linked_list_policy_id,
    minting_script_credential_hash: d.minting_script_credential_hash,
  }
}

fn core_with_tail(tail: List<Data>) -> Data {
  let raw: Data = test_layout_datum()
  builtin.constr_data(
    0,
    list.concat(
      list.take(builtin.unconstr_fields(raw), gs_core_field_count),
      tail,
    ),
  )
}

fn core_with_field(idx: Int, value: Data) -> Data {
  let raw: Data = test_layout_datum()
  builtin.constr_data(
    0,
    utils.replace_data_field(builtin.unconstr_fields(raw), idx, value),
  )
}

// The core is the front of the v1 layout: positions match the record.
test decode_global_state_core_reads_the_core_of_a_v1_datum() {
  let raw: Data = test_layout_datum()
  decode_global_state_core(raw) == test_layout_core()
}

test decode_global_state_core_accepts_the_core_alone() {
  decode_global_state_core(core_with_tail([])) == test_layout_core()
}

// A tail of another length and other types: the core is read whatever follows.
test decode_global_state_core_ignores_a_reshaped_tail() {
  decode_global_state_core(
    core_with_tail(
      [
        builtin.b_data(#"aa"),
        builtin.list_data([]),
        builtin.i_data(-1),
        builtin.constr_data(3, []),
        builtin.map_data([]),
      ],
    ),
  ) == test_layout_core()
}

// The body is True whenever the decoder returns, so only a trap passes.
test decode_global_state_core_rejects_a_short_core() fail {
  let raw: Data = test_layout_datum()
  let x = builtin.constr_data(
    0,
    list.take(builtin.unconstr_fields(raw), gs_core_field_count - 1),
  )
  decode_global_state_core(x) == decode_global_state_core(x)
}

test decode_global_state_core_rejects_another_constructor() fail {
  let raw: Data = test_layout_datum()
  let x = builtin.constr_data(1, builtin.unconstr_fields(raw))
  decode_global_state_core(x) == decode_global_state_core(x)
}

// `deactivated` must be a real Bool: an Int — or a constructor that is neither
// False (0) nor True (1) — traps rather than reading as "not deactivated".
test decode_global_state_core_rejects_deactivated_as_an_int() fail {
  let x = core_with_field(idx_deactivated, builtin.i_data(0))
  decode_global_state_core(x) == decode_global_state_core(x)
}

test decode_global_state_core_rejects_deactivated_as_another_constructor() fail {
  let x = core_with_field(idx_deactivated, builtin.constr_data(2, []))
  decode_global_state_core(x) == decode_global_state_core(x)
}

test decode_global_state_core_rejects_a_retyped_admin() fail {
  let x = core_with_field(idx_admin_credential_hash, builtin.i_data(1))
  decode_global_state_core(x) == decode_global_state_core(x)
}

test decode_global_state_core_rejects_a_retyped_minting_authority() fail {
  let x = core_with_field(idx_minting_script_credential_hash, builtin.i_data(1))
  decode_global_state_core(x) == decode_global_state_core(x)
}

// ── decode_global_state_pinned: fields 0–6, whatever follows them ────────────

fn test_layout_pinned() -> GlobalStatePinned {
  let d = test_layout_datum()
  GlobalStatePinned {
    global_state_script_credential_hash: d.global_state_script_credential_hash,
    deactivated: d.deactivated,
    admin_credential_hash: d.admin_credential_hash,
    power_user_linked_list_policy_id: d.power_user_linked_list_policy_id,
    minting_script_credential_hash: d.minting_script_credential_hash,
    network_id: d.network_id,
    upgrades_locked: d.upgrades_locked,
  }
}

fn pinned_with_tail(tail: List<Data>) -> Data {
  let raw: Data = test_layout_datum()
  builtin.constr_data(
    0,
    list.concat(
      list.take(builtin.unconstr_fields(raw), gs_pinned_field_count),
      tail,
    ),
  )
}

// The pinned zone is the front of the v1 layout: positions match the record.
test decode_global_state_pinned_reads_the_pinned_zone_of_a_v1_datum() {
  let raw: Data = test_layout_datum()
  decode_global_state_pinned(raw) == test_layout_pinned()
}

// A free tail of another length and other types: the pinned zone is read
// whatever follows it.
test decode_global_state_pinned_ignores_a_reshaped_free_tail() {
  decode_global_state_pinned(
    pinned_with_tail(
      [
        builtin.b_data(#"aa"),
        builtin.list_data([]),
        builtin.i_data(-1),
        builtin.constr_data(3, []),
        builtin.map_data([]),
      ],
    ),
  ) == test_layout_pinned()
}

// The body is True whenever the decoder returns, so only a trap passes.
test decode_global_state_pinned_rejects_a_six_field_datum() fail {
  let raw: Data = test_layout_datum()
  let x = builtin.constr_data(
    0,
    list.take(builtin.unconstr_fields(raw), gs_pinned_field_count - 1),
  )
  decode_global_state_pinned(x) == decode_global_state_pinned(x)
}

test decode_global_state_pinned_rejects_another_constructor() fail {
  let raw: Data = test_layout_datum()
  let x = builtin.constr_data(1, builtin.unconstr_fields(raw))
  decode_global_state_pinned(x) == decode_global_state_pinned(x)
}

// `upgrades_locked` must be a real Bool: an Int traps rather than reading as
// "not locked".
test decode_global_state_pinned_rejects_upgrades_locked_as_an_int() fail {
  let x = core_with_field(idx_upgrades_locked, builtin.i_data(1))
  decode_global_state_pinned(x) == decode_global_state_pinned(x)
}

// The three zones, by position: core 0–4, pinned 5–6, free 7–14.
test gs_layout_is_core_then_pinned_then_free() {
  and {
    idx_global_state_script_credential_hash == 0,
    idx_deactivated == 1,
    idx_admin_credential_hash == 2,
    idx_power_user_linked_list_policy_id == 3,
    idx_minting_script_credential_hash == 4,
    idx_network_id == 5,
    idx_upgrades_locked == 6,
    idx_transfers_paused == 7,
    idx_mintable_amount == 8,
    idx_denylist_linked_list_policy_id == 9,
    idx_security_info == 10,
    idx_trusted_entity_vkeys == 11,
    idx_member_root_hash == 12,
    idx_requires_sender_kyc == 13,
    idx_requires_receiver_kyc == 14,
    gs_core_field_count == 5,
    gs_pinned_field_count == 7,
    gs_field_count == 15,
  }
}

// The core resolver is the authentication choke point of the permanent
// scripts: no NFT, or a datum that is not inline, traps.
fn test_core_output(value: Assets, datum: Datum) -> Output {
  Output {
    address: Address {
      payment_credential: Script(#"00"),
      stake_credential: None,
    },
    value,
    datum,
    reference_script: None,
  }
}

test gs_core_from_output_reads_an_authenticated_global_state() {
  let raw: Data = test_layout_datum()
  gs_core_from_output(
    test_core_output(
      from_asset(#"aa", constants.global_state_asset_name, 1),
      InlineDatum(raw),
    ),
    #"aa",
  ) == test_layout_core()
}

test gs_core_from_output_rejects_a_utxo_without_the_nft() fail {
  let raw: Data = test_layout_datum()
  let output = test_core_output(
    from_asset(#"bb", constants.global_state_asset_name, 1),
    InlineDatum(raw),
  )
  gs_core_from_output(output, #"aa") == gs_core_from_output(output, #"aa")
}

test gs_core_from_output_rejects_a_datum_that_is_not_inline() fail {
  let output = test_core_output(
    from_asset(#"aa", constants.global_state_asset_name, 1),
    NoDatum,
  )
  gs_core_from_output(output, #"aa") == gs_core_from_output(output, #"aa")
}
