/-!
# SimpleWallet

A model of `SimpleWallet.yul` in Lean 4, with no dependencies.

The wallet behaves like an account without code, with another key. It approves in a
`VERIFY` frame when its owner signed, and every other call succeeds and does nothing.
The owner is a verifier and a key, fixed when the wallet is deployed.

The model covers what the wallet decides. It does not model gas, and it takes the frame
instructions of EIP-8141 as given: what they return is part of the input.
-/

namespace SimpleWallet

abbrev Address := BitVec 160
abbrev Word := BitVec 256

/-- `ENTRY_POINT`: the caller of a `VERIFY` frame. Nothing else can call as it. -/
def entryPoint : Address := 0xaa

/-- The mode of a frame. -/
inductive Mode where
  | default
  | verify
  | sender
  | proof
  deriving DecidableEq, Repr

/-- The owner: whoever can prove `(verifier, key, signature hash)` in a proof frame. -/
structure Owner where
  verifier : Address
  key : Word

/-- What the frame instructions return while one frame of a frame transaction runs. -/
structure Frame where
  /-- `TXPARAM(0x08)`: the signature hash of the transaction. -/
  sigHash : Word
  /-- `FRAMEPARAM(frame, 0x02)`: the mode of the frame. -/
  mode : Mode
  /-- `FRAMEPARAM(frame, 0x06)`: the scope the frame may approve. -/
  allowedScope : Fin 4
  /-- `HASCLAIM(verifier, key, message)`: whether a proof frame proves the claim. -/
  hasClaim : Address → Word → Word → Bool

/-- A call to the account. `frame` is `none` outside a frame transaction. -/
structure Call where
  caller : Address
  data : ByteArray
  frame : Option Frame

/-- How a call ends. -/
inductive Result where
  /-- The wallet executes `APPROVE(scope)`, which ends the frame. The protocol applies
  its own rules to it, for example it reverts on scope 0. -/
  | approve (scope : Fin 4)
  /-- The call succeeds and does nothing. -/
  | success
  | revert
  /-- A frame instruction outside a frame transaction. -/
  | halt
  deriving DecidableEq, Repr

/-- The constructor. The transaction that deploys the wallet has to prove the owner's
claim, so a wallet whose owner cannot sign never exists. -/
def deploy (verifier : Address) (key : Word) (frame : Option Frame) : Option Owner :=
  match frame with
  | none => none
  | some frame =>
    if frame.hasClaim verifier key frame.sigHash then some ⟨verifier, key⟩ else none

/-- The wallet. The caller is tested first, because the frame instructions exist only
in frame transactions. -/
def run (owner : Owner) (call : Call) : Result :=
  if call.caller ≠ entryPoint then .success
  else
    match call.frame with
    | none => .halt
    | some frame =>
      if frame.mode ≠ .verify then .success
      else if call.data.size ≠ 0 then .revert
      else if frame.hasClaim owner.verifier owner.key frame.sigHash then
        .approve frame.allowedScope
      else .revert

/-- A call from anyone but `ENTRY_POINT` succeeds and uses no frame instruction. This
is every call outside a frame transaction, and so every plain ETH transfer. -/
theorem run_other_caller (owner : Owner) (call : Call) (h : call.caller ≠ entryPoint) :
    run owner call = .success := by
  simp [run, h]

/-- In a `VERIFY` frame with empty data, the wallet approves exactly when the
transaction proves the owner's claim over the signature hash. -/
theorem run_verify (owner : Owner) (call : Call) (frame : Frame)
    (hc : call.caller = entryPoint) (hf : call.frame = some frame)
    (hm : frame.mode = .verify) (hd : call.data.size = 0) :
    run owner call =
      if frame.hasClaim owner.verifier owner.key frame.sigHash then
        .approve frame.allowedScope
      else .revert := by
  simp [run, hc, hf, hm, hd]

/-- The wallet approves only in a `VERIFY` frame with empty data whose transaction
proves the owner's claim over the signature hash, and only what the frame allows. -/
theorem approve_only_with_claim (owner : Owner) (call : Call) (scope : Fin 4)
    (h : run owner call = .approve scope) :
    ∃ frame, call.frame = some frame ∧ frame.mode = .verify ∧ call.data.size = 0 ∧
      frame.hasClaim owner.verifier owner.key frame.sigHash = true ∧
      frame.allowedScope = scope := by
  unfold run at h
  by_cases hc : call.caller ≠ entryPoint
  · simp [hc] at h
  · cases hf : call.frame with
    | none => simp [hc, hf] at h
    | some frame =>
      by_cases hm : frame.mode ≠ .verify
      · simp [hc, hf, hm] at h
      · by_cases hd : call.data.size ≠ 0
        · simp [hc, hf, hm, hd] at h
        · by_cases hk : frame.hasClaim owner.verifier owner.key frame.sigHash = true
          · simp [hc, hf, hm, hd, hk] at h
            exact ⟨frame, by simp [hf], by simpa using hm, by simpa using hd, hk, h⟩
          · simp [hc, hf, hm, hd, hk] at h

/-- A wallet exists only if the transaction that deployed it proved its owner's claim. -/
theorem deploy_only_with_claim (verifier : Address) (key : Word) (frame : Option Frame)
    (owner : Owner) (h : deploy verifier key frame = some owner) :
    ∃ f, frame = some f ∧ f.hasClaim verifier key f.sigHash = true := by
  cases frame with
  | none => simp [deploy] at h
  | some f =>
    by_cases hk : f.hasClaim verifier key f.sigHash = true
    · exact ⟨f, rfl, hk⟩
    · simp [deploy, hk] at h

end SimpleWallet
