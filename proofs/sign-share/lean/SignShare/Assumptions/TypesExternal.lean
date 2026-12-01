-- [ohm_ecdsa]: external types.
-- Seeded by hax from Extraction/TypesExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module
public import Aeneas
public import CoreModels
public import Mathlib.Data.ZMod.Basic
public import Mathlib.Algebra.Field.ZMod
public import SignShare.Assumptions.Secp256k1Primality
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

/- You can set the `maxHeartbeats` value with the `-max-heartbeats` CLI option -/
set_option maxHeartbeats 1000000

/- You can set the `maxRecDepth` value with the `-max-recdepth` CLI option -/
set_option maxRecDepth 2048

/-- secp256k1 scalar modulus used by the external-primitive model. -/
def k256.arithmetic.scalar.modulus : ℕ :=
  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

/-- Mathematical model of `k256::Scalar`. This models the primitive contract;
it does not verify k256's implementation. -/
abbrev k256.arithmetic.scalar.Scalar := ZMod k256.arithmetic.scalar.modulus

/-- The scalar modulus is prime by the kernel-checked Lucas certificate. -/
theorem k256.arithmetic.scalar.modulus_prime : Nat.Prime k256.arithmetic.scalar.modulus :=
  OhmEcdsa.secp256k1Prime_fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

instance : Fact (Nat.Prime k256.arithmetic.scalar.modulus) :=
  ⟨k256.arithmetic.scalar.modulus_prime⟩

/-- Exponent-form model of the prime-order secp256k1 point group. Addition is
field addition and scalar multiplication is field multiplication. -/
abbrev k256.arithmetic.projective.ProjectivePoint := ZMod k256.arithmetic.scalar.modulus

/-- Affine coordinates are irrelevant to the checked signing functions. -/
abbrev k256.arithmetic.affine.AffinePoint := Unit

/-- The ECDSA error payload is irrelevant to the checked signing functions. -/
abbrev signature.error.Error := Unit

/-- `subtle::CtOption<T>` is mathematically an option. -/
abbrev subtle.core.option.Option.CtOption (T : Type _) := core.option.Option T

/-- Entry-list model of a Rust `BTreeMap`. Ordering and key uniqueness are
container-contract properties stated explicitly where needed by proofs. -/
structure alloc.collections.btree.map.BTreeMap (K V A : Type _) where
  entries : alloc.vec.Vec (K × V)

/-- Borrowed BTreeMap iteration walks the entry list in order. -/
abbrev alloc.collections.btree.map.Iter (K V : Type _) := core.slice.iter.Iter (K × V)

