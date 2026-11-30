module

public import Mathlib.NumberTheory.LucasPrimality
public import Mathlib.Tactic.NormNum.Prime

public section

/-!
# Primality certificate for the secp256k1 base-field order

The certificate is a Lucas chain. All factorization, residue, and small-prime
checks are kernel-decided; no native-code evaluation axiom is used.
-/

namespace OhmEcdsa

set_option maxRecDepth 1000000
set_option maxHeartbeats 0

/-- The secp256k1 base-field modulus `p = 2^256 − 2^32 − 977`. -/
@[expose] def secp256k1FieldOrder : ℕ :=
  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

theorem fieldPrime_2 : Nat.Prime 2 := by norm_num
theorem fieldPrime_3 : Nat.Prime 3 := by norm_num
theorem fieldPrime_5 : Nat.Prime 5 := by norm_num
theorem fieldPrime_7 : Nat.Prime 7 := by norm_num
theorem fieldPrime_11 : Nat.Prime 11 := by norm_num
theorem fieldPrime_29 : Nat.Prime 29 := by norm_num
theorem fieldPrime_31 : Nat.Prime 31 := by norm_num
theorem fieldPrime_1627 : Nat.Prime 1627 := by norm_num
theorem fieldPrime_2621 : Nat.Prime 2621 := by norm_num
theorem fieldPrime_2657 : Nat.Prime 2657 := by norm_num
theorem fieldPrime_4423 : Nat.Prime 4423 := by norm_num
theorem fieldPrime_5323 : Nat.Prime 5323 := by norm_num
theorem fieldPrime_7723 : Nat.Prime 7723 := by norm_num
theorem fieldPrime_13441 : Nat.Prime 13441 := by norm_num
theorem fieldPrime_24809 : Nat.Prime 24809 := by norm_num
theorem fieldPrime_41201 : Nat.Prime 41201 := by norm_num
theorem fieldPrime_96557 : Nat.Prime 96557 := by norm_num
theorem fieldPrime_7240687 : Nat.Prime 7240687 := by norm_num
theorem fieldPrime_13331831 : Nat.Prime 13331831 := by norm_num
theorem fieldPrime_107590001 : Nat.Prime 107590001 := by norm_num

/-- Substitute the prime identified by a divisibility branch, then kernel-check
its concrete Lucas residue. -/
syntax "field_lucas" term : tactic
macro "field_lucas" h:term : tactic =>
  `(tactic| (have heq := $h; cases heq; decide))

/-- Equality of two primes under direct divisibility. -/
theorem fieldPrime_eq_of_dvd {r p : ℕ} (hr : Nat.Prime r) (hp : Nat.Prime p)
    (h : r ∣ p) : r = p := by
  exact Nat.prime_eq_prime_of_dvd_pow hr hp (show r ∣ p ^ 1 by simpa using h)

theorem fieldPrime_173378833005251801 : Nat.Prime 173378833005251801 := by
  apply lucas_primality 173378833005251801 6
  · decide
  · intro r hr hdiv
    have hfactor : 173378833005251801 - 1 =
        (2 ^ 3) * ((5 ^ 2) * ((2621 ^ 1) * ((24809 ^ 1) * (13331831 ^ 1)))) := by
      norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_5 h)
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_2621 h)
        · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
          · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_24809 h)
          · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_13331831 hrest)

theorem fieldPrime_22149492674086928081353 : Nat.Prime 22149492674086928081353 := by
  apply lucas_primality 22149492674086928081353 5
  · decide
  · intro r hr hdiv
    have hfactor : 22149492674086928081353 - 1 =
        (2 ^ 3) * ((3 ^ 1) * ((5323 ^ 1) * (173378833005251801 ^ 1))) := by
      norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_3 h)
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_5323 h)
        · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_173378833005251801 hrest)

theorem fieldPrime_132896956044521568488119 : Nat.Prime 132896956044521568488119 := by
  apply lucas_primality 132896956044521568488119 6
  · decide
  · intro r hr hdiv
    have hfactor : 132896956044521568488119 - 1 =
        (2 ^ 1) * ((3 ^ 1) * (22149492674086928081353 ^ 1)) := by
      norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_2 h)
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_3 h)
      · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_22149492674086928081353 hrest)

theorem fieldPrime_255515944373312847190720520512484175977 :
    Nat.Prime 255515944373312847190720520512484175977 := by
  apply lucas_primality 255515944373312847190720520512484175977 3
  · decide
  · intro r hr hdiv
    have hfactor : 255515944373312847190720520512484175977 - 1 =
        (2 ^ 3) * (7 ^ 2 * (11 * (1627 * (2657 * (4423 *
          (96557 * (41201 * (107590001 * 7240687)))))))) := by
      norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_2 h)
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_7 h)
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · field_lucas (fieldPrime_eq_of_dvd hr fieldPrime_11 h)
        · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
          · field_lucas (fieldPrime_eq_of_dvd hr fieldPrime_1627 h)
          · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
            · field_lucas (fieldPrime_eq_of_dvd hr fieldPrime_2657 h)
            · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
              · field_lucas (fieldPrime_eq_of_dvd hr fieldPrime_4423 h)
              · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
                · field_lucas (fieldPrime_eq_of_dvd hr fieldPrime_96557 h)
                · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
                  · field_lucas (fieldPrime_eq_of_dvd hr fieldPrime_41201 h)
                  · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
                    · field_lucas (fieldPrime_eq_of_dvd hr fieldPrime_107590001 h)
                    · field_lucas (fieldPrime_eq_of_dvd hr fieldPrime_7240687 hrest)

theorem fieldPrime_205115282021455665897114700593932402728804164701536103180137503955397371 :
    Nat.Prime 205115282021455665897114700593932402728804164701536103180137503955397371 := by
  apply lucas_primality
    205115282021455665897114700593932402728804164701536103180137503955397371 10
  · decide
  · intro r hr hdiv
    have hfactor :
        205115282021455665897114700593932402728804164701536103180137503955397371 - 1 =
        (2 ^ 1) * ((3 ^ 1) * ((5 ^ 1) * ((29 ^ 2) * ((31 ^ 1) * ((7723 ^ 1) *
          ((132896956044521568488119 ^ 1) *
            (255515944373312847190720520512484175977 ^ 1))))))) := by
      norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_2 h)
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_3 h)
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_5 h)
        · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
          · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_29 h)
          · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
            · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_31 h)
            · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
              · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_7723 h)
              · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
                · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr
                    fieldPrime_132896956044521568488119 h)
                · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr
                    fieldPrime_255515944373312847190720520512484175977 hrest)

theorem secp256k1FieldOrder_prime : Nat.Prime secp256k1FieldOrder := by
  apply lucas_primality secp256k1FieldOrder 3
  · decide
  · intro r hr hdiv
    have hfactor : secp256k1FieldOrder - 1 =
        (2 ^ 1) * ((3 ^ 1) * ((7 ^ 1) * ((13441 ^ 1) *
          (205115282021455665897114700593932402728804164701536103180137503955397371 ^ 1)))) := by
      norm_num [secp256k1FieldOrder]
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_3 h)
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_7 h)
        · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
          · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr fieldPrime_13441 h)
          · field_lucas (Nat.prime_eq_prime_of_dvd_pow hr
              fieldPrime_205115282021455665897114700593932402728804164701536103180137503955397371
              hrest)

end OhmEcdsa
