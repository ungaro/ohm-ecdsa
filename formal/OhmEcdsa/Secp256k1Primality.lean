module

public import Mathlib.NumberTheory.LucasPrimality
public import Mathlib.Tactic.NormNum.Prime

public section

/-!
# Primality certificate for the secp256k1 subgroup order

Small factors are checked by kernel decision. The six larger primes use Lucas
certificates; every residue and factorization check is also kernel-decided.
No native-code evaluation axiom is used.
-/

namespace OhmEcdsa

set_option maxRecDepth 1000000
set_option maxHeartbeats 0

/-- The order of the secp256k1 base-point subgroup. -/
@[expose] def secp256k1Order : ℕ :=
  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

theorem secp256k1Prime_2 : Nat.Prime 2 := by norm_num

theorem secp256k1Prime_3 : Nat.Prime 3 := by norm_num

theorem secp256k1Prime_b : Nat.Prime 11 := by norm_num

theorem secp256k1Prime_11 : Nat.Prime 17 := by norm_num

theorem secp256k1Prime_3b : Nat.Prime 59 := by norm_num

theorem secp256k1Prime_6d : Nat.Prime 109 := by norm_num

theorem secp256k1Prime_95 : Nat.Prime 149 := by norm_num

theorem secp256k1Prime_125 : Nat.Prime 293 := by norm_num

theorem secp256k1Prime_1cd : Nat.Prime 461 := by norm_num

theorem secp256k1Prime_277 : Nat.Prime 631 := by norm_num

theorem secp256k1Prime_fd3 : Nat.Prime 4051 := by norm_num

theorem secp256k1Prime_413b : Nat.Prime 16699 := by norm_num

theorem secp256k1Prime_14f47 : Nat.Prime 85831 := by norm_num

theorem secp256k1Prime_1d5a9 : Nat.Prime 120233 := by norm_num

theorem secp256k1Prime_4aad1 : Nat.Prime 305873 := by norm_num

theorem secp256k1Prime_18d67b : Nat.Prime 1627771 := by norm_num

theorem secp256k1Prime_476f89 : Nat.Prime 4681609 := by norm_num

theorem secp256k1Prime_2aa2c67 : Nat.Prime 44706919 := by norm_num

theorem secp256k1Prime_20818379 : Nat.Prime 545358713 := by norm_num

theorem secp256k1Prime_17d6cfb8ee30c51 : Nat.Prime 107361793816595537 := by
  apply lucas_primality 107361793816595537 3
  · decide
  · intro r hr hdiv
    have hfactor : 107361793816595537 - 1 = (2 ^ 4) * ((16699 ^ 1) * ((85831 ^ 1) * (4681609 ^ 1))) := by norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · have heq : r = 16699 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_413b h
        subst r
        decide
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · have heq : r = 85831 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_14f47 h
          subst r
          decide
        · have heq : r = 4681609 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_476f89 hrest
          subst r
          decide

theorem secp256k1Prime_978c6f353c3889a79 : Nat.Prime 174723607534414371449 := by
  apply lucas_primality 174723607534414371449 3
  · decide
  · intro r hr hdiv
    have hfactor : 174723607534414371449 - 1 = (2 ^ 3) * ((17 ^ 1) * ((59 ^ 1) * ((4051 ^ 1) * ((120233 ^ 1) * (44706919 ^ 1))))) := by norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · have heq : r = 17 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_11 h
        subst r
        decide
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · have heq : r = 59 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_3b h
          subst r
          decide
        · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
          · have heq : r = 4051 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_fd3 h
            subst r
            decide
          · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
            · have heq : r = 120233 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_1d5a9 h
              subst r
              decide
            · have heq : r = 44706919 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_2aa2c67 hrest
              subst r
              decide

theorem secp256k1Prime_4530140875 : Nat.Prime 297159362677 := by
  apply lucas_primality 297159362677 2
  · decide
  · intro r hr hdiv
    have hfactor : 297159362677 - 1 = (2 ^ 2) * ((3 ^ 2) * ((11 ^ 1) * ((461 ^ 1) * (1627771 ^ 1)))) := by norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · have heq : r = 3 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_3 h
        subst r
        decide
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · have heq : r = 11 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_b h
          subst r
          decide
        · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
          · have heq : r = 461 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_1cd h
            subst r
            decide
          · have heq : r = 1627771 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_18d67b hrest
            subst r
            decide

theorem secp256k1Prime_5ddb9f12ef6348a3e23ba5e3 : Nat.Prime 29047611873442575647497758179 := by
  apply lucas_primality 29047611873442575647497758179 2
  · decide
  · intro r hr hdiv
    have hfactor : 29047611873442575647497758179 - 1 = (2 ^ 1) * ((293 ^ 1) * ((305873 ^ 1) * ((545358713 ^ 1) * (297159362677 ^ 1)))) := by norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · have heq : r = 293 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_125 h
        subst r
        decide
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · have heq : r = 305873 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_4aad1 h
          subst r
          decide
        · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
          · have heq : r = 545358713 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_20818379 h
            subst r
            decide
          · have heq : r = 297159362677 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_4530140875 hrest
            subst r
            decide

theorem secp256k1Prime_10dbff26eab8198050172ee03275 : Nat.Prime 341948486974166000522343609283189 := by
  apply lucas_primality 341948486974166000522343609283189 2
  · decide
  · intro r hr hdiv
    have hfactor : 341948486974166000522343609283189 - 1 = (2 ^ 2) * ((3 ^ 3) * ((109 ^ 1) * (29047611873442575647497758179 ^ 1))) := by norm_num
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · have heq : r = 3 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_3 h
        subst r
        decide
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · have heq : r = 109 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_6d h
          subst r
          decide
        · have heq : r = 29047611873442575647497758179 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_5ddb9f12ef6348a3e23ba5e3 hrest
          subst r
          decide

theorem secp256k1Prime_fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 :
    Nat.Prime secp256k1Order := by
  apply lucas_primality secp256k1Order 7
  · decide
  · intro r hr hdiv
    have hfactor : secp256k1Order - 1 = (2 ^ 6) * ((3 ^ 1) * ((149 ^ 1) * ((631 ^ 1) * ((107361793816595537 ^ 1) * ((174723607534414371449 ^ 1) * (341948486974166000522343609283189 ^ 1)))))) := by norm_num [secp256k1Order]
    rw [hfactor] at hdiv
    rcases (Nat.Prime.dvd_mul hr).mp hdiv with h | hrest
    · have heq : r = 2 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_2 h
      subst r
      decide
    · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
      · have heq : r = 3 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_3 h
        subst r
        decide
      · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
        · have heq : r = 149 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_95 h
          subst r
          decide
        · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
          · have heq : r = 631 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_277 h
            subst r
            decide
          · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
            · have heq : r = 107361793816595537 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_17d6cfb8ee30c51 h
              subst r
              decide
            · rcases (Nat.Prime.dvd_mul hr).mp hrest with h | hrest
              · have heq : r = 174723607534414371449 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_978c6f353c3889a79 h
                subst r
                decide
              · have heq : r = 341948486974166000522343609283189 := Nat.prime_eq_prime_of_dvd_pow hr secp256k1Prime_10dbff26eab8198050172ee03275 hrest
                subst r
                decide

end OhmEcdsa
