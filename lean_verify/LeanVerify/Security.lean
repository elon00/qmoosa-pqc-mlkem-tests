import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_pqc_mlkem_tests_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_pqc_mlkem_testsMint st amt val = none := by
  simp [qmoosa_pqc_mlkem_testsMint, hLock]

theorem qmoosa_pqc_mlkem_tests_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_pqc_mlkem_testsUnitCostWei) : qmoosa_pqc_mlkem_testsMint st amt val = none := by
  unfold qmoosa_pqc_mlkem_testsMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_pqc_mlkem_tests_zero_owner_rejected (st : ContractState) :
    qmoosa_pqc_mlkem_testsAcceptOwner st 0 = none := by
  simp [qmoosa_pqc_mlkem_testsAcceptOwner]
end LeanVerify
