import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_pqc_mlkem_testsInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_pqc_mlkem_testsMint qmoosa_pqc_mlkem_testsInit 2 (2 * qmoosa_pqc_mlkem_testsUnitCostWei)).isSome = true := by decide
example : qmoosa_pqc_mlkem_testsMint { qmoosa_pqc_mlkem_testsInit with locked := 2 } 1 qmoosa_pqc_mlkem_testsUnitCostWei = none := by decide
example : qmoosa_pqc_mlkem_testsAcceptOwner qmoosa_pqc_mlkem_testsInit 0 = none := by decide
end LeanVerify
