-- Grounded in qmoosa-pqc-mlkem-tests (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_mlkem_testsUnitCostWei : Nat := 100000
def qmoosa_pqc_mlkem_testsMaxCap : Nat := 10000
def qmoosa_pqc_mlkem_testsDecimals : Nat := 18
inductive QmoosaPqcMlkemTestsErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
