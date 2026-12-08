import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_mlkem_testsSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_mlkem_testsMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
