import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_slhdsa_testsSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_slhdsa_testsMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
