import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_pqc_slhdsa_tests_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_pqc_slhdsa_testsMint st amt val = none := by
  simp [qmoosa_pqc_slhdsa_testsMint, hLock]

theorem qmoosa_pqc_slhdsa_tests_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_pqc_slhdsa_testsUnitCostWei) : qmoosa_pqc_slhdsa_testsMint st amt val = none := by
  unfold qmoosa_pqc_slhdsa_testsMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_pqc_slhdsa_tests_zero_owner_rejected (st : ContractState) :
    qmoosa_pqc_slhdsa_testsAcceptOwner st 0 = none := by
  simp [qmoosa_pqc_slhdsa_testsAcceptOwner]
end LeanVerify
