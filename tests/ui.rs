// UI tests for Receipt sealing (ADR-3 witness: the bypass is unconstructable).
//
// These tests verify that attempts to bypass the Receipt seam fail at
// compile-time (E0451: private field).
//
// v26.12.8: the const-generic law kernel (`wasm4pm_compat::law`:
// `ConditionCell`, `Metric`/`FitnessConst`, `TypedXorNode`, POWL arity, ...)
// was removed from wasm4pm-contracts, so the compile-fail cases that imported
// it (condition_cell_nine, fitness_const_num_gt_den, multi_instance_*,
// powl_*, quality_profile_bad_precision, typed_xor_arity_one) now fail on an
// unresolved import rather than on the law they were written to witness. They
// are no longer admitted here; only the affidavit-owned seal witness runs.

#[test]
fn ui_tests() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/compile_fail/receipt_private_seal.rs");
}
