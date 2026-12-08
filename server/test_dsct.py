#!/usr/bin/env python3
"""
Unit Test Suite for DSCT Digital Forensics Mathematical Engine
Validates all 6 Discrete Structures syllabus units:
- Unit 1: Set Theory, Cardinality, 3-Set Inclusion-Exclusion, Partitions
- Unit 2: Relations (Warshall Transitive Closure, Reflexive/Symmetric/Antisymmetric/Transitive Witnesses,
          Equivalence Relations, Quotient Set Partition, Poset, Composition Boolean Product, Functions)
- Unit 3: Automata (NFA to DFA Subset Construction, DFA Tape Simulation)
- Unit 4: Regular Expressions (Forensic IOC Extraction)
- Unit 5: Context-Free Grammars (Log Parsing)
- Unit 6: Pushdown Automata (PDA Nested Stack Delimiter Matcher)
"""

import unittest
import sys
from dsct_engine import (
    analyze_set_theory,
    verify_relation_properties,
    compute_relation_composition,
    run_warshall_transitive_closure,
    analyze_function_properties,
    convert_nfa_to_dfa_subset_construction,
    simulate_dfa,
    evaluate_forensic_regex,
    simulate_pda,
    parse_forensic_cfg
)

class TestDSCTForensicsEngine(unittest.TestCase):

    def setUp(self):
        self.entities = [
            {"id": "PersonA", "name": "Person A", "type": "person"},
            {"id": "Laptop1", "name": "Laptop 1", "type": "device"},
            {"id": "FileX", "name": "File X", "type": "file"},
            {"id": "PersonB", "name": "Person B", "type": "person"},
            {"id": "AccountY", "name": "Account Y", "type": "account"}
        ]
        self.nodes = [e["id"] for e in self.entities]

    # === Unit 1: Set Theory ===
    def test_01_set_cardinality_and_universe(self):
        res = analyze_set_theory(self.entities)
        self.assertEqual(res["universe_size"], 5)
        self.assertEqual(res["cardinalities"]["person"], 2)
        self.assertEqual(res["cardinalities"]["device"], 1)
        self.assertEqual(res["cardinalities"]["file"], 1)

    def test_02_inclusion_exclusion_3_sets(self):
        res = analyze_set_theory(self.entities)
        pie = res["pie_3_sets"]
        # Mathematical identity: calculated_union == actual_union
        self.assertEqual(pie["calculated_union"], pie["actual_union"])

    def test_03_partition_validity(self):
        res = analyze_set_theory(self.entities)
        self.assertTrue(res["is_partition_valid"])

    # === Unit 2: Relations & Transitive Closure ===
    def test_04_warshall_transitive_closure_chain(self):
        # Chain: PersonA -> Laptop1 -> FileX -> PersonB -> AccountY
        edges = [
            ("PersonA", "Laptop1", "owns"),
            ("Laptop1", "FileX", "contains"),
            ("FileX", "PersonB", "accessed_by"),
            ("PersonB", "AccountY", "uses")
        ]
        res = run_warshall_transitive_closure(self.nodes, edges)
        # PersonA must reach AccountY indirectly
        reach_pairs = [(p["source"], p["target"]) for p in res["indirect_connections"]]
        self.assertIn(("PersonA", "AccountY"), reach_pairs)
        self.assertIn(("PersonA", "FileX"), reach_pairs)
        self.assertIn(("PersonA", "PersonB"), reach_pairs)

    def test_05_warshall_generates_all_intermediate_steps(self):
        edges = [("PersonA", "Laptop1", "owns"), ("Laptop1", "FileX", "contains")]
        res = run_warshall_transitive_closure(self.nodes, edges)
        # Must have W0 plus one step for each node n
        self.assertEqual(len(res["steps"]), len(self.nodes) + 1)
        self.assertEqual(res["steps"][0]["k"], 0)

    def test_06_relation_properties_reflexivity_witness(self):
        # Empty loops -> must fail reflexivity with witness
        edges = [("PersonA", "Laptop1", "owns")]
        props = verify_relation_properties(self.nodes, edges)
        self.assertFalse(props["reflexive"]["holds"])
        self.assertIn("Fails Reflexivity", props["reflexive"]["witness"])

    def test_07_relation_properties_symmetry_witness(self):
        # Asymmetric edge
        edges = [("PersonA", "Laptop1", "owns")]
        props = verify_relation_properties(self.nodes, edges)
        self.assertFalse(props["symmetric"]["holds"])
        self.assertIn("Fails Symmetry", props["symmetric"]["witness"])

    def test_08_relation_properties_antisymmetry_witness(self):
        # 2-cycle creates antisymmetry failure
        edges = [("PersonA", "PersonB", "calls"), ("PersonB", "PersonA", "calls")]
        props = verify_relation_properties(self.nodes, edges)
        self.assertFalse(props["antisymmetric"]["holds"])
        self.assertIn("Fails Antisymmetry", props["antisymmetric"]["witness"])

    def test_09_relation_properties_transitivity_witness(self):
        # Missing composite edge creates transitivity failure
        edges = [("PersonA", "Laptop1", "owns"), ("Laptop1", "FileX", "contains")]
        props = verify_relation_properties(self.nodes, edges)
        self.assertFalse(props["transitive"]["holds"])
        self.assertIn("Fails Transitivity", props["transitive"]["witness"])

    def test_10_equivalence_relation_alias(self):
        # Alias relation is reflexive, symmetric, and transitive
        alias_nodes = ["Alice", "SecOps_Lead", "Root_Admin"]
        alias_edges = [
            ("Alice", "Alice", "alias"),
            ("SecOps_Lead", "SecOps_Lead", "alias"),
            ("Root_Admin", "Root_Admin", "alias"),
            ("Alice", "SecOps_Lead", "alias"),
            ("SecOps_Lead", "Alice", "alias"),
            ("SecOps_Lead", "Root_Admin", "alias"),
            ("Root_Admin", "SecOps_Lead", "alias"),
            ("Alice", "Root_Admin", "alias"),
            ("Root_Admin", "Alice", "alias")
        ]
        props = verify_relation_properties(alias_nodes, alias_edges)
        self.assertTrue(props["reflexive"]["holds"])
        self.assertTrue(props["symmetric"]["holds"])
        self.assertTrue(props["transitive"]["holds"])

    def test_11_partial_order_poset(self):
        # Happened_before / privilege ordering is reflexive, antisymmetric, transitive
        poset_nodes = ["Guest", "User", "Admin"]
        poset_edges = [
            ("Guest", "Guest", "leq"),
            ("User", "User", "leq"),
            ("Admin", "Admin", "leq"),
            ("Guest", "User", "leq"),
            ("User", "Admin", "leq"),
            ("Guest", "Admin", "leq")
        ]
        props = verify_relation_properties(poset_nodes, poset_edges)
        self.assertTrue(props["reflexive"]["holds"])
        self.assertTrue(props["antisymmetric"]["holds"])
        self.assertTrue(props["transitive"]["holds"])

    def test_12_relation_composition_boolean_product(self):
        nodes = ["Alice", "Laptop", "ConfidentialFile"]
        r = [("Alice", "Laptop")]
        s = [("Laptop", "ConfidentialFile")]
        comp = compute_relation_composition(nodes, r, s)
        # Composition R ∘ S must connect Alice -> ConfidentialFile
        self.assertEqual(comp["total_composed_pairs"], 1)
        self.assertEqual(comp["witnesses"][0]["i"], "Alice")
        self.assertEqual(comp["witnesses"][0]["k"], "Laptop")
        self.assertEqual(comp["witnesses"][0]["j"], "ConfidentialFile")

    def test_13_quotient_set_partition(self):
        edges = [("PersonA", "Laptop1", "rel"), ("Laptop1", "FileX", "rel")]
        res = run_warshall_transitive_closure(self.nodes, edges)
        qset = res["quotient_set"]
        # Union of all elements in quotient set must equal nodes
        union_all = set()
        for c in qset:
            union_all.update(c["elements"])
        self.assertEqual(union_all, set(self.nodes))

    # === Unit 2: Functions ===
    def test_14_function_injective_and_surjective(self):
        # 1-to-1 and onto mapping
        domain = ["File1", "File2"]
        codomain = ["Person1", "Person2"]
        mapping = {"File1": "Person1", "File2": "Person2"}
        f_res = analyze_function_properties(domain, codomain, mapping)
        self.assertTrue(f_res["injective"]["holds"])
        self.assertTrue(f_res["surjective"]["holds"])
        self.assertTrue(f_res["bijective"]["holds"])

    def test_15_function_injective_failure_witness(self):
        # Two files mapped to same person -> fails injective
        domain = ["File1", "File2"]
        codomain = ["Person1", "Person2"]
        mapping = {"File1": "Person1", "File2": "Person1"}
        f_res = analyze_function_properties(domain, codomain, mapping)
        self.assertFalse(f_res["injective"]["holds"])
        self.assertIn("Fails Injective", f_res["injective"]["witness"])

    # === Unit 3: Finite Automata & NFA/DFA ===
    def test_16_nfa_to_dfa_subset_construction(self):
        res = convert_nfa_to_dfa_subset_construction()
        self.assertIn("D0", res["dfa"]["states"])
        self.assertTrue(len(res["dfa"]["accept_states"]) > 0)
        self.assertTrue(len(res["subset_construction_table"]) > 0)

    def test_17_dfa_accepts_malicious_trace(self):
        dfa_res = simulate_dfa("s a l e x")
        self.assertTrue(dfa_res["is_accepted"])
        self.assertEqual(dfa_res["final_state"], "q5_Exfiltrated_ALERT")

    def test_18_dfa_rejects_benign_trace(self):
        dfa_res = simulate_dfa("s a s")
        self.assertFalse(dfa_res["is_accepted"])
        self.assertNotEqual(dfa_res["final_state"], "q5_Exfiltrated_ALERT")

    # === Unit 4: Regular Expressions ===
    def test_19_regex_forensic_ioc_extraction(self):
        log = "Access from 192.168.1.55 with hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        res = evaluate_forensic_regex(log)
        self.assertIn("192.168.1.55", res["ipv4_address"]["matches"])
        self.assertIn("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", res["sha256_hash"]["matches"])

    # === Unit 5: Context-Free Grammar ===
    def test_20_cfg_parse_tree(self):
        log = "2026-03-24T14:32:00 [ALERT] user:alice accessed file:passwords.kdbx | ip=10.0.0.1"
        res = parse_forensic_cfg(log)
        self.assertEqual(res["parse_tree"]["name"], "S")
        self.assertEqual(res["parse_tree"]["children"][0]["name"], "RECORD")

    # === Unit 6: Pushdown Automata ===
    def test_21_pda_accepts_nested_payload(self):
        pda_res = simulate_pda("{ [ ( nested.bin ) ] }")
        self.assertTrue(pda_res["is_accepted"])
        self.assertEqual(pda_res["final_stack"], ["Z0"])

    def test_22_pda_rejects_mismatched_brackets(self):
        pda_res = simulate_pda("{ [ mismatched } ]")
        self.assertFalse(pda_res["is_accepted"])
        self.assertIsNotNone(pda_res["error_message"])

if __name__ == "__main__":
    unittest.main()
