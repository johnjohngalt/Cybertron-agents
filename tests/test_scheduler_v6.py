import unittest

from cybertron.graph import PlanGraph, PlanNode
from cybertron.scheduler_v6 import affected_subgraph, dispatchable, scopes_overlap


def doc(ident, scope=(), deps=(), status="pending"):
    return PlanNode(ident, "task", "doc.write", "alpha-trion", ident,
                    depends_on=deps, write_scope=scope, status=status)


class SchedulerV6Tests(unittest.TestCase):
    def test_overlapping_directory_and_file_scopes_lock(self):
        self.assertTrue(scopes_overlap(("docs/**",), ("docs/a.md",)))
        self.assertTrue(scopes_overlap(("*.md",), ("notes.md",)))
        self.assertFalse(scopes_overlap(("docs/a.md",), ("docs/b.md",)))

    def test_default_one_writer_and_parallel_readers(self):
        graph = PlanGraph([doc("a", ("docs/a.md",)), doc("b", ("docs/b.md",)),
                           doc("read-a"), doc("read-b")])
        self.assertEqual([n.node_id for n in dispatchable(graph, (), max_writers=1)],
                         ["a", "read-a", "read-b"])
        self.assertEqual([n.node_id for n in dispatchable(graph, ("a",), max_writers=1)],
                         ["read-a", "read-b"])
        self.assertEqual([n.node_id for n in dispatchable(graph, ("a",), max_writers=2)],
                         ["b", "read-a", "read-b"])

    def test_conflicting_writers_queue_even_with_capacity(self):
        graph = PlanGraph([doc("a", ("docs/a.md",)), doc("b", ("docs/**",))])
        self.assertEqual([n.node_id for n in dispatchable(graph, (), max_writers=4)], ["a"])
        self.assertEqual(dispatchable(graph, ("a",), max_writers=4), [])

    def test_l2_rejection_affects_only_consumers(self):
        graph = PlanGraph([doc("scan", status="completed"),
                           doc("fix", ("docs/fix.md",), ("scan",), "completed"),
                           doc("review", (), ("fix",), "completed"),
                           doc("deliver", (), ("review",), "completed"),
                           doc("unrelated", ("docs/other.md",), ("scan",), "completed")])
        self.assertEqual(affected_subgraph(graph, "fix"), ("fix", "review", "deliver"))
        with self.assertRaises(ValueError):
            affected_subgraph(graph, "missing")

    def test_danger_full_access_empty_scope_tasks_serialize(self):
        graph = PlanGraph([
            doc("t1"),
            doc("t2"),
            PlanNode("rev", "review", "review.l1", "micronus-prime", "Review"),
        ], access_mode="danger-full-access")
        self.assertEqual([n.node_id for n in dispatchable(graph, (), max_writers=4)], ["t1", "rev"])
        self.assertEqual([n.node_id for n in dispatchable(graph, ("t1",), max_writers=4)], ["rev"])

    def test_external_scope_only_counts_as_writer_and_serializes_on_overlap(self):
        ext_a1 = PlanNode("ea1", "task", "doc.write", "alpha-trion", "Write external A1",
                          external_scope=("/tmp/shared/out.txt",))
        ext_a2 = PlanNode("ea2", "task", "doc.write", "alpha-trion", "Write external A2",
                          external_scope=("/tmp/shared/out.txt",))
        ext_b = PlanNode("eb", "task", "doc.write", "alpha-trion", "Write external B",
                         external_scope=("/tmp/other/out.txt",))
        graph = PlanGraph([ext_a1, ext_a2, ext_b])
        self.assertEqual([n.node_id for n in dispatchable(graph, (), max_writers=1)], ["ea1"])
        self.assertEqual([n.node_id for n in dispatchable(graph, (), max_writers=2)], ["ea1", "eb"])
        self.assertEqual(dispatchable(graph, ("ea1",), max_writers=2), [ext_b])

    def test_scope_overlap_normalization_glob_and_case_sensitivity(self):
        self.assertTrue(scopes_overlap(("./src/a.py",), ("src/a.py",)))
        self.assertTrue(scopes_overlap(("src/dir/",), ("src/dir/file.py",)))
        self.assertTrue(scopes_overlap(("src/dir/",), ("src/dir",)))
        self.assertTrue(scopes_overlap(("src/**/a.py",), ("src/a.py",)))
        self.assertTrue(scopes_overlap(("src/**/a.py",), ("src/sub/a.py",)))
        self.assertFalse(scopes_overlap(("src/**/a.py",), ("src/other/b.py",)))
        self.assertTrue(scopes_overlap(("Src/A.py",), ("src/a.py",), case_insensitive=True))
        self.assertFalse(scopes_overlap(("Src/A.py",), ("src/a.py",), case_insensitive=False))


if __name__ == "__main__":
    unittest.main()
