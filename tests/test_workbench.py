"""Smoke test of the workbench window (skipped when there is no display).

It drives the real window: Check, Prove, Timing, Risk, the binary view, and
an agent run with a scripted fake model whose proposal is approved."""

import os
import time
import unittest
from unittest import mock

from minicomp import agent
from tests.helpers import EXAMPLES


def wait(wb, root, seconds=60):
    """Pump the Tk event loop until the background job finishes."""
    deadline = time.time() + seconds
    while (wb.busy or not wb.events.empty()) and time.time() < deadline:
        root.update()
        time.sleep(0.02)
    root.update()
    assert not wb.busy, f"job {wb.busy} did not finish"


class WorkbenchSmokeTest(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
            self.root = tk.Tk()
        except Exception as exc:          # no tkinter or no display (CI, SSH)
            self.skipTest(f"no GUI available: {exc}")
        self.addCleanup(self.root.destroy)
        from minicomp import workbench
        self.wb = workbench.Workbench(self.root, os.path.join(EXAMPLES, "kyberslash_lab.tj"))
        self.root.update()

    def test_shortcut_runs_check_and_ctrl_o_does_not_edit_the_text(self):
        wb, root = self.wb, self.root
        text = wb.editor.get("1.0", "end")
        wb.editor.focus_force()
        root.update()
        wb.editor.event_generate("<F7>")
        wait(wb, root)
        self.assertTrue(wb.findings)
        with mock.patch.object(wb, "open_file") as opened:
            wb._bind_shortcuts()                      # rebind to the mock
            wb.editor.event_generate("<Control-o>")
            root.update()
        opened.assert_called_once()
        self.assertEqual(wb.editor.get("1.0", "end"), text)    # no line inserted

    def test_network_view_runs_the_lab_probe(self):
        from minicomp import handshake
        wb, root = self.wb, self.root
        fake = handshake.ProbeReport("127.0.0.1:1", "lab: fake")
        fake.add("NET001", "warning", "no post-quantum key exchange", "test")
        with mock.patch.object(handshake, "run_lab", return_value=fake) as lab:
            wb.views.selection_clear(0, "end")
            wb.views.selection_set(len(wb.view_names) - 1)
            wb.views.event_generate("<<ListboxSelect>>")
            wait(wb, root)
        lab.assert_called_once()
        self.assertIn("NET001", wb.reports.get("1.0", "end"))

    def test_long_jobs_show_elapsed_time(self):
        import time
        wb = self.wb
        wb.busy, wb._job_started = "Agent", time.time() - 45
        wb._tick("Agent")
        self.assertIn("45 s", wb.status.cget("text"))
        wb.busy = ""

    def test_check_timing_risk_and_binary(self):
        wb, root = self.wb, self.root
        wb.check()
        wait(wb, root)
        rules = {f.rule for f in wb.findings}
        self.assertTrue({"SEC014", "SEC015", "SEC016"} <= rules)
        self.assertEqual(len(wb.tree.get_children()), len(wb.findings))
        # Selecting a finding shows details and moves the cursor to its line.
        wb.tree.selection_set("0")
        root.update()
        self.assertIn(wb.findings[0].rule, wb.detail.get("1.0", "end"))
        self.assertEqual(wb.editor.index("insert").split(".")[0], str(wb.findings[0].line))
        self.assertIn(wb.findings[0].rule, wb.inline.cget("text"))

        wb.timing()
        wait(wb, root)
        self.assertEqual(wb.timing_choice.get(), "equal_leaky")
        self.assertIn("LEAK", wb.timing_info.cget("text"))
        self.assertTrue(wb.timing_canvas.find_all())          # histogram drawn

        wb.risk()
        wait(wb, root)
        self.assertTrue(wb.risk_rows)
        self.assertIn("Risk ranking", wb.reports.get("1.0", "end"))

        wb.disassemble()
        self.assertIn("FUNCTION", wb.listing.get("1.0", "end"))

    def test_agent_proposal_needs_approval(self):
        wb, root = self.wb, self.root
        src = wb._source()
        line = next(i for i, t in enumerate(src.splitlines(), 1) if "q / 2) / q" in t)
        replies = iter([
            '{"thought": "look", "tool": "findings", "args": {}}',
            '{"tool": "propose_fix", "args": {"line": %d, "old": "q / 2) / q", '
            '"new": "q / 2) * 1", "reason": "test change"}}' % line,
            '{"final": "line %d divides a secret", "claims": [{"line": %d, "rule": "SEC016"}]}'
            % (line, line)])

        class FakeModel:
            model = "fake"

            def __init__(self, *_a, **_k):
                pass

            def __call__(self, _messages):
                return next(replies)

        with mock.patch.object(agent, "OllamaModel", FakeModel), \
                mock.patch.object(agent, "_write_log", lambda *a: ""):
            wb.ask_agent()
            wait(wb, root)
        log = wb.agent_log.get("1.0", "end")
        self.assertIn("divides a secret", log)
        self.assertEqual(wb.agent_run.verified_lines, [line])
        self.assertIn("q / 2) / q", wb._source())             # not changed by itself
        # This change breaks the maths, so the automatic check flags it and
        # Approve asks "apply anyway?" (answered yes here).
        self.assertTrue(wb.agent_run.proposals[0].risky)
        wb.proposal_list.selection_set(0)
        with mock.patch("tkinter.messagebox.askyesno", return_value=True) as ask:
            wb._decide(True)
        ask.assert_called_once()
        self.assertIn("q / 2) * 1", wb._source())             # changed after approval
        self.assertEqual(wb.agent_run.proposals[0].status, "approved")
        wait(wb, root)                                         # the re-check



class WorkbenchTorjane2Test(unittest.TestCase):
    """The workbench opens, highlights and checks a Torjane 2 file."""

    def setUp(self):
        try:
            import tkinter as tk
            self.root = tk.Tk()
        except Exception as exc:
            self.skipTest(f"no GUI available: {exc}")
        self.addCleanup(self.root.destroy)
        from minicomp import workbench
        self.wb = workbench.Workbench(self.root,
                                      os.path.join(EXAMPLES, "tj2", "kyberslash_lab.tj"))
        self.root.update()

    def test_check_highlight_and_indent(self):
        wb, root = self.wb, self.root
        wb.check()
        wait(wb, root)
        self.assertTrue({"SEC014", "SEC015", "SEC016"} <= {f.rule for f in wb.findings})
        wb._highlight()
        self.assertTrue(wb.editor.tag_ranges("comment"))    # '#' comments
        self.assertTrue(wb.editor.tag_ranges("kw"))
        # Enter after a block header indents the next line by 4 spaces.
        wb.editor.delete("1.0", "end")
        wb.editor.insert("1.0", "# torjane 2\nloop(i from 1 to 3)")
        wb.editor.mark_set("insert", "end-1c")
        wb._newline_keep_indent()
        self.assertEqual(wb.editor.get("3.0", "3.end"), "    ")
        wb._insert_indent()
        self.assertEqual(wb.editor.get("3.0", "3.end"), "        ")


if __name__ == "__main__":
    unittest.main()
