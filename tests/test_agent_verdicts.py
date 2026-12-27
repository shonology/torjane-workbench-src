"""The agent redesign: the TOOL decides, the model only explains.

These tests replay the two real failures of qwen2.5-coder:7b (2026-12-26):
  1. On door_lock.tj it proved only check_pin, called it safe although it
     leaks timing (SEC014), skipped the other two functions and answered
     about a lookup() that the file does not have.
  2. On the workbench starter it was asked about lookup() (not in the file),
     silently worked on copy() and queued the same no-op fix again and again.
A scripted fake model plays the bad model, so no Ollama is needed.
"""
import json
import unittest

from minicomp import agent
from minicomp.workbench import STARTER

DOOR_LOCK = """# torjane 2: door_lock.tj - a small smart-lock message handler

# Add up one field of a 16-byte message.
function read_field(msg: bytes[16], start: int, size: int) -> int
    if start + size > 16
        return 0

    total = 0
    i = 0
    loop(while i < size)
        total = total + (msg[start + i] as int)
        i = i + 1

    return total


# Compare the PIN that was typed with the stored PIN.
function check_pin(secret pin: bytes[4], typed: bytes[4]) -> bool
    i = 0
    loop(while i < 4)
        if pin[i] != typed[i]
            return false
        i = i + 1

    return true


# Read one log entry. Slots go round and round, like a clock.
function read_log(log: bytes[8], slot: int) -> int
    requires slot >= 0

    return log[slot % 8] as int
"""


def scripted(*replies):
    """A fake model that returns the given replies in order and records prompts."""
    seen = []
    it = iter(replies)

    def model(messages):
        seen.append(list(messages))
        return next(it)
    model.seen = seen
    return model


def fix(line, old, new):
    return json.dumps({"tool": "propose_fix",
                       "args": {"line": line, "old": old, "new": new, "reason": "test"}})


class VerdictTableTests(unittest.TestCase):
    def run_door(self, *replies, question="Check every function"):
        return agent.run_agent("door_lock.tj", question, lambda: DOOR_LOCK,
                               scripted(*replies), log=False)

    def test_every_function_gets_a_verdict_before_the_model_speaks(self):
        model = scripted('{"final": "ok"}')
        run = agent.run_agent("door_lock.tj", "q", lambda: DOOR_LOCK, model, log=False)
        table = {v.function: v for v in run.verdicts}
        self.assertEqual(set(table), {"read_field", "check_pin", "read_log"})
        # read_field: the prover finds start = -1, size = 1 on line 11.
        self.assertEqual(table["read_field"].verdict, "NOT SAFE")
        self.assertTrue(any("line 11" in r and "start = -1" in r
                            for r in table["read_field"].reasons))
        # check_pin is memory-safe (proved) but leaks timing: NOT "safe".
        self.assertEqual(table["check_pin"].verdict, "NOT SAFE")
        self.assertTrue(any("SEC014" in r for r in table["check_pin"].reasons))
        # read_log is the decoy: proved for every input.
        self.assertEqual(table["read_log"].verdict, "SAFE")
        # The model is shown the table in its very first message.
        self.assertIn("VERDICTS", model.seen[0][1]["content"])
        self.assertEqual(run.steps[0].kind, "verdict")

    def test_answer_that_contradicts_the_table_is_flagged(self):
        run = self.run_door(
            '{"tool": "prove", "args": {"function": "check_pin"}}',
            '{"final": "The function lookup() is safe. check_pin is proven safe."}')
        joined = " ".join(run.warnings)
        self.assertIn("lookup()", joined)                      # invented function
        self.assertIn("calls check_pin() safe", joined)        # contradicts the table

    def test_a_correct_answer_gets_no_warning(self):
        run = self.run_door('{"final": "read_field is not safe on line 11; check_pin '
                            'leaks timing on line 21; read_log is safe."}')
        self.assertEqual(run.warnings, [])

    def test_unknown_function_in_question_is_flagged(self):
        model = scripted('{"final": "ok"}')
        run = agent.run_agent("starter.tj", "Is lookup() safe for every possible input?",
                              lambda: STARTER, model, log=False)
        warns = [s.text for s in run.steps if s.kind == "warn"]
        self.assertTrue(any("lookup()" in w and "copy()" in w for w in warns))
        self.assertIn("does NOT exist", model.seen[0][1]["content"])


class FixFilterTests(unittest.TestCase):
    def run_door(self, *replies):
        return agent.run_agent("door_lock.tj", "q", lambda: DOOR_LOCK,
                               scripted(*replies), log=False)

    def test_noop_repeat_and_useless_fixes_never_reach_the_human(self):
        noop = fix(11, "total = total", "total = total")
        useless = fix(11, "total + (msg[start + i] as int)", "(msg[start + i] as int) + total")
        run = self.run_door(noop, useless, useless, '{"final": "done"}')
        self.assertEqual(run.proposals, [])
        self.assertEqual(run.dropped, 3)
        results = [s.text for s in run.steps if s.kind == "result"]
        self.assertIn("does nothing", results[0])
        self.assertIn("fixes no failed proof", results[1])
        self.assertIn("already proposed", results[2])

    def test_a_real_fix_is_kept_and_says_what_z3_now_proves(self):
        good = fix(5, "if start + size > 16",
                   "if start < 0 or size < 0 or size > 16 or start > 16 - size")
        run = self.run_door(good, '{"final": "done"}')
        self.assertEqual(len(run.proposals), 1)
        self.assertIn("Z3 now proves", run.proposals[0].check)
        self.assertEqual(run.proposals[0].status, "pending")


if __name__ == "__main__":
    unittest.main()
