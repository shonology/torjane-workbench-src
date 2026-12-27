"""Shared helpers for the tests."""

import os

from minicomp.compiler import compile_source
from minicomp.vm import VM

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def example(name: str) -> str:
    with open(os.path.join(EXAMPLES, name), encoding="utf-8") as f:
        return f.read()


def run_source(source: str, **vm_options):
    """Compile and run; return the printed lines (raises if compilation fails)."""
    result = compile_source(source)
    errors = [d.message for d in result.diagnostics if d.severity == "error"]
    assert result.ok, f"compile errors: {errors}"
    output = []
    VM(result.program, write=output.append, **vm_options).run()
    return output


def messages(source: str, phase=None, severity=None):
    result = compile_source(source)
    return [d.message for d in result.diagnostics
            if (phase is None or d.phase == phase) and (severity is None or d.severity == severity)]
