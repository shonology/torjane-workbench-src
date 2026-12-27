"""
workbench.py - the Torjane security workbench window.

Start it with:   python -m minicomp workbench [file.tj | file.c]

It follows the mockup ("Torjane security workbench mockup"):

    +--------------------------------------------------------------------+
    | Open Save | Check Run Native Bench Risk Prove Timing  Ask agent  o  |  toolbar + AI light
    +-----------+-------------------------------------+------------------+
    | VIEWS     |  Source | Binary | C code | Console | FINDINGS         |
    |  Source   |  Reports                            |  rule line evid. |
    |  Binary   |  1 | fn copy(...)                   |  ...             |
    |  ...      |  2 |   ...    <- finding lines tinted|------------------|
    | PROJECT   |-------------------------------------|  details of the  |
    |  a.tj     |  Risk over time | Timing | Agent log|  selected finding|
    +-----------+-------------------------------------+------------------+

Design rules:
  * Every slow job (compiling C, Z3, the timing test, the AI agent) runs in a
    background thread.  Tkinter is NOT thread-safe, so a worker never touches
    a widget: it puts a message on a queue and the GUI thread handles it
    (see _poll_events, every 50 ms).
  * A worker gets a COPY of the editor text, never the widget.
  * Only one job runs at a time, so results cannot arrive out of order.
  * The AI agent only PROPOSES changes.  You approve or reject each one with a
    button; the decision is written to the agent's log file.

Only the Python standard library is needed for the window itself; the Z3 and
C checks use their optional packages (z3-solver, libclang) when installed.
"""

from __future__ import annotations

import os
import queue
import re
import tempfile
import threading
import time
import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox, ttk
from typing import Callable, List, Optional

from . import agent as agent_mod
from . import banner
from .bench import benchmark, format_report as bench_report, native_error_diagnostic, run_native
from .bytecode_format import assemble, load
from .c_backend import build_native, generate_c
from .compiler import MAX_SOURCE_BYTES, compile_source
from .disassembler import disassemble_bytes
from .errors import MiniRuntimeError
from .findings import Analysis, Finding, analyze_source, language_of
from .lexer import KEYWORDS
from . import pseudo
from .vm import VM

# Colours from the mockup (dark IDE theme).
BG, PANEL, PANEL2, FG, DIM = "#0D1411", "#121C17", "#18251E", "#D5E6DA", "#6F8F78"
GREEN, AMBER, RED, BLUE, VIOLET = "#6EE7A0", "#F5C46B", "#FF9A8A", "#7CC4FA", "#C9A7FF"
SERIES = [RED, AMBER, BLUE, GREEN, VIOLET]          # risk chart lines
SEV_COLOR = {"error": RED, "warning": AMBER, "note": BLUE}

RUN_STEP_LIMIT = 20_000_000
MAX_CONSOLE_LINES = 5000
SOURCE_TYPES = (".tj", ".mini", ".c", ".h")
MAX_PROJECT_FILES = 200

C_KEYWORDS = {"auto", "break", "case", "char", "const", "continue", "default", "do",
              "double", "else", "enum", "extern", "float", "for", "goto", "if", "int",
              "long", "register", "return", "short", "signed", "sizeof", "static",
              "struct", "switch", "typedef", "union", "unsigned", "void", "volatile",
              "while", "size_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t"}

STARTER = """// Torjane security workbench.  Try the toolbar from left to right:
// Check -> Prove (Z3) -> Timing -> Risk -> Ask agent.

fn copy(dst: [u8; 32], src: [u8; 64], n: int) {
    let i = 0;
    while i < n {
        dst[i] = src[i];          // Prove finds the n that breaks this
        i = i + 1;
    }
}

fn equal(secret pw: [u8; 8], guess: [u8; 8]) -> bool {
    let i = 0;
    while i < 8 {
        if pw[i] != guess[i] { return false; }    // early exit leaks time
        i = i + 1;
    }
    return true;
}

let a: [u8; 32] = [0; 32];
let b: [u8; 64] = [7; 64];
copy(a, b, 16);
print(a[3]);
"""

AGENT_DEFAULT_QUESTION = ("Investigate the findings in this file. Which are real, "
                          "and what is the smallest safe fix?")


class Tooltip:
    """A small hint that appears when the mouse rests on a widget for 0.6 s."""

    def __init__(self, widget, text: str):
        self.widget, self.text, self.job, self.window = widget, text, None, None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _event=None):
        self._hide()
        self.job = self.widget.after(600, self._show)

    def _show(self):
        x = self.widget.winfo_rootx() + 10
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        self.window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)                 # no title bar
        tw.wm_geometry(f"+{x}+{y}")
        tk.Label(tw, text=self.text, bg="#1E2A22", fg="#D8E8DC", padx=6, pady=3,
                 wraplength=360, justify="left", borderwidth=1, relief="solid").pack()

    def _hide(self, _event=None):
        if self.job:
            self.widget.after_cancel(self.job)
            self.job = None
        if self.window:
            self.window.destroy()
            self.window = None


class Workbench:
    def __init__(self, root: tk.Tk, path: Optional[str] = None):
        self.root = root
        self.path = path
        self.events: "queue.Queue[tuple]" = queue.Queue()
        self.busy = ""                       # name of the running job, "" when idle
        self.analysis: Optional[Analysis] = None
        self.analysis_source = ""            # the text that self.analysis describes
        self.findings: List[Finding] = []
        self.timing_results: list = []
        self.risk_rows: list = []
        self.agent_run: Optional[agent_mod.AgentRun] = None
        self.console_lines = 0
        self._hl_job = None

        root.title("Torjane security workbench")
        root.geometry("1360x860")
        root.configure(bg=BG)
        self._styles()
        self._build_toolbar()
        self._build_body()
        self._bind_shortcuts()

        self._load_text(self._initial_text())
        self._refresh_project()
        self.root.after(50, self._poll_events)
        self.root.after(200, self.refresh_ai_status)

    # ================================================================ layout
    def _styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, fieldbackground=PANEL)
        style.configure("TButton", background=PANEL2, foreground=FG, padding=(4, 3),
                        bordercolor="#24382b")
        style.map("TButton", background=[("active", "#24382b")])
        style.configure("Accent.TButton", foreground=GREEN)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=DIM, padding=(12, 4))
        style.map("TNotebook.Tab", background=[("selected", PANEL2)],
                  foreground=[("selected", GREEN)])
        style.configure("Treeview", background=PANEL, foreground=FG, fieldbackground=PANEL,
                        rowheight=22)
        style.configure("Treeview.Heading", background=PANEL2, foreground=DIM)
        style.configure("TCombobox", fieldbackground=PANEL2, foreground=FG, background=PANEL2,
                        arrowcolor=FG)
        style.map("TCombobox", fieldbackground=[("readonly", PANEL2)],
                  foreground=[("readonly", GREEN)], selectbackground=[("readonly", PANEL2)],
                  selectforeground=[("readonly", GREEN)])
        style.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=GREEN)
        families = set(tkfont.families(self.root))
        name = next((f for f in ("Consolas", "JetBrains Mono", "DejaVu Sans Mono")
                     if f in families), "Courier")
        self.mono = (name, 11)
        self.small = (name, 9)

    def _build_toolbar(self):
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=8, pady=6)
        tk.Label(bar, text="◈ Torjane", bg=BG, fg=GREEN,
                 font=(self.mono[0], 12, "bold")).pack(side="left", padx=(0, 10))
        # (label, action, what it does: shown as a tooltip, shortcut or "")
        groups = [
            [("Open", self.open_file, "Open a .tj, .c, .exe/.dll or ELF file", "Ctrl+O"),
             ("Save", self.save_file, "Save the editor text", "Ctrl+S")],
            [("Check", self.check, "Compile and list all security findings", "F7"),
             ("Run ▶", self.run, "Run the program on the safe VM", "F5"),
             ("Native ⚡", self.run_native, "Build a real executable with gcc and run it "
                                           "(much faster; no 'big' numbers)", ""),
             ("Bench", self.bench, "Run on the VM and natively; compare output and speed", "")],
            [("Risk", self.risk, "Rank functions by how likely they hide a bug", ""),
             ("Prove (Z3)", self.prove, "Prove the contracts and safety checks for ALL "
                                        "inputs (results are reused until you edit)", "F8"),
             ("Timing", self.timing, "Measure whether a function's time depends on its "
                                     "'secret' inputs", "")],
            [("Tests", self.run_tests, "Run the file's test blocks", "F9"),
             ("Experiments", self.run_experiments, "Run the experiment blocks and draw charts",
              "")],
            [("Binary", self.binary_view, "Check a compiled .exe/.dll or ELF file "
                                          "(read only, never run)", "")],
        ]
        for group in groups:
            for text, cmd, tip, key in group:
                button = ttk.Button(bar, text=text, command=cmd, width=len(text) + 1)
                button.pack(side="left", padx=1)
                Tooltip(button, f"{tip}   [{key}]" if key else tip)
            tk.Frame(bar, bg="#24382b", width=2, height=24).pack(side="left", padx=6)
        agent_button = ttk.Button(bar, text="Ask agent ✦", style="Accent.TButton", width=12,
                                  command=self.ask_agent_focus)
        agent_button.pack(side="left", padx=1)
        Tooltip(agent_button, "Ask the local AI agent about this file. It can only read and "
                              "analyse; every change needs your approval.   [Ctrl+Enter]")


        # AI status light (right side).  Click it to check again.
        self.ai_light = tk.Canvas(bar, width=14, height=14, bg=BG, highlightthickness=0,
                                  cursor="hand2")
        self.ai_dot = self.ai_light.create_oval(2, 2, 12, 12, fill=DIM, outline="")
        self.ai_label = tk.Label(bar, text="AI ...", bg=BG, fg=DIM,
                                 cursor="hand2")
        self.ai_label.pack(side="right")
        self.ai_light.pack(side="right", padx=4)
        for w in (self.ai_light, self.ai_label):
            w.bind("<Button-1>", lambda e: self.refresh_ai_status())
        # The label stays short so the toolbar never cuts it off; the full
        # status is in this tooltip.
        self.ai_tip = Tooltip(self.ai_label, "Checking whether Ollama is running ...")

    SHORTCUTS = (("<Control-o>", "open_file"), ("<Control-s>", "save_file"), ("<F5>", "run"),
                 ("<F7>", "check"), ("<F8>", "prove"), ("<F9>", "run_tests"),
                 ("<Control-Return>", "ask_agent_focus"))

    def _bind_shortcuts(self):
        """Keyboard shortcuts.  They are bound on the editor too, because Tk's
        text widget has its own meaning for some keys (Ctrl+O inserts a line);
        returning 'break' stops that."""
        for keys, name in self.SHORTCUTS:
            action = getattr(self, name)
            handler = lambda e, a=action: (a(), "break")[1]
            self.root.bind(keys, handler)
            self.editor.bind(keys, handler)

    def _build_body(self):
        self.status = tk.Label(self.root, text="Ready", bg=PANEL, fg=DIM, anchor="w", padx=8)
        self.status.pack(side="bottom", fill="x")
        body = tk.PanedWindow(self.root, orient="horizontal", bg=BG, sashwidth=5)
        body.pack(fill="both", expand=True, padx=8, pady=(0, 6))
        body.add(self._build_left(body), width=180)
        body.add(self._build_center(body), stretch="always", width=820)
        body.add(self._build_right(body), width=340)

    # ---- left: views + project files
    def _build_left(self, parent):
        frame = tk.Frame(parent, bg=PANEL)
        tk.Label(frame, text="VIEWS", bg=PANEL, fg=DIM, font=self.small,
                 anchor="w").pack(fill="x", padx=8, pady=(8, 2))
        self.views = tk.Listbox(frame, bg=PANEL, fg=FG, selectbackground=PANEL2,
                                selectforeground=GREEN, highlightthickness=0, borderwidth=0,
                                activestyle="none", height=9, font=self.mono)
        self.view_names = ["Source", "Binary (disassembly)", "Generated C", "Console",
                           "Reports", "Risk over time", "Timing traces", "Agent log",
                           "Network (PQC probe)"]
        for name in self.view_names:
            self.views.insert("end", "  " + name)
        self.views.bind("<<ListboxSelect>>", self._choose_view)
        self.views.pack(fill="x", padx=4)

        tk.Label(frame, text="PROJECT", bg=PANEL, fg=DIM, font=self.small,
                 anchor="w").pack(fill="x", padx=8, pady=(14, 2))
        self.project = tk.Listbox(frame, bg=PANEL, fg=FG, selectbackground=PANEL2,
                                  selectforeground=GREEN, highlightthickness=0, borderwidth=0,
                                  activestyle="none", font=self.mono)
        self.project.bind("<Double-1>", self._open_project_file)
        self.project.pack(fill="both", expand=True, padx=4, pady=(0, 8))
        self.project_paths: List[str] = []
        return frame

    # ---- center: editor and output tabs (top), charts and agent (bottom)
    def _build_center(self, parent):
        split = tk.PanedWindow(parent, orient="vertical", bg=BG, sashwidth=5)
        self.top_tabs = ttk.Notebook(split)

        # Source tab = line-number gutter + editor + a strip showing the finding
        # on the cursor's line ("inline findings").
        src = tk.Frame(self.top_tabs, bg=PANEL)
        self.inline = tk.Label(src, text="", bg=PANEL2, fg=AMBER, anchor="w", padx=8,
                               font=self.small, justify="left")
        self.inline.pack(side="bottom", fill="x")
        self.gutter = tk.Canvas(src, width=52, bg=PANEL, highlightthickness=0)
        self.gutter.pack(side="left", fill="y")
        yscroll = ttk.Scrollbar(src, orient="vertical")
        yscroll.pack(side="right", fill="y")
        self.editor = tk.Text(src, font=self.mono, bg=PANEL, fg=FG, insertbackground=GREEN,
                              undo=True, wrap="none", borderwidth=0, padx=6,
                              selectbackground="#24382b")
        self.editor.pack(side="left", fill="both", expand=True)

        def on_scroll(first, last):           # keep the gutter in step with the text
            yscroll.set(first, last)
            self._draw_gutter()
        self.editor.configure(yscrollcommand=on_scroll)
        yscroll.configure(command=self.editor.yview)
        for tag, color in (("kw", BLUE), ("str", AMBER), ("num", VIOLET), ("comment", DIM)):
            self.editor.tag_configure(tag, foreground=color)
        self.editor.tag_configure("f_warning", background="#2E2715", underline=True)
        self.editor.tag_configure("f_error", background="#3A1C1A", underline=True)
        self.editor.tag_configure("f_note", background="#14263A")
        self.editor.tag_configure("selected_finding", background="#3B3418")
        self.editor.tag_raise("sel")
        self.editor.bind("<KeyRelease>", self._on_edit)
        # Indentation matters in Torjane 2, so Tab inserts 4 spaces (never a tab
        # character) and Enter keeps the indentation of the line above.
        self.editor.bind("<Tab>", self._insert_indent)
        self.editor.bind("<Return>", self._newline_keep_indent)
        self.editor.bind("<ButtonRelease-1>", lambda e: self._update_inline())
        self.editor.bind("<Configure>", lambda e: self._draw_gutter())
        self.top_tabs.add(src, text="Source")

        self.listing = self._text_tab(self.top_tabs, "Binary")
        self.c_view = self._text_tab(self.top_tabs, "C code")
        self.console = self._text_tab(self.top_tabs, "Console", bg="#000000", fg=GREEN)
        self.console.tag_configure("error", foreground=RED)
        self.console.tag_configure("banner", foreground=GREEN, font=(self.mono[0], 13, "bold"))
        self.reports = self._text_tab(self.top_tabs, "Reports")
        split.add(self.top_tabs, stretch="always", height=520)

        self.bottom_tabs = ttk.Notebook(split)
        self._build_risk_tab()
        self._build_timing_tab()
        self._build_agent_tab()
        split.add(self.bottom_tabs, stretch="always", height=260)
        return split

    def _text_tab(self, notebook, title, bg=PANEL, fg=FG):
        frame = tk.Frame(notebook, bg=bg)
        scroll = ttk.Scrollbar(frame, orient="vertical")
        scroll.pack(side="right", fill="y")
        widget = tk.Text(frame, font=self.mono, bg=bg, fg=fg, wrap="none", borderwidth=0,
                         state="disabled", yscrollcommand=scroll.set, padx=6)
        widget.pack(fill="both", expand=True)
        scroll.configure(command=widget.yview)
        widget.frame = frame
        notebook.add(frame, text=title)
        return widget

    def _build_risk_tab(self):
        frame = tk.Frame(self.bottom_tabs, bg=PANEL)
        self.risk_info = tk.Label(frame, text="Press Risk: the same code, re-priced as "
                                  "attack techniques were published ('mark to market').",
                                  bg=PANEL, fg=DIM, anchor="w", font=self.small)
        self.risk_info.pack(fill="x", padx=6, pady=(4, 0))
        self.risk_canvas = tk.Canvas(frame, bg=PANEL, highlightthickness=0)
        self.risk_canvas.pack(fill="both", expand=True)
        self.risk_canvas.bind("<Configure>", lambda e: self._draw_risk())
        self.risk_canvas.bind("<Motion>", self._risk_hover)
        self.bottom_tabs.add(frame, text="Risk over time")

    def _build_timing_tab(self):
        frame = tk.Frame(self.bottom_tabs, bg=PANEL)
        row = tk.Frame(frame, bg=PANEL)
        row.pack(fill="x", padx=6, pady=4)
        tk.Label(row, text="function:", bg=PANEL, fg=DIM).pack(side="left")
        self.timing_choice = tk.StringVar()
        self.timing_box = ttk.Combobox(row, textvariable=self.timing_choice, state="readonly",
                                       width=24)
        self.timing_box.pack(side="left", padx=4)
        self.timing_box.bind("<<ComboboxSelected>>", lambda e: self._draw_timing())
        self.timing_info = tk.Label(row, text="Press Timing: fixed vs random secret, "
                                    "Welch t-test on instruction counts (|t| > 4.5 = leak).",
                                    bg=PANEL, fg=DIM, font=self.small, anchor="w")
        self.timing_info.pack(side="left", fill="x", expand=True, padx=8)
        self.timing_canvas = tk.Canvas(frame, bg=PANEL, highlightthickness=0)
        self.timing_canvas.pack(fill="both", expand=True)
        self.timing_canvas.bind("<Configure>", lambda e: self._draw_timing())
        self.bottom_tabs.add(frame, text="Timing traces")

    def _build_agent_tab(self):
        frame = tk.Frame(self.bottom_tabs, bg=PANEL)
        row = tk.Frame(frame, bg=PANEL)
        row.pack(fill="x", padx=6, pady=4)
        tk.Label(row, text="Ask:", bg=PANEL, fg=DIM).pack(side="left")
        entry = dict(bg=PANEL2, fg=FG, insertbackground=GREEN, relief="flat",
                     highlightthickness=1, highlightbackground="#24382b",
                     highlightcolor=GREEN)
        self.question = tk.Entry(row, **entry)
        self.question.pack(side="left", fill="x", expand=True, padx=4)
        self.question.insert(0, AGENT_DEFAULT_QUESTION)
        self.question.bind("<Return>", lambda e: self.ask_agent())
        tk.Label(row, text="model:", bg=PANEL, fg=DIM).pack(side="left")
        self.model_name = tk.StringVar(value=os.environ.get("MINICOMP_OLLAMA_MODEL",
                                                            "qwen2.5-coder:7b"))
        tk.Entry(row, textvariable=self.model_name, width=18, **entry).pack(side="left", padx=4)
        ttk.Button(row, text="Ask", style="Accent.TButton",
                   command=self.ask_agent).pack(side="left")

        panes = tk.PanedWindow(frame, orient="horizontal", bg=PANEL, sashwidth=4)
        panes.pack(fill="both", expand=True)
        log_frame = tk.Frame(panes, bg=PANEL)
        scroll = ttk.Scrollbar(log_frame, orient="vertical")
        scroll.pack(side="right", fill="y")
        self.agent_log = tk.Text(log_frame, font=self.small, bg=PANEL, fg=FG, wrap="word",
                                 state="disabled", borderwidth=0, yscrollcommand=scroll.set)
        self.agent_log.pack(fill="both", expand=True)
        scroll.configure(command=self.agent_log.yview)
        for kind, color in (("verdict", AMBER), ("wait", DIM), ("plan", DIM), ("tool", BLUE), ("result", "#9FB8A8"),
                            ("final", GREEN), ("error", RED), ("warn", AMBER)):
            self.agent_log.tag_configure(kind, foreground=color)
        panes.add(log_frame, stretch="always", width=520)

        prop = tk.Frame(panes, bg=PANEL)
        tk.Label(prop, text="PROPOSED CHANGES (need your approval)", bg=PANEL, fg=DIM,
                 font=self.small, anchor="w").pack(fill="x")
        self.proposal_list = tk.Listbox(prop, bg=PANEL2, fg=FG, height=3,
                                        selectbackground="#24382b", highlightthickness=0,
                                        font=self.small)
        self.proposal_list.pack(fill="x")
        self.proposal_list.bind("<<ListboxSelect>>", lambda e: self._show_proposal())
        self.proposal_text = tk.Text(prop, font=self.small, bg=PANEL, fg=FG, height=6,
                                     wrap="word", state="disabled", borderwidth=0)
        self.proposal_text.tag_configure("old", foreground=RED)
        self.proposal_text.tag_configure("new", foreground=GREEN)
        buttons = tk.Frame(prop, bg=PANEL)
        buttons.pack(side="bottom", fill="x")      # packed first so it is never squeezed out
        self.proposal_text.pack(fill="both", expand=True)
        ttk.Button(buttons, text="Approve ✓", command=lambda: self._decide(True)
                   ).pack(side="left", padx=2, pady=2)
        ttk.Button(buttons, text="Reject ✗", command=lambda: self._decide(False)
                   ).pack(side="left", padx=2, pady=2)
        panes.add(prop, width=300)
        self.bottom_tabs.add(frame, text="Agent log")

    # ---- right: findings
    def _build_right(self, parent):
        frame = tk.Frame(parent, bg=PANEL)
        self.findings_title = tk.Label(frame, text="FINDINGS", bg=PANEL, fg=DIM,
                                       font=self.small, anchor="w")
        self.findings_title.pack(fill="x", padx=8, pady=(8, 2))
        self.tree = ttk.Treeview(frame, columns=("rule", "line", "evidence"),
                                 show="headings", height=14)
        for col, title, width in (("rule", "Rule", 70), ("line", "Line", 44),
                                  ("evidence", "Evidence", 190)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        for sev, color in SEV_COLOR.items():
            self.tree.tag_configure(sev, foreground=color)
        self.tree.bind("<<TreeviewSelect>>", self._select_finding)
        self.tree.pack(fill="x", padx=4)
        tk.Label(frame, text="DETAILS", bg=PANEL, fg=DIM, font=self.small,
                 anchor="w").pack(fill="x", padx=8, pady=(10, 2))
        self.detail = tk.Text(frame, font=self.small, bg=PANEL, fg=FG, wrap="word",
                              state="disabled", borderwidth=0, padx=6)
        self.detail.tag_configure("head", foreground=AMBER, font=(self.small[0], 10, "bold"))
        self.detail.tag_configure("dim", foreground=DIM)
        self.detail.tag_configure("ev", foreground=GREEN)
        self.detail.pack(fill="both", expand=True, padx=4, pady=(0, 8))
        return frame

    # ================================================================ small helpers
    def _initial_text(self) -> str:
        if self.path:
            try:
                return self._read(self.path)
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                messagebox.showerror("Open", f"Cannot open {self.path}: {exc}")
                self.path = None
        return STARTER

    @staticmethod
    def _read(path: str) -> str:
        if os.path.getsize(path) > MAX_SOURCE_BYTES:
            raise ValueError("file is too large")
        with open(path, "r", encoding="utf-8") as f:
            return f.read()

    def _source(self) -> str:
        return self.editor.get("1.0", "end-1c")

    def _label(self) -> str:
        return self.path or "editor.tj"

    def _lang(self) -> str:
        return language_of(self._label())

    def _write(self, widget, text, tag=None, clear=False):
        widget.configure(state="normal")
        if clear:
            widget.delete("1.0", "end")
        widget.insert("end", text, tag)
        widget.see("end")
        widget.configure(state="disabled")

    def _set_status(self, text, color=DIM):
        self.status.configure(text=text, fg=color)

    def _show_top(self, widget):
        self.top_tabs.select(getattr(widget, "frame", widget))

    def _load_text(self, text: str):
        self.editor.delete("1.0", "end")
        self.editor.insert("1.0", text)
        self.editor.edit_reset()
        self.editor.edit_modified(False)
        self.findings = []
        self._apply_findings()
        self._highlight()
        name = os.path.basename(self.path) if self.path else "untitled"
        self.root.title(f"Torjane security workbench - {name}")

    # ================================================================ background jobs
    def _start(self, name: str, work: Callable[[], object],
               done: Callable[[object], None]) -> bool:
        """Run work() in a thread; done(result) runs later in the GUI thread.
        If work() raises, the error is shown instead of calling done()."""
        if self.busy:
            self._set_status(f"Busy with {self.busy}; please wait", AMBER)
            return False
        self.busy = name
        self._set_status(f"{name}...", GREEN)
        self._job_started = time.time()
        self.root.after(1000, self._tick, name)

        def worker():
            try:
                self.events.put(("call", done, work()))
            except Exception as exc:            # report, never crash the window
                self.events.put(("fail", name, exc))
        threading.Thread(target=worker, daemon=True).start()
        return True

    def _tick(self, name: str):
        """Show how long a job has been running, so a slow job never looks frozen."""
        if self.busy != name:
            return
        seconds = int(time.time() - self._job_started)
        hint = ""
        if name == "Agent" and seconds >= 30:
            hint = "  (a local model on a CPU can take minutes per step; see the agent log)"
        self._set_status(f"{name}... {seconds} s{hint}", GREEN)
        self.root.after(1000, self._tick, name)

    def _poll_events(self):
        try:
            while True:
                kind, *data = self.events.get_nowait()
                if kind == "call":
                    self.busy = ""
                    data[0](data[1])
                elif kind == "ui":
                    data[0](data[1])
                elif kind == "fail":
                    self.busy = ""
                    name, exc = data
                    self._set_status(f"{name} failed: {exc}", RED)
                elif kind == "out":
                    self._console_line(data[0])
                elif kind == "agent_step":
                    self._agent_step(data[0])
        except queue.Empty:
            pass
        self.root.after(50, self._poll_events)

    def _console_line(self, line: str, tag=None):
        self.console_lines += 1
        if self.console_lines <= MAX_CONSOLE_LINES:
            self._write(self.console, line + "\n", tag)
        elif self.console_lines == MAX_CONSOLE_LINES + 1:
            self._write(self.console, "... output truncated ...\n", "error")

    def _needs_torjane(self, what: str) -> bool:
        if self._lang() == "c":
            self._set_status(f"{what} works on Torjane files; for C files use Check", AMBER)
            return False
        return True

    # ================================================================ editor
    def _on_edit(self, _event=None):
        if getattr(self, "_hl_job", None):
            self.root.after_cancel(self._hl_job)
        self._hl_job = self.root.after(250, self._highlight)
        self._draw_gutter()
        self._update_inline()

    def _insert_indent(self, _event=None):
        self.editor.insert("insert", "    ")
        return "break"

    def _newline_keep_indent(self, _event=None):
        line = self.editor.get("insert linestart", "insert")
        indent = line[:len(line) - len(line.lstrip(" "))]
        code = line.split("#")[0].rstrip()
        if self._lang() != "c" and pseudo.is_pseudocode(self._source()) and (
                code.endswith(":") or re.match(r"\s*(if|elif|else|loop|function|algorithm|"
                                               r"procedure|test|experiment)\b", code)) and \
                not re.search(r":\s*\S", code.split(")")[-1]):
            indent += "    "        # a new block starts on the next line
        self.editor.insert("insert", "\n" + indent)
        self.editor.see("insert")
        self._on_edit()
        return "break"

    def _highlight(self):
        self._hl_job = None
        text = self._source()
        for tag in ("kw", "str", "num", "comment"):
            self.editor.tag_remove(tag, "1.0", "end")
        if self._lang() == "c":
            words, comment = C_KEYWORDS, r"//[^\n]*|/\*.*?\*/"
        elif pseudo.is_pseudocode(text):
            # Torjane 2: '#' comments and the pseudocode words.
            words, comment = (KEYWORDS | pseudo.PSEUDO_KEYWORDS) - {"let", "fn"}, r"#[^\n]*"
        else:
            words, comment = KEYWORDS, r"//[^\n]*|/\*.*?\*/"
        patterns = [("comment", comment), ("str", r'"(?:\\.|[^"\\\n])*"'),
                    ("num", r"\b(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|\d[\d_]*)\b"),
                    ("kw", r"\b(?:" + "|".join(sorted(words)) + r")\b")]
        for tag, pattern in patterns:
            for m in re.finditer(pattern, text, re.S):
                self.editor.tag_add(tag, f"1.0+{m.start()}c", f"1.0+{m.end()}c")
        self._draw_gutter()

    def _draw_gutter(self):
        """Line numbers, plus a coloured dot on every line that has a finding."""
        g = self.gutter
        g.delete("all")
        marks = {}
        for f in self.findings:
            if f.line and (f.line not in marks or f.severity == "error"):
                marks[f.line] = SEV_COLOR.get(f.severity, AMBER)
        index = self.editor.index("@0,0")
        while True:
            info = self.editor.dlineinfo(index)
            if info is None:
                break
            y = info[1]
            line = int(index.split(".")[0])
            g.create_text(44, y, anchor="ne", text=str(line), fill=DIM, font=self.small)
            if line in marks:
                g.create_oval(4, y + 4, 12, y + 12, fill=marks[line], outline="")
            index = self.editor.index(f"{index}+1line")
            if self.editor.compare(index, ">=", "end"):
                break

    def _apply_findings(self):
        """Tint finding lines in the editor and fill the findings list."""
        for tag in ("f_warning", "f_error", "f_note", "selected_finding"):
            self.editor.tag_remove(tag, "1.0", "end")
        self.tree.delete(*self.tree.get_children())
        for n, f in enumerate(self.findings):
            if f.line:
                self.editor.tag_add(f"f_{f.severity}" if f.severity in SEV_COLOR
                                    else "f_warning", f"{f.line}.0", f"{f.line}.end")
            self.tree.insert("", "end", iid=str(n), tags=(f.severity,),
                             values=(f.rule, f.line or "", " + ".join(f.evidence)))
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", "Select a finding to see what is wrong, how to fix it, "
                           "and which tools agree.", "dim")
        self.detail.configure(state="disabled")
        count = len(self.findings)
        self.findings_title.configure(text=f"FINDINGS ({count})")
        self._draw_gutter()
        self._update_inline()

    def _update_inline(self):
        """Show the findings of the cursor's line under the editor."""
        line = int(self.editor.index("insert").split(".")[0])
        here = [f for f in self.findings if f.line == line]
        if not here:
            self.inline.configure(text="")
            return
        text = "   ".join(f"⚠ line {f.line}  {f.rule} {f.cwe}: {f.message}  "
                          f"[{' + '.join(f.evidence)}]" for f in here)
        self.inline.configure(text=text[:400], fg=SEV_COLOR.get(here[0].severity, AMBER))

    def _select_finding(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        f = self.findings[int(sel[0])]
        d = self.detail
        d.configure(state="normal")
        d.delete("1.0", "end")
        d.insert("end", f"{f.rule}  {f.cwe}\n", "head")
        where = f"line {f.line}" + (f" in {f.function}()" if f.function else "")
        d.insert("end", where + "\n\n", "dim")
        d.insert("end", f.message + "\n\n")
        if f.hint:
            d.insert("end", "Fix: ", "dim")
            d.insert("end", f.hint + "\n\n")
        d.insert("end", "Evidence: ", "dim")
        d.insert("end", " + ".join(f.evidence) + "\n", "ev")
        for line in f.details:
            d.insert("end", "  " + line + "\n", "ev")
        d.configure(state="disabled")
        if f.line:
            self.top_tabs.select(0)
            self.editor.tag_remove("selected_finding", "1.0", "end")
            self.editor.tag_add("selected_finding", f"{f.line}.0", f"{f.line}.end")
            self.editor.see(f"{f.line}.0")
            self.editor.mark_set("insert", f"{f.line}.0")
            self._update_inline()

    # ================================================================ views + files
    def _choose_view(self, _event=None):
        sel = self.views.curselection()
        if not sel:
            return
        name = self.view_names[sel[0]]
        tops = {"Source": 0, "Binary (disassembly)": 1, "Generated C": 2, "Console": 3,
                "Reports": 4}
        bottoms = {"Risk over time": 0, "Timing traces": 1, "Agent log": 2}
        if name in tops:
            self.top_tabs.select(tops[name])
            if name == "Binary (disassembly)":
                self.disassemble()
            elif name == "Generated C":
                self.show_c()
        elif name in bottoms:
            self.bottom_tabs.select(bottoms[name])
        elif name.startswith("Network"):
            self.network_probe()

    def network_probe(self):
        """Network view: start a local OpenSSL test server, probe its TLS
        handshakes (post-quantum support, downgrade, DoS limits), stop it.
        Only ever talks to 127.0.0.1; real servers are probed from the CLI."""
        from . import handshake

        def work():
            return handshake.run_lab(slow_seconds=5)

        def done(report):
            self._write(self.reports, report.text() + "\n\nTo probe your own server: "
                        "python -m minicomp probe --host HOST --port PORT\n", clear=True)
            self._show_top(self.reports)
            warns = sum(f.severity == "warning" for f in report.findings)
            self._set_status(f"Network probe: {warns} warning(s); see Reports",
                             AMBER if warns else GREEN)
        self._start("Network probe", work, done)

    def _refresh_project(self):
        folder = os.path.dirname(os.path.abspath(self.path)) if self.path else os.getcwd()
        self.project.delete(0, "end")
        self.project_paths = []
        try:
            names = sorted(n for n in os.listdir(folder)
                           if n.lower().endswith(SOURCE_TYPES))[:MAX_PROJECT_FILES]
        except OSError:
            names = []
        for name in names:
            full = os.path.join(folder, name)
            if os.path.isfile(full):
                self.project_paths.append(full)
                self.project.insert("end", ("● " if full == self.path else "  ") + name)

    def _open_project_file(self, _event=None):
        sel = self.project.curselection()
        if sel:
            self._open_path(self.project_paths[sel[0]])

    def _confirm_discard(self) -> bool:
        if not self.editor.edit_modified():
            return True
        return messagebox.askyesno("Unsaved changes", "Discard the unsaved changes?")

    def open_file(self):
        path = filedialog.askopenfilename(filetypes=[("Torjane or C", "*.tj *.mini *.c *.h"),
                                                     ("Programs", "*.exe *.dll *.so *.elf"),
                                                     ("All files", "*")])
        if path:
            self._open_path(path)

    def _open_path(self, path: str):
        from .binary import is_binary_file
        if is_binary_file(path):            # a compiled program: report, not editor text
            self.analyze_binary(path)
            return
        if not self._confirm_discard():
            return
        try:
            text = self._read(path)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            messagebox.showerror("Open", f"Cannot open file: {exc}")
            return
        self.path = os.path.abspath(path)
        self._load_text(text)
        self._refresh_project()
        self._set_status(f"Opened {os.path.basename(path)}")

    def save_file(self) -> bool:
        path = self.path or filedialog.asksaveasfilename(
            defaultextension=".tj", filetypes=[("Torjane", "*.tj"), ("C", "*.c")])
        if not path:
            return False
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._source())
        except OSError as exc:
            messagebox.showerror("Save", f"Cannot save: {exc}")
            return False
        self.path = os.path.abspath(path)
        self.editor.edit_modified(False)
        self._refresh_project()
        self._set_status(f"Saved {os.path.basename(path)}", GREEN)
        return True

    # ================================================================ analysis actions
    def check(self, prove: bool = False, timing: bool = False, then=None,
              binary: bool = False):
        """Every tool that fits the file, merged into one findings list."""
        label, source = self._label(), self._source()
        job = "Prove (Z3)" if prove else "Timing test" if timing else "Check"
        # Keep earlier Z3 / timing evidence while the code is unchanged, so the
        # findings list keeps every view's evidence (source + proof + timing).
        if self.analysis and self.analysis_source == source:
            prove = prove or bool(self.analysis.proofs)
            timing = timing or bool(self.analysis.timing)

        def work():
            return analyze_source(label, source, prove=prove, timing=timing, binary=binary)

        def done(a: Analysis):
            self.analysis, self.analysis_source = a, source
            self.findings = a.findings
            self._apply_findings()
            for e in a.errors:
                self._write(self.reports, f"note: {e}\n")
            errors = sum(f.severity == "error" for f in a.findings)
            color = RED if errors else AMBER if a.findings else GREEN
            extra = f"; {len(a.errors)} note(s) in Reports" if a.errors else ""
            self._set_status(f"{job}: {len(a.findings)} finding(s), {errors} error(s){extra}",
                             color)
            if then:
                then(a)
        return self._start(job, work, done)

    def prove(self):
        if not self._needs_torjane("Prove"):
            return

        def show(a: Analysis):
            from . import prover
            if a.proofs:
                self._write(self.reports, prover.format_report(a.proofs) + "\n", clear=True)
                self._show_top(self.reports)
        self.check(prove=True, then=show)

    def run_tests(self):
        self._run_blocks("test")

    def run_experiments(self):
        self._run_blocks("experiment")

    # ================================================================ binary view
    def binary_view(self):
        """C file in the editor: which wipes does gcc -O2 delete?  Anything
        else: pick a compiled program (.exe/.dll/ELF) and check it."""
        if self._lang() == "c":
            def show(a: Analysis):
                wipes = [f for f in a.findings if f.rule == "BIN010"]
                text = "".join(f"line {f.line} in {f.function}(): {f.message}\n  fix: {f.hint}\n"
                               for f in wipes) or "No memset/bzero call is removed at -O2.\n"
                self._write(self.reports, "Source vs binary (gcc -O0 vs -O2)\n\n" + text,
                            clear=True)
                self._show_top(self.reports)
            return self.check(binary=True, then=show)
        path = filedialog.askopenfilename(
            title="Check a compiled program (it is only read, never run)",
            filetypes=[("Programs", "*.exe *.dll *.so *.o *.elf"), ("All files", "*")])
        if path:
            self.analyze_binary(path)

    def analyze_binary(self, path: str):
        def work():
            from . import binary
            report = binary.analyze_binary(path)
            return report, binary.format_report(report)

        def done(out):
            report, text = out
            self._write(self.reports, text + "\n", clear=True)
            self._show_top(self.reports)
            if report.error:
                self._set_status(f"Binary: {report.error}", RED)
                return
            bad = sum(c.status in ("no", "partial") for c in report.checks)
            self._set_status(f"Binary {os.path.basename(path)}: {len(report.findings)} "
                             f"finding(s), {bad} protection(s) missing",
                             RED if any(f.severity == "error" for f in report.findings)
                             else AMBER if report.findings else GREEN)
        return self._start("Binary", work, done)

    def _run_blocks(self, kind: str):
        """Torjane 2 'test' / 'experiment' blocks, run in the background;
        the results (and an experiment's chart) go to the Reports tab."""
        if not self._needs_torjane("Tests"):
            return
        source = self._source()

        def work():
            from . import blocks
            result = compile_source(source)
            if not result.ok:
                raise ValueError("the program does not compile; press Check")
            results = blocks.run_blocks(result, kind)
            text = blocks.format_tests(results) if kind == "test" else \
                blocks.format_experiments(results)
            return results, text

        def done(out):
            results, text = out
            self._write(self.reports, text + "\n", clear=True)
            self._show_top(self.reports)
            failed = sum(not r.ok for r in results)
            label = "Tests" if kind == "test" else "Experiments"
            self._set_status(f"{label}: {len(results)} run, {failed} failed",
                             RED if failed else GREEN)
        self._start("Tests" if kind == "test" else "Experiments", work, done)

    def timing(self):
        if not self._needs_torjane("Timing"):
            return

        def show(a: Analysis):
            self.timing_results = a.timing
            names = [t.function for t in a.timing]
            self.timing_box.configure(values=names)
            if names:
                leaky = next((t.function for t in a.timing if t.leak), names[0])
                self.timing_choice.set(leaky)
                text = "\n".join(t.summary() for t in a.timing)
                self._write(self.reports, "Timing test (fixed vs random secret, VM "
                            "instruction counts)\n\n" + text + "\n", clear=True)
            else:
                self.timing_choice.set("")
                self.timing_info.configure(text="No function has a 'secret' parameter. "
                                           "Mark one: fn f(secret key: u32)")
            self.bottom_tabs.select(1)
            self._draw_timing()
        self.check(timing=True, then=show)

    def risk(self):
        if not self._needs_torjane("Risk"):
            return
        source = self._source()

        def work():
            from . import risk as risk_mod
            result = compile_source(source)
            if not result.ok:
                raise ValueError("the program does not compile; press Check")
            report = risk_mod.assess(result)
            return (risk_mod.history(result), risk_mod.format_report(report, "9999-12"))

        def done(out):
            self.risk_rows, text = out
            self._write(self.reports, text + "\n", clear=True)
            self.bottom_tabs.select(0)
            self._draw_risk()
            self._set_status("Risk: ranking in Reports, re-pricing chart below "
                             "(hand-set weights, not calibrated)", GREEN)
        self._start("Risk", work, done)

    # ================================================================ run / native / binary
    def _compiled(self):
        """Compile in the GUI thread (fast) and show errors; None if it fails."""
        if not self._needs_torjane("Running"):
            return None
        result = compile_source(self._source())
        if not result.ok:
            self.findings = [f for f in analyze_source(self._label(), self._source()).findings]
            self._apply_findings()
            self._set_status("The program does not compile; see the findings", RED)
            return None
        return result

    def _banner(self, suffix=""):
        self._write(self.console, "", clear=True)
        self.console_lines = 0
        self._write(self.console, "◈ " + banner.to_fraktur("Program executing ....")
                    + " ◈" + suffix + "\n", "banner")
        self._show_top(self.console)

    def run(self):
        result = self._compiled()
        if result is None or self.busy:
            if self.busy:
                self._set_status(f"Busy with {self.busy}; please wait", AMBER)
            return
        self._banner()

        def work():
            write = lambda line: self.events.put(("out", line))
            try:
                VM(result.program, write=write, max_steps=RUN_STEP_LIMIT).run()
                return None
            except MiniRuntimeError as exc:
                return exc.diagnostic
        self._start("Run", work, self._run_done)

    def _run_done(self, diag):
        if diag:
            self._console_line(diag.format(self._source()), "error")
            self._set_status("Runtime error (see Console)", RED)
        else:
            self._set_status("Finished", GREEN)

    def run_native(self):
        result = self._compiled()
        if result is None:
            return
        try:
            c = generate_c(result.ast, os.path.basename(self._label()))
        except ValueError as exc:                 # e.g. 'big' integers: VM only
            self._set_status(str(exc), AMBER)
            return
        self._write(self.c_view, c.code, clear=True)
        self._banner("  (native)")

        def work():
            with tempfile.TemporaryDirectory(prefix="minicomp-wb-") as tmp:
                exe = os.path.join(tmp, "program.exe" if os.name == "nt" else "program")
                built = build_native(c.code, exe)
                if not built.ok:
                    return ["native build failed: " + built.log], None
                outcome = run_native(exe)
            lines = list(outcome.lines) + [f"[native run took {outcome.seconds * 1000:.1f} ms]"]
            diag = native_error_diagnostic(outcome.error) if outcome.error else None
            if outcome.error and diag is None:
                lines.append(outcome.error)
            return lines, diag

        def done(out):
            lines, diag = out
            for line in lines:
                self._console_line(line)
            self._run_done(diag)
        self._start("Native build", work, done)

    def bench(self):
        result = self._compiled()
        if result is None:
            return
        name = os.path.basename(self._label())

        def work():
            return bench_report(benchmark(result, name, RUN_STEP_LIMIT))

        def done(text):
            self._write(self.reports, text + "\n", clear=True)
            self._show_top(self.reports)
            self._set_status("Bench finished (see Reports)", GREEN)
        self._start("Bench", work, done)

    def disassemble(self):
        result = self._compiled()
        if result is None:
            return
        _, functions = load(assemble(result.program))
        self._write(self.listing, disassemble_bytes(functions, self._source(),
                                                    os.path.basename(self._label())),
                    clear=True)
        self._show_top(self.listing)

    def show_c(self):
        result = self._compiled()
        if result is None:
            return
        try:
            code = generate_c(result.ast, os.path.basename(self._label())).code
        except ValueError as exc:
            code = f"/* {exc} */\n"
        self._write(self.c_view, code, clear=True)
        self._show_top(self.c_view)

    # ================================================================ charts
    def _draw_risk(self):
        """Step chart: each function's risk at every technique date."""
        c = self.risk_canvas
        c.delete("all")
        rows = self.risk_rows
        if not rows:
            return
        w, h = max(c.winfo_width(), 300), max(c.winfo_height(), 120)
        left, right, top, bottom = 44, 190, 12, 28
        pw, ph = w - left - right, h - top - bottom
        last = rows[-1][2]
        names = sorted(last, key=lambda n: -last[n])[:len(SERIES)]
        step = pw / max(1, len(rows) - 1)
        self._risk_geom = (left, step, rows)
        for pct in (0, 25, 50, 75, 100):                # grid + y labels
            y = top + ph * (1 - pct / 100)
            c.create_line(left, y, left + pw, y, fill="#1E2C24")
            c.create_text(left - 6, y, anchor="e", text=f"{pct}%", fill=DIM, font=self.small)
        for i, (date, _tech, _scores) in enumerate(rows):  # x labels (years)
            if i == 0 or (date[:4] != rows[i - 1][0][:4] and i % 2 == 0):
                label = "start" if date == "-" else date[:4]
                c.create_text(left + i * step, top + ph + 12, text=label, fill=DIM,
                              font=self.small)
        for k, name in enumerate(names):
            color = SERIES[k]
            pts = []
            for i, (_d, _t, scores) in enumerate(rows):
                x, y = left + i * step, top + ph * (1 - scores.get(name, 0))
                if pts:
                    pts += [x, pts[-1]]                 # horizontal, then vertical: a step
                pts += [x, y]
            if len(pts) >= 4:
                c.create_line(*pts, fill=color, width=2)
            c.create_text(left + pw + 10, top + 14 + k * 18, anchor="w", fill=color,
                          font=self.small, text=f"■ {name[:14]} {last[name]:.0%}")
        self._risk_marker = c.create_line(0, 0, 0, 0, fill=DIM, dash=(2, 3))

    def _risk_hover(self, event):
        geom = getattr(self, "_risk_geom", None)
        if not geom:
            return
        left, step, rows = geom
        i = round((event.x - left) / step) if step else 0
        if 0 <= i < len(rows):
            date, tech, scores = rows[i]
            top = sorted(scores.items(), key=lambda kv: -kv[1])[:3]
            self.risk_info.configure(text=f"{date}  {tech}:  " + ", ".join(
                f"{n} {v:.0%}" for n, v in top))
            x = left + i * step
            self.risk_canvas.coords(self._risk_marker, x, 8, x,
                                    self.risk_canvas.winfo_height() - 24)

    def _draw_timing(self):
        """Two histograms: instruction counts with a FIXED secret vs RANDOM secrets.
        If they differ, running time tells an attacker something about the secret."""
        c = self.timing_canvas
        c.delete("all")
        t = next((r for r in self.timing_results if r.function == self.timing_choice.get()),
                 None)
        if t is None:
            return
        if t.note:
            self.timing_info.configure(text=t.note, fg=AMBER)
            return
        verdict = "LEAK, time depends on the secret" if t.leak else "no leak found"
        tv = f"{t.t:.1f}" if abs(t.t) < 1e9 else "very large"
        self.timing_info.configure(text=f"t = {tv}: {verdict} (|t| > 4.5)",
                                   fg=RED if t.leak else GREEN)
        fixed, rand = t.samples["fixed"], t.samples["random"]
        lo, hi = min(fixed + rand), max(fixed + rand)
        bins = 30 if hi > lo else 1
        width = (hi - lo) / bins if hi > lo else 1

        def hist(xs):
            counts = [0] * bins
            for x in xs:
                counts[min(bins - 1, int((x - lo) / width)) if hi > lo else 0] += 1
            return counts
        hf, hr = hist(fixed), hist(rand)
        w, h = max(c.winfo_width(), 300), max(c.winfo_height(), 100)
        left, top, bottom, right = 40, 10, 26, 200
        pw, ph = w - left - right, h - top - bottom
        peak = max(hf + hr) or 1
        bw = pw / bins
        for i in range(bins):
            for counts, color, off in ((hf, BLUE, 0.1), (hr, AMBER, 0.5)):
                bar = ph * counts[i] / peak
                x0 = left + i * bw + bw * off
                c.create_rectangle(x0, top + ph - bar, x0 + bw * 0.4, top + ph,
                                   fill=color, outline="")
        c.create_line(left, top + ph, left + pw, top + ph, fill=DIM)
        c.create_text(left, top + ph + 13, anchor="w", fill=DIM, font=self.small,
                      text=f"{lo} instructions")
        c.create_text(left + pw, top + ph + 13, anchor="e", fill=DIM, font=self.small,
                      text=f"{hi} instructions")
        c.create_text(left + pw + 12, top + 12, anchor="w", fill=BLUE, font=self.small,
                      text=f"■ fixed secret ({len(fixed)})")
        c.create_text(left + pw + 12, top + 30, anchor="w", fill=AMBER, font=self.small,
                      text=f"■ random secret ({len(rand)})")

    # ================================================================ AI agent
    def refresh_ai_status(self):
        """Ask Ollama (in a thread, it can take a second) whether it is running."""
        def worker():
            status = agent_mod.ollama_status()
            # "ui", not "call": this check is not a job, so it must not clear
            # the busy flag of a job that is still running.
            self.events.put(("ui", self._show_ai_status, status))
        threading.Thread(target=worker, daemon=True).start()

    def _show_ai_status(self, status: str):
        ready = status.startswith("ready")
        self.ai_light.itemconfigure(self.ai_dot, fill=GREEN if ready else RED)
        self.ai_label.configure(text="AI ready" if ready else "AI off", fg=GREEN if ready else DIM)
        self.ai_tip.text = (f"Ollama: {status[:200]}\nClick to check again.")

    def ask_agent_focus(self):
        self.bottom_tabs.select(2)
        self.question.focus_set()
        self.ask_agent()

    def ask_agent(self):
        question = self.question.get().strip() or AGENT_DEFAULT_QUESTION
        try:
            model = agent_mod.OllamaModel(self.model_name.get().strip() or None)
        except Exception as exc:                  # bad model name or a non-local host
            self._set_status(f"Agent: {exc}", RED)
            return
        label, snapshot = self._label(), self._source()
        self.bottom_tabs.select(2)
        self._write(self.agent_log, "", clear=True)
        self._write(self.agent_log, f"Question: {question}\nModel: {model.model} (local "
                    "Ollama). The agent can only read and analyse; changes need your "
                    "approval.\n\n", "plan")
        self.proposal_list.delete(0, "end")

        def work():
            # The agent sees a SNAPSHOT of the editor text (never the widget).
            return agent_mod.run_agent(
                label, question, lambda: snapshot, model,
                on_step=lambda s: self.events.put(("agent_step", s)))
        self._start("Agent", work, self._agent_done)

    def _agent_step(self, step):
        prefix = {"verdict": "▣ ", "wait": "  ⧗ ", "warn": "⚠ ", "plan": "• ", "tool": "→ ", "result": "   ", "final": "\n✦ ",
                  "error": "! "}.get(step.kind, "")
        self._write(self.agent_log, prefix + step.text + "\n", step.kind)

    def _agent_done(self, run: agent_mod.AgentRun):
        self.agent_run = run
        if run.verdicts:
            # Repeat the tool's verdicts last, so the model's words are never
            # the final thing the user reads.
            self._write(self.agent_log, "\nVerdicts (from the checkers, not the model):\n",
                        "verdict")
            for v in run.verdicts:
                self._write(self.agent_log, "  " + v.text() + "\n", "verdict")
        if run.verified_lines:
            self._write(self.agent_log, f"\nChecked against tool results: line(s) "
                        f"{run.verified_lines}\n", "final")
        if run.unverified_lines:
            self._write(self.agent_log, f"UNVERIFIED (no tool showed these lines; may be "
                        f"a hallucination): {run.unverified_lines}\n", "warn")
        if run.log_path:
            self._write(self.agent_log, f"log: {run.log_path}\n", "plan")
        self.proposal_list.delete(0, "end")
        for p in run.proposals:
            flag = "⚠ " if p.risky else ""
            self.proposal_list.insert("end", f"{flag}[{p.status}] line {p.line}: {p.reason[:60]}")
        if run.proposals:
            self.proposal_list.selection_set(0)
            self._show_proposal()
        self._set_status("Agent finished" + (f": {len(run.proposals)} change(s) to review"
                                             if run.proposals else ""), GREEN)

    def _current_proposal(self):
        sel = self.proposal_list.curselection()
        if not sel or not self.agent_run:
            return None, None
        return sel[0], self.agent_run.proposals[sel[0]]

    def _show_proposal(self):
        _, p = self._current_proposal()
        t = self.proposal_text
        t.configure(state="normal")
        t.delete("1.0", "end")
        if p:
            t.insert("end", f"line {p.line}  ({p.status})\n{p.reason}\n\n")
            t.insert("end", f"- {p.old}\n", "old")
            t.insert("end", f"+ {p.new}\n\n", "new")
            if p.check:
                t.insert("end", ("⚠ Automatic check: " if p.risky else "✓ Automatic check: ")
                         + p.check + "\n", "old" if p.risky else "new")
        t.configure(state="disabled")

    def _decide(self, approve: bool):
        n, p = self._current_proposal()
        if p is None or p.status != "pending":
            self._set_status("Select a pending proposal first", AMBER)
            return
        if approve and p.risky and not messagebox.askyesno(
                "Risky change", "The automatic check found a problem with this change:\n\n"
                f"{p.check}\n\nApply it anyway?", icon="warning"):
            return
        if approve:
            try:
                changed = agent_mod.apply_proposal(self._source(), p)
            except agent_mod.AgentError as exc:
                p.status = "failed"
                self._set_status(str(exc), RED)
            else:
                # Replace only that line, so undo (Ctrl+Z) can take it back.
                new_line = changed.splitlines()[p.line - 1]
                self.editor.edit_separator()
                self.editor.delete(f"{p.line}.0", f"{p.line}.end")
                self.editor.insert(f"{p.line}.0", new_line)
                self.editor.edit_separator()
                self.editor.edit_modified(True)
                p.status = "approved"
                self._highlight()
                self._set_status(f"Applied the change on line {p.line} (not saved yet; "
                                 "Ctrl+Z undoes it). Re-checking...", GREEN)
                self.root.after(100, self.check)
        else:
            p.status = "rejected"
            self._set_status(f"Rejected the change on line {p.line}")
        agent_mod.log_decision(self.agent_run.log_path, p)
        self.proposal_list.delete(n)
        self.proposal_list.insert(n, f"[{p.status}] line {p.line}: {p.reason[:60]}")
        self.proposal_list.selection_set(n)
        self._show_proposal()


def launch(path: Optional[str] = None) -> int:
    root = tk.Tk()
    Workbench(root, path)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(launch())
