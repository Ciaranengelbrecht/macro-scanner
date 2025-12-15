#!/usr/bin/env python3
"""Cross-platform (macOS-friendly) macro triage tool with GUI and CLI.

This script mirrors the PowerShell macro checker but uses oletools for VBA
extraction so it can run without Microsoft Office installed. It includes both a
Tkinter GUI (with optional drag-and-drop via tkinterdnd2) and a console mode for
automation.
"""
from __future__ import annotations

import argparse
import json
import queue
import threading
from pathlib import Path
from typing import Callable, Optional

from macrochecker_core import AnalysisResult, analyze_file, timestamped

ProgressCallback = Optional[Callable[[int, str], None]]


# --------------------------- Console helpers -------------------------------- #

def print_console(result: AnalysisResult, json_output: bool = False) -> None:
    if json_output:
        print(json.dumps(result.to_dict(), indent=2))
        return

    print("=== Macro triage ===")
    print(f"Path              : {result.path}")
    print(f"Type              : {result.doc_type}")
    print(f"Risk              : {result.risk_level} (score {result.risk_score})")
    print(f"Macro modules     : {result.macro_modules}")
    print(f"Auto-run triggers : {', '.join(result.auto_triggers) or 'None'}")
    print(f"Suspicious hits   : {', '.join(result.suspicious_hits) or 'None'}")
    print(f"AV findings       : {result.av_findings or 'None / skipped'}")
    if result.errors:
        print("Errors:")
        for err in result.errors:
            print(f"  - {err}")
    print("Log:")
    for entry in result.log:
        print(f"  {entry}")


# ----------------------------- GUI section ---------------------------------- #

def launch_gui(default_path: Optional[str] = None) -> None:  # pragma: no cover - UI
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    try:
        from tkinterdnd2 import DND_FILES, TkinterDnD
    except Exception:  # pylint: disable=broad-except
        TkinterDnD = None
        DND_FILES = None

    root_cls = TkinterDnD.Tk if TkinterDnD else tk.Tk
    root = root_cls()
    root.title("Macro Checker")
    root.geometry("960x720")

    style = ttk.Style(root)
    style.configure("Card.TFrame", background="#1f2933")
    style.configure("Card.TLabel", background="#1f2933", foreground="#f0f4f8", font=("Segoe UI", 12))

    main = ttk.Frame(root, padding=20)
    main.pack(fill=tk.BOTH, expand=True)

    header = ttk.Label(
        main,
        text="Macro triage workstation",
        font=("Segoe UI", 20, "bold"),
    )
    header.pack(anchor="w")
    ttk.Label(
        main,
        text="Drag & drop or browse to a macro-enabled Office file, then run the analyzer.",
    ).pack(anchor="w", pady=(4, 16))

    status_var = tk.StringVar(value="Idle")
    path_var = tk.StringVar(value=default_path or "")
    risk_text = tk.StringVar(value="-")
    score_text = tk.StringVar(value="Score: 0")
    type_text = tk.StringVar(value="Type: -")
    module_text = tk.StringVar(value="Macro modules: -")
    av_text = tk.StringVar(value="AV: not run")
    drop_hint_var = tk.StringVar(value="Drag & drop a file here" if TkinterDnD else "Drag & drop unavailable (install tkinterdnd2)")

    drop_frame = tk.Frame(main, bd=2, relief=tk.GROOVE, height=120, bg="#0f1720")
    drop_frame.pack(fill=tk.X)
    drop_label = ttk.Label(drop_frame, textvariable=drop_hint_var)
    drop_label.place(relx=0.5, rely=0.5, anchor="center")

    entry_frame = ttk.Frame(main)
    entry_frame.pack(fill=tk.X, pady=12)
    path_entry = ttk.Entry(entry_frame, textvariable=path_var)
    path_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
    ttk.Button(entry_frame, text="Browse", width=12, command=lambda: browse_file(path_var)).pack(side=tk.LEFT, padx=(8, 0))

    action_frame = ttk.Frame(main)
    action_frame.pack(fill=tk.X, pady=6)
    scan_button = ttk.Button(action_frame, text="Run scan")
    scan_button.pack(side=tk.LEFT)
    progress = ttk.Progressbar(action_frame, mode="determinate", maximum=100)
    progress.pack(fill=tk.X, expand=True, padx=(12, 0))
    ttk.Label(action_frame, textvariable=status_var).pack(side=tk.LEFT, padx=(12, 0))

    cards = ttk.Frame(main)
    cards.pack(fill=tk.X, pady=16)
    risk_card = tk.Frame(cards, bg="#0f1720", bd=0, padx=18, pady=18)
    risk_card.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 12))
    ttk.Label(risk_card, text="Risk level", style="Card.TLabel").pack(anchor="w")
    tk.Label(risk_card, textvariable=risk_text, font=("Segoe UI", 26, "bold"), bg="#0f1720", fg="#f0f4f8").pack(anchor="w")
    ttk.Label(risk_card, textvariable=score_text, style="Card.TLabel").pack(anchor="w")

    summary_card = tk.Frame(cards, bg="#11202e", bd=0, padx=18, pady=18)
    summary_card.pack(side=tk.LEFT, fill=tk.X, expand=True)
    for var in (type_text, module_text, av_text):
        ttk.Label(summary_card, textvariable=var, style="Card.TLabel").pack(anchor="w")

    lists_frame = ttk.Frame(main)
    lists_frame.pack(fill=tk.BOTH, expand=True)
    auto_list = tk.Listbox(lists_frame, height=8)
    auto_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 8))
    susp_list = tk.Listbox(lists_frame, height=8)
    susp_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    log_text = tk.Text(main, height=10, state=tk.DISABLED)
    log_text.pack(fill=tk.BOTH, expand=True, pady=(12, 0))

    progress_queue: queue.Queue[tuple[int, str]] = queue.Queue()
    result_queue: queue.Queue[AnalysisResult] = queue.Queue()

    def browse_file(var: tk.StringVar) -> None:
        file_path = filedialog.askopenfilename(
            title="Select macro-enabled Office file",
            filetypes=(("Office macros", "*.docm *.dotm *.xlsm *.xlsb *.xltm *.xlam *.xla *.pptm *.ppsm *.ppam *.potm"), ("All files", "*.*")),
        )
        if file_path:
            var.set(file_path)

    def on_drop(event):
        if event.data:
            path = event.data.strip().strip('{}')
            path_var.set(path)

    if TkinterDnD and DND_FILES:
        drop_frame.drop_target_register(DND_FILES)
        drop_frame.dnd_bind("<<Drop>>", on_drop)

    def set_controls(enabled: bool) -> None:
        state = tk.NORMAL if enabled else tk.DISABLED
        path_entry.configure(state=state)
        scan_button.configure(state=state)

    def worker(file_path: str) -> None:
        try:
            result = analyze_file(Path(file_path), progress_cb=lambda pct, msg: progress_queue.put((pct, msg)))
            result_queue.put(result)
        except Exception as exc:  # pragma: no cover
            result = AnalysisResult(path=file_path)
            result.errors.append(str(exc))
            result.log.append(timestamped(f"Scan failed: {exc}"))
            result_queue.put(result)

    def start_scan() -> None:
        file_path = path_var.get().strip()
        if not file_path:
            messagebox.showwarning("Macro Checker", "Please select a file to scan.")
            return
        if not Path(file_path).exists():
            messagebox.showwarning("Macro Checker", "Selected file does not exist.")
            return
        set_controls(False)
        progress.configure(value=5)
        status_var.set("Starting...")
        auto_list.delete(0, tk.END)
        susp_list.delete(0, tk.END)
        replace_text(log_text, "")
        risk_text.set("-")
        score_text.set("Score: 0")
        type_text.set("Type: -")
        module_text.set("Macro modules: -")
        av_text.set("AV: pending")
        threading.Thread(target=worker, args=(file_path,), daemon=True).start()

    def poll_queues() -> None:
        try:
            while True:
                pct, msg = progress_queue.get_nowait()
                progress.configure(value=pct)
                status_var.set(msg)
        except queue.Empty:
            pass

        try:
            result = result_queue.get_nowait()
        except queue.Empty:
            root.after(150, poll_queues)
            return

        set_controls(True)
        status_var.set("Completed")
        progress.configure(value=100)
        update_ui_with_result(result)
        root.after(150, poll_queues)

    def update_ui_with_result(result: AnalysisResult) -> None:
        risk_text.set(result.risk_level)
        score_text.set(f"Score: {result.risk_score}")
        type_text.set(f"Type: {result.doc_type}")
        module_text.set(f"Macro modules: {result.macro_modules}")
        av_text.set(f"AV: {'detections' if result.av_findings else 'clean/skipped'}")

        auto_list.delete(0, tk.END)
        for item in result.auto_triggers or ["(none)"]:
            auto_list.insert(tk.END, item)
        susp_list.delete(0, tk.END)
        for item in result.suspicious_hits or ["(none)"]:
            susp_list.insert(tk.END, item)
        replace_text(log_text, "\n".join(result.log + result.errors))

    def replace_text(widget: tk.Text, text: str) -> None:
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, text)
        widget.configure(state=tk.DISABLED)

    scan_button.configure(command=start_scan)
    root.after(200, poll_queues)
    root.mainloop()


# ----------------------------- CLI entrypoint ------------------------------- #

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Macro triage tool (macOS friendly)")
    parser.add_argument("--path", type=Path, help="Path to macro-enabled Office file")
    parser.add_argument("--gui", action="store_true", help="Force GUI mode even if --path is supplied")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of human-readable text in console mode")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.gui or not args.path:
        launch_gui(str(args.path) if args.path else None)
        return

    try:
        result = analyze_file(args.path, progress_cb=lambda pct, msg: print(f"[{pct:3d}%] {msg}"))
        print_console(result, json_output=args.json)
    except Exception as exc:  # pragma: no cover
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
