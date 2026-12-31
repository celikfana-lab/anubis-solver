#!/usr/bin/env python3
"""Anubis Suicide — impact-planning GUI for the Anubis DoS findings.

Enter a URL you OWN or have WRITTEN PERMISSION to test, tick the findings you
want, and see the estimated per-request and aggregate CPU / RAM / response /
log load and the overall impact rating before anything is sent.

The catalog and the measured numbers come from ../docs/ (see exploits.py for
the per-finding references).  Standard-library Tkinter only.

Run:  python3 anubis_suicide.py
"""

from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

import exploits as ex

APP_TITLE = "Anubis Suicide — authorized DoS impact planner"

SEV_ORDER = {"High": 0, "Med-High": 1, "Medium": 2, "Low-Medium": 3, "Low": 4}


def fmt_num(v: float, unit: str = "") -> str:
    if v >= 1000:
        return f"{v/1000:.2f}k{unit}"
    return f"{v:.2f}{unit}" if v % 1 else f"{int(v)}{unit}"


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1320x860")
        self.minsize(1080, 680)

        self.selected: set[str] = set()
        self.by_iid: dict[str, dict] = {}
        self.q: "queue.Queue[tuple]" = queue.Queue()
        self.worker: threading.Thread | None = None
        self.running = False
        self.auth_var = tk.BooleanVar(value=False)
        self.verify_tls = tk.BooleanVar(value=True)
        self.size_var = tk.StringVar(value="900")
        self.count_var = tk.StringVar(value="1")
        self.conc_var = tk.StringVar(value="1")
        self.timeout_var = tk.StringVar(value="15")
        self.url_var = tk.StringVar(value="http://127.0.0.1:8080")
        self.metrics_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="Ready.")
        self.rating_var = tk.StringVar(value="—")

        self._build_style()
        self._build_ui()
        self._populate()
        self._recompute()
        self.after(100, self._drain_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ UI

    def _build_style(self) -> None:
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure("Treeview", rowheight=24, font=("TkDefaultFont", 10))
        st.configure("Treeview.Heading", font=("TkDefaultFont", 10, "bold"))
        st.configure("Title.TLabel", font=("TkDefaultFont", 16, "bold"))
        st.configure("Warn.TLabel", foreground="#8a1c1c")
        st.configure("Big.TLabel", font=("TkDefaultFont", 14, "bold"))

    def _build_ui(self) -> None:
        pad = {"padx": 8, "pady": 4}
        top = ttk.Frame(self)
        top.pack(fill="x", **pad)

        ttk.Label(top, text="Anubis Suicide", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(top, text="  Impact planner for the documented Anubis DoS findings",
                  foreground="#555").grid(row=0, column=1, sticky="w")

        # --- target row
        tgt = ttk.LabelFrame(self, text="Target (only hosts you own or have written permission to test)")
        tgt.pack(fill="x", **pad)
        ttk.Label(tgt, text="URL:").grid(row=0, column=0, sticky="e", padx=(8, 4), pady=6)
        url_e = ttk.Entry(tgt, textvariable=self.url_var, width=58)
        url_e.grid(row=0, column=1, sticky="we", pady=6)
        ttk.Label(tgt, text="Metrics URL (optional, e.g. http://host:9090):").grid(
            row=0, column=2, sticky="e", padx=(12, 4))
        ttk.Entry(tgt, textvariable=self.metrics_var, width=28).grid(row=0, column=3, sticky="w")
        ttk.Checkbutton(tgt, text="Verify TLS certificate", variable=self.verify_tls).grid(
            row=0, column=4, sticky="w", padx=8)

        opts = ttk.Frame(tgt)
        opts.grid(row=1, column=0, columnspan=5, sticky="w", padx=6, pady=(0, 6))
        for label, var, width in (
            ("Payload size (KB):", self.size_var, 6),
            ("Repeats:", self.count_var, 5),
            ("Concurrency:", self.conc_var, 5),
            ("Timeout (s):", self.timeout_var, 5),
        ):
            ttk.Label(opts, text=label).pack(side="left", padx=(4, 2))
            ttk.Spinbox(opts, textvariable=var, width=width, from_=1, to=1_000_000).pack(
                side="left", padx=(0, 10))
        ttk.Label(opts, text="(size 900 KB fits Go's default ~1 MiB header budget)",
                  foreground="#777").pack(side="left")

        auth = ttk.Frame(tgt)
        auth.grid(row=2, column=0, columnspan=5, sticky="w", padx=6, pady=(0, 6))
        ttk.Checkbutton(
            auth, variable=self.auth_var, command=self._update_run_button,
            text="I confirm I own this target or have explicit written authorization to test it. "
                 "I will keep the load bounded and stop if asked.").pack(side="left")
        ttk.Label(tgt, text="⚠ DoS payloads can take the target offline. Use only on authorized systems.",
                  style="Warn.TLabel").grid(row=3, column=0, columnspan=5, sticky="w", padx=8, pady=(0, 6))

        # --- main panes
        body = ttk.PanedWindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, **pad)

        left = ttk.Frame(body)
        mid = ttk.Frame(body)
        right = ttk.Frame(body)
        body.add(left, weight=5)
        body.add(mid, weight=3)
        body.add(right, weight=3)

        # left: filter + table
        bar = ttk.Frame(left)
        bar.pack(fill="x", pady=(0, 4))
        ttk.Label(bar, text="Filter:").pack(side="left")
        self.filter_var = tk.StringVar()
        fe = ttk.Entry(bar, textvariable=self.filter_var, width=26)
        fe.pack(side="left", padx=4)
        fe.bind("<KeyRelease>", lambda _e: self._apply_filter())
        ttk.Button(bar, text="Select all", command=self._select_all).pack(side="left", padx=2)
        ttk.Button(bar, text="Clear", command=self._clear).pack(side="left", padx=2)
        ttk.Label(bar, text="  click ☐ / double-click a row to toggle",
                  foreground="#777").pack(side="left", padx=4)

        cols = ("sel", "name", "sev", "cpu", "ram", "resp", "log", "persist", "req", "mode")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse")
        heads = {
            "sel": ("✔", 28), "name": ("Finding / exploit", 320), "sev": ("Severity", 84),
            "cpu": ("CPU ms", 68), "ram": ("Alloc MB", 72), "resp": ("Resp MB", 70),
            "log": ("Log MB", 66), "persist": ("Persist MB", 78), "req": ("Reqs", 46),
            "mode": ("Mode", 58),
        }
        for c, (text, width) in heads.items():
            self.tree.heading(c, text=text)
            anchor = "w" if c == "name" else "center"
            self.tree.column(c, width=width, anchor=anchor, stretch=(c == "name"))
        vs = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")
        self.tree.tag_configure("odd", background="#f6f7f9")
        self.tree.tag_configure("high", foreground="#8a1c1c")
        self.tree.bind("<Button-1>", self._on_tree_click)
        self.tree.bind("<Double-1>", self._on_tree_double)
        self.tree.bind("<space>", self._on_tree_space)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        # mid: details
        det = ttk.LabelFrame(mid, text="Finding details")
        det.pack(fill="both", expand=True)
        self.detail = tk.Text(det, wrap="word", font=("TkDefaultFont", 10), padx=8, pady=8,
                              state="disabled", cursor="arrow")
        dvs = ttk.Scrollbar(det, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=dvs.set)
        self.detail.pack(side="left", fill="both", expand=True)
        dvs.pack(side="left", fill="y")
        self.detail.tag_configure("h", font=("TkDefaultFont", 12, "bold"))
        self.detail.tag_configure("mono", font=("TkFixedFont", 9))
        self.detail.tag_configure("muted", foreground="#666")

        # right: estimate + log
        est = ttk.LabelFrame(right, text="Estimated impact")
        est.pack(fill="x")
        self.est_text = tk.Text(est, wrap="word", height=17, font=("TkFixedFont", 9),
                                padx=8, pady=8, state="disabled", cursor="arrow")
        self.est_text.pack(fill="x")
        self.est_text.tag_configure("big", font=("TkDefaultFont", 16, "bold"))
        self.est_text.tag_configure("warn", foreground="#8a1c1c", font=("TkDefaultFont", 10, "bold"))
        self.est_text.tag_configure("muted", foreground="#666")

        ctrl = ttk.Frame(est)
        ctrl.pack(fill="x", pady=4)
        ttk.Button(ctrl, text="Estimate", command=self._recompute).pack(side="left", padx=4)
        ttk.Button(ctrl, text="Dry run (build requests)", command=self._dry_run).pack(side="left", padx=4)
        self.run_btn = ttk.Button(ctrl, text="Run authorized test", command=self._run, state="disabled")
        self.run_btn.pack(side="right", padx=4)

        logf = ttk.LabelFrame(right, text="Run log")
        logf.pack(fill="both", expand=True, pady=(6, 0))
        self.log = tk.Text(logf, wrap="word", font=("TkFixedFont", 9), height=10,
                           padx=6, pady=6, state="disabled")
        lvs = ttk.Scrollbar(logf, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=lvs.set)
        self.log.pack(side="left", fill="both", expand=True)
        lvs.pack(side="left", fill="y")

        status = ttk.Frame(self)
        status.pack(fill="x", padx=8, pady=(0, 6))
        ttk.Label(status, textvariable=self.status_var).pack(side="left")
        ttk.Label(status, textvariable=self.rating_var, style="Big.TLabel").pack(side="right")

    # -------------------------------------------------------------- populate

    def _populate(self) -> None:
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.by_iid.clear()
        entries = sorted(ex.CATALOG, key=lambda e: (SEV_ORDER.get(e["severity"], 9), e["name"]))
        for idx, e in enumerate(entries):
            iid = e["id"]
            self.by_iid[iid] = e
            self.tree.insert("", "end", iid=iid, values=self._row_values(e),
                             tags=("odd",) if idx % 2 else ())
        self._apply_filter()

    def _row_values(self, e: dict) -> tuple:
        sel = "☑" if e["id"] in self.selected else "☐"
        mode = "AUTO" if e["auto"] else "manual"
        return (
            sel, e["name"], e["severity"], f"{e['cpu_ms']:.0f}", f"{e['ram_mb']:.1f}",
            f"{e['resp_mb']:.2f}", f"{e['log_mb']:.2f}", f"{e['persistent_mb']:.2f}",
            str(e.get("requests", 1)), mode,
        )

    def _apply_filter(self) -> None:
        q = self.filter_var.get().strip().lower()
        for iid, e in self.by_iid.items():
            hay = " ".join([e["id"], e["name"], e["category"], e["severity"], e["ref"],
                            e["pre"], e["what"]]).lower()
            try:
                self.tree.item(iid, values=self._row_values(e))
            except tk.TclError:
                pass
            if not q or q in hay:
                self.tree.reattach(iid, "", "end")
            else:
                self.tree.detach(iid)

    # ----------------------------------------------------------- interaction

    def _on_tree_click(self, event) -> None:
        if self.tree.identify_region(event.x, event.y) != "cell":
            return
        col = self.tree.identify_column(event.x)
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        if col == "#1":
            self._toggle(iid)
            return "break"
        return None

    def _on_tree_double(self, event) -> None:
        iid = self.tree.identify_row(event.y)
        if iid:
            self._toggle(iid)
            return "break"
        return None

    def _on_tree_space(self, _event) -> None:
        iid = self.tree.focus()
        if iid:
            self._toggle(iid)

    def _toggle(self, iid: str) -> None:
        if iid not in self.by_iid:
            return
        if iid in self.selected:
            self.selected.remove(iid)
        else:
            self.selected.add(iid)
        e = self.by_iid[iid]
        self.tree.item(iid, values=self._row_values(e))
        self._show_details(e)
        self._recompute()

    def _on_tree_select(self, _event) -> None:
        iid = self.tree.focus()
        if iid in self.by_iid:
            self._show_details(self.by_iid[iid])

    def _select_all(self) -> None:
        for iid in self.by_iid:
            if self.tree.exists(iid) and self.tree.parent(iid) == "":
                self.selected.add(iid)
        self._populate()
        self._recompute()

    def _clear(self) -> None:
        self.selected.clear()
        self._populate()
        self._recompute()

    def _show_details(self, e: dict) -> None:
        t = self.detail
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.insert("end", e["name"] + "\n", "h")
        t.insert("end", f"{e['severity']}  ·  {e['category']}  ·  {'AUTO' if e['auto'] else 'manual'}\n", "muted")
        t.insert("end", f"Source: ../docs/{e['ref']}\n\n")
        t.insert("end", "What it does\n", "h")
        t.insert("end", e["what"] + "\n\n")
        t.insert("end", "Measured impact (per finding)\n", "h")
        t.insert("end", f"  CPU:        {e['cpu_ms']:.0f} ms\n")
        t.insert("end", f"  Allocations:{e['ram_mb']:.1f} MB (transient per request)\n")
        t.insert("end", f"  Response:   {e['resp_mb']:.2f} MB\n")
        t.insert("end", f"  Log write:  {e['log_mb']:.2f} MB\n")
        t.insert("end", f"  Persistent: {e['persistent_mb']:.2f} MB\n")
        t.insert("end", f"  Requests:   {e.get('requests', 1)}\n")
        t.insert("end", f"  Amplification: {e['amp']}\n\n")
        t.insert("end", "Preconditions\n", "h")
        t.insert("end", e["pre"] + "\n\n")
        t.insert("end", "Request / usage\n", "h")
        if e["auto"] and e["kind"] == "single":
            try:
                tgt = ex.Target.parse(self._current_url())
                opts = self._opts()
                reqs = ex.build_preview(e, tgt, opts)
                for r in reqs[:2]:
                    line = f"{r.method.decode()} {r.path[:80].decode('latin-1', 'replace')}"
                    if len(r.path) > 80:
                        line += f"... (+{len(r.path)-80} bytes)"
                    t.insert("end", line + "\n", "mono")
                    for k, v in r.headers:
                        ks = k.decode("latin-1")
                        vs = v.decode("latin-1", "replace")
                        if len(vs) > 60:
                            vs = vs[:40] + f"... ({len(v)} bytes)"
                        t.insert("end", f"  {ks}: {vs}\n", "mono")
                if len(reqs) > 2:
                    t.insert("end", f"  ... {len(reqs)-2} more identical-style requests\n", "muted")
            except Exception as exc:  # noqa: BLE001
                t.insert("end", f"(enter a valid URL to preview the request: {exc})\n", "muted")
        elif e["auto"]:
            t.insert("end", e.get("flow_note",
                     "Flow: first requests a normal challenge page (to obtain a live id / "
                     "verification cookie), then sends the amplified request(s). "
                     "See exploits.py for the exact flow.") + "\n", "mono")
        else:
            t.insert("end", "Manual: this finding needs a backend / opt-in flag / solved challenge "
                            "that this tool does not automate. The description and metrics above "
                            "give the payload shape; script the setup with ../../anubis_solver.py.\n",
                     "muted")
        t.configure(state="disabled")

    # ------------------------------------------------------------- estimates

    def _current_url(self) -> str:
        return self.url_var.get().strip()

    def _opts(self) -> dict:
        def _int(name: str, default: int) -> int:
            try:
                return int(float(getattr(self, name).get()))
            except (ValueError, KeyError, TypeError):
                return default
        return {
            "size_kb": self.size_var.get(),
            "count": _int("count_var", 1),
            "concurrency": _int("conc_var", 1),
            "timeout": self.timeout_var.get(),
            "verify_tls": self.verify_tls.get(),
            "nonce_mode": "high",
        }

    def _recompute(self) -> None:
        selected = [self.by_iid[i] for i in self.selected if i in self.by_iid]
        opts = self._opts()
        est = ex.estimate(selected, opts)
        t = self.est_text
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.insert("end", "Impact rating: ")
        t.insert("end", est["rating"] + "\n", "big")
        t.insert("end", f"Selected findings: {est['selected']}   ·   HTTP requests per run: {est['total_requests']}\n")
        t.insert("end", f"Repeats: {est['count']}   ·   Concurrency: {est['concurrency']}\n\n")
        t.insert("end", "Aggregate server work per run\n", "warn")
        t.insert("end", f"  CPU time:        {est['cpu_s']:.2f} s ({est['cpu_ms']:.0f} ms)\n")
        t.insert("end", f"  Allocations:     {est['ram_mb']:.1f} MB cumulative (transient)\n")
        t.insert("end", f"  Peak transient:  ~{est['peak_ram_mb']:.1f} MB with concurrency {est['concurrency']}\n")
        t.insert("end", f"  Response bytes:  +{est['resp_mb']:.2f} MB\n")
        t.insert("end", f"  Log bytes:       +{est['log_mb']:.2f} MB\n")
        t.insert("end", f"  Retained memory: ~{est['persistent_mb']:.2f} MB\n")
        if est["oom"]:
            t.insert("end", "\nEstimated requests to exhaust a container/cgroup\n", "warn")
            for label, n in est["oom"].items():
                t.insert("end", f"  {label:>4}: ~{n} requests (at measured RSS/entry)\n")
        t.insert("end", "\nPer-finding values are the measured numbers from the docs;\n"
                        "real impact varies with policy, flags, proxy limits and hardware.\n"
                        "Counts assume the target is unpatched and matches preconditions.\n", "muted")
        t.configure(state="disabled")
        self.rating_var.set(f"Impact: {est['rating']}")
        self._update_run_button(selected=selected)

    def _update_run_button(self, selected: list[dict] | None = None) -> None:
        if selected is None:
            selected = [self.by_iid[i] for i in self.selected if i in self.by_iid]
        ok = bool(selected) and self.auth_var.get() and not self.running
        try:
            ex.Target.parse(self._current_url())
        except ValueError:
            ok = False
        self.run_btn.configure(state="normal" if ok else "disabled")

    # --------------------------------------------------------------- logging

    def _log(self, msg: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", msg + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    # ------------------------------------------------------------- dry / run

    def _dry_run(self) -> None:
        selected = [self.by_iid[i] for i in self.selected if i in self.by_iid]
        if not selected:
            messagebox.showinfo("Dry run", "Select at least one finding first.")
            return
        try:
            tgt = ex.Target.parse(self._current_url())
        except ValueError as exc:
            messagebox.showerror("Bad URL", str(exc))
            return
        opts = self._opts()
        self._clear_log()
        self._log(f"Dry run — target {tgt.url()}  (nothing is sent)")
        for e in selected:
            if not e["auto"]:
                self._log(f"\n[manual] {e['name']} — {e['pre']}")
                continue
            if e["kind"] == "flow":
                self._log(f"\n[flow]   {e['name']} — "
                          + e.get("flow_note", "requests a challenge page first, then "
                                 "sends the amplified request(s).")
                          + f" Count={opts['count']}")
                continue
            reqs = ex.build_preview(e, tgt, opts)
            self._log(f"\n[auto]   {e['name']} — {len(reqs)} request(s) per round")
            for r in reqs[:3]:
                p = r.path.decode("latin-1", "replace")
                pshow = p if len(p) <= 90 else p[:80] + f"... (+{len(p)-80} bytes)"
                self._log(f"  {r.method.decode()} {pshow}")
                for k, v in r.headers:
                    vs = v.decode("latin-1", "replace")
                    if len(vs) > 55:
                        vs = vs[:40] + f"... ({len(v)} bytes)"
                    self._log(f"    {k.decode('latin-1')}: {vs}")
            if len(reqs) > 3:
                self._log(f"  ... {len(reqs)-3} more")

    def _run(self) -> None:
        selected = [self.by_iid[i] for i in self.selected if i in self.by_iid]
        if not selected:
            return
        if not self.auth_var.get():
            messagebox.showwarning("Authorization required",
                                   "Tick the authorization box before sending any test traffic.")
            return
        try:
            tgt = ex.Target.parse(self._current_url())
        except ValueError as exc:
            messagebox.showerror("Bad URL", str(exc))
            return
        opts = self._opts()
        count = opts["count"]
        est = ex.estimate(selected, opts)
        if count > 5 or opts["concurrency"] > 2 or est["total_requests"] > 500:
            if not messagebox.askyesno(
                "High volume",
                f"You are about to send ~{est['total_requests']} HTTP request(s) per run "
                f"({count} round(s) across {len(selected)} finding(s), block size/concurrency "
                f"{opts['concurrency']}). This can take the target offline.\n\n"
                "Continue only if this target is yours or you have written authorization."):
                return
        metrics = None
        if self.metrics_var.get().strip():
            try:
                metrics = ex.Target.parse(self.metrics_var.get().strip())
            except ValueError as exc:
                messagebox.showerror("Bad metrics URL", str(exc))
                return
        self.running = True
        self.run_btn.configure(state="disabled")
        self.status_var.set("Running…")
        self._clear_log()
        self._log(f"Authorized run against {tgt.url()} — {len(selected)} finding(s), "
                  f"repeats={count}, concurrency={opts['concurrency']}, size={opts['size_kb']} KB")
        self.worker = threading.Thread(target=self._worker, args=(selected, tgt, metrics, opts),
                                       daemon=True)
        self.worker.start()

    def _send_factory(self, tgt: ex.Target, metrics: ex.Target | None, opts: dict):
        def send(req: ex.RawRequest, for_metrics: bool = False) -> ex.Response:
            target = metrics if (for_metrics and metrics is not None) else tgt
            return ex.send_raw(
                target, req, timeout=float(opts["timeout"] or 15),
                verify_tls=bool(opts.get("verify_tls", True)),
            )
        return send

    def _worker(self, selected: list[dict], tgt: ex.Target, metrics: ex.Target | None, opts: dict) -> None:
        send = self._send_factory(tgt, metrics, opts)
        metrics_ids = {"df12_metrics_accept_encoding", "df4_metrics_accept"}
        results: dict[str, list[ex.Response]] = {}
        lock = threading.Lock()
        sem = threading.Semaphore(max(1, int(opts["concurrency"])))

        def work(e: dict) -> None:
            with sem:
                self.q.put(("status", f"Running: {e['name']}"))
                try:
                    if e["id"] in metrics_ids and metrics is not None:
                        # metrics findings belong on the separate metrics listener
                        reqs = e["build"](tgt, opts)
                        out = []
                        count = max(1, int(opts["count"]))
                        for _ in range(count):
                            for r in reqs:
                                out.append(send(r, for_metrics=True))
                    else:
                        out = ex.run_exploit(e, tgt, opts, send)
                except Exception as exc:  # noqa: BLE001
                    out = [ex.Response(0, "", [], b"", 0, 0.0, f"{type(exc).__name__}: {exc}")]
                with lock:
                    results[e["id"]] = out
                ok = sum(1 for r in out if not r.error)
                err = len(out) - ok
                tot_bytes = sum(r.total_bytes for r in out)
                max_ms = max((r.elapsed_ms for r in out), default=0.0)
                worst = max((r.status for r in out), default=0)
                self.q.put(("exploit_done", e, len(out), ok, err, tot_bytes, max_ms, worst))

        threads = []
        for e in selected:
            t = threading.Thread(target=work, args=(e,), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
        self.q.put(("all_done", results))

    def _drain_queue(self) -> None:
        try:
            while True:
                item = self.q.get_nowait()
                kind = item[0]
                if kind == "status":
                    self.status_var.set(item[1])
                elif kind == "exploit_done":
                    _, e, n, ok, err, tot, max_ms, worst = item
                    self._log(f"[done] {e['name']}: {n} req, {ok} ok, {err} err, "
                              f"max {max_ms:.0f} ms, status {worst}, {tot/1048576:.2f} MB received")
                elif kind == "all_done":
                    results = item[1]
                    if results:
                        total = sum(len(v) for v in results.values())
                        ok = sum(1 for v in results.values() for r in v if not r.error)
                        bytes_ = sum(r.total_bytes for v in results.values() for r in v)
                        self._log(f"\nRun complete: {total} requests, {ok} successful responses, "
                                  f"{bytes_/1048576:.2f} MB received.")
                    self.running = False
                    self.status_var.set("Done.")
                    self._update_run_button()
        except queue.Empty:
            pass
        self.after(100, self._drain_queue)

    def _on_close(self) -> None:
        if self.running:
            if not messagebox.askyesno("Quit", "A run is in progress. Close anyway?"):
                return
        self.destroy()


def main() -> None:
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
