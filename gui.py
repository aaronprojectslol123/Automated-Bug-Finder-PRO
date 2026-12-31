import threading
import tkinter as tk
import webbrowser
from collections import Counter
from tkinter import ttk, messagebox

import history
from cve_checker import search_nvd
from reporting import REPORT_DIR, save_html, save_json, save_pdf
from scanner import scan_target

BG, SIDE, CARD, FG, MUTED, GREEN = "#0b1426", "#08101f", "#15213a", "#e6edf7", "#8fa0bd", "#35d07f"
COLORS = {"Critical": "#ff4d6d", "High": "#ff8a4c", "Medium": "#f5c451", "Low": "#4cc3ff", "Info": "#8fa0bd"}


class App:
    def __init__(self, root):
        self.root = root
        root.title("Automated Bug Finder 2.0")
        root.geometry("1100x700")
        root.minsize(900, 600)
        root.configure(bg=BG)
        self.report = history.get_scan()
        self.busy = False
        self.url = tk.StringVar(value="http://127.0.0.1:8000")
        self.max_pages = tk.IntVar(value=10)
        self.timeout = tk.IntVar(value=8)
        self.delay = tk.DoubleVar(value=0.2)
        self.status = tk.StringVar(value="Ready")
        self._style()

        side = tk.Frame(root, bg=SIDE, width=190)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="BUG FINDER", bg=SIDE, fg=GREEN, font=("Segoe UI", 16, "bold")).pack(pady=(22, 0))
        tk.Label(side, text="Version 2.0", bg=SIDE, fg=MUTED).pack(pady=(0, 20))
        self.nav = {}
        for name, page in (("Overview", self.page_overview), ("New Scan", self.page_scan),
                           ("Findings", self.page_findings), ("CVE Intelligence", self.page_cve),
                           ("History", self.page_history), ("Reports", self.page_reports)):
            button = tk.Button(side, text=name, anchor="w", relief="flat", bd=0, padx=20, pady=10, highlightthickness=0,
                               bg=SIDE, fg=FG, activebackground=CARD, activeforeground=GREEN,
                               command=lambda n=name, p=page: self.show(n, p))
            button.pack(fill="x")
            self.nav[name] = button
        tk.Label(root, textvariable=self.status, bg=SIDE, fg=MUTED, anchor="w", padx=12).pack(side="bottom", fill="x")
        self.body = tk.Frame(root, bg=BG, padx=24, pady=18)
        self.body.pack(fill="both", expand=True)
        self.show("Overview", self.page_overview)

    def _style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG, fieldbackground=CARD, bordercolor=CARD,
                    insertcolor=FG, font=("Segoe UI", 10))
        s.configure("Treeview", background=CARD, fieldbackground=CARD, rowheight=27)
        s.configure("Treeview.Heading", background=SIDE, foreground=GREEN, relief="flat")
        s.map("Treeview", background=[("selected", "#24476b")])
        s.configure("TButton", background=GREEN, foreground=SIDE, padding=(14, 7), font=("Segoe UI", 10, "bold"))
        s.map("TButton", background=[("disabled", MUTED), ("active", "#5ee29b")])
        s.configure("Horizontal.TProgressbar", background=GREEN, troughcolor=CARD)

    def label(self, parent, text, size=10, color=FG, bold=False, **pack):
        widget = tk.Label(parent, text=text, bg=parent["bg"], fg=color, justify="left",
                          font=("Segoe UI", size, "bold" if bold else "normal"))
        widget.pack(**{"anchor": "w", **pack})
        return widget

    def show(self, name, page):
        self.current = name
        for key, button in self.nav.items():
            button.config(bg=CARD if key == name else SIDE, fg=GREEN if key == name else FG)
        for child in self.body.winfo_children():
            child.destroy()
        self.label(self.body, name, 20, bold=True, pady=(0, 12))
        page()

    def table(self, columns, rows, height=10):
        tree = ttk.Treeview(self.body, columns=[c for c, _ in columns], show="headings", height=height)
        for name, width in columns:
            tree.heading(name, text=name)
            tree.column(name, width=width, anchor="w")
        for index, row in enumerate(rows):
            tree.insert("", "end", iid=str(index), values=row)
        tree.pack(fill="both", expand=True)
        return tree

    def page_overview(self):
        scans = history.list_scans()
        findings = self.report["findings"] if self.report else []
        marks = history.get_statuses(self.report["target"]) if self.report else {}
        statuses = [marks.get((f["title"], f["detail"]), "Open") for f in findings]
        counts = Counter(f["severity"] for f, s in zip(findings, statuses) if s == "Open")
        self.label(self.body, f"Latest: {self.report['target']}  |  {self.report['generated_at'][:19]} UTC"
                   if self.report else "No scans yet. Open New Scan to begin.", color=MUTED)
        cards = [("Total scans", len(scans), GREEN), ("Findings", len(findings), FG)]
        cards += [(level, counts[level], COLORS[level]) for level in ("Critical", "High", "Medium", "Low")]
        cards.append(("Resolved", statuses.count("Resolved"), GREEN))
        row = tk.Frame(self.body, bg=BG)
        row.pack(fill="x", pady=14)
        for i, (title, value, color) in enumerate(cards):
            card = tk.Frame(row, bg=CARD, padx=12, pady=10)
            card.grid(row=0, column=i, sticky="ew", padx=(0, 8))
            row.columnconfigure(i, weight=1, uniform="card")
            self.label(card, str(value), 22, color, True)
            self.label(card, title, 9, MUTED)
        self.label(self.body, "Open findings by severity", 12, bold=True, pady=(8, 6))
        chart = tk.Canvas(self.body, bg=CARD, height=230, highlightthickness=0)
        chart.pack(fill="x")

        def draw(event):
            chart.delete("all")
            top = max(counts.values(), default=1)
            for i, (level, color) in enumerate(COLORS.items()):
                y = 22 + i * 42
                length = (event.width - 180) * counts[level] / top
                chart.create_text(20, y + 10, text=level, fill=FG, anchor="w")
                chart.create_rectangle(110, y, 110 + length, y + 20, fill=color, width=0)
                chart.create_text(120 + length, y + 10, text=str(counts[level]), fill=MUTED, anchor="w")
        chart.bind("<Configure>", draw)

    def page_scan(self):
        self.label(self.body, "Target URL", color=MUTED)
        ttk.Entry(self.body, textvariable=self.url).pack(fill="x", pady=(2, 14), ipady=5)
        options = tk.Frame(self.body, bg=BG)
        options.pack(anchor="w")
        for i, (text, var, low, high, step) in enumerate((
                ("Max pages", self.max_pages, 1, 100, 1), ("Timeout (s)", self.timeout, 1, 60, 1),
                ("Delay between requests (s)", self.delay, 0.1, 5, 0.1))):
            tk.Label(options, text=text, bg=BG, fg=MUTED).grid(row=0, column=i, sticky="w", padx=(0, 24))
            ttk.Spinbox(options, textvariable=var, from_=low, to=high, increment=step, width=10).grid(
                row=1, column=i, sticky="w")
        self.label(self.body, "Passive mode: same-origin pages only, no attack payloads.\n"
                   "Only scan systems you own or have permission to assess.", color="#f5c451", pady=14)
        self.scan_button = ttk.Button(self.body, text="Start scan", command=self.start_scan,
                                      state="disabled" if self.busy else "normal")
        self.scan_button.pack(anchor="w")
        self.progress = ttk.Progressbar(self.body, maximum=100)
        self.progress.pack(fill="x", pady=14)

    def run(self, work, done, failed):
        def worker():
            try:
                result = work()
            except Exception as exc:
                message = str(exc)
                self.root.after(0, lambda: failed(message))
            else:
                self.root.after(0, lambda: done(result))
        threading.Thread(target=worker, daemon=True).start()

    def start_scan(self):
        try:
            target = self.url.get().strip()
            options = (self.max_pages.get(), self.timeout.get(), self.delay.get())
        except tk.TclError:
            messagebox.showerror("Invalid setting", "Scan settings must be numbers.")
            return
        if not messagebox.askyesno("Authorization", "Do you own this target or have permission to assess it?"):
            return
        self.busy = True
        self.scan_button.config(state="disabled")
        self.status.set("Scanning...")

        def progress(done, total, url):
            self.root.after(0, lambda: self.on_progress(done, total, url))

        def finished(report):
            self.busy, self.report = False, report
            self.status.set(f"Scan #{report['scan_id']} complete: {len(report['findings'])} findings")
            self.show("Findings", self.page_findings)

        def failed(message):
            self.busy = False
            self.status.set("Scan failed")
            if self.current == "New Scan":
                self.scan_button.config(state="normal")
            messagebox.showerror("Scan failed", message)

        self.run(lambda: scan_target(target, *options, on_progress=progress), finished, failed)

    def on_progress(self, done, total, url):
        self.status.set(f"Scanning {done}/{total}: {url}")
        if self.current == "New Scan":
            self.progress["value"] = 100 * done / total

    def page_findings(self):
        if not self.report:
            self.label(self.body, "Run a scan to see findings.", color=MUTED)
            return
        items = self.report["findings"]
        marks = history.get_statuses(self.report["target"])
        tree = self.table((("Severity", 90), ("Finding", 380), ("Confidence", 90), ("Status", 100)),
                          [(f["severity"], f["title"], f.get("confidence", ""),
                            marks.get((f["title"], f["detail"]), "Open")) for f in items], 9)
        for index, f in enumerate(items):
            tree.item(str(index), tags=(f["severity"],))
        for level, color in COLORS.items():
            tree.tag_configure(level, foreground=color)
        bar = tk.Frame(self.body, bg=BG)
        bar.pack(fill="x", pady=8)
        detail = tk.Text(self.body, height=11, wrap="word", bg=CARD, fg=FG, relief="flat", padx=12, pady=8)
        detail.pack(fill="both", expand=True)

        def selected(_=None):
            if not tree.selection():
                return
            f = items[int(tree.selection()[0])]
            text = "\n".join(f"{label}: {f.get(key, '')}" for label, key in (
                ("Name", "title"), ("Category", "category"), ("Method", "method"), ("Description", "detail"),
                ("Evidence", "evidence"), ("Impact", "impact"), ("Remediation", "recommendation"),
                ("Detected", "timestamp")))
            detail.config(state="normal")
            detail.delete("1.0", "end")
            detail.insert("end", text + "\nAffected URLs:\n" + "\n".join(f.get("affected_urls", [f["url"]])))
            detail.config(state="disabled")

        def mark(status):
            for iid in tree.selection():
                history.set_status(self.report["target"], items[int(iid)], status)
                tree.set(iid, "Status", status)

        for status in ("Resolved", "False positive", "Open"):
            ttk.Button(bar, text=f"Mark {status.lower()}", command=lambda s=status: mark(s)).pack(side="left", padx=(0, 8))
        tree.bind("<<TreeviewSelect>>", selected)
        if items:
            tree.selection_set("0")

    def page_cve(self):
        self.label(self.body, "Keyword matches are potential only. They do not confirm a vulnerability.", color="#f5c451")
        row = tk.Frame(self.body, bg=BG)
        row.pack(fill="x", pady=10)
        product, version = tk.StringVar(), tk.StringVar()
        for text, var in (("Product", product), ("Version", version)):
            tk.Label(row, text=text, bg=BG, fg=MUTED).pack(side="left", padx=(0, 6))
            ttk.Entry(row, textvariable=var, width=22).pack(side="left", padx=(0, 14))
        results, tree_box = [], []

        def done(found):
            self.status.set(f"NVD: {len(found)} potential matches (double-click to open)")
            if self.current != "CVE Intelligence" or not tree_box[0].winfo_exists():
                return
            results[:] = found
            tree = tree_box[0]
            tree.delete(*tree.get_children())
            for i, item in enumerate(found):
                tree.insert("", "end", iid=str(i), values=(item["id"], item["score"] or "-",
                                                           item["severity"], item["description"]))

        def failed(message):
            self.status.set("NVD lookup failed")
            messagebox.showerror("NVD lookup failed", message)

        def search():
            p, v = product.get(), version.get()
            self.status.set("Searching NVD...")
            self.run(lambda: search_nvd(p, v), done, failed)

        ttk.Button(row, text="Search NVD", command=search).pack(side="left")
        tree = self.table((("CVE", 140), ("CVSS", 60), ("Severity", 90), ("Description", 500)), [], 14)
        tree.bind("<Double-1>", lambda e: tree.selection() and webbrowser.open(results[int(tree.selection()[0])]["url"]))
        tree_box.append(tree)

    def page_history(self):
        scans = history.list_scans()
        tree = self.table((("ID", 50), ("Date (UTC)", 160), ("Target", 400), ("Findings", 80)),
                          [(i, c[:19], t, n) for i, c, t, n in scans], 16)

        def chosen():
            return sorted(scans[int(i)][0] for i in tree.selection())

        def open_scan():
            if len(chosen()) == 1:
                self.report = history.get_scan(chosen()[0])
                self.show("Findings", self.page_findings)

        def compare():
            ids = chosen()
            if len(ids) != 2 or len({scans[int(i)][2] for i in tree.selection()}) != 1:
                messagebox.showinfo("Compare", "Ctrl+click two scans of the same target.")
                return
            result = history.compare(*ids)
            messagebox.showinfo(f"Scan #{ids[0]} to #{ids[1]}", "\n\n".join(
                f"{group.title()} ({len(found)})\n" + "\n".join(t for t, _ in found)
                for group, found in result.items()))

        bar = tk.Frame(self.body, bg=BG)
        bar.pack(fill="x", pady=10)
        ttk.Button(bar, text="Open scan", command=open_scan).pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="Compare two", command=compare).pack(side="left")

    def page_reports(self):
        if not self.report:
            self.label(self.body, "Run a scan first.", color=MUTED)
            return
        self.label(self.body, f"Scan #{self.report['scan_id']}  |  {self.report['target']}", color=MUTED, pady=(0, 12))
        for text, save in (("Export HTML", save_html), ("Export PDF", save_pdf), ("Export JSON", save_json)):
            ttk.Button(self.body, text=text, command=lambda s=save: self.export(s)).pack(anchor="w", pady=4)
        self.label(self.body, f"Saved in: {REPORT_DIR}", color=MUTED, pady=12)

    def export(self, save):
        try:
            self.status.set(f"Saved: {save(self.report)}")
        except Exception as exc:
            messagebox.showerror("Export error", str(exc))


def launch_gui():
    root = tk.Tk()
    App(root)
    root.mainloop()
