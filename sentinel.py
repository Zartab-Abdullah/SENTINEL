
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timedelta
import re
import ipaddress


# ================= CONFIGURATION =================

APP_NAME = "SENTINEL"
DEFAULT_LOG = Path(__file__).parent / "sample_logs.txt"

BG = "#101827"
PANEL = "#1B293A"
PANEL_LIGHT = "#23344A"
TEXT = "#E5EDF7"
MUTED = "#91A3B8"
GREEN = "#48D6B0"
RED = "#FF7185"
BLUE = "#65A9FF"
BORDER = "#304258"

pattern = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?"
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


# ================= DETECTION ENGINE =================

def analyze_logs(log_file, threshold, window_minutes):

    failed_attempts = defaultdict(list)
    attempted_users = defaultdict(set)

    with open(log_file, "r", encoding="utf-8") as file:

        for line in file:

            match = pattern.search(line)

            if not match:
                continue

            ip = match.group("ip")
            username = match.group("user")

            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue

            timestamp = datetime.strptime(
                match.group("timestamp"),
                "%b %d %H:%M:%S"
            ).replace(year=2000)

            failed_attempts[ip].append(timestamp)
            attempted_users[ip].add(username)

    results = []

    window = timedelta(minutes=window_minutes)

    for ip, timestamps in failed_attempts.items():

        timestamps.sort()

        # Sliding-window detection
        left = 0
        peak_count = 0
        peak_start = None
        peak_end = None

        for right in range(len(timestamps)):

            while timestamps[right] - timestamps[left] > window:
                left += 1

            current_count = right - left + 1

            if current_count > peak_count:
                peak_count = current_count
                peak_start = timestamps[left]
                peak_end = timestamps[right]

        suspicious = peak_count >= threshold

        results.append({
            "ip": ip,
            "total": len(timestamps),
            "peak": peak_count,
            "first": timestamps[0],
            "last": timestamps[-1],
            "users": sorted(attempted_users[ip]),
            "peak_start": peak_start,
            "peak_end": peak_end,
            "status": "SUSPICIOUS" if suspicious else "NORMAL"
        })

    return sorted(
        results,
        key=lambda item: item["peak"],
        reverse=True
    )


# ================= MAIN APPLICATION =================

class SentinelApp:

    def __init__(self, root):

        self.root = root
        self.root.title("SENTINEL | Security Monitoring")
        self.root.geometry("1100x760")
        self.root.minsize(850, 650)
        self.root.configure(bg=BG)

        self.log_file = DEFAULT_LOG
        self.results = []
        self.report = ""

        self.threshold = tk.StringVar(value="5")
        self.window = tk.StringVar(value="5")
        self.file_label = tk.StringVar(value=str(self.log_file))

        self.setup_styles()
        self.build_interface()

    # ================= STYLING =================

    def setup_styles(self):

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background=PANEL,
            foreground=TEXT,
            fieldbackground=PANEL,
            rowheight=38,
            borderwidth=0,
            font=("Segoe UI", 10)
        )

        style.configure(
            "Treeview.Heading",
            background=PANEL_LIGHT,
            foreground=MUTED,
            font=("Segoe UI", 9, "bold"),
            borderwidth=0,
            padding=10
        )

        style.map(
            "Treeview",
            background=[("selected", "#315477")],
            foreground=[("selected", "white")]
        )

    # ================= UI HELPERS =================

    def create_card(self, parent, title, value, color):

        card = tk.Frame(
            parent,
            bg=PANEL,
            highlightbackground=BORDER,
            highlightthickness=1
        )

        tk.Label(
            card,
            text=title.upper(),
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9, "bold")
        ).pack(anchor="w", padx=18, pady=(15, 5))

        value_label = tk.Label(
            card,
            text=value,
            bg=PANEL,
            fg=color,
            font=("Segoe UI", 25, "bold")
        )

        value_label.pack(anchor="w", padx=18, pady=(0, 15))

        return card, value_label

    def create_button(self, parent, text, command, color):

        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=color,
            fg="white",
            activebackground=color,
            activeforeground="white",
            relief="flat",
            bd=0,
            padx=16,
            pady=10,
            cursor="hand2",
            font=("Segoe UI", 9, "bold")
        )

    # ================= INTERFACE =================

    def build_interface(self):

        # Header
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=28, pady=(22, 18))

        logo = tk.Label(
            header,
            text="◈",
            bg="#173C43",
            fg=GREEN,
            font=("Segoe UI", 23, "bold"),
            width=3,
            height=1
        )
        logo.pack(side="left", padx=(0, 12))

        title_frame = tk.Frame(header, bg=BG)
        title_frame.pack(side="left")

        tk.Label(
            title_frame,
            text="SENTINEL",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 19, "bold")
        ).pack(anchor="w")

        tk.Label(
            title_frame,
            text="SECURITY MONITORING SYSTEM",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 8, "bold")
        ).pack(anchor="w")

        self.system_status = tk.Label(
            header,
            text="● SYSTEM READY",
            bg="#173D35",
            fg=GREEN,
            padx=13,
            pady=8,
            font=("Segoe UI", 9, "bold")
        )
        self.system_status.pack(side="right")

        self.separator(self.root)

        # Section heading
        tk.Label(
            self.root,
            text="Security Overview",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 13, "bold")
        ).pack(anchor="w", padx=28, pady=(18, 12))

        # Statistics
        stats = tk.Frame(self.root, bg=BG)
        stats.pack(fill="x", padx=28)

        self.ip_card, self.ip_value = self.create_card(
            stats, "Unique IP Addresses", "0", BLUE
        )

        self.attempt_card, self.attempt_value = self.create_card(
            stats, "Failed Logins", "0", TEXT
        )

        self.threat_card, self.threat_value = self.create_card(
            stats, "Potential Threats", "0", RED
        )

        for card in (
            self.ip_card,
            self.attempt_card,
            self.threat_card
        ):
            card.pack(side="left", fill="both", expand=True, padx=(0, 12))

        # Configuration panel
        self.section_title("Detection Configuration")

        config = tk.Frame(
            self.root,
            bg=PANEL,
            highlightbackground=BORDER,
            highlightthickness=1
        )
        config.pack(fill="x", padx=28, pady=(0, 15))

        file_frame = tk.Frame(config, bg=PANEL)
        file_frame.pack(fill="x", padx=15, pady=12)

        tk.Label(
            file_frame,
            text="LOG FILE",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 8, "bold")
        ).pack(anchor="w")

        file_row = tk.Frame(file_frame, bg=PANEL)
        file_row.pack(fill="x", pady=(5, 0))

        tk.Label(
            file_row,
            textvariable=self.file_label,
            bg=PANEL,
            fg=TEXT,
            anchor="w",
            font=("Segoe UI", 9)
        ).pack(side="left", fill="x", expand=True)

        self.create_button(
            file_row, "Browse", self.browse_file, "#345579"
        ).pack(side="right")

        settings = tk.Frame(config, bg=PANEL)
        settings.pack(fill="x", padx=15, pady=(0, 13))

        self.add_setting(settings, "ATTEMPT THRESHOLD", self.threshold)
        self.add_setting(settings, "TIME WINDOW (MIN)", self.window)

        self.create_button(
            settings,
            "▶  ANALYZE LOGS",
            self.run_analysis,
            "#147D68"
        ).pack(side="right", padx=(10, 0))

        # Results
        self.section_title("Detection Results")

        table_frame = tk.Frame(self.root, bg=PANEL)
        table_frame.pack(fill="both", expand=True, padx=28)

        columns = ("ip", "total", "peak", "status")

        self.table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            selectmode="browse"
        )

        self.table.heading("ip", text="SOURCE IP")
        self.table.heading("total", text="TOTAL FAILURES")
        self.table.heading("peak", text="PEAK IN WINDOW")
        self.table.heading("status", text="DETECTION STATUS")

        self.table.column("ip", width=220)
        self.table.column("total", width=160, anchor="center")
        self.table.column("peak", width=170, anchor="center")
        self.table.column("status", width=240, anchor="center")

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.table.yview
        )

        self.table.configure(yscrollcommand=scrollbar.set)

        self.table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.table.tag_configure("danger", foreground=RED)
        self.table.tag_configure("normal", foreground=GREEN)

        self.table.bind("<<TreeviewSelect>>", self.show_details)

        # Investigation details
        self.section_title("Investigation Details")

        self.details = tk.Text(
            self.root,
            height=6,
            bg=PANEL,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            font=("Consolas", 9),
            padx=14,
            pady=12,
            wrap="word"
        )
        self.details.pack(fill="x", padx=28, pady=(0, 12))
        self.details.configure(state="disabled")

        # Footer
        footer = tk.Frame(self.root, bg=BG)
        footer.pack(fill="x", padx=28, pady=(0, 18))

        self.status_label = tk.Label(
            footer,
            text="Ready. Select a log file and analyze.",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 9)
        )
        self.status_label.pack(side="left")

        self.create_button(
            footer,
            "↓  EXPORT REPORT",
            self.export_report,
            "#345579"
        ).pack(side="right")

    # ================= UI COMPONENTS =================

    def separator(self, parent):

        tk.Frame(
            parent,
            bg=BORDER,
            height=1
        ).pack(fill="x", padx=28)

    def section_title(self, title):

        tk.Label(
            self.root,
            text=title,
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", padx=28, pady=(15, 8))

    def add_setting(self, parent, label, variable):

        frame = tk.Frame(parent, bg=PANEL)
        frame.pack(side="left", padx=(0, 22))

        tk.Label(
            frame,
            text=label,
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 8, "bold")
        ).pack(anchor="w")

        tk.Entry(
            frame,
            textvariable=variable,
            width=8,
            bg=PANEL_LIGHT,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            font=("Segoe UI", 10),
            highlightthickness=1,
            highlightbackground=BORDER
        ).pack(anchor="w", pady=(5, 0), ipady=6)

    # ================= FILE HANDLING =================

    def browse_file(self):

        filename = filedialog.askopenfilename(
            title="Select Authentication Log",
            filetypes=[
                ("Text files", "*.txt *.log"),
                ("All files", "*.*")
            ]
        )

        if filename:
            self.log_file = Path(filename)
            self.file_label.set(str(self.log_file))
            self.status_label.config(text="Log file selected.")

    # ================= ANALYSIS =================

    def run_analysis(self):

        try:
            threshold = int(self.threshold.get())
            window_minutes = int(self.window.get())

            if threshold < 1 or window_minutes < 1:
                raise ValueError

            if not self.log_file.exists():
                messagebox.showerror(
                    "File Error",
                    "Selected log file does not exist."
                )
                return

            self.system_status.config(
                text="● ANALYZING",
                bg="#263D59",
                fg=BLUE
            )

            self.root.update_idletasks()

            self.results = analyze_logs(
                self.log_file,
                threshold,
                window_minutes
            )

            self.update_dashboard(threshold, window_minutes)

            self.system_status.config(
                text="● ANALYSIS COMPLETE",
                bg="#173D35",
                fg=GREEN
            )

            self.status_label.config(
                text=f"Analysis completed: {len(self.results)} unique IPs."
            )

        except ValueError:
            messagebox.showerror(
                "Invalid Configuration",
                "Threshold and time window must be positive integers."
            )

        except OSError as error:
            messagebox.showerror("File Error", str(error))

    def update_dashboard(self, threshold, window_minutes):

        self.table.delete(*self.table.get_children())

        total_attempts = sum(
            result["total"] for result in self.results
        )

        threats = sum(
            result["status"] == "SUSPICIOUS"
            for result in self.results
        )

        self.ip_value.config(text=str(len(self.results)))
        self.attempt_value.config(text=str(total_attempts))
        self.threat_value.config(text=str(threats))

        report = [
            "========== SENTINEL SECURITY REPORT ==========",
            f"Log file: {self.log_file}",
            f"Detection threshold: {threshold}",
            f"Time window: {window_minutes} minutes",
            ""
        ]

        for result in self.results:

            suspicious = result["status"] == "SUSPICIOUS"

            self.table.insert(
                "",
                "end",
                iid=result["ip"],
                values=(
                    result["ip"],
                    result["total"],
                    result["peak"],
                    "POTENTIAL BRUTE FORCE" if suspicious else "NORMAL"
                ),
                tags=("danger" if suspicious else "normal",)
            )

            report.extend([
                f"Source IP: {result['ip']}",
                f"Total failed attempts: {result['total']}",
                f"Peak attempts in window: {result['peak']}",
                f"First attempt: {result['first']}",
                f"Last attempt: {result['last']}",
                f"Targeted usernames: {', '.join(result['users'])}",
                f"Status: {result['status']}",
                ""
            ])

        report.append("==============================================")

        self.report = "\n".join(report)

        # Automatically save report beside selected log
        report_path = self.log_file.parent / "security_report.txt"

        report_path.write_text(
            self.report,
            encoding="utf-8"
        )

        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert(
            "1.0",
            "Select an IP address in the table to investigate its activity."
        )
        self.details.configure(state="disabled")

    # ================= INVESTIGATION =================

    def show_details(self, event=None):

        selection = self.table.selection()

        if not selection:
            return

        selected_ip = selection[0]

        result = next(
            (item for item in self.results
             if item["ip"] == selected_ip),
            None
        )

        if not result:
            return

        details = (
            f"Source IP       : {result['ip']}\n"
            f"Failed attempts : {result['total']}\n"
            f"Peak in window  : {result['peak']}\n"
            f"First attempt   : {result['first']}\n"
            f"Last attempt    : {result['last']}\n"
            f"Targeted users  : {', '.join(result['users'])}\n"
            f"Status          : {result['status']}"
        )

        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", details)
        self.details.configure(state="disabled")

    # ================= REPORT EXPORT =================

    def export_report(self):

        if not self.report:
            messagebox.showwarning(
                "No Report",
                "Analyze a log file before exporting."
            )
            return

        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile="security_report.txt",
            filetypes=[("Text files", "*.txt")]
        )

        if filename:

            Path(filename).write_text(
                self.report,
                encoding="utf-8"
            )

            messagebox.showinfo(
                "Export Complete",
                "Security report exported successfully."
            )


# ================= START APPLICATION =================

if __name__ == "__main__":

    root = tk.Tk()
    app = SentinelApp(root)
    root.mainloop()
