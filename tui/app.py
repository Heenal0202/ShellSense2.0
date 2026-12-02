"""ShellSense 2.0 Textual TUI Dashboard (`btop`-inspired split-pane security monitor)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)

from core.history_workflows import HistoryWorkflowAnalyzer
from core.html_exporter import HTMLExporter
from core.pipeline import ShellSensePipeline
from core.storage import LocalStorage
from demo.simulate_events import build_demo_events


def _risk_style(score: int) -> str:
    if score >= 75:
        return "bold red"
    if score >= 50:
        return "bold dark_orange"
    if score >= 25:
        return "bold yellow"
    return "bold green"


def _bar(score: int, width: int = 18) -> str:
    filled = max(0, min(width, int(round((score / 100.0) * width))))
    return "█" * filled + "░" * (width - filled)


class ShellSenseApp(App[None]):
    """Dark-themed btop-style Textual TUI for ShellSense 2.0."""

    TITLE = "ShellSense 2.0"
    SUB_TITLE = "Local Terminal Security & Behavior Monitor"

    CSS = """
    Screen {
        background: #0b1120;
        color: #e2e8f0;
    }
    Header {
        background: #111827;
        color: #38bdf8;
    }
    Footer {
        background: #111827;
        color: #94a3b8;
    }
    #status-strip {
        height: 3;
        background: #0f172a;
        border: solid #1e293b;
        padding: 0 2;
        content-align: left middle;
    }
    TabbedContent {
        height: 1fr;
    }
    TabPane {
        padding: 1;
    }
    .split-row {
        height: 1fr;
    }
    .left-pane {
        width: 58%;
        border: solid #1e293b;
        background: #0f172a;
        padding: 0 1;
        margin-right: 1;
    }
    .right-pane {
        width: 42%;
        border: solid #1e293b;
        background: #0f172a;
        padding: 1;
    }
    .full-pane {
        height: 1fr;
        border: solid #1e293b;
        background: #0f172a;
        padding: 1;
    }
    .pane-title {
        color: #38bdf8;
        text-style: bold;
        padding-bottom: 1;
    }
    DataTable {
        height: 1fr;
        background: #0b1120;
    }
    .setting-row {
        height: 3;
        align: left middle;
        margin-bottom: 0;
    }
    .setting-label {
        width: 34;
        color: #cbd5e1;
    }
    Input {
        width: 24;
    }
    Button {
        margin-right: 2;
    }
    #export-status {
        margin-top: 1;
        color: #4ade80;
    }
    """

    BINDINGS = [
        Binding("1", "switch_tab('tab-monitor')", "1:Monitor"),
        Binding("2", "switch_tab('tab-security')", "2:Security"),
        Binding("3", "switch_tab('tab-behavior')", "3:Behavior"),
        Binding("4", "switch_tab('tab-sysnet')", "4:Sys/Net"),
        Binding("5", "switch_tab('tab-workflows')", "5:Workflows"),
        Binding("6", "switch_tab('tab-reports')", "6:Reports"),
        Binding("7", "switch_tab('tab-settings')", "7:Settings"),
        Binding("e", "export_html", "Export HTML"),
        Binding("d", "toggle_demo", "Demo Sim"),
        Binding("r", "refresh_data", "Refresh"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        storage: Optional[LocalStorage] = None,
        start_in_demo: bool = False,
        poll_interval: float = 1.5,
    ) -> None:
        super().__init__()
        self.storage = storage or LocalStorage()
        self.config = self.storage.load_config()
        self.events: List[Dict[str, Any]] = []
        self.demo_running: bool = start_in_demo or bool(self.config.get("demo_mode", False))
        self.poll_interval = poll_interval
        self._demo_queue: List[Dict[str, Any]] = []
        self._demo_pipeline: Optional[ShellSensePipeline] = None
        self._last_event_count: int = -1
        self.history_analyzer = HistoryWorkflowAnalyzer()
        self.exporter = HTMLExporter(storage=self.storage)
        self.last_report_path: Optional[Path] = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static("", id="status-strip")
        with TabbedContent(initial="tab-monitor", id="main-tabs"):
            with TabPane("1 Monitor", id="tab-monitor"):
                with Horizontal(classes="split-row"):
                    with Vertical(classes="left-pane"):
                        yield Static("LIVE TERMINAL EVENT FEED (↑/↓ select)", classes="pane-title")
                        yield DataTable(id="monitor-table", cursor_type="row")
                    with VerticalScroll(classes="right-pane"):
                        yield Static("EXPLAINABILITY & RISK BREAKDOWN", classes="pane-title")
                        yield Static("Select an event to inspect risk factors.", id="monitor-detail")

            with TabPane("2 Security & Leaks", id="tab-security"):
                with Horizontal(classes="split-row"):
                    with Vertical(classes="left-pane"):
                        yield Static("ALERTS, PAYLOADS & REDACTED SECRET LEAKS", classes="pane-title")
                        yield DataTable(id="security-table", cursor_type="row")
                    with VerticalScroll(classes="right-pane"):
                        yield Static("ALERT FORENSICS", classes="pane-title")
                        yield Static("Select a flagged event to inspect leak/payload details.", id="security-detail")

            with TabPane("3 Behavior & Keystrokes", id="tab-behavior"):
                with VerticalScroll(classes="full-pane"):
                    yield Static("USER BEHAVIOR BASELINE VS CURRENT SESSION & KEYSTROKE DYNAMICS", classes="pane-title")
                    yield Static("", id="behavior-panel")

            with TabPane("4 Sys / Net / Env", id="tab-sysnet"):
                with Horizontal(classes="split-row"):
                    with Vertical(classes="left-pane"):
                        yield Static("OUTBOUND SOCKET CORRELATIONS", classes="pane-title")
                        yield DataTable(id="network-table", cursor_type="row")
                    with VerticalScroll(classes="right-pane"):
                        yield Static("SYSTEM IMPACTS & ENVIRONMENT DIFFS", classes="pane-title")
                        yield Static("", id="sysenv-detail")

            with TabPane("5 History & Workflows", id="tab-workflows"):
                with VerticalScroll(classes="full-pane"):
                    yield Static("TOP COMMANDS, FAILURES & SHELL ALIAS RECOMMENDATIONS", classes="pane-title")
                    yield Static("", id="workflows-panel")

            with TabPane("6 Reports & Export", id="tab-reports"):
                with VerticalScroll(classes="full-pane"):
                    yield Static("DAILY SECURITY SUMMARY & STANDALONE HTML EXPORT", classes="pane-title")
                    with Horizontal(classes="setting-row"):
                        yield Button("Export HTML Report [e]", id="btn-export", variant="success")
                        yield Button("Refresh Summary [r]", id="btn-refresh-rep", variant="primary")
                    yield Static("", id="export-status")
                    yield Static("", id="reports-summary")

            with TabPane("7 Settings", id="tab-settings"):
                with VerticalScroll(classes="full-pane"):
                    yield Static("SHELLSENSE 2.0 LOCAL SETTINGS (~/.shellsense/config.json)", classes="pane-title")
                    with Horizontal(classes="setting-row"):
                        yield Label("Demo Simulation Mode [d]:", classes="setting-label")
                        yield Switch(value=self.demo_running, id="sw-demo")
                    with Horizontal(classes="setting-row"):
                        yield Label("Alert Risk Threshold (0-100):", classes="setting-label")
                        yield Input(value=str(self.config.get("alert_threshold", 45)), id="in-alert-thresh")
                    with Horizontal(classes="setting-row"):
                        yield Label("Entropy Threshold (bits/char):", classes="setting-label")
                        yield Input(value=str(self.config.get("entropy_threshold", 4.2)), id="in-entropy-thresh")
                    with Horizontal(classes="setting-row"):
                        yield Label("Sudo Spike Threshold (count):", classes="setting-label")
                        yield Input(value=str(self.config.get("sudo_spike_threshold", 3)), id="in-sudo-thresh")
                    with Horizontal(classes="setting-row"):
                        yield Button("Save Thresholds", id="btn-save-cfg", variant="primary")
                        yield Button("Reset Behavior Baseline", id="btn-reset-base", variant="warning")
                        yield Button("Clear Event Logs", id="btn-clear-logs", variant="error")
                    yield Static("", id="settings-status")

        yield Footer()

    def on_mount(self) -> None:
        self.dark = True
        self._init_tables()
        if self.demo_running and not self.storage.load_events(limit=1):
            self._prepare_demo_queue()
        self._load_and_render(force=True)
        self.set_interval(self.poll_interval, self._on_tick)

    def _init_tables(self) -> None:
        mon = self.query_one("#monitor-table", DataTable)
        mon.add_columns("Time", "Risk", "Sev", "Command", "Alert")

        sec = self.query_one("#security-table", DataTable)
        sec.add_columns("Time", "Risk", "Alert Type", "Command (Redacted)")

        net = self.query_one("#network-table", DataTable)
        net.add_columns("PID", "Domain", "IP", "Port", "Proto", "Command")

    def _prepare_demo_queue(self) -> None:
        self._demo_pipeline = ShellSensePipeline(
            storage=self.storage, live_probe=False, resolve_dns=False
        )
        self._demo_queue = build_demo_events()

    def _step_demo(self, batch: int = 2) -> bool:
        if not self.demo_running:
            return False
        if not self._demo_queue:
            return False
        if self._demo_pipeline is None:
            self._demo_pipeline = ShellSensePipeline(
                storage=self.storage, live_probe=False, resolve_dns=False
            )
        for _ in range(min(batch, len(self._demo_queue))):
            ev = self._demo_queue.pop(0)
            self._demo_pipeline.process_event(ev, persist=True, update_profile=True)
        return True

    def _on_tick(self) -> None:
        stepped = self._step_demo(batch=2)
        self._load_and_render(force=stepped)

    def action_switch_tab(self, tab_id: str) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        self.set_focus(None)
        tabs.active = tab_id
        focus_targets = {
            "tab-monitor": "#monitor-table",
            "tab-security": "#security-table",
            "tab-sysnet": "#network-table",
        }
        target_id = focus_targets.get(tab_id)
        if target_id:
            try:
                self.query_one(target_id, DataTable).focus()
            except Exception:
                pass

    def action_refresh_data(self) -> None:
        self._load_and_render(force=True)
        self.notify("Dashboard refreshed from local logs.")

    def action_toggle_demo(self) -> None:
        self.demo_running = not self.demo_running
        self.config["demo_mode"] = self.demo_running
        self.storage.save_config(self.config)
        sw = self.query_one("#sw-demo", Switch)
        if sw.value != self.demo_running:
            sw.value = self.demo_running
        if self.demo_running:
            self._prepare_demo_queue()
            self._step_demo(batch=4)
            self._load_and_render(force=True)
            self.notify("Demo Simulation ENABLED (safe replay active)")
        else:
            self._load_and_render(force=True)
            self.notify("Demo Simulation PAUSED")

    def action_export_html(self) -> None:
        events = self.storage.load_events()
        path = self.exporter.export_report(events=events)
        self.last_report_path = path
        msg = f"Standalone HTML report saved to: {path}"
        self.query_one("#export-status", Static).update(msg)
        self.notify(msg, title="HTML Report Exported")

    def _load_and_render(self, force: bool = False) -> None:
        limit = int(self.config.get("max_events_loaded", 2000))
        loaded = self.storage.load_events(limit=limit)
        if not force and len(loaded) == self._last_event_count:
            return
        self.events = loaded
        self._last_event_count = len(loaded)

        self._render_status_strip()
        self._render_monitor()
        self._render_security()
        self._render_behavior()
        self._render_sysnet()
        self._render_workflows()
        self._render_reports_summary()

    def _render_status_strip(self) -> None:
        total = len(self.events)
        alerts = sum(1 for e in self.events if e.get("is_alert"))
        leaks = sum(1 for e in self.events if e.get("redaction", {}).get("has_leak"))
        max_r = max((int(e.get("scores", {}).get("overall_risk", 0)) for e in self.events), default=0)
        demo_tag = "[bold cyan]DEMO:ON[/]" if self.demo_running else "[dim]DEMO:OFF[/]"
        text = (
            f"[bold cyan]ShellSense 2.0[/] │ Events: [bold]{total}[/] │ "
            f"Alerts: [bold orange1]{alerts}[/] │ Secret Leaks: [bold red]{leaks}[/] │ "
            f"Peak Risk: [{_risk_style(max_r)}]{max_r}/100[/] │ {demo_tag} │ "
            f"Store: [dim]{self.storage.root}[/]"
        )
        self.query_one("#status-strip", Static).update(text)

    def _render_monitor(self) -> None:
        table = self.query_one("#monitor-table", DataTable)
        table.clear()
        newest_first = list(reversed(self.events[-200:]))
        for idx, ev in enumerate(newest_first):
            ts_short = str(ev.get("timestamp", ""))[11:19] or str(ev.get("timestamp", ""))
            score = int(ev.get("scores", {}).get("overall_risk", 0))
            sev = str(ev.get("severity", "LOW"))
            cmd = str(ev.get("command", ""))
            if len(cmd) > 48:
                cmd = cmd[:45] + "..."
            alert_lbl = str(ev.get("alert_title") or "-")
            table.add_row(
                ts_short,
                Text(f"{score:>3}", style=_risk_style(score)),
                Text(sev, style=_risk_style(score)),
                cmd,
                alert_lbl,
                key=str(idx),
            )
        if newest_first:
            self._show_monitor_detail(newest_first[0])
        else:
            self.query_one("#monitor-detail", Static).update(
                "No events logged yet. Press [bold cyan]d[/] to run the Safe Demo Simulation "
                "or source [bold]hooks/shellsense_hook.sh[/] in Bash."
            )

    def _show_monitor_detail(self, ev: Dict[str, Any]) -> None:
        scores = ev.get("scores", {})
        cmd_r = int(scores.get("command_risk", 0))
        usr_a = int(scores.get("user_anomaly", 0))
        key_a = int(scores.get("keystroke_anomaly", 0))
        sys_n = int(scores.get("system_network_impact", 0))
        overall = int(scores.get("overall_risk", 0))
        sev = str(ev.get("severity", "LOW"))

        lines = [
            f"[bold]Timestamp:[/] {ev.get('timestamp', '')}   [bold]PID:[/] {ev.get('pid', '-')}   [bold]Exit:[/] {ev.get('exit_code', 0)}",
            f"[bold]CWD:[/] {ev.get('cwd', '')}",
            f"[bold]Command (Redacted):[/] [cyan]{ev.get('command', '')}[/]",
            "",
            f"[bold]Risk Score Breakdown (0-100):[/]",
            f"  Command Risk         [{_risk_style(cmd_r)}]{_bar(cmd_r)} {cmd_r:>3}[/]",
            f"  User Anomaly         [{_risk_style(usr_a)}]{_bar(usr_a)} {usr_a:>3}[/]",
            f"  Keystroke Anomaly    [{_risk_style(key_a)}]{_bar(key_a)} {key_a:>3}[/]",
            f"  System/Net Impact    [{_risk_style(sys_n)}]{_bar(sys_n)} {sys_n:>3}[/]",
            f"  [bold]Overall Risk ({sev})[/]  [{_risk_style(overall)}]{_bar(overall)} {overall:>3}[/]",
            "",
            "[bold]Explainable Factors:[/]",
        ]
        factors = ev.get("factors", [])
        if factors:
            for fac in factors:
                lines.append(f"  • {fac}")
        else:
            lines.append("  • [green]Normal baseline activity (no risk triggers)[/]")

        self.query_one("#monitor-detail", Static).update("\n".join(lines))

    def _render_security(self) -> None:
        table = self.query_one("#security-table", DataTable)
        table.clear()
        flagged = [
            e
            for e in reversed(self.events)
            if e.get("is_alert")
            or e.get("redaction", {}).get("has_leak")
            or int(e.get("scores", {}).get("overall_risk", 0)) >= 25
        ]
        for idx, ev in enumerate(flagged[:150]):
            ts_short = str(ev.get("timestamp", ""))[11:19]
            score = int(ev.get("scores", {}).get("overall_risk", 0))
            title = ev.get("alert_title") or ev.get("severity", "ALERT")
            cmd = str(ev.get("command", ""))
            if len(cmd) > 52:
                cmd = cmd[:49] + "..."
            table.add_row(ts_short, Text(f"{score:>3}", style=_risk_style(score)), str(title), cmd, key=str(idx))

        if flagged:
            self._show_security_detail(flagged[0])
        else:
            self.query_one("#security-detail", Static).update("No security alerts or secret leaks detected yet.")

    def _show_security_detail(self, ev: Dict[str, Any]) -> None:
        red = ev.get("redaction", {})
        lines = [
            f"[bold]Alert:[/] [{_risk_style(int(ev.get('scores', {}).get('overall_risk', 0)))}]{ev.get('alert_title') or ev.get('severity')}[/]",
            f"[bold]Redacted Command:[/] [cyan]{ev.get('command', '')}[/]",
            "",
        ]
        if red.get("has_leak"):
            lines.append(f"[bold red]SECRET LEAK WARNING[/] (Max Entropy: {red.get('max_entropy', 0.0):.2f} bits/char)")
            for f in red.get("findings", []):
                lines.append(f"  • [{f.get('leak_type')}] {f.get('description')} (redacted={f.get('redacted')})")
            lines.append("")

        lines.append("[bold]Risk & Payload Factors:[/]")
        for fac in ev.get("factors", []):
            lines.append(f"  • {fac}")
        self.query_one("#security-detail", Static).update("\n".join(lines))

    def _render_behavior(self) -> None:
        profile = self.storage.load_profile()
        total_prof = int(profile.get("total_commands", 0))
        total_sudo = int(profile.get("total_sudo", 0))
        base_sudo_rate = (total_sudo / total_prof * 100.0) if total_prof else 0.0
        ks_base = profile.get("keystroke_baseline", {})

        session_cmds = len(self.events)
        session_sudo = sum(1 for e in self.events if e.get("risk_details", {}).get("uses_sudo"))
        session_sudo_rate = (session_sudo / session_cmds * 100.0) if session_cmds else 0.0

        # Latest keystroke stats
        ks_events = [e.get("keystroke_dynamics", {}) for e in self.events if e.get("keystroke_dynamics", {}).get("has_data")]
        latest_ks = ks_events[-1] if ks_events else {}

        tbl = Table(title="Baseline vs Current Session", expand=True)
        tbl.add_column("Metric", style="cyan")
        tbl.add_column("Stored Baseline (~/.shellsense/profile.json)", style="green")
        tbl.add_column("Current Session / Latest", style="yellow")
        tbl.add_row("Total Commands Observed", str(total_prof), str(session_cmds))
        tbl.add_row("Sudo Usage Count (Rate)", f"{total_sudo} ({base_sudo_rate:.1f}%)", f"{session_sudo} ({session_sudo_rate:.1f}%)")
        tbl.add_row(
            "Typing Speed (keys/sec)",
            f"{float(ks_base.get('avg_keys_per_sec', 0.0)):.2f}",
            f"{float(latest_ks.get('keys_per_sec', 0.0)):.2f}" if latest_ks else "-",
        )
        tbl.add_row(
            "Avg Inter-Key Interval (ms)",
            f"{float(ks_base.get('avg_iki_ms', 0.0)):.1f} ms",
            f"{float(latest_ks.get('avg_iki_ms', 0.0)):.1f} ms" if latest_ks else "-",
        )
        tbl.add_row(
            "Backspace / Correction Rate",
            f"{float(ks_base.get('avg_correction_rate', 0.0)):.1f}%",
            f"{float(latest_ks.get('correction_rate_pct', 0.0)):.1f}%" if latest_ks else "-",
        )

        cmd_counts = profile.get("command_counts", {})
        top_cmds = sorted(cmd_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
        top_str = ", ".join(f"{k} ({v})" for k, v in top_cmds) or "None yet"

        anomalous = [e for e in self.events if int(e.get("scores", {}).get("user_anomaly", 0)) > 0][-5:]
        anom_lines = [
            f"• [{e.get('scores', {}).get('user_anomaly')}] {e.get('command')} — {'; '.join(e.get('behavior_analysis', {}).get('factors', []))}"
            for e in anomalous
        ] or ["• No behavioral anomalies recorded yet."]

        panel = Panel.fit(
            f"[bold]Top Baseline Commands:[/] {top_str}\n\n"
            f"[bold]Recent Behavioral / Keystroke Anomalies:[/]\n" + "\n".join(anom_lines),
            border_style="blue",
        )
        from rich.console import Group

        self.query_one("#behavior-panel", Static).update(Group(tbl, panel))

    def _render_sysnet(self) -> None:
        net_table = self.query_one("#network-table", DataTable)
        net_table.clear()

        sys_env_lines: List[str] = ["[bold cyan]Environment Variable Diffs:[/]"]
        diff_count = 0
        sys_count = 0
        for ev in reversed(self.events):
            net = ev.get("network_analysis", {})
            for c in net.get("connections", []):
                net_table.add_row(
                    str(c.get("pid") or "-"),
                    str(c.get("domain") or "(raw IP)"),
                    str(c.get("ip") or "-"),
                    str(c.get("port") or "-"),
                    str(c.get("protocol") or "tcp"),
                    str(ev.get("command", ""))[:40],
                )
            for d in ev.get("env_analysis", {}).get("diffs", []):
                diff_count += 1
                sys_env_lines.append(
                    f"  • [bold yellow]{d.get('variable')}[/]: {d.get('reason')} -> [dim]{d.get('new_value')}[/]"
                )
            for imp in ev.get("system_impact", {}).get("factors", []):
                sys_count += 1
                sys_env_lines.append(f"  • [magenta]System Impact:[/] {imp} ({ev.get('command', '')[:45]})")

        if diff_count == 0 and sys_count == 0:
            sys_env_lines.append("  • No PATH/LD_PRELOAD diffs or service changes detected yet.")
        self.query_one("#sysenv-detail", Static).update("\n".join(sys_env_lines[:40]))

    def _render_workflows(self) -> None:
        hist_cmds = self.history_analyzer.load_bash_history()
        analysis = self.history_analyzer.analyze(events=self.events, history_commands=hist_cmds)

        lines: List[str] = [
            f"[bold]Analyzed Commands:[/] {analysis.total_commands}   "
            f"[bold]Failed Commands Logged:[/] {len(analysis.failed_commands)}",
            "",
            "[bold cyan]Top Commands:[/]",
        ]
        for cmd, cnt in analysis.top_base_commands[:8]:
            lines.append(f"  • {cmd:<16} {cnt}x")

        lines.append("")
        lines.append("[bold yellow]Recent Failed Commands:[/]")
        if analysis.failed_commands:
            for fc in analysis.failed_commands[-6:]:
                lines.append(f"  • [red]exit {fc['exit_code']}[/]  {fc['command']}")
        else:
            lines.append("  • None recorded.")

        lines.append("")
        lines.append("[bold green]Recommended Shell Aliases / Functions:[/]")
        if analysis.workflows:
            for wf in analysis.workflows:
                lines.append(f"  [bold]{wf.suggested_name}[/] ({wf.occurrences}x):")
                for sline in wf.snippet.splitlines():
                    lines.append(f"    [green]{sline}[/]")
        else:
            lines.append("  • Repeat a multi-command workflow (e.g., git status -> add -> commit -> push) to generate alias suggestions.")

        self.query_one("#workflows-panel", Static).update("\n".join(lines))

    def _render_reports_summary(self) -> None:
        total = len(self.events)
        sev_counts = Counter(str(e.get("severity", "LOW")).upper() for e in self.events)
        alerts = sum(1 for e in self.events if e.get("is_alert"))
        leaks = sum(1 for e in self.events if e.get("redaction", {}).get("has_leak"))
        net_cnt = sum(1 for e in self.events if e.get("network_analysis", {}).get("connections"))

        tbl = Table(title="Daily Session Summary", expand=True)
        tbl.add_column("Metric", style="cyan")
        tbl.add_column("Value", style="bold white")
        tbl.add_row("Total Events Logged", str(total))
        tbl.add_row("Total Alerts Triggered", str(alerts))
        tbl.add_row("Secret Leaks Redacted", str(leaks))
        tbl.add_row("Network Correlations", str(net_cnt))
        tbl.add_row(
            "Severity Breakdown",
            f"CRITICAL={sev_counts.get('CRITICAL', 0)}  HIGH={sev_counts.get('HIGH', 0)}  "
            f"MEDIUM={sev_counts.get('MEDIUM', 0)}  LOW={sev_counts.get('LOW', 0)}",
        )
        tbl.add_row("Reports Directory", str(self.storage.reports_dir))
        if self.last_report_path:
            tbl.add_row("Last Exported Report", str(self.last_report_path))
        self.query_one("#reports-summary", Static).update(tbl)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        table_id = event.data_table.id
        row_key = event.row_key.value if event.row_key else None
        if row_key is None or not row_key.isdigit():
            return
        idx = int(row_key)
        if table_id == "monitor-table":
            newest_first = list(reversed(self.events[-200:]))
            if 0 <= idx < len(newest_first):
                self._show_monitor_detail(newest_first[idx])
        elif table_id == "security-table":
            flagged = [
                e
                for e in reversed(self.events)
                if e.get("is_alert")
                or e.get("redaction", {}).get("has_leak")
                or int(e.get("scores", {}).get("overall_risk", 0)) >= 25
            ]
            if 0 <= idx < len(flagged):
                self._show_security_detail(flagged[idx])

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "sw-demo" and event.value != self.demo_running:
            self.action_toggle_demo()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-export":
            self.action_export_html()
        elif bid == "btn-refresh-rep":
            self._load_and_render(force=True)
        elif bid == "btn-save-cfg":
            try:
                alert_t = int(self.query_one("#in-alert-thresh", Input).value.strip())
                entropy_t = float(self.query_one("#in-entropy-thresh", Input).value.strip())
                sudo_t = int(self.query_one("#in-sudo-thresh", Input).value.strip())
                if not (0 <= alert_t <= 100):
                    raise ValueError("Alert threshold must be between 0 and 100.")
                if not (0.5 <= entropy_t <= 8.0):
                    raise ValueError("Entropy threshold must be between 0.5 and 8.0.")
                if not (1 <= sudo_t <= 100):
                    raise ValueError("Sudo spike threshold must be between 1 and 100.")
                self.config["alert_threshold"] = alert_t
                self.config["entropy_threshold"] = entropy_t
                self.config["sudo_spike_threshold"] = sudo_t
                self.storage.save_config(self.config)
                self.query_one("#settings-status", Static).update("[green]Settings saved to config.json.[/]")
                self.notify("Settings saved.")
            except ValueError as exc:
                self.query_one("#settings-status", Static).update(f"[red]Invalid threshold: {exc}[/]")
        elif bid == "btn-reset-base":
            self.storage.reset_profile()
            self._load_and_render(force=True)
            self.query_one("#settings-status", Static).update("[yellow]Behavior baseline reset.[/]")
            self.notify("Behavior baseline reset.")
        elif bid == "btn-clear-logs":
            self.storage.clear_events()
            self._demo_queue = []
            if self.demo_running:
                self.demo_running = False
                self.config["demo_mode"] = False
                self.storage.save_config(self.config)
                sw = self.query_one("#sw-demo", Switch)
                if sw.value:
                    sw.value = False
            self._load_and_render(force=True)
            self.query_one("#settings-status", Static).update("[yellow]Event logs cleared. Press 'd' to replay demo data.[/]")
            self.notify("Event logs cleared.")


def run_tui(start_in_demo: bool = False) -> None:
    """Launch the ShellSense 2.0 Textual TUI."""
    app = ShellSenseApp(start_in_demo=start_in_demo)
    app.run()


if __name__ == "__main__":
    run_tui()


