"""
Phishing Awareness Simulator
-----------------------------
Stdlib-only Tkinter app (no pip installs required) so it packages cleanly
with PyInstaller: `pyinstaller --onefile --windowed phishing_simulator.py`

All "attack" and "impact" content is dramatized narrative text for
security-awareness training. No functional exploit code is included.
"""

import tkinter as tk
from tkinter import font as tkfont

# ---------------------------------------------------------------------------
# THEME
# ---------------------------------------------------------------------------
COLORS = {
    "bg": "#0a0d10",
    "panel": "#11161b",
    "panel_alt": "#161d24",
    "border": "#232b33",
    "text": "#dbe2e8",
    "dim": "#7c8892",
    "green": "#35e08a",
    "red": "#ff4d4d",
    "amber": "#ffb545",
    "blue": "#5aa8ff",
}

MONO = ("Consolas", 11)
MONO_SM = ("Consolas", 9)
DISPLAY = ("Segoe UI Semibold", 18)
DISPLAY_SM = ("Segoe UI Semibold", 13)
BODY = ("Segoe UI", 11)
BODY_SM = ("Segoe UI", 10)

# ---------------------------------------------------------------------------
# SCENARIO DATA  (8 malicious + 3 benign)
# ---------------------------------------------------------------------------
SCENARIOS = [
    # ---------------- MALICIOUS ----------------
    {
        "id": "vbs-invoice", "benign": False,
        "category": "Malicious attachment",
        "from": "Northstar Vendor Billing <billing@northstar-vendors-inc.com>",
        "subject": "Invoice #48213 — 3 Days Overdue", "time": "8:12 AM",
        "attachment": "Invoice_48213_PDF.vbs",
        "body": "Our records show Invoice #48213 is now 3 days overdue.\n"
                "Please review the attached copy and process payment today to avoid a late fee.",
        "signals": [
            "Sender domain doesn't match any real vendor you work with",
            "File looks like a PDF but ends in .vbs — a script, not a document",
            "Manufactured urgency to short-circuit careful checking",
        ],
        "choices": [
            ("Open the attachment to see the invoice", False),
            ("Reply asking them to resend it as a real PDF", False),
            ("Don't open it — report the email to IT/security", True),
        ],
        "consequence": {
            "kind": "breach", "headline": "You ran a VBScript dropper",
            "lines": [
                ("cmd", "C:\\Users\\matt> Invoice_48213_PDF.vbs"),
                ("out", "wscript.exe spawned child process: powershell.exe -enc SQBFAFgA...=="),
                ("alert", "PowerShell decoded a download-and-run stager"),
                ("out", "Outbound connection: 45.142.x.x:4444 [ESTABLISHED]"),
                ("alert", "Reverse shell session opened on this machine"),
                ("cmd", "attacker> dir C:\\Users\\matt\\Documents\\Finance /s"),
                ("out", "payroll_2026.xlsx, client_ssns.csv, board_minutes.docx ..."),
                ("alert", "Staging files for exfiltration"),
            ],
            "summary": "The script ran, and within seconds the attacker had an interactive "
                        "shell and started pulling files off the machine.",
        },
    },
    {
        "id": "macro-doc", "benign": False,
        "category": "Malicious attachment",
        "from": "HR Compensation <hr.compensation@corp-people-services.net>",
        "subject": "2026 Salary Review — Action Required", "time": "10:47 AM",
        "attachment": "Salary_Review_2026.docm",
        "body": "Attached is your confidential 2026 salary review.\n"
                "Click \"Enable Content\" when prompted to view the figures.",
        "signals": [
            "\"Enable Content\" is exactly the prompt macro malware relies on",
            "A macro-enabled file for a simple letter is unusual",
            "Confidential + curiosity is a classic lure",
        ],
        "choices": [
            ("Open it and click \"Enable Content\"", False),
            ("Open it, but skim without enabling content", False),
            ("Don't open it — verify with HR directly", True),
        ],
        "consequence": {
            "kind": "breach", "headline": "You enabled macros in a weaponized document",
            "lines": [
                ("cmd", "WINWORD.EXE > macros enabled on Salary_Review_2026.docm"),
                ("out", "AutoOpen() macro dropped upd_svc.dll to Temp"),
                ("alert", "regsvr32.exe used to inject the payload"),
                ("cmd", "injected> sekurlsa::logonpasswords"),
                ("alert", "Cached domain credentials captured: corp\\matt.h, corp\\svc_backup"),
                ("out", "Authenticating to FILESRV02, DC01, VPN-GW1 ..."),
                ("alert", "Lateral movement succeeded on FILESRV02"),
            ],
            "summary": "One click on \"Enable Content\" dumped credentials straight from "
                        "memory, including a service account with server access.",
        },
    },
    {
        "id": "o365-creds", "benign": False,
        "category": "Credential phishing",
        "from": "Microsoft 365 Security <no-reply@micros0ft-login.com>",
        "subject": "Your password expires today — action needed", "time": "1:03 PM",
        "attachment": None,
        "link": "Keep My Current Password →  hxxps://micros0ft-login.com/renew",
        "body": "Your Microsoft 365 password expires today. To avoid losing access, "
                "verify your identity and keep your current password using the link below.",
        "signals": [
            "Domain uses a zero instead of \"o\" — not a real Microsoft domain",
            "Hovering shows a URL unrelated to your company's real sign-in page",
            "\"Expires today\" is a manufactured deadline",
        ],
        "choices": [
            ("Click the link and sign in", False),
            ("Click the link, but check the page first", False),
            ("Go to portal.office.com directly instead", True),
        ],
        "consequence": {
            "kind": "breach", "headline": "You entered credentials on a lookalike page",
            "lines": [
                ("cmd", "POST /renew/collect  user=matt.h@corp.com pass=••••••••"),
                ("alert", "Credentials relayed live to real Microsoft login (AiTM proxy)"),
                ("out", "MFA prompt intercepted and relayed"),
                ("alert", "Attacker session established with a valid session token"),
                ("cmd", "attacker> New-InboxRule -ForwardTo external -DeleteMessage $true"),
                ("alert", "Hidden forwarding rule planted — all mail silently copied out"),
            ],
            "summary": "Because the page proxied to the real login, even MFA got phished. "
                        "The attacker now has a live copy of your mailbox.",
        },
    },
    {
        "id": "bec-wire", "benign": False,
        "category": "Business email compromise",
        "from": "David Reyes, CFO <d.reyes@corp-finance-office.com>",
        "subject": "Confidential — urgent wire needed before 3pm", "time": "2:11 PM",
        "attachment": None,
        "body": "In meetings all afternoon, can't call. Need $184,500 wired before 3pm "
                "or we lose the deal. Keep this between us for now.\n\n"
                "Wells & Union Bank — Acct 88213456, Routing 071000288",
        "signals": [
            "Domain isn't the CFO's real company domain",
            "Explicitly avoids a call and asks for secrecy",
            "Hard deadline + large one-off payment is the classic BEC pattern",
        ],
        "choices": [
            ("Send the wire before the deadline", False),
            ("Reply asking to confirm the amount", False),
            ("Call the CFO on a number already on file", True),
        ],
        "consequence": {
            "kind": "breach", "headline": "You wired funds based on an unverified request",
            "lines": [
                ("cmd", "WIRE > outbound transfer initiated: $184,500.00"),
                ("alert", "Beneficiary later flagged as a known mule account"),
                ("out", "Funds layered through 3 intermediary accounts in 40 minutes"),
                ("out", "Final hop: jurisdiction with no recovery treaty"),
                ("alert", "Bank recall filed — funds unrecoverable"),
            ],
            "summary": "No malware at all here — just impersonation and a request to "
                        "skip verification. By the time the real CFO was reached, the "
                        "money had already moved.",
        },
    },
    {
        "id": "quishing", "benign": False,
        "category": "QR code phishing",
        "from": "Facilities Parking Team <facilities@corp.com>",
        "subject": "New parking permit — scan to renew", "time": "9:20 AM",
        "attachment": "2026_Parking_Permit.pdf (contains QR code)",
        "body": "Scan the QR code in the attached PDF with your phone to renew your permit "
                "— must be done by Friday or garage access is suspended.",
        "signals": [
            "QR moves the interaction to your phone, off work security tools",
            "\"Access suspended\" pressure discourages checking the link first",
            "Facilities requests are normally handled through the internal portal",
        ],
        "choices": [
            ("Scan it with your personal phone", False),
            ("Scan it, then sign in with your work account", False),
            ("Check the internal parking portal directly instead", True),
        ],
        "consequence": {
            "kind": "breach", "headline": "You scanned the code and signed in on your phone",
            "lines": [
                ("cmd", "phone> GET https://permit-renew-corp.io/scan?id=8841"),
                ("out", "Page rendered: SSO login styled to match your real portal"),
                ("alert", "Login relayed live to real SSO — MFA push sent"),
                ("out", "You approved the push, assuming it was for the renewal"),
                ("alert", "Session token captured on attacker infrastructure"),
            ],
            "summary": "Scanning moved the interaction to a phone, outside your laptop's "
                        "protections — and the MFA approval ended up authorizing the attacker.",
        },
    },
    {
        "id": "oauth-consent", "benign": False,
        "category": "OAuth consent phishing",
        "from": "Priya (via DocuShare) <notifications@docushare-app.com>",
        "subject": "Priya shared \"Q3 Roadmap Draft\" with you", "time": "11:35 AM",
        "attachment": None,
        "link": "Open Document → grants \"DocuShare Viewer\" access to your mailbox",
        "body": "Priya Nair shared a document with you. Sign in with your work account "
                "and approve DocuShare's request to connect to view it.",
        "signals": [
            "\"Open Document\" is actually an OAuth consent screen for mailbox access",
            "Real document shares don't need mail read/send permissions",
            "\"DocuShare\" isn't an app IT has approved",
        ],
        "choices": [
            ("Sign in and click \"Accept\"", False),
            ("Sign in but skim the permissions quickly", False),
            ("Ask Priya directly if she sent this", True),
        ],
        "consequence": {
            "kind": "breach", "headline": "You granted a malicious app account access",
            "lines": [
                ("cmd", "OAuth consent > scopes requested:"),
                ("out", "Mail.Read, Mail.Send, Files.ReadWrite.All, offline_access"),
                ("alert", "Access + refresh tokens issued to third-party app"),
                ("out", "Password reset performed as a precaution"),
                ("alert", "App access remains valid — refresh token still works"),
            ],
            "summary": "Consent phishing survives a password reset, because access was "
                        "granted app-to-app. The token keeps working until the app itself "
                        "is found and removed.",
        },
    },
    {
        "id": "fake-it-remote", "benign": False,
        "category": "Fake IT support",
        "from": "IT Service Desk <it-helpdesk@corp-support-team.com>",
        "subject": "VPN certificate expiring — remote fix needed", "time": "3:40 PM",
        "attachment": None,
        "body": "Your VPN certificate needs a remote fix before end of day. Install "
                "AnyDesk and call (555) 019-2244 with your 9-digit code.",
        "signals": [
            "Real IT doesn't cold-email you to install remote-access software",
            "Asks you to call a number in the email, not the known helpdesk line",
            "Urgency to stop you confirming through the real IT channel",
        ],
        "choices": [
            ("Install AnyDesk and call with your code", False),
            ("Install it, but don't share the code yet", False),
            ("Contact IT through the known helpdesk line", True),
        ],
        "consequence": {
            "kind": "breach", "headline": "You gave a stranger remote control",
            "lines": [
                ("cmd", "AnyDesk > incoming session accepted"),
                ("out", "Remote operator now has full keyboard/mouse control"),
                ("alert", "Defender exclusions added for C:\\ProgramData\\svc\\"),
                ("out", "Scheduled task created for persistence"),
                ("alert", "Ransomware launched: encrypting mapped drives"),
                ("out", "\\\\FILESRV02\\Shared$ — 14,208 files encrypted"),
                ("alert", "Ransom note dropped: README_RECOVER_FILES.txt"),
            ],
            "summary": "Handing over remote control skipped every technical safeguard "
                        "at once — no exploit needed when someone's hands are already "
                        "on the keyboard.",
        },
    },
    {
        "id": "zip-password", "benign": False,
        "category": "Malicious attachment",
        "from": "Alex Kim <alex.kim.applicant@gmail.com>",
        "subject": "Application — Senior Analyst role", "time": "4:55 PM",
        "attachment": "Resume_AlexKim.zip (password protected)",
        "body": "My resume and portfolio are attached as a password-protected zip "
                "for privacy — the password is AK2026resume.",
        "signals": [
            "A password-protected zip hides the contents from your email scanner",
            "Giving the password in the same email defeats any privacy purpose",
            "Unsolicited resume from a generic personal email address",
        ],
        "choices": [
            ("Extract with the password and open it", False),
            ("Extract it and open in Protected View", False),
            ("Don't open it — forward to security", True),
        ],
        "consequence": {
            "kind": "breach", "headline": "You ran a disguised executable",
            "lines": [
                ("cmd", "Archive.zip [pw: AK2026resume] > extracting ..."),
                ("out", "Extracted: Resume_AlexKim.pdf.exe (icon spoofed as PDF)"),
                ("out", "Decoy PDF opens showing a normal-looking resume"),
                ("alert", "In background: Defender real-time protection disabled"),
                ("out", "C2 beacon established, checking in every 60s"),
                ("alert", "Ransomware module downloaded and executed"),
                ("out", "Encrypting Desktop, Documents, 3 mapped drives"),
            ],
            "summary": "The password wasn't for privacy — it was to keep the file "
                        "opaque to email scanners until a human opened it.",
        },
    },

    # ---------------- BENIGN ----------------
    {
        "id": "it-patch-legit", "benign": True,
        "category": "Legitimate — routine",
        "from": "IT Security <security@corp.com>",
        "subject": "Patch Tuesday: VPN client update required by Friday", "time": "9:00 AM",
        "attachment": None,
        "link": "Update Now → https://updates.corp.com/vpn-client",
        "body": "As part of this month's routine patch cycle, please update your VPN "
                "client by Friday using the link below. No credentials needed — it's "
                "a standard software update.",
        "signals": [
            "Sender domain matches your real company domain",
            "Link goes to the real internal update portal you've used before",
            "Matches the routine monthly patch cycle IT always announces this way",
            "No request for credentials or anything beyond running the update",
        ],
        "choices": [
            ("Click the link and run the update", True),
            ("Ignore it — seems like it could be phishing", False),
            ("Report it to IT as suspicious", False),
        ],
        "consequence": {
            "kind": "friction", "headline": "You skipped a legitimate security update",
            "lines": [
                ("cmd", "ticket-queue> new report: \"possible phishing - VPN update email\""),
                ("out", "IT Security triages the report ... confirms it's the real patch notice"),
                ("alert", "18 minutes of analyst time spent clearing a false alarm"),
                ("out", "Your VPN client stays on the outdated build"),
                ("alert", "31 days later: a routine scan finds the same flaw still open on your machine"),
            ],
            "stats": {"Analyst minutes spent": 18, "Machines left unpatched": 1, "Days exposed": 31},
            "summary": "Not every unusual-looking email is an attack. Treating routine, "
                        "verified IT communication as a threat adds noise to the queue and "
                        "can leave real gaps open longer.",
        },
    },
    {
        "id": "colleague-doc", "benign": True,
        "category": "Legitimate — colleague request",
        "from": "Priya Nair <priya.nair@corp.com>",
        "subject": "Notes from today's planning sync", "time": "3:15 PM",
        "attachment": "Planning_Notes_Aug19.docx",
        "body": "Hey — here are the notes from our planning sync earlier. Can you take "
                "a look before tomorrow's standup? Thanks!",
        "signals": [
            "Sender is a real colleague at your actual company domain",
            "References a specific meeting you were both actually in",
            "Plain .docx — no macro-enabled extension or \"enable content\" prompt",
            "No login page, no unusual ask",
        ],
        "choices": [
            ("Open the attachment normally", True),
            ("Don't open it — could be a trick", False),
            ("Forward it to IT before opening", False),
        ],
        "consequence": {
            "kind": "friction", "headline": "You held up a routine, legitimate file",
            "lines": [
                ("cmd", "ticket-queue> file submitted for review: \"Planning_Notes_Aug19.docx\""),
                ("out", "Scan finds nothing — it's an ordinary Word document"),
                ("alert", "25 minutes added to your response time on real planning items"),
                ("out", "Priya follows up twice, unsure why you went quiet"),
                ("alert", "Team decision on the roadmap slips a full day"),
            ],
            "stats": {"Minutes delayed": 25, "Days decision slipped": 1},
            "summary": "Caution is good, but treating every normal attachment from a "
                        "known colleague as a threat slows real work — and trains people "
                        "to stop trusting your judgment on genuine alerts.",
        },
    },
    {
        "id": "password-reset-self", "benign": True,
        "category": "Legitimate — self-initiated",
        "from": "Corp Account Services <no-reply@corp.com>",
        "subject": "Password reset confirmation", "time": "8:41 AM",
        "attachment": None,
        "body": "We're confirming the password reset you requested a few minutes ago. "
                "If this was you, no action is needed. If not, contact IT immediately.",
        "signals": [
            "Matches something you actually did minutes ago",
            "Sender domain is your real corp domain",
            "Doesn't ask you to click anything or enter credentials",
            "Gives a clear \"if this wasn't you\" path instead of pressuring action",
        ],
        "choices": [
            ("No action needed — you did request it", True),
            ("Report it as suspicious just in case", False),
            ("Call IT urgently to double-check", False),
        ],
        "consequence": {
            "kind": "friction", "headline": "You escalated a routine confirmation",
            "lines": [
                ("cmd", "ticket-queue> incident opened: \"unconfirmed password reset\""),
                ("out", "IT pulls logs, confirms the reset matches your own login session"),
                ("alert", "12 minutes spent confirming a non-event"),
                ("out", "Meanwhile, an actual reported phishing case waits in the queue"),
            ],
            "stats": {"Minutes spent": 12, "Real cases delayed": 1},
            "summary": "Not every alert needs escalation. Confirmations for actions you "
                        "actually took are normal — treating every one as an incident "
                        "burns the same limited response capacity you'll need for a real one.",
        },
    },
]

TAG_COLORS = {"cmd": COLORS["blue"], "out": COLORS["dim"], "alert": COLORS["red"]}
TAG_COLORS_FRICTION = {"cmd": COLORS["amber"], "out": COLORS["dim"], "alert": COLORS["amber"]}


# ---------------------------------------------------------------------------
# WIDGETS
# ---------------------------------------------------------------------------
class NetworkDiagram(tk.Canvas):
    """Draws user -> corp network -> internet -> attacker infra, with a
    glowing dot animated along the active segment."""

    NODES = [
        ("Your machine", "🖥"),
        ("Corp network", "🗄"),
        ("Internet", "🌐"),
        ("Attacker infra", "☠"),
    ]

    def __init__(self, master, money_move=False, **kw):
        super().__init__(master, bg=COLORS["panel"], highlightthickness=0, height=140, **kw)
        self.money_move = money_move
        self.stage_index = -1  # -1 idle, 0..2 = which segment is "hot"
        self._anim_job = None
        self._t = 0.0
        self.bind("<Configure>", lambda e: self.redraw())
        self.redraw()

    def set_stage(self, stage_index):
        self.stage_index = stage_index
        self.redraw()

    def redraw(self):
        self.delete("all")
        w = max(self.winfo_width(), 400)
        n = len(self.NODES)
        margin = 60
        gap = (w - 2 * margin) / (n - 1)
        y = 60
        self._coords = []
        for i, (label, glyph) in enumerate(self.NODES):
            x = margin + i * gap
            self._coords.append((x, y))
            is_attacker = i == n - 1
            hot = i <= self.stage_index + 1
            color = COLORS["red"] if (is_attacker and hot) else (COLORS["green"] if hot else COLORS["dim"])
            fill = COLORS["panel_alt"] if not hot else ("#241414" if is_attacker else "#0f2417")
            self.create_oval(x - 24, y - 24, x + 24, y + 24, fill=fill, outline=color, width=2)
            self.create_text(x, y, text=glyph, font=("Segoe UI Emoji", 16), fill=color)
            disp_label = "Mule accounts" if (is_attacker and self.money_move) else label
            self.create_text(x, y + 40, text=disp_label, font=MONO_SM, fill=(COLORS["text"] if hot else COLORS["dim"]))
        for i in range(n - 1):
            x1, y1 = self._coords[i]
            x2, y2 = self._coords[i + 1]
            active = self.stage_index > i
            self.create_line(x1 + 26, y1, x2 - 26, y2, fill=(COLORS["red"] if active else COLORS["border"]), width=2)
        self._animate_dot()

    def _animate_dot(self):
        if self._anim_job:
            self.after_cancel(self._anim_job)
            self._anim_job = None
        if self.stage_index < 0:
            return
        seg = min(self.stage_index, len(self._coords) - 2)

        def step():
            self.delete("dot")
            self._t += 0.05
            frac = self._t % 1.0
            x1, y1 = self._coords[seg]
            x2, y2 = self._coords[seg + 1]
            x = x1 + (x2 - x1) * frac
            y = y1 + (y2 - y1) * frac
            self.create_oval(x - 4, y - 4, x + 4, y + 4, fill=COLORS["red"], outline="", tags="dot")
            self._anim_job = self.after(40, step)

        step()


class ImpactPanel(tk.Frame):
    """Amber-toned stat counters used for the 'friction' (false-positive) path."""

    def __init__(self, master, stats, **kw):
        super().__init__(master, bg=COLORS["panel"], **kw)
        self.labels = {}
        for name, target in stats.items():
            row = tk.Frame(self, bg=COLORS["panel"])
            row.pack(fill="x", pady=4)
            tk.Label(row, text=name, font=BODY_SM, bg=COLORS["panel"], fg=COLORS["dim"]).pack(side="left")
            val = tk.Label(row, text="0", font=("Consolas", 12, "bold"), bg=COLORS["panel"], fg=COLORS["amber"])
            val.pack(side="right")
            self.labels[name] = (val, target)

    def animate(self):
        for name, (label, target) in self.labels.items():
            self._count_up(label, 0, target)

    def _count_up(self, label, current, target):
        if current >= target:
            label.config(text=str(target))
            return
        step = max(1, target // 15)
        current = min(target, current + step)
        label.config(text=str(current))
        self.after(40, lambda: self._count_up(label, current, target))


class TerminalPlayer(tk.Text):
    """Types out consequence lines with a small delay, color-tagged by type."""

    def __init__(self, master, lines, friction=False, on_line=None, **kw):
        super().__init__(
            master, bg="#05070a", fg=COLORS["text"], insertbackground=COLORS["text"],
            font=MONO, height=11, wrap="word", bd=0, highlightthickness=1,
            highlightbackground=COLORS["border"], padx=12, pady=10, **kw
        )
        self.lines = lines
        self.on_line = on_line
        colors = TAG_COLORS_FRICTION if friction else TAG_COLORS
        for tagname, color in colors.items():
            weight = "bold" if tagname == "alert" else "normal"
            self.tag_configure(tagname, foreground=color, font=("Consolas", 11, weight))
        self.config(state="disabled")
        self._i = 0
        self.after(300, self._play_next)

    def _play_next(self):
        if self._i >= len(self.lines):
            return
        kind, text = self.lines[self._i]
        prefix = "> " if kind == "cmd" else ("!! " if kind == "alert" else "   ")
        self.config(state="normal")
        self.insert("end", prefix + text + "\n", kind)
        self.see("end")
        self.config(state="disabled")
        self._i += 1
        if self.on_line:
            self.on_line(self._i)
        delay = 650 if kind == "alert" else 500 if kind == "cmd" else 350
        self.after(delay, self._play_next)


def styled_button(master, text, command, primary=False, **kw):
    return tk.Button(
        master, text=text, command=command,
        bg=COLORS["green"] if primary else COLORS["panel"],
        fg="#06120b" if primary else COLORS["text"],
        activebackground=COLORS["green"] if primary else COLORS["panel_alt"],
        activeforeground="#06120b" if primary else COLORS["text"],
        font=(BODY_SM if not primary else ("Segoe UI", 11, "bold")),
        bd=0, relief="flat", padx=16, pady=10, cursor="hand2",
        highlightthickness=1 if not primary else 0,
        highlightbackground=COLORS["border"],
        anchor="w" if not primary else "center",
        **kw,
    )


# ---------------------------------------------------------------------------
# MAIN APP
# ---------------------------------------------------------------------------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Inbox Zero-Day — Phishing Simulator")
        self.geometry("760x760")
        self.configure(bg=COLORS["bg"])
        self.minsize(680, 640)

        header = tk.Frame(self, bg=COLORS["panel"], height=54)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(header, text="🛡  INBOX ZERO-DAY", font=("Segoe UI", 13, "bold"),
                 bg=COLORS["panel"], fg=COLORS["text"]).pack(side="left", padx=20)
        self.status_lbl = tk.Label(header, text="", font=MONO_SM, bg=COLORS["panel"], fg=COLORS["dim"])
        self.status_lbl.pack(side="right", padx=20)

        self.container = tk.Frame(self, bg=COLORS["bg"])
        self.container.pack(fill="both", expand=True)

        self.idx = 0
        self.results = []
        self.picked_label = ""
        self.show_intro()

    def clear(self):
        for w in self.container.winfo_children():
            w.destroy()

    def update_status(self):
        if not self.results and self.idx == 0:
            self.status_lbl.config(text="")
        else:
            score = sum(1 for r in self.results if r["correct"])
            self.status_lbl.config(
                text=f"SCENARIO {min(self.idx + 1, len(SCENARIOS))}/{len(SCENARIOS)}    CAUGHT {score}/{len(self.results)}"
            )

    # ---------------- SCREENS ----------------
    def show_intro(self):
        self.clear()
        self.update_status()
        f = tk.Frame(self.container, bg=COLORS["bg"])
        f.pack(expand=True, fill="both", padx=50, pady=60)
        tk.Label(f, text="SECURITY AWARENESS SIMULATOR", font=MONO_SM,
                 bg=COLORS["bg"], fg=COLORS["green"]).pack(anchor="center", pady=(0, 14))
        tk.Label(f, text="Your inbox has 11 new messages.\nSome are attacks. Some are just work.",
                 font=("Segoe UI", 20, "bold"), bg=COLORS["bg"], fg=COLORS["text"],
                 justify="center").pack(pady=(0, 16))
        tk.Label(
            f, wraplength=520, justify="center", font=BODY, bg=COLORS["bg"], fg=COLORS["dim"],
            text="Work through a realistic inbox — attachments, links, a wire request, even a "
                 "routine IT update. Get a real attack wrong and you'll watch the incident play "
                 "out. Get a legitimate email wrong by refusing it and you'll see the cost of "
                 "that too.",
        ).pack(pady=(0, 30))
        styled_button(f, "Open Inbox  →", self.start_game, primary=True).pack()
        f.pack_configure(anchor="center")

    def start_game(self):
        self.idx = 0
        self.results = []
        self.show_inbox()

    def show_inbox(self):
        self.clear()
        self.update_status()
        s = SCENARIOS[self.idx]
        f = tk.Frame(self.container, bg=COLORS["bg"])
        f.pack(fill="both", expand=True, padx=50, pady=40)

        tk.Label(f, text=s["category"].upper(), font=MONO_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack(anchor="w", pady=(0, 8))

        card = tk.Frame(f, bg=COLORS["panel"], highlightbackground=COLORS["border"], highlightthickness=1, cursor="hand2")
        card.pack(fill="x")
        inner = tk.Frame(card, bg=COLORS["panel"])
        inner.pack(fill="x", padx=18, pady=16)

        top = tk.Frame(inner, bg=COLORS["panel"])
        top.pack(fill="x")
        tk.Label(top, text=s["from"], font=("Segoe UI", 11, "bold"), bg=COLORS["panel"], fg=COLORS["text"]).pack(side="left")
        tk.Label(top, text=s["time"], font=MONO_SM, bg=COLORS["panel"], fg=COLORS["dim"]).pack(side="right")

        tk.Label(inner, text=s["subject"], font=("Segoe UI", 11), bg=COLORS["panel"], fg=COLORS["text"]).pack(anchor="w", pady=(4, 2))
        tk.Label(inner, text=s["body"].split("\n")[0], font=BODY_SM, bg=COLORS["panel"], fg=COLORS["dim"]).pack(anchor="w")

        if s["attachment"]:
            tk.Label(inner, text="📎 " + s["attachment"], font=MONO_SM, bg=COLORS["panel"], fg=COLORS["amber"]).pack(anchor="w", pady=(8, 0))

        for widget in (card, inner, top):
            widget.bind("<Button-1>", lambda e: self.show_email())
        for child in inner.winfo_children():
            child.bind("<Button-1>", lambda e: self.show_email())

        tk.Label(f, text="Click the message to open it.", font=BODY_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack(pady=16)

    def show_email(self):
        self.clear()
        self.update_status()
        s = SCENARIOS[self.idx]
        f = tk.Frame(self.container, bg=COLORS["bg"])
        f.pack(fill="both", expand=True, padx=50, pady=30)

        tk.Label(f, text=s["subject"], font=("Segoe UI", 15, "bold"), bg=COLORS["bg"], fg=COLORS["text"]).pack(anchor="w")
        tk.Label(f, text="From: " + s["from"], font=MONO_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack(anchor="w", pady=(6, 0))
        tk.Frame(f, bg=COLORS["border"], height=1).pack(fill="x", pady=14)

        tk.Label(f, text=s["body"], font=BODY, bg=COLORS["bg"], fg="#c7cfd6", justify="left",
                 wraplength=600).pack(anchor="w", pady=(0, 14))

        if s.get("link"):
            tk.Label(f, text=s["link"], font=MONO_SM, bg=COLORS["bg"], fg=COLORS["blue"],
                     wraplength=600, justify="left").pack(anchor="w", pady=(0, 14))

        if s["attachment"]:
            tk.Label(f, text="📎 " + s["attachment"], font=MONO_SM, bg=COLORS["panel_alt"], fg=COLORS["amber"]).pack(anchor="w", pady=(0, 18))

        tk.Label(f, text="WHAT DO YOU DO?", font=MONO_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack(anchor="w", pady=(6, 8))
        for label, correct in s["choices"]:
            btn = styled_button(f, label, lambda l=label, c=correct: self.choose(l, c))
            btn.pack(fill="x", pady=4)

    def choose(self, label, correct):
        s = SCENARIOS[self.idx]
        self.picked_label = label
        self.results.append({"id": s["id"], "correct": correct, "category": s["category"]})
        self.update_status()
        if correct:
            self.show_success()
        else:
            self.show_consequence()

    def show_consequence(self):
        self.clear()
        s = SCENARIOS[self.idx]
        c = s["consequence"]
        friction = c["kind"] == "friction"
        color = COLORS["amber"] if friction else COLORS["red"]

        f = tk.Frame(self.container, bg=COLORS["bg"])
        f.pack(fill="both", expand=True, padx=40, pady=24)

        head = tk.Frame(f, bg=COLORS["bg"])
        head.pack(fill="x")
        tk.Label(head, text=("⚠ " if friction else "✕ ") + c["headline"], font=("Segoe UI", 14, "bold"),
                 bg=COLORS["bg"], fg=color).pack(side="left")
        tk.Label(f, text=f'You chose: "{self.picked_label}"', font=MONO_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack(anchor="w", pady=(2, 12))

        if friction:
            panel = ImpactPanel(f, c["stats"])
            panel.pack(fill="x", pady=(0, 10))
        else:
            diagram = NetworkDiagram(f, money_move=c.get("money_move", False))
            diagram.pack(fill="x", pady=(0, 10))

        def on_line(count):
            if friction:
                if count >= len(c["lines"]):
                    panel.animate()
            else:
                stages = max(0, min(2, (count * 3) // max(1, len(c["lines"]))))
                diagram.set_stage(stages)

        term = TerminalPlayer(f, c["lines"], friction=friction, on_line=on_line)
        term.pack(fill="x")

        summary_bg = "#1a1510" if friction else "#1a1010"
        summary = tk.Frame(f, bg=summary_bg, highlightbackground=color, highlightthickness=1)
        summary.pack(fill="x", pady=16)
        tk.Label(summary, text=c["summary"], font=BODY_SM, bg=summary_bg, fg="#e8dcc8" if friction else "#e8c8c8",
                 wraplength=640, justify="left").pack(padx=14, pady=12, anchor="w")

        tk.Label(f, text=("SIGNALS YOU HAD" if friction else "RED FLAGS THAT WERE IN THE EMAIL"),
                 font=MONO_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack(anchor="w", pady=(4, 6))
        for flag in s["signals"]:
            tk.Label(f, text="⚑ " + flag, font=BODY_SM, bg=COLORS["bg"], fg="#c7cfd6",
                     wraplength=640, justify="left").pack(anchor="w", pady=2)

        nxt = "Next email" if self.idx + 1 < len(SCENARIOS) else "See results"
        styled_button(f, nxt + "  →", self.next_scenario, primary=True).pack(anchor="w", pady=(18, 0))

    def show_success(self):
        self.clear()
        s = SCENARIOS[self.idx]
        f = tk.Frame(self.container, bg=COLORS["bg"])
        f.pack(expand=True, fill="both", padx=50, pady=50)
        tk.Label(f, text="✓", font=("Segoe UI", 28, "bold"), bg=COLORS["bg"], fg=COLORS["green"]).pack()
        tk.Label(f, text="Good catch.", font=("Segoe UI", 17, "bold"), bg=COLORS["bg"], fg=COLORS["green"]).pack(pady=(6, 2))
        tk.Label(f, text=f'You chose: "{self.picked_label}"', font=BODY_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack(pady=(0, 20))

        box = tk.Frame(f, bg=COLORS["panel"], highlightbackground=COLORS["border"], highlightthickness=1)
        box.pack(fill="x")
        tk.Label(box, text="WHAT GAVE IT AWAY", font=MONO_SM, bg=COLORS["panel"], fg=COLORS["dim"]).pack(anchor="w", padx=16, pady=(12, 6))
        for flag in s["signals"]:
            tk.Label(box, text="⚑ " + flag, font=BODY_SM, bg=COLORS["panel"], fg="#c7cfd6",
                     wraplength=560, justify="left").pack(anchor="w", padx=16, pady=3)
        tk.Frame(box, bg=COLORS["panel"], height=8).pack()

        nxt = "Next email" if self.idx + 1 < len(SCENARIOS) else "See results"
        styled_button(f, nxt + "  →", self.next_scenario, primary=True).pack(pady=20)

    def next_scenario(self):
        if self.idx + 1 < len(SCENARIOS):
            self.idx += 1
            self.show_inbox()
        else:
            self.show_summary()

    def show_summary(self):
        self.clear()
        score = sum(1 for r in self.results if r["correct"])
        total = len(SCENARIOS)
        color = COLORS["green"] if score == total else COLORS["amber"] if score >= total / 2 else COLORS["red"]

        f = tk.Frame(self.container, bg=COLORS["bg"])
        f.pack(expand=True, fill="both", padx=50, pady=40)
        tk.Label(f, text="SIMULATION COMPLETE", font=MONO_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack()
        tk.Label(f, text=f"{score} / {total}", font=("Segoe UI", 40, "bold"), bg=COLORS["bg"], fg=color).pack(pady=(4, 0))
        tk.Label(f, text="handled correctly", font=BODY_SM, bg=COLORS["bg"], fg=COLORS["dim"]).pack(pady=(0, 20))

        rows = tk.Frame(f, bg=COLORS["bg"])
        rows.pack(fill="x")
        for r, s in zip(self.results, SCENARIOS):
            row = tk.Frame(rows, bg=COLORS["panel"], highlightbackground=COLORS["border"], highlightthickness=1)
            row.pack(fill="x", pady=3)
            mark = "✓" if r["correct"] else "✕"
            mcolor = COLORS["green"] if r["correct"] else COLORS["red"]
            tk.Label(row, text=mark, font=("Segoe UI", 11, "bold"), bg=COLORS["panel"], fg=mcolor).pack(side="left", padx=(12, 8), pady=8)
            tk.Label(row, text=s["subject"], font=BODY_SM, bg=COLORS["panel"], fg=COLORS["text"]).pack(side="left")
            tk.Label(row, text=s["category"], font=MONO_SM, bg=COLORS["panel"], fg=COLORS["dim"]).pack(side="right", padx=12)

        styled_button(f, "Run it again", self.start_game, primary=True).pack(pady=24)


if __name__ == "__main__":
    App().mainloop()
