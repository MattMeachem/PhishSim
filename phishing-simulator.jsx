import React, { useState, useEffect, useRef, useCallback } from "react";
import {
  Mail, Paperclip, Shield, AlertTriangle, CheckCircle2, XCircle,
  Server, Lock, TerminalSquare, FileWarning, ArrowRight, RotateCcw,
  QrCode, Landmark, KeyRound, MonitorSmartphone, FileArchive, Link2,
  ChevronRight, Flag, Skull
} from "lucide-react";

/* ----------------------------------------------------------------------
   DESIGN TOKENS
   Subject: a SOC "incident replay" console. Dark ops palette is grounded
   in the content itself (real terminal/alert aesthetics), not decorative.
------------------------------------------------------------------------*/
const fontImport = `
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600;700&display=swap');
`;

const COLORS = {
  bg: "#0a0d10",
  panel: "#11161b",
  panelAlt: "#161d24",
  border: "#232b33",
  text: "#dbe2e8",
  dim: "#7c8892",
  green: "#35e08a",
  red: "#ff4d4d",
  amber: "#ffb545",
  blue: "#5aa8ff",
};

/* ----------------------------------------------------------------------
   SCENARIO DATA
   Each scenario is a self-contained email + decision + consequence.
   All "consequence" content is dramatized/fictionalized narrative text
   for training purposes — not functional code or real hostnames.
------------------------------------------------------------------------*/
const SCENARIOS = [
  {
    id: "vbs-invoice",
    icon: FileWarning,
    category: "Malicious attachment",
    from: "Northstar Vendor Billing <billing@northstar-vendors-inc.com>",
    subject: "Invoice #48213 — 3 Days Overdue",
    time: "8:12 AM",
    attachment: { name: "Invoice_48213_PDF.vbs", type: "vbs" },
    body: `Hi there,

Our records show Invoice #48213 is now 3 days overdue. Please review the attached copy and process payment today to avoid a late fee.

Let us know if you have any questions.

Regards,
Northstar Billing Team`,
    redFlags: [
      "Sender domain (\"northstar-vendors-inc.com\") doesn't match any vendor you actually work with",
      "The file is named to look like a PDF but ends in .vbs — a script, not a document",
      "Manufactured urgency (\"3 days overdue\", \"today\") to short-circuit careful checking",
    ],
    choices: [
      { label: "Open the attachment to see the invoice", correct: false },
      { label: "Reply asking them to resend it as a real PDF", correct: false },
      { label: "Don't open it — report the email to IT/security", correct: true },
    ],
    consequence: {
      headline: "You ran a VBScript dropper",
      lines: [
        { t: "cmd", text: "C:\\Users\\matt> Invoice_48213_PDF.vbs" },
        { t: "out", text: "Windows Script Host is starting invoice_48213_pdf.vbs ..." },
        { t: "out", text: "wscript.exe spawned child process: powershell.exe -nop -w hidden -enc SQBFAFgAI...==" },
        { t: "alert", text: "PowerShell decoded a download-and-run stager (base64-encoded)" },
        { t: "out", text: "Outbound connection: 45.142.xxx.xxx:4444 [ESTABLISHED]" },
        { t: "alert", text: "Reverse shell session opened — attacker now has a command prompt on this machine" },
        { t: "cmd", text: "attacker@remote> whoami && hostname" },
        { t: "out", text: "corp\\matt.h   DESKTOP-FIN04" },
        { t: "cmd", text: "attacker@remote> dir C:\\Users\\matt\\Documents\\Finance /s" },
        { t: "out", text: "Listing 214 files ... payroll_2026.xlsx, client_ssns.csv, board_minutes.docx ..." },
        { t: "alert", text: "Staging files for exfiltration to remote host" },
      ],
      diagramStages: [
        { atLine: 3, label: "Script executes", stage: "connect" },
        { atLine: 5, label: "Reverse shell established", stage: "shell" },
        { atLine: 10, label: "Files staged", stage: "stage" },
      ],
      finalStage: "exfil",
      summary: "Because the script ran, the attacker got an interactive shell on this machine and began pulling files off it — all inside about 40 seconds of the attachment being opened.",
    },
  },
  {
    id: "macro-doc",
    icon: FileWarning,
    category: "Malicious attachment",
    from: "HR Compensation <hr.compensation@corp-people-services.net>",
    subject: "2026 Salary Review — Action Required",
    time: "10:47 AM",
    attachment: { name: "Salary_Review_2026.docm", type: "docm" },
    body: `Hello,

Attached is your confidential 2026 salary review. To view the figures, please click "Enable Content" when prompted — this is required for the document's protected formatting to display correctly.

Please review by end of week.

HR Compensation Team`,
    redFlags: [
      "\"Enable Content\" is exactly the prompt macro malware relies on — legitimate documents almost never need it",
      "A .docm (macro-enabled) file for something as simple as a salary letter is unusual",
      "Confidential + curiosity (\"your salary\") is a classic lure to override caution",
    ],
    choices: [
      { label: "Open it and click \"Enable Content\"", correct: false },
      { label: "Open it, but don't enable content — just skim it", correct: false },
      { label: "Don't open it — verify with HR through a known channel", correct: true },
    ],
    consequence: {
      headline: "You enabled macros in a weaponized document",
      lines: [
        { t: "cmd", text: "WINWORD.EXE > user enabled macros on Salary_Review_2026.docm" },
        { t: "out", text: "AutoOpen() macro executing ..." },
        { t: "out", text: "Macro dropped payload: C:\\Users\\matt\\AppData\\Local\\Temp\\upd_svc.dll" },
        { t: "alert", text: "regsvr32.exe used to silently register the dropped DLL (process injection)" },
        { t: "cmd", text: "injected-process> sekurlsa::logonpasswords" },
        { t: "out", text: "Harvesting credentials from LSASS memory ..." },
        { t: "alert", text: "Cached domain credentials captured: corp\\matt.h, corp\\svc_backup" },
        { t: "out", text: "Attempting authentication to: FILESRV02, DC01, VPN-GW1" },
        { t: "alert", text: "Lateral movement succeeded against FILESRV02 using harvested service account" },
      ],
      diagramStages: [
        { atLine: 3, label: "Payload injected", stage: "connect" },
        { atLine: 6, label: "Credentials dumped", stage: "shell" },
        { atLine: 8, label: "Lateral movement", stage: "stage" },
      ],
      finalStage: "exfil",
      summary: "One click on \"Enable Content\" let the macro dump credentials straight from memory — including a service account with access to other servers. What started on one laptop became a foothold on the network.",
    },
  },
  {
    id: "o365-creds",
    icon: KeyRound,
    category: "Credential phishing",
    from: "Microsoft 365 Security <no-reply@micros0ft-login.com>",
    subject: "Your password expires today — action needed",
    time: "1:03 PM",
    attachment: null,
    linkLabel: "Keep My Current Password →  hxxps://micros0ft-login.com/renew",
    body: `Your Microsoft 365 password expires today.

To avoid losing access to your mailbox and files, please verify your identity and keep your current password using the secure link below.

Keep My Current Password →

This link will expire in 24 hours.`,
    redFlags: [
      "Domain uses a zero instead of an \"o\" (\"micros0ft-login.com\") — not a real Microsoft domain",
      "Hovering the button shows a URL that has nothing to do to your company's actual sign-in page",
      "\"Expires today\" pressure plus a countdown is a manufactured deadline",
    ],
    choices: [
      { label: "Click the link and sign in to \"keep\" the password", correct: false },
      { label: "Click the link, but check the page looks right before typing", correct: false },
      { label: "Don't click — go to portal.office.com directly to check", correct: true },
    ],
    consequence: {
      headline: "You entered your credentials on a lookalike login page",
      lines: [
        { t: "cmd", text: "GET https://micros0ft-login.com/renew" },
        { t: "out", text: "Page rendered: pixel-perfect clone of the Microsoft 365 sign-in screen" },
        { t: "cmd", text: "POST /renew/collect  { user: 'matt.h@corp.com', pass: '••••••••' }" },
        { t: "alert", text: "Credentials captured and relayed live to the real Microsoft login (adversary-in-the-middle proxy)" },
        { t: "out", text: "MFA prompt intercepted and relayed — session token stolen after approval" },
        { t: "alert", text: "Attacker session established with a valid, authenticated session token" },
        { t: "cmd", text: "attacker> New-InboxRule -Name \"RSS\" -ForwardTo external -DeleteMessage $true" },
        { t: "out", text: "Hidden forwarding rule created — all future mail silently copied outward" },
        { t: "out", text: "Attacker is now browsing SharePoint, Teams chats, and shared mailboxes as you" },
      ],
      diagramStages: [
        { atLine: 3, label: "Credentials sent", stage: "connect" },
        { atLine: 5, label: "MFA token stolen", stage: "shell" },
        { atLine: 7, label: "Mailbox rule planted", stage: "stage" },
      ],
      finalStage: "exfil",
      summary: "Because the login page proxied straight to the real thing, even the MFA prompt got phished. The attacker now has a live, silent copy of every email you send and receive.",
    },
  },
  {
    id: "bec-wire",
    icon: Landmark,
    category: "Business email compromise",
    from: "David Reyes, CFO <d.reyes@corp-finance-office.com>",
    subject: "Confidential — urgent wire needed before 3pm",
    time: "2:11 PM",
    attachment: null,
    body: `I'm in meetings all afternoon and can't call. We need to close an acquisition-related payment before 3pm today or we lose the deal.

Please wire $184,500 to the account below and confirm once done. Keep this strictly between us for now — I'll explain at the all-hands.

Wells & Union Bank
Acct: 88213456   Routing: 071000288

— David`,
    redFlags: [
      "Domain is \"corp-finance-office.com\" — not the real CFO's actual company domain",
      "Explicitly avoids a phone call and asks for secrecy — both isolate you from verifying",
      "A hard deadline plus a large, unusual one-off payment is the classic BEC pattern",
    ],
    choices: [
      { label: "Send the wire before the 3pm deadline", correct: false },
      { label: "Reply to the email asking to confirm the amount", correct: false },
      { label: "Call the CFO on a number you already have on file", correct: true },
    ],
    consequence: {
      headline: "You wired funds based on an unverified request",
      lines: [
        { t: "cmd", text: "ACH/WIRE > Outbound transfer initiated: $184,500.00" },
        { t: "out", text: "Beneficiary: Wells & Union Bank, Acct 88213456" },
        { t: "alert", text: "Beneficiary account flagged post-transfer as a known mule account" },
        { t: "out", text: "Funds routed through 3 intermediary accounts within 40 minutes" },
        { t: "out", text: "Final hop: international transfer, jurisdiction with no recovery treaty" },
        { t: "alert", text: "Bank recall request filed — funds unrecoverable" },
      ],
      diagramStages: [
        { atLine: 1, label: "Wire sent", stage: "connect" },
        { atLine: 3, label: "Layered through mule accounts", stage: "stage" },
      ],
      finalStage: "exfil",
      summary: "No malware here at all — just a well-timed impersonation and a request to skip verification. By the time the real CFO was reached, the money had already moved through three accounts.",
      moneyMove: true,
    },
  },
  {
    id: "quishing",
    icon: QrCode,
    category: "QR code phishing",
    from: "Facilities Parking Team <facilities@corp.com>",
    subject: "New parking permit — scan to renew",
    time: "9:20 AM",
    attachment: { name: "2026_Parking_Permit.pdf", type: "pdf-qr" },
    body: `All staff must renew their parking permit for the new lot assignment.

Scan the QR code in the attached PDF with your phone to renew — this must be completed by Friday or your badge access to the garage will be suspended.

Facilities Team`,
    redFlags: [
      "A QR code moves the interaction to your phone, away from work security tools that would normally flag a bad link",
      "\"Badge access suspended\" pressure to make you scan quickly without checking where it leads",
      "Facilities requests like this are normally handled through the internal portal, not a scanned code",
    ],
    choices: [
      { label: "Scan the QR code with your personal phone", correct: false },
      { label: "Scan it, then log in with your work account when prompted", correct: false },
      { label: "Don't scan — check the internal parking portal directly", correct: true },
    ],
    consequence: {
      headline: "You scanned the QR code and signed in on your phone",
      lines: [
        { t: "cmd", text: "Phone browser > GET https://permit-renew-corp.io/scan?id=8841" },
        { t: "out", text: "Page rendered: company SSO login, styled to match your real portal" },
        { t: "cmd", text: "POST /auth  { user: 'matt.h', pass: '••••••••' }" },
        { t: "alert", text: "Login relayed live to real SSO — MFA push sent to your phone" },
        { t: "out", text: "You approved the push notification, assuming it was for the renewal" },
        { t: "alert", text: "Authenticated session token captured on attacker infrastructure" },
        { t: "out", text: "Session used to access corporate email from an unmanaged device" },
      ],
      diagramStages: [
        { atLine: 3, label: "Login relayed", stage: "connect" },
        { atLine: 5, label: "MFA push approved", stage: "shell" },
      ],
      finalStage: "exfil",
      summary: "Scanning moved the whole interaction onto a personal phone, outside the browser protections and link-scanning your laptop has. The MFA approval — meant to protect the account — ended up authorizing the attacker instead.",
    },
  },
  {
    id: "oauth-consent",
    icon: Shield,
    category: "OAuth consent phishing",
    from: "Priya (via DocuShare) <notifications@docushare-app.com>",
    subject: "Priya shared \"Q3 Roadmap Draft\" with you",
    time: "11:35 AM",
    attachment: null,
    linkLabel: "Open Document → grants \"DocuShare Viewer\" access to your mailbox",
    body: `Priya Nair has shared a document with you: "Q3 Roadmap Draft.pptx"

To view it, sign in with your work account and approve DocuShare's request to connect — this is a one-time step.

Open Document →`,
    redFlags: [
      "The \"Open Document\" flow is actually an OAuth consent screen asking for mailbox permissions, not a file preview",
      "Real document shares don't need to be granted \"read/send mail\" access to open",
      "The app name (\"DocuShare\") is unfamiliar and not one IT has approved",
    ],
    choices: [
      { label: "Sign in and click \"Accept\" to view the document", correct: false },
      { label: "Sign in but only skim the permissions list quickly", correct: false },
      { label: "Don't accept — ask Priya directly if she sent this", correct: true },
    ],
    consequence: {
      headline: "You granted a malicious app access to your account",
      lines: [
        { t: "cmd", text: "OAuth consent > app \"DocuShare Viewer\" requested scopes:" },
        { t: "out", text: "  Mail.Read, Mail.Send, Files.ReadWrite.All, offline_access" },
        { t: "cmd", text: "user> Accept" },
        { t: "alert", text: "Access token + refresh token issued to third-party app" },
        { t: "out", text: "App now has standing access — independent of your password" },
        { t: "alert", text: "Password reset performed as a precaution — app access remains valid" },
        { t: "out", text: "Refresh token used to silently pull mailbox contents every few minutes" },
      ],
      diagramStages: [
        { atLine: 3, label: "Consent granted", stage: "connect" },
        { atLine: 4, label: "Tokens issued", stage: "shell" },
      ],
      finalStage: "exfil",
      summary: "The scary part of consent phishing: because access is granted app-to-app, a normal password reset doesn't revoke it. The token keeps working until someone finds and removes the app directly.",
    },
  },
  {
    id: "fake-it-remote",
    icon: MonitorSmartphone,
    category: "Fake IT support",
    from: "IT Service Desk <it-helpdesk@corp-support-team.com>",
    subject: "VPN certificate expiring — remote fix needed",
    time: "3:40 PM",
    attachment: null,
    body: `Hi, this is IT — we're seeing your VPN certificate is about to expire and it needs to be fixed remotely before end of day or you'll lose VPN access.

Please install AnyDesk from anydesk.com and call us at (555) 019-2244 with the 9-digit code shown so we can connect and apply the fix.

IT Service Desk`,
    redFlags: [
      "Real IT support doesn't cold-email you asking to install third-party remote-access software",
      "You're asked to call a number in the email instead of using the known internal helpdesk line",
      "Urgency (\"before end of day\") to stop you from confirming through the actual IT channel",
    ],
    choices: [
      { label: "Install AnyDesk and call the number with your code", correct: false },
      { label: "Install AnyDesk, but don't share the code yet", correct: false },
      { label: "Don't install anything — contact IT through the known helpdesk line", correct: true },
    ],
    consequence: {
      headline: "You gave a stranger remote control of your machine",
      lines: [
        { t: "cmd", text: "AnyDesk > incoming session accepted from remote ID 847 213 590" },
        { t: "out", text: "Remote operator now has full mouse/keyboard control" },
        { t: "cmd", text: "remote-operator> opens PowerShell as Administrator" },
        { t: "alert", text: "Windows Defender exclusions added for C:\\ProgramData\\svc\\" },
        { t: "out", text: "Payload dropped and scheduled task created for persistence" },
        { t: "alert", text: "Ransomware binary launched: enumerating and encrypting mapped drives" },
        { t: "out", text: "\\\\FILESRV02\\Shared$  ...  encrypting 14,208 files" },
        { t: "alert", text: "Ransom note dropped: README_RECOVER_FILES.txt" },
      ],
      diagramStages: [
        { atLine: 1, label: "Remote control granted", stage: "connect" },
        { atLine: 4, label: "Persistence + defenses disabled", stage: "shell" },
        { atLine: 6, label: "Encrypting shared drives", stage: "stage" },
      ],
      finalStage: "encrypt",
      summary: "Handing over remote control skipped every technical safeguard at once — the \"technician\" had hands-on-keyboard access to disable defenses and launch ransomware directly, no exploit required.",
    },
  },
  {
    id: "zip-password",
    icon: FileArchive,
    category: "Malicious attachment",
    from: "Alex Kim <alex.kim.applicant@gmail.com>",
    subject: "Application — Senior Analyst role",
    time: "4:55 PM",
    attachment: { name: "Resume_AlexKim.zip", type: "zip" },
    body: `Hello,

I'm applying for the Senior Analyst role posted last week. My resume and portfolio are attached as a password-protected zip for privacy — the password is AK2026resume.

Looking forward to hearing from you.

Alex Kim`,
    redFlags: [
      "A password-protected zip stops your email scanner from ever seeing inside the file before you open it",
      "Giving the password in the same email defeats any real privacy purpose — its actual job is evading detection",
      "Unsolicited resume, generic personal email address, for a role you may not even be hiring for",
    ],
    choices: [
      { label: "Extract with the password and open the resume", correct: false },
      { label: "Extract it, but only open it in \"Protected View\"", correct: false },
      { label: "Don't open it — forward to security or delete", correct: true },
    ],
    consequence: {
      headline: "You extracted and ran a disguised executable",
      lines: [
        { t: "cmd", text: "Archive.zip [password: AK2026resume] > extracting ..." },
        { t: "out", text: "Extracted: Resume_AlexKim.pdf.exe  (icon spoofed to look like Adobe PDF)" },
        { t: "cmd", text: "C:\\Users\\matt\\Downloads> Resume_AlexKim.pdf.exe" },
        { t: "out", text: "Decoy PDF opens showing a normal-looking resume" },
        { t: "alert", text: "In the background: loader.exe launched, disabling Defender real-time protection" },
        { t: "out", text: "C2 beacon established, checking in every 60 seconds" },
        { t: "alert", text: "Ransomware module downloaded and executed" },
        { t: "out", text: "Encrypting: Desktop, Documents, and 3 mapped network drives" },
      ],
      diagramStages: [
        { atLine: 4, label: "Defenses disabled", stage: "connect" },
        { atLine: 5, label: "C2 beacon active", stage: "shell" },
        { atLine: 6, label: "Ransomware deployed", stage: "stage" },
      ],
      finalStage: "encrypt",
      summary: "The password wasn't for privacy — it was to stop your email security tools from ever scanning the file, since encrypted archives are opaque to most scanners until a human opens them.",
    },
  },
];

/* ----------------------------------------------------------------------
   NETWORK DIAGRAM
   Nodes: user machine -> corp network -> internet -> attacker infra.
   `stage` drives which hop is "hot" and what's animating along the wire.
------------------------------------------------------------------------*/
function NetworkDiagram({ stage, moneyMove, encrypt }) {
  const nodes = [
    { key: "user", label: "Your machine", icon: MonitorSmartphone },
    { key: "corp", label: "Corp network", icon: Server },
    { key: "net", label: "Internet", icon: Link2 },
    { key: "atk", label: moneyMove ? "Mule accounts" : "Attacker infra", icon: Skull },
  ];
  const stageIndex = { idle: -1, connect: 0, shell: 1, stage: 2, exfil: 3 }[stage] ?? -1;

  return (
    <div style={{ padding: "20px 8px 8px" }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", position: "relative" }}>
        {nodes.map((n, i) => {
          const Icon = n.icon;
          const active = i <= stageIndex + 1;
          const isAttacker = n.key === "atk";
          const hot = isAttacker ? stageIndex >= 2 : i <= stageIndex + 1;
          return (
            <React.Fragment key={n.key}>
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 8, width: 84, zIndex: 2 }}>
                <div
                  style={{
                    width: 52, height: 52, borderRadius: 12,
                    display: "flex", alignItems: "center", justifyContent: "center",
                    background: hot ? (isAttacker ? "rgba(255,77,77,0.15)" : "rgba(53,224,138,0.12)") : COLORS.panelAlt,
                    border: `1.5px solid ${hot ? (isAttacker ? COLORS.red : COLORS.green) : COLORS.border}`,
                    transition: "all 400ms ease",
                    boxShadow: hot && isAttacker ? "0 0 18px rgba(255,77,77,0.35)" : "none",
                  }}
                >
                  <Icon size={22} color={hot ? (isAttacker ? COLORS.red : COLORS.green) : COLORS.dim} />
                </div>
                <div style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 10.5, color: hot ? COLORS.text : COLORS.dim, textAlign: "center", lineHeight: 1.3 }}>
                  {n.label}
                </div>
              </div>
              {i < nodes.length - 1 && (
                <div style={{ flex: 1, height: 2, background: COLORS.border, position: "relative", marginBottom: 22, overflow: "visible" }}>
                  <div
                    style={{
                      position: "absolute", top: -3, left: 0, height: 8, width: 8, borderRadius: "50%",
                      background: encrypt ? COLORS.amber : COLORS.red,
                      opacity: stageIndex > i ? 1 : 0,
                      boxShadow: `0 0 10px ${encrypt ? COLORS.amber : COLORS.red}`,
                      animation: stageIndex > i ? "travel 1.1s linear infinite" : "none",
                    }}
                  />
                  <div
                    style={{
                      position: "absolute", inset: 0, background: stageIndex > i ? (encrypt ? COLORS.amber : COLORS.red) : "transparent",
                      opacity: 0.5, transition: "background 400ms ease",
                    }}
                  />
                </div>
              )}
            </React.Fragment>
          );
        })}
      </div>
      <style>{`
        @keyframes travel {
          0% { left: 0%; opacity: 0; }
          10% { opacity: 1; }
          90% { opacity: 1; }
          100% { left: 100%; opacity: 0; }
        }
      `}</style>
    </div>
  );
}

/* ----------------------------------------------------------------------
   TERMINAL PLAYBACK
------------------------------------------------------------------------*/
function Terminal({ lines, onStageChange, onDone }) {
  const [visible, setVisible] = useState(0);
  const boxRef = useRef(null);

  useEffect(() => {
    setVisible(0);
  }, [lines]);

  useEffect(() => {
    if (visible >= lines.length) {
      onDone && onDone();
      return;
    }
    const line = lines[visible];
    const delay = line.t === "alert" ? 650 : line.t === "cmd" ? 550 : 380;
    const timer = setTimeout(() => {
      setVisible((v) => v + 1);
    }, delay);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visible, lines]);

  useEffect(() => {
    if (boxRef.current) boxRef.current.scrollTop = boxRef.current.scrollHeight;
  }, [visible]);

  return (
    <div
      ref={boxRef}
      style={{
        background: "#05070a",
        border: `1px solid ${COLORS.border}`,
        borderRadius: 8,
        padding: "14px 16px",
        height: 260,
        overflowY: "auto",
        fontFamily: "'JetBrains Mono', monospace",
        fontSize: 12.5,
        lineHeight: 1.85,
      }}
    >
      {lines.slice(0, visible).map((l, i) => (
        <div
          key={i}
          style={{
            color: l.t === "alert" ? COLORS.red : l.t === "cmd" ? COLORS.blue : COLORS.dim,
            fontWeight: l.t === "alert" ? 600 : 400,
            whiteSpace: "pre-wrap",
            display: "flex", gap: 6,
          }}
        >
          <span style={{ opacity: 0.5, flexShrink: 0 }}>
            {l.t === "cmd" ? ">" : l.t === "alert" ? "!!" : " "}
          </span>
          <span>{l.text}</span>
        </div>
      ))}
      {visible < lines.length && (
        <span style={{ display: "inline-block", width: 7, height: 13, background: COLORS.green, animation: "blink 1s step-end infinite" }} />
      )}
      <style>{`@keyframes blink { 50% { opacity: 0; } }`}</style>
    </div>
  );
}

/* ----------------------------------------------------------------------
   MAIN APP
------------------------------------------------------------------------*/
export default function PhishingSimulator() {
  const [screen, setScreen] = useState("intro"); // intro | inbox | email | consequence | success | summary
  const [idx, setIdx] = useState(0);
  const [results, setResults] = useState([]); // {id, correct}
  const [diagramStage, setDiagramStage] = useState("idle");
  const [pickedLabel, setPickedLabel] = useState("");

  const scenario = SCENARIOS[idx];

  const startGame = () => {
    setResults([]);
    setIdx(0);
    setScreen("inbox");
  };

  const openEmail = () => setScreen("email");

  const choose = (choice) => {
    setPickedLabel(choice.label);
    setResults((r) => [...r, { id: scenario.id, correct: choice.correct, category: scenario.category }]);
    if (choice.correct) {
      setScreen("success");
    } else {
      setDiagramStage("idle");
      setScreen("consequence");
    }
  };

  const handleStageFromTerminal = useCallback(
    (visibleCount) => {
      const stages = scenario.consequence.diagramStages;
      let current = "idle";
      for (const s of stages) {
        if (visibleCount >= s.atLine) current = s.stage;
      }
      if (visibleCount >= scenario.consequence.lines.length - 1) current = scenario.consequence.finalStage;
      setDiagramStage(current);
    },
    [scenario]
  );

  // drive diagram stage as terminal plays by watching a synced counter
  const [termVisible, setTermVisible] = useState(0);
  useEffect(() => {
    setTermVisible(0);
    setDiagramStage("idle");
  }, [screen, idx]);
  useEffect(() => {
    handleStageFromTerminal(termVisible);
  }, [termVisible, handleStageFromTerminal]);

  const next = () => {
    if (idx + 1 < SCENARIOS.length) {
      setIdx((i) => i + 1);
      setScreen("inbox");
    } else {
      setScreen("summary");
    }
  };

  const score = results.filter((r) => r.correct).length;

  return (
    <div
      style={{
        minHeight: 640,
        background: COLORS.bg,
        color: COLORS.text,
        fontFamily: "'Inter', sans-serif",
        borderRadius: 14,
        overflow: "hidden",
        border: `1px solid ${COLORS.border}`,
      }}
    >
      <style>{fontImport}</style>

      {/* Top bar */}
      <div
        style={{
          display: "flex", alignItems: "center", justifyContent: "space-between",
          padding: "14px 22px", borderBottom: `1px solid ${COLORS.border}`, background: COLORS.panel,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{ width: 30, height: 30, borderRadius: 8, background: "rgba(53,224,138,0.12)", border: `1px solid ${COLORS.green}`, display: "flex", alignItems: "center", justifyContent: "center" }}>
            <Shield size={16} color={COLORS.green} />
          </div>
          <div style={{ fontFamily: "'Space Grotesk', sans-serif", fontWeight: 600, fontSize: 15, letterSpacing: 0.2 }}>
            INBOX ZERO<span style={{ color: COLORS.dim }}>-DAY</span>
          </div>
        </div>
        {screen !== "intro" && (
          <div style={{ display: "flex", alignItems: "center", gap: 14, fontFamily: "'JetBrains Mono', monospace", fontSize: 12, color: COLORS.dim }}>
            <span>SCENARIO {Math.min(idx + 1, SCENARIOS.length)}/{SCENARIOS.length}</span>
            <span style={{ width: 1, height: 14, background: COLORS.border }} />
            <span>CAUGHT {score}/{results.length}</span>
          </div>
        )}
      </div>

      {/* INTRO */}
      {screen === "intro" && (
        <div style={{ padding: "56px 40px", textAlign: "center", maxWidth: 620, margin: "0 auto" }}>
          <div style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12, color: COLORS.green, letterSpacing: 1.5, marginBottom: 14 }}>
            SECURITY AWARENESS SIMULATOR
          </div>
          <h1 style={{ fontFamily: "'Space Grotesk', sans-serif", fontSize: 34, fontWeight: 700, margin: "0 0 16px", lineHeight: 1.2 }}>
            Your inbox has 8 new messages.<br />One wrong click and we'll show you exactly what happens.
          </h1>
          <p style={{ color: COLORS.dim, fontSize: 15, lineHeight: 1.7, margin: "0 0 32px" }}>
            Work through a realistic inbox. Every email is a judgment call — attachments, links, "IT support," even a wire request.
            Get it wrong and you'll watch the incident play out, terminal and all. Get it right and we'll tell you exactly why it mattered.
          </p>
          <button onClick={startGame} style={primaryBtnStyle}>
            Open Inbox <ArrowRight size={16} />
          </button>
        </div>
      )}

      {/* INBOX (single email preview per scenario, opened directly) */}
      {screen === "inbox" && scenario && (
        <div style={{ padding: "40px", maxWidth: 640, margin: "0 auto" }}>
          <div style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 11, color: COLORS.dim, marginBottom: 10, letterSpacing: 0.5 }}>
            {scenario.category.toUpperCase()}
          </div>
          <div
            onClick={openEmail}
            style={{
              background: COLORS.panel, border: `1px solid ${COLORS.border}`, borderRadius: 12,
              padding: "18px 20px", cursor: "pointer", display: "flex", gap: 14, alignItems: "flex-start",
              transition: "border-color 150ms ease",
            }}
            onMouseEnter={(e) => (e.currentTarget.style.borderColor = COLORS.blue)}
            onMouseLeave={(e) => (e.currentTarget.style.borderColor = COLORS.border)}
          >
            <div style={{ width: 38, height: 38, borderRadius: 9, background: COLORS.panelAlt, display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
              <Mail size={17} color={COLORS.dim} />
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                <div style={{ fontWeight: 600, fontSize: 14.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{scenario.from}</div>
                <div style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 11.5, color: COLORS.dim, flexShrink: 0 }}>{scenario.time}</div>
              </div>
              <div style={{ fontSize: 14.5, margin: "3px 0", fontWeight: 500 }}>{scenario.subject}</div>
              <div style={{ fontSize: 13, color: COLORS.dim, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {scenario.body.split("\n")[0]}
              </div>
              {scenario.attachment && (
                <div style={{ marginTop: 8, display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11.5, color: COLORS.amber, fontFamily: "'JetBrains Mono', monospace" }}>
                  <Paperclip size={12} /> {scenario.attachment.name}
                </div>
              )}
            </div>
            <ChevronRight size={18} color={COLORS.dim} style={{ flexShrink: 0, marginTop: 4 }} />
          </div>
          <div style={{ marginTop: 18, fontSize: 12.5, color: COLORS.dim, textAlign: "center" }}>Click the message to open it.</div>
        </div>
      )}

      {/* EMAIL DETAIL + DECISION */}
      {screen === "email" && scenario && (
        <div style={{ padding: "32px 40px 40px", maxWidth: 660, margin: "0 auto" }}>
          <div style={{ borderBottom: `1px solid ${COLORS.border}`, paddingBottom: 16, marginBottom: 20 }}>
            <div style={{ fontFamily: "'Space Grotesk', sans-serif", fontSize: 19, fontWeight: 600, marginBottom: 10 }}>{scenario.subject}</div>
            <div style={{ fontSize: 13, color: COLORS.dim, fontFamily: "'JetBrains Mono', monospace" }}>From: {scenario.from}</div>
            <div style={{ fontSize: 13, color: COLORS.dim, fontFamily: "'JetBrains Mono', monospace" }}>{scenario.time}</div>
          </div>

          <div style={{ fontSize: 14.5, lineHeight: 1.75, whiteSpace: "pre-wrap", color: "#c7cfd6", marginBottom: 20 }}>
            {scenario.body}
          </div>

          {scenario.linkLabel && (
            <div style={{ display: "inline-block", padding: "10px 16px", background: "rgba(90,168,255,0.1)", border: `1px solid ${COLORS.blue}`, borderRadius: 8, color: COLORS.blue, fontSize: 13.5, fontFamily: "'JetBrains Mono', monospace", marginBottom: 20 }}>
              {scenario.linkLabel}
            </div>
          )}

          {scenario.attachment && (
            <div style={{ display: "flex", alignItems: "center", gap: 10, padding: "12px 14px", background: COLORS.panelAlt, border: `1px solid ${COLORS.border}`, borderRadius: 8, marginBottom: 24, width: "fit-content" }}>
              <Paperclip size={16} color={COLORS.amber} />
              <span style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }}>{scenario.attachment.name}</span>
            </div>
          )}

          <div style={{ marginTop: 26 }}>
            <div style={{ fontSize: 12, color: COLORS.dim, letterSpacing: 0.5, marginBottom: 12, fontFamily: "'JetBrains Mono', monospace" }}>
              WHAT DO YOU DO?
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {scenario.choices.map((c, i) => (
                <button key={i} onClick={() => choose(c)} style={choiceBtnStyle}>
                  {c.label}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* CONSEQUENCE PLAYBACK */}
      {screen === "consequence" && scenario && (
        <div style={{ padding: "30px 40px 36px", maxWidth: 680, margin: "0 auto" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
            <XCircle size={20} color={COLORS.red} />
            <span style={{ fontFamily: "'Space Grotesk', sans-serif", fontSize: 19, fontWeight: 700, color: COLORS.red }}>
              {scenario.consequence.headline}
            </span>
          </div>
          <div style={{ fontSize: 13, color: COLORS.dim, marginBottom: 18, fontFamily: "'JetBrains Mono', monospace" }}>
            You chose: "{pickedLabel}"
          </div>

          <NetworkDiagram stage={diagramStage} moneyMove={scenario.consequence.moneyMove} encrypt={scenario.consequence.finalStage === "encrypt"} />

          <div style={{ marginTop: 8 }}>
            <Terminal
              lines={scenario.consequence.lines}
              onStageChange={() => {}}
              onDone={() => {}}
            />
          </div>
          <TerminalTracker lines={scenario.consequence.lines} onTick={setTermVisible} />

          <div style={{ marginTop: 22, padding: "16px 18px", background: "rgba(255,77,77,0.06)", border: `1px solid rgba(255,77,77,0.35)`, borderRadius: 10 }}>
            <div style={{ fontSize: 13.5, lineHeight: 1.7, color: "#e8c8c8" }}>{scenario.consequence.summary}</div>
          </div>

          <div style={{ marginTop: 18 }}>
            <div style={{ fontSize: 12, color: COLORS.dim, letterSpacing: 0.5, marginBottom: 10, fontFamily: "'JetBrains Mono', monospace" }}>
              RED FLAGS THAT WERE IN THE EMAIL
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {scenario.redFlags.map((f, i) => (
                <div key={i} style={{ display: "flex", gap: 8, fontSize: 13.5, color: "#c7cfd6", lineHeight: 1.5 }}>
                  <Flag size={14} color={COLORS.amber} style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>{f}</span>
                </div>
              ))}
            </div>
          </div>

          <button onClick={next} style={{ ...primaryBtnStyle, marginTop: 26 }}>
            {idx + 1 < SCENARIOS.length ? "Next email" : "See results"} <ArrowRight size={16} />
          </button>
        </div>
      )}

      {/* SUCCESS */}
      {screen === "success" && scenario && (
        <div style={{ padding: "48px 40px", maxWidth: 620, margin: "0 auto", textAlign: "center" }}>
          <div style={{ width: 56, height: 56, borderRadius: 14, background: "rgba(53,224,138,0.12)", border: `1px solid ${COLORS.green}`, display: "flex", alignItems: "center", justifyContent: "center", margin: "0 auto 18px" }}>
            <CheckCircle2 size={26} color={COLORS.green} />
          </div>
          <div style={{ fontFamily: "'Space Grotesk', sans-serif", fontSize: 22, fontWeight: 700, marginBottom: 10, color: COLORS.green }}>
            Good catch.
          </div>
          <div style={{ fontSize: 14.5, color: COLORS.dim, marginBottom: 24, lineHeight: 1.6 }}>
            You chose: "{pickedLabel}"
          </div>
          <div style={{ textAlign: "left", background: COLORS.panel, border: `1px solid ${COLORS.border}`, borderRadius: 10, padding: "16px 18px" }}>
            <div style={{ fontSize: 12, color: COLORS.dim, letterSpacing: 0.5, marginBottom: 10, fontFamily: "'JetBrains Mono', monospace" }}>
              WHAT GAVE IT AWAY
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {scenario.redFlags.map((f, i) => (
                <div key={i} style={{ display: "flex", gap: 8, fontSize: 13.5, color: "#c7cfd6", lineHeight: 1.5 }}>
                  <Flag size={14} color={COLORS.green} style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>{f}</span>
                </div>
              ))}
            </div>
          </div>
          <button onClick={next} style={{ ...primaryBtnStyle, marginTop: 24 }}>
            {idx + 1 < SCENARIOS.length ? "Next email" : "See results"} <ArrowRight size={16} />
          </button>
        </div>
      )}

      {/* SUMMARY */}
      {screen === "summary" && (
        <div style={{ padding: "48px 40px", maxWidth: 620, margin: "0 auto", textAlign: "center" }}>
          <div style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12, color: COLORS.dim, letterSpacing: 1.5, marginBottom: 10 }}>
            SIMULATION COMPLETE
          </div>
          <div style={{ fontFamily: "'Space Grotesk', sans-serif", fontSize: 44, fontWeight: 700, marginBottom: 6, color: score === SCENARIOS.length ? COLORS.green : score >= SCENARIOS.length / 2 ? COLORS.amber : COLORS.red }}>
            {score} / {SCENARIOS.length}
          </div>
          <div style={{ fontSize: 14.5, color: COLORS.dim, marginBottom: 30 }}>emails handled safely</div>

          <div style={{ display: "flex", flexDirection: "column", gap: 8, textAlign: "left", marginBottom: 28 }}>
            {results.map((r, i) => (
              <div key={i} style={{ display: "flex", alignItems: "center", gap: 10, padding: "10px 14px", background: COLORS.panel, border: `1px solid ${COLORS.border}`, borderRadius: 8 }}>
                {r.correct ? <CheckCircle2 size={16} color={COLORS.green} /> : <XCircle size={16} color={COLORS.red} />}
                <span style={{ fontSize: 13.5 }}>{SCENARIOS[i].subject}</span>
                <span style={{ marginLeft: "auto", fontSize: 11.5, color: COLORS.dim, fontFamily: "'JetBrains Mono', monospace" }}>{r.category}</span>
              </div>
            ))}
          </div>

          <button onClick={startGame} style={primaryBtnStyle}>
            <RotateCcw size={16} /> Run it again
          </button>
        </div>
      )}
    </div>
  );
}

/* Small helper: mirrors the Terminal's internal reveal count up to the
   parent so the network diagram can stay in sync without prop-drilling
   a shared timer. */
function TerminalTracker({ lines, onTick }) {
  useEffect(() => {
    let cancelled = false;
    let visible = 0;
    onTick(0);
    function step() {
      if (cancelled || visible >= lines.length) return;
      const line = lines[visible];
      const delay = line.t === "alert" ? 650 : line.t === "cmd" ? 550 : 380;
      setTimeout(() => {
        if (cancelled) return;
        visible += 1;
        onTick(visible);
        step();
      }, delay);
    }
    step();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lines]);
  return null;
}

const primaryBtnStyle = {
  display: "inline-flex", alignItems: "center", gap: 8,
  background: COLORS.green, color: "#06120b", border: "none",
  borderRadius: 9, padding: "12px 22px", fontSize: 14.5, fontWeight: 600,
  cursor: "pointer", fontFamily: "'Inter', sans-serif",
};

const choiceBtnStyle = {
  textAlign: "left", padding: "13px 16px", borderRadius: 9,
  background: COLORS.panel, border: `1px solid ${COLORS.border}`,
  color: COLORS.text, fontSize: 14, cursor: "pointer",
  fontFamily: "'Inter', sans-serif", transition: "border-color 150ms ease, background 150ms ease",
};
