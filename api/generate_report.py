import datetime
import os
import sqlite3
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

DB = "file:/home/cowrie/attacks.db?mode=ro"
OUT_DIR = "/home/soc/dashboard/reports"
os.makedirs(OUT_DIR, exist_ok=True)
TODAY = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
OUT_PDF = os.path.join(OUT_DIR, f"honeypot_report_{TODAY}.pdf")

def main():
    con = sqlite3.connect(DB, uri=True, timeout=10)
    total_events, unique_ips, sessions, commands = con.execute("""
        SELECT COUNT(*),
               COUNT(DISTINCT src_ip),
               SUM(eventid='cowrie.session.connect'),
               SUM(eventid='cowrie.command.input')
        FROM events
    """).fetchone()

    proto_rows = con.execute(
        "SELECT COALESCE(json_extract(raw,'$.protocol'),'ssh'), COUNT(*) FROM events GROUP BY 1 ORDER BY 2 DESC"
    ).fetchall()

    top_users = con.execute(
        "SELECT username, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips FROM events "
        "WHERE username IS NOT NULL AND username != '' GROUP BY username ORDER BY n DESC LIMIT 8"
    ).fetchall()

    top_pass = con.execute(
        "SELECT password, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips FROM events "
        "WHERE password IS NOT NULL AND password != '' GROUP BY password ORDER BY n DESC LIMIT 8"
    ).fetchall()

    # MITRE ATT&CK Rules counts
    t1110 = con.execute("SELECT COUNT(*) FROM events WHERE eventid LIKE 'cowrie.login.%'").fetchone()[0]
    t1078 = con.execute("SELECT COUNT(*) FROM events WHERE eventid='cowrie.login.success' AND username IN ('root','admin','ubuntu','support','pi','user')").fetchone()[0]
    t1082 = con.execute("SELECT COUNT(*) FROM events WHERE eventid='cowrie.command.input' AND (command LIKE '%uname%' OR command LIKE '%cat /proc%' OR command LIKE '%lscpu%' OR command LIKE '%whoami%')").fetchone()[0]
    t1059 = commands or 0
    t1105 = con.execute("SELECT COUNT(*) FROM events WHERE eventid LIKE 'cowrie.session.file_%'").fetchone()[0]
    t1090 = con.execute("SELECT COUNT(*) FROM events WHERE eventid='cowrie.direct-tcpip.request'").fetchone()[0]
    con.close()

    styles = getSampleStyleSheet()
    title_st = ParagraphStyle("Title2", parent=styles["Title"], textColor=colors.HexColor("#0f172a"))
    h2_st = ParagraphStyle("H2", parent=styles["Heading2"], textColor=colors.HexColor("#0284c7"), spaceBefore=12)

    doc = SimpleDocTemplate(OUT_PDF, pagesize=A4, title=f"Honeypot Daily Report {TODAY}")
    story = [
        Paragraph(f"Honeypot Threat Intelligence Report — {TODAY}", title_st),
        Paragraph("Server: Contabo EU (77.216.250.54) | Protocols: SSH (22), Telnet (23), FTP (21), MySQL (3306)", styles["Normal"]),
        Spacer(1, 14),

        Paragraph("1. Executive Summary (Cowrie SQLite)", h2_st),
    ]

    kpi = Table([
        ["Total Events", "Unique IPs", "Sessions", "Commands"],
        [f"{total_events:,}", f"{unique_ips:,}", f"{sessions or 0:,}", f"{commands or 0:,}"],
    ], colWidths=[115, 115, 115, 115])
    kpi.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 1), (-1, 1), 14),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))
    story += [kpi, Spacer(1, 10)]

    story.append(Paragraph("2. Protocol Breakdown (Cowrie)", h2_st))
    p_data = [["Protocol", "Events"]] + [[p, f"{c:,}"] for p, c in proto_rows]
    p_tbl = Table(p_data, colWidths=[230, 230])
    p_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0284c7")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [p_tbl, Spacer(1, 10)]

    story.append(Paragraph("3. MITRE ATT&CK Observed Mapping", h2_st))
    mitre_data = [
        ["Technique ID", "Name", "Tactic", "Hits"],
        ["T1595", "Active Scanning", "Reconnaissance", f"{sessions or 0:,}"],
        ["T1110", "Brute Force", "Credential Access", f"{t1110:,}"],
        ["T1078.001", "Default Accounts (login accepted)", "Initial Access", f"{t1078:,}"],
        ["T1082", "System Information Discovery", "Discovery", f"{t1082:,}"],
        ["T1059.004", "Unix Shell Execution", "Execution", f"{t1059:,}"],
        ["T1105", "Ingress Tool Transfer (Files)", "Command & Control", f"{t1105:,}"],
        ["T1090 / T1572", "Proxy / Protocol Tunneling", "Command & Control", f"{t1090:,}"],
    ]
    m_tbl = Table(mitre_data, colWidths=[85, 185, 120, 70])
    m_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story += [m_tbl, Spacer(1, 10)]

    story.append(Paragraph("4. Top Usernames & Passwords", h2_st))
    up_data = [["Username", "Attempts (IPs)", "Password", "Attempts (IPs)"]]
    for i in range(max(len(top_users), len(top_pass))):
        u = top_users[i] if i < len(top_users) else ("-", 0, 0)
        pw = top_pass[i] if i < len(top_pass) else ("-", 0, 0)
        up_data.append([u[0], f"{u[1]:,} ({u[2]})", pw[0], f"{pw[1]:,} ({pw[2]})"])
    up_tbl = Table(up_data, colWidths=[115, 115, 115, 115])
    up_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0284c7")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story += [up_tbl, Spacer(1, 12)]
    story.append(Paragraph(
        "Note: Cowrie accepts most credentials by default so 'login accepted' indicates entry into the fake shell, not a real password breach.",
        styles["Italic"],
    ))

    doc.build(story)
    print(f"PDF generated: {OUT_PDF}")

if __name__ == "__main__":
    main()
