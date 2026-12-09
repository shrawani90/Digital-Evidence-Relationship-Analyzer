#!/usr/bin/env python3
"""
Pure-Python stdlib vector PDF 1.4 generator for the
Digital Evidence Relationship Analyzer — Project Overview & Technical Guide.

Generates a clean, multi-page A4 PDF with crisp typography, section banners,
structured tables, bullet lists, and page footers with zero third-party dependencies.
"""

import sys
import textwrap
import zlib
from datetime import datetime, timezone

PAGE_W = 595.28  # A4 width in points
PAGE_H = 841.89  # A4 height in points
MARGIN_X = 44.0
CONTENT_W = PAGE_W - 2 * MARGIN_X
BOTTOM_Y = 56.0


def pdf_escape(text: str) -> str:
    # Keep strictly Latin-1/ASCII printable characters for standard Type1 Helvetica/Courier fonts
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u00b7": "|",
        "\u207a": "+",
        "\u00b3": "^3",
        "\u2192": "->",
        "\u2261": "===",
        "\u2208": "in",
        "\u00d7": "x",
        "\u2713": "OK",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    safe = text.encode("latin-1", errors="ignore").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class PDFBuilder:
    def __init__(self, title: str, generated_date: str):
        self.title = title
        self.generated_date = generated_date
        self.pages: list[list[str]] = []
        self.y = PAGE_H - 52.0
        self.new_page(is_cover=True)

    def new_page(self, is_cover: bool = False):
        self.pages.append([])
        if is_cover:
            self.y = PAGE_H - 42.0
        else:
            # Subtle running header on continuation pages
            self._cmd(
                f"0.08 0.12 0.20 rg 0 {PAGE_H - 34:.2f} {PAGE_W:.2f} 34 re f"
            )
            self._text(
                MARGIN_X,
                PAGE_H - 22,
                "Digital Evidence Relationship Analyzer  |  Project Overview & Architecture Guide",
                font="F2",
                size=8.5,
                color=(0.78, 0.85, 0.96),
            )
            self.y = PAGE_H - 58.0

    def _cmd(self, s: str):
        self.pages[-1].append(s)

    def _text(self, x: float, y: float, text: str, font: str = "F1", size: float = 10.0, color=(0.12, 0.16, 0.23)):
        r, g, b = color
        self._cmd(f"BT /{font} {size:.1f} Tf {r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {y:.2f} Td ({pdf_escape(text)}) Tj ET")

    def ensure_space(self, needed: float):
        if self.y - needed < BOTTOM_Y:
            self.new_page(is_cover=False)

    def draw_cover_banner(self, main_title: str, subtitle: str, meta_line: str):
        banner_h = 112.0
        top_y = PAGE_H
        rect_y = top_y - banner_h
        # Deep navy banner + indigo bottom accent stripe
        self._cmd(f"0.05 0.08 0.15 rg 0 {rect_y:.2f} {PAGE_W:.2f} {banner_h:.2f} re f")
        self._cmd(f"0.31 0.27 0.90 rg 0 {rect_y:.2f} {PAGE_W:.2f} 4 re f")

        self._text(MARGIN_X, top_y - 34, "PROJECT DOCUMENTATION & TECHNICAL OVERVIEW", font="F2", size=8.5, color=(0.56, 0.65, 0.98))
        self._text(MARGIN_X, top_y - 60, main_title, font="F2", size=20.0, color=(1.0, 1.0, 1.0))
        self._text(MARGIN_X, top_y - 80, subtitle, font="F1", size=10.5, color=(0.82, 0.87, 0.95))
        self._text(MARGIN_X, top_y - 98, meta_line, font="F3", size=8.5, color=(0.62, 0.72, 0.86))

        self.y = rect_y - 24.0

    def draw_section_heading(self, number: str, heading: str):
        self.ensure_space(42.0)
        self.y -= 6.0
        # Indigo left accent pill + subtle rule
        self._cmd(f"0.31 0.27 0.90 rg {MARGIN_X:.2f} {self.y - 4:.2f} 4 16 re f")
        self._text(MARGIN_X + 11, self.y, f"{number}  {heading}", font="F2", size=13.0, color=(0.08, 0.12, 0.22))
        self._cmd(f"0.84 0.88 0.93 RG 0.8 w {MARGIN_X:.2f} {self.y - 8:.2f} m {PAGE_W - MARGIN_X:.2f} {self.y - 8:.2f} l S")
        self.y -= 24.0

    def draw_subheading(self, title: str):
        self.ensure_space(24.0)
        self._text(MARGIN_X, self.y, title, font="F2", size=10.5, color=(0.18, 0.25, 0.55))
        self.y -= 15.0

    def draw_paragraph(self, text: str, size: float = 9.5, indent: float = 0.0, color=(0.16, 0.20, 0.28)):
        max_chars = int((CONTENT_W - indent) / (size * 0.50))
        lines = textwrap.wrap(text, width=max(30, max_chars))
        line_h = size + 4.2
        self.ensure_space(len(lines) * line_h + 6.0)
        for ln in lines:
            self._text(MARGIN_X + indent, self.y, ln, font="F1", size=size, color=color)
            self.y -= line_h
        self.y -= 4.0

    def draw_bullet(self, lead: str, body: str, size: float = 9.2):
        full = f"{lead}: {body}" if lead else body
        max_chars = int((CONTENT_W - 14.0) / (size * 0.50))
        lines = textwrap.wrap(full, width=max(32, max_chars))
        line_h = size + 3.8
        self.ensure_space(len(lines) * line_h + 4.0)

        # Draw small square bullet
        self._cmd(f"0.31 0.27 0.90 rg {MARGIN_X + 2:.2f} {self.y + 2.2:.2f} 3.5 3.5 re f")
        for idx, ln in enumerate(lines):
            if idx == 0 and lead and ln.startswith(lead + ":"):
                prefix = lead + ":"
                rest = ln[len(prefix):]
                self._text(MARGIN_X + 11, self.y, prefix, font="F2", size=size, color=(0.10, 0.14, 0.24))
                offset = len(prefix) * (size * 0.53) + 2.5
                if rest.strip():
                    self._text(MARGIN_X + 11 + offset, self.y, rest, font="F1", size=size, color=(0.18, 0.23, 0.31))
            else:
                self._text(MARGIN_X + 11, self.y, ln, font="F1", size=size, color=(0.18, 0.23, 0.31))
            self.y -= line_h
        self.y -= 2.5

    def draw_callout(self, title: str, body: str):
        max_chars = int((CONTENT_W - 24.0) / 4.6)
        lines = textwrap.wrap(body, width=max(35, max_chars))
        box_h = 26.0 + len(lines) * 13.0
        self.ensure_space(box_h + 10.0)

        top_y = self.y + 8.0
        bot_y = top_y - box_h
        self._cmd(f"0.94 0.96 0.99 rg {MARGIN_X:.2f} {bot_y:.2f} {CONTENT_W:.2f} {box_h:.2f} re f")
        self._cmd(f"0.31 0.27 0.90 rg {MARGIN_X:.2f} {bot_y:.2f} 3.5 {box_h:.2f} re f")
        self._cmd(f"0.82 0.87 0.95 RG 0.6 w {MARGIN_X:.2f} {bot_y:.2f} {CONTENT_W:.2f} {box_h:.2f} re S")

        self._text(MARGIN_X + 12, top_y - 16, title, font="F2", size=9.5, color=(0.14, 0.20, 0.45))
        cur_y = top_y - 31.0
        for ln in lines:
            self._text(MARGIN_X + 12, cur_y, ln, font="F1", size=9.0, color=(0.18, 0.23, 0.31))
            cur_y -= 13.0
        self.y = bot_y - 14.0

    def draw_table(self, headers: list[str], rows: list[list[str]], col_widths: list[float]):
        # Draw header row
        self.ensure_space(48.0)
        hdr_h = 20.0
        top_y = self.y + 6.0
        bot_y = top_y - hdr_h
        self._cmd(f"0.09 0.14 0.24 rg {MARGIN_X:.2f} {bot_y:.2f} {CONTENT_W:.2f} {hdr_h:.2f} re f")
        x = MARGIN_X + 6.0
        for h, w in zip(headers, col_widths):
            self._text(x, bot_y + 6.5, h, font="F2", size=8.5, color=(1.0, 1.0, 1.0))
            x += w
        self.y = bot_y

        for r_idx, row in enumerate(rows):
            wrapped_cols = []
            max_lines = 1
            for cell, w in zip(row, col_widths):
                chars = max(10, int((w - 10.0) / 4.5))
                w_lines = textwrap.wrap(cell, width=chars) or [""]
                wrapped_cols.append(w_lines)
                max_lines = max(max_lines, len(w_lines))

            row_h = max_lines * 11.8 + 8.0
            if self.y - row_h < BOTTOM_Y:
                self.new_page(is_cover=False)
                # Repeat table header on new page
                top_y = self.y + 6.0
                bot_y = top_y - hdr_h
                self._cmd(f"0.09 0.14 0.24 rg {MARGIN_X:.2f} {bot_y:.2f} {CONTENT_W:.2f} {hdr_h:.2f} re f")
                xh = MARGIN_X + 6.0
                for h, w in zip(headers, col_widths):
                    self._text(xh, bot_y + 6.5, h, font="F2", size=8.5, color=(1.0, 1.0, 1.0))
                    xh += w
                self.y = bot_y

            row_bot = self.y - row_h
            bg = (0.97, 0.98, 0.995) if r_idx % 2 == 1 else (1.0, 1.0, 1.0)
            self._cmd(f"{bg[0]:.3f} {bg[1]:.3f} {bg[2]:.3f} rg {MARGIN_X:.2f} {row_bot:.2f} {CONTENT_W:.2f} {row_h:.2f} re f")
            self._cmd(f"0.87 0.90 0.94 RG 0.5 w {MARGIN_X:.2f} {row_bot:.2f} {CONTENT_W:.2f} {row_h:.2f} re S")

            xc = MARGIN_X + 6.0
            for c_idx, (w_lines, w) in enumerate(zip(wrapped_cols, col_widths)):
                font = "F2" if c_idx == 0 else "F1"
                color = (0.10, 0.15, 0.26) if c_idx == 0 else (0.20, 0.25, 0.33)
                cy = self.y - 12.5
                for ln in w_lines:
                    self._text(xc, cy, ln, font=font, size=8.4, color=color)
                    cy -= 11.8
                xc += w
            self.y = row_bot
        self.y -= 14.0

    def finalize_bytes(self) -> bytes:
        total_pages = len(self.pages)
        for idx, page_cmds in enumerate(self.pages, start=1):
            page_cmds.append(f"0.85 0.88 0.93 RG 0.6 w {MARGIN_X:.2f} 38 m {PAGE_W - MARGIN_X:.2f} 38 l S")
            footer_left = f"Digital Evidence Relationship Analyzer  |  Generated {self.generated_date}"
            footer_right = f"Page {idx} of {total_pages}"
            page_cmds.append(
                f"BT /F1 8.0 Tf 0.42 0.48 0.58 rg {MARGIN_X:.2f} 24 Td ({pdf_escape(footer_left)}) Tj ET"
            )
            page_cmds.append(
                f"BT /F2 8.0 Tf 0.30 0.36 0.46 rg {PAGE_W - MARGIN_X - 48:.2f} 24 Td ({pdf_escape(footer_right)}) Tj ET"
            )

        # Assemble valid PDF 1.4 object table
        objects: list[bytes] = []

        def add_obj(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        font_f1 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        font_f2 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        font_f3 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

        # Placeholder for Pages object (assigned ID 4)
        pages_obj_num = add_obj(b"")
        page_obj_nums: list[int] = []

        for page_cmds in self.pages:
            stream_data = "\n".join(page_cmds).encode("latin-1")
            compressed = zlib.compress(stream_data)
            content_num = add_obj(
                f"<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + compressed
                + b"\nendstream"
            )
            page_num = add_obj(
                (
                    f"<< /Type /Page /Parent {pages_obj_num} 0 R "
                    f"/MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                    f"/Resources << /Font << /F1 {font_f1} 0 R /F2 {font_f2} 0 R /F3 {font_f3} 0 R >> >> "
                    f"/Contents {content_num} 0 R >>"
                ).encode("ascii")
            )
            page_obj_nums.append(page_num)

        kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)
        objects[pages_obj_num - 1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_nums)} >>".encode("ascii")

        catalog_num = add_obj(f"<< /Type /Catalog /Pages {pages_obj_num} 0 R >>".encode("ascii"))
        info_num = add_obj(
            (
                f"<< /Title ({pdf_escape(self.title)}) "
                f"/Subject (Complete Architecture, Features, DSCT Units 1-6, Security & Testing Overview) "
                f"/Creator (Digital Evidence Relationship Analyzer) >>"
            ).encode("latin-1")
        )

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_num} 0 R /Info {info_num} 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def build_project_overview_pdf() -> bytes:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d UTC")
    pdf = PDFBuilder(
        title="Digital Evidence Relationship Analyzer - Project Overview",
        generated_date=today,
    )

    # === PAGE 1: EXECUTIVE OVERVIEW & STACK ===
    pdf.draw_cover_banner(
        "Digital Evidence Relationship Analyzer",
        "Mathematical Cyber Forensics Platform powered by DSCT (Units 1-6), SQLite n-ary Relations & AI",
        f"Full-Stack Project Documentation  |  Port 3000  |  Generated {today}",
    )

    pdf.draw_section_heading("01", "Project Purpose & Executive Summary")
    pdf.draw_paragraph(
        "The Digital Evidence Relationship Analyzer (DERA) is a full-stack digital investigation and cyber forensics "
        "web application that transforms unstructured incident reports, logs, and entity-relationship data into "
        "mathematically verifiable forensic graphs. Every investigation is backed by deterministic Discrete Structures "
        "& Computability Theory (DSCT Units 1-6), persistent SQLite Codd n-ary relations, optional Firebase Firestore "
        "cloud synchronization, role-based access control (RBAC) with audit logging, and server-side AI assistance."
    )
    pdf.draw_callout(
        "Core Design Principle: Deterministic Proof + Fact-Grounded AI",
        "All mathematical conclusions (Roy-Warshall transitive closure R+, set partitions, NFA-to-DFA traces, Regex IOC "
        "matches, CFG parse trees, PDA stack validation, and SQL WITH RECURSIVE proofs) are computed deterministically "
        "in Python and SQLite. AI components strictly explain, scan, and synthesize grounded evidence without ever "
        "overriding deterministic verdicts."
    )

    pdf.draw_section_heading("02", "Technology Stack & System Architecture")
    pdf.draw_table(
        ["Layer", "Technologies", "Role in Project"],
        [
            [
                "Frontend SPA",
                "React 19, TypeScript, Vite 8, Tailwind CSS v4, Lucide Icons, Motion",
                "Responsive forensic dashboard, interactive SVG Evidence Graph canvas, DSCT Unit 1-6 visualizers, case intake/scanner UI, Vera companion, and audit log drawer.",
            ],
            [
                "Backend Server",
                "Node.js, Express 4, tsx (server.ts on port 3000)",
                "REST API gateway, session auth & RBAC enforcement, rate limiting, email verification & case report delivery, server-side Gemini proxy, and Python bridge.",
            ],
            [
                "DSCT & DB Engine",
                "Python 3 (server/dsct_engine.py, server/db.py, server/doc_extract.py)",
                "Deterministic DSCT Units 1-6 algorithms, SQLite relational n-ary schema + recursive CTEs, and safe in-memory DOCX/ODT/PDF document text extraction.",
            ],
            [
                "AI & Fallback",
                "@google/genai (gemini-4-hydrogen) + deterministicCaseScanner.ts",
                "Server-side multimodal case document scanning (PDF, Office, images, text), fact-grounded AI Lab, Vera companion, and automatic HTTP 429 deterministic fallback.",
            ],
            [
                "Cloud & Email",
                "Firebase Firestore (firestore.rules) & Nodemailer / SMTP",
                "Optional cloud persistence sync with validated security rules, transactional email verification (single-use hashed tokens), and audited case report delivery.",
            ],
        ],
        [95.0, 155.0, CONTENT_W - 250.0],
    )

    # === PAGE 2: CORE WORKSPACE & CASE INTAKE ===
    pdf.draw_section_heading("03", "Core Workspace Views & Case Management")

    pdf.draw_subheading("Interactive Evidence Graph Canvas (GraphView.tsx)")
    pdf.draw_bullet("Directed Entity Graph", "Visualizes 6 forensic entity types (Person, Device, File, Account, Event, IP) with directed action edges, timestamps, and confidence scores.")
    pdf.draw_bullet("Multi-Hop Reachability (R+)", "Overlays Roy-Warshall transitive closure links (+2 to +5 hops) with clean edge label spacing, shortest-path tracing, and node focus filtering.")
    pdf.draw_bullet("DSCT Graph Integration", "Links active DSCT Units 1-6 directly to optional graph highlights (equivalence clusters, Warshall paths, automata steps, and Regex IOC node matches).")
    pdf.draw_bullet("Ergonomics & Vera Clearance", "Responsive zoom framing and collapsible floating Vera companion ensure lower nodes and labels stay readable in narrow viewports.")

    pdf.draw_subheading("Document-Driven Case Report Intake & Scanner (CaseDocumentIntake.tsx)")
    pdf.draw_bullet("3-Step Pipeline", "1) Upload a file (PDF, DOCX, ODT, PNG/JPG/WEBP/GIF, TXT/MD/CSV/JSON/LOG/EML up to 10 MB) or paste a written official case history -> 2) Scan, Check & Refine -> 3) Build Evidence Graph.")
    pdf.draw_bullet("Automated Verification", "Extracts title, incident type, executive summary, entities, directed causal links, chronology, verification checks, evidence gaps, raw IOC logs, and instant DSCT Warshall/Regex previews.")
    pdf.draw_bullet("Resilient HTTP 429 Fallback", "If Gemini hits a temporary rate limit / quota cap (HTTP 429), the server automatically extracts embedded PDF/Office/text content safely in memory and runs deterministic entity, relation, timeline, and IOC extraction with a clear non-blocking status banner.")

    pdf.draw_subheading("Case Switching, Search, Snapshots & Demo Seed (CaseDashboardModal.tsx)")
    pdf.draw_bullet("Search & Filtering", "Instant search across case title, summary, and ID plus category/template filters inside the case switcher without cluttering the header.")
    pdf.draw_bullet("Lifecycle & Protection", "Create, clone, and delete cases with strict server-side RBAC enforcement and last-case deletion protection so the workspace is never left empty.")
    pdf.draw_bullet("Audited JSON & CSV Exports", "Export active case snapshots in structured JSON (metadata, entities, relations, DSCT context) or spreadsheet-ready CSV with RFC-4180 escaping, logged to SQLite.")
    pdf.draw_bullet("Safe Demo Seed / Reset", "Investigator/Admin action that restores canonical sample forensic cases (DarkVault, Ransomware, Crypto) while preserving custom user-created cases.")

    pdf.draw_subheading("Evidence Database & SQLite n-ary Relations (EvidenceDatabase.tsx, DatabaseSchemaView.tsx)")
    pdf.draw_bullet("Codd n-ary Schema", "Stores edges(case_id, src, rel, dst, t, w, source_file, added_at) in SQLite with FOREIGN KEY, CHECK, and UNIQUE constraints.")
    pdf.draw_bullet("SQL vs. Warshall Proof", "Executes SQL WITH RECURSIVE fixed-point transitive closure and mathematically proves E_SQL === E_Warshall alongside B-Tree index benchmarks.")

    # === PAGE 3: DSCT UNITS 1-6 ===
    pdf.draw_section_heading("04", "DSCT Mathematical Forensics Engine (Units 1-6)")
    pdf.draw_paragraph(
        "Accessible via the compact DSCT Modules (U1-U6) dropdown in the header, each module runs live Python "
        "computations on the active forensic case in server/dsct_engine.py:"
    )

    pdf.draw_table(
        ["Unit", "Module & UI Component", "Mathematical Capability & Forensic Application"],
        [
            [
                "Unit 1",
                "Set Theory\n(SetTheoryView.tsx)",
                "Partitions universe U into 6 disjoint entity sets (People, Devices, Files, Accounts, Events, IPs), verifies partition axioms, and computes 3-set Principle of Inclusion-Exclusion (PIE).",
            ],
            [
                "Unit 2",
                "Relations & Functions\n(RelationsFunctionsView.tsx)",
                "Step-by-step Roy-Warshall matrices W0..Wn with pivot vertex k; Relation Property Prover (reflexive, symmetric, antisymmetric, transitive with exact failure witnesses); Alias Equivalence classes; happened_before Poset; Boolean composition R o S; Quotient Set V/R; owner(file)->person injectivity/surjectivity/bijectivity; O(n^3) scaling benchmarks.",
            ],
            [
                "Unit 3",
                "Finite Automata\n(AutomataView.tsx)",
                "Models multi-stage cyber attack patterns as an NFA, converts to an equivalent DFA via Subset Construction, and traces deterministic state transitions over alphabet {s, a, l, e, x}.",
            ],
            [
                "Unit 4",
                "Regex Log Forensics\n(RegexForensicsView.tsx)",
                "Deterministic regular-expression extraction of IPv4 addresses, SHA-256/MD5 hashes, emails, Unix/Windows file paths, and ISO-8601 timestamps from raw case logs with graph highlighting.",
            ],
            [
                "Unit 5",
                "Context-Free Grammars\n(CfgParseTreeView.tsx)",
                "Applies formal CFG production rules to parse structured forensic log lines and render interactive hierarchical derivation / parse trees.",
            ],
            [
                "Unit 6",
                "Pushdown Automata\n(PdaView.tsx)",
                "Simulates LIFO stack transitions to validate nested forensic payloads ({ [ ( ... ) ] }) that regular languages and DFAs cannot recognize, highlighting stack traces step-by-step.",
            ],
        ],
        [52.0, 128.0, CONTENT_W - 180.0],
    )

    # === PAGE 4: AI, VERA, SECURITY, RBAC & TESTS ===
    pdf.draw_section_heading("05", "Server-Side AI Lab & Vera Forensic Companion")
    pdf.draw_bullet("Fact-Grounded AI Assistant (AiAssistantPanel.tsx)", "Generates Case Investigation Briefs, Hybrid AI + Deterministic DSCT triage summaries, and plain-English DSCT mathematical explanations, strictly separating observed evidence from analytical hypotheses.")
    pdf.draw_bullet("Vera Companion (CharacterBuddy.tsx)", "Collapsible context-aware floating helper that understands the active tab, selected node, highlighted path, user role, and live DSCT outputs to explain what is happening on screen.")

    pdf.draw_section_heading("06", "Authentication, RBAC, Audit Trail & Security")
    pdf.draw_bullet("Session Auth & Role Switching", "Scrypt password hashing, 5-rule password complexity policy, Bearer + secure HttpOnly cookie sessions with revocation, and quick demo role switching (Guest, Viewer, Investigator, Admin).")
    pdf.draw_bullet("Server-Enforced RBAC (HTTP 403)", "Viewer and Guest sessions are strictly read-only; write operations (create/edit/delete cases, demo seed, SQLite mutations, email report delivery) are blocked on the server with HTTP 403 and logged.")
    pdf.draw_bullet("Rate Limiting (HTTP 429)", "Login lockout protection, per-IP document scan throttling, email resend cooldowns, and AI endpoint safeguards protect backend resources.")
    pdf.draw_bullet("Email Verification & Audit Log", "Single-use hashed verification tokens with expiration/rotation, plus a filterable SQLite Audit & Delivery Log drawer tracking actor, action, HTTP 200/403/429 status, fallback scans, exports, and timestamps.")
    pdf.draw_bullet("Upload & Extraction Safeguards", "10 MB file size cap, MIME allowlist + magic-byte header validation, zero disk writes during DOCX/ODT/PDF extraction, and strict zip-bomb / FlateDecode decompression caps.")

    pdf.draw_section_heading("07", "Automated Verification & Project File Map")
    pdf.draw_table(
        ["Test Suite / Check", "Location", "Coverage Summary"],
        [
            [
                "22 DSCT Unit Tests",
                "server/test_dsct.py\n(also via TestSuiteModal)",
                "Verifies Set Theory, PIE, Roy-Warshall W0..Wn, Relation Prover witnesses, Posets, Quotient Sets, Functions, NFA->DFA, Regex IOCs, CFG Parse Trees, and PDA stack acceptance/rejection.",
            ],
            [
                "11 Auth & Security Tests",
                "server/test_auth_security.py",
                "Verifies registration, scrypt auth, password policy, email token hashing/rotation, RBAC role updates & last-admin guard, case lifecycle & last-case guard, demo seed preservation, and DOCX/PDF extractors.",
            ],
            [
                "Build, Types & Rules",
                "vite build, tsc --noEmit,\nfirestore.rules",
                "Full TypeScript static checking, Vite production bundle verification, and Firebase Security Rules ESLint validation.",
            ],
        ],
        [118.0, 138.0, CONTENT_W - 256.0],
    )

    pdf.draw_subheading("Key Repository Files")
    pdf.draw_bullet("Backend & Engines", "server.ts (Express API + Vite dev host), server/dsct_engine.py (Units 1-6), server/db.py (SQLite n-ary DB + auth + audit), server/geminiService.ts (Gemini 4 Hydrogen), server/deterministicCaseScanner.ts (HTTP 429 fallback), server/doc_extract.py (in-memory DOCX/ODT/PDF text extraction), server/emailService.ts.")
    pdf.draw_bullet("Frontend Core", "src/App.tsx, src/types.ts, src/components/Header.tsx, GraphView.tsx, EvidenceDatabase.tsx, DatabaseSchemaView.tsx, AiAssistantPanel.tsx, CharacterBuddy.tsx, CaseDocumentIntake.tsx, CaseDashboardModal.tsx, CaseReportModal.tsx, AuditLogDrawer.tsx, AuthModal.tsx, UserProfileModal.tsx, TestSuiteModal.tsx, GuidedDemoModal.tsx, LimitationsModal.tsx.")
    pdf.draw_bullet("DSCT Views & Services", "SetTheoryView.tsx, RelationsFunctionsView.tsx, AutomataView.tsx, RegexForensicsView.tsx, CfgParseTreeView.tsx, PdaView.tsx; src/services/ (authService, caseIntakeService, caseSnapshotExport, dsctService, firebaseService, geminiClient).")

    return pdf.finalize_bytes()


def main():
    pdf_bytes = build_project_overview_pdf()
    if len(sys.argv) > 1 and sys.argv[1] == "--out" and len(sys.argv) > 2:
        with open(sys.argv[2], "wb") as f:
            f.write(pdf_bytes)
        print(f"Wrote {len(pdf_bytes)} bytes to {sys.argv[2]}")
    else:
        sys.stdout.buffer.write(pdf_bytes)


if __name__ == "__main__":
    main()
