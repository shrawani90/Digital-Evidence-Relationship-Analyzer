#!/usr/bin/env python3
"""
Safe in-memory text extractor for Office documents (.docx / .odt) and PDFs (.pdf)
used by the Case Report Document Intake scanner (including deterministic HTTP 429 fallback).

Security properties:
- Reads base64 payload strictly from stdin (no filesystem writes or temp paths).
- Enforces strict ZIP entry count and decompressed byte limits to prevent zip bombs.
- Enforces strict PDF stream count and FlateDecode decompression caps to prevent zlib bombs.
- Uses Python's stdlib xml.etree.ElementTree (does not resolve external DTD entities).
"""

import base64
import io
import json
import re
import sys
import zipfile
import zlib
import xml.etree.ElementTree as ET

MAX_FILE_BYTES = 10 * 1024 * 1024           # 10 MB compressed/raw limit
MAX_ENTRIES = 80                             # Maximum files inside Office archive
MAX_DECOMPRESSED_BYTES = 5 * 1024 * 1024     # 5 MB decompressed XML limit
MAX_PDF_STREAMS = 120                        # Maximum PDF streams processed
MAX_PDF_STREAM_OUT = 1 * 1024 * 1024         # 1 MB per decompressed PDF stream
MAX_PDF_TOTAL_OUT = 6 * 1024 * 1024          # 6 MB total decompressed PDF text budget
MAX_TEXT_CHARS = 100_000                     # Output text ceiling


def extract_docx_text(raw_bytes: bytes) -> str:
    if len(raw_bytes) > MAX_FILE_BYTES:
        raise ValueError("Uploaded document exceeds 10 MB size limit.")

    buf = io.BytesIO(raw_bytes)
    if not zipfile.is_zipfile(buf):
        raise ValueError("Uploaded file is not a valid DOCX/ODT archive.")

    buf.seek(0)
    chunks = []
    total_decompressed = 0

    with zipfile.ZipFile(buf, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ValueError("Archive contains too many internal entries.")

        target_parts = [
            info
            for info in infos
            if (
                info.filename == "word/document.xml"
                or info.filename.startswith("word/header")
                or info.filename.startswith("word/footer")
                or info.filename == "word/footnotes.xml"
                or info.filename == "content.xml"
            )
            and info.filename.endswith(".xml")
        ]

        if not target_parts:
            raise ValueError("No readable document body XML found inside archive.")

        target_parts.sort(
            key=lambda i: (0 if i.filename in ("word/document.xml", "content.xml") else 1, i.filename)
        )

        for info in target_parts:
            if info.file_size > MAX_DECOMPRESSED_BYTES:
                raise ValueError("Document XML payload exceeds safe decompressed size limit.")
            total_decompressed += info.file_size
            if total_decompressed > MAX_DECOMPRESSED_BYTES:
                raise ValueError("Document archive exceeds safe decompressed size limit.")

            xml_bytes = zf.read(info.filename)
            if len(xml_bytes) > MAX_DECOMPRESSED_BYTES:
                raise ValueError("Decompressed XML exceeded safety cap.")

            root = ET.fromstring(xml_bytes)
            paragraphs = []
            for elem in root.iter():
                tag = elem.tag.rsplit("}", 1)[-1]
                if tag in ("p", "h"):
                    texts = [
                        t.text
                        for t in elem.iter()
                        if t.tag.rsplit("}", 1)[-1] in ("t", "span", "p") and t.text
                    ]
                    line = "".join(texts).strip()
                    if line:
                        paragraphs.append(line)
            if paragraphs:
                chunks.append("\n".join(paragraphs))

    extracted = "\n\n".join(chunks).strip()
    if len(extracted) > MAX_TEXT_CHARS:
        extracted = extracted[:MAX_TEXT_CHARS]
    return extracted


def _unescape_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == 0x5C and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            if nxt == ord("n"):
                out.append(0x0A)
                i += 2
            elif nxt == ord("r"):
                out.append(0x0D)
                i += 2
            elif nxt == ord("t"):
                out.append(0x09)
                i += 2
            elif nxt in (ord("("), ord(")"), ord("\\")):
                out.append(nxt)
                i += 2
            elif nxt in (0x0A, 0x0D):
                i += 2
                if nxt == 0x0D and i < n and raw[i] == 0x0A:
                    i += 1
            elif 0x30 <= nxt <= 0x37:  # octal escape
                oct_digits = bytes([nxt])
                j = i + 2
                while j < n and len(oct_digits) < 3 and 0x30 <= raw[j] <= 0x37:
                    oct_digits += bytes([raw[j]])
                    j += 1
                out.append(int(oct_digits, 8) & 0xFF)
                i = j
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(ch)
            i += 1
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("latin-1", errors="ignore")


def _extract_pdf_text_ops(stream_bytes: bytes) -> list[str]:
    lines: list[str] = []
    # Find BT ... ET text blocks first; if none exist, scan the whole stream conservatively
    blocks = re.findall(rb"BT(.*?)ET", stream_bytes, flags=re.DOTALL)
    targets = blocks if blocks else [stream_bytes]

    for block in targets:
        tokens: list[str] = []
        # Match TJ arrays: [(abc) -20 (def)] TJ
        for arr_match in re.finditer(rb"\[(.*?)\]\s*TJ", block, flags=re.DOTALL):
            arr_body = arr_match.group(1)
            parts = []
            for lit in re.finditer(rb"\(((?:\\.|[^\\()])*)\)", arr_body):
                piece = _unescape_pdf_literal(lit.group(1))
                if piece:
                    parts.append(piece)
            if parts:
                tokens.append("".join(parts))

        # Match simple literal strings followed by Tj / ' / "
        for lit_match in re.finditer(rb"\(((?:\\.|[^\\()])*)\)\s*(?:Tj|'|\"|\r?\n)", block):
            piece = _unescape_pdf_literal(lit_match.group(1))
            if piece:
                tokens.append(piece)

        # Match UTF-16BE / ASCII hex strings <...> Tj
        for hex_match in re.finditer(rb"<([0-9A-Fa-f\s]{4,2048})>\s*Tj", block):
            hex_clean = re.sub(rb"\s+", b"", hex_match.group(1))
            if len(hex_clean) % 2 == 1:
                hex_clean += b"0"
            try:
                decoded = bytes.fromhex(hex_clean.decode("ascii"))
                if decoded.startswith(b"\xfe\xff"):
                    txt = decoded[2:].decode("utf-16-be", errors="ignore")
                else:
                    txt = decoded.decode("latin-1", errors="ignore")
                cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]+", "", txt).strip()
                if cleaned:
                    tokens.append(cleaned)
            except Exception:
                pass

        joined = " ".join(t.strip() for t in tokens if t.strip()).strip()
        if joined:
            lines.append(joined)

    return lines


def extract_pdf_text(raw_bytes: bytes) -> str:
    if len(raw_bytes) > MAX_FILE_BYTES:
        raise ValueError("Uploaded PDF exceeds 10 MB size limit.")
    if not raw_bytes.startswith(b"%PDF-"):
        raise ValueError("Uploaded file does not have a valid %PDF- header.")

    extracted_lines: list[str] = []

    # Extract optional /Title and /Subject metadata
    for meta_key in (b"Title", b"Subject"):
        m = re.search(rb"/" + meta_key + rb"\s*\(((?:\\.|[^\\()])*)\)", raw_bytes[:65536])
        if m:
            val = _unescape_pdf_literal(m.group(1)).strip()
            if len(val) >= 3:
                extracted_lines.append(f"{meta_key.decode('ascii')}: {val}")

    total_decompressed = 0
    stream_count = 0

    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw_bytes, flags=re.DOTALL):
        stream_count += 1
        if stream_count > MAX_PDF_STREAMS:
            break
        raw_stream = match.group(1)
        if not raw_stream:
            continue

        # Inspect preceding dictionary bytes (up to 400 bytes) for FlateDecode hint
        dict_start = max(0, match.start() - 400)
        dict_slice = raw_bytes[dict_start : match.start()]
        is_flate = b"/FlateDecode" in dict_slice

        candidate_bytes = raw_stream
        if is_flate:
            try:
                decomp = zlib.decompressobj()
                out = decomp.decompress(raw_stream, MAX_PDF_STREAM_OUT + 1)
                if len(out) > MAX_PDF_STREAM_OUT:
                    continue
                total_decompressed += len(out)
                if total_decompressed > MAX_PDF_TOTAL_OUT:
                    break
                candidate_bytes = out
            except Exception:
                continue
        else:
            if len(raw_stream) > MAX_PDF_STREAM_OUT:
                continue

        extracted_lines.extend(_extract_pdf_text_ops(candidate_bytes))
        if sum(len(l) for l in extracted_lines) >= MAX_TEXT_CHARS:
            break

    # Also check uncompressed top-level text operators if no streams yielded text
    if not extracted_lines:
        extracted_lines.extend(_extract_pdf_text_ops(raw_bytes[:MAX_PDF_STREAM_OUT]))

    # Deduplicate consecutive identical lines & normalize whitespace
    cleaned_lines: list[str] = []
    seen_recent: set[str] = set()
    for line in extracted_lines:
        norm = re.sub(r"[ \t]+", " ", line).strip()
        if len(norm) < 2:
            continue
        if norm in seen_recent:
            continue
        seen_recent.add(norm)
        cleaned_lines.append(norm)

    extracted = "\n".join(cleaned_lines).strip()
    if len(extracted) > MAX_TEXT_CHARS:
        extracted = extracted[:MAX_TEXT_CHARS]
    return extracted


def main():
    try:
        raw_input = sys.stdin.read()
        payload = json.loads(raw_input) if raw_input.strip() else {}
        b64 = payload.get("base64", "")
        mode = str(payload.get("mode", "office") or "office").strip().lower()
        if not isinstance(b64, str) or not b64.strip():
            print(json.dumps({"status": "error", "message": "Missing base64 document payload."}))
            return
        raw_bytes = base64.b64decode(b64, validate=True)
        if mode == "pdf":
            text = extract_pdf_text(raw_bytes)
        else:
            text = extract_docx_text(raw_bytes)
        print(json.dumps({"status": "success", "text": text, "chars": len(text)}))
    except Exception as exc:
        print(json.dumps({"status": "error", "message": str(exc)}))


if __name__ == "__main__":
    main()
