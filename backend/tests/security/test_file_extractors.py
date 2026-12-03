"""File inspection run in-process (file_scan.extract_in_process): the same extractors the isolated
worker runs, so each format and each refusal is exercised here directly (the worker's own process
is outside coverage measurement). Synthetic content only."""
import io
import json
import zipfile

import pytest

from dlp import file_scan
from dlp.file_scan import FileInspectionError, extract_in_process, sniff
from security.helpers import each

AFM = "094014201"


def docx_bytes(text):
    from docx import Document
    d = Document(); d.add_paragraph(text); b = io.BytesIO(); d.save(b)
    return b.getvalue()


def xlsx_bytes(rows):
    from openpyxl import Workbook
    wb = Workbook(); ws = wb.active
    for r in rows:
        ws.append(r)
    b = io.BytesIO(); wb.save(b)
    return b.getvalue()


def pptx_bytes(text):
    """Minimal PowerPoint package: the parts the extractor reads."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("ppt/presentation.xml", "<p:presentation xmlns:p='p'/>")
        z.writestr("ppt/slides/slide1.xml",
                   "<p:sld xmlns:p='http://schemas.openxmlformats.org/presentationml/2006/main' "
                   "xmlns:a='http://schemas.openxmlformats.org/drawingml/2006/main'>"
                   f"<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody>"
                   "</p:sp></p:spTree></p:cSld></p:sld>")
    return b.getvalue()


def test_each_format_is_detected_and_its_text_extracted():
    """The real type comes from the content and the text reaches the scanner.
    Expected: sniff == kind, the ΑΦΜ is in the extracted text"""
    def check(case):
        data = case["data"]()
        assert sniff(data) == case["kind"]
        assert AFM in extract_in_process(case["kind"], data)["text"]
    each([
        {"kind": "docx", "data": lambda: docx_bytes(f"Πελάτης ΑΦΜ {AFM}"), "desc": "Word"},
        {"kind": "xlsx", "data": lambda: xlsx_bytes([["Όνομα", "ΑΦΜ"], ["Μαρία", AFM]]), "desc": "Excel"},
        {"kind": "pptx", "data": lambda: pptx_bytes(f"ΑΦΜ {AFM}"), "desc": "PowerPoint"},
        {"kind": "csv", "data": lambda: f"name,afm\nMaria,{AFM}\n".encode(), "desc": "CSV"},
        {"kind": "json", "data": lambda: json.dumps({"client": {"afm": AFM}}).encode(), "desc": "JSON"},
        {"kind": "xml", "data": lambda: f"<client><afm>{AFM}</afm></client>".encode(), "desc": "XML"},
        {"kind": "txt", "data": lambda: f"ΑΦΜ {AFM}".encode("utf-16"), "desc": "UTF-16 text"},
    ], check)


def test_hostile_text_formats_are_refused():
    """Expected: FileInspectionError (blocked as uninspectable), never parsed"""
    def check(case):
        with pytest.raises(FileInspectionError):
            extract_in_process(case["kind"], case["data"])
    each([
        {"data": b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x>&e;</x>", "kind": "xml", "desc": "XXE"},
        {"data": ("[" * 500 + "]" * 500).encode(), "kind": "json", "desc": "JSON nested 500 deep"},
    ], check)


def test_zip_bomb_is_refused():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", b"0" * (30 * 1024 * 1024))        # 30 MB of zeros, tiny compressed
    data = b.getvalue()
    assert sniff(data) == "docx" and len(data) < 1_000_000
    with pytest.raises(FileInspectionError):
        extract_in_process("docx", data)


def test_too_much_text_is_refused(monkeypatch):
    monkeypatch.setattr(file_scan, "MAX_TEXT_CHARS", 100)
    with pytest.raises(FileInspectionError) as exc:
        extract_in_process("txt", b"a" * 500)
    assert exc.value.code == "too_much_text"


def test_unsupported_kinds_are_refused():
    def check(case):
        assert sniff(case["data"]) == case["kind"]
        with pytest.raises(FileInspectionError):
            extract_in_process(case["kind"], case["data"])
    each([{"data": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + "WordDocument".encode("utf-16-le") + b"\0" * 64,
                                       "kind": "doc", "desc": "legacy .doc"},
                                      {"data": b"PK\x03\x04garbage", "kind": "zip", "desc": "plain / broken zip"},
                                      {"data": bytes(range(256)) * 8, "kind": "binary", "desc": "binary"}], check)


def test_disguised_extension_is_caught():
    """A .pdf that is really a Word file: the name does not decide the type.
    Expected: check_extension False for a mismatching name, True for the right one"""
    data = docx_bytes("x")
    assert sniff(data, "invoice.pdf") == "docx"
    assert not file_scan.check_extension("docx", "invoice.pdf") and file_scan.check_extension("docx", "report.docx")


def test_inspect_file_in_process_end_to_end():
    out = file_scan.inspect_file(f"name,afm\nMaria,{AFM}\n".encode(), "clients.csv", isolated=False)
    assert out["kind"] == "csv" and AFM in out["text"]
