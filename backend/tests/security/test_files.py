"""File inspection: real-type detection, text extraction for every supported type, malformed
and malicious documents, size limits. All extraction runs in the isolated worker process
(the same path as production), except where a test says otherwise."""
import io
import json
import zipfile

import pytest

from dlp import file_scan as fs
from dlp.policy import evaluate_policy
from dlp.scanner import scan_prompt
from security.helpers import AFM, CARD, IBAN, each

SENSITIVE = f"Πελάτης Μαρία, ΑΦΜ {AFM}, IBAN {IBAN}, κάρτα {CARD}"


def decide(data, name):
    r = fs.inspect_file(data, name)
    return r, evaluate_policy(scan_prompt(r["text"])["findings"])["action"]


# ------------------------------------------------------------------ builders
def make_pdf(text=None, image=None):
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
    w = PdfWriter()
    page = w.add_blank_page(width=600, height=300)
    if text is not None:
        font = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
                                 NameObject("/BaseFont"): NameObject("/Helvetica")})
        page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})})
        stream = DecodedStreamObject()
        stream.set_data(f"BT /F1 12 Tf 20 200 Td ({text}) Tj ET".encode("latin-1"))
        page[NameObject("/Contents")] = w._add_object(stream)
    buf = io.BytesIO()
    if image is not None:
        image.save(buf, "PDF")
        return buf.getvalue()
    w.write(buf)
    return buf.getvalue()


def text_image(text, fmt="PNG", size=(1100, 220)):
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", size, "white")
    try:
        font = ImageFont.truetype("DejaVuSans.ttf", 44)
    except OSError:
        font = ImageFont.load_default(size=44)
    ImageDraw.Draw(img).text((20, 70), text, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, fmt)
    return buf.getvalue(), img


def make_docx(text):
    from docx import Document
    d = Document()
    d.add_paragraph(text)
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def make_xlsx(rows):
    from openpyxl import Workbook
    wb = Workbook()
    for r in rows:
        wb.active.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def make_pptx(text):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'/>")
        z.writestr("ppt/presentation.xml", "<p:presentation xmlns:p='http://schemas.openxmlformats.org/presentationml/2006/main'/>")
        z.writestr("ppt/slides/slide1.xml",
                   "<p:sld xmlns:p='http://schemas.openxmlformats.org/presentationml/2006/main' "
                   "xmlns:a='http://schemas.openxmlformats.org/drawingml/2006/main'><a:p><a:r>"
                   f"<a:t>{text}</a:t></a:r></a:p></p:sld>")
    return buf.getvalue()


# ------------------------------------------------------------------ supported types
def test_supported_documents_are_extracted_and_scanned():
    """Each supported document type is detected by content, its text extracted and scanned.
    Expected: correct kind, sensitive data found (not ALLOW)"""
    def check(case):
        r, act = decide(case["build"](), case["name"])
        assert r["kind"] == case["kind"]
        assert act in ("BLOCK", "WARN", "REDACT")
    each([
        {"desc": "PDF with text", "name": "a.pdf", "build": lambda: make_pdf(f"IBAN {IBAN} AFM {AFM}"), "kind": "pdf"},
        {"desc": "DOCX", "name": "a.docx", "build": lambda: make_docx(SENSITIVE), "kind": "docx"},
        {"desc": "XLSX (card stored as a number)", "name": "a.xlsx", "build": lambda: make_xlsx([["name", "card"], ["Maria", int(CARD)]]), "kind": "xlsx"},
        {"desc": "PPTX", "name": "a.pptx", "build": lambda: make_pptx(f"IBAN {IBAN}"), "kind": "pptx"},
        {"desc": "CSV", "name": "a.csv", "build": lambda: f"name,afm\nMaria,{AFM}\n".encode(), "kind": "csv"},
        {"desc": "TXT (UTF-8 Greek)", "name": "a.txt", "build": lambda: SENSITIVE.encode("utf-8"), "kind": "txt"},
        {"desc": "TXT (UTF-16 with BOM)", "name": "a.txt", "build": lambda: SENSITIVE.encode("utf-16"), "kind": "txt"},
        {"desc": "JSON", "name": "a.json", "build": lambda: json.dumps({"iban": IBAN}).encode(), "kind": "json"},
        {"desc": "XML (value in attribute)", "name": "a.xml", "build": lambda: f'<c iban="{IBAN}"><n>Maria</n></c>'.encode(), "kind": "xml"},
    ], check)


def test_images_are_ocr_scanned():
    """Images are read with local OCR and the text goes through the DLP policy.
    Expected: card found -> BLOCK"""
    def check(case):
        if not fs.ocr_available():
            pytest.skip("tesseract not installed")
        data, _ = text_image("Card 4111 1111 1111 1111", case["fmt"])
        r, act = decide(data, case["name"])
        assert r["kind"] == case["kind"] and r.get("ocr")
        assert act == "BLOCK"
    each([
        {"desc": "PNG screenshot with a card number", "fmt": "PNG", "name": "s.png", "kind": "png"},
        {"desc": "JPEG photo of a card number", "fmt": "JPEG", "name": "s.jpg", "kind": "jpeg"},
        {"desc": "WEBP image of a card number", "fmt": "WEBP", "name": "s.webp", "kind": "webp"},
    ], check)


def test_scanned_pdf_is_ocr_scanned():
    """A PDF without a text layer (scan) is OCR'd instead of being let through.
    Expected: card found -> BLOCK"""
    if not fs.ocr_available():
        pytest.skip("tesseract not installed")
    _, img = text_image("Card 4111 1111 1111 1111")
    r, act = decide(make_pdf(image=img.convert("RGB")), "scan.pdf")
    assert r.get("ocr") is True and act == "BLOCK"


def test_ocr_unavailable_blocks_images(monkeypatch):
    """Without a local OCR engine an image is never sent unchecked (in-process path).
    Expected: FileInspectionError ocr_unavailable"""
    monkeypatch.setattr(fs, "ocr_available", lambda: False)
    data, _ = text_image("hello")
    with pytest.raises(fs.FileInspectionError) as e:
        fs.inspect_file(data, "x.png", isolated=False)
    assert e.value.code == "ocr_unavailable"


def test_clean_document_allowed():
    """A document without sensitive content is allowed.
    Expected: ALLOW"""
    _, act = decide(make_docx("Ατζέντα συνάντησης: προϋπολογισμός και χρονοδιάγραμμα."), "agenda.docx")
    assert act == "ALLOW"


# ------------------------------------------------------------------ blocked / malformed / malicious
def zip_with(entries, compress=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compress) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


BLOCK_CASES = [
    {"desc": "legacy binary .doc", "name": "x.doc",
     "data": lambda: b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + "WordDocument".encode("utf-16-le") + b"\0" * 512, "code": "unsupported"},
    {"desc": "unknown OLE container", "name": "x.bin", "data": lambda: b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 512, "code": "unsupported"},
    {"desc": "corrupt .xls", "name": "x.xls", "data": lambda: b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + "Workbook".encode("utf-16-le") + b"\0" * 512, "code": "unreadable"},
    {"desc": "plain ZIP archive", "name": "x.zip", "data": lambda: zip_with([("a.txt", "x")]), "code": "unsupported"},
    {"desc": "Windows executable", "name": "x.exe", "data": lambda: b"MZ\x90\x00" + bytes(range(256)) * 8, "code": "unsupported"},
    {"desc": "text renamed to .pdf (type mismatch)", "name": "report.pdf", "data": lambda: b"just text", "code": "type_mismatch"},
    {"desc": "DOCX renamed to .png (type mismatch)", "name": "photo.png", "data": lambda: make_docx("x"), "code": "type_mismatch"},
    {"desc": "empty file", "name": "a.txt", "data": lambda: b"", "code": "empty"},
    {"desc": "oversized file", "name": "a.txt", "data": lambda: b"a" * (fs.MAX_FILE_BYTES + 1), "code": "too_large"},
    {"desc": "corrupt DOCX", "name": "a.docx", "data": lambda: zip_with([("word/document.xml", "<w:document")]), "code": "unsafe_xml"},
    {"desc": "zip bomb (huge compression ratio)", "name": "a.docx",
     "data": lambda: zip_with([("word/document.xml", "<a>" + "A" * 30_000_000 + "</a>")]), "code": "zip_bomb"},
    {"desc": "too many zip entries", "name": "a.docx",
     "data": lambda: zip_with([("word/document.xml", "<a/>")] + [(f"x/{i}", "") for i in range(fs.MAX_ZIP_ENTRIES + 1)]), "code": "zip_bomb"},
    {"desc": "XXE external entity in XML", "name": "a.xml",
     "data": lambda: b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>', "code": "unsafe_xml"},
    {"desc": "billion laughs in XML", "name": "a.xml",
     "data": lambda: b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><l>&b;</l>', "code": "unsafe_xml"},
    {"desc": "DTD inside DOCX part", "name": "a.docx",
     "data": lambda: zip_with([("word/document.xml", '<!DOCTYPE d [<!ENTITY e "x">]><d>&e;</d>')]), "code": "unsafe_xml"},
    {"desc": "JSON nested too deep", "name": "a.json", "data": lambda: (b"[" * 200) + (b"]" * 200), "code": "too_deep"},
    {"desc": "invalid JSON", "name": "a.json", "data": lambda: b'{"a": 1,,}', "code": "type_mismatch"},
    {"desc": "truncated PNG", "name": "a.png", "data": lambda: b"\x89PNG\r\n\x1a\n" + b"\0" * 20, "code": "unreadable"},
    {"desc": "too much text", "name": "a.txt", "data": lambda: ("λέξη " * 30_000).encode(), "code": "too_much_text"},
]


def test_uninspectable_files_are_blocked():
    """Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND).
    Expected: FileInspectionError with the given code"""
    def check(case):
        if case["code"] == "unreadable" and case["name"].endswith(".png") and not fs.ocr_available():
            pytest.skip("tesseract not installed")
        with pytest.raises(fs.FileInspectionError) as e:
            fs.inspect_file(case["data"](), case["name"])
        assert e.value.code == case["code"]
    each(BLOCK_CASES, check)


def test_image_decompression_bomb_blocked():
    """An image whose declared pixel count is enormous is refused before decoding.
    Expected: too_large / unreadable"""
    if not fs.ocr_available():
        pytest.skip("tesseract not installed")
    from PIL import Image
    buf = io.BytesIO()
    Image.new("1", (12000, 12000)).save(buf, "PNG")    # 144 Mpx, compresses to a few KB
    with pytest.raises(fs.FileInspectionError) as e:
        fs.inspect_file(buf.getvalue(), "bomb.png")
    assert e.value.code in ("too_large", "unreadable")


def test_extraction_timeout_kills_worker(monkeypatch):
    """A document that takes too long is killed and blocked (worker wall-clock limit).
    Expected: FileInspectionError timeout"""
    with pytest.raises(fs.FileInspectionError) as e:
        fs.extract_isolated("txt", b"hello", timeout=0.0001)
    assert e.value.code == "timeout"


def test_type_detected_from_content_not_extension():
    """A CSV saved with a .txt name is treated by its real content.
    Expected: kind csv"""
    assert fs.inspect_file(f"a,b\n1,{AFM}\n".encode(), "data.txt")["kind"] == "csv"
