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


# ------------------------------------------------------------------ paths the isolated worker hides from coverage
def _png(size=(120, 40)):
    from PIL import Image
    b = io.BytesIO()
    Image.new("L", size, 255).save(b, "PNG")
    return b.getvalue()


@pytest.fixture
def ocr(monkeypatch):
    """A stand-in OCR engine (CI has no tesseract): records what it was given and answers `said`."""
    pytesseract = pytest.importorskip("pytesseract")
    seen = {"said": f"ΑΦΜ {AFM}"}

    def image_to_string(img, lang, timeout):
        seen.update(size=img.size, mode=img.mode, lang=lang)
        if isinstance(seen["said"], Exception):
            raise seen["said"]
        return seen["said"]
    monkeypatch.setattr(file_scan, "ocr_available", lambda: True)
    monkeypatch.setattr(pytesseract, "image_to_string", image_to_string)
    monkeypatch.setattr(pytesseract, "get_languages", lambda config="": ["eng", "ell", "osd"])
    return seen


def test_screenshots_are_read_by_ocr_in_greek_and_english(ocr):
    """A small screenshot is upscaled and read in grey with Greek + English.
    Expected: the ΑΦΜ reaches the scanner; size scaled to 1000 px; lang ell+eng"""
    out = extract_in_process("png", _png())
    assert out == {"text": f"ΑΦΜ {AFM}", "ocr": True}
    assert max(ocr["size"]) == 1000 and ocr["mode"] == "L" and ocr["lang"] == "ell+eng"


def test_images_that_cannot_be_read_safely_are_refused(ocr, monkeypatch):
    """Expected: OCR timeout -> timeout; broken image -> unreadable; huge resolution or a decompression
    bomb -> too_large (never decoded); no OCR at all -> ocr_unavailable"""
    def check(case):
        with pytest.raises(FileInspectionError) as exc:
            case["run"]()
        assert exc.value.code == case["code"]

    def with_said(said, data=None):
        ocr["said"] = said
        return extract_in_process("png", data or _png())

    def with_pixels(limit):
        from PIL import Image
        monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", Image.MAX_IMAGE_PIXELS)     # file_scan sets PIL's global
        monkeypatch.setattr(file_scan, "MAX_IMAGE_PIXELS", limit)
        return extract_in_process("png", _png((200, 200)))
    each([
        {"run": lambda: with_said(RuntimeError("Tesseract process timeout")), "code": "timeout", "desc": "OCR timeout"},
        {"run": lambda: with_said("x", _png()[:60]), "code": "unreadable", "desc": "truncated PNG"},
        {"run": lambda: with_pixels(30_000), "code": "too_large", "desc": "over the pixel limit"},
        {"run": lambda: with_pixels(10_000), "code": "too_large", "desc": "decompression bomb"},
    ], check)
    monkeypatch.setattr(file_scan, "ocr_available", lambda: False)
    check({"run": lambda: extract_in_process("jpeg", b"\xff\xd8\xff"), "code": "ocr_unavailable"})


def test_ocr_falls_back_to_english_without_language_data(monkeypatch):
    import pytesseract
    monkeypatch.setattr(pytesseract, "get_languages", lambda config="": (_ for _ in ()).throw(OSError("no tessdata")))
    assert file_scan._ocr_langs() == "eng"


def test_scanned_pdf_pages_are_ocr_read_with_an_image_limit(ocr, monkeypatch):
    """A PDF with no text layer: every page image is OCR'd; too many images is refused, not skipped.
    Expected: the ΑΦΜ found with ocr=True; too_many_images over the limit"""
    from PIL import Image
    b = io.BytesIO()
    Image.new("RGB", (300, 120), "white").save(b, "PDF")
    out = extract_in_process("pdf", b.getvalue())
    assert AFM in out["text"] and out["ocr"] is True and out["pages"] == 1
    monkeypatch.setattr(file_scan, "MAX_PDF_OCR_IMAGES", 0)
    with pytest.raises(FileInspectionError) as exc:
        extract_in_process("pdf", b.getvalue())
    assert exc.value.code == "too_many_images"


def test_office_archives_that_hide_or_inflate_content_are_refused(monkeypatch):
    """Expected: encrypted part -> encrypted; too many parts / one part too big / total too big -> zip_bomb;
    not a zip -> corrupt"""
    def archive(*parts, encrypt=False):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for name, body in parts:
                z.writestr(name, body)
        data = bytearray(b.getvalue())
        if encrypt:                                   # set the "encrypted" flag in every header
            for sig in (b"PK\x03\x04", b"PK\x01\x02"):
                at = data.find(sig)
                while at != -1:
                    data[at + (6 if sig == b"PK\x03\x04" else 8)] |= 1
                    at = data.find(sig, at + 4)
        return bytes(data)
    doc = ("word/document.xml", "<w:document xmlns:w='x'/>")

    def check(case):
        for name, value in case.get("limits", {}).items():
            monkeypatch.setattr(file_scan, name, value)
        with pytest.raises(FileInspectionError) as exc:
            extract_in_process("docx", case["data"])
        assert exc.value.code == case["code"]
    each([
        {"data": archive(doc, encrypt=True), "code": "encrypted", "desc": "password-protected"},
        {"data": archive(doc, ("a", "1"), ("b", "2")), "limits": {"MAX_ZIP_ENTRIES": 2}, "code": "zip_bomb", "desc": "too many parts"},
        {"data": archive(doc, ("a", "x" * 500)), "limits": {"MAX_ZIP_ENTRY_UNCOMPRESSED": 100}, "code": "zip_bomb", "desc": "big part"},
        {"data": archive(doc, ("a", "x" * 90), ("b", "x" * 90)), "limits": {"MAX_ZIP_TOTAL_UNCOMPRESSED": 150}, "code": "zip_bomb", "desc": "total"},
        {"data": b"PK\x03\x04 not really a zip", "code": "corrupt", "desc": "broken"},
    ], check)


def test_text_encodings_and_broken_legacy_excel():
    """Greek Windows text (cp1253) is read; broken UTF-16 / mostly unprintable bytes are not text;
    a hostile .xls is unreadable (BLOCK). Expected: as asserted"""
    assert AFM in extract_in_process("txt", f"Πελάτης ΑΦΜ {AFM}".encode("cp1253"))["text"]
    assert sniff(b"\xff\xfe\x00\xd8") == "binary" and sniff(bytes(range(1, 32)) * 50) == "binary"
    with pytest.raises(FileInspectionError) as exc:
        extract_in_process("xls", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600)
    assert exc.value.code == "unreadable"
    with pytest.raises(FileInspectionError) as exc:
        extract_in_process("json", b'{"a": ')
    assert exc.value.code == "corrupt"


def test_worker_answers_one_json_object_whatever_the_parser_does(monkeypatch):
    """The worker's own loop, run here: success, a refusal, out of memory and any parser crash all come
    back as one JSON object; a worker that died without answering is a BLOCK, not a pass.
    Expected: as asserted"""
    import sys
    import types
    monkeypatch.setattr(file_scan, "apply_worker_limits", lambda: None)

    def run(payload, raises=None):
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(payload)))
        monkeypatch.setattr(sys, "stdout", out)
        if raises is not None:
            monkeypatch.setattr(file_scan, "extract_in_process", lambda kind, data: (_ for _ in ()).throw(raises))
        file_scan._child_main()
        return json.loads(out.getvalue())
    assert run(f"txt\nΑΦΜ {AFM}".encode())["text"] == f"ΑΦΜ {AFM}"
    assert run(b"doc\nx")["code"] == "unsupported"
    assert run(b"txt\nx", MemoryError())["code"] == "too_large"
    assert run(b"txt\nx", ValueError("parser bug"))["code"] == "unreadable"
    monkeypatch.setattr(sys, "stdout", sys.__stdout__)

    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: types.SimpleNamespace(stdout=b"Killed"))
    with pytest.raises(FileInspectionError) as exc:
        file_scan.extract_isolated("txt", b"x")
    assert exc.value.code == "unreadable"
