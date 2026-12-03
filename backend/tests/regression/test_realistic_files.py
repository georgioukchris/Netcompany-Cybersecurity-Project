"""Files people really attach, as they really come out of their tools: an ERP export in Greek Windows
encoding, Excel "Unicode text", a workbook with inline strings and author metadata, a password-protected
document, an API dump nested too deeply, a broken export, an old .xls that is not what it claims.
Each must be read (and its sensitive values found) or refused with a clear reason, never sent unchecked."""
import io
import json
import zipfile

import pytest

from dlp import file_scan
from dlp.file_scan import FileInspectionError, inspect_file
from dlp.policy import evaluate_policy
from dlp.scanner import scan_prompt

IBAN = "GR1601101250000000012300695"


def verdict(data: bytes, name: str) -> tuple[str, set[str]]:
    text = inspect_file(data, name, isolated=False)["text"]
    findings = scan_prompt(text)["findings"]
    return evaluate_policy(findings)["action"], {f["type"] for f in findings}


def refused(data: bytes, name: str) -> str:
    with pytest.raises(FileInspectionError) as exc:
        inspect_file(data, name, isolated=False)
    return exc.value.code


def test_erp_export_in_greek_windows_encoding():
    """Old ERP: CSV in Windows-1253 with Greek headers and a supplier IBAN. Expected: read, IBAN found"""
    csv = f"Προμηθευτής;IBAN;Ποσό\nΑλφα Εμπορική ΑΕ;{IBAN};12.400,00\n".encode("cp1253")
    action, types = verdict(csv, "promitheftes.csv")
    assert "IBAN" in types and action != "ALLOW"


def test_excel_unicode_text_export():
    """Excel "Save as Unicode text": UTF-16 with BOM, tab separated, employee tax numbers. Expected: AFM found"""
    data = "Όνομα\tΑΦΜ\nΜαρία Κ.\t094014201\n".encode("utf-16")
    assert data[:2] in (b"\xff\xfe", b"\xfe\xff")
    assert "AFM" in verdict(data, "misthodosia.txt")[1]


def test_workbook_inline_strings_and_author_metadata_are_read():
    """A generated payroll workbook: inline-string cells (no shared strings) and the author in docProps.
    Expected: cell values and the author name both reach the scanner"""
    sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
             f'<row r="1"><c r="A1" t="inlineStr"><is><t>IBAN</t></is></c><c r="B1" t="inlineStr"><is><t>{IBAN}</t></is></c></row>'
             '<row r="2"><c r="A2"><v>1200</v></c></row></sheetData></worksheet>')
    core = ('<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Γιώργος Αντωνίου</dc:creator></cp:coreProperties>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        zf.writestr("xl/workbook.xml", '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>')
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
        zf.writestr("docProps/core.xml", core)
    text = inspect_file(buf.getvalue(), "payroll.xlsx", isolated=False)["text"]
    assert IBAN in text and "1200" in text and "Γιώργος Αντωνίου" in text


def test_password_protected_document_is_refused_not_skipped():
    """A zip-encrypted export cannot be inspected. Expected: refused as encrypted (BLOCK), never passed through"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
    data = bytearray(buf.getvalue())
    for sig in (b"PK\x03\x04", b"PK\x01\x02"):                 # set the "encrypted" flag in both headers
        pos = data.find(sig)
        flag_at = pos + (6 if sig == b"PK\x03\x04" else 8)
        data[flag_at] |= 0x01
    assert refused(bytes(data), "symvasi.docx") == "encrypted"


def test_api_dump_nested_too_deeply_and_broken_export():
    """A JSON dump nested 200 levels (parser exhaustion) and an export with trailing garbage.
    Expected: too_deep; the .json name on non-JSON content is a type mismatch; both refused"""
    deep = ("[" * 200 + "]" * 200).encode()
    assert refused(deep, "dump.json") == "too_deep"
    assert file_scan.sniff(b'{"customer": "x", "iban": "GR16', "export.json") == "txt"     # broken JSON is not JSON
    assert refused(b'{"customer": "x"} trailing', "export.json") == "type_mismatch"   # .json name, not JSON content


def test_old_excel_file_that_cannot_be_read_is_refused():
    """An .xls (OLE2 'Workbook' stream) that xlrd cannot open. Expected: refused as unreadable, not sent"""
    data = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + "Workbook".encode("utf-16-le") + b"\x00" * 512
    assert file_scan.sniff(data, "budget.xls") == "xls"
    assert refused(data, "budget.xls") == "unreadable"


def test_binary_data_named_as_text_is_refused():
    """A binary blob renamed to notes.txt. Expected: not treated as text (no partial, garbled scan)"""
    data = bytes(range(256)) * 8
    assert refused(data, "notes.txt") == "unsupported"


def test_xml_export_with_an_inline_dtd_is_refused():
    """XML with an internal entity (the start of a 'billion laughs'). Expected: refused, nothing expanded"""
    data = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><r>&a;</r>'
    with pytest.raises(FileInspectionError):
        inspect_file(data, "export.xml", isolated=False)


def test_valid_json_and_xml_exports_are_scanned():
    """Clean structured exports go through and their values are scanned. Expected: IBAN found in both"""
    assert "IBAN" in verdict(json.dumps({"supplier": "Alpha", "iban": IBAN}).encode(), "supplier.json")[1]
    assert "IBAN" in verdict(f"<supplier><iban>{IBAN}</iban></supplier>".encode(), "supplier.xml")[1]
