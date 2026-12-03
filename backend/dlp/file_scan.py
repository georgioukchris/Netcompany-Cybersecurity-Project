"""File inspection for the DLP pipeline: detect the REAL file type, extract its text
locally, and hand the text to the same scanner/policy used for prompts.

NO SCAN - NO SEND: anything that cannot be inspected completely (unknown or binary
format, encrypted, corrupt, too large, decompression bomb, OCR unavailable, timeout)
is reported with an `error` code and the caller blocks it.

Supported: PDF, DOCX, XLSX, PPTX, XLS (BIFF), CSV, TXT, JSON, XML, PNG, JPEG, WEBP.
Legacy .DOC (binary Word) has no safe pure-Python parser here, so it is always blocked.

Extraction runs in a separate process with CPU-time, memory and wall-clock limits,
so a malicious document cannot exhaust the API process. Nothing is written to disk
or logged: not the bytes, not the text, not the file name.
"""
from __future__ import annotations

import io
import json
import logging
import os
import re
import shutil
import zipfile

logger = logging.getLogger("ai_shield")

MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_TEXT_CHARS = 100_000                 # scanner is linear: 100k chars ~ 0.5 s
MAX_ZIP_ENTRIES = 2_000
MAX_ZIP_TOTAL_UNCOMPRESSED = 60 * 1024 * 1024
MAX_ZIP_ENTRY_UNCOMPRESSED = 25 * 1024 * 1024
MAX_ZIP_RATIO = 120                      # uncompressed / compressed per entry
MAX_IMAGE_PIXELS = 40_000_000
MAX_JSON_DEPTH = 64
EXTRACT_TIMEOUT_S = 25
EXTRACT_MEMORY_BYTES = 1024 * 1024 * 1024

TEXT_KINDS = {"csv", "txt", "json", "xml"}
OOXML_KINDS = {"docx", "xlsx", "pptx"}
IMAGE_KINDS = {"png", "jpeg", "webp"}
SUPPORTED_KINDS = {"pdf", "xls", "doc"} | TEXT_KINDS | OOXML_KINDS | IMAGE_KINDS

# Extension -> kinds it may legitimately contain (used to detect disguised files).
EXTENSION_KINDS = {
    "pdf": {"pdf"}, "docx": {"docx"}, "xlsx": {"xlsx"}, "pptx": {"pptx"}, "xls": {"xls"}, "doc": {"doc"},
    "csv": {"csv", "txt"}, "txt": {"txt", "csv", "json", "xml"}, "json": {"json"}, "xml": {"xml"},
    "png": {"png"}, "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "webp": {"webp"}, "md": {"txt", "csv"},
    "log": {"txt", "csv", "json", "xml"},
}


class FileInspectionError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ------------------------------------------------------------------ type detection
def _extension(filename: str | None) -> str:
    name = (filename or "").strip().lower()
    return name.rsplit(".", 1)[-1] if "." in name else ""


def _decode_text(data: bytes) -> str | None:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\x00" in data[:8192]:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data.decode("cp1253")           # Greek Windows text files
        except UnicodeDecodeError:
            return None
    sample = text[:4096]
    if sample and sum(c.isprintable() or c in "\r\n\t" for c in sample) / len(sample) < 0.95:
        return None
    return text


_MAGIC = ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"))
_OOXML_MAIN_PART = (("word/document.xml", "docx"), ("xl/workbook.xml", "xlsx"), ("ppt/presentation.xml", "pptx"))


def _sniff_ole(data: bytes) -> str:
    """OLE2 compound file: Excel 97-2003 has a "Workbook"/"Book" stream, Word has "WordDocument"."""
    window = data[:min(len(data), 1 << 20)]
    if "Workbook".encode("utf-16-le") in window or "Book".encode("utf-16-le") in window:
        return "xls"
    return "doc" if "WordDocument".encode("utf-16-le") in window else "ole"


def _sniff_zip(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist()[:MAX_ZIP_ENTRIES + 1])
    except (zipfile.BadZipFile, ValueError, OSError):
        return "zip"
    return next((kind for part, kind in _OOXML_MAIN_PART if part in names), "zip")


def _sniff_text(text: str, filename: str | None) -> str:
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            json.loads(text)
            return "json"
        except (ValueError, RecursionError):
            pass
    if stripped.startswith("<"):
        return "xml"
    first_lines = text.splitlines()[:5]
    if _extension(filename) == "csv" or (len(first_lines) >= 2 and all("," in line or ";" in line for line in first_lines)):
        return "csv"
    return "txt"


def sniff(data: bytes, filename: str | None = None) -> str:
    """Return the real kind from the content (magic bytes / structure), never from the name."""
    head = data[:16]
    if b"%PDF-" in data[:1024]:
        return "pdf"
    for magic, kind in _MAGIC:
        if head.startswith(magic):
            return kind
    if head[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return _sniff_ole(data)
    if head.startswith(b"PK\x03\x04"):
        return _sniff_zip(data)
    text = _decode_text(data)
    return "binary" if text is None else _sniff_text(text, filename)


def check_extension(kind: str, filename: str | None) -> bool:
    """False when the name claims a different type than the content (disguised file)."""
    ext = _extension(filename)
    if not ext or ext not in EXTENSION_KINDS:
        return True                       # unknown/no extension: the real kind decides
    return kind in EXTENSION_KINDS[ext]


# ------------------------------------------------------------------ zip / OOXML safety
def _safe_zip(data: bytes) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError) as exc:
        raise FileInspectionError("corrupt", "Το αρχείο είναι κατεστραμμένο.") from exc
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise FileInspectionError("zip_bomb", "Το αρχείο έχει υπερβολικά πολλά εσωτερικά τμήματα.")
    total = 0
    for info in infos:
        if info.flag_bits & 0x1:
            raise FileInspectionError("encrypted", "Το αρχείο είναι κρυπτογραφημένο και δεν μπορεί να ελεγχθεί.")
        if info.file_size > MAX_ZIP_ENTRY_UNCOMPRESSED:
            raise FileInspectionError("zip_bomb", "Εσωτερικό τμήμα του αρχείου είναι υπερβολικά μεγάλο.")
        if info.compress_size and info.file_size / info.compress_size > MAX_ZIP_RATIO and info.file_size > 1_000_000:
            raise FileInspectionError("zip_bomb", "Ύποπτος λόγος συμπίεσης (πιθανό zip bomb).")
        total += info.file_size
        if total > MAX_ZIP_TOTAL_UNCOMPRESSED:
            raise FileInspectionError("zip_bomb", "Το αποσυμπιεσμένο μέγεθος ξεπερνά το όριο (πιθανό zip bomb).")
    return zf


def _read_member(zf: zipfile.ZipFile, name: str) -> bytes:
    """Read with a hard cap: the declared size in the header can lie."""
    with zf.open(name) as fh:
        data = fh.read(MAX_ZIP_ENTRY_UNCOMPRESSED + 1)
    if len(data) > MAX_ZIP_ENTRY_UNCOMPRESSED:
        raise FileInspectionError("zip_bomb", "Εσωτερικό τμήμα ξεπερνά το όριο αποσυμπίεσης.")
    return data


def _xml_root(data: bytes):
    from defusedxml import ElementTree as DET        # blocks DTDs, entity expansion, external entities
    try:
        return DET.fromstring(data, forbid_dtd=True)
    except Exception as exc:  # defusedxml.DTDForbidden, EntitiesForbidden, ParseError ...
        raise FileInspectionError("unsafe_xml", "Το έγγραφο περιέχει μη ασφαλές ή κατεστραμμένο XML.") from exc


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _ooxml_text(zf: zipfile.ZipFile, members: list[str], text_tags: set[str], para_tags: set[str]) -> str:
    out: list[str] = []
    for name in members:
        root = _xml_root(_read_member(zf, name))
        for el in root.iter():
            tag = _local(el.tag)
            if tag in text_tags and el.text:
                out.append(el.text)
            elif tag in para_tags:
                out.append("\n")
            elif tag == "tab":
                out.append(" ")
        out.append("\n")
    return "".join(out)


# Parts of an OOXML package that only describe looks or structure (no user text). Every OTHER XML part
# is read too (comments, text boxes, SmartArt, charts, custom properties, customXml, sheet names, slide
# masters ...): a value hidden in a part the extractor skipped would otherwise leave with the original
# file unchecked (audit 2026-12).
_OOXML_LAYOUT_PART = re.compile(
    r"(?:^\[Content_Types\]\.xml$|(?:^|/)_rels/|/(?:styles|stylesWithEffects|theme\d*|fontTable|settings|webSettings|"
    r"numbering|calcChain|presProps|viewProps|tableStyles|printerSettings\d*)\.xml$|/theme/)", re.I)
# Embedded objects (another workbook / document / OLE blob, ActiveX, VBA): their content cannot be
# inspected from here, so a package that carries one is not inspectable as a whole.
_OOXML_EMBEDDED_PART = re.compile(r"(?:^|/)(?:embeddings|activeX)/|(?:^|/)vbaProject\.bin$", re.I)


def _ooxml_guard(zf: zipfile.ZipFile) -> None:
    if any(_OOXML_EMBEDDED_PART.search(n) for n in zf.namelist()):
        raise FileInspectionError("embedded_object", "Το έγγραφο περιέχει ενσωματωμένο αρχείο ή αντικείμενο που δεν "
                                                     "μπορεί να ελεγχθεί.")


def _ooxml_other_parts_text(zf: zipfile.ZipFile, already: set[str]) -> str:
    """All text of the XML parts the specific extractor did not read (layout-only parts excepted)."""
    out: list[str] = []
    for name in sorted(zf.namelist()):
        if name in already or not name.lower().endswith(".xml") or _OOXML_LAYOUT_PART.search(name):
            continue
        root = _xml_root(_read_member(zf, name))
        texts = [t.strip() for t in root.itertext() if t and t.strip()]
        # Attribute values can carry text too (sheet / defined names, alt text of pictures, custom properties).
        for el in root.iter():
            texts += [v.strip() for k, v in el.attrib.items()
                      if v and v.strip() and _local(k) in {"name", "descr", "title", "val"} and not v.strip().isdigit()]
        if texts:
            out.append("\n".join(texts))
    return "\n".join(out)


def _docx_text(data: bytes) -> str:
    zf = _safe_zip(data)
    _ooxml_guard(zf)
    names = zf.namelist()
    members = [n for n in names if re.fullmatch(
        r"word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml", n)]
    members += [n for n in names if n == "docProps/core.xml"]
    text = _ooxml_text(zf, members, {"t", "creator", "lastModifiedBy", "title", "subject", "description",
                                     "keywords"}, {"p", "br", "cr"})
    return text + "\n" + _ooxml_other_parts_text(zf, set(members))


def _pptx_text(data: bytes) -> str:
    zf = _safe_zip(data)
    _ooxml_guard(zf)
    names = zf.namelist()
    members = sorted(n for n in names if re.fullmatch(r"ppt/(slides/slide|notesSlides/notesSlide)\d+\.xml", n))
    members += [n for n in names if n == "docProps/core.xml"]
    text = _ooxml_text(zf, members, {"t", "creator", "lastModifiedBy", "title"}, {"p", "br"})
    return text + "\n" + _ooxml_other_parts_text(zf, set(members))


def _xlsx_shared_strings(zf: zipfile.ZipFile, names: set[str]) -> list[str]:
    if "xl/sharedStrings.xml" not in names:
        return []
    root = _xml_root(_read_member(zf, "xl/sharedStrings.xml"))
    return ["".join(t.text or "" for t in si.iter() if _local(t.tag) == "t") for si in root.iter() if _local(si.tag) == "si"]


def _xlsx_cell(c, shared: list[str]) -> str:
    ctype = c.get("t")
    value = ""
    for child in c.iter():
        lt = _local(child.tag)
        if lt == "v" and child.text is not None:
            value = child.text
        elif lt == "t" and ctype == "inlineStr" and child.text:
            value += child.text
    if ctype == "s" and value.isdigit() and int(value) < len(shared):
        return shared[int(value)]
    return value


def _xlsx_text(data: bytes) -> str:
    zf = _safe_zip(data)
    _ooxml_guard(zf)
    names = set(zf.namelist())
    shared = _xlsx_shared_strings(zf, names)
    out: list[str] = []
    sheets = sorted(n for n in names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n))
    for name in sheets:
        rows = (r for r in _xml_root(_read_member(zf, name)).iter() if _local(r.tag) == "row")
        out += ["\t".join(_xlsx_cell(c, shared) for c in row if _local(c.tag) == "c") for row in rows]
        out.append("\n")
    read = set(sheets) | {"xl/sharedStrings.xml"}
    if "docProps/core.xml" in names:
        out.append(_ooxml_text(zf, ["docProps/core.xml"], {"creator", "lastModifiedBy", "title"}, set()))
        read.add("docProps/core.xml")
    out.append(_ooxml_other_parts_text(zf, read))
    return "\n".join(out)


def _xls_text(data: bytes) -> str:
    import xlrd
    try:
        book = xlrd.open_workbook(file_contents=data, on_demand=True, formatting_info=False)
    except Exception as exc:  # xlrd raises many types on hostile files: any of them means unreadable (BLOCK)
        raise FileInspectionError("unreadable", "Το αρχείο Excel (.xls) δεν μπορεί να διαβαστεί.") from exc
    out: list[str] = []
    try:
        for idx in range(book.nsheets):
            sheet = book.sheet_by_index(idx)
            for r in range(sheet.nrows):
                row = []
                for value in sheet.row_values(r):
                    # 4111111111111111.0 -> 4111111111111111
                    row.append(str(int(value)) if isinstance(value, float) and value.is_integer() else str(value))
                out.append("\t".join(row))
            book.unload_sheet(idx)
    finally:
        book.release_resources()
    return "\n".join(out)


def _json_depth_ok(text: str) -> None:
    depth = max_depth = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            max_depth = max(max_depth, depth)
            if max_depth > MAX_JSON_DEPTH:
                raise FileInspectionError("too_deep", "Το JSON έχει υπερβολικό βάθος.")
        elif ch in "]}":
            depth -= 1


def _text_file(kind: str, data: bytes) -> str:
    text = _decode_text(data)
    if text is None:
        raise FileInspectionError("unreadable", "Το αρχείο κειμένου δεν έχει αναγνώσιμη κωδικοποίηση.")
    if kind == "json":
        _json_depth_ok(text)
        try:
            json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise FileInspectionError("corrupt", "Το JSON δεν είναι έγκυρο.") from exc
    if kind == "xml":
        root = _xml_root(text.encode("utf-8"))
        # Scan both the raw markup (attribute values) and the text content.
        text = text + "\n" + "\n".join(t for t in root.itertext() if t.strip())
    return text


def ocr_available() -> bool:
    if shutil.which("tesseract") is None:
        return False
    try:
        import pytesseract  # noqa: F401
        from PIL import Image  # noqa: F401
    except ImportError:
        return False
    return True


def _ocr_langs() -> str:
    try:
        import pytesseract
        langs = set(pytesseract.get_languages(config=""))
    except Exception:  # noqa: BLE001 - no tesseract / no language data: fall back to English
        langs = {"eng"}
    chosen = [lang for lang in ("ell", "eng") if lang in langs]
    return "+".join(chosen) or "eng"


def _image_text(data: bytes) -> str:
    if not ocr_available():
        raise FileInspectionError("ocr_unavailable",
                                  "Δεν υπάρχει τοπικό OCR για έλεγχο της εικόνας, οπότε δεν επιτρέπεται η αποστολή της.")
    import pytesseract
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(io.BytesIO(data)) as probe:
            probe.verify()
        img = Image.open(io.BytesIO(data))
        if img.width * img.height > MAX_IMAGE_PIXELS:
            raise FileInspectionError("too_large", "Η εικόνα έχει υπερβολικά μεγάλη ανάλυση.")
        img = img.convert("L")
        if max(img.size) < 1000:          # small screenshots: upscale for better OCR
            scale = 1000 / max(img.size)
            img = img.resize((max(1, int(img.width * scale)), max(1, int(img.height * scale))))
        return pytesseract.image_to_string(img, lang=_ocr_langs(), timeout=EXTRACT_TIMEOUT_S - 5)
    except FileInspectionError:
        raise
    except Image.DecompressionBombError as exc:
        raise FileInspectionError("too_large", "Η εικόνα είναι πιθανό decompression bomb.") from exc
    except RuntimeError as exc:   # pytesseract timeout
        raise FileInspectionError("timeout", "Ο έλεγχος της εικόνας δεν ολοκληρώθηκε εγκαίρως.") from exc
    except Exception as exc:  # any decoder error on a hostile image means unreadable (BLOCK)
        raise FileInspectionError("unreadable", "Η εικόνα είναι κατεστραμμένη ή δεν μπορεί να διαβαστεί.") from exc


MAX_PDF_OCR_IMAGES = 20


def _pdf_images_text(data: bytes) -> str:
    if not ocr_available():
        raise FileInspectionError("ocr_unavailable", "Το PDF δεν έχει κείμενο (σκαναρισμένο) και δεν υπάρχει τοπικό OCR "
                                                     "για έλεγχο, οπότε δεν επιτρέπεται η αποστολή του.")
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(data), strict=False)
    parts, seen = [], 0
    for page in reader.pages:
        for image in page.images:
            seen += 1
            if seen > MAX_PDF_OCR_IMAGES:
                raise FileInspectionError("too_many_images", "Το σκαναρισμένο PDF έχει υπερβολικά πολλές εικόνες για έλεγχο.")
            parts.append(_image_text(image.data))
    return "\n".join(parts)


def _extract(kind: str, data: bytes) -> dict:
    if kind == "pdf":
        from dlp.pdf_extract import PdfInspectionError, extract_pdf_text
        try:
            r = extract_pdf_text(data)
        except PdfInspectionError as exc:
            raise FileInspectionError(exc.code, exc.message) from exc
        if r["text"].strip():
            return {"text": r["text"], "pages": r["pages"]}
        # Scanned / image-only PDF: OCR the embedded page images (never let it through unchecked).
        return {"text": _pdf_images_text(data), "pages": r["pages"], "ocr": True}
    if kind == "docx":
        return {"text": _docx_text(data)}
    if kind == "xlsx":
        return {"text": _xlsx_text(data)}
    if kind == "pptx":
        return {"text": _pptx_text(data)}
    if kind == "xls":
        return {"text": _xls_text(data)}
    if kind in TEXT_KINDS:
        return {"text": _text_file(kind, data)}
    if kind in IMAGE_KINDS:
        return {"text": _image_text(data), "ocr": True}
    if kind == "doc":
        raise FileInspectionError("unsupported", "Τα παλιά αρχεία Word (.doc) δεν μπορούν να ελεγχθούν με ασφάλεια. "
                                                 "Αποθήκευσέ το ως .docx ή PDF.")
    raise FileInspectionError("unsupported", "Μη υποστηριζόμενος τύπος αρχείου: δεν μπορεί να ελεγχθεί, οπότε δεν αποστέλλεται.")


def extract_in_process(kind: str, data: bytes) -> dict:
    """Same as the isolated version, in-process (tests / small text files)."""
    result = _extract(kind, data)
    text = result.get("text") or ""
    if len(text) > MAX_TEXT_CHARS:
        raise FileInspectionError("too_much_text",
                                  f"Το αρχείο έχει πάνω από {MAX_TEXT_CHARS} χαρακτήρες κειμένου και δεν μπορεί να ελεγχθεί ολόκληρο.")
    return result


# ------------------------------------------------------------------ isolation
def apply_worker_limits() -> str | None:
    """Memory (RLIMIT_AS) and CPU (RLIMIT_CPU) limits for the extraction worker.
    Returns None when both are in force, otherwise why they could not be set."""
    try:
        import resource
    except ImportError:
        return "the resource module is not available on this OS"
    try:
        resource.setrlimit(resource.RLIMIT_AS, (EXTRACT_MEMORY_BYTES, EXTRACT_MEMORY_BYTES))
        resource.setrlimit(resource.RLIMIT_CPU, (EXTRACT_TIMEOUT_S, EXTRACT_TIMEOUT_S + 1))
    except (ValueError, OSError) as exc:
        return f"setrlimit failed: {exc}"
    return None


def unlimited_worker_allowed() -> bool:
    """FILE_SCAN_ALLOW_UNLIMITED=true lets files be inspected WITHOUT memory/CPU limits (development
    on an OS without them, e.g. Windows without Docker). Never set it in production."""
    return os.getenv("FILE_SCAN_ALLOW_UNLIMITED", "").lower() == "true"


NO_ISOLATION_MESSAGE = ("Ο ασφαλής έλεγχος αρχείων (όρια μνήμης/CPU) δεν είναι διαθέσιμος σε αυτόν τον server, "
                        "οπότε το αρχείο δεν μπορεί να ελεγχθεί.")


def _child_main() -> None:
    """Entry point of the isolated worker: kind on the first line of stdin, then the bytes.
    Answers one JSON object on stdout. Without its resource limits the worker refuses to parse
    anything (NO SCAN - NO SEND), unless FILE_SCAN_ALLOW_UNLIMITED=true."""
    import sys
    problem = apply_worker_limits()
    raw = sys.stdin.buffer.read()
    if problem and not unlimited_worker_allowed():
        out = {"ok": False, "code": "no_isolation", "message": NO_ISOLATION_MESSAGE, "detail": problem}
        sys.stdout.write(json.dumps(out, ensure_ascii=True))
        return
    kind, _, data = raw.partition(b"\n")
    try:
        out = {"ok": True, **extract_in_process(kind.decode("ascii"), data)}
    except FileInspectionError as exc:
        out = {"ok": False, "code": exc.code, "message": exc.message}
    except MemoryError:
        out = {"ok": False, "code": "too_large", "message": "Το αρχείο χρειάζεται υπερβολική μνήμη για έλεγχο."}
    except Exception:  # noqa: BLE001 - any parser failure on hostile input => unreadable => BLOCK
        out = {"ok": False, "code": "unreadable", "message": "Το αρχείο δεν μπορεί να διαβαστεί."}
    sys.stdout.write(json.dumps(out, ensure_ascii=True))


def extract_isolated(kind: str, data: bytes, timeout: float = EXTRACT_TIMEOUT_S) -> dict:
    """Run extraction in a fresh Python process (-I: no cwd/user-site imports) with
    CPU/memory limits and a wall-clock timeout. The process is killed on timeout."""
    import subprocess
    import sys
    worker = os.path.abspath(__file__)
    try:
        proc = subprocess.run([sys.executable, "-I", worker, "--worker"],  # noqa: S603 - fixed argv, data via stdin
                              input=kind.encode("ascii") + b"\n" + data,
                              capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise FileInspectionError("timeout", "Ο έλεγχος του αρχείου δεν ολοκληρώθηκε εγκαίρως.") from exc
    try:
        result = json.loads(proc.stdout.decode("utf-8") or "{}")
    except ValueError:
        result = {}
    if "ok" not in result:
        raise FileInspectionError("unreadable", "Ο έλεγχος του αρχείου διακόπηκε (όριο μνήμης/CPU).")
    if not result.pop("ok"):
        if result.get("code") == "no_isolation":
            logger.error("File inspection refused: worker limits unavailable (%s). Run in the Docker image, or set "
                         "FILE_SCAN_ALLOW_UNLIMITED=true for development only.", result.get("detail"))
        raise FileInspectionError(result.get("code", "unreadable"), result.get("message", "Το αρχείο δεν μπορεί να διαβαστεί."))
    return result


def inspect_file(data: bytes, filename: str | None = None, isolated: bool = True) -> dict:
    """Returns {"kind", "text", "pages"?, "ocr"?}. Raises FileInspectionError (=> BLOCK)."""
    if len(data) > MAX_FILE_BYTES:
        raise FileInspectionError("too_large", f"Το αρχείο ξεπερνά τα {MAX_FILE_BYTES // (1024 * 1024)} MB.")
    if not data:
        raise FileInspectionError("empty", "Το αρχείο είναι κενό.")
    kind = sniff(data, filename)
    if kind not in SUPPORTED_KINDS:
        raise FileInspectionError("unsupported", "Μη υποστηριζόμενος ή άγνωστος τύπος αρχείου: δεν αποστέλλεται χωρίς έλεγχο.")
    if not check_extension(kind, filename):
        raise FileInspectionError("type_mismatch", "Η επέκταση του αρχείου δεν ταιριάζει με το πραγματικό περιεχόμενό του.")
    use_process = isolated and os.getenv("AI_SHIELD_INPROCESS_EXTRACT", "").lower() != "true"
    result = extract_isolated(kind, data) if use_process else extract_in_process(kind, data)
    return {"kind": kind, **result}


if __name__ == "__main__" and "--worker" in __import__("sys").argv:
    import sys as _sys
    _sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # backend/: dlp.pdf_extract
    _child_main()
