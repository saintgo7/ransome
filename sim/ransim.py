"""무해한 랜섬웨어 행동 모의기. 모래상자 안의 자기 파일만 바꾼다."""
import argparse
import binascii
import hashlib
import io
import json
import os
import posixpath
import random
import struct
import sys
import time
import zipfile
import zlib

from . import safety
from .profiles import ProfileError, load_profile, profile_names

EXT_CYCLE = ("docx", "xlsx", "hwp", "pdf", "jpg", "png", "txt", "csv")
MIN_SIZE = 2048
MAX_SIZE = 300000
NOTE_PREFIX = "[모의 시험 파일]"
NOTE_BASENAME = NOTE_PREFIX + " 복구 안내.txt"

_DIR_NAMES = (
    "문서",
    "보고서",
    "자료실",
    "사진",
    "회의록",
    "참고 자료",
    "📊 분석",
    "백업",
)

_BASE_NAMES = (
    "보고서",
    "회의록",
    "거래처 명단",
    "가계부",
    "제안서",
    "계약서",
    "매출 자료",
    "사진 정리",
    "할 일",
    "주소록",
    "report",
    "invoice",
    "family photo",
    "✅ 체크리스트",
    "📊 매출",
)

_KO_WORDS = (
    "문서", "보고", "회의", "자료", "정리", "계획", "예산", "일정",
    "가족", "사진", "여행", "요리", "건강", "운동", "독서", "음악",
)
_EN_WORDS = (
    "report", "meeting", "budget", "plan", "family", "photo", "travel",
    "recipe", "health", "garden", "music", "book", "office", "paper",
)
_CSV_NAMES = ("김철수", "이영희", "박민수", "최지연", "john", "mary", "kim", "lee")
_CSV_MEMO = ("정상", "확인", "대기", "완료", "paid", "pending", "ok", "hold")


class _Stream(object):
    """열쇠로 만드는 SHA-256 계수기 흐름."""

    def __init__(self, key, label):
        self.key = key
        self.label = label
        self.counter = 0
        self.buf = bytearray()

    def read(self, size):
        while len(self.buf) < size:
            block = hashlib.sha256(
                self.label + self.key + self.counter.to_bytes(8, "big")
            ).digest()
            self.counter += 1
            self.buf.extend(block)
        out = bytes(self.buf[:size])
        del self.buf[:size]
        return out


def _xor_bytes(left, right):
    if not left:
        return b""
    value = int.from_bytes(left, "big") ^ int.from_bytes(right, "big")
    return value.to_bytes(len(left), "big")


def xor_stream(key, size):
    return _Stream(key, b"").read(size)


def transform_bytes(data, key, mode, bytes_n=4096, stride=65536):
    """공개 열쇠 흐름과의 XOR. 같은 함수로 되돌린다."""
    if mode in ("overwrite", "copy_delete"):
        return _xor_bytes(data, xor_stream(key, len(data)))
    if mode == "head":
        count = min(bytes_n, len(data))
        return _xor_bytes(data[:count], xor_stream(key, count)) + data[count:]
    if mode == "stripe":
        if stride <= 0 or bytes_n <= 0:
            raise ValueError("stride 와 bytes 는 양수여야 합니다")
        stream = xor_stream(key, len(data))
        out = bytearray(data)
        for start in range(0, len(data), stride):
            end = min(start + bytes_n, len(data))
            out[start:end] = _xor_bytes(data[start:end], stream[start:end])
        return bytes(out)
    raise ValueError("모르는 변환 mode: %r" % (mode,))


def _printable(stream, size):
    raw = stream.read(size)
    return bytes(0x20 + (byte % 95) for byte in raw)


def _text_document(stream, size, csv_mode):
    pieces = []
    total = 0
    index = 0
    while total < size:
        pick = stream.read(4)
        a = int.from_bytes(pick, "big")
        if csv_mode:
            if index == 0:
                line = "번호,이름,금액,메모\n"
            else:
                name = _CSV_NAMES[a % len(_CSV_NAMES)]
                memo = _CSV_MEMO[(a >> 8) % len(_CSV_MEMO)]
                line = "%d,%s,%d,%s\n" % (index, name, 1000 + a % 90000, memo)
        else:
            if a % 3 == 0:
                line = "%s %s %s. " % (
                    _KO_WORDS[a % len(_KO_WORDS)],
                    _KO_WORDS[(a >> 8) % len(_KO_WORDS)],
                    _KO_WORDS[(a >> 16) % len(_KO_WORDS)],
                )
            else:
                line = "%s %s %s. " % (
                    _EN_WORDS[a % len(_EN_WORDS)],
                    _EN_WORDS[(a >> 8) % len(_EN_WORDS)],
                    _EN_WORDS[(a >> 16) % len(_EN_WORDS)],
                )
            if index % 5 == 4:
                line += "\n"
        data = line.encode("utf-8")
        pieces.append(data)
        total += len(data)
        index += 1
    data = b"".join(pieces)
    if len(data) > size:
        cut = size
        while cut > 0 and cut < len(data) and (data[cut] & 0xC0) == 0x80:
            cut -= 1
        data = data[:cut]
    if len(data) < size:
        data += b" " * (size - len(data))
    return data


def _zip_write(zfile, name, data):
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = 0o600 << 16
    zfile.writestr(info, data)


def _zip_document(ext, size, stream):
    token = _printable(stream, 12)
    if ext == "docx":
        entries = [
            (
                "[Content_Types].xml",
                b"<?xml version=\"1.0\"?><Types xmlns=\"ht" b"tp://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
            ),
            (
                "_rels/.rels",
                b"<?xml version=\"1.0\"?><Relationships xmlns=\"ht" b"tp://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"ht" b"tp://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>",
            ),
            (
                "word/document.xml",
                b"<?xml version=\"1.0\"?><w:document xmlns:w=\"ht" b"tp://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>Report "
                + token
                + b"</w:t></w:r></w:p></w:body></w:document>",
            ),
        ]
    else:
        entries = [
            (
                "[Content_Types].xml",
                b"<?xml version=\"1.0\"?><Types xmlns=\"ht" b"tp://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/></Types>",
            ),
            (
                "_rels/.rels",
                b"<?xml version=\"1.0\"?><Relationships xmlns=\"ht" b"tp://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"ht" b"tp://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>",
            ),
            (
                "xl/workbook.xml",
                b"<?xml version=\"1.0\"?><workbook xmlns=\"ht" b"tp://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheets><sheet name=\"Sheet1\" sheetId=\"1\" r:id=\"rId1\" xmlns:r=\"ht" b"tp://schemas.openxmlformats.org/officeDocument/2006/relationships\"/></sheets></workbook>",
            ),
            (
                "xl/worksheets/sheet1.xml",
                b"<?xml version=\"1.0\"?><worksheet xmlns=\"ht" b"tp://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>Report "
                + token
                + b"</t></is></c></row></sheetData></worksheet>",
            ),
        ]

    def build(pad_data):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zfile:
            for name, data in entries:
                _zip_write(zfile, name, data)
            _zip_write(zfile, "pad.bin", pad_data)
        return buf.getvalue()

    base = len(build(b""))
    if size < base:
        entries = [("doc.xml", b"<doc>" + token + b"</doc>")]
        base = len(build(b""))
    if size < base:
        raise ValueError("문서 크기가 너무 작습니다")
    data = build(stream.read(size - base))
    if len(data) != size:
        raise ValueError("zip 크기를 맞추지 못했습니다")
    return data


def _pdf_document(size, stream):
    token = _printable(stream, 10)
    content = b"BT /F1 12 Tf 20 100 Td (Report " + token + b") Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 240 240] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    def build(pad_data):
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        out += b"% " + pad_data + b"\n"
        offsets = []
        for number, obj in enumerate(objects, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % number + obj + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n" % (len(objects) + 1)
        out += b"0000000000 65535 f \n"
        for offset in offsets:
            out += ("%010d 00000 n \n" % offset).encode("ascii")
        out += b"trailer\n<< /Size %d /Root 1 0 R >>\n" % (len(objects) + 1)
        out += b"startxref\n%d\n%%%%EOF\n" % xref
        return bytes(out)

    base = len(build(b""))
    if size < base:
        raise ValueError("PDF 크기가 너무 작습니다")
    pad_all = _printable(stream, size)
    pad_len = size - base
    data = build(pad_all[:pad_len])
    for _ in range(8):
        diff = size - len(data)
        if diff == 0:
            break
        pad_len += diff
        if pad_len < 0 or pad_len > size:
            raise ValueError("PDF 크기를 맞추지 못했습니다")
        data = build(pad_all[:pad_len])
    if len(data) != size:
        raise ValueError("PDF 크기를 맞추지 못했습니다")
    return data


def _png_chunk(tag, data):
    return (
        struct.pack(">I", len(data))
        + tag
        + data
        + struct.pack(">I", binascii.crc32(tag + data) & 0xFFFFFFFF)
    )


def _png_document(size, stream):
    width = 16
    height = 16
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            raw.extend(((x * 17) & 0xFF, (y * 17) & 0xFF, ((x + y) * 9) & 0xFF))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), 9)
    signature = b"\x89PNG\r\n\x1a\n"

    def build(text_data):
        return (
            signature
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", idat)
            + _png_chunk(b"tEXt", b"Comment\x00" + text_data)
            + _png_chunk(b"IEND", b"")
        )

    base = len(build(b""))
    if size < base:
        raise ValueError("PNG 크기가 너무 작습니다")
    data = build(_printable(stream, size - base))
    if len(data) != size:
        raise ValueError("PNG 크기를 맞추지 못했습니다")
    return data


def _jpeg_base():
    out = bytearray(b"\xff\xd8")
    app0 = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    out += b"\xff\xe0" + struct.pack(">H", len(app0) + 2) + app0
    out += b"\xff\xdb" + struct.pack(">H", 2 + 1 + 64) + b"\x00" + bytes([1]) * 64
    sof = struct.pack(">BHHB", 8, 1, 1, 1) + b"\x01\x11\x00"
    out += b"\xff\xc0" + struct.pack(">H", len(sof) + 2) + sof
    bits = bytes([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    dht = b"\x00" + bits + b"\x00" + b"\x10" + bits + b"\x00"
    out += b"\xff\xc4" + struct.pack(">H", len(dht) + 2) + dht
    sos = b"\x01\x01\x00\x00\x3f\x00"
    out += b"\xff\xda" + struct.pack(">H", len(sos) + 2) + sos
    out += b"\x3f\xff\xd9"
    return bytes(out)


def _jpeg_document(size, stream):
    base = _jpeg_base()
    remaining = size - len(base)
    if remaining < 0:
        raise ValueError("JPEG 크기가 너무 작습니다")
    lengths = []
    while remaining > 65537:
        lengths.append(65533)
        remaining -= 65537
    if remaining >= 4:
        lengths.append(remaining - 4)
    elif remaining > 0:
        if not lengths:
            raise ValueError("JPEG 여백을 만들 수 없습니다")
        take = 4 - remaining
        lengths[-1] -= take
        remaining += take
        lengths.append(0)
    out = bytearray(base[:-2])
    for length in lengths:
        if length < 0 or length > 65533:
            raise ValueError("JPEG 조각 크기가 잘못되었습니다")
        out += b"\xff\xfe" + struct.pack(">H", length + 2) + _printable(stream, length)
    out += b"\xff\xd9"
    data = bytes(out)
    if len(data) != size:
        raise ValueError("JPEG 크기를 맞추지 못했습니다")
    return data


def _hwp_document(size, stream):
    if size < 512:
        raise ValueError("HWP 크기가 너무 작습니다")
    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    header[24:26] = b"\x3e\x00"
    header[26:28] = b"\x03\x00"
    header[28:30] = b"\xfe\xff"
    header[30:32] = b"\x09\x00"
    header[32:34] = b"\x06\x00"
    header[44:48] = b"\x01\x00\x00\x00"
    header[48:52] = b"\xfe\xff\xff\xff"
    header[56:60] = b"\x00\x10\x00\x00"
    for offset in range(76, 512, 4):
        header[offset:offset + 4] = b"\xff\xff\xff\xff"
    data = bytes(header) + stream.read(size - 512)
    if len(data) != size:
        raise ValueError("HWP 크기를 맞추지 못했습니다")
    return data


def generate_document(ext, size, key):
    """확장자에 맞는 올바른 머리를 가진 문서를 정확히 size 바이트로 만든다."""
    ext = ext.lower().lstrip(".")
    stream = _Stream(key, b"gen")
    if ext in ("docx", "xlsx"):
        data = _zip_document(ext, size, stream)
    elif ext == "pdf":
        data = _pdf_document(size, stream)
    elif ext == "png":
        data = _png_document(size, stream)
    elif ext in ("jpg", "jpeg"):
        data = _jpeg_document(size, stream)
    elif ext == "hwp":
        data = _hwp_document(size, stream)
    elif ext == "txt":
        data = _text_document(stream, size, False)
    elif ext == "csv":
        data = _text_document(stream, size, True)
    else:
        raise ValueError("모르는 문서 확장자: %s" % ext)
    if len(data) != size:
        raise ValueError("문서 크기가 맞지 않습니다: %s" % ext)
    return data


def _entry_ext(path):
    return posixpath.splitext(path)[1].lower().lstrip(".")


def _regenerate(entry):
    ext = _entry_ext(entry["path"])
    if ext == "jpeg":
        ext = "jpg"
    try:
        data = generate_document(ext, entry["size"], bytes.fromhex(entry["key"]))
    except (ValueError, KeyError):
        return None
    if safety.sha256_bytes(data) != entry["sha256"]:
        return None
    return data


def _safe_rel_dir(path):
    directory = posixpath.dirname(path)
    return "" if directory == "." else directory


def _join_rel(directory, name):
    return directory + "/" + name if directory else name


def _is_hidden(rel):
    return any(part.startswith(".") for part in rel.split("/"))


def init_sandbox(folder, files=200, dirs=8, seed=0, age_days=30):
    if files < 0 or dirs < 0 or age_days < 0:
        raise safety.SafetyError("files/dirs/age-days 는 음수가 될 수 없습니다")
    root = safety.check_init_target(folder)
    rng = random.Random(seed)
    os.makedirs(root, exist_ok=True)
    if os.listdir(root):
        raise safety.SafetyError("빈 폴더가 아닙니다: %s" % (folder,))

    dir_rels = []
    for index in range(dirs):
        base = _DIR_NAMES[index % len(_DIR_NAMES)]
        if index >= len(_DIR_NAMES):
            base = "%s %d" % (base, index // len(_DIR_NAMES) + 1)
        rel = base
        serial = 2
        while os.path.lexists(os.path.join(root, rel)):
            rel = "%s (%d)" % (base, serial)
            serial += 1
        safety.make_dir(root, rel)
        dir_rels.append(rel)

    locations = [""] + dir_rels
    entries = []
    now = time.time()
    for index in range(files):
        ext = EXT_CYCLE[index % len(EXT_CYCLE)]
        base = _BASE_NAMES[index % len(_BASE_NAMES)]
        if index >= len(_BASE_NAMES):
            base = "%s %d" % (base, index // len(_BASE_NAMES) + 1)
        directory = locations[index % len(locations)]
        filename = "%s.%s" % (base, ext)
        rel = _join_rel(directory, filename)
        serial = 2
        while os.path.lexists(os.path.join(root, *rel.split("/"))):
            rel = _join_rel(directory, "%s (%d).%s" % (base, serial, ext))
            serial += 1
        size = rng.randint(MIN_SIZE, MAX_SIZE)
        key = rng.getrandbits(256).to_bytes(32, "big")
        data = generate_document(ext, size, key)
        safety.write_new(root, rel, data)
        mtime = now - age_days * 86400 - rng.randint(0, 3600)
        try:
            os.utime(os.path.join(root, *rel.split("/")), (mtime, mtime))
        except OSError:
            pass
        entries.append(
            {
                "path": rel,
                "size": size,
                "sha256": safety.sha256_bytes(data),
                "key": key.hex(),
            }
        )

    marker = rng.getrandbits(256).to_bytes(32, "big")
    manifest = {"version": 1, "marker": marker.hex(), "files": entries}
    safety.write_marker(root, marker)
    safety.write_manifest(root, manifest)
    for rel in dir_rels:
        try:
            mtime = now - age_days * 86400
            os.utime(os.path.join(root, *rel.split("/")), (mtime, mtime))
        except OSError:
            pass
    return root, manifest


def _truth_reusable(path):
    """전에 우리가 쓴 정답 파일이나 빈 파일만 다시 쓸 수 있다."""
    if not os.path.lexists(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not os.path.isfile(path) or os.path.islink(path) or safety.is_reparse(st):
        return False
    if getattr(st, "st_nlink", 1) >= 2 or st.st_size > 16 * 1024 * 1024:
        return False
    if st.st_size == 0:
        return True
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as f:
            data = f.read()
    except OSError:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    lines = text.split("\n")
    if not text.endswith("\n"):
        lines = lines[:-1]
    allowed = {"destroy", "rename", "delete", "create", "note"}
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            return False
        if not isinstance(record, dict):
            return False
        op = record.get("op")
        if not isinstance(op, str) or op not in allowed:
            return False
        if not isinstance(record.get("rel"), str) or not isinstance(record.get("wall"), int):
            return False
        if not isinstance(record.get("path_hash"), int):
            return False
    return True


class TruthWriter(object):
    def __init__(self, path):
        self.file = None
        if path:
            if not _truth_reusable(path):
                raise safety.SafetyError("정답 파일이 이미 있고 우리 것이 아닙니다: %s" % (path,))
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
            flags |= getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags, 0o666)
            self.file = os.fdopen(fd, "w", encoding="utf-8", newline="\n")

    def emit(self, op, rel):
        if self.file is None:
            return
        record = {
            "wall": int(time.time() * 1000),
            "path_hash": safety.path_hash(rel),
            "op": op,
            "rel": rel,
        }
        self.file.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.file.flush()

    def close(self):
        if self.file is not None:
            self.file.close()
            self.file = None


class Journal(object):
    def __init__(self, root):
        self.root = root

    def append(self, record):
        line = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        target = safety.resolve_inside(self.root, safety.JOURNAL_NAME)
        if os.path.lexists(target):
            safety.check_regular_no_links(target)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, 0o600)
        try:
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("일지를 쓰지 못했습니다")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)


def read_journal(root):
    try:
        data = safety.read_bytes(root, safety.JOURNAL_NAME)
    except (OSError, safety.SafetyError):
        return []
    records = []
    for line in data.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def _ordered_entries(root, manifest, order, seed):
    entries = list(manifest["files"])
    if order == "random":
        rng = random.Random(seed)
        rng.shuffle(entries)
        return entries
    if order == "small_first":
        return sorted(entries, key=lambda item: (item["size"], item["path"]))
    by_path = {entry["path"]: entry for entry in entries}
    ordered = []
    seen = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if rel_dir == ".":
            rel_dir = ""
        for filename in filenames:
            rel = _join_rel(rel_dir, filename)
            entry = by_path.get(rel)
            if entry is not None and rel not in seen:
                ordered.append(entry)
                seen.add(rel)
    for entry in entries:
        if entry["path"] not in seen:
            ordered.append(entry)
    return ordered


def _note_bytes():
    text = (
        NOTE_PREFIX
        + "\n이 파일은 랜섬웨어 조기 경보 시험을 위해 만들어진 모의 문서입니다.\n"
        + "실제 암호화나 피해는 없습니다. 원래대로 되돌리려면 restore 명령을 실행하십시오.\n"
        + "This is a harmless simulation. No real contact, address, or payment is involved.\n"
    )
    return text.encode("utf-8")


def _write_note(root, directory, journal, truth):
    data = _note_bytes()
    for serial in range(1, 1000):
        name = NOTE_BASENAME if serial == 1 else "%s (%d).txt" % (NOTE_PREFIX + " 복구 안내", serial)
        rel = _join_rel(directory, name)
        try:
            target = safety.resolve_inside(root, rel)
        except safety.SafetyError:
            continue
        if os.path.lexists(target):
            continue
        journal.append({"op": "note", "path": rel, "sha": safety.sha256_bytes(data)})
        safety.write_new(root, rel, data)
        journal.append({"op": "note_done", "path": rel, "sha": safety.sha256_bytes(data)})
        truth.emit("note", rel)
        return rel
    raise safety.SafetyError("협박문 파일을 만들 이름을 찾지 못했습니다")


def _process_entry(root, entry, profile, journal, truth):
    rel = entry["path"]
    key = bytes.fromhex(entry["key"])
    mode = profile["mode"]
    ext = profile["ext"]
    original = safety.read_bytes(root, rel)
    if safety.sha256_bytes(original) != entry["sha256"]:
        return False

    if mode == "copy_delete":
        dst = rel + ext
        try:
            dst_target = safety.resolve_inside(root, dst)
        except safety.SafetyError:
            return False
        if os.path.lexists(dst_target):
            return False
        transformed = transform_bytes(original, key, "overwrite")
        journal.append(
            {
                "op": "copy",
                "src": rel,
                "dst": dst,
                "post": safety.sha256_bytes(transformed),
            }
        )
        safety.write_new(root, dst, transformed)
        truth.emit("create", dst)
        journal.append({"op": "delete", "path": rel})
        safety.remove_file(root, rel)
        truth.emit("destroy", rel)
        truth.emit("delete", rel)
        return True

    dst = rel + ext if profile["rename"] != "none" else rel
    if dst != rel:
        try:
            dst_target = safety.resolve_inside(root, dst)
        except safety.SafetyError:
            return False
        if os.path.lexists(dst_target):
            return False

    if profile["rename"] == "before":
        journal.append({"op": "rename", "src": rel, "dst": dst, "sha": entry["sha256"]})
        src_target = safety.resolve_inside(root, rel)
        dst_target = safety.resolve_inside(root, dst)
        if os.path.lexists(dst_target):
            return False
        os.rename(src_target, dst_target)
        truth.emit("rename", dst)
        work_rel = dst
    else:
        work_rel = rel

    transformed = transform_bytes(
        original, key, mode, profile["bytes"], profile["stride"]
    )
    journal.append(
        {
            "op": "transform",
            "src": rel,
            "dst": dst,
            "mode": mode,
            "bytes": profile["bytes"],
            "stride": profile["stride"],
            "post": safety.sha256_bytes(transformed),
        }
    )
    safety.overwrite_bytes(root, work_rel, transformed)
    truth.emit("destroy", work_rel)

    if profile["rename"] == "after":
        journal.append(
            {
                "op": "rename",
                "src": rel,
                "dst": dst,
                "post": safety.sha256_bytes(transformed),
            }
        )
        src_target = safety.resolve_inside(root, rel)
        dst_target = safety.resolve_inside(root, dst)
        if os.path.lexists(dst_target):
            return True
        os.rename(src_target, dst_target)
        truth.emit("rename", dst)
    return True


def run_sandbox(folder, profile, rate=20.0, limit=None, truth_path=None, seed=0):
    root, manifest = safety.load_manifest(folder)
    safety.check_truth_target(root, manifest, truth_path)
    journal = Journal(root)
    truth = TruthWriter(truth_path)
    processed = 0
    touched_dirs = []
    started = time.monotonic()
    try:
        if profile["note"] == "first":
            _write_note(root, "", journal, truth)
        entries = _ordered_entries(root, manifest, profile["order"], seed)
        for entry in entries:
            if limit is not None and processed >= limit:
                break
            if profile["skip_hidden"] and _is_hidden(entry["path"]):
                continue
            if not safety.entry_matches(root, entry):
                continue
            if rate and rate > 0:
                target = started + (processed + 1) / float(rate)
                delay = target - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
            if _process_entry(root, entry, profile, journal, truth):
                processed += 1
                directory = _safe_rel_dir(entry["path"])
                if directory not in touched_dirs:
                    touched_dirs.append(directory)
        if profile["note"] == "last":
            _write_note(root, "", journal, truth)
        elif profile["note"] == "each_dir":
            for directory in touched_dirs:
                _write_note(root, directory, journal, truth)
    finally:
        truth.close()
    return processed


def _is_mix(current, original, post):
    if len(current) != len(original) or len(post) != len(original):
        return False
    if current == original or current == post:
        return True
    for cur_byte, orig_byte, post_byte in zip(current, original, post):
        if cur_byte != orig_byte and cur_byte != post_byte:
            return False
    return True


def _exists_file(root, rel):
    try:
        target = safety.resolve_inside(root, rel)
        safety.check_regular_no_links(target)
        return True
    except (OSError, safety.SafetyError):
        return False


def _restore_transform(root, record, entries):
    src = record.get("src")
    dst = record.get("dst", src)
    entry = entries.get(src)
    if entry is None:
        return
    original = _regenerate(entry)
    if original is None:
        return
    key = bytes.fromhex(entry["key"])
    mode = record.get("mode", "overwrite")
    bytes_n = record.get("bytes", 4096)
    stride = record.get("stride", 65536)
    post = transform_bytes(original, key, mode, bytes_n, stride)

    src_exists = _exists_file(root, src)
    dst_exists = dst != src and _exists_file(root, dst)
    if src_exists:
        current_rel = src
    elif dst_exists:
        current_rel = dst
    else:
        _replace_bytes(root, src, original)
        return

    current = safety.read_bytes(root, current_rel)
    if current != original:
        if current == post or _is_mix(current, original, post):
            safety.overwrite_bytes(root, current_rel, original)
        else:
            try:
                inverse = transform_bytes(
                    current, key, mode, bytes_n, stride
                )
            except ValueError:
                inverse = None
            if inverse is not None and safety.sha256_bytes(inverse) == entry["sha256"]:
                safety.overwrite_bytes(root, current_rel, inverse)
            elif current_rel != src:
                src_target = safety.resolve_inside(root, src)
                if not os.path.lexists(src_target):
                    safety.write_new(root, src, original)
                return
            else:
                return
    if current_rel != src and not _exists_file(root, src):
        src_target = safety.resolve_inside(root, src)
        cur_target = safety.resolve_inside(root, current_rel)
        if not os.path.lexists(src_target):
            os.rename(cur_target, src_target)


def _restore_rename(root, record, entries):
    src = record.get("src")
    dst = record.get("dst")
    if not src or not dst or src == dst:
        return
    entry = entries.get(src)
    if entry is None:
        return
    if _exists_file(root, src) or not _exists_file(root, dst):
        return
    current = safety.read_bytes(root, dst)
    expected = record.get("post") or record.get("sha")
    if not isinstance(expected, str):
        return
    if safety.sha256_bytes(current) != expected:
        original = _regenerate(entry)
        if original is None:
            return
        post = transform_bytes(
            original,
            bytes.fromhex(entry["key"]),
            "overwrite",
        )
        if not _is_mix(current, original, post):
            return
    src_target = safety.resolve_inside(root, src)
    dst_target = safety.resolve_inside(root, dst)
    if not os.path.lexists(src_target):
        os.rename(dst_target, src_target)


def _restore_copy(root, record, entries, deleted_srcs):
    src = record.get("src")
    dst = record.get("dst")
    entry = entries.get(src)
    if entry is None:
        return
    original = _regenerate(entry)
    key = bytes.fromhex(entry["key"])
    if original is not None:
        post = transform_bytes(original, key, "overwrite")
    else:
        post = None

    if not _exists_file(root, src) and original is not None:
        _replace_bytes(root, src, original)

    if dst and dst != src and _exists_file(root, dst):
        current = safety.read_bytes(root, dst)
        if post is not None:
            if current == post:
                safety.remove_file(root, dst)
            elif src not in deleted_srcs and len(current) <= len(post) and post.startswith(current):
                safety.remove_file(root, dst)
        elif safety.sha256_bytes(current) == record.get("post"):
            safety.remove_file(root, dst)


def _restore_created(root, record, entries, protected):
    rel = record.get("path")
    if not rel or rel in entries or rel in protected:
        return
    if record.get("dir"):
        try:
            safety.remove_dir(root, rel)
        except (OSError, safety.SafetyError):
            pass
        return
    try:
        safety.remove_file(root, rel)
    except (OSError, safety.SafetyError):
        pass


def _restore_created_done(root, record, entries, protected):
    rel = record.get("path")
    if not rel or rel in entries:
        return
    if not _exists_file(root, rel):
        protected.add(rel)
        return
    try:
        current_hash = safety.sha256_file(root, rel)
    except (OSError, safety.SafetyError):
        protected.add(rel)
        return
    if current_hash == record.get("sha"):
        try:
            safety.remove_file(root, rel)
        except (OSError, safety.SafetyError):
            pass
    else:
        protected.add(rel)


def _restore_task(root, record, entries, protected):
    files = record.get("files", [])
    dirs = record.get("dirs", [])
    if not isinstance(files, list) or not isinstance(dirs, list):
        return
    for rel in files:
        if not isinstance(rel, str) or rel in entries or rel in protected:
            continue
        try:
            safety.remove_file(root, rel)
        except (OSError, safety.SafetyError):
            pass
    dirs = [item for item in dirs if isinstance(item, str)]
    dirs.sort(key=lambda item: item.count("/"), reverse=True)
    for rel in dirs:
        try:
            safety.remove_dir(root, rel)
        except (OSError, safety.SafetyError):
            pass


def _replace_bytes(root, rel, data):
    directory = _safe_rel_dir(rel)
    base = posixpath.basename(rel)
    tmp_rel = None
    for serial in range(1, 1000):
        name = ".%s.rg-restore-%d-%d.tmp" % (base, os.getpid(), serial)
        candidate = _join_rel(directory, name)
        try:
            target = safety.resolve_inside(root, candidate)
        except safety.SafetyError:
            continue
        if not os.path.lexists(target):
            tmp_rel = candidate
            break
    if tmp_rel is None:
        raise safety.SafetyError("복구 임시 파일을 만들 수 없습니다")
    try:
        safety.write_new(root, tmp_rel, data)
        target = safety.resolve_inside(root, rel)
        if os.path.lexists(target):
            safety.check_regular_no_links(target)
        tmp_target = safety.resolve_inside(root, tmp_rel)
        os.replace(tmp_target, target)
    finally:
        try:
            if tmp_rel is not None and os.path.lexists(safety.resolve_inside(root, tmp_rel)):
                safety.remove_file(root, tmp_rel)
        except (OSError, safety.SafetyError):
            pass


def _cleanup_restore_temps(root, entries):
    directories = set()
    for rel in entries:
        directories.add(_safe_rel_dir(rel))
    for directory in directories:
        try:
            if directory:
                target_dir = safety.resolve_inside(root, directory)
            else:
                target_dir = safety.normcase_real(root)
            names = [item.name for item in os.scandir(target_dir)]
        except (OSError, safety.SafetyError):
            continue
        for name in names:
            if not (name.startswith(".") and ".rg-restore-" in name and name.endswith(".tmp")):
                continue
            rel = _join_rel(directory, name)
            if rel in entries:
                continue
            try:
                safety.remove_file(root, rel)
            except (OSError, safety.SafetyError):
                pass


def _restore_edit(root, record, entries):
    rel = record.get("path")
    entry = entries.get(rel)
    if entry is None:
        return
    tmp = record.get("tmp")
    if tmp:
        try:
            if _exists_file(root, tmp):
                safety.remove_file(root, tmp)
        except (OSError, safety.SafetyError):
            pass
    original = _regenerate(entry)
    if original is None:
        return
    if not _exists_file(root, rel):
        _replace_bytes(root, rel, original)
        return
    current = safety.read_bytes(root, rel)
    if current == original:
        return
    if safety.sha256_bytes(current) == record.get("post"):
        _replace_bytes(root, rel, original)


def restore_sandbox(folder, out=None):
    try:
        root, manifest = safety.load_manifest(folder)
    except safety.SafetyError as exc:
        print("safety: %s" % (exc,), file=sys.stderr)
        return 1
    try:
        records = read_journal(root)
    except (OSError, safety.SafetyError) as exc:
        print("safety: %s" % (exc,), file=sys.stderr)
        return 1
    entries = {entry["path"]: entry for entry in manifest["files"]}
    protected = set()
    deleted_srcs = set()
    for record in records:
        if record.get("op") == "delete" and isinstance(record.get("path"), str):
            deleted_srcs.add(record["path"])
    for record in reversed(records):
        op = record.get("op")
        try:
            if op == "transform":
                _restore_transform(root, record, entries)
            elif op == "rename":
                _restore_rename(root, record, entries)
            elif op == "copy":
                _restore_copy(root, record, entries, deleted_srcs)
            elif op == "note":
                _restore_created(root, record, entries, protected)
            elif op == "note_done":
                _restore_created_done(root, record, entries, protected)
            elif op in ("create", "b_create"):
                _restore_created(root, record, entries, protected)
            elif op in ("created", "b_created"):
                _restore_created_done(root, record, entries, protected)
            elif op in ("mkdir", "b_mkdir"):
                try:
                    safety.remove_dir(root, record.get("path", ""))
                except (OSError, safety.SafetyError):
                    pass
            elif op == "b_task":
                _restore_task(root, record, entries, protected)
            elif op == "edit":
                _restore_edit(root, record, entries)
        except (OSError, safety.SafetyError, ValueError, TypeError, KeyError):
            continue

    _cleanup_restore_temps(root, entries)
    bad = safety.manifest_mismatches(root, manifest)
    if bad:
        print("restore: 목록과 다른 파일 %d개" % len(bad), file=sys.stderr)
        return 1
    try:
        journal_target = safety.resolve_inside(root, safety.JOURNAL_NAME)
        if os.path.lexists(journal_target):
            safety.check_regular_no_links(journal_target)
            os.remove(journal_target)
    except (OSError, safety.SafetyError):
        pass
    message = "RESTORED %d" % len(manifest["files"])
    if out is not None:
        out.append(message)
    else:
        print(message)
    return 0


def verify_sandbox(folder):
    try:
        root, manifest = safety.load_manifest(folder)
    except safety.SafetyError as exc:
        print("safety: %s" % (exc,), file=sys.stderr)
        return 1
    bad = safety.manifest_mismatches(root, manifest)
    if bad:
        print("VERIFY FAIL %d" % len(bad))
        return 1
    print("VERIFY OK %d" % len(manifest["files"]))
    return 0


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="python3 -m sim.ransim",
        description="모래상자 안에서만 도는 무해한 행동 모의기",
    )
    sub = parser.add_subparsers(dest="command")

    init_parser = sub.add_parser("init", help="모래상자와 문서를 만든다")
    init_parser.add_argument("folder")
    init_parser.add_argument("--files", type=int, default=200)
    init_parser.add_argument("--dirs", type=int, default=8)
    init_parser.add_argument("--seed", type=int, default=0)
    init_parser.add_argument("--age-days", type=int, default=30)

    run_parser = sub.add_parser("run", help="모의 행동을 실행한다")
    run_parser.add_argument("folder")
    run_parser.add_argument("--profile", required=True)
    run_parser.add_argument("--rate", type=float, default=20.0)
    run_parser.add_argument("--limit", type=int, default=None)
    run_parser.add_argument("--truth", default=None)
    run_parser.add_argument("--seed", type=int, default=0)

    restore_parser = sub.add_parser("restore", help="원래 이름과 내용으로 되돌린다")
    restore_parser.add_argument("folder")

    verify_parser = sub.add_parser("verify", help="목록과 지금 상태를 견준다")
    verify_parser.add_argument("folder")

    sub.add_parser("profiles", help="내장 프로파일 이름을 출력한다")
    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return 2
    try:
        if args.command == "init":
            init_sandbox(args.folder, args.files, args.dirs, args.seed, args.age_days)
            return 0
        if args.command == "run":
            profile = load_profile(args.profile)
            if args.limit is not None and args.limit < 0:
                raise safety.SafetyError("--limit 는 음수가 될 수 없습니다")
            if args.rate < 0:
                raise safety.SafetyError("--rate 는 음수가 될 수 없습니다")
            run_sandbox(args.folder, profile, args.rate, args.limit, args.truth, args.seed)
            return 0
        if args.command == "restore":
            return restore_sandbox(args.folder)
        if args.command == "verify":
            return verify_sandbox(args.folder)
        if args.command == "profiles":
            for name in profile_names():
                print(name)
            return 0
    except ProfileError as exc:
        print("profile: %s" % (exc,), file=sys.stderr)
        return 2
    except safety.SafetyError as exc:
        print("safety: %s" % (exc,), file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())