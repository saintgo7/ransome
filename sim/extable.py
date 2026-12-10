"""contracts/ext.tsv 의 확장자 번호·문서·저엔트로피 표."""
import os

# id, 확장자, 문서, 저엔트로피. 계약 파일이 없을 때를 위한 같은 내용의 사본.
_ROWS = (
    (1, "zip", 1, 0),
    (2, "docx", 1, 0),
    (3, "xlsx", 1, 0),
    (4, "pptx", 1, 0),
    (5, "hwpx", 1, 0),
    (6, "jar", 0, 0),
    (7, "doc", 1, 0),
    (8, "xls", 1, 0),
    (9, "ppt", 1, 0),
    (10, "hwp", 1, 0),
    (11, "msi", 0, 0),
    (12, "pdf", 1, 0),
    (13, "jpg", 1, 0),
    (14, "jpeg", 1, 0),
    (15, "png", 1, 0),
    (16, "gif", 1, 0),
    (17, "mp4", 1, 0),
    (18, "mov", 1, 0),
    (19, "m4a", 1, 0),
    (20, "txt", 1, 1),
    (21, "csv", 1, 1),
    (22, "rtf", 1, 1),
    (23, "xml", 1, 1),
    (24, "html", 1, 1),
    (25, "htm", 1, 1),
    (26, "bmp", 1, 1),
    (27, "log", 0, 1),
    (28, "ini", 0, 1),
    (29, "sql", 0, 1),
    (30, "dbf", 1, 1),
    (31, "mdb", 1, 0),
    (32, "accdb", 1, 0),
    (33, "dwg", 1, 0),
    (34, "psd", 1, 0),
    (35, "cell", 1, 0),
    (36, "show", 1, 0),
    (37, "odt", 1, 0),
    (38, "7z", 1, 0),
    (39, "rar", 1, 0),
    (40, "mp3", 1, 0),
    (41, "avi", 1, 0),
    (42, "wav", 1, 0),
    (43, "tif", 1, 0),
    (44, "eml", 1, 0),
    (45, "pst", 1, 0),
)


def _find_table():
    here = os.path.dirname(os.path.abspath(__file__))
    current = here
    while True:
        candidate = os.path.join(current, "contracts", "ext.tsv")
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def _load():
    ids = {}
    doc = {}
    lowent = {}
    path = _find_table()
    if path is not None:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split("\t")
                    if len(parts) < 4:
                        continue
                    ext_id = int(parts[0])
                    ids[parts[1]] = ext_id
                    doc[ext_id] = int(parts[2])
                    lowent[ext_id] = int(parts[3])
            if ids:
                return ids, doc, lowent
        except (OSError, ValueError):
            pass
    for ext_id, name, is_doc, is_low in _ROWS:
        ids[name] = ext_id
        doc[ext_id] = is_doc
        lowent[ext_id] = is_low
    return ids, doc, lowent


EXT_IDS, EXT_DOC, EXT_LOWENT = _load()


def ext_id(name):
    return EXT_IDS.get(name.lower(), 0)


def is_doc_ext(name):
    return EXT_DOC.get(ext_id(name), 0) == 1


def is_lowent_ext(name):
    return EXT_LOWENT.get(ext_id(name), 0) == 1