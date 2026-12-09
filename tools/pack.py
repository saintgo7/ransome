#!/usr/bin/env python3
"""꾸러미 도구의 입구. 본체는 rgpackaging/rgpack.py"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from rgpackaging import rgpack  # noqa: E402

sys.exit(rgpack.main(sys.argv[1:]))
