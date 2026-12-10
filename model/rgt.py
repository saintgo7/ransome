"""RGT1 표 읽기·쓰기·정수 평가. C 계약과 같은 규칙."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

HEADER = struct.Struct("<4sHHHHIi")
NODE = struct.Struct("<HHHHi")
LEAF = 0xFFFF
INT32_MAX = 0x7FFFFFFF
INT32_MIN = -0x80000000


@dataclass(frozen=True)
class Node:
    feature: int
    left: int
    right: int
    value: int


@dataclass(frozen=True)
class Model:
    nfeat: int
    ntrees: int
    bias_q16: int
    roots: tuple[int, ...]
    nodes: tuple[Node, ...]


def pack_model(
    roots: list[int] | tuple[int, ...],
    nodes: list[Node] | tuple[Node, ...],
    bias_q16: int,
    nfeat: int = 40,
) -> bytes:
    ntrees = len(roots)
    if not 1 <= ntrees <= 512:
        raise ValueError("ntrees 범위")
    if not 1 <= len(nodes) <= 65535:
        raise ValueError("nnodes 범위")
    if not 1 <= nfeat <= 64:
        raise ValueError("nfeat 범위")
    body = bytearray(HEADER.pack(b"RGT1", 1, nfeat, ntrees, 0, len(nodes), bias_q16))
    for root in roots:
        body += struct.pack("<H", root)
    if ntrees % 2:
        body += b"\x00\x00"
    for node in nodes:
        body += NODE.pack(node.feature, node.left, node.right, 0, node.value)
    body += struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)
    return bytes(body)


def _layout(blob: bytes) -> tuple[int, int, int, int, int, int] | int:
    n = len(blob)
    if n < HEADER.size:
        return -1
    magic, version, nfeat, ntrees, reserved, nnodes, bias = HEADER.unpack_from(blob, 0)
    if magic != b"RGT1" or version != 1 or reserved != 0:
        return -2
    if not 1 <= nfeat <= 64 or not 1 <= ntrees <= 512 or not 1 <= nnodes <= 65535:
        return -3
    roots_bytes = ntrees * 2 + (2 if ntrees % 2 else 0)
    total = HEADER.size + roots_bytes + nnodes * NODE.size + 4
    if n != total:
        return -3
    return nfeat, ntrees, nnodes, bias, HEADER.size, HEADER.size + roots_bytes


def check(blob: bytes) -> int:
    layout = _layout(blob)
    if isinstance(layout, int):
        return layout
    nfeat, ntrees, nnodes = layout[0], layout[1], layout[2]
    roots_off, nodes_off = layout[4], layout[5]
    stored = struct.unpack_from("<I", blob, len(blob) - 4)[0]
    if stored != (zlib.crc32(blob[:-4]) & 0xFFFFFFFF):
        return -4
    roots = struct.unpack_from(f"<{ntrees}H", blob, roots_off)
    for root in roots:
        if root >= nnodes:
            return -5
    if ntrees % 2:
        pad = struct.unpack_from("<H", blob, roots_off + ntrees * 2)[0]
        if pad != 0:
            return -5
    for i in range(nnodes):
        unpacked = NODE.unpack_from(blob, nodes_off + i * NODE.size)
        feature, left, right, node_reserved = unpacked[0], unpacked[1], unpacked[2], unpacked[3]
        if node_reserved != 0:
            return -5
        if feature == LEAF:
            if left != 0 or right != 0:
                return -5
        else:
            if feature >= nfeat:
                return -5
            if left <= i or left >= nnodes:
                return -5
            if right <= i or right >= nnodes:
                return -5
    return 0


def parse(blob: bytes) -> Model:
    rc = check(blob)
    if rc != 0:
        raise ValueError(f"RGT1 검사 실패: {rc}")
    layout = _layout(blob)
    assert not isinstance(layout, int)
    nfeat, ntrees, nnodes, bias, roots_off, nodes_off = layout
    roots = struct.unpack_from(f"<{ntrees}H", blob, roots_off)
    nodes: list[Node] = []
    for i in range(nnodes):
        unpacked = NODE.unpack_from(blob, nodes_off + i * NODE.size)
        nodes.append(Node(unpacked[0], unpacked[1], unpacked[2], unpacked[4]))
    return Model(nfeat, ntrees, bias, tuple(roots), tuple(nodes))


def eval_q16(model: Model, feat: list[int] | tuple[int, ...]) -> int:
    if len(feat) != model.nfeat:
        raise ValueError("특징 수가 다릅니다")
    acc = int(model.bias_q16)
    for root in model.roots:
        index = root
        while True:
            node = model.nodes[index]
            if node.feature == LEAF:
                acc += node.value
                break
            index = node.left if feat[node.feature] <= node.value else node.right
    if acc > INT32_MAX:
        return INT32_MAX
    if acc < INT32_MIN:
        return INT32_MIN
    return acc
