"""常量定义"""
from __future__ import annotations

import os

__version__ = "0.1.0"

DEFAULT_CHUNK_SIZE = 64 * 1024

DEFAULT_MIN_SIZE = 0

DEFAULT_HASH_ALGORITHM = "sha256"

SUPPORTED_HASH_ALGORITHMS = ["md5", "sha1", "sha256", "sha512"]

SUPPORTED_IMAGE_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".tif",
    ".webp", ".svg", ".ico", ".heic", ".heif",
}

IMAGE_MIME_TYPES = {
    "image/jpeg", "image/jpg", "image/png", "image/gif", "image/bmp",
    "image/tiff", "image/webp", "image/svg+xml", "image/x-icon",
    "image/heic", "image/heif", "image/x-ms-bmp",
    "image/vnd.microsoft.icon",
}

PHASH_THRESHOLD = 10

MAX_WORKERS_MULTIPLIER = 2

REPORT_TIMESTAMP_FORMAT = "%Y%m%d_%H%M%S"

COLOR_GREEN_THRESHOLD = 1024 ** 3
COLOR_YELLOW_THRESHOLD = 100 * 1024 ** 2

DEFAULT_SKIP_DIRS = {
    ".git", ".svn", ".hg", ".idea", ".vscode",
    "__pycache__", "node_modules", ".venv", "venv",
    "$RECYCLE.BIN", "System Volume Information",
}

SIZE_UNITS = ["B", "KB", "MB", "GB", "TB", "PB"]


def format_size(size_bytes: int) -> str:
    """格式化文件大小为人类可读格式"""
    if size_bytes < 0:
        return "0 B"
    size = float(size_bytes)
    unit_index = 0
    while size >= 1024 and unit_index < len(SIZE_UNITS) - 1:
        size /= 1024
        unit_index += 1
    if unit_index == 0:
        return f"{int(size)} {SIZE_UNITS[unit_index]}"
    return f"{size:.2f} {SIZE_UNITS[unit_index]}"


def parse_size(size_str: str | int | float, strict: bool = False) -> int:
    """解析人类可读的文件大小字符串为字节数

    支持:
    - 纯数字 (字节): 1024, 0
    - 带单位: 64KB, 10MB, 1GB, 2TB, 1024B
    - 支持空格: "10 MB", "1.5 GB"
    - 支持小写: 10mb, 1gb

    Args:
        size_str: 大小字符串或数字
        strict: True 时对非法值抛出 ValueError，否则返回 0

    Raises:
        ValueError: strict=True 且格式非法或值为负数
    """
    if size_str is None:
        if strict:
            raise ValueError("大小值不能为 None")
        return 0

    if isinstance(size_str, (int, float)):
        val = int(size_str)
        if val < 0:
            if strict:
                raise ValueError(f"大小值不能为负数: {size_str}")
            return 0
        return val

    original = size_str
    size_str = str(size_str).strip()
    if not size_str:
        if strict:
            raise ValueError("大小值不能为空字符串")
        return 0

    upper = size_str.upper().replace(" ", "")

    multiplier = 1
    matched_unit = ""
    sorted_units = sorted(SIZE_UNITS, key=lambda u: -len(u))
    for unit in sorted_units:
        if upper.endswith(unit):
            multiplier = 1024 ** SIZE_UNITS.index(unit)
            matched_unit = unit
            upper = upper[:-len(unit)]
            break

    if not upper:
        if strict:
            raise ValueError(
                f"非法大小格式: '{original}'。"
                f"合法写法示例: 1024, 64KB, 10MB, 1GB, 2TB"
            )
        return 0

    try:
        value = float(upper)
    except ValueError:
        if strict:
            raise ValueError(
                f"非法大小格式: '{original}'。"
                f"合法写法示例: 1024, 64KB, 10MB, 1GB, 2TB"
            )
        return 0

    if value < 0:
        if strict:
            raise ValueError(f"大小值不能为负数: {original}")
        return 0

    result = int(value * multiplier)
    return result
