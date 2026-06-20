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


def parse_size(size_str: str) -> int:
    """解析人类可读的文件大小字符串为字节数"""
    if size_str is None:
        return 0
    size_str = str(size_str).strip().upper().replace(" ", "")
    if not size_str:
        return 0

    multiplier = 1
    for i, unit in enumerate(SIZE_UNITS):
        if size_str.endswith(unit):
            multiplier = 1024 ** i
            size_str = size_str[:-len(unit)]
            break

    try:
        return int(float(size_str) * multiplier)
    except ValueError:
        return 0
