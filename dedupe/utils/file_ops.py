"""文件操作工具"""
from __future__ import annotations

import ctypes
import os
import platform
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Optional

from .constants import format_size


def is_admin() -> bool:
    """检查是否具有管理员权限"""
    if platform.system() == "Windows":
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    else:
        return os.geteuid() == 0


def create_hard_link(source: str, link_name: str) -> bool:
    """创建硬链接，跨平台支持

    Args:
        source: 源文件路径
        link_name: 硬链接路径

    Returns:
        是否创建成功
    """
    source = os.path.abspath(source)
    link_name = os.path.abspath(link_name)

    if not os.path.exists(source):
        raise FileNotFoundError(f"源文件不存在: {source}")

    if os.path.exists(link_name):
        raise FileExistsError(f"目标路径已存在: {link_name}")

    if platform.system() == "Windows":
        try:
            create_hard_link_w = ctypes.windll.kernel32.CreateHardLinkW
            create_hard_link_w.restype = ctypes.c_bool
            create_hard_link_w.argtypes = [
                ctypes.c_wchar_p,
                ctypes.c_wchar_p,
                ctypes.c_void_p,
            ]
            result = create_hard_link_w(link_name, source, None)
            if not result:
                error_code = ctypes.GetLastError()
                raise OSError(f"创建硬链接失败，错误码: {error_code}")
            return True
        except OSError:
            raise
        except Exception as e:
            raise OSError(f"创建硬链接失败: {e}") from e
    else:
        try:
            os.link(source, link_name)
            return True
        except OSError:
            raise


def safe_remove(file_path: str, dry_run: bool = False) -> bool:
    """安全删除文件

    Args:
        file_path: 文件路径
        dry_run: 是否预演

    Returns:
        是否删除成功
    """
    if dry_run:
        return True

    try:
        if os.path.isdir(file_path):
            shutil.rmtree(file_path)
        else:
            os.remove(file_path)
        return True
    except OSError as e:
        try:
            if os.path.isfile(file_path):
                os.chmod(file_path, stat.S_IWUSR | stat.S_IRUSR)
                os.remove(file_path)
                return True
        except OSError:
            pass
        raise OSError(f"删除文件失败: {file_path}, 错误: {e}") from e


def get_file_mtime(file_path: str) -> float:
    """获取文件修改时间"""
    return os.path.getmtime(file_path)


def get_file_size(file_path: str) -> int:
    """获取文件大小"""
    return os.path.getsize(file_path)


def is_same_file(file1: str, file2: str) -> bool:
    """判断两个文件是否是同一个文件（硬链接也会返回 True）"""
    try:
        stat1 = os.stat(file1)
        stat2 = os.stat(file2)
        return stat1.st_dev == stat2.st_dev and stat1.st_ino == stat2.st_ino
    except OSError:
        return False


def get_hard_link_count(file_path: str) -> int:
    """获取文件硬链接数"""
    try:
        return os.stat(file_path).st_nlink
    except OSError:
        return 1


def is_image_file(file_path: str) -> bool:
    """判断是否为图片文件

    优先级：
    1. 先用 python-magic 读取文件头魔数识别 MIME 类型
    2. magic 不可用时，用内置文件头魔数检测（JPEG/PNG/GIF/BMP/WebP/TIFF/ICO/HEIC）
    3. 以上都失败时，退回按文件扩展名判断
    """
    mime = get_file_type(file_path)
    if mime:
        from .constants import IMAGE_MIME_TYPES
        if mime in IMAGE_MIME_TYPES:
            return True
        if mime.startswith("image/"):
            return True

    if detect_image_by_header(file_path):
        return True

    from .constants import SUPPORTED_IMAGE_EXTENSIONS
    ext = Path(file_path).suffix.lower()
    return ext in SUPPORTED_IMAGE_EXTENSIONS


def detect_image_by_header(file_path: str) -> bool:
    """通过读取文件头魔数判断是否为图片

    不依赖外部库，直接读取文件前几十个字节判断魔数。
    支持: JPEG, PNG, GIF, BMP, WebP, TIFF, ICO, HEIC/HEIF

    Args:
        file_path: 文件路径

    Returns:
        是否为图片
    """
    try:
        with open(file_path, "rb") as f:
            header = f.read(32)
    except (OSError, PermissionError):
        return False

    if len(header) < 4:
        return False

    if header[:3] == b"\xff\xd8\xff":
        return True

    if header[:8] == b"\x89PNG\r\n\x1a\n":
        return True

    if header[:3] == b"GIF" and header[3:4] in (b"8", b"9"):
        return True

    if header[:2] == b"BM":
        return True

    if header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return True

    if header[:4] == b"II*\x00" or header[:4] == b"MM\x00*":
        return True

    if header[:4] == b"\x00\x00\x01\x00":
        return True

    if len(header) >= 12 and header[4:8] == b"ftyp":
        brands = (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"heim", b"heis")
        if header[8:12] in brands:
            return True

    return False


def get_file_type(file_path: str) -> Optional[str]:
    """获取文件类型（通过 python-magic）

    如果 magic 库不可用，则返回 None
    """
    try:
        import magic
        return magic.from_file(file_path, mime=True)
    except ImportError:
        return None
    except Exception:
        return None


def should_skip_dir(dir_name: str, skip_dirs: Optional[set[str]] = None) -> bool:
    """判断是否应该跳过该目录"""
    from .constants import DEFAULT_SKIP_DIRS
    if skip_dirs is None:
        skip_dirs = DEFAULT_SKIP_DIRS
    return dir_name in skip_dirs


def matches_pattern(file_path: str, patterns: list[str]) -> bool:
    """判断文件是否匹配任一 glob 模式"""
    import fnmatch
    file_name = os.path.basename(file_path)
    for pattern in patterns:
        if fnmatch.fnmatch(file_name, pattern):
            return True
        if fnmatch.fnmatch(file_path, pattern):
            return True
    return False


def atomic_move(src: str, dst: str) -> None:
    """原子移动文件"""
    dst_dir = os.path.dirname(dst)
    os.makedirs(dst_dir, exist_ok=True)

    if os.path.exists(dst):
        raise FileExistsError(f"目标已存在: {dst}")

    if platform.system() == "Windows":
        try:
            os.rename(src, dst)
        except OSError:
            shutil.move(src, dst)
    else:
        try:
            os.rename(src, dst)
        except OSError:
            tmp_dst = f"{dst}.tmp{os.getpid()}"
            shutil.move(src, tmp_dst)
            os.rename(tmp_dst, dst)
