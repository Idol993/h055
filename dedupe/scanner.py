"""文件扫描器：递归遍历目录，按文件大小快速分组"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Generator, Optional

from .utils.constants import DEFAULT_MIN_SIZE, format_size
from .utils.file_ops import should_skip_dir, matches_pattern


@dataclass
class FileInfo:
    """文件信息"""
    path: str
    size: int
    mtime: float

    @property
    def name(self) -> str:
        return os.path.basename(self.path)


@dataclass
class ScanResult:
    """扫描结果"""
    files: list[FileInfo] = field(default_factory=list)
    total_size: int = 0
    total_files: int = 0
    skipped_files: int = 0
    skipped_dirs: int = 0

    def add_file(self, file_info: FileInfo) -> None:
        self.files.append(file_info)
        self.total_size += file_info.size
        self.total_files += 1


class FileScanner:
    """文件扫描器

    递归遍历目录，收集文件信息，并支持按大小分组、白名单/黑名单过滤等。
    """

    def __init__(
        self,
        min_size: int = DEFAULT_MIN_SIZE,
        skip_dirs: Optional[set[str]] = None,
        whitelist: Optional[list[str]] = None,
        blacklist: Optional[list[str]] = None,
    ) -> None:
        self.min_size = min_size
        self.skip_dirs = skip_dirs
        self.whitelist = whitelist
        self.blacklist = blacklist

    def scan(self, paths: list[str], progress_callback: Optional[Callable[[int, int, str], None]] = None) -> ScanResult:
        """扫描多个目录/文件

        Args:
            paths: 要扫描的路径列表
            progress_callback: 进度回调函数 (count, total_size, current_path) -> None

        Returns:
            扫描结果
        """
        result = ScanResult()
        count = 0

        for path in paths:
            path = os.path.abspath(path)
            if not os.path.exists(path):
                continue

            if os.path.isfile(path):
                file_info = self._make_file_info(path)
                if file_info and self._should_include_file(file_info.path):
                    if file_info.size < self.min_size:
                        result.skipped_files += 1
                    else:
                        result.add_file(file_info)
                        count += 1
                        if progress_callback:
                            progress_callback(count, result.total_size, path)
            elif os.path.isdir(path):
                for file_info in self._scan_dir(path, result, progress_callback):
                    count += 1
                    if progress_callback:
                        progress_callback(count, result.total_size, file_info.path)

        return result

    def scan_generator(self, paths: list[str]) -> Generator[FileInfo, None, None]:
        """生成器方式扫描，适合处理大量文件

        Args:
            paths: 要扫描的路径列表

        Yields:
            FileInfo 对象
        """
        for path in paths:
            path = os.path.abspath(path)
            if not os.path.exists(path):
                continue

            if os.path.isfile(path):
                file_info = self._make_file_info(path)
                if file_info and self._should_include_file(file_info.path):
                    if file_info.size >= self.min_size:
                        yield file_info
            elif os.path.isdir(path):
                yield from self._scan_generator(path)

    def group_by_size(self, files: list[FileInfo]) -> dict[int, list[FileInfo]]:
        """按文件大小分组

        只有大小相同的文件才有可能是重复文件，这一步可以过滤掉大部分唯一文件。

        Args:
            files: 文件信息列表

        Returns:
            {size: [FileInfo]} 字典，只包含有重复大小的组
        """
        size_groups: dict[int, list[FileInfo]] = {}

        for file_info in files:
            size = file_info.size
            if size not in size_groups:
                size_groups[size] = []
            size_groups[size].append(file_info)

        duplicate_groups = {
            size: group
            for size, group in size_groups.items()
            if len(group) > 1
        }

        return duplicate_groups

    def _scan_dir(
        self,
        dir_path: str,
        result: ScanResult,
        progress_callback: Optional[Callable[[int, int, str], None]],
    ) -> Generator[FileInfo, None, None]:
        """扫描单个目录"""
        for root, dirs, files in os.walk(dir_path):
            dirs_to_remove = []
            for d in dirs:
                if should_skip_dir(d, self.skip_dirs):
                    dirs_to_remove.append(d)
                    result.skipped_dirs += 1
            for d in dirs_to_remove:
                dirs.remove(d)

            dirs.sort()

            for filename in files:
                file_path = os.path.join(root, filename)

                if not self._should_include_file(file_path):
                    result.skipped_files += 1
                    continue

                file_info = self._make_file_info(file_path)
                if file_info is None:
                    result.skipped_files += 1
                    continue

                if file_info.size < self.min_size:
                    result.skipped_files += 1
                    continue

                result.add_file(file_info)
                yield file_info

    def _scan_generator(self, dir_path: str) -> Generator[FileInfo, None, None]:
        """生成器方式扫描单个目录"""
        for root, dirs, files in os.walk(dir_path):
            dirs_to_remove = []
            for d in dirs:
                if should_skip_dir(d, self.skip_dirs):
                    dirs_to_remove.append(d)
            for d in dirs_to_remove:
                dirs.remove(d)

            dirs.sort()

            for filename in files:
                file_path = os.path.join(root, filename)

                if not self._should_include_file(file_path):
                    continue

                file_info = self._make_file_info(file_path)
                if file_info is None:
                    continue

                if file_info.size < self.min_size:
                    continue

                yield file_info

    def _make_file_info(self, file_path: str) -> Optional[FileInfo]:
        """创建 FileInfo 对象"""
        try:
            stat_info = os.stat(file_path)
            if not os.path.isfile(file_path):
                return None
            return FileInfo(
                path=os.path.abspath(file_path),
                size=stat_info.st_size,
                mtime=stat_info.st_mtime,
            )
        except (OSError, PermissionError):
            return None

    def _should_include_file(self, file_path: str) -> bool:
        """判断文件是否应该被包含（应用白名单/黑名单）"""
        if self.blacklist and matches_pattern(file_path, self.blacklist):
            return False

        if self.whitelist and not matches_pattern(file_path, self.whitelist):
            return False

        return True


def quick_scan(paths: list[str], min_size: int = DEFAULT_MIN_SIZE) -> ScanResult:
    """快速扫描便捷函数"""
    scanner = FileScanner(min_size=min_size)
    return scanner.scan(paths)
