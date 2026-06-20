"""哈希计算器：对文件计算哈希值，支持分块读取和多线程加速"""
from __future__ import annotations

import hashlib
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Optional

from .scanner import FileInfo
from .utils.constants import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_HASH_ALGORITHM,
    MAX_WORKERS_MULTIPLIER,
    SUPPORTED_HASH_ALGORITHMS,
)


@dataclass
class HashResult:
    """哈希计算结果"""
    file_info: FileInfo
    hash_value: str
    algorithm: str
    error: Optional[str] = None

    @property
    def success(self) -> bool:
        return self.error is None


@dataclass
class HashProgress:
    """哈希计算进度"""
    total_files: int = 0
    completed_files: int = 0
    failed_files: int = 0
    current_file: Optional[str] = None
    current_file_progress: float = 0.0
    total_bytes_processed: int = 0


class FileHasher:
    """文件哈希计算器

    支持分块读取大文件，避免内存爆炸；支持多线程加速哈希计算。
    """

    def __init__(
        self,
        algorithm: str = DEFAULT_HASH_ALGORITHM,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        max_workers: Optional[int] = None,
    ) -> None:
        if algorithm not in SUPPORTED_HASH_ALGORITHMS:
            raise ValueError(f"不支持的哈希算法: {algorithm}")
        self.algorithm = algorithm
        self.chunk_size = chunk_size

        if max_workers is None:
            import multiprocessing
            max_workers = multiprocessing.cpu_count() * MAX_WORKERS_MULTIPLIER
        self.max_workers = max_workers

    def hash_file(
        self,
        file_path: str,
        progress_callback: Optional[Callable[[float], None]] = None,
    ) -> str:
        """计算单个文件的哈希值

        Args:
            file_path: 文件路径
            progress_callback: 进度回调 (progress 0.0~1.0)

        Returns:
            十六进制哈希字符串
        """
        hasher = hashlib.new(self.algorithm)
        file_size = os.path.getsize(file_path)
        bytes_read = 0

        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(self.chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
                bytes_read += len(chunk)

                if progress_callback and file_size > 0:
                    progress = min(bytes_read / file_size, 1.0)
                    progress_callback(progress)

        if progress_callback and file_size > 0:
            progress_callback(1.0)

        return hasher.hexdigest()

    def hash_files(
        self,
        files: list[FileInfo],
        progress_callback: Optional[Callable[[HashProgress], None]] = None,
    ) -> list[HashResult]:
        """批量计算文件哈希（多线程）

        Args:
            files: 文件信息列表
            progress_callback: 进度回调（包含当前文件的读取进度）

        Returns:
            哈希结果列表
        """
        results: list[HashResult] = []
        progress = HashProgress(total_files=len(files))

        if progress_callback:
            progress_callback(progress)

        if not files:
            return results

        def make_file_callback(file_info: FileInfo, progress: HashProgress) -> Callable[[float], None]:
            """创建单个文件的进度回调，将文件级进度写入 HashProgress"""
            import threading
            lock = threading.Lock()

            def _cb(file_progress: float) -> None:
                with lock:
                    progress.current_file = file_info.path
                    progress.current_file_progress = file_progress
                    if progress_callback:
                        progress_callback(progress)

            return _cb

        if self.max_workers <= 1 or len(files) <= 1:
            for file_info in files:
                file_cb = make_file_callback(file_info, progress)
                result = self._hash_single_file(file_info, file_progress_callback=file_cb)
                results.append(result)

                if result.success:
                    progress.completed_files += 1
                    progress.total_bytes_processed += file_info.size
                else:
                    progress.failed_files += 1

                progress.current_file_progress = 1.0
                if progress_callback:
                    progress_callback(progress)
        else:
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_map = {}
                for file_info in files:
                    file_cb = make_file_callback(file_info, progress)
                    future = executor.submit(
                        self._hash_single_file, file_info, file_progress_callback=file_cb
                    )
                    future_map[future] = file_info

                for future in as_completed(future_map):
                    file_info = future_map[future]
                    try:
                        result = future.result()
                    except Exception as e:
                        result = HashResult(
                            file_info=file_info,
                            hash_value="",
                            algorithm=self.algorithm,
                            error=str(e),
                        )

                    results.append(result)

                    if result.success:
                        progress.completed_files += 1
                        progress.total_bytes_processed += file_info.size
                    else:
                        progress.failed_files += 1

                    progress.current_file = file_info.path
                    progress.current_file_progress = 1.0

                    if progress_callback:
                        progress_callback(progress)

        return results

    def _hash_single_file(
        self,
        file_info: FileInfo,
        file_progress_callback: Optional[Callable[[float], None]] = None,
    ) -> HashResult:
        """计算单个文件的哈希（内部方法）

        Args:
            file_info: 文件信息
            file_progress_callback: 文件级读取进度回调 (0.0 ~ 1.0)
        """
        try:
            hash_value = self.hash_file(file_info.path, progress_callback=file_progress_callback)
            return HashResult(
                file_info=file_info,
                hash_value=hash_value,
                algorithm=self.algorithm,
            )
        except (OSError, PermissionError) as e:
            return HashResult(
                file_info=file_info,
                hash_value="",
                algorithm=self.algorithm,
                error=str(e),
            )


def compute_perceptual_hash(file_path: str) -> Optional[str]:
    """计算图片感知哈希（pHash）

    Args:
        file_path: 图片文件路径

    Returns:
        感知哈希字符串，失败则返回 None
    """
    try:
        import imagehash
        from PIL import Image

        with Image.open(file_path) as img:
            phash = imagehash.phash(img)
            return str(phash)
    except ImportError:
        return None
    except Exception:
        return None


def hamming_distance(hash1: str, hash2: str) -> int:
    """计算两个哈希字符串的汉明距离

    Args:
        hash1: 哈希字符串1
        hash2: 哈希字符串2

    Returns:
        汉明距离
    """
    if len(hash1) != len(hash2):
        return max(len(hash1), len(hash2)) * 4

    distance = 0
    for c1, c2 in zip(hash1, hash2):
        xor = int(c1, 16) ^ int(c2, 16)
        distance += bin(xor).count("1")
    return distance
