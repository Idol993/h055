"""重复检测器：根据哈希值找出重复文件组，支持相似图片检测"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .hasher import HashResult, compute_perceptual_hash, hamming_distance
from .scanner import FileInfo
from .utils.constants import PHASH_THRESHOLD, format_size
from .utils.file_ops import is_same_file


@dataclass
class DuplicateGroup:
    """重复文件组"""
    hash_value: str
    files: list[FileInfo]
    algorithm: str = "sha256"
    is_similar: bool = False
    similarity_distance: Optional[int] = None

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def file_size(self) -> int:
        if not self.files:
            return 0
        return self.files[0].size

    @property
    def wasted_space(self) -> int:
        """可节省空间 = (文件数 - 1) * 单文件大小"""
        if self.file_count <= 1:
            return 0
        return (self.file_count - 1) * self.file_size

    def sort_by_mtime(self, reverse: bool = False) -> None:
        """按修改时间排序"""
        self.files.sort(key=lambda f: f.mtime, reverse=reverse)

    def get_oldest_file(self) -> Optional[FileInfo]:
        """获取修改时间最早的文件"""
        if not self.files:
            return None
        return min(self.files, key=lambda f: f.mtime)

    def get_newest_file(self) -> Optional[FileInfo]:
        """获取修改时间最晚的文件"""
        if not self.files:
            return None
        return max(self.files, key=lambda f: f.mtime)


@dataclass
class DetectionResult:
    """检测结果"""
    groups: list[DuplicateGroup] = field(default_factory=list)
    similar_groups: list[DuplicateGroup] = field(default_factory=list)
    total_duplicate_files: int = 0
    total_duplicate_groups: int = 0
    total_similar_files: int = 0
    total_similar_groups: int = 0
    total_wasted_space: int = 0
    total_similar_wasted_space: int = 0
    similar_images_skipped: int = 0
    similar_images_skipped_files: list[str] = field(default_factory=list)

    @property
    def has_duplicates(self) -> bool:
        return self.total_duplicate_groups > 0

    @property
    def has_similar(self) -> bool:
        return self.total_similar_groups > 0


class DuplicateDetector:
    """重复文件检测器

    通过 SHA-256 哈希精确检测重复文件，同时支持感知哈希的相似图片检测。
    """

    def __init__(
        self,
        detect_similar: bool = False,
        phash_threshold: int = PHASH_THRESHOLD,
    ) -> None:
        self.detect_similar = detect_similar
        self.phash_threshold = phash_threshold

    def detect_from_hash_results(self, hash_results: list[HashResult]) -> DetectionResult:
        """从哈希计算结果中检测重复文件

        Args:
            hash_results: 哈希计算结果列表

        Returns:
            检测结果
        """
        result = DetectionResult()

        hash_groups: dict[str, list[FileInfo]] = {}
        algorithm = ""

        for hr in hash_results:
            if not hr.success:
                continue
            algorithm = hr.algorithm
            if hr.hash_value not in hash_groups:
                hash_groups[hr.hash_value] = []
            hash_groups[hr.hash_value].append(hr.file_info)

        for hash_value, files in hash_groups.items():
            if len(files) > 1:
                unique_files = self._filter_same_files(files)
                if len(unique_files) > 1:
                    group = DuplicateGroup(
                        hash_value=hash_value,
                        files=unique_files,
                        algorithm=algorithm,
                        is_similar=False,
                    )
                    group.sort_by_mtime()
                    result.groups.append(group)
                    result.total_duplicate_files += group.file_count
                    result.total_duplicate_groups += 1
                    result.total_wasted_space += group.wasted_space

        result.groups.sort(key=lambda g: g.wasted_space, reverse=True)

        return result

    def detect_similar_images(self, files: list[FileInfo]) -> tuple[list[DuplicateGroup], int, list[str]]:
        """检测相似图片

        对打不开的图片、损坏的图片、伪装成图片的文本，一律跳过不中断。

        Args:
            files: 候选文件列表

        Returns:
            (相似图片组列表, 跳过的图片数, 跳过的文件路径列表)
        """
        if not self.detect_similar:
            return [], 0, []

        from .utils.file_ops import is_image_file

        image_files = [f for f in files if is_image_file(f.path)]
        if len(image_files) < 2:
            return [], 0, []

        phash_map: dict[str, list[FileInfo]] = {}
        phash_to_file: list[tuple[str, FileInfo]] = []
        skipped: list[str] = []

        for file_info in image_files:
            try:
                phash = compute_perceptual_hash(file_info.path)
            except Exception:
                phash = None

            if phash:
                phash_to_file.append((phash, file_info))
                if phash not in phash_map:
                    phash_map[phash] = []
                phash_map[phash].append(file_info)
            else:
                skipped.append(file_info.path)

        similar_groups: list[DuplicateGroup] = []
        used_files: set[str] = set()

        for phash, files_list in phash_map.items():
            if len(files_list) > 1:
                unique_files = self._filter_same_files(files_list)
                if len(unique_files) > 1:
                    group = DuplicateGroup(
                        hash_value=phash,
                        files=unique_files,
                        algorithm="phash",
                        is_similar=True,
                        similarity_distance=0,
                    )
                    group.sort_by_mtime()
                    similar_groups.append(group)
                    for f in unique_files:
                        used_files.add(f.path)

        remaining = [(p, f) for p, f in phash_to_file if f.path not in used_files]

        for i in range(len(remaining)):
            if remaining[i][1].path in used_files:
                continue
            group_files = [remaining[i][1]]
            group_phash = remaining[i][0]

            for j in range(i + 1, len(remaining)):
                if remaining[j][1].path in used_files:
                    continue
                try:
                    distance = hamming_distance(remaining[i][0], remaining[j][0])
                except Exception:
                    continue
                if distance <= self.phash_threshold:
                    group_files.append(remaining[j][1])
                    used_files.add(remaining[j][1].path)

            if len(group_files) > 1:
                group = DuplicateGroup(
                    hash_value=group_phash,
                    files=group_files,
                    algorithm="phash",
                    is_similar=True,
                    similarity_distance=self.phash_threshold,
                )
                group.sort_by_mtime()
                similar_groups.append(group)

            used_files.add(remaining[i][1].path)

        similar_groups.sort(key=lambda g: g.wasted_space, reverse=True)
        return similar_groups, len(skipped), skipped

    def detect(self, hash_results: list[HashResult], all_files: Optional[list[FileInfo]] = None) -> DetectionResult:
        """综合检测（精确重复 + 相似图片）

        Args:
            hash_results: 哈希计算结果
            all_files: 所有文件列表（用于相似图片检测）

        Returns:
            完整检测结果
        """
        result = self.detect_from_hash_results(hash_results)

        if self.detect_similar and all_files:
            similar_groups, skipped_count, skipped_files = self.detect_similar_images(all_files)
            result.similar_groups = similar_groups
            result.total_similar_groups = len(similar_groups)
            result.total_similar_files = sum(g.file_count for g in similar_groups)
            result.total_similar_wasted_space = sum(g.wasted_space for g in similar_groups)
            result.similar_images_skipped = skipped_count
            result.similar_images_skipped_files = skipped_files

        return result

    def _filter_same_files(self, files: list[FileInfo]) -> list[FileInfo]:
        """过滤掉同一个文件的多个硬链接（视为同一个文件）"""
        unique: list[FileInfo] = []
        seen_inodes: set[tuple[int, int]] = set()

        for file_info in files:
            try:
                import os
                stat_info = os.stat(file_info.path)
                inode_key = (stat_info.st_dev, stat_info.st_ino)
                if inode_key not in seen_inodes:
                    seen_inodes.add(inode_key)
                    unique.append(file_info)
            except OSError:
                unique.append(file_info)

        return unique


def format_wasted_space(size_bytes: int) -> str:
    """格式化可节省空间"""
    return format_size(size_bytes)
