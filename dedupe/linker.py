"""硬链接化引擎：将重复文件替换为硬链接，节省磁盘空间"""
from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Optional

from .detector import DuplicateGroup
from .scanner import FileInfo
from .utils.file_ops import create_hard_link, safe_remove, is_same_file, get_hard_link_count


@dataclass
class LinkAction:
    """链接动作"""
    action: str
    source: str
    target: str
    original_target: Optional[str] = None
    success: bool = False
    error: Optional[str] = None


@dataclass
class LinkResult:
    """硬链接化结果"""
    actions: list[LinkAction] = field(default_factory=list)
    files_linked: int = 0
    files_failed: int = 0
    space_saved: int = 0
    total_groups_processed: int = 0

    @property
    def total_files(self) -> int:
        return self.files_linked + self.files_failed


@dataclass
class LinkProgress:
    """链接进度"""
    total_groups: int = 0
    completed_groups: int = 0
    current_group: Optional[str] = None
    current_file: Optional[str] = None
    files_linked: int = 0
    files_failed: int = 0


class HardLinker:
    """硬链接化引擎

    将重复文件替换为硬链接，保留修改时间最早的文件作为源。
    支持 dry-run 模式，只输出计划不实际执行。
    """

    def __init__(
        self,
        dry_run: bool = False,
        keep_oldest: bool = True,
        backup: bool = False,
    ) -> None:
        self.dry_run = dry_run
        self.keep_oldest = keep_oldest
        self.backup = backup

    def process_groups(
        self,
        groups: list[DuplicateGroup],
        progress_callback: Optional[Callable[[LinkProgress], None]] = None,
    ) -> LinkResult:
        """处理多个重复文件组

        Args:
            groups: 重复文件组列表
            progress_callback: 进度回调

        Returns:
            处理结果
        """
        result = LinkResult()
        progress = LinkProgress(total_groups=len(groups))

        if progress_callback:
            progress_callback(progress)

        for group in groups:
            progress.current_group = group.hash_value[:16] + "..."
            group_result = self.process_group(group, progress_callback=None)
            result.actions.extend(group_result.actions)
            result.files_linked += group_result.files_linked
            result.files_failed += group_result.files_failed
            result.space_saved += group_result.space_saved
            result.total_groups_processed += 1

            progress.completed_groups += 1
            progress.files_linked = result.files_linked
            progress.files_failed = result.files_failed

            if progress_callback:
                progress_callback(progress)

        return result

    def process_group(
        self,
        group: DuplicateGroup,
        progress_callback: Optional[Callable[[LinkProgress], None]] = None,
    ) -> LinkResult:
        """处理单个重复文件组

        Args:
            group: 重复文件组
            progress_callback: 进度回调

        Returns:
            处理结果
        """
        result = LinkResult()

        if group.file_count < 2:
            return result

        source_file = self._select_source(group)
        other_files = [f for f in group.files if f.path != source_file.path]

        for target_file in other_files:
            progress = LinkProgress()
            progress.current_file = target_file.path
            if progress_callback:
                progress_callback(progress)

            action = self._link_file(source_file.path, target_file.path, group.file_size)
            result.actions.append(action)

            if action.success:
                result.files_linked += 1
                result.space_saved += group.file_size
            else:
                result.files_failed += 1

        result.total_groups_processed = 1
        return result

    def _select_source(self, group: DuplicateGroup) -> FileInfo:
        """选择保留的源文件"""
        if self.keep_oldest:
            source = group.get_oldest_file()
            if source:
                return source
        return group.files[0]

    def _link_file(self, source: str, target: str, file_size: int) -> LinkAction:
        """将目标文件替换为源文件的硬链接

        步骤：
        1. 检查是否已经是硬链接
        2. 如果是 dry-run，直接返回成功
        3. 备份原文件（如果启用）
        4. 删除原文件
        5. 创建硬链接

        Args:
            source: 源文件路径（保留的）
            target: 目标文件路径（要替换的）
            file_size: 文件大小

        Returns:
            链接动作
        """
        action = LinkAction(
            action="replace_with_hardlink",
            source=source,
            target=target,
            original_target=target,
        )

        if is_same_file(source, target):
            action.success = True
            action.error = "文件已是同一inode（硬链接）"
            return action

        if self.dry_run:
            action.success = True
            return action

        try:
            if self.backup:
                backup_path = self._backup_file(target)
                action.original_target = backup_path

            self._safe_replace_with_link(source, target)
            action.success = True
        except Exception as e:
            action.success = False
            action.error = str(e)

            if self.backup and action.original_target:
                try:
                    self._restore_backup(action.original_target, target)
                except Exception:
                    pass

        return action

    def _safe_replace_with_link(self, source: str, target: str) -> None:
        """安全地将目标文件替换为硬链接

        使用原子操作：先创建临时硬链接，再重命名替换。
        """
        target_dir = os.path.dirname(target)
        target_name = os.path.basename(target)

        tmp_fd, tmp_path = tempfile.mkstemp(
            prefix=f".{target_name}.dedupe_tmp_",
            dir=target_dir,
        )
        os.close(tmp_fd)

        try:
            os.remove(tmp_path)
            create_hard_link(source, tmp_path)
            os.replace(tmp_path, target)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    def _backup_file(self, file_path: str) -> str:
        """备份文件"""
        backup_path = file_path + ".dedupe_backup"
        counter = 1
        while os.path.exists(backup_path):
            backup_path = f"{file_path}.dedupe_backup_{counter}"
            counter += 1

        import shutil
        shutil.copy2(file_path, backup_path)
        return backup_path

    def _restore_backup(self, backup_path: str, original_path: str) -> None:
        """从备份恢复文件"""
        if os.path.exists(backup_path):
            import shutil
            shutil.move(backup_path, original_path)


def estimate_savings(groups: list[DuplicateGroup]) -> int:
    """估算通过硬链接化可节省的空间"""
    return sum(group.wasted_space for group in groups)
