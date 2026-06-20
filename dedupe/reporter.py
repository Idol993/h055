"""报告生成器：生成终端表格、JSON 和 HTML 报告"""
from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Optional

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .detector import DetectionResult, DuplicateGroup
from .scanner import ScanResult
from .utils.constants import (
    COLOR_GREEN_THRESHOLD,
    COLOR_YELLOW_THRESHOLD,
    REPORT_TIMESTAMP_FORMAT,
    format_size,
)


def get_space_color(space_bytes: int) -> str:
    """根据节省空间大小获取颜色"""
    if space_bytes >= COLOR_GREEN_THRESHOLD:
        return "green"
    elif space_bytes >= COLOR_YELLOW_THRESHOLD:
        return "yellow"
    else:
        return "grey74"


class Reporter:
    """报告生成器

    支持三种输出格式：
    1. 终端表格（rich）
    2. JSON 文件
    3. HTML 文件（可选，需要 jinja2）
    """

    def __init__(
        self,
        console: Optional[Console] = None,
        show_all: bool = False,
        max_groups: int = 20,
    ) -> None:
        self.console = console or Console(highlight=False, emoji=False)
        self.show_all = show_all
        self.max_groups = max_groups

    def print_summary(
        self,
        scan_result: ScanResult,
        detection_result: DetectionResult,
    ) -> None:
        """打印扫描和检测摘要"""
        self.console.rule("[bold cyan]扫描摘要")
        self.console.print(f"扫描文件数: [bold]{scan_result.total_files}[/bold]")
        self.console.print(f"总大小: [bold]{format_size(scan_result.total_size)}[/bold]")
        self.console.print(f"跳过文件数: [dim]{scan_result.skipped_files}[/dim]")
        self.console.print(f"跳过目录数: [dim]{scan_result.skipped_dirs}[/dim]")

        self.console.rule("[bold cyan]重复检测结果")

        if detection_result.has_duplicates:
            wasted = detection_result.total_wasted_space
            color = get_space_color(wasted)
            self.console.print(f"重复文件组数: [bold red]{detection_result.total_duplicate_groups}[/bold red]")
            self.console.print(f"重复文件总数: [bold red]{detection_result.total_duplicate_files}[/bold red]")
            self.console.print(f"可节省空间: [bold {color}]{format_size(wasted)}[/bold {color}]")
        else:
            self.console.print("[green]未发现重复文件[/green]")

        if detection_result.has_similar:
            self.console.rule("[bold magenta]相似图片检测结果")
            wasted = detection_result.total_similar_wasted_space
            color = get_space_color(wasted)
            self.console.print(f"相似图片组数: [bold magenta]{detection_result.total_similar_groups}[/bold magenta]")
            self.console.print(f"相似图片总数: [bold magenta]{detection_result.total_similar_files}[/bold magenta]")
            self.console.print(f"可节省空间估算: [bold {color}]{format_size(wasted)}[/bold {color}]")
            if detection_result.similar_images_skipped > 0:
                self.console.print(f"[dim]跳过无法解析的图片: {detection_result.similar_images_skipped} 个[/dim]")
                if self.show_all and detection_result.similar_images_skipped_files:
                    for p in detection_result.similar_images_skipped_files:
                        self.console.print(f"  [dim]  - {p}[/dim]")

    def print_duplicate_groups(self, groups: list[DuplicateGroup], title: str = "重复文件组") -> None:
        """打印重复文件组列表"""
        if not groups:
            return

        display_groups = groups if self.show_all else groups[: self.max_groups]

        table = Table(title=title, show_lines=True)
        table.add_column("#", justify="right", style="dim", width=4)
        table.add_column("哈希值", style="cyan", no_wrap=True)
        table.add_column("文件数", justify="right")
        table.add_column("单文件大小", justify="right")
        table.add_column("可节省空间", justify="right")

        for idx, group in enumerate(display_groups, 1):
            wasted = group.wasted_space
            color = get_space_color(wasted)
            wasted_text = Text(format_size(wasted), style=color)

            table.add_row(
                str(idx),
                group.hash_value[:16] + "..." if len(group.hash_value) > 16 else group.hash_value,
                str(group.file_count),
                format_size(group.file_size),
                wasted_text,
            )

        if len(groups) > len(display_groups):
            table.add_row(
                "...",
                f"还有 {len(groups) - len(display_groups)} 组...",
                "",
                "",
                "",
            )

        self.console.print(table)

        if not self.show_all and len(groups) > self.max_groups:
            self.console.print(f"[dim]仅显示前 {self.max_groups} 组，使用 --show-all 查看全部[/dim]")

    def print_group_details(self, group: DuplicateGroup, group_index: int) -> None:
        """打印单个重复组的详细信息"""
        from datetime import datetime as dt

        self.console.rule(f"[bold]第 {group_index} 组: {group.hash_value[:16]}...")
        self.console.print(f"算法: {group.algorithm}")
        self.console.print(f"文件数: {group.file_count}")
        self.console.print(f"单文件大小: {format_size(group.file_size)}")
        self.console.print(f"可节省空间: {format_size(group.wasted_space)}")

        if group.is_similar:
            self.console.print(f"相似距离阈值: {group.similarity_distance}")

        table = Table(show_header=True, header_style="bold")
        table.add_column("#", justify="right", width=4)
        table.add_column("文件路径", style="blue")
        table.add_column("大小", justify="right")
        table.add_column("修改时间", justify="center")
        table.add_column("状态", justify="center")

        for idx, file_info in enumerate(group.files, 1):
            mtime_str = dt.fromtimestamp(file_info.mtime).strftime("%Y-%m-%d %H:%M:%S")
            status = "[green]保留[/green]" if idx == 1 else "[yellow]替换[/yellow]"
            table.add_row(
                str(idx),
                file_info.path,
                format_size(file_info.size),
                mtime_str,
                status,
            )

        self.console.print(table)

    def print_all_details(self, detection_result: DetectionResult) -> None:
        """打印所有重复组的详细信息"""
        if detection_result.has_duplicates:
            self.console.rule("[bold cyan]重复文件详情")
            for idx, group in enumerate(detection_result.groups, 1):
                self.print_group_details(group, idx)

        if detection_result.has_similar:
            self.console.rule("[bold magenta]相似图片详情")
            for idx, group in enumerate(detection_result.similar_groups, 1):
                self.print_group_details(group, idx)

    def generate_json_report(
        self,
        scan_result: ScanResult,
        detection_result: DetectionResult,
        output_dir: str = ".",
    ) -> str:
        """生成 JSON 报告文件

        Returns:
            报告文件路径
        """
        timestamp = datetime.now().strftime(REPORT_TIMESTAMP_FORMAT)
        filename = f"dedupe_report_{timestamp}.json"
        output_path = os.path.abspath(os.path.join(output_dir, filename))

        report_data = self._build_report_dict(scan_result, detection_result)

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2, default=str)

        self.console.print(f"[green]JSON 报告已生成:[/green] {output_path}")
        return output_path

    def generate_html_report(
        self,
        scan_result: ScanResult,
        detection_result: DetectionResult,
        output_dir: str = ".",
    ) -> Optional[str]:
        """生成 HTML 报告文件

        Returns:
            报告文件路径，失败则返回 None
        """
        try:
            from jinja2 import Environment, FileSystemLoader, select_autoescape
        except ImportError:
            self.console.print("[yellow]警告: jinja2 未安装，跳过 HTML 报告生成[/yellow]")
            return None

        timestamp = datetime.now().strftime(REPORT_TIMESTAMP_FORMAT)
        filename = f"dedupe_report_{timestamp}.html"
        output_path = os.path.abspath(os.path.join(output_dir, filename))

        template_dir = os.path.join(os.path.dirname(__file__), "templates")
        if not os.path.isdir(template_dir):
            template_dir = os.path.join(os.path.dirname(__file__), "..", "templates")

        try:
            env = Environment(
                loader=FileSystemLoader(template_dir),
                autoescape=select_autoescape(["html", "xml"]),
            )
            template = env.get_template("report.html")
        except Exception as e:
            self.console.print(f"[yellow]警告: 加载 HTML 模板失败: {e}[/yellow]")
            return None

        report_data = self._build_report_dict(scan_result, detection_result)

        try:
            html_content = template.render(
                report=report_data,
                format_size=format_size,
                generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            )

            os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html_content)

            self.console.print(f"[green]HTML 报告已生成:[/green] {output_path}")
            return output_path
        except Exception as e:
            self.console.print(f"[yellow]警告: 生成 HTML 报告失败: {e}[/yellow]")
            return None

    def _build_report_dict(
        self,
        scan_result: ScanResult,
        detection_result: DetectionResult,
    ) -> dict:
        """构建报告数据字典"""
        return {
            "scan_summary": {
                "total_files": scan_result.total_files,
                "total_size": scan_result.total_size,
                "total_size_human": format_size(scan_result.total_size),
                "skipped_files": scan_result.skipped_files,
                "skipped_dirs": scan_result.skipped_dirs,
            },
            "duplicates": {
                "total_groups": detection_result.total_duplicate_groups,
                "total_files": detection_result.total_duplicate_files,
                "wasted_space": detection_result.total_wasted_space,
                "wasted_space_human": format_size(detection_result.total_wasted_space),
                "groups": [
                    self._group_to_dict(group)
                    for group in detection_result.groups
                ],
            },
            "similar_images": {
                "total_groups": detection_result.total_similar_groups,
                "total_files": detection_result.total_similar_files,
                "wasted_space": detection_result.total_similar_wasted_space,
                "wasted_space_human": format_size(detection_result.total_similar_wasted_space),
                "skipped_count": detection_result.similar_images_skipped,
                "skipped_files": detection_result.similar_images_skipped_files,
                "groups": [
                    self._group_to_dict(group)
                    for group in detection_result.similar_groups
                ],
            },
        }

    def _group_to_dict(self, group: DuplicateGroup) -> dict:
        """将重复组转换为字典"""
        return {
            "hash": group.hash_value,
            "algorithm": group.algorithm,
            "is_similar": group.is_similar,
            "similarity_distance": group.similarity_distance,
            "file_count": group.file_count,
            "file_size": group.file_size,
            "file_size_human": format_size(group.file_size),
            "wasted_space": group.wasted_space,
            "wasted_space_human": format_size(group.wasted_space),
            "files": [
                {
                    "path": f.path,
                    "name": f.name,
                    "size": f.size,
                    "size_human": format_size(f.size),
                    "mtime": f.mtime,
                }
                for f in group.files
            ],
        }

    def generate_text_report(
        self,
        scan_result: ScanResult,
        detection_result: DetectionResult,
        output_dir: str = ".",
    ) -> str:
        """生成纯文本报告文件（适合终端日志）

        Returns:
            报告文件路径
        """
        from datetime import datetime as dt

        timestamp = datetime.now().strftime(REPORT_TIMESTAMP_FORMAT)
        filename = f"dedupe_report_{timestamp}.txt"
        output_path = os.path.abspath(os.path.join(output_dir, filename))

        lines: list[str] = []
        sep = "=" * 70
        sub = "-" * 50

        lines.append(sep)
        lines.append("重复文件检测报告")
        lines.append(f"生成时间: {dt.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(sep)
        lines.append("")

        lines.append("[扫描摘要]")
        lines.append(f"  扫描文件数: {scan_result.total_files}")
        lines.append(f"  总大小: {format_size(scan_result.total_size)}")
        lines.append(f"  跳过文件数: {scan_result.skipped_files}")
        lines.append(f"  跳过目录数: {scan_result.skipped_dirs}")
        lines.append("")

        lines.append(sub)
        lines.append("[重复检测结果]")
        if detection_result.has_duplicates:
            lines.append(f"  重复文件组数: {detection_result.total_duplicate_groups}")
            lines.append(f"  重复文件总数: {detection_result.total_duplicate_files}")
            lines.append(f"  可节省空间: {format_size(detection_result.total_wasted_space)}")
        else:
            lines.append("  未发现重复文件")
        lines.append("")

        if detection_result.has_duplicates:
            for idx, group in enumerate(detection_result.groups, 1):
                lines.append(f"  [重复组 {idx}]")
                lines.append(f"    哈希: {group.hash_value[:32]}...")
                lines.append(f"    文件数: {group.file_count}")
                lines.append(f"    单文件大小: {format_size(group.file_size)}")
                lines.append(f"    可节省空间: {format_size(group.wasted_space)}")
                lines.append(f"    文件列表:")
                for f in group.files:
                    mtime_str = dt.fromtimestamp(f.mtime).strftime("%Y-%m-%d %H:%M:%S")
                    lines.append(f"      - {f.path}  ({format_size(f.size)}, {mtime_str})")
                lines.append("")

        if detection_result.has_similar:
            lines.append(sub)
            lines.append("[相似图片检测结果]")
            lines.append(f"  相似图片组数: {detection_result.total_similar_groups}")
            lines.append(f"  相似图片总数: {detection_result.total_similar_files}")
            lines.append(f"  可节省空间估算: {format_size(detection_result.total_similar_wasted_space)}")
            if detection_result.similar_images_skipped > 0:
                lines.append(f"  跳过无法解析的图片: {detection_result.similar_images_skipped} 个")
                for p in detection_result.similar_images_skipped_files:
                    lines.append(f"    - {p}")
            lines.append("")

            for idx, group in enumerate(detection_result.similar_groups, 1):
                lines.append(f"  [相似图片组 {idx}]")
                lines.append(f"    感知哈希: {group.hash_value[:32]}...")
                lines.append(f"    文件数: {group.file_count}")
                lines.append(f"    单文件大小: {format_size(group.file_size)}")
                lines.append(f"    可节省空间: {format_size(group.wasted_space)}")
                lines.append(f"    文件列表:")
                for f in group.files:
                    mtime_str = dt.fromtimestamp(f.mtime).strftime("%Y-%m-%d %H:%M:%S")
                    lines.append(f"      - {f.path}  ({format_size(f.size)}, {mtime_str})")
                lines.append("")

        if detection_result.similar_images_skipped > 0 and not detection_result.has_similar:
            lines.append(sub)
            lines.append("[跳过的图片文件]")
            lines.append(f"  共 {detection_result.similar_images_skipped} 个图片无法解析，已跳过:")
            for p in detection_result.similar_images_skipped_files:
                lines.append(f"    - {p}")
            lines.append("")

        lines.append(sep)
        lines.append("报告结束")
        lines.append(sep)

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        self.console.print(f"[green]文本报告已生成:[/green] {output_path}")
        return output_path
