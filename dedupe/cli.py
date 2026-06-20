"""命令行入口：解析参数，协调各模块工作"""
from __future__ import annotations

import os
import sys
from typing import Optional

import click
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

from .detector import DuplicateDetector, DetectionResult
from .hasher import FileHasher, HashProgress
from .linker import HardLinker, LinkProgress, LinkResult
from .reporter import Reporter
from .scanner import FileScanner, ScanResult, FileInfo
from .utils.constants import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_MIN_SIZE,
    DEFAULT_SKIP_DIRS,
    __version__,
    format_size,
    parse_size,
)
from .utils.file_ops import is_admin


SEP = "|"

console = Console(highlight=False, emoji=False)


def create_scan_progress() -> Progress:
    """创建扫描进度条"""
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn(SEP),
        TextColumn("{task.completed} 个文件"),
        TextColumn(SEP),
        TextColumn("{task.fields[size]}"),
        TextColumn(SEP),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )


def create_hash_progress() -> Progress:
    """创建哈希计算进度条（含当前文件读取进度）"""
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn(SEP),
        TextColumn("{task.completed}/{task.total} 文件"),
        TextColumn(SEP),
        TextColumn("{task.fields[current_file]}"),
        TextColumn(SEP),
        TextColumn("{task.fields[file_progress]}"),
        TextColumn(SEP),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )


def create_link_progress() -> Progress:
    """创建硬链接进度条"""
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn(SEP),
        TextColumn("{task.completed}/{task.total} 组"),
        TextColumn(SEP),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )


@click.group(invoke_without_command=True)
@click.version_option(__version__, "-v", "--version", prog_name="dedupe")
@click.option("--verbose", "-V", is_flag=True, help="显示详细输出")
@click.pass_context
def cli(ctx: click.Context, verbose: bool) -> None:
    """重复文件检测与存储优化工具

    扫描指定目录，通过 SHA-256 哈希找出重复文件，支持报告模式和优化模式。
    """
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose

    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@cli.command()
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True, path_type=str))
@click.option("--mode", "-m", type=click.Choice(["report", "optimize"]), default="report",
              help="运行模式：report（仅报告）或 optimize（硬链接优化）", show_default=True)
@click.option("--min-size", "-s", default=str(DEFAULT_MIN_SIZE),
              help=f"最小文件大小，小于此值的文件跳过（如 10MB、1GB）", show_default=True)
@click.option("--algorithm", "-a", type=click.Choice(["md5", "sha1", "sha256", "sha512"]),
              default=DEFAULT_HASH_ALGORITHM, help="哈希算法", show_default=True)
@click.option("--chunk-size", default=str(DEFAULT_CHUNK_SIZE),
              help="哈希计算分块大小", show_default=True)
@click.option("--workers", "-w", type=int, default=None,
              help="并发线程数（默认: CPU核数×2）")
@click.option("--detect-similar", is_flag=True, help="启用相似图片检测（感知哈希）")
@click.option("--phash-threshold", type=int, default=10,
              help="感知哈希汉明距离阈值（越小越严格）", show_default=True)
@click.option("--dry-run", is_flag=True, help="预演模式，不实际执行操作")
@click.option("--output", "-o", type=click.Path(path_type=str), default=".",
              help="报告输出目录", show_default=True)
@click.option("--json/--no-json", default=True, help="是否生成 JSON 报告", show_default=True)
@click.option("--html/--no-html", default=False, help="是否生成 HTML 报告", show_default=True)
@click.option("--output-format", "-f", type=click.Choice(["auto", "json", "html", "text"]),
              default="auto",
              help="报告输出格式：auto（默认行为）、json、html、text（纯文本适合终端日志）",
              show_default=True)
@click.option("--show-all", is_flag=True, help="显示所有重复组（默认只显示前20组）")
@click.option("--details", is_flag=True, help="显示每个重复组的详细文件列表")
@click.option("--whitelist", multiple=True, help="白名单模式，只处理匹配的文件（如 *.jpg）")
@click.option("--blacklist", multiple=True, help="黑名单模式，跳过匹配的文件（如 *.iso）")
@click.option("--skip-dir", multiple=True, help="跳过的目录名")
def scan(
    paths: tuple[str, ...],
    mode: str,
    min_size: str,
    algorithm: str,
    chunk_size: str,
    workers: Optional[int],
    detect_similar: bool,
    phash_threshold: int,
    dry_run: bool,
    output: str,
    json: bool,
    html: bool,
    output_format: str,
    show_all: bool,
    details: bool,
    whitelist: tuple[str, ...],
    blacklist: tuple[str, ...],
    skip_dir: tuple[str, ...],
) -> None:
    """扫描目录并检测重复文件"""

    path_list = list(paths)

    try:
        min_size_bytes = parse_size(min_size, strict=True)
    except ValueError as e:
        console.print(f"[red]参数错误 --min-size: {e}[/red]")
        sys.exit(2)

    try:
        chunk_size_bytes = parse_size(chunk_size, strict=True)
        if chunk_size_bytes <= 0:
            console.print("[red]参数错误 --chunk-size: 分块大小必须大于 0[/red]")
            sys.exit(2)
    except ValueError as e:
        console.print(f"[red]参数错误 --chunk-size: {e}[/red]")
        sys.exit(2)

    skip_dirs = set(DEFAULT_SKIP_DIRS)
    if skip_dir:
        skip_dirs.update(skip_dir)

    whitelist_list = list(whitelist) if whitelist else None
    blacklist_list = list(blacklist) if blacklist else None

    console.rule("[bold cyan]重复文件检测工具")
    console.print(f"扫描路径: {', '.join(path_list)}")
    console.print(f"运行模式: [bold]{mode}[/bold]")
    if dry_run:
        console.print("[yellow]⚠ 预演模式，不会实际修改文件[/yellow]")
    console.print(f"最小文件大小: {format_size(min_size_bytes)}")
    console.print(f"哈希算法: {algorithm}")
    if detect_similar:
        console.print(f"相似图片检测: [green]启用[/green] (阈值: {phash_threshold})")

    console.print()

    try:
        scanner = FileScanner(
            min_size=min_size_bytes,
            skip_dirs=skip_dirs,
            whitelist=whitelist_list,
            blacklist=blacklist_list,
        )

        scan_result = _run_scan(scanner, path_list)

        if scan_result.total_files == 0:
            console.print("[yellow]没有找到符合条件的文件[/yellow]")
            return

        size_groups = scanner.group_by_size(scan_result.files)
        duplicate_size_count = sum(len(g) for g in size_groups.values())

        console.print(f"[dim]按大小分组后，有 {len(size_groups)} 组、{duplicate_size_count} 个文件需要计算哈希[/dim]")
        console.print()

        hasher = FileHasher(
            algorithm=algorithm,
            chunk_size=chunk_size_bytes,
            max_workers=workers,
        )

        files_to_hash: list[FileInfo] = []
        for group in size_groups.values():
            files_to_hash.extend(group)

        hash_results = _run_hash(hasher, files_to_hash)

        detector = DuplicateDetector(
            detect_similar=detect_similar,
            phash_threshold=phash_threshold,
        )

        detection_result = detector.detect(hash_results, scan_result.files)

        reporter = Reporter(console=console, show_all=show_all)

        console.print()
        reporter.print_summary(scan_result, detection_result)
        console.print()

        if detection_result.has_duplicates:
            reporter.print_duplicate_groups(detection_result.groups, "精确重复文件组")

        if detection_result.has_similar:
            reporter.print_duplicate_groups(detection_result.similar_groups, "相似图片组")

        if details:
            reporter.print_all_details(detection_result)

        if output_format == "auto":
            if json:
                reporter.generate_json_report(scan_result, detection_result, output)
            if html:
                reporter.generate_html_report(scan_result, detection_result, output)
        elif output_format == "json":
            reporter.generate_json_report(scan_result, detection_result, output)
        elif output_format == "html":
            reporter.generate_html_report(scan_result, detection_result, output)
        elif output_format == "text":
            reporter.generate_text_report(scan_result, detection_result, output)

        if mode == "optimize" and detection_result.has_duplicates:
            console.print()
            _run_optimize(detection_result, dry_run)
        elif mode == "optimize" and not detection_result.has_duplicates:
            console.print("[green]没有重复文件需要优化[/green]")

    except KeyboardInterrupt:
        console.print("\n[yellow]操作已取消[/yellow]")
        sys.exit(130)
    except Exception as e:
        console.print(f"[red]错误: {e}[/red]")
        sys.exit(1)


def _run_scan(scanner: FileScanner, paths: list[str]) -> ScanResult:
    """执行文件扫描，带进度条"""
    with create_scan_progress() as progress:
        task = progress.add_task(
            "[cyan]扫描文件中...",
            total=None,
            size="0 B",
        )

        def scan_callback(count: int, total_size: int, current_path: str) -> None:
            progress.update(
                task,
                completed=count,
                total=None,
                size=format_size(total_size),
                description=f"[cyan]扫描: {os.path.basename(current_path)}"[:80] + "...",
            )

        result = scanner.scan(paths, progress_callback=scan_callback)

        progress.update(
            task,
            completed=result.total_files,
            total=result.total_files,
            size=format_size(result.total_size),
            description="[green]扫描完成",
        )

    return result


def _run_hash(hasher: FileHasher, files: list[FileInfo]) -> list:
    """执行哈希计算，带进度条（含当前文件分块读取进度）"""
    if not files:
        return []

    with create_hash_progress() as progress:
        task = progress.add_task(
            "[cyan]计算哈希...",
            total=len(files),
            current_file="-",
            file_progress="-",
        )

        file_sizes: dict[str, int] = {f.path: f.size for f in files}

        def hash_callback(hp: HashProgress) -> None:
            extra_fields = {}
            if hp.current_file:
                fname = os.path.basename(hp.current_file)
                if len(fname) > 30:
                    fname = fname[:27] + "..."
                extra_fields["current_file"] = fname

                fsize = file_sizes.get(hp.current_file, 0)
                if fsize > 0:
                    pct = int(hp.current_file_progress * 100)
                    processed = int(fsize * hp.current_file_progress)
                    extra_fields["file_progress"] = f"{format_size(processed)}/{format_size(fsize)} ({pct}%)"
                else:
                    extra_fields["file_progress"] = "-"
            else:
                extra_fields["current_file"] = "-"
                extra_fields["file_progress"] = "-"

            progress.update(
                task,
                completed=hp.completed_files + hp.failed_files,
                **extra_fields,
            )

        results = hasher.hash_files(files, progress_callback=hash_callback)

        progress.update(
            task,
            completed=len(results),
            description="[green]哈希计算完成",
            current_file="-",
            file_progress="-",
        )

    return results


def _run_optimize(detection_result: DetectionResult, dry_run: bool) -> None:
    """执行硬链接优化，带进度条（结果详细展示成功/失败）"""
    if dry_run:
        console.print("[yellow]===== 预演模式 =====")
        console.print(f"将处理 {detection_result.total_duplicate_groups} 组重复文件")
        console.print(f"预计节省空间: [bold green]{format_size(detection_result.total_wasted_space)}[/bold green]")
        console.print()

        planned_count = 0
        for idx, group in enumerate(detection_result.groups, 1):
            oldest = group.get_oldest_file()
            if not oldest:
                continue
            console.print(f"[cyan]组 {idx}[/cyan] (保留: {os.path.basename(oldest.path)})")
            for f in group.files:
                if f.path != oldest.path:
                    planned_count += 1
                    console.print(f"  [yellow]→ 将创建硬链接:[/yellow] {f.path}")
            console.print()

        if len(detection_result.groups) > 0:
            console.print(f"[dim]共计划将 {planned_count} 个文件替换为硬链接[/dim]")
        console.print("[yellow]预演完成，未实际修改任何文件[/yellow]")
        return

    import platform
    if platform.system() == "Windows" and not is_admin():
        console.print("[yellow]警告: Windows 下创建硬链接可能需要管理员权限[/yellow]")

    linker = HardLinker(dry_run=False, keep_oldest=True, backup=False)

    with create_link_progress() as progress:
        task = progress.add_task(
            "[cyan]创建硬链接...",
            total=detection_result.total_duplicate_groups,
        )

        def link_callback(lp: LinkProgress) -> None:
            progress.update(
                task,
                completed=lp.completed_groups,
            )

        result = linker.process_groups(detection_result.groups, progress_callback=link_callback)

        progress.update(
            task,
            completed=detection_result.total_duplicate_groups,
            description="[green]优化完成",
        )

    console.print()
    console.rule("[bold green]优化结果")
    console.print(f"处理组数: {result.total_groups_processed}")
    console.print(f"成功硬链接: [green]{result.files_linked}[/green] 个文件")
    if result.files_failed > 0:
        console.print(f"失败: [red]{result.files_failed}[/red] 个文件")
    console.print(f"实际节省空间: [bold green]{format_size(result.space_saved)}[/bold green]")
    console.print()

    success_actions = [a for a in result.actions if a.success]
    failed_actions = [a for a in result.actions if not a.success]

    if success_actions:
        console.rule(f"[bold green]成功 ({len(success_actions)})")
        from rich.table import Table
        table = Table(show_header=True, header_style="bold green")
        table.add_column("#", justify="right", width=4)
        table.add_column("源文件 (保留)", style="green")
        table.add_column("已替换为硬链接", style="cyan")
        for idx, act in enumerate(success_actions, 1):
            table.add_row(str(idx), act.source, act.target)
        console.print(table)
        console.print()

    if failed_actions:
        console.rule(f"[bold red]失败 ({len(failed_actions)})")
        from rich.table import Table
        table = Table(show_header=True, header_style="bold red")
        table.add_column("#", justify="right", width=4)
        table.add_column("源文件", style="yellow")
        table.add_column("失败的文件", style="red")
        table.add_column("错误原因", style="red", overflow="fold")
        for idx, act in enumerate(failed_actions, 1):
            table.add_row(
                str(idx),
                act.source,
                act.target,
                act.error or "未知错误",
            )
        console.print(table)


@cli.command()
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True, path_type=str))
@click.option("--min-size", "-s", default=str(DEFAULT_MIN_SIZE),
              help="最小文件大小", show_default=True)
@click.option("--algorithm", "-a", type=click.Choice(["md5", "sha1", "sha256", "sha512"]),
              default=DEFAULT_HASH_ALGORITHM, help="哈希算法", show_default=True)
def verify(paths: tuple[str, ...], min_size: str, algorithm: str) -> None:
    """验证文件是否重复（快速对比）"""
    from .scanner import FileScanner
    from .hasher import FileHasher

    path_list = list(paths)
    try:
        min_size_bytes = parse_size(min_size, strict=True)
    except ValueError as e:
        console.print(f"[red]参数错误 --min-size: {e}[/red]")
        sys.exit(2)

    scanner = FileScanner(min_size=min_size_bytes)
    hasher = FileHasher(algorithm=algorithm)

    file_hashes: list[tuple[str, str, int]] = []
    skipped_small: list[tuple[str, int]] = []
    skipped_errors: list[tuple[str, str]] = []

    for path in path_list:
        path_abs = os.path.abspath(path)
        if not os.path.isfile(path_abs):
            console.print(f"[yellow]跳过目录: {path}[/yellow]")
            continue

        try:
            size = os.path.getsize(path_abs)
        except OSError as e:
            skipped_errors.append((path_abs, str(e)))
            continue

        if min_size_bytes > 0 and size < min_size_bytes:
            skipped_small.append((path_abs, size))
            continue

        try:
            h = hasher.hash_file(path_abs)
            file_hashes.append((path_abs, h, size))
        except Exception as e:
            skipped_errors.append((path_abs, str(e)))

    console.rule("[bold cyan]文件筛选")
    console.print(f"输入文件数: {len(path_list)}")
    console.print(f"参与对比: [bold green]{len(file_hashes)}[/bold green]")
    if skipped_small:
        console.print(f"小于 {format_size(min_size_bytes)} 跳过: [yellow]{len(skipped_small)}[/yellow]")
        for p, s in skipped_small:
            console.print(f"  [dim]  - {p} ({format_size(s)})[/dim]")
    if skipped_errors:
        console.print(f"读取失败跳过: [red]{len(skipped_errors)}[/red]")
        for p, e in skipped_errors:
            console.print(f"  [dim]  - {p}: {e}[/dim]")

    if len(file_hashes) < 2:
        console.print()
        if len(file_hashes) == 0:
            console.print("[yellow]没有可参与对比的文件，无法对比[/yellow]")
        else:
            console.print("[yellow]只剩 1 个文件可参与对比，至少需要 2 个文件才能对比[/yellow]")
        sys.exit(0)

    console.print()
    console.rule("[bold cyan]对比结果")

    hash_groups: dict[str, list[tuple[str, int]]] = {}
    for path, h, size in file_hashes:
        if h not in hash_groups:
            hash_groups[h] = []
        hash_groups[h].append((path, size))

    duplicate_count = 0
    for h, files in hash_groups.items():
        if len(files) > 1:
            duplicate_count += 1
            console.print(f"[yellow]重复组 (哈希: {h[:16]}...):[/yellow]")
            for path, size in files:
                console.print(f"  {path} ({format_size(size)})")
            console.print()

    if duplicate_count == 0:
        console.print("[green]所有文件内容都不相同[/green]")
    else:
        console.print(f"发现 {duplicate_count} 组重复文件")


@cli.command(name="list")
@click.argument("path", type=click.Path(exists=True, path_type=str))
@click.option("--min-size", "-s", default=str(DEFAULT_MIN_SIZE),
              help="最小文件大小", show_default=True)
@click.option("--sort", type=click.Choice(["size", "name", "mtime"]), default="size",
              help="排序方式", show_default=True)
@click.option("--reverse/--no-reverse", default=True, help="反向排序", show_default=True)
@click.option("--limit", "-n", type=int, default=20, help="显示数量", show_default=True)
def list_files(path: str, min_size: str, sort: str, reverse: bool, limit: int) -> None:
    """列出目录中的大文件"""
    from .scanner import FileScanner
    from .utils.file_ops import get_file_mtime

    try:
        min_size_bytes = parse_size(min_size, strict=True)
    except ValueError as e:
        console.print(f"[red]参数错误 --min-size: {e}[/red]")
        sys.exit(2)
    scanner = FileScanner(min_size=min_size_bytes)

    with create_scan_progress() as progress:
        task = progress.add_task("[cyan]扫描文件中...", total=None, size="0 B")

        def scan_callback(count: int, total_size: int, current_path: str) -> None:
            progress.update(
                task,
                completed=count,
                size=format_size(total_size),
            )

        result = scanner.scan([path], progress_callback=scan_callback)

        progress.update(
            task,
            completed=result.total_files,
            total=result.total_files,
            size=format_size(result.total_size),
            description="[green]扫描完成",
        )

    files = result.files

    sort_key = {
        "size": lambda f: f.size,
        "name": lambda f: f.name.lower(),
        "mtime": lambda f: f.mtime,
    }.get(sort, lambda f: f.size)

    files.sort(key=sort_key, reverse=reverse)

    display_files = files[:limit]

    console.print()
    console.rule(f"[bold cyan]前 {len(display_files)} 个最大的文件")

    from rich.table import Table
    table = Table(show_header=True, header_style="bold")
    table.add_column("#", justify="right", width=4)
    table.add_column("大小", justify="right", style="green")
    table.add_column("文件路径", style="blue")

    for idx, f in enumerate(display_files, 1):
        table.add_row(
            str(idx),
            format_size(f.size),
            f.path,
        )

    console.print(table)

    if len(files) > limit:
        console.print(f"[dim]仅显示前 {limit} 个，共 {len(files)} 个文件[/dim]")


@cli.command()
@click.argument("left", type=click.Path(exists=True, path_type=str))
@click.argument("right", type=click.Path(exists=True, path_type=str))
@click.option("--min-size", "-s", default=str(DEFAULT_MIN_SIZE),
              help="最小文件大小，小于此值的文件跳过", show_default=True)
@click.option("--algorithm", "-a", type=click.Choice(["md5", "sha1", "sha256", "sha512"]),
              default=DEFAULT_HASH_ALGORITHM, help="哈希算法", show_default=True)
def compare(left: str, right: str, min_size: str, algorithm: str) -> None:
    """对比两个目录的重复情况

    显示只在左边、只在右边、两边内容相同但文件名不同的文件。
    适合合并备份前先看差异。
    """
    from .scanner import FileScanner
    from .hasher import FileHasher

    try:
        min_size_bytes = parse_size(min_size, strict=True)
    except ValueError as e:
        console.print(f"[red]参数错误 --min-size: {e}[/red]")
        sys.exit(2)

    left_abs = os.path.abspath(left)
    right_abs = os.path.abspath(right)

    console.rule("[bold cyan]目录对比")
    console.print(f"左边: [blue]{left_abs}[/blue]")
    console.print(f"右边: [blue]{right_abs}[/blue]")
    console.print(f"最小文件大小: {format_size(min_size_bytes)}")
    console.print(f"哈希算法: {algorithm}")
    console.print()

    scanner = FileScanner(min_size=min_size_bytes)
    hasher = FileHasher(algorithm=algorithm)

    console.print("[cyan]扫描左边目录...[/cyan]")
    left_result = scanner.scan([left_abs])
    console.print(f"  文件数: {left_result.total_files}, 总大小: {format_size(left_result.total_size)}")

    console.print("[cyan]扫描右边目录...[/cyan]")
    right_result = scanner.scan([right_abs])
    console.print(f"  文件数: {right_result.total_files}, 总大小: {format_size(right_result.total_size)}")
    console.print()

    if left_result.total_files == 0 and right_result.total_files == 0:
        console.print("[yellow]两个目录都没有符合条件的文件[/yellow]")
        return

    console.rule("[bold cyan]计算哈希")

    left_hash_map: dict[str, list[tuple[str, int]]] = {}
    right_hash_map: dict[str, list[tuple[str, int]]] = {}

    with create_hash_progress() as progress:
        total = left_result.total_files + right_result.total_files
        task = progress.add_task(
            "[cyan]计算哈希...",
            total=total,
            current_file="-",
            file_progress="-",
        )

        done = 0

        for file_info in left_result.files:
            fname = os.path.basename(file_info.path)
            if len(fname) > 30:
                fname = fname[:27] + "..."
            progress.update(task, completed=done, current_file=fname, file_progress="-")
            try:
                h = hasher.hash_file(file_info.path)
                if h not in left_hash_map:
                    left_hash_map[h] = []
                left_hash_map[h].append((file_info.path, file_info.size))
            except Exception:
                pass
            done += 1
            progress.update(task, completed=done)

        for file_info in right_result.files:
            fname = os.path.basename(file_info.path)
            if len(fname) > 30:
                fname = fname[:27] + "..."
            progress.update(task, completed=done, current_file=fname, file_progress="-")
            try:
                h = hasher.hash_file(file_info.path)
                if h not in right_hash_map:
                    right_hash_map[h] = []
                right_hash_map[h].append((file_info.path, file_info.size))
            except Exception:
                pass
            done += 1
            progress.update(task, completed=done)

        progress.update(
            task,
            completed=total,
            description="[green]哈希计算完成",
            current_file="-",
            file_progress="-",
        )

    left_hashes = set(left_hash_map.keys())
    right_hashes = set(right_hash_map.keys())

    only_left_hashes = left_hashes - right_hashes
    only_right_hashes = right_hashes - left_hashes
    common_hashes = left_hashes & right_hashes

    only_left_files: list[tuple[str, int]] = []
    for h in only_left_hashes:
        only_left_files.extend(left_hash_map[h])

    only_right_files: list[tuple[str, int]] = []
    for h in only_right_hashes:
        only_right_files.extend(right_hash_map[h])

    common_pairs: list[tuple[str, int, list[str], list[str]]] = []
    for h in common_hashes:
        left_paths = left_hash_map[h]
        right_paths = right_hash_map[h]
        common_pairs.append((h, left_paths[0][1], [p for p, _ in left_paths], [p for p, _ in right_paths]))

    console.print()
    console.rule("[bold cyan]对比结果")
    console.print(f"只在左边: [yellow]{len(only_left_files)}[/yellow] 个文件")
    console.print(f"只在右边: [yellow]{len(only_right_files)}[/yellow] 个文件")
    console.print(f"两边相同内容: [green]{len(common_pairs)}[/green] 组")
    console.print()

    if only_left_files:
        console.rule(f"[bold yellow]只在左边 ({len(only_left_files)})")
        from rich.table import Table
        table = Table(show_header=True, header_style="bold yellow")
        table.add_column("#", justify="right", width=4)
        table.add_column("大小", justify="right", style="green")
        table.add_column("文件路径", style="blue")
        for idx, (path, size) in enumerate(sorted(only_left_files, key=lambda x: -x[1]), 1):
            rel = os.path.relpath(path, left_abs)
            table.add_row(str(idx), format_size(size), rel)
        console.print(table)
        console.print()

    if only_right_files:
        console.rule(f"[bold yellow]只在右边 ({len(only_right_files)})")
        from rich.table import Table
        table = Table(show_header=True, header_style="bold yellow")
        table.add_column("#", justify="right", width=4)
        table.add_column("大小", justify="right", style="green")
        table.add_column("文件路径", style="blue")
        for idx, (path, size) in enumerate(sorted(only_right_files, key=lambda x: -x[1]), 1):
            rel = os.path.relpath(path, right_abs)
            table.add_row(str(idx), format_size(size), rel)
        console.print(table)
        console.print()

    if common_pairs:
        console.rule(f"[bold green]两边相同内容 ({len(common_pairs)} 组)")
        from rich.table import Table
        table = Table(show_header=True, header_style="bold green")
        table.add_column("#", justify="right", width=4)
        table.add_column("大小", justify="right", style="green")
        table.add_column("左边文件", style="blue")
        table.add_column("右边文件", style="magenta")
        for idx, (h, size, lpaths, rpaths) in enumerate(sorted(common_pairs, key=lambda x: -x[1]), 1):
            l_rel = os.path.relpath(lpaths[0], left_abs)
            r_rel = os.path.relpath(rpaths[0], right_abs)
            table.add_row(str(idx), format_size(size), l_rel, r_rel)
            if len(lpaths) > 1 or len(rpaths) > 1:
                for lp in lpaths[1:]:
                    table.add_row("", "", os.path.relpath(lp, left_abs), "")
                for rp in rpaths[1:]:
                    table.add_row("", "", "", os.path.relpath(rp, right_abs))
        console.print(table)
        console.print()

    total_only_size = sum(s for _, s in only_left_files) + sum(s for _, s in only_right_files)
    total_common_size = sum(s for _, s, _, _ in common_pairs)
    console.rule("[bold cyan]汇总")
    console.print(f"左边独有大小: {format_size(sum(s for _, s in only_left_files))}")
    console.print(f"右边独有大小: {format_size(sum(s for _, s in only_right_files))}")
    console.print(f"两边相同内容大小: {format_size(total_common_size)}")


if __name__ == "__main__":
    cli()
