"""Read-only path preflight for a directory tree or ZIP central directory."""

import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys
import unicodedata
from zipfile import BadZipFile, ZipFile

INVALID = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
DEVICE = re.compile(r'(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])', re.I)
LABELS = {
    "unsafe": "路径可能越界或有歧义",
    "link": "链接未跟随",
    "special": "特殊文件",
    "encoding": "名称无法按 Unicode 解码",
    "reserved": "Windows 保留名",
    "invalid": "Windows 禁用字符",
    "trailing": "末尾空格或句点",
    "segment": "单个名称过长",
    "length": "相对路径过长",
    "collision": "路径冲突",
    "duplicate": "ZIP 重复条目",
    "parent": "上级目录需调整",
}


def directory_rows(root):
    pending = [root]
    while pending:
        folder = pending.pop()
        with os.scandir(folder) as scan:
            for item in scan:
                path = Path(item.path)
                info = item.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    kind = "link"
                elif stat.S_ISDIR(info.st_mode):
                    kind = "dir"
                    pending.append(path)
                else:
                    kind = "file" if stat.S_ISREG(info.st_mode) else "special"
                yield path.relative_to(root).as_posix(), kind


def archive_rows(path):
    with ZipFile(path) as archive:
        for entry in archive.infolist():
            name = entry.orig_filename
            file_type = stat.S_IFMT(entry.external_attr >> 16)
            if file_type == stat.S_IFLNK:
                kind = "link"
            elif file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                kind = "special"
            else:
                kind = "dir" if name.endswith('/') or file_type == stat.S_IFDIR else "file"
            yield name.removesuffix('/'), kind


def units(text):
    return len(text.encode("utf-16-le", errors="surrogatepass")) // 2


def fits(text):
    return units(text) <= 255 and len(text.encode("utf-8", errors="surrogatepass")) <= 255


def key(text):
    return unicodedata.normalize("NFC", text.rstrip(" .").casefold())


def device(text):
    return bool(DEVICE.fullmatch(text.split('.')[0].rstrip(' ')))


def candidate(name, taken, limit):
    """Choose a short sibling name. Leave every existing sibling key reserved."""
    base = INVALID.sub("_", name).rstrip(" .") or "_"
    if device(base):
        base = "_" + base
    stem, ext = os.path.splitext(base)
    if not fits(ext) or units(ext) > 24 or units(ext) >= limit - 1:
        stem, ext = base, ""
    stem = stem[:255]
    for i in range(1, len(taken) + 3):
        suffix = "" if i == 1 else f"-{i}"
        while stem and (not fits(stem + suffix + ext) or units(stem + suffix + ext) > limit):
            stem = stem[:-1]
        if not stem:
            return None
        value = (stem.rstrip(" .") or "_") + suffix + ext
        if key(value) not in taken and not device(value):
            return value
    return None


def ambiguous(path):
    return (bool(PureWindowsPath(path).anchor) or '\\' in path or '\0' in path
            or any(part in ("", ".", "..") for part in path.split('/')))


def audit(rows, limit):
    original = Counter(rows)
    nodes = original.copy()
    for path, _ in original:
        if not ambiguous(path):
            parent = path.rpartition('/')[0]
            while parent and (parent, 'dir') not in nodes:
                nodes[parent, 'dir'] = 1
                parent = parent.rpartition('/')[0]

    collisions, occupied = defaultdict(list), defaultdict(set)
    for path, kind in sorted(nodes):
        if not ambiguous(path):
            parent, _, name = path.rpartition('/')
            collisions[parent, key(name)].append((path, kind))
            occupied[parent].add(key(name))

    planned = {"": ""}
    attention = set()
    items = []
    for (path, kind), count in sorted(nodes.items()):
        parent, _, name = path.rpartition('/')
        conflicts = []
        issues = []
        length = units(path)
        if ambiguous(path):
            issues.append("unsafe")
        else:
            group = collisions[parent, key(name)]
            if len(group) > 1:
                issues.append("collision")
                conflicts = [dict(path=p, kind=k) for p, k in group if (p, k) != (path, kind)]
            if device(name):
                issues.append("reserved")
            if INVALID.search(name):
                issues.append("invalid")
            if name.endswith((" ", ".")):
                issues.append("trailing")
            if not fits(name):
                issues.append("segment")
            if parent in attention:
                issues.append("parent")
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in path):
            issues.append("encoding")
        if length > limit:
            issues.append("length")
        if kind in ("link", "special"):
            issues.append(kind)
        if count > 1:
            issues.append("duplicate")

        proposal = None
        if not set(issues).intersection({"unsafe", "link", "special", "encoding", "duplicate"}):
            directory = planned.get(parent)
            if directory is not None:
                prefix = directory + "/" if directory else ""
                room = limit - units(prefix)
                if any(t in issues for t in ("collision", "reserved", "invalid", "trailing", "segment")) or units(name) > room:
                    new = candidate(name, occupied[parent], room)
                else:
                    new = name
                if new:
                    occupied[parent].add(key(new))
                    proposal = prefix + new
        if kind == "dir":
            planned[path] = proposal
            if issues:
                attention.add(path)

        items.append(dict(path=path, kind=kind, copies=count, implicit=(path, kind) not in original,
                          units=length, issues=issues, conflicts=conflicts,
                          suggestion=proposal if issues else None))
    return {"limit": limit, "entries": sum(original.values()), "flagged": sum(bool(i["issues"]) for i in items),
            "items": items}


def show(report):
    print(f"输入 {report['entries']} 项，需核对 {report['flagged']} 条路径（含推导目录）")
    for item in report["items"]:
        if not item["issues"]:
            continue
        print(f"{item['kind']} {item['path']!r}  " + "、".join(LABELS[i] for i in item['issues']))
        for peer in item["conflicts"]:
            print(f"  与 {peer['kind']} {peer['path']!r} 冲突")
        path = item['suggestion']
        print(f"  建议 {path!r}" if path else "  需人工处理")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="一个目录或 ZIP 文件")
    parser.add_argument("--limit", type=int, default=240, help="相对路径 UTF-16 码元上限，默认 240")
    parser.add_argument("--json", action="store_true", help="输出完整 JSON 清单")
    parser.add_argument("--html", type=Path, help="新建离线核对单，请放在输入目录外")
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("长度必须大于零")
    try:
        src = args.source
        if src.is_symlink() or getattr(src.lstat(), 'st_file_attributes', 0) & 0x400:
            raise ValueError("输入路径不能是链接")
        if src.is_dir():
            if args.html and args.html.resolve().is_relative_to(src.resolve()):
                raise ValueError("核对单应保存在被查目录外")
            rows = directory_rows(src)
        elif src.is_file():
            rows = archive_rows(src)
        else:
            raise ValueError("需要一个目录或 ZIP 文件")
        report = audit(rows, args.limit)
        if args.html:
            template = Path(__file__).with_name("review.html").read_text(encoding="utf-8")
            data = json.dumps(dict(report, labels=LABELS)).replace("<", r"\u003c")
            with args.html.open("x", encoding="utf-8") as handle:
                handle.write(template.replace("/*DATA*/", data))
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            show(report)
        return int(report["flagged"] > 0)
    except (BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError) as error:
        print(f"pathport: {error}", file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
