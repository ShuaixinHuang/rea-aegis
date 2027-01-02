"""Bounded, read-only artifact views. Archive members are never extracted."""

from __future__ import annotations

import json
import os
import re
import stat
import struct
import zipfile
from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator


ZIPAPP_SUFFIXES = (".pyz", ".pyzw")
APPX_SUFFIXES = (".msix", ".appx", ".msixbundle", ".appxbundle")
APPX_ZIP64_SIZE = 56 + 20  # Fixed end record and locator, before the classic end.
ZIP_SUFFIXES = (
    ".zip",
    ".whl",
    *ZIPAPP_SUFFIXES,
    *APPX_SUFFIXES,
    ".jar",
    ".war",
    ".ear",
    ".apk",
    ".aab",
    ".aar",
    ".vsix",
    ".xpi",
    ".nupkg",
    ".snupkg",
)

# Only recover from data errors inside an already opened member. BZ2 can
# report OSError, which we cannot reliably distinguish from carrier I/O.
_ZIP_DATA_ERRORS = (EOFError, zipfile.BadZipFile)
with suppress(ImportError):
    import zlib

    _ZIP_DATA_ERRORS += (zlib.error,)
with suppress(ImportError):
    import lzma

    _ZIP_DATA_ERRORS += (lzma.LZMAError,)
if hasattr(zipfile, "ZIP_ZSTANDARD"):
    with suppress(ImportError):
        from compression.zstd import ZstdError

        _ZIP_DATA_ERRORS += (ZstdError,)

_ZIP_READ_ERRORS = (OSError, RuntimeError, *_ZIP_DATA_ERRORS)


class ArtifactError(ValueError):
    pass


@dataclass(frozen=True)
class Limits:
    files: int = 10_000
    file_bytes: int = 2 * 1024 * 1024
    total_bytes: int = 64 * 1024 * 1024
    archive_bytes: int = 32 * 1024 * 1024
    header_bytes: int = 4 * 1024 * 1024

    def __post_init__(self):
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ArtifactError(f"{name} must be a nonnegative integer")


class ArchiveLimitError(ArtifactError):
    """An archive preflight check stopped before member enumeration."""

    def __init__(self, message: str, exceeded: dict[str, int]):
        super().__init__(message)
        self.exceeded = exceeded


class TreeEntryLimitError(ArtifactError):
    """Enumeration stopped with only a lower bound on the tree size."""

    def __init__(self, directory: str, limit: int, minimum_entries: int):
        unit = "entry" if minimum_entries == 1 else "entries"
        super().__init__(
            f"Entry limit exceeded ({limit}) while listing {directory!r}. "
            f"Counted at least {minimum_entries} {unit} across the tree."
        )
        self.directory = directory
        self.minimum_entries = minimum_entries


def _check_archive_limits(label: str, limits: Limits, **observed: int) -> None:
    exceeded = {}
    details = []
    for key, value in observed.items():
        limit = getattr(limits, key)
        if value <= limit:
            continue
        exceeded[key] = value
        if key == "files":
            unit = "entry" if value == 1 else "entries"
            option = "--max-entries"
        else:
            unit = "byte" if value == 1 else "bytes"
            option = "--max-" + key.replace("_", "-")
        details.append(f"{option} {limit} ({value} {unit})")
    if exceeded:
        raise ArchiveLimitError(f"{label} exceeds " + " and ".join(details), exceeded)


@dataclass(frozen=True)
class Member:
    path: str
    size: int
    data: bytes
    kind: str = "file"
    open_error: str | None = None
    read_error: str | None = None
    reserved_bytes: int = 0


def identity(info: os.stat_result) -> tuple:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def regular_file(path: Path) -> Iterator[BinaryIO]:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ArtifactError(f"Not a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        # Path and descriptor APIs can expose different timestamp semantics.
        # Bind object identity, then track each API's metadata against itself.
        if (before.st_dev, before.st_ino, before.st_size) != (
            opened.st_dev,
            opened.st_ino,
            opened.st_size,
        ):
            changed = ", ".join(
                name
                for name in ("st_dev", "st_ino", "st_size")
                if getattr(before, name) != getattr(opened, name)
            )
            raise ArtifactError(f"File changed before reading ({changed}): {path}")
        yield stream
        if identity(opened) != identity(os.fstat(stream.fileno())):
            raise ArtifactError(f"File changed while reading: {path}")
        if identity(before) != identity(path.lstat()):
            raise ArtifactError(f"File path changed while reading: {path}")


def _is_junction(info: os.stat_result) -> bool:
    # Windows lstat reports a junction as a directory. Its reparse tag
    # distinguishes the two even on Python 3.11, before Path.is_junction().
    return os.name == "nt" and info.st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT


def require_directory(path: Path, message: str) -> None:
    try:
        info = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        raise ArtifactError(message) from None
    if _is_junction(info):
        raise ArtifactError(f"Refusing Windows directory junction: {path}")
    if not stat.S_ISDIR(info.st_mode):
        raise ArtifactError(message)


def directory_members(root: Path, limits: Limits) -> Iterator[Member]:
    """No implicit ignore list: hidden files and .git are also inspected."""
    count = 0
    remaining = limits.total_bytes
    pending = [root]
    while pending:
        directory = pending.pop()
        # Refuse links again at traversal time, including directory replacements.
        require_directory(directory, f"Directory changed during traversal: {directory}")
        with os.scandir(directory) as entries:
            children = []
            for item in entries:
                # Bound allocation before sorting, including entries already
                # visited in other directories. Never materialize an entire
                # oversized directory just to discover it exceeds the budget.
                if count + len(children) >= limits.files:
                    raise TreeEntryLimitError(
                        directory.relative_to(root).as_posix(),
                        limits.files,
                        count + len(children) + 1,
                    )
                children.append(item)
            children.sort(key=lambda item: item.name)
        for item in children:
            count += 1
            path = Path(item.path)
            relative = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                yield Member(relative, info.st_size, b"", "symlink")
            elif _is_junction(info):
                yield Member(relative, info.st_size, b"", "junction")
            elif stat.S_ISDIR(info.st_mode):
                yield Member(relative, 0, b"", "directory")
                pending.append(path)
            elif not stat.S_ISREG(info.st_mode):
                yield Member(relative, info.st_size, b"", "special")
            else:
                with regular_file(path) as stream:
                    data = stream.read(min(info.st_size, limits.file_bytes, remaining))
                remaining -= len(data)
                yield Member(relative, info.st_size, data)


def _appx_directory(tail: bytes, at: int, directory_end: int) -> tuple[int, int, int]:
    # MakeAppx fills the classic fields with sentinels even for small packages.
    # Require a single disk and no ZIP64 extensible data or offset adjustment.
    if at < APPX_ZIP64_SIZE or tail[at + 4 : at + 20] != b"\xff" * 16:
        raise ArtifactError("Unsupported Windows package ZIP64 trailer")
    locator = struct.unpack_from("<4sIQI", tail, at - 20)
    if locator != (b"PK\x06\x07", 0, directory_end, 1):
        raise ArtifactError("Invalid Windows package ZIP64 locator")
    signature, length, _, _, disk, central_disk, on_disk, count, width, offset = (
        struct.unpack_from("<4sQ2H2I4Q", tail, at - APPX_ZIP64_SIZE)
    )
    if (
        signature != b"PK\x06\x06"
        or length != 44
        or disk
        or central_disk
        or on_disk != count
        or offset + width != directory_end
    ):
        raise ArtifactError("Invalid Windows package ZIP64 end record")
    return count, width, offset


def _zip_preflight(
    stream: BinaryIO, size: int, limits: Limits, *, suffix: str
) -> tuple[int, int]:
    # Include the fixed Windows trailer even with a maximum-length ZIP comment.
    tail_size = 65557 + (APPX_ZIP64_SIZE if suffix in APPX_SUFFIXES else 0)
    tail_start = max(0, size - tail_size)
    stream.seek(tail_start)
    tail = stream.read(tail_size)
    at = tail.rfind(b"PK\x05\x06")
    if at < 0 or len(tail) - at < 22:
        raise ArtifactError("ZIP end record is missing")
    _, disk, central_disk, on_disk, count, width, offset, comment = struct.unpack_from(
        "<4s4H2IH", tail, at
    )
    if len(tail) - at != 22 + comment:
        raise ArtifactError("ZIP end record is ambiguous or has trailing bytes")
    end_record = tail_start + at
    if suffix in APPX_SUFFIXES and (
        disk == 0xFFFF or (at >= 20 and tail[at - 20 : at - 16] == b"PK\x06\x07")
    ):
        end_record -= APPX_ZIP64_SIZE
        count, width, offset = _appx_directory(tail, at, end_record)
    elif disk or central_disk or on_disk != count:
        raise ArtifactError("Multi-disk ZIP is unsupported")
    elif count == 0xFFFF or width == 0xFFFFFFFF or offset == 0xFFFFFFFF:
        raise ArtifactError("Unsupported ZIP64 layout")
    _check_archive_limits(
        "Declared ZIP directory", limits, files=count, header_bytes=width
    )
    # When copying a zipapp, Python can replace or remove the interpreter line
    # without updating the stored directory and local file offsets.
    start = end_record - width
    shift = start - offset
    if start < 0 or (shift and (suffix not in ZIPAPP_SUFFIXES or not count)):
        raise ArtifactError(
            "ZIP directory extent is inconsistent; prefixed/ZIP64 layouts are unsupported"
        )
    # Admit actual record framing before ZipFile allocates its member objects.
    stream.seek(start)
    directory = stream.read(width)
    first_local = offset
    cursor = 0
    for _ in range(count):
        if cursor + 46 > width or directory[cursor : cursor + 4] != b"PK\x01\x02":
            raise ArtifactError("ZIP directory record count or framing is invalid")
        if shift:
            local = struct.unpack_from("<I", directory, cursor + 42)[0]
            if local + shift < 0 or local + 30 > offset:
                raise ArtifactError("ZIP local header lies outside the file area")
            first_local = min(first_local, local)
        name, extra, comment_width = struct.unpack_from("<3H", directory, cursor + 28)
        cursor += 46 + name + extra + comment_width
        if cursor > width:
            raise ArtifactError("ZIP directory record exceeds its extent")
    if cursor != width:
        raise ArtifactError(
            "ZIP directory contains undeclared records or trailing data"
        )
    if shift:
        # ZipFile applies the same shift to each local header. A shorter
        # copy must have had room for at least a minimal interpreter line.
        if shift < 0 and first_local < len(b"#!x\n"):
            raise ArtifactError(
                "ZIP application offsets cannot fit an interpreter line"
            )
        prefix_size = first_local + shift
        _check_archive_limits(
            "Combined ZIP application prefix and directory size",
            limits,
            header_bytes=prefix_size + width,
        )
        stream.seek(0)
        prefix = stream.read(prefix_size)
        if prefix_size and (
            not re.fullmatch(rb"#![^\0\r\n]+\n", prefix) or not prefix[2:-1].strip()
        ):
            raise ArtifactError("ZIP application interpreter line is inconsistent")
        if stream.read(4) != b"PK\x03\x04":
            raise ArtifactError("ZIP application first local header is missing")
    return count, shift


def _read_zip_member(
    archive: zipfile.ZipFile, item: zipfile.ZipInfo, label: str, limit: int
) -> Member:
    try:
        source = archive.open(item)
    except RuntimeError as error:
        # zipfile raises NotImplementedError for unsupported methods and
        # RuntimeError for missing codecs. No content has been read yet.
        return Member(
            label,
            item.file_size,
            b"",
            "unreadable",
            open_error=f"Cannot read {label!r} (compression method {item.compress_type}): {error}",
        )
    with source:
        try:
            return Member(label, item.file_size, source.read(limit))
        except _ZIP_DATA_ERRORS as error:
            # A failed read returns no trustworthy bytes. Charge the full
            # bounded request before moving to the next independent stream.
            return Member(
                label,
                item.file_size,
                b"",
                "unreadable",
                read_error=f"Cannot read {label!r}: {error}",
                reserved_bytes=limit,
            )


def zip_members(path: Path, limits: Limits) -> Iterator[Member]:
    with regular_file(path) as stream:
        size = os.fstat(stream.fileno()).st_size
        _check_archive_limits("ZIP archive", limits, archive_bytes=size)
        suffix = path.suffix.lower()
        count, shift = _zip_preflight(stream, size, limits, suffix=suffix)
        stream.seek(0)
        remaining = limits.total_bytes
        with zipfile.ZipFile(stream) as archive:
            members = archive.infolist()
            if len(members) != count:
                raise ArtifactError("ZIP directory count disagrees with end record")
            for index, item in enumerate(members):
                # zipfile normalizes legacy Windows separators only on some
                # hosts. Use a consistent label, but read by the original
                # ZipInfo so entries with the same display name stay distinct.
                name = item.filename.replace("\\", "/")
                label = f"zip[{index}]/{name}"
                if suffix in APPX_SUFFIXES and (
                    item.volume or item.header_offset + 30 > archive.start_dir
                ):
                    raise ArtifactError(
                        f"Invalid Windows package member location: {label!r}"
                    )
                mode = item.external_attr >> 16
                if stat.S_ISLNK(mode):
                    yield Member(label, item.file_size, b"", "symlink")
                elif name.endswith("/") and item.file_size == 0:
                    yield Member(label, 0, b"", "directory")
                elif item.flag_bits & 1:
                    yield Member(label, item.file_size, b"", "encrypted")
                else:
                    limit = min(item.file_size, limits.file_bytes, remaining)
                    try:
                        member = _read_zip_member(archive, item, label, limit)
                    except _ZIP_READ_ERRORS as error:
                        raise ArtifactError(
                            f"Cannot read {label!r}: {error}"
                        ) from error
                    remaining -= len(member.data) + member.reserved_bytes
                    yield member
    # zipfile can read these members, but zipimport rejects negative shifts.
    # Keep their findings and report partial coverage after the identity check.
    if shift < 0:
        unit = "byte" if shift == -1 else "bytes"
        raise ArtifactError(
            f"ZIP application directory starts {-shift} {unit} earlier than recorded. "
            "Rebuild from the source directory to restore matching offsets."
        )


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ArtifactError("Duplicate JSON object key")
        result[key] = value
    return result


def parse_json(
    data: bytes | str, *, parse_float: Callable[[str], float] | None = None
) -> object:
    def reject_constant(_value: str):
        raise ArtifactError("Non-finite values are not JSON numbers")

    return json.loads(
        data,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
        parse_float=parse_float,
    )


def asar_members(path: Path, limits: Limits) -> Iterator[Member]:
    with regular_file(path) as stream:
        size = os.fstat(stream.fileno()).st_size
        fixed = stream.read(16)
        if len(fixed) != 16:
            raise ArtifactError("ASAR header is truncated")
        marker, width, payload, text_size = struct.unpack("<4I", fixed)
        if (
            marker != 4
            or width != payload + 4
            or payload % 4
            or payload != (text_size + 7) // 4 * 4
            or 8 + width > size
        ):
            raise ArtifactError("ASAR pickle header is invalid")
        _check_archive_limits(
            "Declared ASAR JSON header", limits, header_bytes=text_size
        )
        tree = parse_json(stream.read(text_size))
        if not isinstance(tree, dict) or "files" not in tree:
            raise ArtifactError("ASAR root must declare a directory")
        base = 8 + width
        pending = [("", tree)]
        count = 0
        remaining = limits.total_bytes
        while pending:
            name, node = pending.pop()
            if not isinstance(node, dict):
                raise ArtifactError("ASAR entry must be an object")
            if "files" in node and any(
                key in node for key in ("link", "offset", "size")
            ):
                raise ArtifactError(
                    "ASAR entry has conflicting directory/file identities"
                )
            if name:
                count += 1
            if "files" in node:
                children = node["files"]
                if not isinstance(children, dict):
                    raise ArtifactError("ASAR directory is invalid")
                # Count pending siblings once, without descending into them.
                minimum = count + len(pending) + len(children)
                if minimum > limits.files:
                    raise TreeEntryLimitError(name or ".", limits.files, minimum)
                for child in reversed(children):
                    # JSON escapes may decode to lone surrogates, unlike UTF-8 names.
                    child.encode("utf-8")
                    if child in ("", ".", "..") or "/" in child or "\\" in child:
                        raise ArtifactError(
                            "ASAR member name is not one path component"
                        )
                    pending.append((f"{name}/{child}".lstrip("/"), children[child]))
                if name:
                    yield Member(name, 0, b"", "directory")
            elif "link" in node:
                yield Member(name, 0, b"", "symlink")
            else:
                length = node.get("size")
                # External files have no carrier extent to bound the declared size.
                if type(length) is not int or not 0 <= length < 2**64:
                    raise ArtifactError("ASAR file size is invalid")
                if node.get("unpacked") is True:
                    yield Member(name, length, b"", "external")
                    continue
                offset = node.get("offset")
                if not isinstance(offset, str) or not re.fullmatch(r"[0-9]+", offset):
                    raise ArtifactError("ASAR file extent is invalid")
                offset = int(offset)
                if offset > size - base or length > size - base - offset:
                    raise ArtifactError("ASAR member exceeds its carrier")
                stream.seek(base + offset)
                data = stream.read(min(length, limits.file_bytes, remaining))
                if len(data) != min(length, limits.file_bytes, remaining):
                    raise ArtifactError("ASAR member is truncated")
                remaining -= len(data)
                yield Member(name, length, data)


def members(path: Path, limits: Limits) -> Iterator[Member]:
    if stat.S_ISDIR(path.lstat().st_mode):
        yield from directory_members(path, limits)
    elif path.suffix.lower() in ZIP_SUFFIXES:
        yield from zip_members(path, limits)
    elif path.suffix.lower() == ".asar":
        yield from asar_members(path, limits)
    else:
        if limits.files == 0:
            raise ArtifactError("File count exceeds configured limit")
        with regular_file(path) as stream:
            size = os.fstat(stream.fileno()).st_size
            yield Member(
                path.name,
                size,
                stream.read(min(size, limits.file_bytes, limits.total_bytes)),
            )
