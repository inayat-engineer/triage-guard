"""Download and safely extract OTRF dataset archives.

Archives come from the internet, so extraction refuses any member that would land
outside the target folder (zip-slip / tar path traversal) and skips links.
"""

from __future__ import annotations

import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from . import paths
from .catalog import DatasetMeta


def download(url: str, dest: Path, retries: int = 3) -> Path:
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(url, timeout=120) as resp, open(tmp, "wb") as out:
                while chunk := resp.read(1 << 16):
                    out.write(chunk)
            tmp.rename(dest)
            return dest
        except urllib.error.HTTPError as exc:
            if exc.code < 500:  # 404 etc.: the file isn't there, retrying won't help
                raise
            if attempt == retries:
                raise
            print(f"  download failed ({exc}); retry {attempt}/{retries - 1}")
            time.sleep(2 * attempt)
        except OSError as exc:  # slow / flaky network: retry with backoff
            if attempt == retries:
                raise
            print(f"  download failed ({exc}); retry {attempt}/{retries - 1}")
            time.sleep(2 * attempt)
    return dest


def _inside(base: Path, member: str) -> bool:
    target = (base / member).resolve()
    return target == base or base in target.parents


def safe_extract(archive: Path, dest: Path) -> list[Path]:
    """Extract archive into dest; return extracted files. Raises on path traversal."""
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    out: list[Path] = []
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if not _inside(base, info.filename):
                    raise ValueError(f"unsafe path in archive {archive.name}: {info.filename}")
                zf.extract(info, dest)
                out.append(dest / info.filename)
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as tf:
            for m in tf.getmembers():
                if not m.isfile():  # skips dirs, symlinks, hardlinks, devices
                    continue
                if not _inside(base, m.name):
                    raise ValueError(f"unsafe path in archive {archive.name}: {m.name}")
                tf.extract(m, dest, filter="data")
                out.append(dest / m.name)
    else:
        raise ValueError(f"not a zip or tar archive: {archive}")
    return out


RAW_SUFFIXES = {"host": (".json",), "network": (".pcap", ".pcapng", ".cap")}


def fetch_dataset(meta: DatasetMeta, include_network: bool = True) -> dict[str, list[Path]]:
    """Download + extract one dataset.

    Returns {"host": [...json files], "network": [...pcaps], "warnings": [...]}. A failed network
    download is only a warning: host logs are the core data and must still load. A failed host
    download raises.
    """
    result: dict[str, list] = {"host": [], "network": [], "warnings": []}
    kinds = [("host", meta.host_links)]
    if include_network:
        kinds.append(("network", meta.network_links))
    for kind, links in kinds:
        for url in links:
            name = Path(url).name
            try:
                archive = download(url, paths.RAW / meta.id / "archives" / kind / name)
            except Exception as exc:
                if kind == "host":
                    raise
                result["warnings"].append(f"network file {name}: {type(exc).__name__}: {exc}")
                continue
            if name.endswith((".zip", ".tar.gz")):
                files = safe_extract(archive, paths.RAW / meta.id / kind)
            elif name.endswith(RAW_SUFFIXES[kind]):  # some OTRF links point at a bare .json / .cap
                files = [archive]
            else:
                continue
            result[kind] += [f for f in files if f.suffix in RAW_SUFFIXES[kind]]
    return result
