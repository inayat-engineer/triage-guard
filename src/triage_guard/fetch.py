"""Download and safely extract OTRF dataset archives.

Archives come from the internet, so extraction refuses any member that would land
outside the target folder (zip-slip / tar path traversal) and skips links.
"""

from __future__ import annotations

import tarfile
import time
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


def fetch_dataset(meta: DatasetMeta, include_network: bool = True) -> dict[str, list[Path]]:
    """Download + extract one dataset. Returns {"host": [...json files], "network": [...pcaps]}."""
    result: dict[str, list[Path]] = {"host": [], "network": []}
    kinds = [("host", meta.host_links)]
    if include_network:
        kinds.append(("network", meta.network_links))
    for kind, links in kinds:
        for url in links:
            if not url.endswith((".zip", ".tar.gz")):
                continue
            archive = download(url, paths.RAW / meta.id / "archives" / kind / Path(url).name)
            files = safe_extract(archive, paths.RAW / meta.id / kind)
            if kind == "host":
                result[kind] += [f for f in files if f.suffix == ".json"]
            else:
                result[kind] += [f for f in files if f.suffix in (".pcap", ".pcapng", ".cap")]
    return result
