"""Explicit network provisioning. The lab imports only the local loader."""

import argparse
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from memtrace.dense import FILES, MODEL_NAME, MODEL_REVISION, check_bundle, file_digest


def provision(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for name, digest in FILES.items():
        target = root / name
        if target.is_file() and file_digest(target) == digest:
            continue
        url = f"https://huggingface.co/{MODEL_NAME}/resolve/{MODEL_REVISION}/{name}?download=true"
        with TemporaryDirectory(dir=root) as staging:
            downloaded = Path(staging) / name
            with urlopen(url, timeout=60) as response, downloaded.open("xb") as stream:
                shutil.copyfileobj(response, stream)
            if file_digest(downloaded) != digest:
                raise ValueError(f"downloaded MiniLM file digest mismatch: {name}")
            downloaded.replace(target)
    check_bundle(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    provision(parser.parse_args().directory)
