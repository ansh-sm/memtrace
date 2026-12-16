"""Pinned local-only CPU embeddings for retrieval experiments."""

import hashlib
import importlib
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

from memtrace.vectors import Vector

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
MODEL_REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
WEIGHTS_SHA256 = "53aa51172d142c89d9012cce15ae4d6cc0ca6895895114379cacb4fab128d9db"
FILES = {
    "model.safetensors": WEIGHTS_SHA256,
    "config.json": "953f9c0d463486b10a6871cc2fd59f223b2c70184f49815e7efbcab5d8908b41",
    "tokenizer.json": "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037",
    "tokenizer_config.json": "acb92769e8195aabd29b7b2137a9e6d6e25c476a4f15aa4355c233426c61576b",
    "special_tokens_map.json": "303df45a03609e4ead04bc3dc1536d0ab19b5358db685b6f3da123d05ec200e3",
    "vocab.txt": "07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3",
}
IDENTITY = f"minilm-cpu-v1:{MODEL_REVISION}:{WEIGHTS_SHA256}"


def metadata() -> dict[str, str]:
    return {
        "identity": IDENTITY,
        "model": MODEL_NAME,
        "revision": MODEL_REVISION,
        "weights_sha256": WEIGHTS_SHA256,
    }


def file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_bundle(root: Path) -> None:
    for name, digest in FILES.items():
        path = root / name
        if not path.is_file() or file_digest(path) != digest:
            raise ValueError(f"missing or invalid cached MiniLM file: {name}")


@lru_cache(maxsize=1)
def _runtime() -> Any:
    torch = importlib.import_module("torch")
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True)
    return torch


class MiniLM:
    identity = IDENTITY
    dimensions = 384

    def __init__(self, root: Path) -> None:
        check_bundle(root)
        self._torch = _runtime()
        transformers = importlib.import_module("transformers")
        self._tokenizer = transformers.AutoTokenizer.from_pretrained(
            str(root), local_files_only=True, trust_remote_code=False
        )
        self._model = (
            transformers.AutoModel.from_pretrained(
                str(root),
                local_files_only=True,
                trust_remote_code=False,
                use_safetensors=True,
                attn_implementation="eager",
            )
            .to("cpu")
            .eval()
        )

    @lru_cache(maxsize=4096)
    def embed(self, text: str) -> Vector:
        inputs = self._tokenizer(
            text, max_length=256, truncation=True, return_tensors="pt"
        )
        with self._torch.inference_mode():
            tokens = self._model(**inputs).last_hidden_state
            mask = inputs["attention_mask"].unsqueeze(-1)
            pooled = (tokens * mask).sum(1) / mask.sum(1).clamp(min=1)
        return tuple(cast(list[float], pooled[0].tolist()))


@lru_cache(maxsize=1)
def _load(root: Path) -> MiniLM:
    return MiniLM(root)


def configured_minilm() -> MiniLM:
    configured = os.environ.get("MEMTRACE_MODEL_CACHE")
    if not configured:
        raise ValueError("set MEMTRACE_MODEL_CACHE to the provisioned MiniLM directory")
    return _load(Path(configured).resolve())
