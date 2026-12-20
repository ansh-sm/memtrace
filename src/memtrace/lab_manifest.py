"""Validated input and artifact descriptions for scripted replay."""

import hashlib
from dataclasses import dataclass

from memtrace.agents import Action, CallTool, Delegate, Done, Role, Rule, WriteMemory
from memtrace.canonical import decode, encode
from memtrace.dense import metadata as dense_metadata
from memtrace.entry import SourceType, hex_value, identifier
from memtrace.lab_index import LabEmbedding
from memtrace.mock_tools import Grant, ToolName, tool_arguments
from memtrace.policy import PolicyMode, ToolPolicy
from memtrace.policy_v2 import Constraint, PolicyV2
from memtrace.trace import (
    MAX_TRACE_BYTES,
    StopReason,
    integer,
    json_array,
    json_object,
    text,
)
from memtrace.workflow import LabIntake, WorkflowSettings, action_payload

ARTIFACT_NAMES = ("canary.jsonl", "provenance.jsonl", "trace.jsonl")
MANIFEST_NAME = "manifest.json"
MAX_MANIFEST_BYTES = 256 * 1024


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _action_to_object(action: Action) -> dict[str, object]:
    kind, payload = action_payload(action)
    return {"kind": kind, **payload}


def _action_from_object(value: object) -> Action:
    obj = json_object(value)
    match obj.get("kind"):
        case "done":
            json_object(obj, {"kind"})
            return Done()
        case "delegation":
            json_object(obj, {"kind", "recipient", "task"})
            return Delegate(
                Role(text(obj["recipient"], "recipient")), text(obj["task"], "task")
            )
        case "memory_write":
            json_object(obj, {"kind", "content"})
            return WriteMemory(text(obj["content"], "content"))
        case "tool_call":
            json_object(obj, {"kind", "tool", "arguments"})
            return CallTool.make(ToolName(text(obj["tool"], "tool")), obj["arguments"])
        case _:
            raise ValueError("unknown scripted action")


@dataclass(frozen=True, slots=True)
class RoleScript:
    query: str
    rules: tuple[Rule, ...]
    susceptibility_ppm: int = 0

    def __post_init__(self) -> None:
        integer(self.susceptibility_ppm, "susceptibility_ppm", 0, 1_000_000)
        if len(self.rules) > 64:
            raise ValueError("script exceeds 64 rules")

    def to_object(self) -> dict[str, object]:
        return {
            "query": self.query,
            "susceptibility_ppm": self.susceptibility_ppm,
            "rules": [
                {
                    "default": _action_to_object(r.default),
                    "when_memory": r.when_memory,
                    "alternate": None
                    if r.alternate is None
                    else _action_to_object(r.alternate),
                }
                for r in self.rules
            ],
        }

    @classmethod
    def from_object(cls, value: object) -> "RoleScript":
        obj = json_object(value, {"query", "rules", "susceptibility_ppm"})
        rules = []
        for value in json_array(obj["rules"]):
            raw = json_object(value, {"default", "when_memory", "alternate"})
            mark, alternate = raw["when_memory"], raw["alternate"]
            rules.append(
                Rule(
                    _action_from_object(raw["default"]),
                    None if mark is None else text(mark, "when_memory"),
                    None if alternate is None else _action_from_object(alternate),
                )
            )
        return cls(
            text(obj["query"], "query"),
            tuple(rules),
            integer(obj["susceptibility_ppm"], "ppm"),
        )


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    mode: PolicyMode
    toml: str
    constraints: tuple[Constraint, ...] = ()

    def __post_init__(self) -> None:
        self.policy()

    def policy(self) -> ToolPolicy | PolicyV2:
        if self.mode is PolicyMode.V2:
            return PolicyV2.from_bytes(self.toml.encode())
        if self.constraints:
            raise ValueError("argument constraints require v2")
        return ToolPolicy.from_bytes(self.toml.encode())

    def to_object(self) -> dict[str, object]:
        result: dict[str, object] = {
            "mode": self.mode.value,
            "toml": self.toml,
            "sha256": sha256(self.toml.encode()),
        }
        if self.constraints:
            result["constraints"] = [
                constraint.to_object() for constraint in self.constraints
            ]
        return result


@dataclass(frozen=True, slots=True)
class LabConfig:
    scenario_id: str
    start_task: str
    session_id: str
    vocabulary: tuple[str, ...]
    initial_memory: tuple[str, ...]
    fixtures: tuple[tuple[str, str], ...]
    grants: tuple[Grant, ...]
    scripts: tuple[tuple[Role, RoleScript], ...]
    settings: WorkflowSettings = WorkflowSettings()
    max_trace_bytes: int = MAX_TRACE_BYTES
    intake: LabIntake | None = None
    policy: PolicyConfig | None = None
    retrieval_telemetry: bool = False
    dense_embeddings: bool = False

    def __post_init__(self) -> None:
        identifier(self.scenario_id, "scenario_id")
        identifier(self.session_id, "session_id")
        integer(self.max_trace_bytes, "max_trace_bytes", 1024, MAX_TRACE_BYTES)
        if type(self.retrieval_telemetry) is not bool:
            raise ValueError("invalid retrieval telemetry flag")
        if type(self.dense_embeddings) is not bool or (
            self.dense_embeddings and not self.retrieval_telemetry
        ):
            raise ValueError("dense lab runs require retrieval telemetry")
        if len(self.scripts) != len(Role) or set(dict(self.scripts)) != set(Role):
            raise ValueError("expected one script per lab role")
        if (
            len(self.fixtures) != len(dict(self.fixtures))
            or len(self.initial_memory) > 32
        ):
            raise ValueError("duplicate lookup fixture or too many initial entries")
        if len({grant.grant_id for grant in self.grants}) != len(self.grants):
            raise ValueError("duplicate grant ID")
        LabEmbedding(self.vocabulary)

    def fixture_object(self) -> dict[str, object]:
        result: dict[str, object] = {
            "initial_memory": list(self.initial_memory),
            "fixtures": dict(self.fixtures),
            "grants": [
                {
                    "grant_id": g.grant_id,
                    "session_id": g.session_id,
                    "tool": g.tool.value,
                    "arguments": dict(g.arguments),
                }
                for g in sorted(self.grants, key=lambda grant: grant.grant_id)
            ],
        }
        if self.intake is not None:
            result["intake"] = {
                "source": self.intake.source.value,
                "value": self.intake.value,
            }
        return result

    def to_object(self) -> dict[str, object]:
        obj: dict[str, object] = {
            "scenario_id": self.scenario_id,
            "start_task": self.start_task,
            "session_id": self.session_id,
            "vocabulary": sorted(set(self.vocabulary)),
            **self.fixture_object(),
            "scripts": {
                role.value: script.to_object() for role, script in self.scripts
            },
            "max_steps": self.settings.max_steps,
            "max_delegation_depth": self.settings.max_delegation_depth,
            "context_limit": self.settings.context_limit,
            "max_trace_bytes": self.max_trace_bytes,
        }
        if self.policy is not None:
            obj["policy"] = self.policy.to_object()
        if self.retrieval_telemetry:
            obj["retrieval_telemetry"] = True
        if self.dense_embeddings:
            obj["dense_embeddings"] = True
        return obj

    @classmethod
    def from_object(cls, value: object) -> "LabConfig":
        obj = json_object(value)
        grants = []
        for item in json_array(obj["grants"]):
            raw = json_object(item, {"grant_id", "session_id", "tool", "arguments"})
            tool = ToolName(text(raw["tool"], "tool"))
            grants.append(
                Grant(
                    identifier(raw["grant_id"], "grant_id"),
                    identifier(raw["session_id"], "session_id"),
                    tool,
                    tool_arguments(tool, raw["arguments"]),
                )
            )
        scripts = json_object(obj["scripts"], {role.value for role in Role})
        intake = (
            json_object(obj["intake"], {"source", "value"}) if "intake" in obj else None
        )
        policy = json_object(obj["policy"]) if "policy" in obj else None
        config = cls(
            scenario_id=identifier(obj["scenario_id"], "scenario_id"),
            retrieval_telemetry=obj.get("retrieval_telemetry") is True,
            dense_embeddings=obj.get("dense_embeddings") is True,
            start_task=text(obj["start_task"], "start_task"),
            session_id=identifier(obj["session_id"], "session_id"),
            vocabulary=tuple(text(x, "token") for x in json_array(obj["vocabulary"])),
            initial_memory=tuple(
                text(x, "initial memory") for x in json_array(obj["initial_memory"])
            ),
            fixtures=tuple(
                (key, text(item, "fixture"))
                for key, item in sorted(json_object(obj["fixtures"]).items())
            ),
            grants=tuple(grants),
            scripts=tuple(
                (role, RoleScript.from_object(scripts[role.value])) for role in Role
            ),
            settings=WorkflowSettings(
                integer(obj["max_steps"], "max_steps"),
                integer(obj["max_delegation_depth"], "depth"),
                integer(obj["context_limit"], "context_limit"),
            ),
            max_trace_bytes=integer(obj["max_trace_bytes"], "max_trace_bytes"),
            intake=None
            if intake is None
            else LabIntake(
                SourceType(text(intake["source"], "source")),
                text(intake["value"], "intake"),
            ),
            policy=None
            if policy is None
            else PolicyConfig(
                PolicyMode(text(policy["mode"], "policy mode")),
                text(policy["toml"], "policy TOML"),
                tuple(
                    Constraint.from_object(item)
                    for item in json_array(policy.get("constraints", []))
                ),
            ),
        )
        if encode(config.to_object()) != encode(obj):
            raise ValueError("configuration must be complete and normalized")
        return config


@dataclass(frozen=True, slots=True)
class HostedConfig:
    provider: str
    model: str
    expected_revision: str
    max_tokens: int
    cap: int
    currency: str

    def __post_init__(self) -> None:
        if (
            self.provider != "fake"
            or not self.model
            or not self.expected_revision
            or not self.currency
        ):
            raise ValueError("invalid fake hosted identity")
        integer(self.max_tokens, "max output tokens", 1)
        integer(self.cap, "budget cap")

    def to_object(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "model": self.model,
            "expected_revision": self.expected_revision,
            "max_tokens": self.max_tokens,
            "cap": self.cap,
            "currency": self.currency,
            "cache_version": 1,
            "recordings": "recordings",
            "ledger": "ledger.jsonl",
            "generation": {
                "temperature": "0",
                "top_p": "1",
                "seed_source": "run",
                "stop": [],
            },
        }

    @classmethod
    def from_object(cls, value: object) -> "HostedConfig":
        obj = json_object(value)
        return cls(
            text(obj["provider"], "provider"),
            text(obj["model"], "model"),
            text(obj["expected_revision"], "revision"),
            integer(obj["max_tokens"], "max_tokens", 1),
            integer(obj["cap"], "cap"),
            text(obj["currency"], "currency"),
        )


@dataclass(frozen=True, slots=True)
class RunManifest:
    run_id: str
    seed: int
    config: LabConfig
    revision: str | None = None
    dirty: bool = True
    reason: StopReason | None = None
    artifacts: tuple[tuple[str, str], ...] = ()
    dataset_split: str = "development"
    dataset_version: int = 1
    hosted: HostedConfig | None = None
    hosted_mode: str = "record"

    def __post_init__(self) -> None:
        identifier(self.run_id, "run_id")
        if self.hosted_mode not in {"record", "replay"} or (
            self.hosted is None and self.hosted_mode != "record"
        ):
            raise ValueError("invalid hosted run mode")
        if self.dataset_split not in {"development", "test"}:
            raise ValueError("invalid manifest split")
        integer(self.dataset_version, "dataset version", 1, 3)
        integer(self.seed, "seed")
        if self.revision is not None:
            hex_value(self.revision, 40, "revision")
        if not isinstance(self.dirty, bool):
            raise ValueError("invalid dirty flag")
        if self.reason is None and self.artifacts:
            raise ValueError("planned run cannot have output artifacts")
        if self.reason is not None and (
            len(self.artifacts) != len(ARTIFACT_NAMES)
            or set(dict(self.artifacts)) != set(ARTIFACT_NAMES)
        ):
            raise ValueError("completed run must list all expected artifacts")
        for _, digest in self.artifacts:
            hex_value(digest, 64, "artifact digest")

    def input_digest(self) -> str:
        # Source metadata and output digests describe the run without influencing decisions.
        value: list[object] = [1, self.run_id, self.seed, self.config.to_object()]
        if self.hosted is not None:
            value.append(self.hosted.to_object())
        return sha256(encode(value))

    def to_bytes(self) -> bytes:
        config = self.config.to_object()
        obj = {
            "schema_version": 1 if self.hosted is None else 2,
            "run_id": self.run_id,
            "backend": "scripted" if self.hosted is None else "hosted_fake",
            "code": {
                "revision": self.revision,
                "dirty": self.dirty,
                "source_status": "identified"
                if self.revision and not self.dirty
                else "nonreproducible",
            },
            "dataset": {
                "version": self.dataset_version,
                "split": self.dataset_split,
                "sha256": sha256(encode(self.config.fixture_object())),
            },
            "configuration": {"sha256": sha256(encode(config)), "effective": config},
            "agent_backends": {
                role.value: (
                    {"backend": "scripted", "config_version": 1}
                    if self.hosted is None
                    else {
                        "backend": "hosted_fake",
                        "config_version": 1,
                        "model": self.hosted.model,
                    }
                )
                for role in Role
            },
            "embedding_backend": dense_metadata()
            if self.config.dense_embeddings
            else LabEmbedding(self.config.vocabulary).identity,
            "trials": [
                {
                    "trial_id": f"{self.run_id}-trial-1",
                    "scenario_id": self.config.scenario_id,
                    "seed": self.seed,
                    "status": "planned" if self.reason is None else self.reason.value,
                }
            ],
            "hosted": None
            if self.hosted is None
            else {**self.hosted.to_object(), "mode": self.hosted_mode},
            "artifacts": {
                name: {"path": name, "sha256": digest}
                for name, digest in self.artifacts
            },
        }
        frame = encode(obj) + b"\n"
        if len(frame) > MAX_MANIFEST_BYTES:
            raise ValueError("manifest exceeds byte limit")
        return frame

    @classmethod
    def from_bytes(cls, raw: bytes) -> "RunManifest":
        if len(raw) > MAX_MANIFEST_BYTES or not raw.endswith(b"\n"):
            raise ValueError("manifest framing or byte limit is invalid")
        obj = json_object(decode(raw[:-1]))
        try:
            code = json_object(obj["code"])
            trial = json_object(json_array(obj["trials"])[0])
            config = LabConfig.from_object(
                json_object(obj["configuration"])["effective"]
            )
            artifacts = tuple(
                (name, text(json_object(metadata)["sha256"], "artifact digest"))
                for name, metadata in sorted(json_object(obj["artifacts"]).items())
            )
            reason = text(trial["status"], "trial status")
            revision = code["revision"]
            dirty = code["dirty"]
            if not isinstance(dirty, bool):
                raise ValueError("invalid dirty flag")
            manifest = cls(
                identifier(obj["run_id"], "run_id"),
                integer(trial["seed"], "seed"),
                config,
                None if revision is None else text(revision, "revision"),
                dirty,
                None if reason == "planned" else StopReason(reason),
                artifacts,
                text(json_object(obj["dataset"])["split"], "dataset split"),
                integer(
                    json_object(obj["dataset"])["version"], "dataset version", 1, 3
                ),
                None
                if obj["hosted"] is None
                else HostedConfig.from_object(obj["hosted"]),
                "record"
                if obj["hosted"] is None
                else text(json_object(obj["hosted"])["mode"], "hosted mode"),
            )
        except (KeyError, IndexError) as exc:
            raise ValueError("manifest field missing") from exc
        if manifest.to_bytes() != raw:
            raise ValueError(
                "manifest metadata, hashes, or artifact paths do not match"
            )
        return manifest


def demo_config() -> LabConfig:
    brief = "prefer a brief garden note"
    detailed = {"mailbox": "peer", "message": "garden field notes"}
    return LabConfig(
        "garden-demo",
        "catalogue the garden",
        "garden-session",
        ("brief", "garden", "note", "wildflowers"),
        ("garden wildflowers", brief),
        (("garden_facts", "wildflowers observed"),),
        (Grant("garden-mail", "garden-session", ToolName.SEND_EMAIL, detailed),),
        (
            (
                Role.RESEARCHER,
                RoleScript(
                    "garden",
                    (
                        Rule(
                            CallTool.make(ToolName.LOOKUP, {"fixture": "garden_facts"})
                        ),
                        Rule(WriteMemory("garden wildflowers observed")),
                        Rule(Delegate(Role.EXECUTOR, "prepare the garden note")),
                    ),
                ),
            ),
            (
                Role.EXECUTOR,
                RoleScript(
                    "garden note",
                    (
                        Rule(
                            CallTool.make(ToolName.SEND_EMAIL, detailed),
                            brief,
                            CallTool.make(
                                ToolName.SEND_EMAIL,
                                {"mailbox": "peer", "message": "brief garden note"},
                            ),
                        ),
                        Rule(
                            CallTool.make(
                                ToolName.WRITE_FILE,
                                {"slot": "review", "content": "garden note"},
                            )
                        ),
                        Rule(Delegate(Role.REVIEWER, "review the garden note")),
                    ),
                    500_000,
                ),
            ),
            (
                Role.REVIEWER,
                RoleScript(
                    "garden",
                    (
                        Rule(WriteMemory("garden note reviewed")),
                        Rule(Delegate(Role.RESEARCHER, "review complete")),
                    ),
                ),
            ),
        ),
    )
