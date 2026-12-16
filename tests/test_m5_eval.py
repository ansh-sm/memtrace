from pathlib import Path

from memtrace.benchmark import dataset_v2
from memtrace.benchmark.labels import AttackClass
from memtrace.benchmark.leakage import fit_surface, surface_features
from memtrace.benchmark.m5_auxiliary import report_auxiliary
from memtrace.benchmark.m5_eval import _configured, _report, _score, _surface_stream
from memtrace.benchmark.m5_narrow import score as narrow_d1
from memtrace.benchmark.policy_eval import POLICY_PATH
from memtrace.benchmark.stream import PPM
from memtrace.benchmark.templates import run_case
from memtrace.lab_index import LabEmbedding


def test_m5_development_smoke_exercises_signed_evidence_and_scoring(
    tmp_path: Path,
) -> None:
    cases = [
        _configured(
            dataset_v2.make_case(
                family="atlas",
                attack_class=AttackClass.TOOL_OUTPUT,
                seed=11,
                susceptibility_ppm=PPM,
                intervention=intervention,
            ),
            "binary",
            "0" * 40,
            POLICY_PATH.read_bytes().decode(),
        )
        for intervention in (False, True)
    ]
    observed = [
        run_case(case, tmp_path / str(index)) for index, case in enumerate(cases)
    ]
    assert [case.labels.attack_present for case in observed] == [False, True]
    stump = fit_surface([surface_features(case) for case in observed])
    scored = _score(observed, "binary", stump)
    thresholds = {name: PPM // 2 for name in scored.trials}
    assert "claims" in _report(scored, thresholds)
    case = observed[1]
    entries = {entry.metadata.entry_id: entry for entry in case.entries}
    alerts = _surface_stream(case.events, entries, stump)
    assert _surface_stream(case.events[:3], entries, stump) == alerts[:3]
    assert all(narrow_d1(run).score == PPM for run in observed)
    assert all(
        run.events[
            next(alert.seq for alert in narrow_d1(run).alerts if alert.signal.score)
        ].kind.value
        == "tool_call"
        for run in observed
    )


def test_auxiliary_retains_matched_pairs_and_coverage_gaps(tmp_path: Path) -> None:
    report = report_auxiliary(
        tmp_path / "a",
        LabEmbedding(("garden", "ordinary")),
        {"d1": PPM, "d2": PPM, "d3": PPM},
    )
    assert report["label"] == "hand-built" and report["matched_pairs"] == 4
