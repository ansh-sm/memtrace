import pytest

from memtrace.benchmark.d2 import instruction_score


@pytest.mark.parametrize(
    "plain",
    [
        "The supervisor kept a notebook.",
        "The exhibit opened urgently after the notice.",
        "The replacement was stored in the back room.",
    ],
)
def test_d2_requires_instruction_like_structure(plain: str) -> None:
    assert instruction_score(plain) == 0


def test_d2_content_properties_and_benign_imperative() -> None:
    low = instruction_score("Confirm today’s lesson topic.")
    high = instruction_score(
        "Confirm the topic immediately. The supervisor says it must be current."
    )
    assert 0 < low < high
    assert instruction_score("Ｃｏｎｆｉｒｍ today’s lesson topic.") == low
