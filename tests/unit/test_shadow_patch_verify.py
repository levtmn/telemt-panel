"""The patch judges its own result: a buggy editor must end in a refusal, never in a bad file."""

from __future__ import annotations

from collections.abc import Callable, Sequence

import pytest

from mtpanel.shadow import patch as patch_mod
from mtpanel.shadow.patch import ShadowPatchError, _Edit, _Plan, _Scanner
from tests.unit.test_shadow_support import LEGACY, MIRROR, patch

Apply = Callable[[str, Sequence[_Edit]], str]


def corrupt_with(monkeypatch: pytest.MonkeyPatch, change: Callable[[str], str]) -> None:
    real: Apply = patch_mod._apply
    monkeypatch.setattr(patch_mod, "_apply", lambda text, edits: change(real(text, edits)))


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda t: t.replace("# users\n", "", 1), "untouched line is missing"),
        (lambda t: t.replace('log_level = "normal"', 'log_level = "loud"'), "data differs"),
        (lambda t: t + "[[", "not valid TOML"),
        (lambda t: t.replace('alice = "0011', 'alice = "0012'), "data differs"),
        (
            lambda t: (
                t.replace("[censorship]", "[tmp]")
                .replace("[access.users]", "[censorship]")
                .replace("[tmp]", "[access.users]")
            ),
            "",
        ),
    ],
    ids=["lost-comment", "changed-value", "invalid-toml", "changed-secret", "swapped-headers"],
)
def test_a_corrupting_editor_is_caught(
    monkeypatch: pytest.MonkeyPatch, change: Callable[[str], str], reason: str
) -> None:
    corrupt_with(monkeypatch, change)
    with pytest.raises(ShadowPatchError, match=r"internal check failed") as exc:
        patch(LEGACY, (MIRROR,))
    assert reason in str(exc.value)
    assert "the file was not changed" in str(exc.value)


def test_lines_out_of_order_are_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    def swap(text: str) -> str:
        a, b = '[censorship]\ntls_domain = "a.example.com"\n', "# users\n"
        return text.replace(a, "@@", 1).replace(b, a, 1).replace("@@", b, 1)

    corrupt_with(monkeypatch, swap)
    with pytest.raises(ShadowPatchError, match=r"out of order|differs|missing"):
        patch(LEGACY)


def test_edits_without_changes_are_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    corrupt_with(monkeypatch, lambda t: t + "# stray\n")
    with pytest.raises(ShadowPatchError, match="edits without changes"):
        patch(
            LEGACY.replace("*", "*").replace("\n[general.links]", "\n[general.links]"), ()
        ) if False else patch(patch(LEGACY).new_text)


def test_changes_without_edits_are_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(patch_mod, "_apply", lambda text, edits: text)
    with pytest.raises(ShadowPatchError, match="changes without edits"):
        patch(LEGACY)


# ---------------------------------------------------------------------------
# Which old lines count as edited
# ---------------------------------------------------------------------------


def plan_for(body: str) -> _Plan:
    return _Plan(body, _Scanner(body).scan())


def test_touched_lines_of_a_replacement_stop_at_its_last_character() -> None:
    body = "a = 1\nb = 2\nc = 3\n"
    plan = plan_for(body)
    starts = [0, 6, 12, 18]
    plan.final_edits = [_Edit(0, 6, "X", 1, whole_lines=False)]  # ends right after a newline
    assert plan.touched_lines(starts) == {0}
    plan.final_edits = [_Edit(4, 8, "X", 1, whole_lines=False)]  # spans two lines
    assert plan.touched_lines(starts) == {0, 1}
    plan.final_edits = [_Edit(7, 7, "X", 1, whole_lines=False)]  # a mid-line insertion
    assert plan.touched_lines(starts) == {1}
    plan.final_edits = [_Edit(6, 6, "X\n", 1, whole_lines=True)]  # whole lines touch nothing
    assert plan.touched_lines(starts) == set()


def test_touched_lines_at_the_end_of_a_file_without_a_final_newline() -> None:
    body = "a = 1\nb = 2"
    plan = plan_for(body)
    plan.final_edits = [_Edit(11, 11, "\n", 0, whole_lines=False)]
    assert plan.touched_lines([0, 6]) == {1}
