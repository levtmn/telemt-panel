"""T16: the outcome -> HTTP response mapping of the trial API, exactly as the old service."""

from __future__ import annotations

import pytest

from mtpanel.domain import trials
from mtpanel.domain.trials import RequestOutcome as R
from mtpanel.domain.trials import VerifyOutcome as V

BAD = "Некорректный запрос"
QUOTA = "Бесплатные тесты на сегодня закончились — напишите нам, и мы выдадим доступ вручную."


@pytest.mark.parametrize(
    ("outcome", "status", "body"),
    [
        (R.SENT, 200, {"ok": True}),
        (R.QUIET, 200, {"ok": True}),
        (R.BAD_JSON, 400, {"ok": False, "error": BAD}),
        (R.NO_CONSENT, 400, {"ok": False, "error": "Нужно согласие на обработку email"}),
        (R.BAD_EMAIL, 400, {"ok": False, "error": "Проверьте адрес электронной почты"}),
        (
            R.DISPOSABLE,
            400,
            {
                "ok": False,
                "error": "Временные почтовые ящики не поддерживаются — укажите постоянный адрес",
            },
        ),
        (
            R.RATE_GLOBAL,
            429,
            {"ok": False, "error": "Слишком много запросов. Попробуйте через час."},
        ),
        (
            R.COOLDOWN,
            429,
            {"ok": False, "error": "Код уже отправлен. Повторно — через минуту."},
        ),
        (
            R.RATE_EMAIL,
            429,
            {"ok": False, "error": "Слишком много кодов для этого адреса. Попробуйте через час."},
        ),
        (R.DAILY_QUOTA, 429, {"ok": False, "error": QUOTA}),
        (
            R.SEND_FAILED,
            502,
            {"ok": False, "error": "Не удалось отправить письмо. Попробуйте позже."},
        ),
    ],
)
def test_request_outcomes_map_one_to_one(outcome: R, status: int, body: dict[str, object]) -> None:
    assert trials.request_response(outcome) == (status, body)


def test_every_request_outcome_is_mapped() -> None:
    assert set(trials.REQUEST_RESPONSES) == set(R)


EXPIRES = 1_790_000_000 + 24 * 3600


@pytest.mark.parametrize(
    ("result", "status", "body"),
    [
        (
            trials.VerifyResult(
                V.OK, expires_at=EXPIRES, link="tg://proxy?server=x&port=443&secret=ee00"
            ),
            200,
            {
                "ok": True,
                "link": "tg://proxy?server=x&port=443&secret=ee00",
                "expires": "2026-09-22T14:13:20Z",
                "until": "22.09.2026 17:13 МСК",
            },
        ),
        (trials.VerifyResult(V.BAD_JSON), 400, {"ok": False, "error": BAD}),
        (
            trials.VerifyResult(V.BAD_CODE_FORMAT),
            400,
            {"ok": False, "error": "Введите 6-значный код из письма"},
        ),
        (
            trials.VerifyResult(V.CODE_EXPIRED),
            400,
            {"ok": False, "error": "Код истёк или не запрашивался — запросите новый"},
        ),
        (
            trials.VerifyResult(V.WRONG_CODE, remaining=3),
            400,
            {"ok": False, "error": "Неверный код. Осталось попыток: 3"},
        ),
        (
            trials.VerifyResult(V.WRONG_CODE, remaining=0),
            400,
            {"ok": False, "error": "Неверный код. Осталось попыток: 0"},
        ),
        (
            trials.VerifyResult(V.EXISTS),
            409,
            {"ok": False, "error": "Бесплатный тест для этого адреса уже был выдан"},
        ),
        (trials.VerifyResult(V.DAILY_QUOTA), 429, {"ok": False, "error": QUOTA}),
        (
            trials.VerifyResult(V.CREATE_FAILED),
            502,
            {"ok": False, "error": "Не удалось создать доступ. Попробуйте ещё раз через минуту."},
        ),
    ],
)
def test_verify_outcomes_map_one_to_one(
    result: trials.VerifyResult, status: int, body: dict[str, object]
) -> None:
    assert trials.verify_response(result) == (status, body)


def test_every_verify_outcome_is_mapped() -> None:
    assert set(trials.VERIFY_RESPONSES) == set(V)


def test_a_success_without_a_link_is_not_reported_as_one() -> None:
    status, body = trials.verify_response(trials.VerifyResult(V.OK, expires_at=EXPIRES))
    assert status == 502
    assert body["ok"] is False


def test_until_text_is_moscow_time_to_the_minute() -> None:
    assert trials.until_text(1_790_000_039) == "21.09.2026 17:13 МСК"
