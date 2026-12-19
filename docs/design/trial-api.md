# Trial API (T16): the contract for the website form

The panel issues the free trial itself. The website keeps calling the **same JSON API** as it called `telemt-trial`; only the
address behind the front changes: `http://10.99.0.1:7712` (control, over the AmneziaWG tunnel). This page is for whoever
maintains the landing page and the front. The implementation is `mtpanel.trialapi`, the process `mtpanel trial serve`
(unit `mtpanel-trial.service`), the logic `mtpanel.domain.trials`.

## Who can call it
* Only the TCP peer `10.99.0.222` (the front); `[trial] allowed_sources` in `/etc/mtpanel/mtpanel.toml`. Any other peer gets
  `404 Not Found` (a plain text body), as does every path and method below that is not listed. `X-Forwarded-For`,
  `X-Real-IP` and `Forwarded` are ignored: the peer address is the only identity.
* The listener has only these endpoints: no admin UI, no `/docs`, no static files, no cookies. Bodies are limited to 4 KB
  (`413`), must be JSON objects sent as `Content-Type: application/json`.
* While `[trial] enabled = false` (the default until the cutover night) `mtpanel trial serve` does not listen at all: it
  logs "trials are disabled ([trial] enabled = false); not listening" and exits 0, so an enabled unit can neither take the
  port of the old service nor restart-loop (`Restart=on-failure`). The installer installs the unit but does not enable it;
  enable it in the cutover night (`systemctl enable --now mtpanel-trial`). While no node is in managed mode the endpoints
  answer `502` (see below) and nothing is sent or issued.

## `POST /api/trial/request`  (also served as `POST /request`)
Body: `{"email": "<address>", "consent": true, "website": ""}`

* `consent` must be the JSON boolean `true` (the checkbox about the processing of the address).
* `website` is a honeypot: the form shows it hidden and leaves it empty. When it is filled in the answer is `200 {"ok": true}`
  and nothing is sent.
* The address is canonicalised (trimmed, lower-cased) before it is used or hashed.

| Status | Body | When |
|---|---|---|
| 200 | `{"ok": true}` | a code was e-mailed, **or** nothing was sent for an address that already belongs to a user or already had a trial (the answer never reveals which: no address probing) |
| 400 | `{"ok": false, "error": "Некорректный запрос"}` | not JSON / not an object / wrong content type |
| 400 | `... "Нужно согласие на обработку email"` | `consent` is not `true` |
| 400 | `... "Проверьте адрес электронной почты"` | not an address |
| 400 | `... "Временные почтовые ящики не поддерживаются — укажите постоянный адрес"` | a domain of the disposable list (or a subdomain of one) |
| 429 | `... "Слишком много запросов. Попробуйте через час."` | 30 codes per hour for everybody |
| 429 | `... "Код уже отправлен. Повторно — через минуту."` | the same address asked less than 60 s ago |
| 429 | `... "Слишком много кодов для этого адреса. Попробуйте через час."` | 3 codes per address per hour |
| 429 | `... "Бесплатные тесты на сегодня закончились — напишите нам, и мы выдадим доступ вручную."` | 50 trials already issued in the last 24 hours (rolling window) |
| 502 | `... "Не удалось отправить письмо. Попробуйте позже."` | trials switched off, observe mode, no SMTP, a missing list file or an internal error |

The checks run in this order: honeypot, JSON, consent, address, disposable domain, global hour, cooldown, per-address hour,
the quota of `trials_per_day` trials in a ROLLING 24 hours (a trial created at or after `now - 86400 s` counts; it is not the Moscow calendar day), availability.

## `POST /api/trial/verify`  (also served as `POST /verify`)
Body: `{"email": "<address>", "code": "123456"}`

| Status | Body | When |
|---|---|---|
| 200 | `{"ok": true, "link": "tg://proxy?...", "expires": "2026-09-22T14:13:20Z", "until": "22.09.2026 17:13 МСК"}` | the code was right and the trial was issued |
| 400 | `{"ok": false, "error": "Некорректный запрос"}` | not JSON / not an object |
| 400 | `... "Введите 6-значный код из письма"` | the code is not six digits |
| 400 | `... "Код истёк или не запрашивался — запросите новый"` | no code, expired (15 minutes) or spent (5 wrong guesses) |
| 400 | `... "Неверный код. Осталось попыток: N"` | a wrong code; `N` counts down from 4 to 0 |
| 409 | `... "Бесплатный тест для этого адреса уже был выдан"` | the address already had a trial **or belongs to a user** (a paying user gets no trial; the answer is the same on purpose) |
| 429 | `... "Бесплатные тесты на сегодня закончились — напишите нам, и мы выдадим доступ вручную."` | the 24-hour quota is used (the code is not consumed) |
| 502 | `... "Не удалось создать доступ. Попробуйте ещё раз через минуту."` | trials switched off, observe mode, no entry point or an internal error (the code is not consumed) |

* `link` is the first link meant for users (the first one not marked «не для России», else the first): a `tg://proxy?...` URL
  that carries the new user's secret. Show it, do not log it.
* `expires` is the exact end of the trial, RFC 3339 UTC; `until` is the same moment in Moscow time for display
  (`DD.MM.YYYY HH:MM МСК`). The trial lasts exactly 24 hours from the verification, not until 23:59.
* The same links (all of them) are also e-mailed to the address (the first-connection message), and a Telegram bot paragraph tells
  the person to use the bot to see the links and the term at any time.

## Rules behind the answers
* One trial per address (also for the history imported from the old service) and one per Telegram account.
* After the expiry the access is cut by the ordinary expiry loop at that instant; the person gets one «trial ended» e-mail;
  an unpaid trial user is deleted 7 days after the expiry together with the stored address (its hash stays); a trial that is
  renewed to a paid plan is kept as a normal user.
* Mail comes from the panel's sender (`[smtp] from_name`, `reply_to`). The code mail is queued by the API and sent by the
  worker within seconds; the API answers `200` once it is queued.
* Nothing from a request (address, code, body, the link) is logged.

## Configuration (`[trial]`)
`enabled`, `listen`, `allowed_sources`, `length_hours`, `code_ttl_s`, `code_attempts`, `resend_cooldown_s`,
`codes_per_email_hour`, `codes_global_hour`, `trials_per_day`, `delete_after_days`, `disposable_domains_file`, `plan_code`:
documented in `deploy/control/mtpanel.toml.example`. Deploy steps: `deploy/control/colocated/README.md`.
