from unittest.mock import AsyncMock, MagicMock, patch

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, Message

from src.apps.antifraud.controllers.telegram.handlers import (
    callback_block_user,
    callback_noop,
    cmd_antifraud_check,
)
from src.infrastructure.zevsgate.client import BlockResult

# dishka's @inject strips FromDishka-annotated params from the wrapped
# signature and resolves them from a container instead — for a unit test we
# bypass DI entirely and call the original undecorated function directly.
_cmd_antifraud_check = cmd_antifraud_check.__dishka_orig_func__  # type: ignore[attr-defined]
_callback_block_user = callback_block_user.__dishka_orig_func__  # type: ignore[attr-defined]


def _make_callback(data: str) -> MagicMock:
    callback = MagicMock()
    callback.data = data
    callback.answer = AsyncMock()
    return callback


def _make_message() -> MagicMock:
    message = MagicMock()
    status = MagicMock()
    status.edit_text = AsyncMock()
    message.answer = AsyncMock(return_value=status)
    return message


async def test_cmd_antifraud_check_reports_no_violations() -> None:
    message = _make_message()
    with patch(
        "src.apps.antifraud.controllers.telegram.handlers._run_antifraud_scan",
        AsyncMock(return_value=0),
    ) as scan:
        await _cmd_antifraud_check(message, *[MagicMock() for _ in range(8)])

    message.answer.assert_awaited_once()
    status = message.answer.return_value
    status.edit_text.assert_awaited_once()
    assert "не найдено" in status.edit_text.await_args.args[0]
    scan.assert_awaited_once()


async def test_cmd_antifraud_check_reports_notified_count() -> None:
    message = _make_message()
    with patch(
        "src.apps.antifraud.controllers.telegram.handlers._run_antifraud_scan",
        AsyncMock(return_value=2),
    ):
        await _cmd_antifraud_check(message, *[MagicMock() for _ in range(8)])

    status = message.answer.return_value
    assert "2" in status.edit_text.await_args.args[0]


async def test_cmd_antifraud_check_reports_error() -> None:
    message = _make_message()
    with patch(
        "src.apps.antifraud.controllers.telegram.handlers._run_antifraud_scan",
        AsyncMock(side_effect=RuntimeError("boom")),
    ):
        await _cmd_antifraud_check(message, *[MagicMock() for _ in range(8)])

    status = message.answer.return_value
    assert "ошибк" in status.edit_text.await_args.args[0].lower()


async def test_callback_block_user_success() -> None:
    callback = _make_callback("antifraud_block:42")
    raw_client = MagicMock()
    drop_response = MagicMock()
    drop_response.raise_for_status = MagicMock()
    raw_client.post = AsyncMock(return_value=drop_response)
    zevsgate_client = MagicMock()

    with patch(
        "src.apps.antifraud.controllers.telegram.handlers.block_user",
        AsyncMock(return_value=BlockResult(applied_in_panel=True)),
    ) as block_mock:
        await _callback_block_user(callback, raw_client, zevsgate_client)

    block_mock.assert_awaited_once_with(
        zevsgate_client, 42, "antifraud: manual block (remnawave_id=42)"
    )
    raw_client.post.assert_awaited_once()  # _drop_connections был вызван
    callback.answer.assert_awaited_once()
    assert "заблокирован" in callback.answer.await_args.args[0]


async def test_callback_block_user_failure_does_not_drop_connections() -> None:
    callback = _make_callback("antifraud_block:42")
    raw_client = MagicMock()
    raw_client.post = AsyncMock()
    zevsgate_client = MagicMock()

    with patch(
        "src.apps.antifraud.controllers.telegram.handlers.block_user",
        AsyncMock(return_value=None),
    ):
        await _callback_block_user(callback, raw_client, zevsgate_client)

    raw_client.post.assert_not_awaited()
    callback.answer.assert_awaited_once()
    assert callback.answer.await_args.kwargs.get("show_alert") is True
    assert "не удалось" in callback.answer.await_args.args[0].lower()


async def test_callback_block_user_parses_remnawave_id() -> None:
    callback = _make_callback("antifraud_block:42")
    raw_client = MagicMock()
    raw_client.post = AsyncMock(return_value=MagicMock(raise_for_status=MagicMock()))
    zevsgate_client = MagicMock()

    with patch(
        "src.apps.antifraud.controllers.telegram.handlers.block_user",
        AsyncMock(return_value=BlockResult(applied_in_panel=True)),
    ) as block_mock:
        await _callback_block_user(callback, raw_client, zevsgate_client)

    # и блокировка в ZEVSgate, и разрыв сессий — по числовому id панели (42)
    assert block_mock.await_args.args[1] == 42
    # _drop_connections (через raw_client.post) использует remnawave_id (42)
    raw_client.post.assert_awaited_once_with(
        "/connections/drop",
        json={"dropBy": {"by": "userIds", "userIds": [42]}, "targetNodes": {"target": "allNodes"}},
    )


async def test_callback_block_user_updates_keyboard_on_success() -> None:
    callback = _make_callback("antifraud_block:42")
    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🚫 Заблокировать",
                    callback_data="antifraud_block:42",
                )
            ]
        ]
    )
    message = MagicMock(spec=Message)
    message.reply_markup = keyboard
    message.edit_reply_markup = AsyncMock()
    callback.message = message
    raw_client = MagicMock()
    raw_client.post = AsyncMock(return_value=MagicMock(raise_for_status=MagicMock()))
    zevsgate_client = MagicMock()

    with patch(
        "src.apps.antifraud.controllers.telegram.handlers.block_user",
        AsyncMock(return_value=BlockResult(applied_in_panel=True)),
    ):
        await _callback_block_user(callback, raw_client, zevsgate_client)

    message.edit_reply_markup.assert_awaited_once()
    new_keyboard = message.edit_reply_markup.await_args.kwargs["reply_markup"]
    button = new_keyboard.inline_keyboard[0][0]
    assert button.callback_data == "antifraud_noop"
    assert button.text == "✅ Заблокирован"


async def test_callback_block_user_keyboard_update_failure_still_confirms() -> None:
    callback = _make_callback("antifraud_block:42")
    message = MagicMock(spec=Message)
    message.reply_markup = InlineKeyboardMarkup(inline_keyboard=[[]])
    message.edit_reply_markup = AsyncMock(side_effect=RuntimeError("message too old"))
    callback.message = message
    raw_client = MagicMock()
    raw_client.post = AsyncMock(return_value=MagicMock(raise_for_status=MagicMock()))
    zevsgate_client = MagicMock()

    with patch(
        "src.apps.antifraud.controllers.telegram.handlers.block_user",
        AsyncMock(return_value=BlockResult(applied_in_panel=True)),
    ):
        await _callback_block_user(callback, raw_client, zevsgate_client)

    callback.answer.assert_awaited_once()
    assert "заблокирован" in callback.answer.await_args.args[0]


async def test_callback_block_user_accepts_legacy_callback_with_uuid() -> None:
    """Кнопки в дайджестах, отправленных до перехода на Remnawave 3.x, содержат
    ещё и uuid: antifraud_block:{id}:{uuid}. Они должны продолжать работать."""
    legacy = "antifraud_block:42:11111111-2222-3333-4444-555555555555"
    callback = _make_callback(legacy)
    message = MagicMock(spec=Message)
    message.reply_markup = InlineKeyboardMarkup(
        inline_keyboard=[[InlineKeyboardButton(text="🚫 Заблокировать", callback_data=legacy)]]
    )
    message.edit_reply_markup = AsyncMock()
    callback.message = message
    raw_client = MagicMock()
    raw_client.post = AsyncMock(return_value=MagicMock(raise_for_status=MagicMock()))
    zevsgate_client = MagicMock()

    with patch(
        "src.apps.antifraud.controllers.telegram.handlers.block_user",
        AsyncMock(return_value=BlockResult(applied_in_panel=True)),
    ) as block_mock:
        await _callback_block_user(callback, raw_client, zevsgate_client)

    assert block_mock.await_args.args[1] == 42
    new_keyboard = message.edit_reply_markup.await_args.kwargs["reply_markup"]
    assert new_keyboard.inline_keyboard[0][0].callback_data == "antifraud_noop"


async def test_callback_noop_answers_toast() -> None:
    callback = _make_callback("antifraud_noop")

    await callback_noop(callback)

    callback.answer.assert_awaited_once()
    assert "заблокирован" in callback.answer.await_args.args[0].lower()


async def test_callback_block_user_defers_drop_until_panel_applies() -> None:
    """Бэкенд заблокировал, но панель ещё не применила — рвать соединения сейчас
    бесполезно: пользователь тут же переподключится."""
    callback = _make_callback("antifraud_block:42")
    raw_client = MagicMock()
    raw_client.post = AsyncMock()
    zevsgate_client = MagicMock()

    with (
        patch(
            "src.apps.antifraud.controllers.telegram.handlers.block_user",
            AsyncMock(return_value=BlockResult(applied_in_panel=False)),
        ),
        patch(
            "src.apps.antifraud.controllers.telegram.handlers.schedule_drop_when_disabled"
        ) as schedule,
    ):
        await _callback_block_user(callback, raw_client, zevsgate_client)

    raw_client.post.assert_not_awaited()
    schedule.assert_called_once_with(raw_client, 42)
    assert (
        callback.answer.await_args.args[0]
        == "🚫 Заблокирован в боте, в панели применится в течение минуты"
    )
