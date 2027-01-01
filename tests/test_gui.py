"""Smoke tests for the windows and unlock flow. Dialog results are stubbed, so nothing waits for input."""
import time
import tkinter as tk
import pytest
from core import app_lock, secure_storage as ss
from tests.test_app_lock import write_legacy_pin
from tests.test_secure_storage import write_legacy_token

try:
    tk.Tk().destroy()
except tk.TclError:
    pytest.skip("No display available for GUI tests", allow_module_level=True)

import main
from ui.add_token_dialog import AddTokenDialog
from ui.passcode_dialog import UnlockDialog, SetPasscodeDialog
from ui.recovery_codes_dialog import RecoveryCodesDialog

SECRET = "JBSWY3DPEHPK3PXP"

def stub_dialog(monkeypatch, dialog_class, result):
    """Makes dialog_class.get_result() close the dialog and return result (or call result(dialog))."""
    def get_result(self):
        value = result(self) if callable(result) else result
        self.destroy()
        return value
    monkeypatch.setattr(dialog_class, "get_result", get_result)

def stub_unlock_with(passcode):
    """Unlock dialog stub that checks the passcode with the dialog's real verify function."""
    return lambda dialog: dialog._verify(passcode)

@pytest.fixture
def no_message_boxes(monkeypatch):
    shown = []
    for name in ("showinfo", "showerror"):
        monkeypatch.setattr(main.messagebox, name, lambda title, message, **kwargs: shown.append((title, message)))
    return shown

@pytest.fixture
def app(monkeypatch, no_message_boxes):
    """An unlocked app (password 'correct horse') with two tokens."""
    stub_dialog(monkeypatch, SetPasscodeDialog, ("password", "correct horse"))
    application = main.TwoFactorApp()
    ss.save_token_secret("alice@example.com", "GitHub", SECRET, recovery_codes="code-1")
    ss.save_token_secret("bob@example.com", "Google", "GEZDGNBVGY3TQOJQGEZDGNBVGY", digits=8, period=60, algorithm="SHA256")
    application.load_and_display_tokens()
    yield application
    try:
        application._on_closing()
    except tk.TclError:
        pass # The test already closed the app

def search(application, text):
    application.search_entry.delete(0, "end")
    if text:
        application.search_entry.insert(0, text)
    application._filter_tokens_by_search()

def visible_issuers(application):
    return [card.issuer_name for card in application.token_cards.values() if card.winfo_manager() == "pack"]

def test_first_launch_creates_encrypted_vault(app):
    assert app.app_unlocked
    assert app_lock.passcode_kind() == "password"
    assert app_lock.unlock("correct horse") is not None

def test_cards_use_code_settings(app):
    google = next(card for card in app.token_cards.values() if card.issuer_name == "Google")
    assert google.totp.digits == 8 and google.totp.interval == 60
    assert len(google.token_label.cget("text").replace(" ", "")) == 8

def test_search_filters_loaded_cards(app):
    search(app, "goog")
    assert visible_issuers(app) == ["Google"]
    search(app, "nomatch")
    assert not app.token_scrollable_frame._parent_frame.winfo_manager()
    assert "nomatch" in app.no_tokens_label.cget("text")
    search(app, "")
    assert visible_issuers(app) == ["GitHub", "Google"]

def test_lock_closes_dialogs_and_drops_secrets(app, monkeypatch):
    edit_dialog = AddTokenDialog(master=app, existing_data=ss.get_all_token_data()[0])
    card = next(iter(app.token_cards.values()))
    codes_dialog = RecoveryCodesDialog(card.master, title="Codes", recovery_codes="code-1")
    seen_while_locked = {}
    def unlock_while_checking_state(dialog):
        seen_while_locked.update(dialogs_open=edit_dialog.winfo_exists() or codes_dialog.winfo_exists(),
                                 cards=len(app.token_cards), data_keys=ss._data_keys)
        return dialog._verify("correct horse")
    stub_dialog(monkeypatch, UnlockDialog, unlock_while_checking_state)

    app.lock_application()

    assert seen_while_locked == {"dialogs_open": False, "cards": 0, "data_keys": None}
    assert app.app_unlocked and len(app.token_cards) == 2

def test_reload_cancels_card_timers(app):
    old_cards = list(app.token_cards.values())
    jobs = [card._update_job for card in old_cards]
    app.load_and_display_tokens()
    pending = app.tk.call("after", "info")
    assert all(not card.winfo_exists() for card in old_cards)
    assert not any(job in pending for job in jobs)

def test_empty_state(app):
    for identifier in list(app.token_cards):
        ss.delete_token_secret(identifier)
    app.load_and_display_tokens()
    assert app.no_tokens_label.cget("text") == main.NO_TOKENS_TEXT
    assert not app.search_entry.winfo_manager()

def test_unlock_dialog_counts_attempts_and_locks_out(no_message_boxes):
    app_lock.create_vault("pin", "123456")
    root = tk.Tk()
    root.withdraw()
    try:
        dialog = UnlockDialog(root, verify=app_lock.unlock, kind="pin")
        dialog.passcode_entry.insert(0, "000000")
        dialog._ok_event()
        assert "2 more attempt(s)" in dialog.error_label_text.get()
        for _ in range(2):
            dialog.passcode_entry.insert(0, "000000")
            dialog._ok_event()
        assert "Try again in 30 seconds" in dialog.error_label_text.get()
        assert dialog.ok_button.cget("state") == "disabled"
        dialog.passcode_entry.insert(0, "123456")
        dialog._ok_event() # Enter during a lockout is ignored too
        assert dialog.winfo_exists() and dialog._result is None
        dialog.destroy()

        # A new window (as after restarting the app) is still locked out
        dialog = UnlockDialog(root, verify=app_lock.unlock, kind="pin")
        assert "Try again in" in dialog.error_label_text.get()
        assert dialog.ok_button.cget("state") == "disabled"
        dialog.destroy()
    finally:
        root.destroy()

def test_unlock_dialog_survives_verify_errors(no_message_boxes):
    root = tk.Tk()
    root.withdraw()
    try:
        def failing_verify(passcode):
            raise RuntimeError("keyring unavailable")
        dialog = UnlockDialog(root, verify=failing_verify, kind="pin")
        dialog.passcode_entry.insert(0, "123456")
        dialog._ok_event()
        assert "keyring unavailable" in dialog.error_label_text.get()
        assert dialog.ok_button.cget("state") == "normal" and dialog.winfo_exists()
        dialog.destroy()
    finally:
        root.destroy()

def test_entries_stay_masked_after_switching_and_mismatch(no_message_boxes):
    """CTkEntry drops its masking if an entry already showing its placeholder is cleared again.
    Focus changes are simulated so this doesn't depend on window focus."""
    root = tk.Tk()
    root.withdraw()
    try:
        dialog = SetPasscodeDialog(root)
        entries = (dialog.passcode_entry, dialog.confirm_entry)
        for entry in entries:
            entry._entry_focus_out() # e.g. the user switched to another window; placeholder shows
        dialog.kind_selector.set("PIN")
        dialog._on_kind_change("PIN")
        dialog.passcode_entry._entry_focus_in()
        dialog.passcode_entry.insert(0, "123456")
        dialog._ok_event() # Confirm left empty: a mismatch, which clears the confirm entry
        for entry in entries:
            entry._entry_focus_in()
            assert entry._entry.cget("show") == "*"
        assert dialog.passcode_entry.get() == "123456"
        dialog.destroy()
    finally:
        root.destroy()

def test_set_passcode_dialog_validation(no_message_boxes):
    root = tk.Tk()
    root.withdraw()
    try:
        dialog = SetPasscodeDialog(root)
        dialog.kind_selector.set("PIN")
        dialog._on_kind_change("PIN")
        dialog.passcode_entry.insert(0, "1234")
        dialog.confirm_entry.insert(0, "1234")
        dialog._ok_event()
        assert "at least 6 digits" in dialog.error_label_text.get()
        dialog.passcode_entry.delete(0, "end")
        dialog.passcode_entry.insert(0, "123456")
        dialog.confirm_entry.delete(0, "end")
        dialog.confirm_entry.insert(0, "123456")
        dialog._ok_event()
        assert dialog._result == ("pin", "123456")
    finally:
        root.destroy()

def test_add_dialog_fills_from_otpauth_link(app):
    dialog = AddTokenDialog(master=app)
    dialog.secret_entry.insert(0, "otpauth://totp/GitHub:carol?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA512&issuer=GitHub")
    dialog._check_for_otpauth_link()
    assert (dialog.issuer_entry.get(), dialog.account_entry.get(), dialog.secret_entry.get()) == ("GitHub", "carol", SECRET)
    assert dialog._get_code_options() == (8, 60, "SHA512")
    dialog._ok_event()
    assert dialog._user_input["algorithm"] == "SHA512" and not dialog.winfo_exists()

@pytest.mark.parametrize("legacy_pin, expected_kind", [("123456", "pin"), ("1234", "password")])
def test_legacy_pin_upgrade(fake_keyring, monkeypatch, no_message_boxes, legacy_pin, expected_kind):
    write_legacy_pin(fake_keyring, legacy_pin)
    write_legacy_token(fake_keyring, "legacy_token")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = '["legacy_token"]'
    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with(legacy_pin))
    # Only shown when the old PIN is too short to keep
    stub_dialog(monkeypatch, SetPasscodeDialog, ("password", "a stronger password"))

    application = main.TwoFactorApp()
    try:
        assert application.app_unlocked
        assert not app_lock.has_legacy_pin()
        assert app_lock.passcode_kind() == expected_kind
        assert app_lock.unlock(legacy_pin if expected_kind == "pin" else "a stronger password") is not None
        [token] = ss.get_all_token_data()
        assert token["account_name"] == "legacy@example.com"
        assert "legacy_token" not in fake_keyring.entries(ss.SERVICE_NAME)
        assert no_message_boxes[-1][0] == "Tokens Encrypted"
    finally:
        application._on_closing()

def test_startup_unlock_with_existing_vault(fake_keyring, monkeypatch, no_message_boxes):
    data_keys = app_lock.create_vault("pin", "246810")
    ss.set_data_keys(data_keys)
    ss.save_token_secret("alice", "GitHub", SECRET)
    ss.clear_data_keys()
    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with("246810"))

    application = main.TwoFactorApp()
    try:
        assert application.app_unlocked and ss._data_keys == data_keys
    finally:
        application._on_closing()

def test_lock_screen_error_exits_instead_of_hiding_forever(app, monkeypatch):
    def broken_kind():
        raise RuntimeError("keyring unavailable")
    monkeypatch.setattr(app_lock, "passcode_kind", broken_kind)
    with pytest.raises(SystemExit):
        app.lock_application()

def test_migration_error_does_not_block_unlock(app, monkeypatch):
    def broken_migration():
        raise RuntimeError("simulated migration failure")
    monkeypatch.setattr(ss, "reencrypt_outdated_tokens", broken_migration)
    app_lock.change_passcode(ss._data_keys, "pin", "135790")
    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with("135790"))
    app.lock_application()
    assert app.app_unlocked and len(app.token_cards) == 2

def test_auto_lock_save_error_is_shown_and_dropdown_resets(app, monkeypatch):
    from ui import settings_frame as settings_mod
    shown = []
    monkeypatch.setattr(settings_mod.messagebox, "showerror",
                        lambda title, message, **kwargs: shown.append((title, message)))
    monkeypatch.setattr(settings_mod.messagebox, "showinfo",
                        lambda title, message, **kwargs: shown.append((title, message)))
    monkeypatch.setattr(settings_mod, "save_auto_lock_setting",
                        lambda timeout: (_ for _ in ()).throw(OSError("simulated save failure")))
    app._show_frame_callback("Settings")
    settings = app.frames[settings_mod.SettingsFrame]
    settings.auto_lock_dropdown.set("1 Minute")
    settings._on_auto_lock_change("1 Minute")
    assert shown and shown[0][0] == "Auto-Lock Error"
    assert "simulated save failure" in shown[0][1]
    assert settings.auto_lock_dropdown.get() == "5 Minutes"
    assert not any(title == "Auto-Lock Updated" for title, _ in shown)

def test_password_dialog_enter_is_bound_once(no_message_boxes):
    """Enter is handled by the dialog's own binding; a second binding on the fields would submit twice."""
    from ui.password_dialog import PasswordDialog
    root = tk.Tk()
    root.withdraw()
    try:
        dialog = PasswordDialog(root)
        assert dialog.bind("<Return>")
        for entry in (dialog.password_entry, dialog.confirm_password_entry):
            assert not entry._entry.bind("<Return>")
        dialog.destroy()
    finally:
        root.destroy()

def test_dialogs_center_on_screen_when_main_window_is_hidden(no_message_boxes):
    """At startup and on the lock screen the main window is hidden, so dialogs center on the screen."""
    from ui.password_dialog import PasswordDialog
    root = tk.Tk()
    root.withdraw()
    try:
        for dialog in (SetPasscodeDialog(root), UnlockDialog(root, verify=lambda p: None),
                       PasswordDialog(root), RecoveryCodesDialog(root, title="Codes", recovery_codes="x")):
            dialog.update()
            dialog._center_window() # Raised AttributeError before the fix
            dialog.destroy()
    finally:
        root.destroy()

def test_switching_between_home_and_settings(app):
    from ui.settings_frame import SettingsFrame
    app._show_frame_callback("Settings")
    settings = app.frames[SettingsFrame]
    assert settings.winfo_manager() == "grid" and not app.home_frame_container.winfo_manager()
    app._show_frame_callback("Home")
    assert not settings.winfo_manager() and app.home_frame_container.winfo_manager() == "grid"
    assert len(app.token_cards) == 2

def test_unlocking_from_settings_hides_settings(app, monkeypatch):
    """After unlocking, the window isn't drawn yet; Settings must still be hidden behind Home."""
    from ui.settings_frame import SettingsFrame
    app._show_frame_callback("Settings")
    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with("correct horse"))
    app.lock_application()
    assert not app.frames[SettingsFrame].winfo_manager()
    assert app.home_frame_container.winfo_manager() == "grid"

def test_change_pin_from_settings_reloads_tokens(app, monkeypatch):
    from ui.settings_frame import SettingsFrame
    old_identifiers = set(app.token_cards)
    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with("correct horse"))
    stub_dialog(monkeypatch, SetPasscodeDialog, ("pin", "135790"))
    app._show_frame_callback("Settings")

    app.frames[SettingsFrame]._handle_change_pin()

    assert app_lock.passcode_kind() == "pin" and app_lock.unlock("135790")
    # Tokens moved to new identifiers, and the cards point at them
    assert set(app.token_cards) == {token["identifier"] for token in ss.get_all_token_data()}
    assert not set(app.token_cards) & old_identifiers
    assert len(app.token_cards) == 2

def test_cancelling_after_verify_still_reloads_moved_tokens(app, monkeypatch):
    """If an earlier PIN change was interrupted, verifying in Settings finishes moving tokens
    to new identifiers, so the cards must be rebuilt even if the new PIN is then cancelled."""
    from ui.settings_frame import SettingsFrame
    real_reencrypt = ss.reencrypt_outdated_tokens
    def crash():
        raise OSError("simulated crash while moving tokens")
    monkeypatch.setattr(ss, "reencrypt_outdated_tokens", crash)
    app_lock.change_passcode(ss._data_keys, "pin", "135790") # Interrupted: tokens not moved yet
    monkeypatch.setattr(ss, "reencrypt_outdated_tokens", real_reencrypt)
    app.load_and_display_tokens()

    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with("135790")) # Finishes the move
    stub_dialog(monkeypatch, SetPasscodeDialog, None) # User cancels the new PIN
    app._show_frame_callback("Settings")
    app.frames[SettingsFrame]._handle_change_pin()

    assert set(app.token_cards) == {token["identifier"] for token in ss.get_all_token_data()}

def test_recovery_codes_dialog_centers_over_the_app_window(no_message_boxes):
    """Its master is a frame inside the window, whose own coordinates are relative to its parent."""
    root = tk.Tk()
    root.geometry("800x600+300+200")
    frame = tk.Frame(root)
    frame.pack(padx=150, pady=150)
    tk.Label(frame, text="nested").pack()
    root.update()
    try:
        dialog = RecoveryCodesDialog(frame, title="Codes", recovery_codes="code-1")
        dialog.update()
        dialog._center_window()
        deadline = time.monotonic() + 5
        while dialog.winfo_height() < dialog.winfo_reqheight() and time.monotonic() < deadline:
            dialog.update() # Let it finish growing
        dialog.update()
        expected_x = root.winfo_rootx() + (root.winfo_width() - dialog.winfo_width()) // 2
        expected_y = root.winfo_rooty() + (root.winfo_height() - dialog.winfo_height()) // 2
        # Window managers add borders and title bars, so allow some slack
        assert abs(dialog.winfo_rootx() - expected_x) < 40
        assert abs(dialog.winfo_rooty() - expected_y) < 60
        dialog.destroy()
    finally:
        root.destroy()

def test_copy_uses_the_current_code_and_clipboard_clears(app, monkeypatch):
    from ui import token_card
    clipboard = {"text": ""}
    monkeypatch.setattr(token_card.pyperclip, "copy", lambda text: clipboard.update(text=text))
    monkeypatch.setattr(token_card.pyperclip, "paste", lambda: clipboard["text"])
    card = next(iter(app.token_cards.values()))
    monkeypatch.setattr(card.totp, "now", lambda: "654321") # A new period began since the last refresh

    card.copy_to_clipboard()
    assert clipboard["text"] == "654321"

    token_card.clear_copied_code()
    assert clipboard["text"] == ""

    # A code copied by another app isn't cleared
    card.copy_to_clipboard()
    clipboard["text"] = "something else"
    token_card.clear_copied_code()
    assert clipboard["text"] == "something else"

def test_activity_does_not_create_a_timer_per_event_and_inactivity_locks(app, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(main.time, "monotonic", lambda: now[0])
    app.auto_lock_after_seconds = 60
    app.reset_inactivity_timer()
    timer = app.inactivity_timer_id
    for _ in range(100):
        app.reset_inactivity_timer() # e.g. mouse movement
    assert app.inactivity_timer_id == timer

    prompts = []
    stub_dialog(monkeypatch, UnlockDialog, lambda dialog: (prompts.append(1), dialog._verify("correct horse"))[1])
    now[0] += 30
    app._check_inactivity()
    assert prompts == [] and app.inactivity_timer_id is not None # Not idle long enough yet

    now[0] += 31
    app._check_inactivity()
    assert prompts == [1] and app.app_unlocked

def test_unlock_required_message_does_not_lock_twice(app, monkeypatch):
    prompts = []
    stub_dialog(monkeypatch, UnlockDialog, lambda dialog: (prompts.append(1), dialog._verify("correct horse"))[1])
    # Auto-lock fires (and the user unlocks) while the message is open
    monkeypatch.setattr(main.messagebox, "showerror", lambda *args, **kwargs: app.lock_application())
    app.require_unlock_again(ss.LockedError("PIN changed"))
    assert prompts == [1]

    # Without that, dismissing the message locks the app as before
    monkeypatch.setattr(main.messagebox, "showerror", lambda *args, **kwargs: None)
    app.require_unlock_again(ss.LockedError("PIN changed"))
    assert prompts == [1, 1]

def test_unreadable_qr_image_shows_an_error(app, monkeypatch):
    from PIL import Image
    import ui.add_token_dialog as add_token_module
    dialog = AddTokenDialog(master=app)
    monkeypatch.setattr(add_token_module.ctk.filedialog, "askopenfilename", lambda **kwargs: "huge.png")
    def too_big(path):
        raise Image.DecompressionBombError("Image size exceeds limit")
    monkeypatch.setattr(add_token_module.Image, "open", too_big)
    dialog._open_image()
    assert "Could not read the image" in dialog.error_label_text.get()
    dialog.destroy()

def test_one_token_with_a_long_period_does_not_hide_the_others(app):
    ss.save_token_secret("carol", "Slow Bank", SECRET, period=180)
    app.load_and_display_tokens()
    assert visible_issuers(app) == ["GitHub", "Google", "Slow Bank"]

@pytest.fixture
def backup_to(app, monkeypatch, tmp_path):
    """Runs Settings > Backup Tokens, answering any question with `answer`. Returns (file path, questions, messages)."""
    from ui import settings_frame
    path = tmp_path / "backup.json"
    path.write_text("the previous backup")
    def run(answer):
        questions, messages = [], []
        monkeypatch.setattr(settings_frame.ctk.filedialog, "asksaveasfilename", lambda **kwargs: str(path))
        monkeypatch.setattr(settings_frame, "PasswordDialog",
                            lambda *args, **kwargs: type("Stub", (), {"get_password": lambda self: "backup password"})())
        monkeypatch.setattr(settings_frame.messagebox, "askyesno",
                            lambda title, message, **kwargs: (questions.append(message), answer)[1])
        for name in ("showinfo", "showerror", "showwarning"):
            monkeypatch.setattr(settings_frame.messagebox, name, lambda title, message, **kwargs: messages.append((title, message)))
        app._show_frame_callback("Settings")
        app.frames[settings_frame.SettingsFrame]._handle_backup_tokens()
        return path, questions, messages
    return run

def read_backup(path):
    import json
    from core import backup
    return [token["issuer_name"] for token in backup.decrypt_backup(json.loads(path.read_text()), "backup password")]

def test_complete_backup_asks_nothing(backup_to):
    path, questions, messages = backup_to(answer=False)
    assert questions == [] and messages[-1][0] == "Backup Successful"
    assert read_backup(path) == ["GitHub", "Google"]

def test_backup_missing_a_token_is_never_reported_as_complete(app, backup_to, fake_keyring):
    fake_keyring.store[(ss.SERVICE_NAME, ss.get_all_token_identifiers()[0])] = "damaged"
    path, questions, messages = backup_to(answer=False)
    assert "1 of your 2 tokens" in questions[0]
    assert path.read_text() == "the previous backup" # Not replaced without asking
    assert not any("Successful" in title for title, _ in messages)

    path, _, messages = backup_to(answer=True)
    assert read_backup(path) == ["Google"]
    assert "All tokens" not in messages[-1][1] and "1 token(s)" in messages[-1][1]

def test_home_says_when_tokens_could_not_be_read(app, fake_keyring):
    assert not app.unreadable_label.winfo_manager()
    first, second = ss.get_all_token_identifiers()
    fake_keyring.store[(ss.SERVICE_NAME, first)] = "damaged"
    app.load_and_display_tokens()
    assert app.unreadable_label.winfo_manager() and "1 token(s)" in app.unreadable_label.cget("text")
    assert visible_issuers(app) == ["Google"]

    fake_keyring.store[(ss.SERVICE_NAME, second)] = "damaged"
    app.load_and_display_tokens()
    assert "2 token(s)" in app.unreadable_label.cget("text")
    assert "No 2FA tokens found" not in app.no_tokens_label.cget("text")

def test_upgrade_does_not_claim_tokens_are_encrypted_when_they_are_not(fake_keyring, monkeypatch, no_message_boxes):
    write_legacy_pin(fake_keyring, "123456")
    write_legacy_token(fake_keyring, "legacy_token")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = '["legacy_token"]'
    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with("123456"))
    real_set = fake_keyring.set_password
    def failing_set(service, username, password):
        if service == ss.SERVICE_NAME:
            raise OSError("simulated write failure")
        real_set(service, username, password)
    monkeypatch.setattr(fake_keyring, "set_password", failing_set)

    application = main.TwoFactorApp()
    try:
        assert SECRET in fake_keyring.store[(ss.SERVICE_NAME, "legacy_token")] # Still unencrypted
        title, message = no_message_boxes[-1]
        assert title != "Tokens Encrypted" and "not encrypted yet" in message
    finally:
        application._on_closing()

@pytest.fixture
def clocks(monkeypatch):
    """Clocks the test moves by hand. On Linux and macOS, monotonic stops while the computer sleeps."""
    # The current times, so activity recorded before this fixture isn't in the future or long ago
    clocks = {"monotonic": main.time.monotonic(), "time": main.time.time()}
    monkeypatch.setattr(main.time, "monotonic", lambda: clocks["monotonic"])
    monkeypatch.setattr(main.time, "time", lambda: clocks["time"])
    return clocks

@pytest.fixture
def unlock_prompts(monkeypatch):
    prompts = []
    stub_dialog(monkeypatch, UnlockDialog, lambda dialog: (prompts.append(1), dialog._verify("correct horse"))[1])
    return prompts

def test_time_asleep_counts_towards_auto_lock(app, clocks, unlock_prompts):
    app.auto_lock_after_seconds = 60
    app.reset_inactivity_timer()
    clocks["monotonic"] += 5
    clocks["time"] += 5
    app._check_inactivity()
    assert unlock_prompts == []
    clocks["time"] += 600 # Asleep: only the wall clock moved
    app._check_inactivity()
    assert unlock_prompts == [1]

def test_moving_the_mouse_after_the_timeout_does_not_keep_the_app_unlocked(app, clocks, unlock_prompts):
    app.auto_lock_after_seconds = 60
    app.reset_inactivity_timer()
    for passed, locks in ((59, 0), (600, 1)):
        clocks["monotonic"] += passed
        clocks["time"] += passed
        app.reset_inactivity_timer() # e.g. the mouse move that woke the computer, handled before the next check
        app._check_inactivity()
        assert len(unlock_prompts) == locks
    # Unlocking starts a new period
    app._check_inactivity()
    assert len(unlock_prompts) == 1

def test_copied_recovery_codes_are_cleared_when_the_app_locks(app, monkeypatch, unlock_prompts):
    from ui import token_card
    clipboard = {"text": ""}
    monkeypatch.setattr(token_card.pyperclip, "copy", lambda text: clipboard.update(text=text))
    monkeypatch.setattr(token_card.pyperclip, "paste", lambda: clipboard["text"])
    dialog = RecoveryCodesDialog(app, title="Codes", recovery_codes="code-1\ncode-2")
    textbox = dialog.codes_textbox._textbox
    textbox.event_generate("<<Copy>>") # Nothing selected
    assert clipboard["text"] == ""
    textbox.tag_add("sel", "1.0", "1.end")
    textbox.event_generate("<<Copy>>")
    assert clipboard["text"] == "code-1"
    app.lock_application()
    assert clipboard["text"] == ""

def test_scanning_several_qr_codes_says_only_the_first_was_used(app, monkeypatch):
    from core import qr
    link = "otpauth://totp/{0}:carol?secret=JBSWY3DPEHPK3PXP&issuer={0}"
    dialog = AddTokenDialog(master=app)
    monkeypatch.setattr(qr, "decode_qr_codes", lambda image: [link.format("GitHub")] * 2)
    dialog._fill_from_image(None)
    assert dialog.error_label_text.get() == "" # The same code twice is not a choice
    monkeypatch.setattr(qr, "decode_qr_codes", lambda image: [link.format("GitHub"), link.format("Google")])
    dialog._fill_from_image(None)
    assert dialog.issuer_entry.get() == "GitHub"
    assert "Found 2 2FA QR codes" in dialog.error_label_text.get()
    dialog.destroy()

def test_one_damaged_token_does_not_hide_the_others(app):
    damaged = ss.get_all_token_identifiers()[0]
    ss._write_value(damaged, ss._encrypt_token(damaged, {"account_name": "a", "issuer_name": "b", "secret_key": SECRET,
                                                         "algorithm": "SHA-256"}))
    app.load_and_display_tokens()
    assert visible_issuers(app) == ["Google"]
    assert "1 token(s)" in app.unreadable_label.cget("text")

OTHER_LINK = "otpauth://totp/carol?secret=GEZDGNBVGY3TQOJQ"

def test_scanning_another_account_does_not_keep_the_old_issuer(app):
    dialog = AddTokenDialog(master=app, existing_data=ss.get_all_token_data()[0]) # GitHub, with recovery codes
    dialog._fill_from_otpauth(OTHER_LINK) # Has no issuer
    assert (dialog.issuer_entry.get(), dialog.account_entry.get()) == ("", "carol")
    dialog._ok_event()
    assert dialog._user_input is None and dialog.winfo_exists() # Asks for the issuer instead of saving
    dialog.destroy()

def test_scanning_another_account_warns_about_the_recovery_codes(app):
    dialog = AddTokenDialog(master=app, existing_data=ss.get_all_token_data()[0])
    dialog._fill_from_otpauth(OTHER_LINK + "&issuer=GitLab")
    # Kept, because they can't be recovered if the scan was a mistake or the account's secret was replaced
    assert dialog.recovery_codes_entry.get("1.0", "end-1c") == "code-1"
    assert "recovery codes" in dialog.error_label_text.get()
    dialog.destroy()

def test_scanning_keeps_what_was_typed_for_the_same_account(app):
    dialog = AddTokenDialog(master=app)
    dialog.issuer_entry.insert(0, "My Bank")
    dialog.recovery_codes_entry.insert("1.0", "code-9")
    dialog._fill_from_otpauth(OTHER_LINK)
    dialog._fill_from_otpauth(OTHER_LINK) # Scanned again
    assert dialog.issuer_entry.get() == "My Bank" and "recovery codes" not in dialog.error_label_text.get()
    dialog._ok_event()
    assert dialog._user_input["recovery_codes"] == "code-9"

def test_secret_key_starting_with_otpauth_can_be_saved(app):
    dialog = AddTokenDialog(master=app)
    dialog.issuer_entry.insert(0, "GitHub")
    dialog.account_entry.insert(0, "carol")
    dialog.secret_entry.insert(0, "OTPAUTHABCDEFG23")
    dialog._check_for_otpauth_link()
    assert dialog.error_label_text.get() == ""
    dialog._ok_event()
    assert dialog._user_input["secret_key"] == "OTPAUTHABCDEFG23"

@pytest.mark.parametrize("link, message", [("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", "time-based"),
                                           ("OTPAUTH-MIGRATION://offline?data=abc", "Google Authenticator")])
def test_unsupported_links_are_still_explained(app, link, message):
    dialog = AddTokenDialog(master=app)
    dialog.secret_entry.insert(0, link)
    dialog._ok_event()
    assert message in dialog.error_label_text.get()
    dialog.destroy()

def test_an_expiring_clear_timer_does_not_clear_a_newer_code(monkeypatch):
    """The first code's timer fires while the second code is being copied, and has to wait for it."""
    from ui import token_card
    clipboard = {"text": ""}
    def slow_copy(text):
        if text == "222222":
            time.sleep(0.5)
        clipboard["text"] = text
    monkeypatch.setattr(token_card.pyperclip, "copy", slow_copy)
    monkeypatch.setattr(token_card.pyperclip, "paste", lambda: clipboard["text"])
    monkeypatch.setattr(token_card, "CLIPBOARD_CLEAR_SECONDS", 0.2)
    token_card.copy_and_clear_later("111111")
    first_timer = token_card._clipboard_clear_timer
    monkeypatch.setattr(token_card, "CLIPBOARD_CLEAR_SECONDS", 1.0)
    token_card.copy_and_clear_later("222222")
    second_timer = token_card._clipboard_clear_timer
    first_timer.join()
    assert clipboard["text"] == "222222"
    second_timer.join() # Its own timer still clears it
    assert clipboard["text"] == ""


@pytest.fixture
def clipboard(monkeypatch):
    from ui import token_card
    clipboard = {"text": ""}
    monkeypatch.setattr(token_card.pyperclip, "copy", lambda text: clipboard.update(text=text))
    monkeypatch.setattr(token_card.pyperclip, "paste", lambda: clipboard["text"])
    return clipboard

@pytest.mark.parametrize("seconds, locks", [(59, 0), (600, 1)])
@pytest.mark.parametrize("action", ["copy", "codes", "edit", "delete", "add", "settings"])
def test_nothing_can_be_used_once_the_app_is_due_to_lock(app, monkeypatch, clocks, unlock_prompts, clipboard, action, seconds, locks):
    """e.g. the click that woke the computer, handled before the next inactivity check"""
    used = []
    monkeypatch.setattr(RecoveryCodesDialog, "show", lambda self: (used.append("codes"), self.destroy()))
    monkeypatch.setattr(AddTokenDialog, "get_input", lambda self: (used.append("dialog"), self.destroy())[1])
    monkeypatch.setattr(main.messagebox, "askyesno", lambda *args, **kwargs: used.append("delete"))
    app.auto_lock_after_seconds = 60
    app.reset_inactivity_timer()
    clocks["monotonic"] += seconds
    clocks["time"] += seconds
    card = next(iter(app.token_cards.values()))
    {"copy": card.copy_to_clipboard, "codes": card._show_recovery_codes, "edit": card._on_edit, "delete": card._on_delete,
     "add": app.open_add_token_dialog, "settings": lambda: app._show_frame_callback("Settings")}[action]()
    if clipboard["text"] or app.frames:
        used.append(action)
    assert len(unlock_prompts) == locks
    assert len(used) == 1 - locks

def test_clearing_is_tried_again_while_another_program_uses_the_clipboard(monkeypatch, clipboard):
    from ui import token_card
    monkeypatch.setattr(token_card, "CLIPBOARD_RETRY_SECONDS", 0.05, raising=False)
    token_card.copy_and_clear_later("123456")
    read = token_card.pyperclip.paste
    def busy():
        raise token_card.pyperclip.PyperclipException("Error calling OpenClipboard")
    monkeypatch.setattr(token_card.pyperclip, "paste", busy)
    token_card.clear_copied_code()
    assert clipboard["text"] == "123456"
    monkeypatch.setattr(token_card.pyperclip, "paste", read)
    retry = token_card._clipboard_clear_timer
    assert retry is not None
    retry.join()
    assert clipboard["text"] == "" and token_card._clipboard_clear_timer is None

def test_recovery_codes_dialog_says_when_a_copy_will_not_be_cleared(app, monkeypatch, clipboard):
    from ui import token_card
    dialog = RecoveryCodesDialog(app, title="Codes", recovery_codes="code-1")
    textbox = dialog.codes_textbox._textbox
    textbox.tag_add("sel", "1.0", "1.end")
    textbox.event_generate("<<Copy>>")
    assert clipboard["text"] == "code-1" and "clears after 30 seconds" in dialog.info_label.cget("text")
    def no_clipboard_tool(text):
        raise token_card.pyperclip.PyperclipException("no copy/paste mechanism")
    monkeypatch.setattr(token_card.pyperclip, "copy", no_clipboard_tool)
    textbox.event_generate("<<Copy>>")
    assert "can't clear" in dialog.info_label.cget("text")
    dialog.destroy()

def test_short_pin_upgrade_does_not_say_tokens_are_encrypted_before_they_are(fake_keyring, monkeypatch, no_message_boxes):
    write_legacy_pin(fake_keyring, "1234")
    write_legacy_token(fake_keyring, "legacy_token")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = '["legacy_token"]'
    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with("1234"))
    stub_dialog(monkeypatch, SetPasscodeDialog, ("password", "a stronger password"))
    shown = []
    real_init = SetPasscodeDialog.__init__
    def init(self, *args, **kwargs):
        shown.append((kwargs["intro"], SECRET in fake_keyring.store[(ss.SERVICE_NAME, "legacy_token")]))
        real_init(self, *args, **kwargs)
    monkeypatch.setattr(SetPasscodeDialog, "__init__", init)
    main.TwoFactorApp()._on_closing()
    [(intro, still_unencrypted)] = shown
    assert still_unencrypted and "now encrypted" not in intro and "will be encrypted" in intro

@pytest.mark.parametrize("still_failing", [False, True])
def test_unlocking_says_if_tokens_are_still_not_encrypted(fake_keyring, monkeypatch, no_message_boxes, still_failing):
    write_legacy_token(fake_keyring, "legacy_token")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = '["legacy_token"]'
    real_reencrypt = ss.reencrypt_outdated_tokens
    def failing():
        raise OSError("simulated write failure")
    monkeypatch.setattr(ss, "reencrypt_outdated_tokens", failing)
    app_lock.create_vault("password", "correct horse")
    if not still_failing:
        monkeypatch.setattr(ss, "reencrypt_outdated_tokens", real_reencrypt)
    stub_dialog(monkeypatch, UnlockDialog, stub_unlock_with("correct horse"))
    application = main.TwoFactorApp()
    try:
        assert ("not encrypted yet" in "".join(message for _, message in no_message_boxes)) is still_failing
    finally:
        application._on_closing()


@pytest.mark.parametrize("problem", ["damaged", "write failure", None])
def test_first_setup_says_when_existing_tokens_are_not_encrypted(fake_keyring, monkeypatch, no_message_boxes, problem):
    write_legacy_token(fake_keyring, "legacy_good")
    write_legacy_token(fake_keyring, "legacy_bad")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = '["legacy_bad", "legacy_good"]'
    if problem == "damaged":
        fake_keyring.store[(ss.SERVICE_NAME, "legacy_bad")] = '{"secret_key": "' + SECRET
    real_set = fake_keyring.set_password
    def failing_set(service, username, password):
        if problem == "write failure" and service == ss.SERVICE_NAME:
            raise OSError("simulated write failure")
        real_set(service, username, password)
    monkeypatch.setattr(fake_keyring, "set_password", failing_set)
    stub_dialog(monkeypatch, SetPasscodeDialog, ("password", "correct horse"))
    application = main.TwoFactorApp()
    try:
        messages = " ".join(message for _, message in no_message_boxes)
        assert ("missing or damaged" in messages) is (problem == "damaged")
        assert ("not encrypted yet" in messages) is (problem == "write failure")
        application.load_and_display_tokens()
        assert len(application.token_cards) == (1 if problem == "damaged" else 2)
        assert ("unencrypted" in application.unreadable_label.cget("text")) is (problem == "damaged")
    finally:
        application._on_closing()

@pytest.mark.parametrize("confirmed", [False, True])
def test_unreadable_tokens_can_be_removed_from_the_home_screen(app, fake_keyring, monkeypatch, confirmed):
    assert not app.remove_unreadable_button.winfo_manager()
    damaged = ss.get_all_token_identifiers()[0]
    fake_keyring.store[(ss.SERVICE_NAME, damaged)] = "damaged"
    app.load_and_display_tokens()
    assert app.remove_unreadable_button.winfo_manager()
    questions = []
    monkeypatch.setattr(main.messagebox, "askyesno", lambda title, message, **kwargs: (questions.append(kwargs), confirmed)[1])
    app.remove_unreadable_button.invoke()
    assert questions[0]["default"] == "no"
    assert (damaged in ss.get_all_token_identifiers()) is not confirmed
    assert bool(app.unreadable_label.winfo_manager()) is not confirmed
    assert visible_issuers(app) == ["Google"]

def test_failed_delete_shows_the_tokens_that_are_left(app, fake_keyring, monkeypatch, no_message_boxes):
    monkeypatch.setattr(main.messagebox, "askyesno", lambda *args, **kwargs: True)
    identifier = ss.get_all_token_identifiers()[0]
    real_delete = fake_keyring.delete_password
    def failing_delete(service, username):
        if username == identifier:
            raise OSError("simulated delete failure")
        real_delete(service, username)
    monkeypatch.setattr(fake_keyring, "delete_password", failing_delete)
    app.handle_delete_token(identifier, "GitHub")
    assert no_message_boxes[-1][0] == "Delete Error" and "try again the next time" in no_message_boxes[-1][1]
    assert visible_issuers(app) == ["Google"] and not app.unreadable_label.winfo_manager()

def test_short_secret_from_an_earlier_version_can_be_renamed(app):
    existing = {"issuer_name": "a", "account_name": "b", "secret_key": "JBSWY3DP"}
    dialog = AddTokenDialog(master=app, existing_data=existing)
    dialog._ok_event()
    assert dialog._user_input["secret_key"] == "JBSWY3DP"
    for data in (None, existing):
        dialog = AddTokenDialog(master=app, existing_data=data)
        for entry in (dialog.issuer_entry, dialog.account_entry, dialog.secret_entry):
            entry.delete(0, "end")
            entry.insert(0, "MFRGGZDF")
        dialog._ok_event()
        assert dialog._user_input is None and "at least 16" in dialog.error_label_text.get()
        dialog.destroy()

@pytest.mark.parametrize("busy_reads, cleared", [(0, True), (2, True), (10 ** 6, False)])
def test_closing_waits_briefly_for_a_busy_clipboard(app, monkeypatch, clipboard, busy_reads, cleared):
    from ui import token_card
    token_card.copy_and_clear_later("123456")
    reads = []
    def paste():
        reads.append(1)
        if len(reads) <= busy_reads:
            raise token_card.pyperclip.PyperclipException("Error calling OpenClipboard")
        return clipboard["text"]
    monkeypatch.setattr(token_card.pyperclip, "paste", paste)
    start = time.monotonic()
    app._on_closing()
    assert time.monotonic() - start < 5
    assert (clipboard["text"] == "") is cleared
    monkeypatch.setattr(token_card.pyperclip, "paste", lambda: "")
    token_card.clear_copied_code()

def test_cutting_from_the_recovery_codes_window_is_cleared_too(app, clipboard):
    from ui import token_card
    dialog = RecoveryCodesDialog(app, title="Codes", recovery_codes="code-1")
    textbox = dialog.codes_textbox._textbox
    textbox.tag_add("sel", "1.0", "1.end")
    textbox.event_generate("<<Cut>>")
    assert clipboard["text"] == "code-1" and textbox.get("1.0", "1.end") == "code-1"
    token_card.clear_copied_code()
    assert clipboard["text"] == ""
    dialog.destroy()

@pytest.mark.parametrize("event", ["<<Copy>>", "<<Cut>>"])
@pytest.mark.parametrize("field, tracked", [("secret", True), ("recovery_codes", True), ("issuer", False), ("account", False)])
def test_copies_of_secrets_from_the_editor_are_cleared(app, clipboard, event, field, tracked):
    from ui import token_card
    dialog = AddTokenDialog(master=app, existing_data=ss.get_all_token_data()[0])
    dialog.clipboard_clear()
    dialog.clipboard_append("before")
    if field == "recovery_codes":
        widget = dialog.recovery_codes_entry._textbox
        text = lambda: widget.get("1.0", "end-1c")
        select = lambda: widget.tag_add("sel", "1.0", "1.4")
    else:
        widget = getattr(dialog, f"{field}_entry")._entry
        text = widget.get
        select = lambda: widget.selection_range(0, 4)
    value = text()
    widget.event_generate(event) # Nothing selected
    assert clipboard["text"] == "" and text() == value
    select()
    widget.event_generate(event)
    assert text() == (value[4:] if event == "<<Cut>>" else value)
    assert clipboard["text"] == (value[:4] if tracked else "")
    assert dialog.clipboard_get() == ("before" if tracked else value[:4]) # Tk's own copy
    token_card.clear_copied_code()
    assert clipboard["text"] == ""
    dialog.destroy()

def test_editor_says_when_a_copy_will_not_be_cleared(app, monkeypatch, clipboard):
    from ui import token_card
    dialog = AddTokenDialog(master=app, existing_data=ss.get_all_token_data()[0])
    def no_clipboard_tool(text):
        raise token_card.pyperclip.PyperclipException("no copy/paste mechanism")
    monkeypatch.setattr(token_card.pyperclip, "copy", no_clipboard_tool)
    dialog.secret_entry._entry.selection_range(0, "end")
    dialog.secret_entry._entry.event_generate("<<Cut>>")
    assert dialog.clipboard_get() == SECRET and dialog.secret_entry.get() == "" # Still works
    assert "can't clear" in dialog.error_label_text.get()
    dialog.destroy()


@pytest.mark.parametrize("secret, shown", [("JBSW Y3DP EHPK 3PXP", True), (SECRET + "====", True), ("not-base32!", False)])
def test_unchecked_secret_from_the_first_version_does_not_hide_the_others(app, secret, shown):
    identifier = ss.get_all_token_identifiers()[0]
    ss._write_value(identifier, ss._encrypt_token(identifier, {"account_name": "a", "issuer_name": "Old", "secret_key": secret}))
    app.load_and_display_tokens()
    assert visible_issuers(app) == (["Old", "Google"] if shown else ["Google"])
    assert bool(app.unreadable_label.winfo_manager()) is not shown

@pytest.mark.parametrize("broken", ["paste", "copy"])
def test_app_locks_even_if_the_clipboard_tool_is_gone(app, monkeypatch, clipboard, broken):
    """pyperclip runs an external program on Linux, so its failures aren't always its own exception."""
    from ui import token_card
    token_card.copy_and_clear_later("123456")
    def missing(*args):
        raise FileNotFoundError("xclip")
    monkeypatch.setattr(token_card.pyperclip, broken, missing)
    monkeypatch.setattr(app, "_prompt_for_pin_and_unlock", lambda is_startup_check: False)
    app.lock_application()
    assert app.state() == "withdrawn"
    assert not app.token_cards
    with pytest.raises(ss.LockedError):
        ss.get_all_token_data()

def test_failed_screen_scan_shows_an_error(app, monkeypatch):
    dialog = AddTokenDialog(app)
    def fail(image):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
    monkeypatch.setattr("ui.add_token_dialog.ImageGrab.grab", lambda **kwargs: object())
    monkeypatch.setattr(dialog, "_fill_from_image", fail)
    dialog._capture_screen()
    assert "Could not read" in dialog.error_label_text.get()
    dialog.destroy()
