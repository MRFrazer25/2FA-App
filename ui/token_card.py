import customtkinter as ctk
import tkinter as tk
import time
import pyperclip # For clipboard functionality
import threading # For delayed clipboard clearing
import traceback # For printing tracebacks
from core import otp
from ui.recovery_codes_dialog import RecoveryCodesDialog # Import the new dialog

CLIPBOARD_CLEAR_SECONDS = 30.0
CLIPBOARD_RETRY_SECONDS = 5.0 # Wait before trying again if the clipboard couldn't be cleared
CLIPBOARD_EXIT_SECONDS = 1.0 # Longest to keep trying when the app closes

# There is only one clipboard, so the last copied code is tracked for the whole app
_copied_code = None
_clipboard_clear_timer = None
_clipboard_lock = threading.Lock()

# The clipboard is read and written while holding _clipboard_lock, so the clear timer can't wipe
# a code copied while it runs

def copy_and_clear_later(code: str):
    """Copies a code to the clipboard and schedules it to be cleared."""
    global _copied_code
    with _clipboard_lock:
        pyperclip.copy(code)
        if _clipboard_clear_timer:
            _clipboard_clear_timer.cancel()
        _copied_code = code
        _start_clear_timer(CLIPBOARD_CLEAR_SECONDS)

def _start_clear_timer(seconds: float):
    global _clipboard_clear_timer
    _clipboard_clear_timer = threading.Timer(seconds, _clear_when_due)
    _clipboard_clear_timer.daemon = True
    _clipboard_clear_timer.start()

def clear_copied_code():
    """Clears the clipboard now if it still holds the last code copied by the app."""
    with _clipboard_lock:
        _clear_while_locked()

def clear_before_exit():
    """Like clear_copied_code, but keeps trying briefly, because the retry timer ends with the app."""
    deadline = time.monotonic() + CLIPBOARD_EXIT_SECONDS
    clear_copied_code()
    while _copied_code is not None and time.monotonic() < deadline:
        time.sleep(0.1)
        clear_copied_code()

def copy_selection(widget, cut: bool, on_unmanaged) -> str | None:
    """Handles <<Copy>> or <<Cut>> for an entry or text box holding secrets, so the clipboard is
    cleared later. If the clipboard can't be managed, calls on_unmanaged and leaves it to the widget."""
    try:
        start, end = widget.index("sel.first"), widget.index("sel.last")
    except tk.TclError:
        return "break" # Nothing selected
    text = widget.get()[start:end] if isinstance(widget, tk.Entry) else widget.get(start, end)
    try:
        copy_and_clear_later(text)
    except pyperclip.PyperclipException:
        on_unmanaged() # e.g. no clipboard tool on Linux; the widget's own copy still works
        return None
    if cut:
        widget.delete(start, end) # Does nothing if the widget is disabled
    return "break" # Skip the widget's own copy, which would leave the text on the clipboard

def _clear_when_due():
    with _clipboard_lock:
        # Cancelling can't stop a timer that already fired and is waiting for the lock, so a
        # timer whose code was replaced in the meantime leaves the new one alone
        if threading.current_thread() is _clipboard_clear_timer:
            _clear_while_locked()

def _clear_while_locked():
    global _copied_code, _clipboard_clear_timer
    if _clipboard_clear_timer:
        _clipboard_clear_timer.cancel()
        _clipboard_clear_timer = None
    if _copied_code is None:
        return
    try:
        if pyperclip.paste() == _copied_code:
            pyperclip.copy("")
        _copied_code = None
    except Exception: # Not just PyperclipException: on Linux, pyperclip runs a program that may be gone. Locking must go on
        _start_clear_timer(CLIPBOARD_RETRY_SECONDS) # e.g. another program has the clipboard open

class TokenCard(ctk.CTkFrame):
    """A card widget to display a single 2FA token, its details, and actions."""
    def __init__(self, master, token_identifier: str, account_name: str, secret_key: str, issuer_name: str = None, recovery_codes: str = "",
                 digits: int = otp.DEFAULT_DIGITS, period: int = otp.DEFAULT_PERIOD, algorithm: str = otp.DEFAULT_ALGORITHM,
                 edit_callback=None, delete_callback=None, lock_if_inactive=lambda: False, **kwargs):
        super().__init__(master, **kwargs)

        self.token_identifier = token_identifier # Unique ID from secure_storage
        self.account_name = account_name # User's account name (e.g., email, username)
        self.issuer_name = issuer_name if issuer_name else "Unknown Issuer" # Service/website name
        self.recovery_codes = recovery_codes # Store recovery codes
        self.totp = otp.make_totp(secret_key, digits, period, algorithm)
        self._current_token_val = ""
        self._update_job = None
        self.edit_callback = edit_callback
        self.delete_callback = delete_callback
        self.lock_if_inactive = lock_if_inactive # Returns True if it locked the app, which also destroys this card

        self.configure(corner_radius=10, border_width=1)

        # Grid configuration
        self.grid_columnconfigure(0, weight=1) # Column for labels and token
        self.grid_columnconfigure(1, weight=0) # Progress bar spacer (or part of token column)
        self.grid_columnconfigure(2, weight=0) # Buttons column

        # Info Frame (Issuer, Account Name, Token)
        self.info_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.info_frame.grid(row=0, column=0, sticky="ew", padx=(15,5), pady=(10,0))
        self.info_frame.grid_columnconfigure(0, weight=1)

        # padx leaves room for the slant of the last italic letter, which Tk otherwise clips
        self.issuer_label = ctk.CTkLabel(self.info_frame, text=f"{self.issuer_name}", font=ctk.CTkFont(size=12, slant="italic"), padx=2)
        self.issuer_label.grid(row=0, column=0, sticky="w")
        self.account_name_label = ctk.CTkLabel(self.info_frame, text=f"{self.account_name}", font=ctk.CTkFont(size=16, weight="bold"))
        self.account_name_label.grid(row=1, column=0, sticky="w")

        self.token_label = ctk.CTkLabel(self.info_frame, text="-" * digits, font=ctk.CTkFont(size=28, weight="bold"))
        self.token_label.grid(row=2, column=0, pady=(0,5), sticky="w")

        # Progress Bar
        self.progress_bar = ctk.CTkProgressBar(self, orientation="horizontal", mode="determinate")
        self.progress_bar.set(1)
        # Place progress bar below the info frame, spanning relevant columns for data display
        self.progress_bar.grid(row=1, column=0, columnspan=2, padx=15, pady=(0,10), sticky="ew")

        # Buttons Frame (Copy, Edit, Delete)
        self.buttons_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.buttons_frame.grid(row=0, column=2, rowspan=2, sticky="nse", padx=(5,15), pady=5)
        self.buttons_frame.grid_columnconfigure(0, weight=0)

        self.copy_button = ctk.CTkButton(self.buttons_frame, text="Copy", width=30, height=30, command=self.copy_to_clipboard)
        self.copy_button.grid(row=0, column=0, pady=(5,2), sticky="ew")

        self.view_codes_button = ctk.CTkButton(self.buttons_frame, text="View Codes", command=self._show_recovery_codes, width=30, height=30)
        self.view_codes_button.grid(row=1, column=0, pady=2, sticky="ew")
        # Disable button if no recovery codes are present
        if not self.recovery_codes:
            self.view_codes_button.configure(state=ctk.DISABLED)

        if self.edit_callback:
            self.edit_button = ctk.CTkButton(self.buttons_frame, text="Edit", width=30, height=30, command=self._on_edit)
            self.edit_button.grid(row=2, column=0, pady=(2,5), sticky="ew")

        if self.delete_callback:
            self.delete_button = ctk.CTkButton(self.buttons_frame, text="Del", width=30, height=30, command=self._on_delete, fg_color="#D32F2F", hover_color="#B71C1C")
            self.delete_button.grid(row=3, column=0, pady=(2,5), sticky="ew")

        self.update_token()

    def update_token(self):
        self._update_job = None
        try:
            self._current_token_val = self.totp.now()
            self.token_label.configure(text=otp.format_code(self._current_token_val))

            time_remaining = self.totp.interval - (time.time() % self.totp.interval)
            progress = time_remaining / self.totp.interval
            self.progress_bar.set(progress)

            self._update_job = self.after(1000, self.update_token)
        except Exception as e:
            print(f"Error in TokenCard update_token: {e}")
            traceback.print_exc()

    def destroy(self):
        # Cancel the pending refresh so it doesn't fire on a destroyed widget
        if self._update_job:
            self.after_cancel(self._update_job)
            self._update_job = None
        super().destroy()

    def copy_to_clipboard(self):
        if self.lock_if_inactive():
            return
        # Generate the code now: the display only refreshes once a second, so right after a
        # period ends it can still show the previous, expired code
        try:
            self._current_token_val = self.totp.now()
            self.token_label.configure(text=otp.format_code(self._current_token_val))
        except Exception as e:
            print(f"Error in TokenCard copy_to_clipboard: {e}")
            return
        if self._current_token_val:
            try:
                copy_and_clear_later(self._current_token_val)
                self.copy_button.configure(text="OK!")
                self.copy_button.after(1500, lambda: self.copy_button.configure(text="Copy"))
            except pyperclip.PyperclipException:
                self.copy_button.configure(text="Err")
                self.copy_button.after(1500, lambda: self.copy_button.configure(text="Copy"))

    def _on_edit(self):
        if self.edit_callback:
            self.edit_callback(self.token_identifier)

    def _on_delete(self):
        if self.delete_callback:
            self.delete_callback(self.token_identifier, f"{self.issuer_name} ({self.account_name})")

    def _show_recovery_codes(self):
        if self.lock_if_inactive():
            return
        # Only reachable when there are codes; the button is disabled otherwise
        title = f"Recovery Codes for {self.issuer_name} ({self.account_name})"
        dialog = RecoveryCodesDialog(self.master, title=title, recovery_codes=self.recovery_codes)
        dialog.show() # This will make it modal and wait
