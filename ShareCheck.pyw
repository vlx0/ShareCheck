"""Проверка папки перед отправкой по именам и атрибутам файлов."""

from dataclasses import dataclass, field
import os
from pathlib import Path
from queue import Empty, Queue
import stat
from threading import Event, Thread
import tkinter as tk
from tkinter import filedialog, ttk


MAX_ENTRIES = 25_000
PRIVATE_NAMES = frozenset({
    "credentials.json", "secrets.json", "secrets.toml", "secrets.yaml",
    "secrets.yml", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    ".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials",
})
PRIVATE_SUFFIXES = frozenset({".key", ".pem", ".pfx", ".p12", ".kdbx"})
SYSTEM_NAMES = frozenset({"thumbs.db", "desktop.ini", ".ds_store"})
HISTORY = frozenset({".git", ".hg", ".svn"})


@dataclass
class ScanResult:
    checked: int = 0
    findings: list[tuple[str, str]] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    limit_reached: bool = False
    cancelled: bool = False


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def reason_for(name, info):
    name = name.casefold()
    if name in HISTORY:
        return "История репозитория"
    if name in SYSTEM_NAMES:
        return "Служебный файл"
    if name == ".env" or name.startswith(".env.") or name in PRIVATE_NAMES:
        return "Возможные настройки с секретами"
    if Path(name).suffix in PRIVATE_SUFFIXES:
        return "Ключ, сертификат или хранилище"
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_HIDDEN:
        return "Скрытый элемент Windows"
    return ""


def scan_folder(root: Path, cancel: Event, limit: int = MAX_ENTRIES) -> ScanResult:
    result = ScanResult()
    waiting = [root]
    while waiting and not cancel.is_set():
        folder = waiting.pop()
        relative_folder = str(folder.relative_to(root))
        try:
            if is_link(folder.lstat()):
                result.skipped.append((relative_folder, "Ссылка или точка повторной обработки"))
                continue
            with os.scandir(folder) as entries:
                for entry in entries:
                    if cancel.is_set():
                        result.cancelled = True
                        return result
                    if result.checked >= limit:
                        result.limit_reached = True
                        return result
                    result.checked += 1
                    path = folder / entry.name
                    relative = str(path.relative_to(root))
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        result.skipped.append((relative, "Недоступны атрибуты"))
                        continue
                    if is_link(info):
                        result.skipped.append((relative, "Ссылка или точка повторной обработки"))
                        continue
                    reason = reason_for(entry.name, info)
                    if reason:
                        result.findings.append((relative, reason))
                    if stat.S_ISDIR(info.st_mode) and entry.name.casefold() not in HISTORY:
                        waiting.append(path)
        except OSError:
            result.skipped.append((relative_folder, "Не удалось прочитать папку"))
    result.cancelled = cancel.is_set()
    return result


def main():
    window = tk.Tk()
    window.title("ShareCheck · Проверка папки перед отправкой")
    window.geometry("840x500")
    window.minsize(530, 350)
    panel = ttk.Frame(window, padding=16)
    panel.pack(fill="both", expand=True)
    toolbar = ttk.Frame(panel)
    toolbar.pack(fill="x")
    status = tk.StringVar(value="Выберите папку. Проверяются имена и атрибуты элементов.")
    pending = Queue()
    cancel = Event()
    table_panel = ttk.Frame(panel)
    table_panel.pack(fill="both", expand=True, pady=10)
    table = ttk.Treeview(table_panel, show="headings", columns=("path", "reason"))
    table.heading("path", text="Путь в папке", anchor="w")
    table.heading("reason", text="Причина", anchor="w")
    table.column("path", width=370, minwidth=170)
    table.column("reason", width=290, minwidth=200)
    scroll = ttk.Scrollbar(table_panel, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    table.pack(fill="both", expand=True)

    def worker(folder):
        pending.put(scan_folder(folder, cancel))

    def poll():
        try:
            result = pending.get_nowait()
        except Empty:
            window.after(60, poll)
            return
        for path, reason in result.findings:
            table.insert("", "end", values=(path, reason))
        for path, reason in result.skipped:
            table.insert("", "end", values=(path, "Пропуск · " + reason))
        summary = (
            f"Просмотрено — {result.checked}. Отмечено — {len(result.findings)}. "
            f"Пропущено — {len(result.skipped)}."
        )
        if result.limit_reached:
            summary += " Достигнут лимит обхода."
        if result.cancelled:
            summary += " Проверка остановлена."
        status.set(summary)
        start.configure(state="normal")
        stop.configure(state="disabled")

    def choose():
        folder = filedialog.askdirectory(parent=window)
        if folder:
            table.delete(*table.get_children())
            cancel.clear()
            start.configure(state="disabled")
            stop.configure(state="normal")
            status.set("Проверяю папку…")
            Thread(target=worker, args=(Path(folder),)).start()
            window.after(60, poll)

    def close():
        cancel.set()
        window.destroy()

    start = ttk.Button(toolbar, text="Выбрать папку…", command=choose)
    start.pack(side="left")
    stop = ttk.Button(toolbar, text="Остановить", command=cancel.set, state="disabled")
    stop.pack(side="left", padx=8)
    ttk.Label(panel, textvariable=status, wraplength=500).pack(anchor="w")
    window.protocol("WM_DELETE_WINDOW", close)
    window.mainloop()


if __name__ == "__main__":
    main()
