from __future__ import annotations

import os
import sys
import base64
from dataclasses import dataclass
from datetime import datetime
import threading
import requests, json

import flet as ft

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

API = "https://api.github.com"
POLL_SECONDS = 5

def derive_key(password: str, salt: bytes) -> bytes:
    return PBKDF2(
        password.encode('utf-8'),
        salt,
        dkLen=32,
        count=600_000,
        hmac_hash_module=SHA256,
    )


def encrypt(password: str, data: bytes) -> str:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(data)
    return base64.b64encode(salt + nonce + tag + ct).decode('utf-8')


def decrypt(password: str, text_blob: str) -> bytes | None:
    try:
        blob = base64.b64decode(text_blob.encode('utf-8'))
        salt, nonce, tag, ct = blob[:16], blob[16:28], blob[28:44], blob[44:]
        key = derive_key(password, salt)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ct, tag)
    except Exception:
        return None


class GithubStorage:
    def __init__(self, repo: str, token: str | None = None) -> None:
        self.repo = repo
        self.token = token

    def headers(self) -> dict[str, str]:
        h = {"Accept": "application/vnd.github+json"}
        if self.token:
            h["Authorization"] = f"token {self.token}"
        return h

    def get(self, path: str) -> str | None:
        r = requests.get(f"{API}/repos/{self.repo}/contents/{path}", headers=self.headers())
        if r.status_code != 200:
            return None
        return base64.b64decode(r.json()["content"]).decode('utf-8')

    def put(self, path: str, text_data: str, message: str = "update") -> None:
        url = f"{API}/repos/{self.repo}/contents/{path}"
        r = requests.get(url, headers=self.headers())
        sha = r.json().get("sha") if r.status_code == 200 else None

        body: dict = {
            "message": message,
            "content": base64.b64encode(text_data.encode('utf-8')).decode('utf-8'),
        }
        if sha:
            body["sha"] = sha

        r = requests.put(url, headers=self.headers(), json=body)
        r.raise_for_status()


@dataclass
class Message:
    author: str
    text: str
    timestamp: str

    def format(self) -> str:
        return f"[{self.timestamp}] {self.author}: {self.text}"

    @classmethod
    def parse(cls, line: str) -> Message:
        ts_end = line.index("]")
        timestamp = line[1:ts_end]
        rest = line[ts_end + 2:]
        author, text = rest.split(": ", 1)
        return cls(author=author, text=text, timestamp=timestamp)

    def serialize(self) -> str:
        return self.format()


class ChatSession:
    LOG_PATH = "chat.txt"
    CHECK_PATH = "check.txt"
    SECRET_PATH = "secret.txt"
    CHECK_VALUE = b"CHAT_OK"

    def __init__(self, storage: GithubStorage, password: str, author: str, seen: int = 0) -> None:
        self.storage = storage
        self.password = password
        self.author = author
        self.seen = seen

    def load_messages(self) -> list[Message]:
        text_blob = self.storage.get(self.LOG_PATH)
        if not text_blob:
            return []

        raw = decrypt(self.password, text_blob)
        if raw is None:
            raise ValueError("Invalid password")

        lines = raw.decode('utf-8', errors="replace").splitlines()
        return [Message.parse(line) for line in lines if line.strip()]

    def fetch_new(self) -> list[Message]:
        messages = self.load_messages()
        new = messages[self.seen:]
        self.seen = len(messages)
        return new

    def send(self, text: str) -> Message:
        messages = self.load_messages()
        msg = Message(
            author=self.author,
            text=text,
            timestamp=datetime.now().strftime(r"%Y-%m-%d %H:%M:%S"),
        )
        messages.append(msg)
        payload = "\n".join(m.serialize() for m in messages).encode('utf-8')

        self.storage.put(self.LOG_PATH, encrypt(self.password, payload), "msg")
        self.seen = len(messages)
        return msg

    def run(self) -> None:
        print(f"Chat as a {self.author}. /quit — exit.")
        while True:
            for msg in self.fetch_new():
                print(msg.format())
            try:
                text = input("> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if text == "/quit":
                break
            if not text:
                continue
            self.send(text)


def setup() -> None:
    repo = input("repo (user/name): ").strip()
    token = input("github token: ").strip()
    password = input("password: ").strip()

    storage = GithubStorage(repo, token)

    storage.put(ChatSession.SECRET_PATH, encrypt(password, token.encode('utf-8')), "init secret")
    storage.put(ChatSession.CHECK_PATH, encrypt(password, ChatSession.CHECK_VALUE), "init check")
    storage.put(ChatSession.LOG_PATH, encrypt(password, b""), "init log")
    print("Success")


def login(repo, password, author, save) -> ChatSession | None:
    anon = GithubStorage(repo)
    check_text = anon.get(ChatSession.CHECK_PATH)

    if check_text is None:
        print("check.txt not exists")
        return None

    decrypted = decrypt(password, check_text)
    if decrypted != ChatSession.CHECK_VALUE:
        print("Invalid password")
        return None

    secret_text = anon.get(ChatSession.SECRET_PATH)
    if secret_text is None:
        print("secret.txt not exists")
        return None

    token_raw = decrypt(password, secret_text)
    if token_raw is None:
        print("Invalid token")
        return None

    if save == "1":
        with open("cache.json", "w") as f:
            json.dump({"repo": repo, "password": password, "author": author}, f)

    storage = GithubStorage(repo, token_raw.decode('utf-8'))
    return ChatSession(storage, password, author)

def flet_main(page: ft.Page):
    page.title = "GitChat"
    page.theme_mode = ft.ThemeMode.DARK
    page.padding = 16

    state: dict = {"session": None, "stop": False}

    repo_field = ft.TextField(label="Репозиторий (user/name)", width=360)
    pass_field = ft.TextField(label="Пароль", password=True, can_reveal_password=True, width=360)
    name_field = ft.TextField(label="Твоё имя", width=360)
    token_field = ft.TextField(
        label="GitHub token (только для setup)",
        password=True, can_reveal_password=True, width=360,
    )
    status = ft.Text("", color=ft.Colors.RED_300)

    def do_setup(e):
        try:
            repo = repo_field.value.strip()
            token = token_field.value.strip()
            password = pass_field.value
            storage = GithubStorage(repo, token)
            storage.put(ChatSession.SECRET_PATH, encrypt(password, token.encode('utf-8')), "init secret")
            storage.put(ChatSession.CHECK_PATH, encrypt(password, ChatSession.CHECK_VALUE), "init check")
            storage.put(ChatSession.LOG_PATH, encrypt(password, b""), "init log")
            status.value = "Success. Теперь войди."
            status.color = ft.Colors.GREEN_300
        except Exception as ex:
            status.value = f"Ошибка setup: {ex}"
            status.color = ft.Colors.RED_300
        page.update()

    def do_login(e):
        try:
            repo = repo_field.value.strip()
            password = pass_field.value
            author = name_field.value.strip() or "anon"

            anon = GithubStorage(repo)
            check_text = anon.get(ChatSession.CHECK_PATH)
            if check_text is None:
                raise ValueError("check.txt not exists")
            if decrypt(password, check_text) != ChatSession.CHECK_VALUE:
                raise ValueError("Invalid password")
            secret_text = anon.get(ChatSession.SECRET_PATH)
            if secret_text is None:
                raise ValueError("secret.txt not exists")
            token_raw = decrypt(password, secret_text)
            if token_raw is None:
                raise ValueError("Invalid token")

            storage = GithubStorage(repo, token_raw.decode('utf-8'))
            state["session"] = ChatSession(storage, password, author)
        except Exception as ex:
            status.value = f"Ошибка входа: {ex}"
            status.color = ft.Colors.RED_300
            page.update()
            return
        show_chat()

    login_view = ft.Column(
        [
            ft.Text("GitChat — вход", size=24, weight=ft.FontWeight.BOLD),
            repo_field,
            pass_field,
            name_field,
            token_field,
            ft.Row([
                ft.OutlinedButton("Войти", on_click=do_login),
                ft.OutlinedButton("Setup репозитория", on_click=do_setup),
            ]),
            status,
        ],
        spacing=12,
    )

    messages_view = ft.ListView(expand=True, spacing=6, auto_scroll=True)
    input_field = ft.TextField(hint_text="Сообщение...", expand=True)
    chat_status = ft.Text("", size=12, color=ft.Colors.GREY_400)

    def add_msg(msg: Message):
        messages_view.controls.append(ft.Text(msg.format(), selectable=True, size=14))

    def refresh(_=None):
        session = state["session"]
        if not session:
            return
        try:
            for msg in session.fetch_new():
                add_msg(msg)
            page.update()
        except Exception as ex:
            chat_status.value = f"Ошибка обновления: {ex}"
            page.update()

    def send_msg(e):
        session = state["session"]
        text = input_field.value.strip()
        if not session or not text:
            return
        input_field.value = ""
        try:
            add_msg(session.send(text))
            page.update()
        except Exception as ex:
            chat_status.value = f"Ошибка отправки: {ex}"
            page.update()

    def poll_loop():
        while not state["stop"]:
            refresh()
            threading.Event().wait(POLL_SECONDS)

    def show_chat():
        page.clean()
        page.add(
            ft.Row([
                ft.Text("GitChat", size=20, weight=ft.FontWeight.BOLD),
                ft.TextButton("Выйти", on_click=lambda e: page.clean()),
            ], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            messages_view,
            chat_status,
            ft.Row([input_field, ft.IconButton(icon=ft.Icons.SEND, on_click=send_msg)]),
        )
        refresh()
        threading.Thread(target=poll_loop, daemon=True).start()

    page.add(login_view)


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "gui"
    if mode == "setup":
        setup()
    elif mode == "login":
        repo = input("repo (user/name):\n").strip()
        password = input("password:\n").strip()
        author = input("your name:\n").strip()
        save = input("save the input (0/1)?:\n")
        session = login(repo, password, author, save)
        if session:
            session.run()
    elif mode == "cache":
        if not os.path.exists("cache.json"):
            print("No cache.")
            return
        with open("cache.json", "r") as f:
            data = json.load(f)
        session = login(data["repo"], data["password"], data["author"], False)
        if session:
            session.run()
    else:
        ft.run(flet_main)


if __name__ == "__main__":
    main()
