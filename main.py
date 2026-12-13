from __future__ import annotations

import os
import sys, asyncio
import base64, uuid
from dataclasses import dataclass, field
from datetime import datetime
from collections import deque
from functools import partial
import requests, json, time

import flet as ft

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

API = "https://api.github.com"
REFRESH_LIMIT_PER_HOUR = 150

def parse_file_marker(text: str) -> tuple[str, int, str] | None:
    if not text.startswith("FILE-"):
        return None
    name, size, url = text[len("FILE-"):].split("|", 2)
    return name, int(size), url

def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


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

    def get(self, path: str) -> str|int:
        r = requests.get(f"{API}/repos/{self.repo}/contents/{path}", headers=self.headers())
        if r.status_code != 200:
            return r.status_code
        return base64.b64decode(r.json()["content"]).decode('utf-8')

    def put(self, path:str, text_data:str, message:str="upd") -> None:
        url = f"{API}/repos/{self.repo}/contents/{path}"
        r = requests.get(url, headers=self.headers())
        sha = r.json().get("sha") if r.status_code == 200 else None

        body = {
            "message": message,
            "content": base64.b64encode(text_data.encode('utf-8')).decode('utf-8'),
        }
        if sha:
            body["sha"] = sha

        r = requests.put(url, headers=self.headers(), json=body)
        r.raise_for_status()

    def putfile(self, path:str, data:bytes) -> str:
        tag = f"file-{uuid.uuid4().hex[:12]}"

        r = requests.post(f"{API}/repos/{self.repo}/releases", headers=self.headers(), json={
            "tag_name": tag,
            "name": path,
            "body": path,
        })
        r.raise_for_status()
        release = r.json()

        upload_url = release["upload_url"].split("{")[0]
        r = requests.post(
            f"{upload_url}?name={path}",
            headers={**self.headers(), "Content-Type": "application/octet-stream"},
            data=data,
        )
        r.raise_for_status()
        return r.json()["browser_download_url"]

    def getfile(self, path:str) -> bytes:
        r = requests.get(
            f"https://api.github.com/repos/{self.repo}/releases/tags/{path}",
            headers=self.headers(),
        )
        if r.status_code != 200:
            return r.status_code
        assets = r.json().get("assets", [])
        if not assets:
            return 404  

        asset = assets[0]
        r = requests.get(
            asset["url"],
            headers={**self.headers(), "Accept": "application/octet-stream"},
        )
        if r.status_code != 200:
            return r.status_code
        return r.content 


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


@dataclass
class Chat:
    repo: str
    password: str
    login: str
    text: list[Message] = field(default_factory=list)


class ChatSession:
    LOG_PATH = "chat.txt"
    CHECK_PATH = "check.txt"
    SECRET_PATH = "secret.txt"
    CHECK_VALUE = b"CHAT_OK"

    def __init__(self, storage: GithubStorage, chat: Chat, seen: int = 0) -> None:
        self.storage = storage
        self.chat = chat
        self.seen = seen

    def load_messages(self) -> list[Message]:
        text_blob = self.storage.get(self.LOG_PATH)
        if not text_blob:
            return []

        raw = decrypt(self.chat.password, text_blob)
        if raw is None:
            raise ValueError("Invalid password")

        lines = raw.decode('utf-8', errors="replace").splitlines()
        return [Message.parse(line) for line in lines if line.strip()]

    def fetch_new(self) -> list[Message]:
        messages = self.load_messages()
        new = messages[self.seen:]
        self.seen = len(messages)
        return new

    def sendfile(self, name:str, data:bytes) -> Message:
        url = self.storage.putfile(name, encrypt(self.chat.password, data).encode("utf-8"))
        messages = self.load_messages()
        msg = Message(
                author=self.chat.login,
                text=f"FILE-{name}|{len(data)}|{url}",
                timestamp=datetime.now().strftime(r"%Y-%m-%d %H:%M:%S"),
            )
        messages.append(msg)
        payload = "\n".join(m.serialize() for m in messages).encode('utf-8')
        
        self.storage.put(self.LOG_PATH, encrypt(self.chat.password, payload))
        self.chat.text.append(msg)

        self.seen = len(messages)
        return msg

    def send(self, text: str) -> Message:
        messages = self.load_messages()
        msg = Message(
            author=self.chat.login,
            text=text,
            timestamp=datetime.now().strftime(r"%Y-%m-%d %H:%M:%S"),
        )
        messages.append(msg)
        self.chat.text.append(msg)
        payload = "\n".join(m.serialize() for m in messages).encode('utf-8')

        self.storage.put(self.LOG_PATH, encrypt(self.chat.password, payload), "msg")
        self.seen = len(messages)
        return msg

class Config:
    def __init__(self):
        self.data = ft.SharedPreferences()

    async def set(self, **cfg):
        await self.data.set("GitChat.config", json.dumps(cfg))

    async def get(self, key, basic):
        return json.loads(await self.data.get("GitChat.config") or r"{}").get(key, basic)

class FtWindow:
    def __init__(self, page: ft.Page):
        self.page = page

        self.page.window.width = 360
        self.page.window.height = 640
        self.page.window.resizable = False

        self.page.title = "GitChat"
        self.page.theme_mode = ft.ThemeMode.DARK
        self.page.padding = 12

        self.file_picker = ft.FilePicker()
        self.page.services.append(self.file_picker)

        self.state: dict = {
            "session": None,
            "chats": [],                
            "refresh_times": deque(),
        }

        self.chats_list = ft.ListView(expand=True, spacing=2)

        gradient = ft.LinearGradient(
            colors=["#696969", "#1a1a1a"],
            stops=[0.0, 1],
            begin=ft.Alignment.TOP_CENTER,
            end=ft.Alignment.BOTTOM_CENTER
        )

        self.sidebar = ft.Container(
            padding=4,
            gradient=gradient,
            content=ft.Column(
                [
                    ft.Text("Чаты", size=16, weight=ft.FontWeight.BOLD),
                    self.chats_list,
                    ft.Column(
                        [
                            ft.OutlinedButton("Войти", on_click=lambda *a: self.show_join_form(), expand=True),
                            ft.OutlinedButton("Создать", on_click=lambda *a: self.show_create_form(), expand=True),
                        ],
                        spacing=4,
                    ),
                ],
                expand=True,
            ),
        )

        self.center = ft.Container(expand=True, padding=8)

        self.messages_view = ft.ListView(expand=True, spacing=6, auto_scroll=True)
        self.input_field = ft.TextField(hint_text="Сообщение...", expand=True)
        self.chat_status = ft.Text("", size=11, color=ft.Colors.GREY_400)


        self.page.add(
            ft.Column(
                [
                    self.center,
                    self.sidebar,
                ],
                expand=True,
            )
        )

        self.config = Config()
        
        self.page.run_task(self.async_init)

        self.show_join_form()

    async def async_init(self):
        chats = await self.config.get("chats", [])
        for chat in chats:
            self.add_chat(Chat(chat["repo"], chat["password"], chat["login"]), False)

    async def download(self, url: str, name: str):
        path = await self.file_picker.save_file(file_name=name)
        if not path:
            return 

        r = await asyncio.to_thread(requests.get, url)
        r.raise_for_status()
        blob = r.content.decode("utf-8")

        raw = decrypt(self.state["session"].chat.password, blob)
        if raw is None:
            self.chat_status.value = "Не удалось расшифровать файл"
            self.page.update()
            return

        with open(path, "wb") as f:
            f.write(raw)

        self.chat_status.value = f"Сохранено: {path}"
        self.page.update()

    def set_center(self, control: ft.Control) -> None:
        self.center.content = control
        self.page.update()

    def show_join_form(self) -> None:
        repo = ft.TextField(label="Репозиторий (user/name)", expand=True)
        password = ft.TextField(label="Пароль", password=True, can_reveal_password=True, expand=True)
        name = ft.TextField(label="Твоё имя", expand=True)
        status = ft.Text("", color=ft.Colors.RED_300, size=12)

        def on_join(e):
            try:
                chat = self._do_join(repo.value.strip(), password.value, name.value.strip())
            except Exception as ex:
                status.value = f"Ошибка входа: {ex}"
                self.page.update()
                return
            self.add_chat(chat)
            self.open_chat(chat)

        self.set_center(
            ft.Column(
                [
                    ft.Text("Войти в чат", size=18, weight=ft.FontWeight.BOLD),
                    repo, password, name,
                    ft.Button("Войти", on_click=on_join),
                    status,
                    ft.Container(expand=True)
                ]
            )
        )

    def show_create_form(self) -> None:
        repo = ft.TextField(label="Репозиторий (user/name)", expand=True)
        token = ft.TextField(label="GitHub token", password=True, can_reveal_password=True, expand=True)
        password = ft.TextField(label="Пароль", password=True, can_reveal_password=True, expand=True)
        name = ft.TextField(label="Твоё имя", expand=True)
        status = ft.Text("", color=ft.Colors.RED_300, size=12)

        def on_create(e):
            try:
                chat = self.setup(
                    repo.value.strip(),
                    token.value.strip(),
                    password.value,
                    name.value.strip()
                )
            except Exception as ex:
                status.value = f"Ошибка создания: {ex}"
                self.page.update()
                return
            status.value = "Создано!"
            self.add_chat(chat)
            self.open_chat(chat)

        self.set_center(
            ft.Column(
                [
                    ft.Text("Создать чат", size=18, weight=ft.FontWeight.BOLD),
                    repo, token, password, name,
                    ft.Button("Создать", on_click=on_create),
                    status,
                    ft.Container(expand=True)
                ]
            )
        )

    def show_chat(self) -> None:
        self.set_center(
            ft.Column(
                [
                    self.messages_view,
                    self.chat_status,
                    ft.Row(
                        [
                            self.input_field,
                            ft.IconButton(icon=ft.Icons.SEND, on_click=self.send_msg),
                            ft.IconButton(icon=ft.Icons.ATTACH_FILE, on_click=self.pick_file),
                            ft.IconButton(icon=ft.Icons.REFRESH, on_click=self.refresh),
                        ]
                    ),
                ],
                expand=True,
            )
        )

    def setup(self, repo: str, token: str, password: str, login: str) -> Chat:
        storage = GithubStorage(repo, token)
        storage.put(ChatSession.SECRET_PATH, encrypt(password, token.encode('utf-8')), "init secret")
        storage.put(ChatSession.CHECK_PATH, encrypt(password, ChatSession.CHECK_VALUE), "init check")
        storage.put(ChatSession.LOG_PATH, encrypt(password, b""), "init log")
        return Chat(repo=repo, password=password, login=login)

    async def pick_file(self, e):
        files = await self.file_picker.pick_files(
            allow_multiple=False,
            with_data=True,        
        )
        if not files:
            return
        f = files[0]
        data = f.bytes or (open(f.path, "rb").read() if f.path else b"")
        if not data:
            self.chat_status.value = "Не удалось прочитать файл"
            self.page.update()
            return
        self.page.run_task(self._upload_and_send, f.name, data)

    async def _upload_and_send(self, name: str, data: bytes):
        self.chat_status.value = f"Загрузка {name}..."
        self.page.update()
        try:
            msg = await asyncio.to_thread(self.state["session"].sendfile, name, data)
            self.add_msg(msg)
            self.chat_status.value = "Отправлено"
        except Exception as ex:
            self.chat_status.value = f"Ошибка загрузки: {ex}"
        self.page.update()

    def _do_join(self, repo: str, password: str, login: str) -> Chat:
        anon = GithubStorage(repo)
        check_text = anon.get(ChatSession.CHECK_PATH)
        if check_text == 404:
            raise ValueError("The group does not exist.")
        if check_text == 403:
            raise ValueError("The rate limit has been exceeded.")
        if decrypt(password, check_text) != ChatSession.CHECK_VALUE:
            raise ValueError("Invalid password")
        secret_text = anon.get(ChatSession.SECRET_PATH)
        if secret_text is None:
            raise ValueError("secret.txt not exists")
        token_raw = decrypt(password, secret_text)
        if token_raw is None:
            raise ValueError("Invalid token")
        return Chat(repo=repo, password=password, login=login)

    def _build_session(self, chat: Chat) -> ChatSession:
        anon = GithubStorage(chat.repo)
        secret_text = anon.get(ChatSession.SECRET_PATH)
        if secret_text == 404:
            raise ValueError("The group does not exist.")
        if secret_text == 403:
            raise ValueError("The rate limit has been exceeded.")
        token_raw = decrypt(chat.password, secret_text)
        if token_raw is None:
            raise ValueError("Invalid token.")
        storage = GithubStorage(chat.repo, token_raw.decode('utf-8'))
        return ChatSession(storage, chat)

    def add_chat(self, chat:Chat, save:bool=True) -> None:
        if any(c.repo == chat.repo for c in self.state["chats"]):
            return
        self.state["chats"].append(chat)
        self.chats_list.controls.append(
            ft.TextButton(
                content=chat.repo,
                on_click=lambda e, c=chat: self.open_chat(c),
            )
        )
        self.page.update()

        if save:
            data = []
            for chat in self.state["chats"]:
                data.append({"repo": chat.repo, "password": chat.password, "login": chat.login})
            self.page.run_task(partial(self.config.set, chats = data))

    def open_chat(self, chat: Chat) -> None:
        try:
            session = self._build_session(chat)
        except Exception as ex:
            self.chat_status.value = f"Ошибка открытия: {ex}"
            self.page.update()
            return

        self.messages_view.controls.clear()
        self.chat_status.value = ""
        self.input_field.value = ""
        self.state["session"] = session
        self.state["refresh_times"].clear()
        self.show_chat()
        self.refresh()

    def refresh(self, *a) -> None:
        session: ChatSession | None = self.state["session"]
        if not session:
            return

        now = time.time()
        times: deque = self.state["refresh_times"]
        while times and now - times[0] > 3600:
            times.popleft()

        if len(times) >= REFRESH_LIMIT_PER_HOUR:
            self.chat_status.value = f"Лимит обновлений"
            self.page.update()
            return

        try:
            for msg in session.fetch_new():
                self.add_msg(msg)
            times.append(now)
            self.page.update()
        except Exception as ex:
            self.chat_status.value = f"Ошибка обновления: {ex}"
            self.page.update()

    def add_msg(self, msg: Message) -> None:
        parsed = parse_file_marker(msg.text)
        print(parsed)
        if parsed:
            name, size, url = parsed
            self.messages_view.controls.append(self._file_card(msg.author, name, size, url))
        else:
            self.messages_view.controls.append(
                ft.Text(msg.format(), selectable=True, size=13)
            )

    def _file_card(self, author: str, name: str, size: int, url: str) -> ft.Control:
        return ft.Container(
            content=ft.Column([
                ft.Text(f"{author} · файл", size=11, color=ft.Colors.GREY_400),
                ft.TextButton(
                    content=ft.Row([
                        ft.Icon(ft.Icons.INSERT_DRIVE_FILE, size=20),
                        ft.Column([
                            ft.Text(name, size=13, weight=ft.FontWeight.BOLD),
                            ft.Text(_human_size(size), size=11, color=ft.Colors.GREY_400),
                        ], spacing=0, expand=True),
                        ft.Icon(ft.Icons.DOWNLOAD, size=18),
                    ], spacing=8),
                    on_click=lambda *a, u=url, n=name: self.download(u, n),
                ),
            ], spacing=2),
            padding=8,
            border_radius=8,
            bgcolor=ft.Colors.with_opacity(0.08, ft.Colors.BLUE),
        )

    def send_msg(self, e) -> None:
        session: ChatSession | None = self.state["session"]
        text = self.input_field.value.strip()
        if not session or not text:
            return
        self.input_field.value = ""
        try:
            self.add_msg(session.send(text))
            self.page.update()
        except Exception as ex:
            self.chat_status.value = f"Ошибка отправки: {ex}"
            self.page.update()

ft.run(FtWindow)
