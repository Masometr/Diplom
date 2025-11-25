import hashlib
import os
import json
import datetime
import socket
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog


# -------------------------------------------------
# ШЛЯХИ ДО ФАЙЛІВ ДАНИХ
# -------------------------------------------------
USERS_FILE = "users_db.json"
MESSAGES_FILE = "messages_db.json"
SECURITY_LOG_FILE = "security_log.json"


# -------------------------------------------------
# СЛУЖЕБНЫЕ ФУНКЦИИ
# -------------------------------------------------
def now_iso() -> str:
    """Повертає поточний час у форматі ISO (до секунд) для логування."""
    return datetime.datetime.now().isoformat(timespec="seconds")


def get_client_ip() -> str:
    """
    Автоматично визначає IP-адресу клієнта.
    Якщо щось пішло не так – повертає 127.0.0.1.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Нікуди реально не підключаємося – просто використовуємо для отримання IP
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def load_json(path: str, default):
    """
    Завантаження JSON з файлу або повернення дефолтного значення
    у разі відсутності файлу чи помилки читання.
    """
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path: str, data) -> None:
    """Збереження структури даних у файл у форматі JSON."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


# -------------------------------------------------
# ЖУРНАЛ ПОДІЙ БЕЗПЕКИ
# -------------------------------------------------
class SecurityLogger:
    """
    Журнал подій безпеки.
    Зберігає події у вигляді записів з полями:
    - time: час події,
    - event_type: тип події (LOGIN_SUCCESS, LOGIN_FAIL, REGISTER тощо),
    - username: імʼя користувача (може бути None),
    - details: текстовий опис,
    - risk_score, risk_level: показник та рівень ризику (за потреби).
    """

    def __init__(self, path: str):
        self.path = path
        self._data = load_json(path, [])

    def log(
        self,
        event_type: str,
        username: Optional[str],
        details: str,
        risk_score: Optional[float] = None,
        risk_level: Optional[str] = None,
    ) -> None:
        entry = {
            "time": now_iso(),
            "event_type": event_type,
            "username": username,
            "details": details,
            "risk_score": risk_score,
            "risk_level": risk_level,
        }
        self._data.append(entry)
        save_json(self.path, self._data)

    def get_events(self) -> List[Dict]:
        """Повертає копію списку всіх подій журналу."""
        return list(self._data)


# -------------------------------------------------
# МОДУЛЬ ОЦІНКИ РИЗИКУ
# -------------------------------------------------
@dataclass
class RiskConfig:
    """Конфігурація ваг для моделі ризику."""
    base_risk: float = 1.0
    weight_failed: float = 2.0
    weight_time: float = 2.0
    weight_suspicious_ip: float = 3.0
    threshold_low: float = 4.0
    threshold_medium: float = 8.0


class RiskEngine:
    """
    Модуль оцінки ризиків при авторизації.
    Використовує просту адитивну модель:
      R = R0 + wF * F + wT * T + wS * S,
    де F - кількість невдалих спроб, T - нічний час, S - підозрілий IP.
    """

    def __init__(self, suspicious_ips: Optional[List[str]] = None, config: Optional[RiskConfig] = None):
        self.suspicious_ips = set(suspicious_ips or [])
        self.config = config or RiskConfig()

    def classify(self, score: float) -> str:
        """Перетворює числовий показник ризику на рівень LOW/MEDIUM/HIGH."""
        if score < self.config.threshold_low:
            return "LOW"
        elif score < self.config.threshold_medium:
            return "MEDIUM"
        return "HIGH"

    def assess_login(self, username: str, ip: str, failed_attempts: int) -> Tuple[float, str]:
        """
        Оцінює ризик спроби входу, враховуючи:
        - кількість невдалих спроб входу підряд,
        - нічний час (до 7:00 та після 23:00),
        - належність IP до списку підозрілих.
        """
        score = self.config.base_risk

        # 1) Кожна невдала спроба підвищує ризик
        score += self.config.weight_failed * failed_attempts

        # 2) Нічний вхід – додатковий ризик
        hour = datetime.datetime.now().hour
        is_night = hour < 7 or hour > 23
        if is_night:
            score += self.config.weight_time

        # 3) Підозрілий IP
        if ip in self.suspicious_ips:
            score += self.config.weight_suspicious_ip

        level = self.classify(score)
        return score, level


# -------------------------------------------------
# СХОВИЩЕ КОРИСТУВАЧІВ
# -------------------------------------------------
class UserStore:
    """
    Сховище користувачів з хешуванням паролів і унікальною сіллю.
    Зберігає дані у JSON-файлі у форматі:
    {
      "username": {
          "salt": "...",
          "pwd_hash": "...",
          "role": "admin"|"user"|"guest",
          "failed_attempts": int,
          "last_login_ip": "x.x.x.x" | null,
          "created_at": "ISO-час"
      },
      ...
    }
    """

    def __init__(self, path: str):
        self.path = path
        self._users: Dict[str, Dict] = load_json(path, {})

    def save(self) -> None:
        save_json(self.path, self._users)

    def _generate_salt(self) -> str:
        return os.urandom(16).hex()

    def _hash_password(self, password: str, salt: str) -> str:
        return hashlib.sha256((password + salt).encode("utf-8")).hexdigest()

    def create_user(self, username: str, password: str, role: str = "user") -> bool:
        """Створення нового користувача. Повертає False, якщо логін уже зайнятий."""
        if username in self._users:
            return False
        salt = self._generate_salt()
        pwd_hash = self._hash_password(password, salt)
        self._users[username] = {
            "salt": salt,
            "pwd_hash": pwd_hash,
            "role": role,
            "failed_attempts": 0,
            "last_login_ip": None,
            "created_at": now_iso(),
        }
        self.save()
        return True

    def verify_password(self, username: str, password: str) -> bool:
        """Перевірка правильності пароля для наявного користувача."""
        user = self._users.get(username)
        if not user:
            return False
        salt = user["salt"]
        expected = user["pwd_hash"]
        return self._hash_password(password, salt) == expected

    def exists(self, username: str) -> bool:
        return username in self._users

    def get_role(self, username: str) -> Optional[str]:
        user = self._users.get(username)
        if not user:
            return None
        return user.get("role")

    def set_role(self, username: str, role: str) -> bool:
        if username not in self._users:
            return False
        self._users[username]["role"] = role
        self.save()
        return True

    def increment_failed(self, username: str) -> None:
        if username in self._users:
            self._users[username]["failed_attempts"] = (
                self._users[username].get("failed_attempts", 0) + 1
            )
            self.save()

    def reset_failed(self, username: str) -> None:
        if username in self._users:
            self._users[username]["failed_attempts"] = 0
            self.save()

    def set_last_login_ip(self, username: str, ip: str) -> None:
        if username in self._users:
            self._users[username]["last_login_ip"] = ip
            self.save()

    def get_failed_attempts(self, username: str) -> int:
        user = self._users.get(username)
        if not user:
            return 0
        return user.get("failed_attempts", 0)

    def all_users(self) -> Dict[str, Dict]:
        """Повертає копію словника всіх користувачів."""
        return dict(self._users)


# -------------------------------------------------
# СХОВИЩЕ ПОВІДОМЛЕНЬ
# -------------------------------------------------
class MessageStore:
    """
    Сховище повідомлень "користувач-користувач".
    Повідомлення мають поля: time, sender, recipient, text.
    """

    def __init__(self, path: str):
        self.path = path
        self._messages: List[Dict] = load_json(path, [])

    def save(self) -> None:
        save_json(self.path, self._messages)

    def send_message(self, sender: str, recipient: str, text: str) -> None:
        msg = {
            "time": now_iso(),
            "sender": sender,
            "recipient": recipient,
            "text": text,
        }
        self._messages.append(msg)
        self.save()

    def inbox_for(self, username: str) -> List[Dict]:
        return [m for m in self._messages if m["recipient"] == username]

    def outbox_for(self, username: str) -> List[Dict]:
        return [m for m in self._messages if m["sender"] == username]


# -------------------------------------------------
# ПІДСИСТЕМА АВТОРИЗАЦІЇ
# -------------------------------------------------
class AuthSystem:
    """
    Підсистема авторизації користувачів з оцінкою ризику входу.
    Інкапсулює логіку:
    - реєстрації,
    - авторизації,
    - ведення сесій,
    - блокування при високому ризику.
    """

    def __init__(self, user_store: UserStore, risk_engine: RiskEngine, logger: SecurityLogger):
        self.users = user_store
        self.risk_engine = risk_engine
        self.logger = logger
        self.sessions: Dict[str, Dict] = {}

        # Створити адміністратора за замовчуванням, якщо його ще нема
        if not self.users.exists("admin"):
            self.users.create_user("admin", "admin123", "admin")
            self.logger.log(
                "INIT",
                "admin",
                "Створено адміністративний обліковий запис за замовчуванням",
            )

    def register(self, username: str, password: str) -> bool:
        """Неінтерактивна реєстрація користувача (для GUI)."""
        if self.users.exists(username):
            return False
        created = self.users.create_user(username, password, "user")
        if created:
            self.logger.log("REGISTER", username, "Реєстрація нового користувача")
        return created

    def login(self, username: str, password: str, ip: str) -> Optional[str]:
        """
        Спроба авторизації.
        Повертає ідентифікатор сесії при успіху або None при невдачі/блокуванні.
        """
        if not self.users.exists(username):
            self.logger.log("LOGIN_FAIL", username, f"Спроба входу з неіснуючим логіном з IP {ip}")
            return None

        failed_before = self.users.get_failed_attempts(username)
        score, level = self.risk_engine.assess_login(username, ip, failed_before)
        self.logger.log(
            "LOGIN_RISK",
            username,
            f"Попередня оцінка ризику входу (до перевірки пароля) з IP {ip}",
            risk_score=score,
            risk_level=level,
        )

        if level == "HIGH" and failed_before >= 3:
            self.logger.log(
                "LOGIN_BLOCKED",
                username,
                f"Відмова у вході через високий ризик з IP {ip}",
                risk_score=score,
                risk_level=level,
            )
            return None

        if self.users.verify_password(username, password):
            self.users.reset_failed(username)
            self.users.set_last_login_ip(username, ip)
            session_id = os.urandom(8).hex()
            self.sessions[session_id] = {
                "username": username,
                "login_time": now_iso(),
                "ip": ip,
            }
            self.logger.log(
                "LOGIN_SUCCESS",
                username,
                f"Успішний вхід з IP {ip}",
                risk_score=score,
                risk_level=level,
            )
            return session_id
        else:
            self.users.increment_failed(username)
            failed_now = self.users.get_failed_attempts(username)
            self.logger.log(
                "LOGIN_FAIL",
                username,
                f"Невдала спроба входу з IP {ip}, кількість поспіль: {failed_now}",
            )
            return None

    def logout(self, session_id: str) -> None:
        """Завершення сесії користувача."""
        session = self.sessions.pop(session_id, None)
        if session:
            username = session["username"]
            self.logger.log(
                "LOGOUT",
                username,
                f"Користувач вийшов із системи (IP {session['ip']})",
            )

    def get_username(self, session_id: str) -> Optional[str]:
        """Повертає імʼя користувача за ідентифікатором сесії."""
        sess = self.sessions.get(session_id)
        if not sess:
            return None
        return sess["username"]


# -------------------------------------------------
# ЯДРО ЗАСТОСУНКУ (БЕЗ GUI)
# -------------------------------------------------
class MessengerApp:
    """
    Головний клас застосунку (логіка без GUI):
    система обміну повідомленнями з оцінкою ризиків при авторизації.
    """

    def __init__(self):
        self.logger = SecurityLogger(SECURITY_LOG_FILE)
        self.users = UserStore(USERS_FILE)
        self.risk_engine = RiskEngine(suspicious_ips=["10.0.0.66"])
        self.auth = AuthSystem(self.users, self.risk_engine, self.logger)
        self.messages = MessageStore(MESSAGES_FILE)
        self.current_session: Optional[str] = None

        self.roles_permissions = {
            "admin": {"send", "inbox", "outbox", "users", "logs", "setrole"},
            "user": {"send", "inbox", "outbox"},
            "guest": set(),
        }

    def current_user(self) -> Optional[str]:
        if not self.current_session:
            return None
        return self.auth.get_username(self.current_session)

    def has_permission(self, action: str) -> bool:
        username = self.current_user()
        if not username:
            return False
        role = self.users.get_role(username)
        perms = self.roles_permissions.get(role or "guest", set())
        return action in perms


# -------------------------------------------------
# TKINTER GUI
# -------------------------------------------------
class MessengerGUI:
    """
    Графічний інтерфейс для MessengerApp.
    """

    def __init__(self, root: tk.Tk, app: MessengerApp):
        self.root = root
        self.app = app

        self.root.title("📨 Система обміну повідомленнями з оцінкою ризиків")
        self.root.geometry("900x600")
        self.root.minsize(800, 500)
        self.root.configure(bg="#e6ecf7")

        # Стиль (світла тема)
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Card.TFrame", background="#f7f7fb")
        style.configure("Main.TFrame", background="#ffffff")
        style.configure("TLabel", background="#f7f7fb", foreground="#222222")
        style.configure(
            "Header.TLabel",
            background="#f7f7fb",
            foreground="#222222",
            font=("Segoe UI", 16, "bold"),
        )
        style.configure("Status.TLabel", background="#dde4f4", foreground="#222222")
        style.configure("Big.TButton", padding=8)

        self.card_frame = None
        self.login_frame = None
        self.register_frame = None
        self.main_frame = None

        # Статус-бар
        self.status_bar = ttk.Label(
            self.root, text="Режим: вхід", anchor="w", style="Status.TLabel"
        )
        self.status_bar.pack(side="bottom", fill="x")

        self._build_card()
        self._switch_to_login()

    def _set_status(self, text: str):
        self.status_bar.config(text=text)

    # ----------------------------
    # Карточка логин/регистрация
    # ----------------------------
    def _build_card(self):
        self.card_frame = ttk.Frame(self.root, style="Card.TFrame", padding=20)
        self.card_frame.pack(expand=True, fill="both")

        top = ttk.Frame(self.card_frame, style="Card.TFrame")
        top.pack(side="top", fill="x", pady=(0, 20))

        title = ttk.Label(
            top,
            text="📨 Система обміну повідомленнями\nз оцінкою ризиків при авторизації",
            style="Header.TLabel",
            justify="center",
        )
        title.pack(side="top", pady=10)

        switch_frame = ttk.Frame(self.card_frame, style="Card.TFrame")
        switch_frame.pack(side="top", pady=(0, 10))

        self.login_tab_btn = ttk.Button(
            switch_frame,
            text="🔑 Вхід",
            style="Big.TButton",
            command=self._switch_to_login,
        )
        self.login_tab_btn.pack(side="left", padx=5)

        self.register_tab_btn = ttk.Button(
            switch_frame,
            text="🆕 Реєстрація",
            style="Big.TButton",
            command=self._switch_to_register,
        )
        self.register_tab_btn.pack(side="left", padx=5)

        forms_container = ttk.Frame(self.card_frame, style="Card.TFrame")
        forms_container.pack(expand=True)

        # ЛОГІН
        self.login_frame = ttk.Frame(forms_container, style="Card.TFrame", padding=20)

        ttk.Label(self.login_frame, text="Логін:").grid(row=0, column=0, sticky="e", pady=5, padx=5)
        self.login_username_entry = ttk.Entry(self.login_frame, width=30)
        self.login_username_entry.grid(row=0, column=1, sticky="w", pady=5, padx=5)

        ttk.Label(self.login_frame, text="Пароль:").grid(row=1, column=0, sticky="e", pady=5, padx=5)
        self.login_password_entry = ttk.Entry(self.login_frame, width=30, show="*")
        self.login_password_entry.grid(row=1, column=1, sticky="w", pady=5, padx=5)

        login_btn = ttk.Button(
            self.login_frame,
            text="🔓 Увійти",
            style="Big.TButton",
            command=self._handle_login,
        )
        login_btn.grid(row=2, column=0, columnspan=2, pady=15)

        # РЕЄСТРАЦІЯ
        self.register_frame = ttk.Frame(forms_container, style="Card.TFrame", padding=20)

        ttk.Label(self.register_frame, text="Новий логін:").grid(
            row=0, column=0, sticky="e", pady=5, padx=5
        )
        self.reg_username_entry = ttk.Entry(self.register_frame, width=30)
        self.reg_username_entry.grid(row=0, column=1, sticky="w", pady=5, padx=5)

        ttk.Label(self.register_frame, text="Пароль:").grid(
            row=1, column=0, sticky="e", pady=5, padx=5
        )
        self.reg_password_entry = ttk.Entry(self.register_frame, width=30, show="*")
        self.reg_password_entry.grid(row=1, column=1, sticky="w", pady=5, padx=5)

        ttk.Label(self.register_frame, text="Повтор пароля:").grid(
            row=2, column=0, sticky="e", pady=5, padx=5
        )
        self.reg_password2_entry = ttk.Entry(self.register_frame, width=30, show="*")
        self.reg_password2_entry.grid(row=2, column=1, sticky="w", pady=5, padx=5)

        reg_btn = ttk.Button(
            self.register_frame,
            text="✅ Зареєструвати",
            style="Big.TButton",
            command=self._handle_register,
        )
        reg_btn.grid(row=3, column=0, columnspan=2, pady=15)

    def _switch_to_login(self):
        self.register_frame.pack_forget()
        self.login_frame.pack()
        self._set_status("Режим: вхід")

    def _switch_to_register(self):
        self.login_frame.pack_forget()
        self.register_frame.pack()
        self._set_status("Режим: реєстрація")

    # ----------------------------
    # Обработка логина/регистрации
    # ----------------------------
    def _handle_register(self):
        username = self.reg_username_entry.get().strip()
        pwd1 = self.reg_password_entry.get().strip()
        pwd2 = self.reg_password2_entry.get().strip()

        if not username or not pwd1:
            messagebox.showerror("Помилка", "Логін і пароль не можуть бути порожніми.")
            return
        if len(pwd1) < 8:
            messagebox.showerror("Помилка", "Пароль має містити не менше 8 символів.")
            return
        if pwd1 != pwd2:
            messagebox.showerror("Помилка", "Паролі не співпадають.")
            return

        ok = self.app.auth.register(username, pwd1)
        if not ok:
            messagebox.showerror("Помилка", "Користувач із таким логіном вже існує.")
        else:
            messagebox.showinfo("Успіх", f"🎉 Користувача '{username}' зареєстровано.")
            self._switch_to_login()
            self.login_username_entry.delete(0, tk.END)
            self.login_username_entry.insert(0, username)

    def _handle_login(self):
        username = self.login_username_entry.get().strip()
        password = self.login_password_entry.get().strip()

        if not username or not password:
            messagebox.showerror("Помилка", "Введіть логін і пароль.")
            return

        ip = get_client_ip()
        sess = self.app.auth.login(username, password, ip)
        if sess:
            self.app.current_session = sess
            self._open_main_area(username, ip)
        else:
            messagebox.showerror("Помилка", "Вхід не виконано. Перевірте логін/пароль або ризик.")

    # ----------------------------
    # Основне вікно після входу
    # ----------------------------
    def _open_main_area(self, username: str, ip: str):
        self.card_frame.pack_forget()

        if self.main_frame is None:
            self._build_main_area()

        role = self.app.users.get_role(username)
        self.user_label.config(text=f"👤 Користувач: {username} (роль: {role}, IP: {ip})")

        is_admin = role == "admin"
        state_admin = tk.NORMAL if is_admin else tk.DISABLED
        for btn in self.admin_buttons:
            btn.config(state=state_admin)

        self.main_frame.pack(expand=True, fill="both")
        self._set_status("Успішний вхід. Головне вікно системи.")

    def _build_main_area(self):
        self.main_frame = ttk.Frame(self.root, style="Main.TFrame", padding=20)

        top = ttk.Frame(self.main_frame, style="Main.TFrame")
        top.pack(side="top", fill="x")

        title = ttk.Label(
            top,
            text="💬 Панель користувача системи обміну повідомленнями",
            style="Header.TLabel",
        )
        title.pack(side="left", pady=10)

        logout_btn = ttk.Button(
            top,
            text="🚪 Вийти із системи",
            command=self._handle_logout,
        )
        logout_btn.pack(side="right", padx=5, pady=10)

        self.user_label = ttk.Label(
            self.main_frame,
            text="Користувач: -",
        )
        self.user_label.pack(anchor="w", pady=(10, 20))

        btn_frame = ttk.Frame(self.main_frame, style="Main.TFrame")
        btn_frame.pack(fill="x")

        send_btn = ttk.Button(
            btn_frame,
            text="✉ Надіслати повідомлення",
            style="Big.TButton",
            command=self._gui_send_message,
        )
        send_btn.grid(row=0, column=0, padx=5, pady=5, sticky="ew")

        inbox_btn = ttk.Button(
            btn_frame,
            text="📥 Переглянути вхідні",
            style="Big.TButton",
            command=self._gui_show_inbox,
        )
        inbox_btn.grid(row=0, column=1, padx=5, pady=5, sticky="ew")

        outbox_btn = ttk.Button(
            btn_frame,
            text="📤 Переглянути надіслані",
            style="Big.TButton",
            command=self._gui_show_outbox,
        )
        outbox_btn.grid(row=0, column=2, padx=5, pady=5, sticky="ew")

        admin_label = ttk.Label(self.main_frame, text="🛡 Адміністративні функції:")
        admin_label.pack(anchor="w", pady=(30, 5))

        admin_frame = ttk.Frame(self.main_frame, style="Main.TFrame")
        admin_frame.pack(fill="x")

        btn_users = ttk.Button(
            admin_frame,
            text="👥 Список користувачів",
            style="Big.TButton",
            command=self._gui_show_users,
        )
        btn_users.grid(row=0, column=0, padx=5, pady=5, sticky="ew")

        btn_logs = ttk.Button(
            admin_frame,
            text="📊 Журнал подій безпеки",
            style="Big.TButton",
            command=self._gui_show_logs,
        )
        btn_logs.grid(row=0, column=1, padx=5, pady=5, sticky="ew")

        btn_role = ttk.Button(
            admin_frame,
            text="🛠 Змінити роль користувача",
            style="Big.TButton",
            command=self._gui_change_role,
        )
        btn_role.grid(row=0, column=2, padx=5, pady=5, sticky="ew")

        self.admin_buttons = [btn_users, btn_logs, btn_role]

        self.output_text = tk.Text(
            self.main_frame,
            height=15,
            bg="#ffffff",
            fg="#111111",
            insertbackground="#000000",
        )
        self.output_text.pack(fill="both", expand=True, pady=(20, 0))

    # ----------------------------
    # Действия в главном окне
    # ----------------------------
    def _handle_logout(self):
        if self.app.current_session:
            self.app.auth.logout(self.app.current_session)
            self.app.current_session = None
        if self.main_frame:
            self.main_frame.pack_forget()
        self.card_frame.pack(expand=True, fill="both")
        self._switch_to_login()
        self._set_status("Користувач вийшов із системи.")

    def _gui_send_message(self):
        if not self.app.has_permission("send"):
            messagebox.showerror("Помилка", "Недостатньо прав для надсилання повідомлень.")
            return
        sender = self.app.current_user()
        if not sender:
            messagebox.showerror("Помилка", "Спочатку виконайте вхід.")
            return

        recipient = simpledialog.askstring("Одержувач", "Введіть логін одержувача:", parent=self.root)
        if not recipient:
            return
        if not self.app.users.exists(recipient):
            messagebox.showerror("Помилка", "Одержувача не знайдено.")
            return

        text = simpledialog.askstring("Текст повідомлення", "Введіть текст повідомлення:", parent=self.root)
        if not text:
            return

        self.app.messages.send_message(sender, recipient, text)
        self.app.logger.log("MSG_SEND", sender, f"Надіслано повідомлення користувачу '{recipient}'")
        messagebox.showinfo("Готово", "Повідомлення надіслано.")
        self._append_output(f"[MSG] {sender} -> {recipient}: {text}")

    def _gui_show_inbox(self):
        if not self.app.has_permission("inbox"):
            messagebox.showerror("Помилка", "Недостатньо прав для перегляду вхідних.")
            return
        user = self.app.current_user()
        if not user:
            messagebox.showerror("Помилка", "Спочатку виконайте вхід.")
            return
        inbox = self.app.messages.inbox_for(user)
        if not inbox:
            messagebox.showinfo("Вхідні", "У вас немає вхідних повідомлень.")
            return
        self._append_output(f"--- Вхідні повідомлення для {user} ---")
        for msg in inbox:
            line = f"[{msg['time']}] від {msg['sender']}: {msg['text']}"
            self._append_output(line)

    def _gui_show_outbox(self):
        if not self.app.has_permission("outbox"):
            messagebox.showerror("Помилка", "Недостатньо прав для перегляду надісланих.")
            return
        user = self.app.current_user()
        if not user:
            messagebox.showerror("Помилка", "Спочатку виконайте вхід.")
            return
        outbox = self.app.messages.outbox_for(user)
        if not outbox:
            messagebox.showinfo("Надіслані", "У вас немає надісланих повідомлень.")
            return
        self._append_output(f"--- Надіслані повідомлення від {user} ---")
        for msg in outbox:
            line = f"[{msg['time']}] до {msg['recipient']}: {msg['text']}"
            self._append_output(line)

    def _gui_show_users(self):
        if not self.app.has_permission("users"):
            messagebox.showerror("Помилка", "Недостатньо прав для перегляду користувачів.")
            return
        users = self.app.users.all_users()
        self._append_output("--- Список користувачів ---")
        for u, info in users.items():
            line = (
                f"{u}: роль={info.get('role')}, створено={info.get('created_at')}, "
                f"невдалі спроби={info.get('failed_attempts', 0)}, "
                f"останній IP={info.get('last_login_ip')}"
            )
            self._append_output(line)

    def _gui_show_logs(self):
        if not self.app.has_permission("logs"):
            messagebox.showerror("Помилка", "Недостатньо прав для перегляду журналу безпеки.")
            return
        events = self.app.logger.get_events()
        if not events:
            messagebox.showinfo("Журнал", "Журнал подій порожній.")
            return
        self._append_output("--- Журнал подій безпеки ---")
        for e in events:
            line = (
                f"[{e['time']}] {e['event_type']} ({e['username']}): {e['details']} "
                f"(ризик={e['risk_score']}, рівень={e['risk_level']})"
            )
            self._append_output(line)

    def _gui_change_role(self):
        if not self.app.has_permission("setrole"):
            messagebox.showerror("Помилка", "Недостатньо прав для зміни ролей.")
            return
        target = simpledialog.askstring("Користувач", "Введіть логін користувача:", parent=self.root)
        if not target:
            return
        if not self.app.users.exists(target):
            messagebox.showerror("Помилка", "Користувача не знайдено.")
            return
        new_role = simpledialog.askstring(
            "Нова роль",
            "Введіть нову роль (admin/user/guest):",
            parent=self.root,
        )
        if not new_role:
            return
        new_role = new_role.strip()
        if new_role not in ("admin", "user", "guest"):
            messagebox.showerror("Помилка", "Невідома роль.")
            return
        if self.app.users.set_role(target, new_role):
            current = self.app.current_user()
            self.app.logger.log(
                "ROLE_CHANGE",
                current,
                f"Змінено роль користувача '{target}' на '{new_role}'",
            )
            messagebox.showinfo("Готово", f"Роль користувача {target} змінено на {new_role}.")
            self._append_output(f"[ROLE] {current} змінив роль {target} на {new_role}")
        else:
            messagebox.showerror("Помилка", "Не вдалося змінити роль.")

    def _append_output(self, text: str):
        if not hasattr(self, "output_text") or self.output_text is None:
            return
        self.output_text.insert(tk.END, text + "\n")
        self.output_text.see(tk.END)


# -------------------------------------------------
# ТОЧКА ВХОДУ
# -------------------------------------------------
if __name__ == "__main__":
    core_app = MessengerApp()
    root = tk.Tk()
    gui = MessengerGUI(root, core_app)
    root.mainloop()
