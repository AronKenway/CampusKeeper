import ctypes
import json
import os
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime


APP_NAME = "CampusKeeper"
STORE_MAGIC = b"CKP1"
STORE_ENTROPY = b"CampusKeeper.AccountPool.v1"


def get_app_data_dir() -> str:
    root = os.getenv("LOCALAPPDATA") or os.path.expanduser("~")
    path = os.path.join(root, APP_NAME)
    os.makedirs(path, exist_ok=True)
    return path


class DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_ulong),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _make_blob(data: bytes):
    buffer = ctypes.create_string_buffer(data or b"\0", max(1, len(data)))
    blob = DataBlob(
        len(data),
        ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)),
    )
    return blob, buffer


_crypt32 = None
_kernel32 = None


def _win_dpapi():
    global _crypt32, _kernel32
    if _crypt32 is None or _kernel32 is None:
        crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(DataBlob),
            ctypes.c_wchar_p,
            ctypes.POINTER(DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(DataBlob),
        ]
        crypt32.CryptProtectData.restype = ctypes.c_int
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(DataBlob),
            ctypes.POINTER(ctypes.c_wchar_p),
            ctypes.POINTER(DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(DataBlob),
        ]
        crypt32.CryptUnprotectData.restype = ctypes.c_int
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        _crypt32 = crypt32
        _kernel32 = kernel32
    return _crypt32, _kernel32


def protect_data(data: bytes) -> bytes:
    if os.name != "nt":
        raise RuntimeError("账号安全存储仅支持 Windows。")

    crypt32, kernel32 = _win_dpapi()
    input_blob, input_buffer = _make_blob(data)
    entropy_blob, entropy_buffer = _make_blob(STORE_ENTROPY)
    output_blob = DataBlob()

    ok = crypt32.CryptProtectData(
        ctypes.byref(input_blob),
        "CampusKeeper account pool",
        ctypes.byref(entropy_blob),
        None,
        None,
        0x1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(output_blob),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        if output_blob.pbData:
            kernel32.LocalFree(output_blob.pbData)
        del input_buffer, entropy_buffer


def unprotect_data(data: bytes) -> bytes:
    if os.name != "nt":
        raise RuntimeError("账号安全存储仅支持 Windows。")

    crypt32, kernel32 = _win_dpapi()
    input_blob, input_buffer = _make_blob(data)
    entropy_blob, entropy_buffer = _make_blob(STORE_ENTROPY)
    output_blob = DataBlob()
    description = ctypes.c_wchar_p()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(input_blob),
        ctypes.byref(description),
        ctypes.byref(entropy_blob),
        None,
        None,
        0x1,
        ctypes.byref(output_blob),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        if output_blob.pbData:
            kernel32.LocalFree(output_blob.pbData)
        if description:
            kernel32.LocalFree(description)
        del input_buffer, entropy_buffer


@dataclass
class Account:
    id: str
    alias: str
    username: str
    password: str
    operator_text: str = "中国移动"
    operator_value_hint: str = "cmcc"
    enabled: bool = True
    created_at: str = ""

    @classmethod
    def create(
        cls,
        alias: str,
        username: str,
        password: str,
        operator_text: str = "中国移动",
        operator_value_hint: str = "cmcc",
        enabled: bool = True,
    ):
        return cls(
            id=uuid.uuid4().hex,
            alias=alias.strip(),
            username=username.strip(),
            password=password,
            operator_text=operator_text.strip() or "中国移动",
            operator_value_hint=operator_value_hint.strip() or "cmcc",
            enabled=bool(enabled),
            created_at=datetime.now().isoformat(timespec="seconds"),
        )

    @classmethod
    def from_dict(cls, value: dict):
        return cls(
            id=str(value.get("id") or uuid.uuid4().hex),
            alias=str(value.get("alias") or "").strip(),
            username=str(value.get("username") or "").strip(),
            password=str(value.get("password") or ""),
            operator_text=str(value.get("operator_text") or "中国移动").strip(),
            operator_value_hint=str(value.get("operator_value_hint") or "cmcc").strip(),
            enabled=bool(value.get("enabled", True)),
            created_at=str(value.get("created_at") or ""),
        )


class AccountStore:
    def __init__(self, path: str = None):
        self.path = path or os.path.join(get_app_data_dir(), "account_pool.dat")
        self._lock = threading.RLock()

    def load(self) -> list[Account]:
        with self._lock:
            if not os.path.exists(self.path):
                return []

            with open(self.path, "rb") as file:
                payload = file.read()
            if not payload.startswith(STORE_MAGIC):
                raise ValueError("账号池文件格式无效。")

            raw = unprotect_data(payload[len(STORE_MAGIC) :])
            value = json.loads(raw.decode("utf-8"))
            return [Account.from_dict(item) for item in value.get("accounts", [])]

    def save(self, accounts: list[Account]):
        with self._lock:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            raw = json.dumps(
                {
                    "version": 1,
                    "accounts": [asdict(account) for account in accounts],
                },
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            payload = STORE_MAGIC + protect_data(raw)
            temp_path = self.path + ".tmp"
            with open(temp_path, "wb") as file:
                file.write(payload)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, self.path)

    def add(self, account: Account):
        with self._lock:
            accounts = self.load()
            accounts.append(account)
            self.save(accounts)

    def update(self, account: Account):
        with self._lock:
            accounts = self.load()
            for index, existing in enumerate(accounts):
                if existing.id == account.id:
                    accounts[index] = account
                    self.save(accounts)
                    return
            raise KeyError(account.id)

    def delete(self, account_id: str):
        with self._lock:
            accounts = [item for item in self.load() if item.id != account_id]
            self.save(accounts)

    def move(self, account_id: str, offset: int):
        with self._lock:
            accounts = self.load()
            index = next((i for i, item in enumerate(accounts) if item.id == account_id), None)
            if index is None:
                raise KeyError(account_id)
            target = max(0, min(len(accounts) - 1, index + offset))
            if target == index:
                return
            account = accounts.pop(index)
            accounts.insert(target, account)
            self.save(accounts)

    def get(self, account_id: str):
        with self._lock:
            return next((item for item in self.load() if item.id == account_id), None)

