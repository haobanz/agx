#!/usr/bin/env python3
"""零第三方依赖的跨平台全自动 Google/Gemini Cookie 提取、CDP 引导与无感续期模块。

安全与隐私边界契约：
1. 严格最小范围查询：SQL 与 CDP 提取硬编码仅过滤 `.google.com` / `gemini.google.com` 域名下的
   Google 登录态白名单键，物理上绝不读取或解密任何其他网站的 Cookie。
2. 零锁库与实时 WAL 读取：将浏览器 `Cookies` / `cookies.sqlite` 连同 `-wal` / `-shm`
   复制到 `0700` 临时目录只读打开，既不阻塞运行中的浏览器，又能读取刚轮换写入 WAL 的最新令牌。
3. 零第三方 Python 依赖：
   - Linux: 优先内存直连 `libsecret-1` (C API) -> `gdbus` Secret Service -> KDE KWallet -> `secret-tool`
     与 `peanuts` (`v10`)，并优先调用 `libcrypto` `EVP_aes_128_cbc` 纯内存解密。
   - macOS: 系统 Keychain (`security`) + `libSystem.B.dylib` (`CCCrypt`) 纯内存 AES-128-CBC 解密。
   - Windows: 支持 Firefox SQLite 与 Chromium DPAPI + `bcrypt.dll` AES-256-GCM (`v10`/`v11`)；
     如遇 `v20` App-Bound 保护，自动跳过并无缝支持内置零依赖 CDP 登录引导。
4. 协议级静默续期：内置 `RotateCookies` 轮换续期与后台保活守护线程，以及纯标准库回环 CDP
   WebSocket 客户端，不依赖外部剪贴板手动操作即可全自动获取与维持登录态。
"""

from __future__ import annotations

import base64
import configparser
import ctypes
import ctypes.util
import email.utils
import hashlib
import json
import os
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# 严格限定的 Google / Gemini 会话白名单 Cookie 键名（绝不读取任何无关 Cookie）
GOOGLE_COOKIE_WHITELIST: tuple[str, ...] = (
    "__Secure-1PSID",
    "__Secure-3PSID",
    "__Secure-1PSIDTS",
    "__Secure-3PSIDTS",
    "__Secure-1PSIDRTS",
    "__Secure-3PSIDRTS",
    "__Secure-1PSIDCC",
    "__Secure-3PSIDCC",
    "__Secure-1PAPISID",
    "__Secure-3PAPISID",
    "SAPISID",
    "APISID",
    "SSID",
    "HSID",
    "SID",
    "SIDCC",
    "OSID",
    "__Secure-OSID",
    "NID",
    "AEC",
    "SEARCH_SAMESITE",
    "SOCS",
    "CONSENT",
)
_WHITELIST_SET = frozenset(GOOGLE_COOKIE_WHITELIST)

ALLOWED_GOOGLE_HOSTS: tuple[str, ...] = (
    ".google.com",
    "google.com",
    "gemini.google.com",
    ".gemini.google.com",
)
_ALLOWED_HOSTS_SET = frozenset(ALLOWED_GOOGLE_HOSTS)

CORE_REQUIRED_KEYS = frozenset({"__Secure-1PSID", "SAPISID"})

# 保持向后兼容的旧式单路径映射常量
MACOS_BROWSERS: dict[str, tuple[str, str, str]] = {
    "chrome": ("~/Library/Application Support/Google/Chrome", "Chrome Safe Storage", "Chrome"),
    "canary": ("~/Library/Application Support/Google/Chrome Canary", "Chrome Safe Storage", "Chrome"),
    "chrome-beta": ("~/Library/Application Support/Google/Chrome Beta", "Chrome Safe Storage", "Chrome"),
    "chromium": ("~/Library/Application Support/Chromium", "Chromium Safe Storage", "Chromium"),
    "brave": ("~/Library/Application Support/BraveSoftware/Brave-Browser", "Brave Safe Storage", "Brave"),
    "edge": ("~/Library/Application Support/Microsoft Edge", "Microsoft Edge Safe Storage", "Microsoft Edge"),
    "arc": ("~/Library/Application Support/Arc/User Data", "Arc Safe Storage", "Arc"),
    "vivaldi": ("~/Library/Application Support/Vivaldi", "Vivaldi Safe Storage", "Vivaldi"),
    "opera": ("~/Library/Application Support/com.operasoftware.Opera", "Opera Safe Storage", "Opera"),
}

LINUX_BROWSERS: dict[str, tuple[str, str]] = {
    "chrome": ("~/.config/google-chrome", "chrome"),
    "chrome-beta": ("~/.config/google-chrome-beta", "chrome"),
    "chrome-unstable": ("~/.config/google-chrome-unstable", "chrome"),
    "chromium": ("~/.config/chromium", "chromium"),
    "brave": ("~/.config/BraveSoftware/Brave-Browser", "brave"),
    "edge": ("~/.config/microsoft-edge", "microsoft-edge"),
    "vivaldi": ("~/.config/vivaldi", "vivaldi"),
    "opera": ("~/.config/opera", "opera"),
}

# 完整多根目录 / 多引擎浏览器注册表（按优先级排列）
MACOS_BROWSER_SPECS: dict[str, dict[str, Any]] = {
    "agx-browser": {"engine": "chromium", "roots": [], "service": "Chrome Safe Storage", "account": "Chrome"},
    "chrome": {"engine": "chromium", "roots": ["~/Library/Application Support/Google/Chrome"], "service": "Chrome Safe Storage", "account": "Chrome"},
    "canary": {"engine": "chromium", "roots": ["~/Library/Application Support/Google/Chrome Canary"], "service": "Chrome Safe Storage", "account": "Chrome"},
    "chrome-beta": {"engine": "chromium", "roots": ["~/Library/Application Support/Google/Chrome Beta"], "service": "Chrome Safe Storage", "account": "Chrome"},
    "chromium": {"engine": "chromium", "roots": ["~/Library/Application Support/Chromium"], "service": "Chromium Safe Storage", "account": "Chromium"},
    "brave": {"engine": "chromium", "roots": ["~/Library/Application Support/BraveSoftware/Brave-Browser"], "service": "Brave Safe Storage", "account": "Brave"},
    "edge": {"engine": "chromium", "roots": ["~/Library/Application Support/Microsoft Edge"], "service": "Microsoft Edge Safe Storage", "account": "Microsoft Edge"},
    "arc": {"engine": "chromium", "roots": ["~/Library/Application Support/Arc/User Data"], "service": "Arc Safe Storage", "account": "Arc"},
    "vivaldi": {"engine": "chromium", "roots": ["~/Library/Application Support/Vivaldi"], "service": "Vivaldi Safe Storage", "account": "Vivaldi"},
    "opera": {"engine": "chromium", "roots": ["~/Library/Application Support/com.operasoftware.Opera"], "service": "Opera Safe Storage", "account": "Opera"},
    "firefox": {"engine": "firefox", "roots": ["~/Library/Application Support/Firefox/Profiles", "~/Library/Application Support/Firefox"], "service": "", "account": ""},
}

LINUX_BROWSER_SPECS: dict[str, dict[str, Any]] = {
    "agx-browser": {"engine": "chromium", "roots": [], "apps": ("chrome", "chromium", "brave", "edge")},
    "chrome": {
        "engine": "chromium",
        "roots": ["~/.config/google-chrome", "~/.var/app/com.google.Chrome/config/google-chrome"],
        "apps": ("chrome", "google-chrome"),
    },
    "chrome-beta": {
        "engine": "chromium",
        "roots": ["~/.config/google-chrome-beta"],
        "apps": ("chrome", "google-chrome-beta", "google-chrome"),
    },
    "chrome-unstable": {
        "engine": "chromium",
        "roots": ["~/.config/google-chrome-unstable"],
        "apps": ("chrome", "google-chrome-unstable", "google-chrome"),
    },
    "chromium": {
        "engine": "chromium",
        "roots": [
            "~/.config/chromium",
            "~/snap/chromium/common/chromium",
            "~/.var/app/org.chromium.Chromium/config/chromium",
        ],
        "apps": ("chromium", "chrome"),
    },
    "brave": {
        "engine": "chromium",
        "roots": [
            "~/.config/BraveSoftware/Brave-Browser",
            "~/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
            "~/snap/brave/current/.config/BraveSoftware/Brave-Browser",
        ],
        "apps": ("brave", "chrome"),
    },
    "edge": {
        "engine": "chromium",
        "roots": [
            "~/.config/microsoft-edge",
            "~/.config/microsoft-edge-beta",
            "~/.config/microsoft-edge-dev",
            "~/.var/app/com.microsoft.Edge/config/microsoft-edge",
        ],
        "apps": ("edge", "microsoft-edge", "chrome"),
    },
    "vivaldi": {
        "engine": "chromium",
        "roots": ["~/.config/vivaldi"],
        "apps": ("vivaldi", "chrome"),
    },
    "opera": {
        "engine": "chromium",
        "roots": ["~/.config/opera"],
        "apps": ("opera", "chromium", "chrome"),
    },
    "firefox": {
        "engine": "firefox",
        "roots": [
            "~/.mozilla/firefox",
            "~/snap/firefox/common/.mozilla/firefox",
            "~/.var/app/org.mozilla.firefox/.mozilla/firefox",
        ],
        "apps": (),
    },
}

WINDOWS_BROWSER_SPECS: dict[str, dict[str, Any]] = {
    "agx-browser": {"engine": "chromium", "roots": []},
    "firefox": {"engine": "firefox", "roots": ["%APPDATA%\\Mozilla\\Firefox\\Profiles", "%APPDATA%\\Mozilla\\Firefox"]},
    "chrome": {"engine": "chromium", "roots": ["%LOCALAPPDATA%\\Google\\Chrome\\User Data"]},
    "edge": {"engine": "chromium", "roots": ["%LOCALAPPDATA%\\Microsoft\\Edge\\User Data"]},
    "brave": {"engine": "chromium", "roots": ["%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data"]},
    "chromium": {"engine": "chromium", "roots": ["%LOCALAPPDATA%\\Chromium\\User Data"]},
    "vivaldi": {"engine": "chromium", "roots": ["%LOCALAPPDATA%\\Vivaldi\\User Data"]},
    "opera": {"engine": "chromium", "roots": ["%APPDATA%\\Opera Software\\Opera Stable"]},
}

SUPPORTED_BROWSER_NAMES: tuple[str, ...] = (
    "auto",
    "agx-browser",
    "chrome",
    "canary",
    "chrome-beta",
    "chrome-unstable",
    "chromium",
    "brave",
    "edge",
    "arc",
    "vivaldi",
    "opera",
    "firefox",
)

_KWALLET_KEYS: dict[str, tuple[tuple[str, str], ...]] = {
    "chrome": (("Chrome Keys", "Chrome Safe Storage"), ("Chromium Keys", "Chromium Safe Storage")),
    "chrome-beta": (("Chrome Keys", "Chrome Safe Storage"),),
    "chrome-unstable": (("Chrome Keys", "Chrome Safe Storage"),),
    "chromium": (("Chromium Keys", "Chromium Safe Storage"), ("Chrome Keys", "Chrome Safe Storage")),
    "brave": (("Brave Keys", "Brave Safe Storage"), ("Chrome Keys", "Chrome Safe Storage")),
    "edge": (("Microsoft Edge Keys", "Microsoft Edge Safe Storage"), ("Chrome Keys", "Chrome Safe Storage")),
    "vivaldi": (("Vivaldi Keys", "Vivaldi Safe Storage"), ("Chrome Keys", "Chrome Safe Storage")),
    "opera": (("Opera Keys", "Opera Safe Storage"), ("Chromium Keys", "Chromium Safe Storage")),
    "agx-browser": (("Chrome Keys", "Chrome Safe Storage"), ("Chromium Keys", "Chromium Safe Storage")),
}

_AUTO_REFRESH_LOCK = threading.Lock()
_LAST_AUTO_REFRESH_TS = 0.0
_LAST_AUTO_REFRESH_OK = False
_LAST_AUTO_REFRESH_SIG = ""
_MIN_REFRESH_INTERVAL_SEC = 10.0

_KEY_CACHE_LOCK = threading.Lock()
_KEY_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_KEY_CACHE_TTL_SEC = 300.0

_KEEPALIVE_LOCK = threading.Lock()
_KEEPALIVE_REFCOUNT = 0
_KEEPALIVE_STOP_EVENT: threading.Event | None = None
_KEEPALIVE_THREAD: threading.Thread | None = None
_DEFAULT_KEEPALIVE_INTERVAL_SEC = 540.0

_LIBCRYPTO_LOCK = threading.Lock()
_LIBCRYPTO_FUNCS: Any = None


def is_supported_platform() -> bool:
    return sys.platform in ("darwin", "linux", "win32")


def _host_domain_rank(host_key: str) -> int:
    """RFC 6265 域名优先级：gemini.google.com(2) > .google.com(1) > 其他(0)。"""
    d = (host_key or "").strip().lower().lstrip(".")
    if d == "gemini.google.com":
        return 2
    if d == "google.com":
        return 1
    return 0


def _has_core_cookies(jar: dict[str, str]) -> bool:
    return bool(jar.get("__Secure-1PSID") and (jar.get("SAPISID") or jar.get("__Secure-3PAPISID")))


def _get_agx_browser_profile_dir() -> Path:
    try:
        import agx_cli as ga

        base_dir = ga.BASE_DIR
    except Exception:  # noqa: BLE001
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        cfg_root = Path(xdg_cfg).expanduser().resolve() if xdg_cfg else (Path.home() / ".config")
        base_dir = cfg_root / "agx"
    return base_dir / "browser-profile"


def _expand_user_path(raw_path: str) -> Path:
    expanded_env = os.path.expandvars(raw_path)
    expanded = Path(expanded_env).expanduser()
    if expanded.exists() or not raw_path.startswith("~/"):
        return expanded
    if os.name == "posix":
        try:
            import pwd

            real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
            alt = real_home / raw_path[2:]
            if alt.exists():
                return alt
        except Exception:  # noqa: BLE001
            pass
    return expanded


def _platform_specs() -> dict[str, dict[str, Any]]:
    if sys.platform == "darwin":
        return MACOS_BROWSER_SPECS
    if sys.platform == "linux":
        return LINUX_BROWSER_SPECS
    if sys.platform == "win32":
        return WINDOWS_BROWSER_SPECS
    return {}


def _browser_user_data_dirs(browser: str) -> list[Path]:
    b_key = browser.lower().strip()
    if b_key == "agx-browser":
        p = _get_agx_browser_profile_dir()
        return [p] if p.is_dir() else []
    specs = _platform_specs()
    if b_key not in specs:
        return []
    out: list[Path] = []
    seen: set[Path] = set()
    for raw_dir in specs[b_key].get("roots", ()):
        cand = _expand_user_path(str(raw_dir))
        if cand.is_dir():
            try:
                resolved = cand.resolve()
            except OSError:
                resolved = cand
            if resolved not in seen:
                seen.add(resolved)
                out.append(cand)
    return out


def _browser_user_data_dir(browser: str) -> Path:
    dirs = _browser_user_data_dirs(browser)
    if dirs:
        return dirs[0]
    b_key = browser.lower().strip()
    if b_key == "agx-browser":
        return _get_agx_browser_profile_dir()
    specs = _platform_specs()
    roots = specs.get(b_key, {}).get("roots", ())
    if roots:
        return _expand_user_path(str(roots[0]))
    raise RuntimeError(f"当前操作系统不支持或未配置浏览器: {browser}")


# ---------------------------------------------------------------------------
# 纯内存加解密后端：macOS CommonCrypto / POSIX libcrypto / openssl / Win32
# ---------------------------------------------------------------------------

def _aes128_cbc_decrypt_macos_cc(key: bytes, iv: bytes, ciphertext: bytes) -> bytes | None:
    """使用 macOS 原生 libSystem CommonCrypto CCCrypt 在内存中直接完成 AES-128-CBC + PKCS7 解密。"""
    if sys.platform != "darwin":
        return None
    try:
        lib_path = ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib"
        lib = ctypes.CDLL(lib_path)
        kCCDecrypt = 1
        kCCAlgorithmAES128 = 0
        kCCOptionPKCS7Padding = 1
        out_buf = ctypes.create_string_buffer(len(ciphertext) + 32)
        moved = ctypes.c_size_t(0)
        status = lib.CCCrypt(
            ctypes.c_uint32(kCCDecrypt),
            ctypes.c_uint32(kCCAlgorithmAES128),
            ctypes.c_uint32(kCCOptionPKCS7Padding),
            ctypes.c_char_p(key),
            ctypes.c_size_t(len(key)),
            ctypes.c_char_p(iv),
            ctypes.c_char_p(ciphertext),
            ctypes.c_size_t(len(ciphertext)),
            out_buf,
            ctypes.c_size_t(len(out_buf)),
            ctypes.byref(moved),
        )
        if status == 0:
            return out_buf.raw[: moved.value]
    except Exception:  # noqa: BLE001
        return None
    return None


def _get_libcrypto_funcs() -> Any:
    global _LIBCRYPTO_FUNCS
    if _LIBCRYPTO_FUNCS is not None:
        return _LIBCRYPTO_FUNCS if _LIBCRYPTO_FUNCS is not False else None
    with _LIBCRYPTO_LOCK:
        if _LIBCRYPTO_FUNCS is not None:
            return _LIBCRYPTO_FUNCS if _LIBCRYPTO_FUNCS is not False else None
        try:
            candidates = [
                ctypes.util.find_library("crypto"),
                "libcrypto.so.3",
                "libcrypto.so.1.1",
                "libcrypto.so",
            ]
            lib = None
            for cand in candidates:
                if not cand:
                    continue
                try:
                    lib = ctypes.CDLL(cand)
                    break
                except OSError:
                    continue
            if lib is None:
                _LIBCRYPTO_FUNCS = False
                return None

            lib.EVP_CIPHER_CTX_new.argtypes = []
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_CIPHER_CTX_free.restype = None
            lib.EVP_aes_128_cbc.argtypes = []
            lib.EVP_aes_128_cbc.restype = ctypes.c_void_p
            lib.EVP_DecryptInit_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            lib.EVP_DecryptInit_ex.restype = ctypes.c_int
            lib.EVP_DecryptUpdate.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_int),
                ctypes.c_char_p,
                ctypes.c_int,
            ]
            lib.EVP_DecryptUpdate.restype = ctypes.c_int
            lib.EVP_DecryptFinal_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_int),
            ]
            lib.EVP_DecryptFinal_ex.restype = ctypes.c_int
            _LIBCRYPTO_FUNCS = lib
            return lib
        except Exception:  # noqa: BLE001
            _LIBCRYPTO_FUNCS = False
            return None


def _aes128_cbc_decrypt_libcrypto(key: bytes, iv: bytes, ciphertext: bytes) -> bytes | None:
    """使用系统 OpenSSL `libcrypto` C API 纯内存执行 AES-128-CBC + PKCS7 解密（零子进程开销）。"""
    lib = _get_libcrypto_funcs()
    if lib is None:
        return None
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        return None
    try:
        cipher = lib.EVP_aes_128_cbc()
        if not cipher or lib.EVP_DecryptInit_ex(ctx, cipher, None, key, iv) != 1:
            return None
        out_buf = ctypes.create_string_buffer(len(ciphertext) + 32)
        out_len1 = ctypes.c_int(0)
        if lib.EVP_DecryptUpdate(ctx, out_buf, ctypes.byref(out_len1), ciphertext, len(ciphertext)) != 1:
            return None
        tail_buf = ctypes.create_string_buffer(32)
        out_len2 = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, tail_buf, ctypes.byref(out_len2)) != 1:
            return None
        return out_buf.raw[: out_len1.value] + tail_buf.raw[: out_len2.value]
    except Exception:  # noqa: BLE001
        return None
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _aes128_cbc_decrypt_openssl(key: bytes, iv: bytes, ciphertext: bytes) -> bytes | None:
    """通用 POSIX 兜底：通过系统 openssl CLI 解密。"""
    try:
        proc = subprocess.run(
            ["openssl", "enc", "-aes-128-cbc", "-d", "-K", key.hex(), "-iv", iv.hex()],
            input=ciphertext,
            capture_output=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout
    except Exception:  # noqa: BLE001
        return None
    return None


def _aes128_cbc_decrypt(key: bytes, ciphertext: bytes) -> bytes | None:
    if not ciphertext or (len(ciphertext) % 16) != 0:
        return None
    iv = b" " * 16
    pt = _aes128_cbc_decrypt_macos_cc(key, iv, ciphertext)
    if pt is not None:
        return pt
    pt = _aes128_cbc_decrypt_libcrypto(key, iv, ciphertext)
    if pt is not None:
        return pt
    return _aes128_cbc_decrypt_openssl(key, iv, ciphertext)


# ---------------------------------------------------------------------------
# Windows DPAPI + BCrypt AES-256-GCM 支持
# ---------------------------------------------------------------------------

def _dpapi_unprotect(encrypted: bytes) -> bytes | None:
    if sys.platform != "win32" or not encrypted:
        return None
    try:
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(DATA_BLOB),
        ]
        crypt32.CryptUnprotectData.restype = ctypes.c_int
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        buf = (ctypes.c_ubyte * len(encrypted)).from_buffer_copy(encrypted)
        blob_in = DATA_BLOB(len(encrypted), buf)
        blob_out = DATA_BLOB()
        if not crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            if blob_out.pbData:
                kernel32.LocalFree(blob_out.pbData)
    except Exception:  # noqa: BLE001
        return None


def _get_windows_chromium_master_key(user_data_dir: Path) -> bytes | None:
    if sys.platform != "win32":
        return None
    ls_p = user_data_dir / "Local State"
    if not ls_p.is_file():
        return None
    try:
        doc = json.loads(ls_p.read_text(encoding="utf-8", errors="replace"))
        enc_b64 = ((doc.get("os_crypt") or {}).get("encrypted_key")) or ""
        if not enc_b64:
            return None
        raw = base64.b64decode(enc_b64)
        if not raw.startswith(b"DPAPI"):
            return None
        return _dpapi_unprotect(raw[5:])
    except Exception:  # noqa: BLE001
        return None


def _aes256_gcm_decrypt_windows_bcrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes | None:
    if sys.platform != "win32" or not key or not nonce or len(tag) != 16:
        return None
    try:
        class BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_uint32),
                ("dwInfoVersion", ctypes.c_uint32),
                ("pbNonce", ctypes.c_void_p),
                ("cbNonce", ctypes.c_uint32),
                ("pbAuthData", ctypes.c_void_p),
                ("cbAuthData", ctypes.c_uint32),
                ("pbTag", ctypes.c_void_p),
                ("cbTag", ctypes.c_uint32),
                ("pbMacContext", ctypes.c_void_p),
                ("cbMacContext", ctypes.c_uint32),
                ("cbAAD", ctypes.c_uint32),
                ("cbData", ctypes.c_uint64),
                ("dwFlags", ctypes.c_uint32),
            ]

        bcrypt = ctypes.windll.bcrypt  # type: ignore[attr-defined]
        bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_uint32
        bcrypt.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        bcrypt.BCryptCloseAlgorithmProvider.restype = ctypes.c_uint32
        bcrypt.BCryptSetProperty.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        bcrypt.BCryptSetProperty.restype = ctypes.c_uint32
        bcrypt.BCryptGenerateSymmetricKey.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
        bcrypt.BCryptGenerateSymmetricKey.restype = ctypes.c_uint32
        bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
        bcrypt.BCryptDestroyKey.restype = ctypes.c_uint32
        bcrypt.BCryptDecrypt.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32,
        ]
        bcrypt.BCryptDecrypt.restype = ctypes.c_uint32

        h_alg = ctypes.c_void_p()
        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) != 0:
            return None
        try:
            gcm_mode = "ChainingModeGCM"
            if bcrypt.BCryptSetProperty(h_alg, "ChainingMode", gcm_mode, len(gcm_mode) * 2 + 2, 0) != 0:
                return None
            h_key = ctypes.c_void_p()
            if bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(h_key), None, 0, key, len(key), 0) != 0:
                return None
            try:
                nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
                tag_buf = ctypes.create_string_buffer(tag, len(tag))
                info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
                info.cbSize = ctypes.sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)
                info.dwInfoVersion = 1
                info.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
                info.cbNonce = len(nonce)
                info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
                info.cbTag = len(tag)
                out_buf = ctypes.create_string_buffer(max(1, len(ciphertext)))
                cb_res = ctypes.c_uint32(0)
                st = bcrypt.BCryptDecrypt(
                    h_key, ciphertext, len(ciphertext), ctypes.byref(info),
                    None, 0, out_buf, len(out_buf), ctypes.byref(cb_res), 0,
                )
                if st == 0:
                    return out_buf.raw[: cb_res.value]
            finally:
                bcrypt.BCryptDestroyKey(h_key)
        finally:
            bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)
    except Exception:  # noqa: BLE001
        return None
    return None


# ---------------------------------------------------------------------------
# Keyring / Keychain 多后端密钥提取（Linux / macOS / Windows）
# ---------------------------------------------------------------------------

def _get_macos_keychain_secret(service: str, account: str) -> str:
    """读取 macOS Keychain 中的浏览器 Safe Storage 主密码（首次调用触发系统原生授权框）。"""
    proc: subprocess.CompletedProcess[str] | None = None
    for idx, cmd in enumerate((
        ["security", "find-generic-password", "-w", "-s", service, "-a", account],
        ["security", "find-generic-password", "-w", "-s", service],
    )):
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
        stderr_l = (proc.stderr or "").lower()
        if idx == 0 and (
            proc.returncode == 128
            or "user canceled" in stderr_l
            or "interaction is not allowed" in stderr_l
        ):
            break
    err = (proc.stderr if proc is not None else "" or "").strip()
    raise RuntimeError(
        f"未能从 macOS 钥匙串读取 `{service}` ({err or '用户取消或未安装该浏览器'})。"
        "若拒绝了钥匙串弹窗，可重新运行并在系统弹窗中点击“始终允许”，或改用 `agx login --browser-login`。"
    )


def _lookup_libsecret_ctypes(app_names: tuple[str, ...]) -> list[str]:
    """通过 `libsecret-1.so.0` + `libglib-2.0.so.0` C API 无依赖查询 GNOME/Freedesktop Keyring。"""
    if sys.platform != "linux" or not app_names or not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return []
    libsecret_path = ctypes.util.find_library("secret-1") or "libsecret-1.so.0"
    try:
        libsecret = ctypes.CDLL(libsecret_path)
    except OSError:
        return []

    class SecretSchemaAttribute(ctypes.Structure):
        _fields_ = [("name", ctypes.c_char_p), ("type", ctypes.c_int)]

    class SecretSchema(ctypes.Structure):
        _fields_ = [
            ("name", ctypes.c_char_p),
            ("flags", ctypes.c_int),
            ("attributes", SecretSchemaAttribute * 32),
            ("reserved", ctypes.c_int),
            ("reserved1", ctypes.c_void_p),
            ("reserved2", ctypes.c_void_p),
            ("reserved3", ctypes.c_void_p),
            ("reserved4", ctypes.c_void_p),
            ("reserved5", ctypes.c_void_p),
            ("reserved6", ctypes.c_void_p),
            ("reserved7", ctypes.c_void_p),
        ]

    schema = SecretSchema()
    schema.name = b"chrome_libsecret_os_crypt_password_v2"
    schema.flags = 2  # SECRET_SCHEMA_DONT_MATCH_NAME
    schema.attributes[0] = SecretSchemaAttribute(b"application", 0)
    schema.attributes[1] = SecretSchemaAttribute(None, 0)

    libglib = None
    glib_path = ctypes.util.find_library("glib-2.0") or "libglib-2.0.so.0"
    try:
        libglib = ctypes.CDLL(glib_path)
        libglib.g_hash_table_new.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        libglib.g_hash_table_new.restype = ctypes.c_void_p
        libglib.g_hash_table_insert.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        libglib.g_hash_table_insert.restype = ctypes.c_int
        libglib.g_hash_table_unref.argtypes = [ctypes.c_void_p]
        libglib.g_hash_table_unref.restype = None
        libglib.g_error_free.argtypes = [ctypes.c_void_p]
        libglib.g_error_free.restype = None
        g_str_hash_ptr = ctypes.cast(libglib.g_str_hash, ctypes.c_void_p)
        g_str_equal_ptr = ctypes.cast(libglib.g_str_equal, ctypes.c_void_p)
    except Exception:  # noqa: BLE001
        libglib = None
        g_str_hash_ptr = None
        g_str_equal_ptr = None

    has_lookupv = hasattr(libsecret, "secret_password_lookupv_sync")
    if has_lookupv and libglib is not None:
        libsecret.secret_password_lookupv_sync.argtypes = [
            ctypes.POINTER(SecretSchema),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        libsecret.secret_password_lookupv_sync.restype = ctypes.c_void_p
    else:
        libsecret.secret_password_lookup_sync.argtypes = [
            ctypes.POINTER(SecretSchema),
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
        ]
        libsecret.secret_password_lookup_sync.restype = ctypes.c_void_p

    libsecret.secret_password_free.argtypes = [ctypes.c_void_p]
    libsecret.secret_password_free.restype = None

    secrets: list[str] = []
    seen: set[str] = set()
    for app in app_names:
        err = ctypes.c_void_p(None)
        ptr = None
        try:
            app_b = app.encode("utf-8")
            if has_lookupv and libglib is not None:
                ht = libglib.g_hash_table_new(g_str_hash_ptr, g_str_equal_ptr)
                if ht:
                    try:
                        k_buf = ctypes.create_string_buffer(b"application")
                        v_buf = ctypes.create_string_buffer(app_b)
                        libglib.g_hash_table_insert(
                            ht,
                            ctypes.cast(k_buf, ctypes.c_void_p),
                            ctypes.cast(v_buf, ctypes.c_void_p),
                        )
                        ptr = libsecret.secret_password_lookupv_sync(
                            ctypes.byref(schema),
                            ht,
                            None,
                            ctypes.byref(err),
                        )
                    finally:
                        libglib.g_hash_table_unref(ht)
            else:
                ptr = libsecret.secret_password_lookup_sync(
                    ctypes.byref(schema),
                    None,
                    ctypes.byref(err),
                    b"application",
                    app_b,
                    None,
                )
            if ptr:
                val = ctypes.string_at(ptr).decode("utf-8", errors="replace").strip()
                if val and val not in seen:
                    seen.add(val)
                    secrets.append(val)
        except Exception:  # noqa: BLE001
            pass
        finally:
            if ptr:
                libsecret.secret_password_free(ptr)
            if err.value and libglib is not None:
                try:
                    libglib.g_error_free(err.value)
                except Exception:  # noqa: BLE001
                    pass
    return secrets


def _parse_gdbus_secret_bytes(raw_stdout: str) -> list[str]:
    """从 D-Bus `GetSecrets` 返回的 GVariant 文本中解析明文密钥字节串。"""
    results: list[str] = []
    # 格式 1: b'xxxx' (ASCII 字节字面量)
    for m in re.finditer(r"\bb'((?:\\.|[^'\\])*)'", raw_stdout):
        try:
            decoded = m.group(1).encode("latin1").decode("unicode_escape")
            if decoded.strip():
                results.append(decoded.strip())
        except Exception:  # noqa: BLE001
            pass
    # 格式 2: [byte 0x41, 0x42, ...] 或 @ay [0x41, ...]
    for m in re.finditer(r"(?:@ay\s*)?\[((?:(?:byte\s+)?(?:0x[0-9a-fA-F]+|\d+)\s*,?\s*)+)\]", raw_stdout):
        nums = re.findall(r"(?:0x([0-9a-fA-F]+)|(\d+))", m.group(1))
        raw_b = bytes(int(hx, 16) if hx else int(dec) for hx, dec in nums)
        val = raw_b.decode("utf-8", errors="ignore").strip()
        if val:
            results.append(val)
    return results


def _lookup_secret_service_gdbus(app_names: tuple[str, ...]) -> list[str]:
    """当未安装 `libsecret-1` 时，通过单连接 `libgio-2.0` (`GDBusConnection`) 或 `dbus` 模块查询 `org.freedesktop.secrets`。"""
    if sys.platform != "linux" or not app_names or not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return []

    # 优先使用系统 libgio-2.0 + libglib-2.0 在同一 D-Bus 会话连接上完成 OpenSession -> SearchItems -> GetSecrets
    try:
        gio_path = ctypes.util.find_library("gio-2.0") or "libgio-2.0.so.0"
        glib_path = ctypes.util.find_library("glib-2.0") or "libglib-2.0.so.0"
        gio = ctypes.CDLL(gio_path)
        glib = ctypes.CDLL(glib_path)

        gio.g_bus_get_sync.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        gio.g_bus_get_sync.restype = ctypes.c_void_p
        gio.g_dbus_connection_call_sync.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        gio.g_dbus_connection_call_sync.restype = ctypes.c_void_p
        gio.g_object_unref.argtypes = [ctypes.c_void_p]
        gio.g_object_unref.restype = None

        glib.g_variant_new_parsed.argtypes = [ctypes.c_char_p]
        glib.g_variant_new_parsed.restype = ctypes.c_void_p
        glib.g_variant_print.argtypes = [ctypes.c_void_p, ctypes.c_int]
        glib.g_variant_print.restype = ctypes.c_void_p
        glib.g_variant_unref.argtypes = [ctypes.c_void_p]
        glib.g_variant_unref.restype = None
        glib.g_free.argtypes = [ctypes.c_void_p]
        glib.g_free.restype = None
        glib.g_error_free.argtypes = [ctypes.c_void_p]
        glib.g_error_free.restype = None

        def _gv_call(bus_ptr: int, obj_b: bytes, iface_b: bytes, meth_b: bytes, parsed_arg: bytes | None = None) -> str:
            call_err = ctypes.c_void_p(None)
            gv_arg = glib.g_variant_new_parsed(parsed_arg) if parsed_arg is not None else None
            res_ptr = gio.g_dbus_connection_call_sync(
                bus_ptr, b"org.freedesktop.secrets", obj_b, iface_b, meth_b,
                gv_arg, None, 0, 5000, None, ctypes.byref(call_err),
            )
            if call_err.value:
                glib.g_error_free(call_err.value)
            if not res_ptr:
                return ""
            try:
                p_txt = glib.g_variant_print(res_ptr, 1)
                if not p_txt:
                    return ""
                try:
                    return ctypes.string_at(p_txt).decode("utf-8", errors="replace")
                finally:
                    glib.g_free(p_txt)
            finally:
                glib.g_variant_unref(res_ptr)

        bus_err = ctypes.c_void_p(None)
        bus = gio.g_bus_get_sync(2, None, ctypes.byref(bus_err))
        if bus_err.value:
            glib.g_error_free(bus_err.value)
        if bus:
            sess_path = ""
            try:
                out_open = _gv_call(bus, b"/org/freedesktop/secrets", b"org.freedesktop.Secret.Service", b"OpenSession", b"('plain', <''>)")
                m_sess = re.search(r"objectpath\s+'([^']+)'", out_open)
                if m_sess:
                    sess_path = m_sess.group(1)
                    secrets: list[str] = []
                    seen: set[str] = set()
                    for app in app_names:
                        safe_app = app.replace("'", "")
                        arg_srch = f"({{'application': '{safe_app}'}},)".encode("utf-8")
                        out_srch = _gv_call(bus, b"/org/freedesktop/secrets", b"org.freedesktop.Secret.Service", b"SearchItems", arg_srch)
                        unlocked_part = out_srch.split("),", 1)[0] if ")," in out_srch else out_srch
                        paths = re.findall(r"'(/org/freedesktop/secrets/[^']+)'", unlocked_part)
                        if not paths:
                            continue
                        path_list = ", ".join(f"objectpath '{p}'" for p in paths)
                        arg_gs = f"([{path_list}], objectpath '{sess_path}')".encode("utf-8")
                        out_gs = _gv_call(bus, b"/org/freedesktop/secrets", b"org.freedesktop.Secret.Service", b"GetSecrets", arg_gs)
                        for val in _parse_gdbus_secret_bytes(out_gs):
                            if val not in seen:
                                seen.add(val)
                                secrets.append(val)
                    return secrets
            finally:
                if sess_path:
                    _gv_call(bus, sess_path.encode("utf-8"), b"org.freedesktop.Secret.Session", b"Close", None)
                gio.g_object_unref(bus)
    except Exception:  # noqa: BLE001
        pass

    # 备选：系统 Python `dbus` 模块（同样保持单连接）
    try:
        import dbus  # type: ignore[import-not-found]

        bus = dbus.SessionBus()
        svc = bus.get_object("org.freedesktop.secrets", "/org/freedesktop/secrets")
        iface = dbus.Interface(svc, "org.freedesktop.Secret.Service")
        _, sess_path = iface.OpenSession("plain", dbus.String("", variant_level=1))
        try:
            secrets = []
            seen = set()
            for app in app_names:
                unlocked, _ = iface.SearchItems({"application": app})
                if not unlocked:
                    continue
                sec_map = iface.GetSecrets(unlocked, sess_path)
                for _, (_, _, val_bytes, _) in sec_map.items():
                    val = bytes(val_bytes).decode("utf-8", errors="ignore").strip()
                    if val and val not in seen:
                        seen.add(val)
                        secrets.append(val)
            return secrets
        finally:
            try:
                sess_obj = bus.get_object("org.freedesktop.secrets", sess_path)
                dbus.Interface(sess_obj, "org.freedesktop.Secret.Session").Close()
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001
        return []


def _lookup_kwallet_secrets(browser: str) -> list[str]:
    """查询 KDE KWallet (`kwalletd6` / `kwalletd5` D-Bus 与 `kwallet-query` CLI) 中的 Chrome Safe Storage。"""
    if sys.platform != "linux" or not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return []
    pairs = _KWALLET_KEYS.get(browser, ())
    if not pairs:
        return []
    secrets: list[str] = []
    seen: set[str] = set()

    if shutil.which("gdbus"):
        for dest, obj in (
            ("org.kde.kwalletd6", "/modules/kwalletd6"),
            ("org.kde.kwalletd5", "/modules/kwalletd5"),
        ):
            try:
                nw = subprocess.run(
                    ["gdbus", "call", "--session", "--dest", dest, "--object-path", obj, "--method", "org.kde.KWallet.networkWallet"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                if nw.returncode != 0:
                    continue
                m_w = re.search(r"'([^']+)'", nw.stdout)
                if not m_w:
                    continue
                wallet_name = m_w.group(1)
                op = subprocess.run(
                    ["gdbus", "call", "--session", "--dest", dest, "--object-path", obj, "--method", "org.kde.KWallet.open", wallet_name, "0", "agx"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                m_h = re.search(r"(-?\d+)", op.stdout)
                if not m_h:
                    continue
                handle = int(m_h.group(1))
                if handle < 0:
                    continue
                try:
                    for folder, entry_key in pairs:
                        rd = subprocess.run(
                            ["gdbus", "call", "--session", "--dest", dest, "--object-path", obj, "--method", "org.kde.KWallet.readPassword", str(handle), folder, entry_key, "agx"],
                            capture_output=True,
                            text=True,
                            timeout=3,
                            check=False,
                        )
                        if rd.returncode == 0:
                            m_pw = re.search(r"\('([^']*)',\)", rd.stdout.strip())
                            if m_pw and m_pw.group(1).strip() and m_pw.group(1).strip() not in seen:
                                seen.add(m_pw.group(1).strip())
                                secrets.append(m_pw.group(1).strip())
                finally:
                    subprocess.run(
                        ["gdbus", "call", "--session", "--dest", dest, "--object-path", obj, "--method", "org.kde.KWallet.close", str(handle), "false", "agx"],
                        capture_output=True,
                        timeout=3,
                        check=False,
                    )
                if secrets:
                    return secrets
            except Exception:  # noqa: BLE001
                continue

    if shutil.which("kwallet-query"):
        try:
            lw = subprocess.run(["kwallet-query", "-l"], capture_output=True, text=True, timeout=3, check=False)
            wallet = (lw.stdout or "").splitlines()[0].strip() if lw.returncode == 0 and (lw.stdout or "").strip() else "kdewallet"
            for folder, entry_key in pairs:
                rq = subprocess.run(
                    ["kwallet-query", "-f", folder, "-r", entry_key, wallet],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                val = rq.stdout.strip() if rq.returncode == 0 else ""
                if val and val not in seen:
                    seen.add(val)
                    secrets.append(val)
        except Exception:  # noqa: BLE001
            pass
    return secrets


def _lookup_secret_tool_cli(app_names: tuple[str, ...]) -> list[str]:
    if sys.platform != "linux" or not shutil.which("secret-tool"):
        return []
    secrets: list[str] = []
    seen: set[str] = set()
    for app in app_names:
        try:
            proc = subprocess.run(
                ["secret-tool", "lookup", "application", app],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            val = proc.stdout.strip() if proc.returncode == 0 else ""
            if val and val not in seen:
                seen.add(val)
                secrets.append(val)
        except Exception:  # noqa: BLE001
            pass
    return secrets


def _derive_browser_keys(
    browser: str,
    *,
    interactive: bool = True,
    user_data_dir: Path | None = None,
) -> dict[str, Any]:
    """返回派生密钥字典（带 300 秒纯内存 TTL 缓存）。"""
    b_key = browser.lower().strip()
    if b_key == "firefox":
        return {}

    cache_id = f"{sys.platform}:{b_key}:{str(user_data_dir) if user_data_dir else ''}"
    now_m = time.monotonic()
    with _KEY_CACHE_LOCK:
        cached = _KEY_CACHE.get(cache_id)
        if cached and (now_m - cached[0]) < _KEY_CACHE_TTL_SEC:
            return cached[1]

    keys: dict[str, Any] = {}
    if sys.platform == "darwin":
        spec = MACOS_BROWSER_SPECS.get(b_key)
        if not spec:
            raise ValueError(f"不支持的浏览器标识: {browser}")
        if not interactive:
            # 非交互模式避免未知 Keychain 触发阻塞系统弹窗
            return {}
        service = str(spec.get("service") or "")
        account = str(spec.get("account") or "")
        if service:
            pw = _get_macos_keychain_secret(service, account)
            k10 = hashlib.pbkdf2_hmac("sha1", pw.encode("utf-8"), b"saltysalt", 1003, dklen=16)
            keys = {"v10": k10}

    elif sys.platform == "linux":
        spec = LINUX_BROWSER_SPECS.get(b_key)
        if not spec:
            raise ValueError(f"不支持的浏览器标识: {browser}")
        k10 = hashlib.pbkdf2_hmac("sha1", b"peanuts", b"saltysalt", 1, dklen=16)
        keys = {"v10": k10}
        app_names: tuple[str, ...] = tuple(spec.get("apps") or ())
        secrets: list[str] = []
        if app_names:
            secrets = _lookup_libsecret_ctypes(app_names)
            if not secrets:
                secrets = _lookup_secret_service_gdbus(app_names)
        if not secrets:
            secrets = _lookup_kwallet_secrets(b_key)
        if not secrets and app_names:
            secrets = _lookup_secret_tool_cli(app_names)

        v11_list: list[bytes] = []
        seen_k: set[bytes] = set()
        for sec in secrets:
            dk = hashlib.pbkdf2_hmac("sha1", sec.encode("utf-8"), b"saltysalt", 1, dklen=16)
            if dk not in seen_k:
                seen_k.add(dk)
                v11_list.append(dk)
        if v11_list:
            keys["v11"] = v11_list[0]
            keys["v11_list"] = v11_list

    elif sys.platform == "win32":
        if user_data_dir is not None:
            mk = _get_windows_chromium_master_key(user_data_dir)
            if mk:
                keys["win_master"] = mk
    else:
        raise RuntimeError(f"不支持的操作系统平台: {sys.platform}")

    if keys:
        with _KEY_CACHE_LOCK:
            _KEY_CACHE[cache_id] = (time.monotonic(), keys)
    return keys


# ---------------------------------------------------------------------------
# 多浏览器 Profile 发现与 SQLite Cookie 解密提取（Chromium + Firefox）
# ---------------------------------------------------------------------------

def _discover_firefox_profiles(roots: list[Path]) -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    seen_dbs: set[Path] = set()

    def _add_ff_profile(prof_dir: Path, prof_id: str, disp_name: str) -> None:
        db_p = prof_dir / "cookies.sqlite"
        if not db_p.is_file():
            return
        try:
            resolved = db_p.resolve()
        except OSError:
            resolved = db_p
        if resolved in seen_dbs:
            return
        seen_dbs.add(resolved)
        wal_p = db_p.with_name(db_p.name + "-wal")
        mtime = max(db_p.stat().st_mtime, wal_p.stat().st_mtime if wal_p.is_file() else 0.0)
        profiles.append({
            "browser": "firefox",
            "engine": "firefox",
            "user_data_dir": prof_dir.parent,
            "profile_id": prof_id,
            "display_name": disp_name or prof_id,
            "user_name": "",
            "db_path": db_p,
            "mtime": mtime,
        })

    for root in roots:
        ini_p = root / "profiles.ini"
        if ini_p.is_file():
            try:
                cp = configparser.ConfigParser()
                cp.read(str(ini_p), encoding="utf-8")
                for sec in cp.sections():
                    if not sec.startswith("Profile"):
                        continue
                    rel = cp.get(sec, "IsRelative", fallback="1").strip() == "1"
                    raw_path = cp.get(sec, "Path", fallback="").strip()
                    name = cp.get(sec, "Name", fallback="").strip()
                    if raw_path:
                        p_dir = (root / raw_path) if rel else Path(raw_path)
                        if p_dir.is_dir():
                            _add_ff_profile(p_dir, p_dir.name, name or p_dir.name)
            except Exception:  # noqa: BLE001
                pass
        if root.is_dir():
            if (root / "cookies.sqlite").is_file():
                _add_ff_profile(root, root.name, root.name)
            for child in sorted(root.iterdir()):
                if child.is_dir() and (child / "cookies.sqlite").is_file():
                    _add_ff_profile(child, child.name, child.name)
    return profiles


def discover_browser_profiles(browser: str = "auto") -> list[dict[str, Any]]:
    """发现本机所有浏览器（或指定浏览器）包含 Cookies 数据库的 Profile 目录及元数据。"""
    b_arg = (browser or "auto").lower().strip()
    specs = _platform_specs()
    if b_arg == "auto":
        target_browsers = [b for b in SUPPORTED_BROWSER_NAMES if b != "auto" and b in specs]
    else:
        if b_arg not in specs:
            return []
        target_browsers = [b_arg]

    profiles: list[dict[str, Any]] = []
    seen_dbs: set[Path] = set()

    for b_name in target_browsers:
        roots = _browser_user_data_dirs(b_name)
        if not roots:
            continue
        engine = str(specs[b_name].get("engine") or "chromium")
        if engine == "firefox":
            for p in _discover_firefox_profiles(roots):
                try:
                    res_db = p["db_path"].resolve()
                except OSError:
                    res_db = p["db_path"]
                if res_db not in seen_dbs:
                    seen_dbs.add(res_db)
                    profiles.append(p)
            continue

        for root in roots:
            info_cache: dict[str, Any] = {}
            local_state_p = root / "Local State"
            if local_state_p.is_file():
                try:
                    ls_doc = json.loads(local_state_p.read_text(encoding="utf-8", errors="replace"))
                    info_cache = ((ls_doc.get("profile") or {}).get("info_cache")) or {}
                except Exception:  # noqa: BLE001
                    info_cache = {}

            candidates: list[Path] = []
            if (root / "Default").is_dir():
                candidates.append(root / "Default")
            candidates.extend(sorted(p for p in root.glob("Profile *") if p.is_dir()))
            # Opera 等浏览器直接将 Cookies 置于根目录
            if (root / "Network" / "Cookies").is_file() or (root / "Cookies").is_file():
                candidates.append(root)

            for prof_dir in candidates:
                db_p = prof_dir / "Network" / "Cookies"
                if not db_p.is_file():
                    db_p = prof_dir / "Cookies"
                if not db_p.is_file():
                    continue
                try:
                    res_db = db_p.resolve()
                except OSError:
                    res_db = db_p
                if res_db in seen_dbs:
                    continue
                seen_dbs.add(res_db)
                prof_id = "Default" if prof_dir == root else prof_dir.name
                meta = info_cache.get(prof_id) if isinstance(info_cache, dict) else {}
                if not isinstance(meta, dict):
                    meta = {}
                wal_p = db_p.with_name(db_p.name + "-wal")
                mtime = max(
                    db_p.stat().st_mtime,
                    wal_p.stat().st_mtime if wal_p.is_file() else 0.0,
                )
                profiles.append({
                    "browser": b_name,
                    "engine": "chromium",
                    "user_data_dir": root,
                    "profile_id": prof_id,
                    "display_name": str(meta.get("name") or prof_id),
                    "user_name": str(meta.get("user_name") or ""),
                    "db_path": db_p,
                    "mtime": mtime,
                })

    profiles.sort(key=lambda x: float(x["mtime"]), reverse=True)
    return profiles


def _strip_chromium_domain_prefix(plaintext: bytes, host_key: str, meta_version: int) -> str:
    """精确剥除 Chromium Cookie DB v24+ 在明文前附加的 32 字节 SHA-256(host_key) 前缀。"""
    expected_hash = hashlib.sha256(host_key.encode("utf-8")).digest()
    if len(plaintext) >= 32 and plaintext[:32] == expected_hash:
        plaintext = plaintext[32:]
    elif meta_version >= 24 and len(plaintext) > 32:
        head, tail = plaintext[:32], plaintext[32:]
        if any(b < 0x20 or b > 0x7E for b in head) and all(0x20 <= b <= 0x7E for b in tail):
            plaintext = tail
    return plaintext.decode("utf-8", errors="ignore").strip()


def _copy_sqlite_snapshot(db_path: Path, tmp_dir: Path, name: str) -> Path:
    dst_db = tmp_dir / name
    shutil.copy2(db_path, dst_db)
    for suffix in ("-wal", "-shm"):
        side = db_path.with_name(db_path.name + suffix)
        if side.is_file():
            try:
                shutil.copy2(side, tmp_dir / (name + suffix))
            except OSError:
                pass
    return dst_db


def _extract_profile_google_cookies(db_path: Path, keys: dict[str, Any]) -> tuple[dict[str, str], int, bool]:
    """从单个 Chromium Profile 的 Cookies (+ -wal/-shm) 快照中解密 `.google.com` 白名单会话 Cookie。"""
    with tempfile.TemporaryDirectory(prefix="agx_cdb_") as td:
        td_p = Path(td)
        os.chmod(td_p, 0o700)
        dst_db = _copy_sqlite_snapshot(db_path, td_p, "Cookies")

        conn = sqlite3.connect(str(dst_db))
        try:
            cur = conn.cursor()
            meta_ver = 0
            try:
                row = cur.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
                if row and str(row[0]).isdigit():
                    meta_ver = int(row[0])
            except sqlite3.Error:
                meta_ver = 0

            host_ph = ",".join("?" for _ in ALLOWED_GOOGLE_HOSTS)
            name_ph = ",".join("?" for _ in GOOGLE_COOKIE_WHITELIST)
            sql = (
                f"SELECT host_key, name, value, encrypted_value, expires_utc, last_access_utc "
                f"FROM cookies WHERE host_key IN ({host_ph}) AND name IN ({name_ph})"
            )
            rows = cur.execute(sql, (*ALLOWED_GOOGLE_HOSTS, *GOOGLE_COOKIE_WHITELIST)).fetchall()
        finally:
            conn.close()

    rows.sort(key=lambda r: (_host_domain_rank(str(r[0] or "")), int(r[5] or 0)))

    now_chrome_us = int((time.time() + 11644473600) * 1_000_000)
    jar: dict[str, str] = {}
    latest_access = 0
    has_gemini_host = False

    def _decrypt_posix_row(enc_bytes: bytes, host_key: str) -> str:
        prefix = enc_bytes[:3].decode("ascii", errors="ignore")
        cand_raw = keys.get("v11_list") if prefix == "v11" and keys.get("v11_list") else keys.get(prefix)
        cand_keys: list[bytes] = (
            list(cand_raw)
            if isinstance(cand_raw, (list, tuple))
            else ([cand_raw] if isinstance(cand_raw, (bytes, bytearray)) else [])
        )
        for dec_key in cand_keys:
            pt = _aes128_cbc_decrypt(bytes(dec_key), enc_bytes[3:])
            if not pt:
                continue
            cleaned = _strip_chromium_domain_prefix(pt, host_key, meta_ver)
            if cleaned and all(0x20 <= ord(ch) <= 0x7E for ch in cleaned) and not any(ch in cleaned for ch in (";", "\r", "\n", "\x00")):
                return cleaned
        return ""

    def _decrypt_windows_row(enc_bytes: bytes, host_key: str) -> str:
        prefix = enc_bytes[:3]
        if prefix == b"v20":
            return ""
        if prefix in (b"v10", b"v11"):
            mk = keys.get("win_master")
            if isinstance(mk, (bytes, bytearray)) and len(enc_bytes) > 31:
                nonce = enc_bytes[3:15]
                ct = enc_bytes[15:-16]
                tag = enc_bytes[-16:]
                pt = _aes256_gcm_decrypt_windows_bcrypt(bytes(mk), nonce, ct, tag)
                if pt:
                    return _strip_chromium_domain_prefix(pt, host_key, meta_ver)
            return ""
        pt = _dpapi_unprotect(enc_bytes)
        if pt:
            return _strip_chromium_domain_prefix(pt, host_key, meta_ver)
        return ""

    for host_key, name, plain_val, enc_val, expires_utc, last_access_utc in rows:
        if expires_utc and int(expires_utc) > 0 and int(expires_utc) < now_chrome_us:
            continue
        val_str = str(plain_val or "").strip()
        if not val_str and enc_val:
            enc_bytes = bytes(enc_val)
            if sys.platform == "win32":
                val_str = _decrypt_windows_row(enc_bytes, str(host_key))
            else:
                val_str = _decrypt_posix_row(enc_bytes, str(host_key))
        if val_str and not any(ch in val_str for ch in (";", "\r", "\n", "\x00")):
            jar[str(name)] = val_str
            latest_access = max(latest_access, int(last_access_utc or 0))
            if _host_domain_rank(str(host_key)) == 2 or str(name) in ("OSID", "__Secure-OSID"):
                has_gemini_host = True

    return jar, latest_access, has_gemini_host


def _extract_firefox_google_cookies(db_path: Path) -> tuple[dict[str, str], int, bool]:
    """从单个 Firefox `cookies.sqlite` (+ -wal/-shm) 快照中读取 `.google.com` 白名单 Cookie。"""
    with tempfile.TemporaryDirectory(prefix="agx_ff_") as td:
        td_p = Path(td)
        os.chmod(td_p, 0o700)
        dst_db = _copy_sqlite_snapshot(db_path, td_p, "cookies.sqlite")
        conn = sqlite3.connect(str(dst_db))
        try:
            cur = conn.cursor()
            host_ph = ",".join("?" for _ in ALLOWED_GOOGLE_HOSTS)
            name_ph = ",".join("?" for _ in GOOGLE_COOKIE_WHITELIST)
            sql = (
                f"SELECT host, name, value, expiry, lastAccessed "
                f"FROM moz_cookies WHERE host IN ({host_ph}) AND name IN ({name_ph})"
            )
            rows = cur.execute(sql, (*ALLOWED_GOOGLE_HOSTS, *GOOGLE_COOKIE_WHITELIST)).fetchall()
        finally:
            conn.close()

    rows.sort(key=lambda r: (_host_domain_rank(str(r[0] or "")), int(r[4] or 0)))

    now_sec = time.time()
    jar: dict[str, str] = {}
    latest_access = 0
    has_gemini_host = False

    for host, name, val, expiry, last_accessed in rows:
        exp_val = int(expiry or 0)
        if exp_val > 0:
            exp_sec = exp_val / 1000.0 if exp_val > 10**12 else float(exp_val)
            if exp_sec < now_sec:
                continue
        val_str = str(val or "").strip()
        if val_str and not any(ch in val_str for ch in (";", "\r", "\n", "\x00")):
            jar[str(name)] = val_str
            la_int = int(last_accessed or 0)
            # 统一换算到近似微秒尺度便于与 Chromium 对齐排序
            if la_int > 0 and la_int < 10**13:
                la_int *= 1_000_000 if la_int < 10**10 else 1
            latest_access = max(latest_access, la_int)
            if _host_domain_rank(str(host)) == 2 or str(name) in ("OSID", "__Secure-OSID"):
                has_gemini_host = True

    return jar, latest_access, has_gemini_host


def _profile_has_google_cookie_rows(db_path: Path) -> bool:
    """零钥匙串开销的快速 SQLite 预检：确认该 Chromium Profile 存在 `.google.com` 核心登录行，避免对未登录浏览器触发系统钥匙串弹窗。"""
    with tempfile.TemporaryDirectory(prefix="agx_cprobe_") as td:
        td_p = Path(td)
        os.chmod(td_p, 0o700)
        try:
            dst_db = _copy_sqlite_snapshot(db_path, td_p, "Cookies")
            conn = sqlite3.connect(str(dst_db))
            try:
                cur = conn.cursor()
                host_ph = ",".join("?" for _ in ALLOWED_GOOGLE_HOSTS)
                check_keys = ("__Secure-1PSID", "SAPISID", "__Secure-3PAPISID")
                key_ph = ",".join("?" for _ in check_keys)
                rows = cur.execute(
                    f"SELECT DISTINCT name FROM cookies WHERE host_key IN ({host_ph}) AND name IN ({key_ph})",
                    (*ALLOWED_GOOGLE_HOSTS, *check_keys),
                ).fetchall()
                names = {str(r[0]) for r in rows}
                return "__Secure-1PSID" in names and ("SAPISID" in names or "__Secure-3PAPISID" in names)
            finally:
                conn.close()
        except Exception:  # noqa: BLE001
            return False


def scan_chrome_google_sessions(
    *,
    browser: str = "auto",
    profile: str | None = None,
    interactive: bool = True,
) -> list[dict[str, Any]]:
    """扫描本机全部已安装浏览器（或指定浏览器）的有效 Google 登录态 Cookie。"""
    b_arg = (browser or "auto").lower().strip()
    profiles = discover_browser_profiles(b_arg)
    if not profiles:
        if b_arg == "auto":
            raise RuntimeError("未在本机找到任何受支持浏览器的 Cookies 数据库。")
        raise RuntimeError(f"未在本机找到 {browser} 浏览器的 Cookies 数据库。")

    if profile:
        want = profile.strip().lower()
        profiles = [
            p
            for p in profiles
            if p["profile_id"].lower() == want
            or p["display_name"].lower() == want
            or (p["user_name"] and want in p["user_name"].lower())
        ]
        if not profiles:
            raise ValueError(f"未找到匹配的浏览器 Profile: {profile!r}")

    derived_cache: dict[tuple[str, str], dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    seen_tokens: set[tuple[str, str]] = set()
    first_darwin_chromium_browser = ""

    for p in profiles:
        p_browser = str(p["browser"])
        p_engine = str(p.get("engine") or "chromium")
        jar: dict[str, str] = {}
        latest_us = 0
        has_gemini_host = False

        try:
            if p_engine == "firefox":
                jar, latest_us, has_gemini_host = _extract_firefox_google_cookies(p["db_path"])
            else:
                if not _profile_has_google_cookie_rows(p["db_path"]):
                    continue
                if sys.platform == "darwin" and b_arg == "auto" and first_darwin_chromium_browser and p_browser != first_darwin_chromium_browser:
                    continue
                udd = p.get("user_data_dir")
                dk_key = (p_browser, str(udd) if udd else "")
                if dk_key not in derived_cache:
                    # 仅在显式指定单个浏览器时允许向上抛 Keychain 拒绝异常；auto 扫描单浏览器异常时继续扫描其他浏览器
                    try:
                        derived_cache[dk_key] = _derive_browser_keys(
                            p_browser,
                            interactive=interactive or (b_arg != "auto"),
                            user_data_dir=udd if isinstance(udd, Path) else None,
                        )
                    except Exception:  # noqa: BLE001
                        if b_arg != "auto":
                            raise
                        derived_cache[dk_key] = {}
                keys = derived_cache[dk_key]
                if not keys and sys.platform == "darwin" and not interactive and b_arg == "auto":
                    continue
                jar, latest_us, has_gemini_host = _extract_profile_google_cookies(p["db_path"], keys)
                if sys.platform == "darwin" and _has_core_cookies(jar) and not first_darwin_chromium_browser:
                    first_darwin_chromium_browser = p_browser
        except Exception:  # noqa: BLE001
            if b_arg != "auto" and len(profiles) == 1:
                raise
            continue

        if not _has_core_cookies(jar):
            continue

        token_sig = (jar.get("__Secure-1PSID", ""), jar.get("__Secure-1PSIDTS", ""))
        if token_sig in seen_tokens:
            continue
        seen_tokens.add(token_sig)

        has_ts = int("__Secure-1PSIDTS" in jar or "__Secure-3PSIDTS" in jar)
        signing_ok = int(bool(jar.get("SAPISID") or jar.get("__Secure-3PAPISID")))
        cookie_header = "; ".join(f"{k}={v}" for k, v in jar.items())
        results.append({
            "browser": p_browser,
            "engine": p_engine,
            "profile_id": p["profile_id"],
            "display_name": p["display_name"],
            "user_name": p["user_name"],
            "cookies": jar,
            "cookie_str": cookie_header,
            "key_count": len(jar),
            "has_gemini_host": int(has_gemini_host),
            "has_ts": has_ts,
            "signing_ok": signing_ok,
            "latest_access_utc": latest_us,
        })

    results.sort(
        key=lambda r: (
            r["has_gemini_host"],
            r["has_ts"],
            r["signing_ok"],
            r["key_count"],
            r["latest_access_utc"],
        ),
        reverse=True,
    )
    return results


# ---------------------------------------------------------------------------
# Set-Cookie 解析与 Google RotateCookies 静默轮换续期
# ---------------------------------------------------------------------------

def parse_set_cookie_headers(header_lines: list[str]) -> dict[str, str]:
    """从 HTTP 响应头中安全解析并过滤出白名单 Google Cookie 更新键值。"""
    updates: dict[str, str] = {}
    now_ts = time.time()
    for raw_line in header_lines:
        line = (raw_line or "").strip()
        if not line or ":" not in line:
            continue
        hdr_name, _, hdr_val = line.partition(":")
        if hdr_name.strip().lower() != "set-cookie":
            continue
        segments = [seg.strip() for seg in hdr_val.split(";")]
        if not segments or "=" not in segments[0]:
            continue
        c_name, _, c_val = segments[0].partition("=")
        c_name = c_name.strip()
        c_val = c_val.strip()
        if c_name not in _WHITELIST_SET:
            continue
        if not c_val or c_val.lower() in ("deleted", "expired", '""'):
            continue
        if any(ch in c_val for ch in (";", "\r", "\n", "\x00")):
            continue

        domain_ok = True
        expired = False
        for attr in segments[1:]:
            if not attr or "=" not in attr:
                continue
            ak, _, av = attr.partition("=")
            ak_l = ak.strip().lower()
            av_s = av.strip()
            if ak_l == "domain":
                d_norm = av_s.lower().lstrip(".")
                if d_norm not in ("google.com", "gemini.google.com"):
                    domain_ok = False
                    break
            elif ak_l == "max-age":
                try:
                    if int(av_s) <= 0:
                        expired = True
                        break
                except ValueError:
                    pass
            elif ak_l == "expires":
                try:
                    dt = email.utils.parsedate_to_datetime(av_s)
                    if dt.tzinfo is None:
                        import datetime as _dt

                        dt = dt.replace(tzinfo=_dt.timezone.utc)
                    if dt.timestamp() <= now_ts:
                        expired = True
                        break
                except Exception:  # noqa: BLE001
                    pass

        if domain_ok and not expired:
            updates[c_name] = c_val
    return updates


def merge_cookie_updates(existing_cookie_str: str, updates: dict[str, str]) -> tuple[str, bool]:
    """将轮换更新的白名单 Cookie 合并进现有 Cookie 串，返回 (merged_str, changed)。"""
    import agx_cli as ga

    pairs = ga.cookie_to_dict(existing_cookie_str)
    changed = False
    for k, v in updates.items():
        if k in _WHITELIST_SET and v and not any(ch in v for ch in (";", "\r", "\n", "\x00")):
            if pairs.get(k) != v:
                pairs[k] = v
                changed = True
    if not pairs:
        return "", False
    merged = "; ".join(f"{k}={v}" for k, v in pairs.items())
    return merged, changed


def rotate_google_cookies(cookie_str: str, *, timeout: int = 15) -> tuple[bool, str]:
    """直接调用 `accounts.google.com/RotateCookies` 无浏览器刷新 `__Secure-1PSIDTS` 等轮换令牌。"""
    import agx_cli as ga

    pairs = ga.cookie_to_dict(cookie_str)
    if not pairs.get("__Secure-1PSID"):
        return False, cookie_str

    rotate_url = os.environ.get("AGX_ROTATE_COOKIES_URL", "").strip() or "https://accounts.google.com/RotateCookies"
    hdrs: list[str] = []
    try:
        http_status, _, _ = ga.run_curl_request(
            url=rotate_url,
            method="POST",
            headers=[
                "Origin: https://accounts.google.com",
                "Referer: https://accounts.google.com/",
                "Content-Type: application/json",
                f"Cookie: {cookie_str}",
            ],
            body='[000,"-0000000000000000000"]',
            timeout=timeout,
            with_meta=True,
            dump_headers_out=hdrs,
        )
    except Exception:  # noqa: BLE001
        return False, cookie_str

    if http_status != "200" or not hdrs:
        return False, cookie_str

    updates = parse_set_cookie_headers(hdrs)
    if not updates:
        return False, cookie_str
    merged, changed = merge_cookie_updates(cookie_str, updates)
    return changed, (merged if changed else cookie_str)


# ---------------------------------------------------------------------------
# 内置纯标准库回环 CDP WebSocket 客户端 + 零 cURL 浏览器引导登录
# ---------------------------------------------------------------------------

def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    return h in ("127.0.0.1", "localhost", "::1")


def _recv_exact(sock: socket.socket, buf: bytearray, n: int) -> bytes:
    while len(buf) < n:
        chunk = sock.recv(max(4096, n - len(buf)))
        if not chunk:
            raise ConnectionError("CDP WebSocket 连接提前关闭")
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


def _ws_send_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    mask = os.urandom(4)
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length <= 0xFFFF:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _cdp_send_command(
    ws_url: str,
    method: str,
    params: dict[str, Any] | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """纯标准库最小 RFC 6455 客户端，向本地回环 CDP WebSocket 发送单条指令并等待响应。"""
    parsed = urllib.parse.urlparse(ws_url)
    if parsed.scheme not in ("ws", "wss") or not _is_loopback_host(parsed.hostname or ""):
        raise ValueError(f"出于安全策略，仅允许连接本机回环 CDP WebSocket，拒绝: {ws_url}")
    if parsed.scheme != "ws":
        raise ValueError("仅支持本机 ws:// CDP 回环连接")

    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    req_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
        "",
        "",
    ]

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall("\r\n".join(req_lines).encode("ascii"))

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("CDP WebSocket 握手无响应")
            buf.extend(chunk)
        hdr_end = buf.index(b"\r\n\r\n") + 4
        hdr_text = bytes(buf[:hdr_end]).decode("latin1", errors="replace")
        del buf[:hdr_end]
        if "101" not in hdr_text.splitlines()[0]:
            raise RuntimeError(f"CDP WebSocket 握手失败: {hdr_text.splitlines()[0]}")

        cmd_id = 1
        req_payload = json.dumps({"id": cmd_id, "method": method, "params": params or {}}).encode("utf-8")
        _ws_send_frame(sock, 0x1, req_payload)

        frag_buf = bytearray()
        while True:
            b0, b1 = _recv_exact(sock, buf, 2)
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            plen = b1 & 0x7F
            if plen == 126:
                plen = struct.unpack("!H", _recv_exact(sock, buf, 2))[0]
            elif plen == 127:
                plen = struct.unpack("!Q", _recv_exact(sock, buf, 8))[0]
            mask_key = _recv_exact(sock, buf, 4) if masked else b""
            data = _recv_exact(sock, buf, plen) if plen else b""
            if masked:
                data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))

            if opcode == 0x8:
                raise ConnectionError("CDP WebSocket 已关闭")
            if opcode == 0x9:
                _ws_send_frame(sock, 0xA, data)
                continue
            if opcode == 0xA:
                continue

            if opcode in (0x1, 0x2):
                frag_buf = bytearray(data)
            elif opcode == 0x0:
                frag_buf.extend(data)
            else:
                continue

            if not fin:
                continue

            try:
                msg = json.loads(frag_buf.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("id") == cmd_id:
                if msg.get("error"):
                    raise RuntimeError(f"CDP 错误: {msg['error']}")
                res = msg.get("result")
                return res if isinstance(res, dict) else {}


def _normalize_loopback_cdp_url(cdp_url: str) -> tuple[str, int]:
    raw = (cdp_url or "").strip()
    if raw.isdigit():
        return "127.0.0.1", int(raw)
    if "://" not in raw:
        raw = f"http://{raw}"
    p = urllib.parse.urlparse(raw)
    host = p.hostname or ""
    if not _is_loopback_host(host):
        raise ValueError(f"出于安全策略，--cdp-url 仅允许连接本机回环地址，拒绝: {cdp_url}")
    port = p.port or 9222
    return host, port


def extract_cookies_via_cdp(cdp_url: str, *, timeout: float = 8.0) -> dict[str, str]:
    """从运行中的 Chromium `--remote-debugging-port` 端点提取 `.google.com` 白名单 Cookie。"""
    host, port = _normalize_loopback_cdp_url(cdp_url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    ws_url = ""
    for endpoint in (f"http://{host}:{port}/json/version", f"http://{host}:{port}/json/list"):
        try:
            with opener.open(endpoint, timeout=min(timeout, 3.0)) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("webSocketDebuggerUrl"):
                ws_url = str(data["webSocketDebuggerUrl"])
                break
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and item.get("webSocketDebuggerUrl"):
                        ws_url = str(item["webSocketDebuggerUrl"])
                        break
            if ws_url:
                break
        except Exception:  # noqa: BLE001
            continue

    if not ws_url:
        raise RuntimeError(f"无法连接 CDP 端点 http://{host}:{port}/json/version")

    raw_cookies: list[Any] = []
    for cdp_method in ("Storage.getCookies", "Network.getAllCookies"):
        try:
            res = _cdp_send_command(ws_url, cdp_method, timeout=timeout)
            cand = res.get("cookies")
            if isinstance(cand, list):
                raw_cookies = cand
                break
        except Exception:  # noqa: BLE001
            continue

    now_ts = time.time()
    filtered: list[tuple[int, str, str]] = []
    for item in raw_cookies:
        if not isinstance(item, dict):
            continue
        domain = str(item.get("domain") or "").strip().lower()
        name = str(item.get("name") or "").strip()
        val = str(item.get("value") or "").strip()
        if domain not in _ALLOWED_HOSTS_SET or name not in _WHITELIST_SET or not val:
            continue
        if any(ch in val for ch in (";", "\r", "\n", "\x00")):
            continue
        exp = item.get("expires")
        if isinstance(exp, (int, float)) and exp > 0 and exp < now_ts:
            continue
        filtered.append((_host_domain_rank(domain), name, val))

    filtered.sort(key=lambda x: x[0])
    return {name: val for _, name, val in filtered}


def find_chromium_binary() -> str | None:
    """查找本机可用的 Chromium 系浏览器可执行文件（供零 cURL 引导登录使用）。"""
    env_bin = os.environ.get("AGX_BROWSER_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin

    if sys.platform == "darwin":
        candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
        ]
        for c in candidates:
            if Path(c).is_file():
                return c
        return None

    if sys.platform == "win32":
        win_candidates = [
            r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
            r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
            r"%LocalAppData%\Google\Chrome\Application\chrome.exe",
            r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
            r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
            r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe",
        ]
        for raw_c in win_candidates:
            p = Path(os.path.expandvars(raw_c))
            if p.is_file():
                return str(p)
        return None

    for name in ("google-chrome", "google-chrome-stable", "google-chrome-beta", "chromium", "chromium-browser", "microsoft-edge", "brave-browser", "vivaldi"):
        found = shutil.which(name)
        if found:
            return found
    return None


def has_gui_display() -> bool:
    if sys.platform == "linux":
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def _pick_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _load_auth_cfg() -> dict[str, Any]:
    try:
        import agx_cli as ga

        ucfg = ga._load_user_cfg()
        auth_cfg = ucfg.get("auth")
        return auth_cfg if isinstance(auth_cfg, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def interactive_browser_login(
    *,
    authuser: str | None = None,
    wait_seconds: int = 180,
    palette: Any = None,
    quiet: bool = False,
    auto_refresh: bool | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """拉起内置隔离浏览器窗口引导用户登录 Google Gemini，并通过本地 CDP 自动抓回 Cookie。"""
    import agx_cli as ga

    auth_cfg = _load_auth_cfg()
    cfg_au = str(auth_cfg.get("authuser") or "auto").strip()
    eff_au = authuser if authuser is not None else (None if cfg_au.lower() == "auto" else cfg_au)
    eff_auto_refresh = bool(auth_cfg.get("auto_refresh", True)) if auto_refresh is None else bool(auto_refresh)
    raw_pp = str(auth_cfg.get("page_path") or "auto").strip().lower()
    page_path = "/app" if raw_pp in ("/app", "app") else "/agent"

    pal = palette or ga.AnsiPalette("auto")
    bin_path = find_chromium_binary()
    if not bin_path:
        raise RuntimeError("未在本机找到 Chromium/Chrome 浏览器可执行文件，无法启动内置登录窗口。")
    if not has_gui_display():
        raise RuntimeError("当前会话无图形界面 (DISPLAY/WAYLAND_DISPLAY 未设置)，无法打开浏览器登录窗口。")

    prof_dir = _get_agx_browser_profile_dir()
    prof_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(prof_dir, 0o700)
    except OSError:
        pass

    port = _pick_loopback_port()
    target_url = ga.build_agent_page_url(eff_au or "0", page_path)
    cmd = [
        bin_path,
        f"--user-data-dir={prof_dir}",
        f"--remote-debugging-port={port}",
        "--no-first-run",
        "--no-default-browser-check",
        "--new-window",
        target_url,
    ]
    if not quiet:
        print(pal.meta(f"正在打开专用登录浏览器窗口 ({Path(bin_path).name})，请在浏览器中完成 Google 登录..."), flush=True)
        print(pal.meta(f"目标页面: {target_url}  (最长等待 {wait_seconds} 秒，登录成功后将自动接管，无需手动复制 cURL)"), flush=True)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + max(15, int(wait_seconds))
    cdp_endpoint = f"http://127.0.0.1:{port}"
    last_sig = ""

    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            time.sleep(2.0)
            try:
                jar = extract_cookies_via_cdp(cdp_endpoint, timeout=4.0)
            except Exception:  # noqa: BLE001
                continue
            if not _has_core_cookies(jar):
                continue
            sig = f"{jar.get('__Secure-1PSID', '')}:{jar.get('__Secure-1PSIDTS', '')}"
            if sig == last_sig:
                continue
            last_sig = sig
            cookie_str = "; ".join(f"{k}={v}" for k, v in jar.items())
            ga.write_secret_file(ga.COOKIE_FILE, cookie_str + "\n")
            try:
                state = ga.perform_sync(
                    allow_unauth=False,
                    show_secrets=False,
                    authuser_override=eff_au,
                    palette=pal,
                    quiet=quiet,
                )
            except Exception:  # noqa: BLE001
                continue
            if state.get("logged_in"):
                with ga._state_flock():
                    disk = ga.load_state() or state
                    disk["cookie_source"] = {
                        "mode": "chrome",
                        "browser": "agx-browser",
                        "profile_id": "Default",
                        "auto_refresh": eff_auto_refresh,
                        "refreshed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    }
                    ga.save_state(disk)
                    state["cookie_source"] = disk["cookie_source"]
                if not quiet:
                    print(pal.ok("✓ 已通过内置登录浏览器自动捕获并同步 Gemini 会话！"), flush=True)
                return True, ga.load_cookie() or cookie_str, state
    except KeyboardInterrupt:
        if not quiet:
            print(pal.warn("\n已取消浏览器引导登录。"), file=sys.stderr)
        return False, "", {}
    finally:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
    return False, "", {}


# ---------------------------------------------------------------------------
# 统一引导登录、自愈刷新与后台保活入口
# ---------------------------------------------------------------------------

def _persist_cookie_source(
    state: dict[str, Any],
    *,
    mode: str,
    browser: str = "",
    profile_id: str = "",
    auto_refresh: bool = True,
) -> dict[str, Any]:
    import agx_cli as ga

    src: dict[str, Any] = {
        "mode": mode,
        "auto_refresh": bool(auto_refresh),
        "refreshed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    if browser:
        src["browser"] = browser
    if profile_id:
        src["profile_id"] = profile_id
    with ga._state_flock():
        disk = ga.load_state() or dict(state)
        disk["cookie_source"] = src
        ga.save_state(disk)
        state["cookie_source"] = src
    return state


def _validate_candidate_cookie(
    cand_cookie: str,
    *,
    authuser: str | None = None,
    palette: Any = None,
    quiet: bool = True,
    show_secrets: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    import agx_cli as ga

    if not cand_cookie:
        return False, "", {}
    ga.write_secret_file(ga.COOKIE_FILE, cand_cookie + "\n")
    try:
        st = ga.perform_sync(
            allow_unauth=False,
            show_secrets=show_secrets,
            authuser_override=authuser,
            palette=palette,
            quiet=quiet,
        )
        if st.get("logged_in"):
            return True, ga.load_cookie() or cand_cookie, st
    except Exception:  # noqa: BLE001
        pass

    # 若磁盘上的 __Secure-1PSIDTS 已老化（例如浏览器久未打开），尝试用 RotateCookies 就地焕新再验证
    rot_ok, rot_ck = rotate_google_cookies(cand_cookie)
    if rot_ok and rot_ck:
        ga.write_secret_file(ga.COOKIE_FILE, rot_ck + "\n")
        try:
            st2 = ga.perform_sync(
                allow_unauth=False,
                show_secrets=show_secrets,
                authuser_override=authuser,
                palette=palette,
                quiet=quiet,
            )
            if st2.get("logged_in"):
                return True, ga.load_cookie() or rot_ck, st2
        except Exception:  # noqa: BLE001
            pass
    return False, "", {}


def bootstrap_chrome_login(
    *,
    browser: str = "",
    profile: str | None = None,
    authuser: str | None = None,
    palette: Any = None,
    quiet: bool = False,
    auto_refresh: bool | None = None,
    show_secrets: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    """一键扫描本地所有受支持浏览器的 `.google.com` 登录态并执行首次同步与绑定（默认读取 config.json auth 配置）。"""
    if not is_supported_platform():
        return False, "", {}
    if os.environ.get("GEMINI_COOKIE", "").strip():
        return False, "", {}
    import agx_cli as ga

    auth_cfg = _load_auth_cfg()
    eff_browser = (browser or str(auth_cfg.get("browser") or "auto")).strip() or "auto"
    eff_profile = profile if profile is not None else (str(auth_cfg.get("profile") or "").strip() or None)
    cfg_au = str(auth_cfg.get("authuser") or "auto").strip()
    eff_authuser = authuser if authuser is not None else (None if cfg_au.lower() == "auto" else cfg_au)
    eff_auto_refresh = bool(auth_cfg.get("auto_refresh", True)) if auto_refresh is None else bool(auto_refresh)

    pal = palette or ga.AnsiPalette("auto")
    if not quiet:
        target_label = "本机各浏览器" if eff_browser.lower() == "auto" else f"本机 {eff_browser} 浏览器"
        print(pal.meta(f"正在自动扫描{target_label}的 Google 登录态 (仅读取 .google.com 白名单键)..."), flush=True)
    sessions = scan_chrome_google_sessions(
        browser=eff_browser,
        profile=eff_profile,
        interactive=sys.stdin.isatty(),
    )
    if not sessions:
        return False, "", {}

    for cand in sessions:
        if not quiet:
            acct = f" · {ga.mask_secret(cand['user_name'], show_secrets)}" if cand["user_name"] else ""
            print(
                pal.meta(
                    f"检测到本地会话: {cand['browser']}/{cand['profile_id']} ({cand['display_name']}{acct}, {cand['key_count']} 键)，正在自动连接..."
                ),
                flush=True,
            )
        ok_val, final_ck, state = _validate_candidate_cookie(
            cand["cookie_str"],
            authuser=eff_authuser,
            palette=pal,
            quiet=quiet,
            show_secrets=show_secrets,
        )
        if ok_val:
            _persist_cookie_source(
                state,
                mode="chrome",
                browser=cand["browser"],
                profile_id=cand["profile_id"],
                auto_refresh=eff_auto_refresh,
            )
            if not quiet:
                if eff_auto_refresh:
                    print(pal.ok(f"已自动连接本地 {cand['browser']} ({cand['profile_id']}) 并开启过期自动无感续期。"), flush=True)
                else:
                    print(pal.ok(f"已自动连接本地 {cand['browser']} ({cand['profile_id']})。"), flush=True)
            return True, final_ck, state
    return False, "", {}


def try_auto_refresh_from_chrome(
    state: dict[str, Any],
    *,
    current_cookie: str = "",
    force_all_browsers: bool = False,
    allow_browser_scan: bool = True,
) -> tuple[bool, str, dict[str, Any]]:
    """全自动无感刷新 Cookie 与 XSRF：优先 RotateCookies 轮换 -> 绑定浏览器 -> 全浏览器自动扫描。"""
    global _LAST_AUTO_REFRESH_TS, _LAST_AUTO_REFRESH_OK, _LAST_AUTO_REFRESH_SIG
    if os.environ.get("GEMINI_COOKIE", "").strip():
        return False, "", state

    auth_cfg = _load_auth_cfg()
    src = state.get("cookie_source")
    src_ar = src.get("auto_refresh") if isinstance(src, dict) and "auto_refresh" in src else auth_cfg.get("auto_refresh", True)
    if src_ar is False and not force_all_browsers:
        return False, "", state

    if not force_all_browsers and not (isinstance(src, dict) and src.get("mode") in ("chrome", "manual", "auto", "cdp")):
        # 兼容历史版本：当允许扫描或已有本地 Cookie 时仍可尝试 RotateCookies
        if not allow_browser_scan and not current_cookie:
            return False, "", state

    import agx_cli as ga

    with _AUTO_REFRESH_LOCK:
        cur_ck = (current_cookie or ga.load_cookie() or "").strip()
        now = time.monotonic()
        if (now - _LAST_AUTO_REFRESH_TS) < _MIN_REFRESH_INTERVAL_SEC:
            if _LAST_AUTO_REFRESH_OK:
                disk_ck = (ga.load_cookie() or "").strip()
                disk_st = ga.load_state() or state
                # 仅当磁盘中确实已是更新后且有效的新 Cookie（与调用方刚失败的旧 Cookie 不同）时复用
                if disk_ck and disk_ck != cur_ck and disk_st.get("logged_in"):
                    return True, disk_ck, disk_st
            return False, "", state

        _LAST_AUTO_REFRESH_TS = now
        _LAST_AUTO_REFRESH_OK = False
        _LAST_AUTO_REFRESH_SIG = ""

        cfg_au = str(auth_cfg.get("authuser") or "auto").strip()
        prev_au = str(state.get("authuser") or "").strip()
        authuser_arg: str | None = prev_au or (None if cfg_au.lower() == "auto" else cfg_au)
        eff_ar = bool(src_ar)

        # 第一层：直接用当前 Cookie 调 Google RotateCookies（零浏览器依赖，覆盖 manual 与关闭的浏览器）
        if cur_ck:
            rot_ok, rot_ck = rotate_google_cookies(cur_ck)
            if rot_ok and rot_ck:
                ga.write_secret_file(ga.COOKIE_FILE, rot_ck + "\n")
                try:
                    new_st = ga.perform_sync(
                        allow_unauth=False,
                        quiet=True,
                        authuser_override=authuser_arg,
                    )
                    if new_st.get("logged_in"):
                        mode_s = str(src.get("mode") or "auto") if isinstance(src, dict) else "auto"
                        b_s = str(src.get("browser") or "") if isinstance(src, dict) else ""
                        p_s = str(src.get("profile_id") or "") if isinstance(src, dict) else ""
                        _persist_cookie_source(new_st, mode=mode_s, browser=b_s, profile_id=p_s, auto_refresh=eff_ar)
                        final_ck = ga.load_cookie() or rot_ck
                        _LAST_AUTO_REFRESH_OK = True
                        _LAST_AUTO_REFRESH_SIG = final_ck
                        return True, final_ck, new_st
                except Exception:  # noqa: BLE001
                    pass

        if not allow_browser_scan or not is_supported_platform():
            return False, "", state

        # 第二层：若绑定了具体浏览器/Profile，优先扫描该来源
        bound_browser = str(src.get("browser") or "").strip() if isinstance(src, dict) else ""
        bound_prof = str(src.get("profile_id") or "").strip() if isinstance(src, dict) else ""
        interactive = sys.stdin.isatty()

        if bound_browser and bound_browser != "auto":
            try:
                sessions = scan_chrome_google_sessions(
                    browser=bound_browser,
                    profile=bound_prof or None,
                    interactive=interactive,
                )
                if not sessions and bound_prof:
                    sessions = scan_chrome_google_sessions(
                        browser=bound_browser,
                        profile=None,
                        interactive=interactive,
                    )
                for cand in sessions:
                    ok_val, final_ck, new_st = _validate_candidate_cookie(
                        cand["cookie_str"],
                        authuser=authuser_arg,
                        quiet=True,
                    )
                    if ok_val:
                        _persist_cookie_source(
                            new_st,
                            mode="chrome",
                            browser=cand["browser"],
                            profile_id=cand["profile_id"],
                            auto_refresh=eff_ar,
                        )
                        _LAST_AUTO_REFRESH_OK = True
                        _LAST_AUTO_REFRESH_SIG = final_ck
                        return True, final_ck, new_st
            except Exception:  # noqa: BLE001
                pass

        # 第三层：全浏览器自动扫描（包括首次发现 Chrome/Chromium/Edge/Brave/Firefox/agx-browser）
        if force_all_browsers or not isinstance(src, dict) or src.get("mode") in ("chrome", "auto", None):
            eff_b = str(auth_cfg.get("browser") or "auto").strip() or "auto"
            eff_p = str(auth_cfg.get("profile") or "").strip() or None
            try:
                sessions = scan_chrome_google_sessions(
                    browser=eff_b,
                    profile=eff_p,
                    interactive=interactive,
                )
                for cand in sessions:
                    ok_val, final_ck, new_st = _validate_candidate_cookie(
                        cand["cookie_str"],
                        authuser=authuser_arg,
                        quiet=True,
                    )
                    if ok_val:
                        _persist_cookie_source(
                            new_st,
                            mode="chrome",
                            browser=cand["browser"],
                            profile_id=cand["profile_id"],
                            auto_refresh=eff_ar,
                        )
                        _LAST_AUTO_REFRESH_OK = True
                        _LAST_AUTO_REFRESH_SIG = final_ck
                        return True, final_ck, new_st
            except Exception:  # noqa: BLE001
                pass

    return False, "", state


def refresh_or_bootstrap_session(
    state: dict[str, Any],
    *,
    allow_interactive_bootstrap: bool = False,
    allow_non_interactive_bootstrap: bool = True,
    current_cookie: str = "",
) -> tuple[bool, str, dict[str, Any]]:
    """统一会话自愈入口：自动尝试 RotateCookies 轮换 + 全浏览器扫描提取（兼容非 TTY 与后台服务）。"""
    if os.environ.get("GEMINI_COOKIE", "").strip():
        return False, "", state
    auth_cfg = _load_auth_cfg()
    src = state.get("cookie_source")
    src_ar = src.get("auto_refresh") if isinstance(src, dict) and "auto_refresh" in src else auth_cfg.get("auto_refresh", True)
    if src_ar is False:
        return False, "", state

    allow_scan = bool(allow_non_interactive_bootstrap or (allow_interactive_bootstrap and sys.stdin.isatty()))
    return try_auto_refresh_from_chrome(
        state,
        current_cookie=current_cookie,
        force_all_browsers=allow_scan,
        allow_browser_scan=allow_scan,
    )


def ensure_authenticated_session(
    *,
    state: dict[str, Any] | None = None,
    cookie_str: str | None = None,
    authuser: str | None = None,
    palette: Any = None,
    quiet: bool = False,
    allow_browser_login: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    """全自动认证保障：已有有效会话直通；缺失或失效时自动提取/续期，TTY 且有桌面时可自动弹浏览器登录。"""
    import agx_cli as ga

    pal = palette or ga.AnsiPalette("auto")
    st = dict(state) if isinstance(state, dict) else ga.load_state()
    env_ck = os.environ.get("GEMINI_COOKIE", "").strip()
    ck = cookie_str if cookie_str is not None else ga.load_cookie()
    auth_cfg = _load_auth_cfg()
    cfg_au = str(auth_cfg.get("authuser") or "auto").strip()
    eff_au = authuser if authuser is not None else (
        str(st.get("authuser") or "").strip() or (None if cfg_au.lower() == "auto" else cfg_au)
    )

    if ck and st.get("logged_in"):
        return True, ck, st

    if env_ck:
        try:
            synced = ga.perform_sync(allow_unauth=False, authuser_override=eff_au, palette=pal, quiet=quiet)
            return bool(synced.get("logged_in")), ga.parse_cookie_input(env_ck), synced
        except Exception:  # noqa: BLE001
            return False, ga.parse_cookie_input(env_ck), st

    if ck and not st.get("synced_at"):
        try:
            synced = ga.perform_sync(allow_unauth=False, authuser_override=eff_au, palette=pal, quiet=quiet)
            if synced.get("logged_in"):
                return True, ga.load_cookie() or ck, synced
            st = synced
        except Exception:  # noqa: BLE001
            pass

    # 自动尝试 RotateCookies + 本机全浏览器扫描提取
    try:
        if not ck and not quiet and is_supported_platform():
            ok_b, boot_ck, boot_st = bootstrap_chrome_login(
                browser="",
                authuser=eff_au,
                palette=pal,
                quiet=quiet,
                auto_refresh=None,
            )
            if ok_b and boot_ck:
                return True, boot_ck, boot_st
        ok_ref, new_ck, new_st = refresh_or_bootstrap_session(
            st,
            allow_interactive_bootstrap=sys.stdin.isatty(),
            allow_non_interactive_bootstrap=True,
            current_cookie=ck or "",
        )
        if ok_ref and new_ck:
            return True, new_ck, new_st
    except Exception:  # noqa: BLE001
        pass

    if allow_browser_login and sys.stdin.isatty() and has_gui_display() and find_chromium_binary():
        try:
            return interactive_browser_login(
                authuser=eff_au,
                palette=pal,
                quiet=quiet,
                auto_refresh=None,
            )
        except Exception:  # noqa: BLE001
            pass

    return False, ck or "", st


# ---------------------------------------------------------------------------
# 后台引用计数型 Cookie 静默保活守护线程
# ---------------------------------------------------------------------------

def _resolve_keepalive_interval(override: float | None = None) -> float:
    if override is not None:
        return float(override)
    raw = os.environ.get("AGX_COOKIE_REFRESH_INTERVAL", "").strip()
    if raw:
        try:
            return float(raw)
        except ValueError:
            pass
    return _DEFAULT_KEEPALIVE_INTERVAL_SEC


def _keepalive_loop(stop_event: threading.Event, interval_sec: float) -> None:
    while not stop_event.wait(timeout=interval_sec):
        try:
            if os.environ.get("GEMINI_COOKIE", "").strip():
                continue
            import agx_cli as ga

            st = ga.load_state()
            if not st.get("logged_in"):
                continue
            auth_cfg = _load_auth_cfg()
            src = st.get("cookie_source")
            src_ar = src.get("auto_refresh") if isinstance(src, dict) and "auto_refresh" in src else auth_cfg.get("auto_refresh", True)
            if src_ar is False:
                continue
            ck = ga.load_cookie()
            if not ck:
                continue
            prev_au = str(st.get("authuser") or "").strip() or None
            rot_ok, rot_ck = rotate_google_cookies(ck)
            if rot_ok and rot_ck:
                ga.write_secret_file(ga.COOKIE_FILE, rot_ck + "\n")
                new_st = ga.perform_sync(
                    allow_unauth=False,
                    quiet=True,
                    authuser_override=prev_au,
                )
                if new_st.get("logged_in"):
                    mode_s = str(src.get("mode") or "auto") if isinstance(src, dict) else "auto"
                    b_s = str(src.get("browser") or "") if isinstance(src, dict) else ""
                    p_s = str(src.get("profile_id") or "") if isinstance(src, dict) else ""
                    _persist_cookie_source(new_st, mode=mode_s, browser=b_s, profile_id=p_s, auto_refresh=True)
                    continue
            # 若 RotateCookies 未命中且本地浏览器存在更新的 Cookie，尝试无感同步一次
            try_auto_refresh_from_chrome(st, current_cookie=ck, force_all_browsers=False)
        except Exception:  # noqa: BLE001
            pass


def start_background_keepalive(interval_sec: float | None = None) -> None:
    """启动引用计数守护线程，定期在后台静默执行 `RotateCookies` 防止长驻服务会话过期。"""
    global _KEEPALIVE_REFCOUNT, _KEEPALIVE_STOP_EVENT, _KEEPALIVE_THREAD
    eff_interval = _resolve_keepalive_interval(interval_sec)
    if eff_interval <= 0:
        return
    with _KEEPALIVE_LOCK:
        _KEEPALIVE_REFCOUNT += 1
        if _KEEPALIVE_THREAD is not None and _KEEPALIVE_THREAD.is_alive():
            return
        stop_ev = threading.Event()
        th = threading.Thread(
            target=_keepalive_loop,
            args=(stop_ev, max(1.0, eff_interval)),
            daemon=True,
            name="agx-cookie-keepalive",
        )
        _KEEPALIVE_STOP_EVENT = stop_ev
        _KEEPALIVE_THREAD = th
        th.start()


def stop_background_keepalive() -> None:
    """释放一次后台保活引用；引用归零时优雅停止守护线程。"""
    global _KEEPALIVE_REFCOUNT, _KEEPALIVE_STOP_EVENT, _KEEPALIVE_THREAD
    th: threading.Thread | None = None
    with _KEEPALIVE_LOCK:
        if _KEEPALIVE_REFCOUNT > 0:
            _KEEPALIVE_REFCOUNT -= 1
        if _KEEPALIVE_REFCOUNT == 0:
            if _KEEPALIVE_STOP_EVENT is not None:
                _KEEPALIVE_STOP_EVENT.set()
            th = _KEEPALIVE_THREAD
            _KEEPALIVE_STOP_EVENT = None
            _KEEPALIVE_THREAD = None
    if th is not None and th.is_alive() and th is not threading.current_thread():
        th.join(timeout=1.5)
