#!/usr/bin/env python3
"""
file_tunnel.py  —  在共享文件系统上建立 Layer-3 网络隧道
================================================================

依赖：wintun.dll （与本脚本放在同一目录，或放在 WireGuard 安装目录）

用法：
  客户端（有互联网）：  python file_tunnel.py host --shared S:\tunnel --ip 10.0.0.1
  云电脑（无互联网）：  python file_tunnel.py peer --shared S:\tunnel --ip 10.0.0.2

调试模式（不删除已收包文件，便于检查）：
  python file_tunnel.py peer --shared X:\tunnel --ip 10.0.0.2 --keep-files --debug
"""

import ctypes
import ctypes.wintypes as wt
from ctypes import Structure, c_void_p, c_uint32, c_ubyte, POINTER, byref
import os
import sys
import struct
import time
import threading
import logging
import argparse
import subprocess

# ═══════════════════════════════════════════════════════════════
# 日志
# ═══════════════════════════════════════════════════════════════
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)-5s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("FileTunnel")


# ═══════════════════════════════════════════════════════════════
# WinTUN DLL 接口层
# ═══════════════════════════════════════════════════════════════
class _GUID(Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", c_ubyte * 8),
    ]


class WinTunAPI:
    """加载 wintun.dll 并绑定所有 API 函数签名"""

    def __init__(self, dll_path: str = None):
        self.path = self._find(dll_path)
        log.info(f"wintun.dll → {self.path}")
        self.dll = ctypes.WinDLL(self.path, use_last_error=True)
        self._bind()

    @staticmethod
    def _find(hint):
        candidates = [
            hint,
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "wintun.dll"),
            os.path.join(
                os.environ.get("ProgramFiles", ""), "WireGuard", "wintun.dll"
            ),
            os.path.join(
                os.environ.get("ProgramFiles(x86)", ""), "WireGuard", "wintun.dll"
            ),
        ]
        for p in candidates:
            if p and os.path.isfile(p):
                return p
        raise FileNotFoundError(
            "wintun.dll 未找到。\n"
            "请从 https://www.wintun.net/ → Builds 下载，\n"
            "将 wintun.dll 放到本脚本同目录下。\n"
            "注意选择与 Python 架构一致的版本（x64 / x86）。"
        )

    def _bind(self):
        defs = [
            ("WintunCreateAdapter", [wt.LPCWSTR, wt.LPCWSTR, POINTER(_GUID)], c_void_p),
            ("WintunOpenAdapter", [wt.LPCWSTR], c_void_p),
            ("WintunCloseAdapter", [c_void_p], None),
            ("WintunStartSession", [c_void_p, c_uint32], c_void_p),
            ("WintunEndSession", [c_void_p], None),
            ("WintunGetReadWaitEvent", [c_void_p], wt.HANDLE),
            ("WintunReceivePacket", [c_void_p, POINTER(c_uint32)], POINTER(c_ubyte)),
            ("WintunReleaseReceivePacket", [c_void_p, POINTER(c_ubyte)], None),
            ("WintunAllocateSendPacket", [c_void_p, c_uint32], POINTER(c_ubyte)),
            ("WintunSendPacket", [c_void_p, POINTER(c_ubyte)], None),
        ]
        for name, atypes, rtype in defs:
            f = getattr(self.dll, name)
            f.argtypes = atypes
            f.restype = rtype


class TunAdapter:
    """
    高层 TUN 适配器封装
    生命周期：open → start → recv/send → stop → close
    """

    def __init__(self, api: WinTunAPI, name: str = "FileTunnel"):
        self._api = api
        self._name = name
        self._adp = None
        self._ses = None

    # ---- 生命周期 ----

    def open(self):
        """打开已有适配器，不存在则创建"""
        d = self._api.dll
        h = d.WintunOpenAdapter(self._name)
        if not h:
            h = d.WintunCreateAdapter(self._name, "FileTunnel", None)
        if not h:
            raise ctypes.WinError(ctypes.get_last_error())
        self._adp = h
        log.info(f"适配器 '{self._name}' 已就绪")

    def start(self, capacity: int = 0x400000):
        """启动读写会话（默认 4 MB 环形缓冲区）"""
        if self._ses:
            log.warning("TUN 会话已在运行，跳过重复启动")
            return
        self._ses = self._api.dll.WintunStartSession(self._adp, capacity)
        if not self._ses:
            raise ctypes.WinError(ctypes.get_last_error())
        log.info("TUN 会话已启动")

    def stop(self):
        if self._ses:
            self._api.dll.WintunEndSession(self._ses)
            self._ses = None

    def close(self):
        self.stop()
        if self._adp:
            self._api.dll.WintunCloseAdapter(self._adp)
            self._adp = None
        log.info(f"适配器 '{self._name}' 已关闭")

    # ---- 数据读写 ----

    @property
    def read_event(self) -> wt.HANDLE:
        return self._api.dll.WintunGetReadWaitEvent(self._ses)

    def recv(self):
        """尝试读取一个 IP 包，无数据返回 None"""
        sz = c_uint32(0)
        p = self._api.dll.WintunReceivePacket(self._ses, byref(sz))
        if p:
            try:
                return bytes(p[: sz.value])
            finally:
                self._api.dll.WintunReleaseReceivePacket(self._ses, p)
        return None

    def send(self, data: bytes) -> bool:
        """写入一个 IP 包，失败返回 False"""
        p = self._api.dll.WintunAllocateSendPacket(self._ses, len(data))
        if not p:
            return False
        ctypes.memmove(p, data, len(data))
        self._api.dll.WintunSendPacket(self._ses, p)
        return True


# ═══════════════════════════════════════════════════════════════
# 文件传输层（批量打包，每批次一个文件）
# ═══════════════════════════════════════════════════════════════
# 协议：每个方向使用序号文件
#   host→peer：h2p_NNNNNNNNNN.bin  临时：.h2p_NNNNNNNNNN.tmp
#   peer→host：p2h_NNNNNNNNNN.bin  临时：.p2h_NNNNNNNNNN.tmp
#
#   批次文件格式：
#     [uint16 包数量][uint16 包1长度][包1数据]...[uint16 包N长度][包N数据]
#
#   写入流程：缓冲多个包 → 批次文件写入 + fsync → 原子重命名 .bin → 目录同步
#   读取流程：os.scandir 扫描 .bin → 读取 → 解析多个包 → 删除（或保留）
#
#   使用 FILE_FLAG_WRITE_THROUGH 确保 SMB 写穿透。

_MAX = 65535
_BATCH_MAX_SIZE = 256 * 1024   # 每批次最大累计字节数（256 KB）
_BATCH_MAX_PKTS = 256           # 每批次最大包数量


def _write_file_wt(path: str, data: bytes):
    """使用 FILE_FLAG_WRITE_THROUGH 写文件，确保 SMB 写穿透。
    失败时回退到标准 Python open + fsync。"""
    try:
        GENERIC_WRITE = 0x40000000
        CREATE_ALWAYS = 2
        FILE_ATTRIBUTE_NORMAL = 0x80
        FILE_FLAG_WRITE_THROUGH = 0x80000000

        h = ctypes.windll.kernel32.CreateFileW(
            path,
            GENERIC_WRITE,
            0,
            None,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
            None,
        )
        if h in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            raise OSError(f"CreateFileW failed: {ctypes.get_last_error()}")

        try:
            written = wt.DWORD()
            buf = ctypes.create_string_buffer(data)
            if not ctypes.windll.kernel32.WriteFile(
                h, buf, len(data), ctypes.byref(written), None
            ):
                raise OSError(f"WriteFile failed: {ctypes.get_last_error()}")
            ctypes.windll.kernel32.FlushFileBuffers(h)
        finally:
            ctypes.windll.kernel32.CloseHandle(h)
    except Exception:
        with open(path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())


def _sync_dir(dirpath: str):
    """刷新目录元数据，确保 SMB 对端能立即看到新文件"""
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    try:
        h = ctypes.windll.kernel32.CreateFileW(
            dirpath, 0, 7, None, 3, FILE_FLAG_BACKUP_SEMANTICS, None,
        )
        if h not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            ctypes.windll.kernel32.FlushFileBuffers(h)
            ctypes.windll.kernel32.CloseHandle(h)
    except Exception:
        pass


class FileXfer:
    """基于共享文件的双向包传输（批量打包，SMB 高效兼容）"""

    def __init__(self, folder: str, is_host: bool, keep_files: bool = False):
        os.makedirs(folder, exist_ok=True)

        self._dir = folder
        self._tx_prefix = ("h2p" if is_host else "p2h") + "_"
        self._rx_prefix = ("p2h" if is_host else "h2p") + "_"
        self._keep = keep_files

        # ── 批次发送缓冲区 ──
        self._batch: list[bytes] = []   # 待发送的包列表
        self._batch_bytes: int = 0      # 批次中数据总字节数（含每包 2 字节长度前缀）
        self._wl = threading.Lock()

        # 仅清理孤儿临时文件（.tmp），绝不删除 .bin 文件
        self._cleanup_tmp()

        # 找到已有最大序号，避免覆盖对端尚未读取的旧包
        self._seq = self._find_max_seq(self._tx_prefix) + 1

        # 统计目录中已有的 RX 包（对端上次运行遗留）
        pending = self._count_files(self._rx_prefix)

        side = "HOST" if is_host else "PEER"
        log.info(f"[{side}] TX → {self._tx_prefix}*.bin  (next seq={self._seq})")
        log.info(f"[{side}] RX ← {self._rx_prefix}*.bin  (pending={pending})")
        if keep_files:
            log.info(f"[{side}] 调试模式：已接收文件将保留在共享目录中")

    # ---- 辅助 ----

    def _cleanup_tmp(self):
        """仅删除未完成的孤儿临时文件（.tmp），保留所有 .bin 文件"""
        count = 0
        try:
            for entry in os.scandir(self._dir):
                if entry.name.endswith(".tmp") and entry.name.startswith("."):
                    try:
                        os.unlink(entry.path)
                        count += 1
                    except OSError:
                        pass
        except OSError:
            pass
        if count:
            log.info(f"已清理 {count} 个临时文件")

    def _find_max_seq(self, prefix: str) -> int:
        """扫描目录，找到指定前缀 .bin 文件中的最大序号"""
        max_seq = -1
        try:
            for entry in os.scandir(self._dir):
                if entry.name.startswith(prefix) and entry.name.endswith(".bin"):
                    try:
                        seq = int(entry.name[len(prefix):-4])
                        max_seq = max(max_seq, seq)
                    except ValueError:
                        pass
        except OSError:
            pass
        return max_seq

    def _count_files(self, prefix: str) -> int:
        """统计目录中指定前缀的 .bin 文件数量"""
        count = 0
        try:
            for entry in os.scandir(self._dir):
                if entry.name.startswith(prefix) and entry.name.endswith(".bin"):
                    count += 1
        except OSError:
            pass
        return count

    # ---- 发送（批量） ----

    def put(self, pkt: bytes):
        """将一个 IP 包加入批次缓冲区，达到阈值时自动刷新"""
        if len(pkt) > _MAX:
            log.warning(f"TX 丢弃超大包 ({len(pkt)}B > {_MAX})")
            return
        with self._wl:
            self._batch.append(pkt)
            self._batch_bytes += 2 + len(pkt)  # 2 字节长度前缀 + 数据
            if (self._batch_bytes >= _BATCH_MAX_SIZE
                    or len(self._batch) >= _BATCH_MAX_PKTS):
                self._flush()

    def flush(self):
        """外部调用：刷新当前批次缓冲区（在 TUN 包全部读完后调用）"""
        with self._wl:
            self._flush()

    def _flush(self):
        """将批次缓冲区写入一个批次文件（调用者须持有 self._wl）"""
        if not self._batch:
            return

        count = len(self._batch)
        # 构建批次数据: [uint16 count][uint16 len1][data1]...[uint16 lenN][dataN]
        parts = [struct.pack("<H", count)]
        for pkt in self._batch:
            parts.append(struct.pack("<H", len(pkt)))
            parts.append(pkt)
        data = b"".join(parts)

        seq = self._seq
        tmp = os.path.join(self._dir, f".{self._tx_prefix}{seq:010d}.tmp")
        dst = os.path.join(self._dir, f"{self._tx_prefix}{seq:010d}.bin")
        try:
            _write_file_wt(tmp, data)
            os.replace(tmp, dst)
            _sync_dir(self._dir)
            self._seq += 1
            if log.isEnabledFor(logging.DEBUG):
                log.debug(f"TX batch → {os.path.basename(dst)} ({count} pkts, {len(data)}B)")
        except OSError as e:
            log.error(f"TX 批次写入失败: {e}")
            try:
                os.unlink(tmp)
            except OSError:
                pass

        self._batch.clear()
        self._batch_bytes = 0

    # ---- 接收（批量解析） ----

    def get(self) -> list:
        """扫描共享目录，读取所有新到达的批次文件并解析出包列表"""
        pkts = []
        try:
            entries = sorted(
                e.name
                for e in os.scandir(self._dir)
                if e.name.startswith(self._rx_prefix) and e.name.endswith(".bin")
            )
        except OSError as e:
            log.error(f"RX 扫描失败: {e}")
            return []

        for name in entries:
            path = os.path.join(self._dir, name)
            try:
                with open(path, "rb") as f:
                    data = f.read()
                if data:
                    # 解析批次: [uint16 count][uint16 len][data] ...
                    if len(data) >= 2:
                        count = struct.unpack("<H", data[:2])[0]
                        offset = 2
                        for _ in range(count):
                            if offset + 2 > len(data):
                                break
                            pkt_len = struct.unpack("<H", data[offset : offset + 2])[0]
                            offset += 2
                            if offset + pkt_len > len(data):
                                break
                            pkt = data[offset : offset + pkt_len]
                            pkts.append(pkt)
                            offset += pkt_len
                            if log.isEnabledFor(logging.DEBUG):
                                log.debug(f"RX ← {name} pkt ({len(pkt)}B)")
                    if not self._keep:
                        try:
                            os.unlink(path)
                        except FileNotFoundError:
                            pass
            except FileNotFoundError:
                pass
            except OSError as e:
                log.error(f"RX 处理失败 {name}: {e}")

        return pkts


# ═══════════════════════════════════════════════════════════════
# Windows 网络配置辅助
# ═══════════════════════════════════════════════════════════════

def _sh(cmd):
    """
    执行系统命令，返回 (returncode, stdout, stderr)。
    使用二进制模式捕获输出后手动解码，避免中文 Windows 上
    GBK 编码导致 subprocess reader 线程崩溃的问题。
    """
    r = subprocess.run(cmd, shell=True, capture_output=True)
    stdout = (r.stdout or b"").decode("utf-8", errors="replace")
    stderr = (r.stderr or b"").decode("utf-8", errors="replace")
    r.stdout = stdout
    r.stderr = stderr
    return r


def _mask_to_prefix(mask: str) -> int:
    """将子网掩码（如 255.255.255.0）转换为 CIDR 前缀长度（如 24）"""
    return sum(bin(int(p)).count("1") for p in mask.split("."))


def _verify_ip(ifname: str, ip: str) -> bool:
    """通过 netsh 验证 IP 是否已在指定接口上配置成功"""
    r = _sh(f'netsh interface ip show addresses "{ifname}"')
    return ip in (r.stdout or "")


def _get_ifindex(ifname: str):
    """通过 PowerShell 获取网络适配器的 ifIndex"""
    r = _sh(
        f'powershell -NoProfile -Command '
        f'"(Get-NetAdapter -Name \'{ifname}\' -ErrorAction SilentlyContinue).ifIndex"'
    )
    if r.returncode == 0 and r.stdout.strip():
        try:
            return int(r.stdout.strip())
        except ValueError:
            pass
    return None


def _cleanup_ip(ifname: str):
    """清理适配器上可能残留的旧 IPv4 地址配置"""
    _sh(
        f'powershell -NoProfile -Command '
        f'"Get-NetIPAddress -InterfaceAlias \'{ifname}\' -AddressFamily IPv4 '
        f'-ErrorAction SilentlyContinue | Remove-NetIPAddress '
        f'-Confirm:$false -ErrorAction SilentlyContinue"'
    )
    time.sleep(1)


def cfg_ip(ifname, ip, mask="255.255.255.0"):
    """为虚拟网卡设置静态 IP，依次尝试多种方式以兼容不同 Windows 版本和适配器类型"""

    if _verify_ip(ifname, ip):
        log.info(f"IP {ip} 已在 '{ifname}' 上配置，跳过")
        return True

    _cleanup_ip(ifname)

    prefix_len = _mask_to_prefix(mask)
    ifindex = _get_ifindex(ifname)

    methods = [
        (
            "PowerShell New-NetIPAddress (by name)",
            (
                f'powershell -NoProfile -Command '
                f'"New-NetIPAddress -InterfaceAlias \'{ifname}\' '
                f'-IPAddress {ip} -PrefixLength {prefix_len} '
                f'-Type Unicast -ErrorAction Stop"'
            ),
        ),
        (
            "netsh set address (by name)",
            (
                f'netsh interface ip set address name="{ifname}" '
                f"source=static addr={ip} mask={mask}"
            ),
        ),
        (
            "netsh add address (by name)",
            (
                f'netsh interface ip add address name="{ifname}" '
                f"addr={ip} mask={mask}"
            ),
        ),
    ]

    if ifindex is not None:
        methods.append(
            (
                "PowerShell New-NetIPAddress (by ifIndex)",
                (
                    f'powershell -NoProfile -Command '
                    f'"New-NetIPAddress -InterfaceIndex {ifindex} '
                    f'-IPAddress {ip} -PrefixLength {prefix_len} '
                    f'-Type Unicast -ErrorAction Stop"'
                ),
            )
        )
        methods.append(
            (
                "netsh set address (by ifIndex)",
                (
                    f'netsh interface ip set address name={ifindex} '
                    f"source=static addr={ip} mask={mask}"
                ),
            )
        )

    for method_name, cmd in methods:
        r = _sh(cmd)
        log.debug(f"[{method_name}] rc={r.returncode}, stderr={r.stderr.strip()}")
        time.sleep(1)

        if _verify_ip(ifname, ip):
            log.info(f"IP {ip}/{mask} → '{ifname}': OK ({method_name})")
            return True

    log.info(f"IP {ip}/{mask} → '{ifname}': FAILED（所有方法均失败）")
    for method_name, cmd in methods:
        r = _sh(cmd)
        stderr = (r.stderr or "").strip()
        stdout = (r.stdout or "").strip()
        if stderr:
            log.warning(f"  [{method_name}] stderr: {stderr}")
        if stdout:
            log.warning(f"  [{method_name}] stdout: {stdout}")
    r = _sh(f'netsh interface ip show addresses "{ifname}"')
    log.warning(f"netsh show addresses 输出:\n{r.stdout or ''}\n{r.stderr or ''}")
    return False


def cfg_mtu(ifname, mtu):
    _sh(
        f'netsh interface ipv4 set subinterface "{ifname}" '
        f"mtu={mtu} store=persistent"
    )
    log.info(f"MTU {mtu} → '{ifname}'")


def cfg_fw(ifname):
    """放行 TUN 适配器的所有入站/出站流量"""
    for d in ("in", "out"):
        _sh(
            f'netsh advfirewall firewall add rule '
            f'name="FileTunnel-{d}" dir={d} action=allow '
            f'interface="{ifname}" profile=any'
        )
    log.info(f"防火墙规则已添加 → '{ifname}'")


def cfg_profile(ifname):
    """将网络配置文件设为专用（允许发现/通信）"""
    _sh(
        f'powershell -NoProfile -Command '
        f"\"Get-NetConnectionProfile | Where-Object {{$_.InterfaceAlias -eq '{ifname}'}} "
        f"| Set-NetConnectionProfile -NetworkCategory Private\""
    )
    log.info(f"网络类别设为 Private → '{ifname}'")


def cfg_forward():
    """启用系统级 IPv4 转发（Host 做网关时需要）"""
    _sh("netsh interface ipv4 set global forwarding=enabled")
    log.info("IPv4 转发已启用")


# ═══════════════════════════════════════════════════════════════
# 隧道引擎
# ═══════════════════════════════════════════════════════════════

class Tunnel:
    """
    主隧道引擎
    - 线程 1 (T2F)：TUN → 共享文件（批量写入）
    - 线程 2 (F2T)：共享文件 → TUN
    - 线程 3 (STAT)：周期统计
    """

    def __init__(self, *, is_host, shared, ip, peer, name, dll, mtu, keep_files=False):
        self.is_host = is_host
        self.shared = shared
        self.ip = ip
        self.peer = peer
        self.name = name
        self.dll = dll
        self.mtu = mtu
        self.keep_files = keep_files
        self.alive = False
        self._ths = []
        # [tx_pkts, tx_bytes, rx_pkts, rx_bytes]
        self._st = [0, 0, 0, 0]
        self._t0 = 0

    # ──────── 启动 ────────

    def start(self):
        side = "HOST" if self.is_host else "PEER"
        log.info("=" * 56)
        log.info(f"  FileTunnel  [{side}]")
        log.info(f"    本地 IP  : {self.ip}")
        log.info(f"    对端 IP  : {self.peer}")
        log.info(f"    共享目录 : {self.shared}")
        log.info(f"    MTU      : {self.mtu}")
        log.info("=" * 56)

        # 1) 打开/创建 WinTUN 适配器
        api = WinTunAPI(self.dll)
        self.tun = TunAdapter(api, self.name)
        self.tun.open()
        time.sleep(2)

        # 2) 先启动 TUN 会话
        self.tun.start()

        # 3) 配置 IP，带重试
        for attempt in range(1, 11):
            if cfg_ip(self.name, self.ip):
                break
            log.info(f"等待适配器就绪… ({attempt}/10)")
            time.sleep(10)
        else:
            self.tun.close()
            raise RuntimeError(
                f"无法在 '{self.name}' 上配置 IP {self.ip}，请检查适配器状态"
            )

        cfg_mtu(self.name, self.mtu)
        cfg_fw(self.name)
        cfg_profile(self.name)

        # 4) 初始化文件传输
        self.xfer = FileXfer(self.shared, self.is_host, self.keep_files)

        # 5) 启动工作线程
        self.alive = True
        self._t0 = time.time()
        self._ths = [
            threading.Thread(target=self._t2f, daemon=True, name="T2F"),
            threading.Thread(target=self._f2t, daemon=True, name="F2T"),
            threading.Thread(target=self._stat, daemon=True, name="STAT"),
        ]
        for t in self._ths:
            t.start()

        log.info("")
        log.info("✓ 隧道已启动！")
        log.info("")
        if self.is_host:
            log.info(f"  请确保代理程序监听: {self.ip}:<端口>")
            log.info(f"  或监听 0.0.0.0:<端口>")
        else:
            log.info(f"  请将应用代理配置为: {self.peer}:<端口>")
            log.info(f"  例如 SOCKS5 代理: {self.peer}:1080")
            log.info(f"  测试连通性: ping {self.peer}")
        log.info("")
        log.info("  按 Ctrl+C 停止隧道")
        log.info("")

    # ──────── 停止 ────────

    def stop(self):
        if not self.alive:
            return
        self.alive = False
        log.info("正在停止隧道…")
        for t in self._ths:
            t.join(timeout=3)
        self.tun.close()
        dt = time.time() - self._t0
        log.info(
            f"隧道已停止。运行 {dt:.0f}s | "
            f"TX {self._st[0]}包/{self._st[1] / 1024:.1f}KB | "
            f"RX {self._st[2]}包/{self._st[3] / 1024:.1f}KB"
        )

    # ──────── 工作线程 ────────

    def _t2f(self):
        """TUN → 文件：从虚拟网卡读包，批量写入共享文件"""
        ev = self.tun.read_event
        kernel32 = ctypes.windll.kernel32

        while self.alive:
            try:
                kernel32.WaitForSingleObject(ev, 100)
                while self.alive:
                    pkt = self.tun.recv()
                    if pkt is None:
                        break
                    self.xfer.put(pkt)
                    self._st[0] += 1
                    self._st[1] += len(pkt)
                # 当前 TUN 已无更多包，刷新批次缓冲区
                self.xfer.flush()
            except Exception as e:
                log.error(f"T2F 线程异常（将重试）: {e}")
                time.sleep(0.5)

    def _f2t(self):
        """文件 → TUN：从共享文件读包，注入虚拟网卡"""
        while self.alive:
            try:
                pkts = self.xfer.get()
                if pkts:
                    for pkt in pkts:
                        if self.tun.send(pkt):
                            self._st[2] += 1
                            self._st[3] += len(pkt)
                else:
                    time.sleep(0.005)
            except Exception as e:
                log.error(f"F2T 线程异常（将重试）: {e}")
                time.sleep(0.5)

    def _stat(self):
        """每 10 秒输出一次流量统计"""
        prev = [0, 0]
        while self.alive:
            time.sleep(10)
            if not self.alive:
                break
            d_tx = self._st[0] - prev[0]
            d_rx = self._st[2] - prev[1]
            prev = [self._st[0], self._st[2]]
            elapsed = time.time() - self._t0
            log.info(
                f"[{elapsed:.0f}s] "
                f"TX {self._st[0]:>7}包 {self._st[1] / 1024:>9.1f}KB (+{d_tx}) | "
                f"RX {self._st[2]:>7}包 {self._st[3] / 1024:>9.1f}KB (+{d_rx})"
            )


# ═══════════════════════════════════════════════════════════════
# CLI 入口
# ═══════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(
        description="FileTunnel: 基于共享文件系统的三层网络隧道",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:

  # 客户端（有互联网的机器）:
  python file_tunnel.py host --shared S:\\tunnel --ip 10.0.0.1

  # 云电脑（无互联网的机器）:
  python file_tunnel.py peer --shared S:\\tunnel --ip 10.0.0.2

  # 调试模式（保留已收文件 + 详细日志）:
  python file_tunnel.py peer --shared X:\\tunnel --ip 10.0.0.2 --keep-files --debug

  # 启用系统级 IP 转发（可选，host 端）:
  python file_tunnel.py host --shared S:\\tunnel --ip 10.0.0.1 --fwd

隧道建立后:
  1. 客户端: 将代理程序监听地址改为 10.0.0.1:<端口>
  2. 云电脑: 将浏览器/应用的代理设为 10.0.0.1:<端口>
  3. 云电脑: ping 10.0.0.1 验证连通性
""",
    )

    ap.add_argument("mode", choices=["host", "peer"], help="host=有互联网端, peer=云电脑端")
    ap.add_argument("--shared", required=True, help="共享文件夹路径（两端指向同一物理位置）")
    ap.add_argument("--ip", required=True, help="本机隧道 IP（如 10.0.0.1）")
    ap.add_argument("--peer-ip", help="对端隧道 IP（默认自动推断）")
    ap.add_argument("--name", default="FileTunnel", help="虚拟网卡名称（默认 FileTunnel）")
    ap.add_argument("--dll", default=None, help="wintun.dll 完整路径")
    ap.add_argument("--mtu", type=int, default=1400, help="MTU（默认 1400）")
    ap.add_argument("--fwd", action="store_true", help="启用系统 IP 转发（仅 host 模式）")
    ap.add_argument("--keep-files", action="store_true",
                     help="调试模式：不在读取后删除共享目录中的已收包文件")
    ap.add_argument("--debug", action="store_true", help="调试日志（显示每个包文件的读写操作）")

    args = ap.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    is_host = args.mode == "host"

    # 自动推断对端 IP：10.0.0.1 ↔ 10.0.0.2
    if args.peer_ip is None:
        parts = args.ip.rsplit(".", 1)
        peer_last = "2" if parts[1] == "1" else "1"
        args.peer_ip = parts[0] + "." + peer_last

    # 可选：启用 IP 转发
    if args.fwd and is_host:
        cfg_forward()

    tunnel = Tunnel(
        is_host=is_host,
        shared=args.shared,
        ip=args.ip,
        peer=args.peer_ip,
        name=args.name,
        dll=args.dll,
        mtu=args.mtu,
        keep_files=args.keep_files,
    )

    def on_signal(signum, frame):
        tunnel.stop()
        sys.exit(0)

    import signal as sig_mod

    sig_mod.signal(sig_mod.SIGINT, on_signal)

    tunnel.start()

    try:
        while tunnel.alive:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        tunnel.stop()


if __name__ == "__main__":
    # 检查管理员权限
    try:
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("❌ 请以管理员身份运行此程序。")
            print("   右键点击命令提示符 → 以管理员身份运行")
            sys.exit(1)
    except Exception:
        pass

    main()
