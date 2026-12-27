#!/usr/bin/env python3
"""PDC005 可编程诱骗线 Linux 配置工具（纯 Python 标准库）。

协议实现来自 PDC005_Config Android 项目，通过 Linux hidraw 访问 USB HID 设备。
"""

from __future__ import annotations

import argparse
import glob
import math
import os
import select
import struct
import sys
import time
from dataclasses import dataclass, field
from decimal import Decimal, ROUND_HALF_UP
from typing import Callable, Iterable, Optional

VID = 0x0716
PID = 0x5105

ADDR_VER = 0x08003000
ADDR_SN = 0x080024FA
ADDR_CAPS = 0x0800E800
ADDR_CFG = 0x0800EC00
ADDR_EMARK = 0x0800F000  # PDC005 虚拟 E-Mark 数据区（66 字节）

NAK = 1
ACK = 2
PING = 3
LOCK = 4
UNLOCK = 5
ERASE_PAGE = 8
WRITE_MEM = 9
READ_MEM = 10
READ_BLOCK = 11

CMD_NAMES = {
    NAK: "NAK",
    ACK: "ACK",
    PING: "PING",
    LOCK: "LOCK",
    UNLOCK: "UNLOCK",
    ERASE_PAGE: "ERASE_PAGE",
    WRITE_MEM: "WRITE_MEM",
    READ_MEM: "READ_MEM",
    READ_BLOCK: "READ_BLOCK",
}

FIXED = [5000, 9000, 12000, 15000, 20000, 28000]
MODES = ["自定义电压", "自定义电压 + 电流", "固定档位", "固定档位 + 电流"]
MODE_ALIASES = {
    "0": 0, "custom": 0, "custom-v": 0, "custom-voltage": 0,
    "1": 1, "custom-current": 1, "custom-v-i": 1,
    "2": 2, "fixed": 2, "fixed-v": 2,
    "3": 3, "fixed-current": 3, "fixed-v-i": 3,
}

# 序列号字符映射表
SBOX = bytes.fromhex(
    "28afbdd4788088d3a38dcf386e97a2c077431170a047b99cf43a000ef095eed7"
    "ece850fbd5b3f3b1c6391a2ccb182ad99a7bdaa6c10c858e2fabb56707147a1"
    "6ba73a4db34aa46197ee2e36b6fae25741b894b5153a85e1ffe2b5d138a6acd"
    "2922bb40716d864d7fd183b4c459b865c2923e5a3656ca991268b7b60408ad3"
    "71533ce2021e660bf9426ffe58c05f1326909445cef9df53dea82faa52445dce"
    "063fde7d8c8bc4a795b919054be4e9b663b589f4f3f55a701027d4c75e1df17"
    "87847262491d488f2e8b31f7ccb0c9d6645727ed0a819306e4de3ca996101cf8"
    "c7e99e7c6cac7642415ffc0ff9c361a152b230030d980bddf6c5d22dd0f2233"
    "5eb1e"
)


def cmd_name(cmd: int) -> str:
    return CMD_NAMES.get(cmd, f"0x{cmd:02x}")


def hex_bytes(data: bytes, start: int = 0, end: Optional[int] = None) -> str:
    if end is None:
        end = len(data)
    return " ".join(f"{b:02x}" for b in data[start:end])


def le32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def _sum(data: bytes, start: int, end: int) -> int:
    return sum(data[start:end])


# ---------- 格式化（对齐 Kotlin BigDecimal / JS toFixed） ----------

def _to_fixed(v: float, digits: int) -> str:
    d = Decimal(v).quantize(Decimal(1).scaleb(-digits), rounding=ROUND_HALF_UP)
    return format(d, "f")


def _trim(v: float, digits: int) -> str:
    d = Decimal(_to_fixed(v, digits))
    if d == 0:
        return "0"
    return format(d.normalize(), "f")


def fmt_v(mv: int) -> str:
    return _trim(mv / 1000.0, 2)


def fmt_a(ma: int) -> str:
    return _to_fixed(ma / 1000.0, 2)


def fmt_w(mw: int) -> str:
    return _trim(mw / 1000.0, 1)


# ---------- 帧 ----------

_T0_MS = time.monotonic_ns() // 1_000_000


def _now_ms() -> int:
    return (time.monotonic_ns() // 1_000_000) - _T0_MS


def make_frame(cmd: int, data: bytes = b"", reply: bool = True,
               now: Optional[int] = None) -> bytes:
    if len(data) > 52:
        raise ValueError("data 长度不能超过 52")
    if now is None:
        now = _now_ms()
    t = now & 0xFFFFFFFF
    f = bytearray(64)
    f[0] = 0xFF
    f[1] = 0x55
    f[2] = (t // 1000) & 0xFF
    f[3] = (t % 1000) & 0xFF
    f[4] = (((t // 30) & 0x7F) | (0x80 if reply else 0))
    f[5] = (t // 100) & 0xFF
    f[6] = (t % 100) & 0xFF
    f[7] = (t // 80) & 0xFF
    f[8] = cmd
    f[9] = len(data)
    f[10:10 + len(data)] = data
    s = _sum(f, 8, 62)
    f[62] = s & 0xFF
    f[63] = (_sum(f, 0, 8) + s) & 0xFF
    return bytes(f)


@dataclass
class Packet:
    cmd: int
    length: int
    buf: bytes


def parse_frame(f: bytes) -> Optional[Packet]:
    if len(f) < 64 or f[0] != 0xFF or f[1] != 0x55:
        return None
    s = _sum(f, 8, 62)
    if f[62] != (s & 0xFF) or f[63] != ((_sum(f, 0, 8) + s) & 0xFF):
        return None
    return Packet(f[8], f[9], bytes(f[10:62]))


# ---------- 诱骗设置 ----------

@dataclass
class Cfg:
    mode: int = 0
    emark: bool = False
    epr: bool = False
    mV: int = 15000
    mA: int = 0
    ok: bool = True


def enc_cfg(c: Cfg) -> bytes:
    b = bytearray(12)
    b[0] = c.mode & 0xFF
    b[1] = 1 if c.emark else 0
    b[2] = 1 if c.epr else 0
    b[3] = c.mV & 0xFF
    b[4] = (c.mV >> 8) & 0xFF
    b[5] = c.mA & 0xFF
    b[6] = (c.mA >> 8) & 0xFF
    b[11] = (_sum(b, 0, 11) + 0xA5) & 0xFF
    return bytes(b)


def dec_cfg(b: bytes) -> Cfg:
    if len(b) < 12:
        raise ValueError("配置数据不足 12 字节")
    return Cfg(
        mode=b[0] & 3,
        emark=b[1] != 0,
        epr=b[2] != 0,
        mV=b[3] | (b[4] << 8),
        mA=b[5] | (b[6] << 8),
        ok=b[11] == ((_sum(b, 0, 11) + 0xA5) & 0xFF),
    )


# ---------- 充电器 PD 能力 ----------

@dataclass
class Caps:
    ok: bool
    spr: list[int]
    epr: list[int]


def _rd32(b: bytes, o: int) -> int:
    return b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)


def dec_caps(b: bytes) -> Caps:
    if len(b) < 51:
        b = bytes(b).ljust(51, b"\0")
    spr_n = min(b[48], 7)
    epr_n = min(b[49], 4)
    spr = [_rd32(b, 4 + i * 4) for i in range(spr_n)]
    epr = [_rd32(b, 32 + i * 4) for i in range(epr_n)]
    ok = _rd32(b, 0) == 0x12345678 and b[50] == ((_sum(b, 0, 50) + 0xA5) & 0xFF)
    return Caps(ok, spr, epr)


@dataclass
class Pdo:
    type: str
    lo: int
    hi: int
    v: str
    i: str
    ma: Optional[int] = None
    mw: Optional[int] = None
    i15: Optional[int] = None
    i20: Optional[int] = None


def parse_pdo(p: int) -> Pdo:
    p &= 0xFFFFFFFF
    t = p >> 30
    if t == 0:
        v = ((p >> 10) & 0x3FF) * 50
        i = (p & 0x3FF) * 10
        return Pdo("固定", v, v, fmt_v(v) + " V", fmt_a(i) + " A", ma=i)
    if t == 1:
        lo = ((p >> 10) & 0x3FF) * 50
        hi = ((p >> 20) & 0x3FF) * 50
        w = (p & 0x3FF) * 250
        return Pdo("电池", lo, hi, f"{fmt_v(lo)}–{fmt_v(hi)} V", fmt_w(w) + " W", mw=w)
    if t == 2:
        lo = ((p >> 10) & 0x3FF) * 50
        hi = ((p >> 20) & 0x3FF) * 50
        i = (p & 0x3FF) * 10
        return Pdo("可变", lo, hi, f"{fmt_v(lo)}–{fmt_v(hi)} V", fmt_a(i) + " A", ma=i)

    sub = (p >> 28) & 3
    if sub == 0:
        lo = ((p >> 8) & 0xFF) * 100
        hi = ((p >> 17) & 0xFF) * 100
        i = (p & 0x7F) * 50
        return Pdo("PPS", lo, hi, f"{fmt_v(lo)}–{fmt_v(hi)} V", fmt_a(i) + " A", ma=i)
    if sub == 1:
        lo = ((p >> 8) & 0xFF) * 100
        hi = ((p >> 17) & 0x1FF) * 100
        w = (p & 0xFF) * 1000
        return Pdo("EPR AVS", lo, hi, f"{fmt_v(lo)}–{fmt_v(hi)} V", fmt_w(w) + " W", mw=w)
    if sub == 2:
        a = ((p >> 10) & 0x3FF) * 10
        c = (p & 0x3FF) * 10
        return Pdo("SPR AVS", 9000, 20000, "9–20 V", f"{fmt_a(a)} / {fmt_a(c)} A", i15=a, i20=c)
    return Pdo("未知", 0, 0, "—", "—")


def covers(d: Pdo, mv: int, ma: int) -> int:
    """0 = 不覆盖；1 = 电压覆盖但电流超限；2 = 完全覆盖"""
    if mv < d.lo or mv > d.hi or (d.type == "固定" and mv != d.lo):
        return 0
    if ma == 0:
        return 2
    lim = d.ma
    if lim is None and d.i15 is not None:
        lim = d.i15 if mv <= 15000 else d.i20
    if lim is not None:
        return 2 if ma <= lim else 1
    mw = d.mw
    if mw is None:
        return 1
    return 2 if (mv * ma // 1000) <= mw else 1


# ---------- 表单校验 ----------

@dataclass
class Norm:
    c: Cfg
    notes: list[str] = field(default_factory=list)
    err: str = ""
    lock_e: bool = False
    lock_p: bool = False


def nearest_fixed(mv: int) -> int:
    best = FIXED[0]
    for y in FIXED[1:]:
        if abs(y - mv) < abs(best - mv):
            best = y
    return best


def norm_cfg(form: Cfg, max_current_ma: int = 5000) -> Norm:
    c = Cfg(form.mode, form.emark, form.epr, form.mV, form.mA, form.ok)
    notes: list[str] = []
    err = ""
    lock_e = False
    lock_p = False
    if c.mode >= 2:
        if c.mV not in FIXED:
            c.mV = nearest_fixed(c.mV)
    elif not (3300 <= c.mV <= 28000):
        err = "电压需在 3.3–28 V 之间"
    elif c.mV % 20 != 0:
        # Kotlin/JS 取余向零取整
        rem = int(math.fmod(c.mV, 20))
        c.mV = c.mV - rem
        notes.append(f"按 20 mV 步进取 {fmt_v(c.mV)} V")
    if c.mode & 1:
        if not (50 <= c.mA <= max_current_ma):
            if not err:
                if max_current_ma == 5000:
                    err = "电流需在 0.05–5 A 之间"
                else:
                    err = f"电流需在 0.05–{max_current_ma / 1000:g} A 之间"
    else:
        c.mA = 0
    if c.mV > 20000:
        c.epr = True
        c.emark = True
        lock_e = True
        lock_p = True
        notes.append("高于 20 V 需开启 EPR 和 E-Mark")
    if (c.mode & 1) and c.mA > 3000:
        c.emark = True
        lock_e = True
        notes.append("电流高于 3 A 需开启 E-Mark")
    return Norm(c, notes, err, lock_e, lock_p)


# ---------- hidraw 传输 ----------

HIDIOCGRAWINFO = 0x80084803  # _IOR('H', 0x03, struct hidraw_devinfo)


class PdcException(Exception):
    pass


@dataclass
class HidrawInfo:
    path: str
    vid: int
    pid: int
    name: str = ""


def _read_sysfs_info(hidraw_name: str) -> Optional[HidrawInfo]:
    base = f"/sys/class/hidraw/{hidraw_name}"
    uevent = os.path.join(base, "device", "uevent")
    vid = pid = None
    try:
        with open(uevent, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("HID_ID="):
                    parts = line.strip().split("=", 1)[1].split(":")
                    if len(parts) >= 3:
                        vid = int(parts[1], 16)
                        pid = int(parts[2], 16)
                elif line.startswith("HID_NAME="):
                    name = line.strip().split("=", 1)[1]
    except OSError:
        return None
    if vid is None or pid is None:
        return None
    return HidrawInfo(f"/dev/{hidraw_name}", vid, pid, name)


def _ioctl_info(path: str) -> Optional[HidrawInfo]:
    try:
        fd = os.open(path, os.O_RDWR)
    except OSError:
        return None
    try:
        import fcntl
        buf = bytearray(8)
        fcntl.ioctl(fd, HIDIOCGRAWINFO, buf, True)
        _bus, vid, pid = struct.unpack("<Ihh", buf)
        return HidrawInfo(path, vid & 0xFFFF, pid & 0xFFFF)
    except OSError:
        return None
    finally:
        os.close(fd)


def list_devices() -> list[HidrawInfo]:
    infos: list[HidrawInfo] = []
    for sys_path in sorted(glob.glob("/sys/class/hidraw/hidraw*")):
        name = os.path.basename(sys_path)
        info = _read_sysfs_info(name)
        if info is None:
            info = _ioctl_info(f"/dev/{name}")
        if info is not None:
            infos.append(info)
    return infos


def find_pdc005(path: Optional[str] = None) -> HidrawInfo:
    if path:
        info = _ioctl_info(path)
        if info is None:
            # 路径存在但当前用户无权限时也允许继续尝试，错误会在 open 时给出
            if os.path.exists(path):
                return HidrawInfo(path, VID, PID)
            raise PdcException(f"设备文件不存在：{path}")
        if info.vid != VID or info.pid != PID:
            print(f"警告：{path} 的 VID/PID 为 {info.vid:04x}:{info.pid:04x}，"
                  f"不是 {VID:04x}:{PID:04x}", file=sys.stderr)
        return info
    for info in list_devices():
        if info.vid == VID and info.pid == PID:
            return info
    raise PdcException(
        "未找到 PDC005（VID 0716 / PID 5105）。\n"
        "请确认设备已接好；若权限不足请配置 udev 规则或使用 sudo 运行。"
    )


class HidrawTransport:
    def __init__(self, path: str):
        self.path = path
        try:
            self.fd = os.open(path, os.O_RDWR)
        except PermissionError as e:
            raise PdcException(
                f"无法打开 {path}：权限不足。\n"
                "可临时使用 sudo，或添加 udev 规则：\n"
                '  SUBSYSTEM=="hidraw", ATTRS{idVendor}=="0716", '
                'ATTRS{idProduct}=="5105", MODE="0666"'
            ) from e
        except OSError as e:
            raise PdcException(f"无法打开 {path}：{e}") from e

    def write(self, data: bytes) -> None:
        # hidraw 的 write() 要求首字节为报告 ID；本设备不使用报告 ID，
        # 因此补一个 0 字节，内核会去掉它并在中断 OUT 端点发送 64 字节原始报告。
        payload = b"\x00" + data
        view = memoryview(payload)
        total = 0
        while total < len(view):
            try:
                n = os.write(self.fd, view[total:])
            except OSError as e:
                raise PdcException(f"USB 发送失败：{e}") from e
            if n <= 0:
                raise PdcException("USB 发送失败")
            total += n

    def recv(self, timeout: float) -> Optional[bytes]:
        try:
            ready, _, _ = select.select([self.fd], [], [], max(0.0, timeout))
        except InterruptedError:
            return None
        if not ready:
            return None
        try:
            return os.read(self.fd, 65)
        except BlockingIOError:
            return None
        except OSError as e:
            raise PdcException(f"USB 读取失败：{e}") from e

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


# ---------- 高层客户端 ----------

LogFunc = Callable[[str, bytes, Optional[Packet]], None]


class Pdc005Client:
    def __init__(self, transport: HidrawTransport, on_log: Optional[LogFunc] = None):
        self.transport = transport
        self.on_log = on_log
        self._inbox: list[Packet] = []

    def _log(self, direction: str, frame: bytes, packet: Optional[Packet]) -> None:
        if self.on_log is not None:
            self.on_log(direction, frame, packet)

    def close(self) -> None:
        self.transport.close()

    def _clear_inbox(self) -> None:
        self._inbox.clear()

    def send(self, cmd: int, data: bytes = b"", reply: bool = True) -> None:
        f = make_frame(cmd, data, reply)
        self._log("tx", f, Packet(cmd, len(data), f[10:62]))
        self.transport.write(f)

    def wait_for(self, cmds: Iterable[int], ms: int = 1000) -> Packet:
        cmd_set = set(cmds)
        for i, p in enumerate(self._inbox):
            if p.cmd in cmd_set:
                return self._inbox.pop(i)
        deadline = time.monotonic() + ms / 1000.0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                names = "/".join(cmd_name(c) for c in cmd_set)
                raise PdcException(f"设备无应答（{names}）")
            raw = self.transport.recv(min(remaining, 0.2))
            if raw is None:
                continue
            if len(raw) == 65 and raw[0] == 0:
                raw = raw[1:]
            p = parse_frame(raw)
            self._log("rx", raw, p)
            if p is None:
                continue
            if p.cmd in cmd_set:
                return p
            self._inbox.append(p)
            if len(self._inbox) > 64:
                self._inbox.pop(0)

    def ack(self, cmd: int, data: bytes = b"", ms: int = 1000) -> None:
        self._clear_inbox()
        self.send(cmd, data, True)
        p = self.wait_for((ACK, NAK), ms)
        if p.cmd != ACK:
            raise PdcException(f"{cmd_name(cmd)} 被设备拒绝（NAK）")

    def read_mem(self, addr: int, n: int) -> bytes:
        self._clear_inbox()
        self.send(READ_MEM, le32(addr) + bytes([n & 0xFF]))
        p = self.wait_for((READ_MEM,))
        return p.buf[:n]

    def read_block(self, addr: int, n: int) -> bytes:
        self._clear_inbox()
        self.send(READ_BLOCK, le32(addr) + struct.pack("<H", n & 0xFFFF))
        out = bytearray()
        while len(out) < n:
            p = self.wait_for((READ_BLOCK,))
            k = min(40, n - len(out))
            chunk = p.buf[:k]
            if len(chunk) < k:
                chunk = chunk + b"\0" * (k - len(chunk))
            out.extend(chunk)
        return bytes(out[:n])

    def read_firmware(self) -> str:
        v = self.read_mem(ADDR_VER, 1)[0]
        return f"V{v >> 4}.{v & 15}"

    def read_serial(self) -> str:
        r = self.read_mem(ADDR_SN, 6)
        return "".join(chr(SBOX[b]) for b in reversed(r))

    def read_caps(self) -> Caps:
        self.ack(PING)
        return dec_caps(self.read_block(ADDR_CAPS, 51))

    def read_cfg(self) -> Cfg:
        self.ack(PING)
        return dec_cfg(self.read_block(ADDR_CFG, 12))

    def write_region(self, addr: int, data: bytes) -> bytes:
        """解锁 -> 擦除页 -> 分块 WRITE_MEM -> 上锁，回读同样长度用于校验。"""
        self.ack(PING)
        self.ack(UNLOCK)
        try:
            self.send(ERASE_PAGE, le32(addr), False)
            time.sleep(0.02)
            offset = 0
            while offset < len(data):
                chunk = data[offset:offset + 40]
                self.send(WRITE_MEM, le32(addr + offset) + bytes([len(chunk)]) + chunk, False)
                offset += len(chunk)
            time.sleep(0.02)
        finally:
            self.ack(LOCK, ms=2000)
        self.ack(PING)
        return self.read_block(addr, len(data))

    def write_cfg(self, data: bytes) -> bytes:
        return self.write_region(ADDR_CFG, data)

    def read_emark(self) -> bytes:
        self.ack(PING)
        return self.read_block(ADDR_EMARK, 66)

    def write_emark(self, data: bytes) -> bytes:
        return self.write_region(ADDR_EMARK, data)


# ---------- 命令行辅助 ----------

def make_logger(verbose: bool) -> Optional[LogFunc]:
    if not verbose:
        return None
    t0 = time.monotonic()

    def log(direction: str, frame: bytes, packet: Optional[Packet]) -> None:
        t = time.monotonic() - t0
        name = cmd_name(packet.cmd) if packet is not None else "校验失败"
        arrow = "H→D" if direction == "tx" else "D→H"
        print(f"{t:8.3f}  {arrow}  {name:<11} {hex_bytes(frame)}", file=sys.stderr)

    return log


def open_client(args: argparse.Namespace) -> Pdc005Client:
    info = find_pdc005(args.dev)
    transport = HidrawTransport(info.path)
    return Pdc005Client(transport, make_logger(args.verbose))


def parse_voltage_mv(s: str) -> int:
    s = s.strip().replace("，", ".").replace(",", ".")
    try:
        d = Decimal(s)
    except Exception as e:
        raise argparse.ArgumentTypeError(f"无效电压：{s}") from e
    mv = int((d * 1000).quantize(Decimal(1), rounding=ROUND_HALF_UP))
    if mv < 0:
        raise argparse.ArgumentTypeError("电压不能为负")
    return mv


def parse_current_ma(s: str) -> int:
    s = s.strip().replace("，", ".").replace(",", ".")
    try:
        d = Decimal(s)
    except Exception as e:
        raise argparse.ArgumentTypeError(f"无效电流：{s}") from e
    ma = int((d * 1000).quantize(Decimal(1), rounding=ROUND_HALF_UP))
    if ma < 0:
        raise argparse.ArgumentTypeError("电流不能为负")
    return ma


def parse_mode(s: str) -> int:
    key = s.strip().lower()
    if key in MODE_ALIASES:
        return MODE_ALIASES[key]
    raise argparse.ArgumentTypeError(f"无效模式：{s}")


def cfg_description(c: Cfg) -> str:
    mode = MODES[c.mode] if 0 <= c.mode < len(MODES) else f"未知({c.mode})"
    parts = [f"{fmt_v(c.mV)} V", mode]
    if c.mode & 1:
        parts.append(f"{fmt_a(c.mA)} A")
    parts.append(f"E-Mark {'开' if c.emark else '关'}")
    parts.append(f"EPR {'开' if c.epr else '关'}")
    return " / ".join(parts)


def print_caps(caps: Caps, target: Optional[Cfg] = None) -> None:
    rows: list[tuple[str, int]] = []
    for i, p in enumerate(caps.spr):
        rows.append((f"SPR {i + 1}", p))
    for i, p in enumerate(caps.epr):
        rows.append((f"EPR {i + 1}", p))
    print("充电器 PD 能力：" + ("校验通过" if caps.ok else "校验不通过"))
    if not rows:
        print("  设备中没有充电器档位记录")
        return
    target_mv = target.mV if target is not None else None
    target_ma = (target.mA if (target is not None and target.mode & 1) else 0) if target else 0
    hits: list[tuple[str, Pdo]] = []
    weak: list[tuple[str, Pdo]] = []
    for name, raw in rows:
        d = parse_pdo(raw)
        k = covers(d, target_mv, target_ma) if target_mv is not None else 0
        mark = "  *" if k == 2 else ("  ~" if k == 1 else "")
        print(f"  {name:<7} {d.type:<8} {d.v:<14} {d.i}{mark}")
        if k == 2:
            hits.append((name, d))
        elif k == 1:
            weak.append((name, d))
    if target is not None and target_mv is not None:
        t = f"{fmt_v(target_mv)} V"
        if target.mode & 1:
            t += f" / {fmt_a(target_ma)} A"
        if hits:
            desc = "、".join(f"{n}（{d.type} {d.v}，{d.i}）" for n, d in hits)
            print(f"判断：{t} 可由 {desc} 提供。")
        elif weak:
            desc = "、".join(f"{n}（{d.i}）" for n, d in weak)
            print(f"判断：{t} 电压在 {desc} 范围内，但电流超出上限。")
        else:
            print(f"判断：该充电器没有 {fmt_v(target_mv)} V 档位。")


def load_wtemark(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        raise PdcException(f"无法读取文件 {path}：{e}") from e
    if len(data) != 66:
        raise PdcException(f"无效的 .wtemark 文件：期望 66 字节，实际 {len(data)} 字节")
    calc = (sum(data[:65]) + 0xA5) & 0xFF
    if data[65] != calc:
        raise PdcException(
            f"无效的 .wtemark 文件：校验不通过（文件 0x{data[65]:02x}，计算 0x{calc:02x}）")
    return data


def print_emark(data: bytes) -> None:
    raw_name = data[:16].split(b"\0", 1)[0]
    try:
        name = raw_name.decode("utf-8")
    except UnicodeDecodeError:
        name = raw_name.decode("ascii", errors="replace")
    ok = data[65] == ((sum(data[:65]) + 0xA5) & 0xFF)
    print(f"名称：{name}")
    print(f"长度：{len(data)} 字节，校验：{'通过' if ok else '不通过'}")
    print("数据：" + hex_bytes(data))


def cmd_list(args: argparse.Namespace) -> int:
    infos = list_devices()
    if not infos:
        print("未发现 /dev/hidraw 设备")
        return 1
    for info in infos:
        tag = "  <- PDC005" if (info.vid == VID and info.pid == PID) else ""
        print(f"{info.path}  {info.vid:04x}:{info.pid:04x}  {info.name}{tag}")
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    client = open_client(args)
    try:
        info = find_pdc005(args.dev)
        print(f"设备：{info.path}  ({info.vid:04x}:{info.pid:04x} {info.name})")
        print(f"固件：{client.read_firmware()}")
        print(f"序列号：{client.read_serial()}")
        cfg = client.read_cfg()
        print(f"诱骗设置：{cfg_description(cfg)}")
        if not cfg.ok:
            print("注意：设备中的诱骗设置校验不通过，显示的是原始值。")
        caps = client.read_caps()
        print_caps(caps, cfg)
    finally:
        client.close()
    return 0


def cmd_read(args: argparse.Namespace) -> int:
    client = open_client(args)
    try:
        cfg = client.read_cfg()
        print(cfg_description(cfg))
        print("原始：" + hex_bytes(enc_cfg(cfg)))
        if not cfg.ok:
            print("注意：设备中的诱骗设置校验不通过，显示的是原始值。")
    finally:
        client.close()
    return 0


def cmd_caps(args: argparse.Namespace) -> int:
    client = open_client(args)
    try:
        caps = client.read_caps()
        if args.voltage is not None or args.current is not None:
            target = client.read_cfg()
            if args.voltage is not None:
                target.mV = args.voltage
            if args.current is not None:
                target.mA = args.current
                target.mode |= 1
            target.ok = True
        else:
            target = client.read_cfg()
        print_caps(caps, target)
    finally:
        client.close()
    return 0


def cmd_write(args: argparse.Namespace) -> int:
    client = open_client(args)
    try:
        base = client.read_cfg()
        c = Cfg(base.mode, base.emark, base.epr, base.mV, base.mA, True)
        changed = False
        if args.mode is not None:
            new_mode = args.mode
            if new_mode & 1 and c.mA == 0:
                c.mA = 3000
            c.mode = new_mode
            changed = True
        if args.voltage is not None:
            c.mV = args.voltage
            changed = True
        if args.current is not None:
            c.mA = args.current
            changed = True
        if args.emark is not None:
            c.emark = args.emark
            changed = True
        if args.epr is not None:
            c.epr = args.epr
            changed = True
        if not changed:
            print("没有指定要修改的参数。", file=sys.stderr)
            return 2

        n = norm_cfg(c, max_current_ma=10230)
        if n.err:
            print(f"参数错误：{n.err}", file=sys.stderr)
            return 1
        c = n.c
        emark_data = load_wtemark(args.wtemark) if args.wtemark else None
        print("将写入：" + cfg_description(c))
        if emark_data is not None:
            raw_name = emark_data[:16].split(b"\0", 1)[0]
            print(f"虚拟 E-Mark：{args.wtemark} ({raw_name.decode('utf-8', errors='replace')}, 66 字节)")
        for note in n.notes:
            print("说明：" + note)
        if args.dry_run:
            print("配置原始：" + hex_bytes(enc_cfg(c)))
            if emark_data is not None:
                print("E-Mark 原始：" + hex_bytes(emark_data))
            return 0
        if not args.yes:
            try:
                ans = input("确认写入设备？[y/N] ").strip().lower()
            except EOFError:
                ans = ""
            if ans not in ("y", "yes"):
                print("已取消。")
                return 0

        if emark_data is not None:
            emark_back = client.write_emark(emark_data)
            if emark_back != emark_data:
                print("虚拟 E-Mark 写入失败：回读与写入不一致", file=sys.stderr)
                print("写入：" + hex_bytes(emark_data), file=sys.stderr)
                print("回读：" + hex_bytes(emark_back), file=sys.stderr)
                return 1
            print("虚拟 E-Mark 已写入，回读一致。")

        data = enc_cfg(c)
        back = client.write_cfg(data)
        if back != data:
            print("写入失败：回读与写入不一致", file=sys.stderr)
            print("写入：" + hex_bytes(data), file=sys.stderr)
            print("回读：" + hex_bytes(back), file=sys.stderr)
            return 1
        print(f"已写入 {fmt_v(c.mV)} V，回读一致。")
        return 0
    finally:
        client.close()


def cmd_write_emark(args: argparse.Namespace) -> int:
    data = load_wtemark(args.file)
    print(f"将写入虚拟 E-Mark（地址 0x{ADDR_EMARK:08x}）：")
    print_emark(data)
    if args.dry_run:
        return 0
    if not args.yes:
        try:
            ans = input("确认写入虚拟 E-Mark？[y/N] ").strip().lower()
        except EOFError:
            ans = ""
        if ans not in ("y", "yes"):
            print("已取消。")
            return 0
    client = open_client(args)
    try:
        back = client.write_emark(data)
        if back != data:
            print("虚拟 E-Mark 写入失败：回读与写入不一致", file=sys.stderr)
            print("回读：" + hex_bytes(back), file=sys.stderr)
            return 1
        print("虚拟 E-Mark 已写入，回读一致。")
    finally:
        client.close()
    return 0


def cmd_read_emark(args: argparse.Namespace) -> int:
    client = open_client(args)
    try:
        data = client.read_emark()
        print_emark(data)
        if args.out:
            with open(args.out, "wb") as fh:
                fh.write(data)
            print(f"已保存到：{args.out}")
    finally:
        client.close()
    return 0


def _add_common_options(sp: argparse.ArgumentParser) -> None:
    """允许把 --dev / -v 写在子命令后面；default=SUPPRESS 避免覆盖子命令前的设置。"""
    sp.add_argument("--dev", default=argparse.SUPPRESS,
                    help="指定 hidraw 设备路径，例如 /dev/hidraw3")
    sp.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS,
                    help="打印通信帧日志到 stderr")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="PDC005 可编程诱骗线 Linux 配置工具（USB HID / hidraw）",
        epilog="提示：如提示权限不足，请配置 README 中的 udev 规则或使用 sudo。",
    )
    p.add_argument("--dev", help="指定 hidraw 设备路径，例如 /dev/hidraw3")
    p.add_argument("-v", "--verbose", action="store_true", help="打印通信帧日志到 stderr")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("list", help="列出系统中的 hidraw 设备")
    _add_common_options(sp)
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("info", help="读取固件/序列号/诱骗设置/PD 能力")
    _add_common_options(sp)
    sp.set_defaults(func=cmd_info)

    sp = sub.add_parser("read", help="读取设备中的诱骗设置")
    _add_common_options(sp)
    sp.set_defaults(func=cmd_read)

    sp = sub.add_parser("caps", help="读取充电器 PD 能力并判断是否满足当前设置")
    _add_common_options(sp)
    sp.add_argument("--voltage", type=parse_voltage_mv, help="以指定电压（V）评估，而不是设备当前设置")
    sp.add_argument("--current", type=parse_current_ma, help="以指定电流（A）评估")
    sp.set_defaults(func=cmd_caps)

    sp = sub.add_parser("write", help="修改并写入诱骗设置（自动回读校验）")
    _add_common_options(sp)
    sp.add_argument("--wtemark", metavar="FILE",
                    help="同时写入虚拟 E-Mark 文件（.wtemark，66 字节，写入 0x0800F000）")
    sp.add_argument("--mode", type=parse_mode,
                    help="模式：0/custom 自定义电压；1/custom-current 自定义+电流；"
                         "2/fixed 固定档位；3/fixed-current 固定+电流")
    sp.add_argument("--voltage", type=parse_voltage_mv, help="电压（V），自定义模式 3.3–28 V；固定档位 5/9/12/15/20/28 V")
    sp.add_argument("--current", type=parse_current_ma, help="电流（A），0.05–5 A")
    sp.add_argument("--emark", dest="emark", action=argparse.BooleanOptionalAction, default=None,
                    help="开启/关闭 E-Mark（--emark / --no-emark）")
    sp.add_argument("--epr", dest="epr", action=argparse.BooleanOptionalAction, default=None,
                    help="开启/关闭 EPR（--epr / --no-epr）")
    sp.add_argument("--dry-run", action="store_true", help="只显示规范化后的参数和字节，不写入")
    sp.add_argument("-y", "--yes", action="store_true", help="不询问确认，直接写入")
    sp.set_defaults(func=cmd_write)

    sp = sub.add_parser("write-emark", help="写入虚拟 E-Mark 数据（.wtemark，PDC005 地址 0x0800F000）")
    _add_common_options(sp)
    sp.add_argument("file", help=".wtemark 文件路径")
    sp.add_argument("--dry-run", action="store_true", help="只校验并显示，不写入")
    sp.add_argument("-y", "--yes", action="store_true", help="不询问确认，直接写入")
    sp.set_defaults(func=cmd_write_emark)

    sp = sub.add_parser("read-emark", help="读取设备中的虚拟 E-Mark 数据")
    _add_common_options(sp)
    sp.add_argument("--out", help="保存为 .wtemark 文件")
    sp.set_defaults(func=cmd_read_emark)

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except PdcException as e:
        print(f"错误：{e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
