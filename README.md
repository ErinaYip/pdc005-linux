# PDC005 Linux 配置工具

PDC005 可编程诱骗线的 Linux 命令行版本。协议和功能对齐 `PDC005_Config` 安卓项目，
通过 Linux 自带的 `hidraw` 接口访问 USB HID 设备（VID `0716`，PID `5105`），
只依赖 Python 3 标准库，不需要安装第三方包或 GUI 环境。

## 功能

- 查看固件版本、序列号
- 读取 / 写入诱骗设置（自定义电压、自定义电压 + 电流、固定档位、固定档位 + 电流）
- 自动处理 20 mV 步进、电压/电流范围校验，以及 EPR / E-Mark 强制条件
- 写入后自动回读校验
- 读取充电器 PD 能力（固定、电池、可变、PPS、SPR AVS、EPR AVS），并判断当前设置是否可被满足
- `-v` 打印完整收发帧日志，便于排查问题

> 注：固件升级（`.dc5`）和虚拟 E-Mark（`.wtemark`）的协议未包含在安卓项目中，
> 本工具暂未实现这两项功能。

## 权限

普通用户直接访问 `/dev/hidraw*` 通常需要权限。推荐添加 udev 规则：

```bash
sudo cp 99-pdc005.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

重新插拔设备后即可使用。也可以临时用 `sudo python3 pdc005.py ...` 运行。

NixOS 可在 `configuration.nix` 中加入：

```nix
services.udev.extraRules = ''
  SUBSYSTEM=="hidraw", ATTRS{idVendor}=="0716", ATTRS{idProduct}=="5105", MODE="0666"
'';
```

## 使用

先确认设备节点（也可以不指定，工具会自动查找 VID/PID 匹配的设备）：

```bash
python3 pdc005.py list
```

读取设备和充电器信息：

```bash
python3 pdc005.py info
python3 pdc005.py read
python3 pdc005.py caps
```

写入诱骗设置。`write` 会先读取设备当前设置作为基础，只修改命令行指定的项，
显示规范化后的最终参数并询问确认，写入后自动回读校验：

```bash
# 自定义 15 V，不限流
python3 pdc005.py write --mode custom --voltage 15

# 固定档位 20 V + 3 A
python3 pdc005.py write --mode fixed-current --voltage 20 --current 3

# 自定义 28 V / 2.5 A（自动开启 EPR 和 E-Mark）
python3 pdc005.py write --mode custom-current --voltage 28 --current 2.5 --emark --epr

# 只看规范化结果，不写入
python3 pdc005.py write --mode fixed --voltage 15 --dry-run

# 跳过确认
python3 pdc005.py write --mode custom-current --voltage 12 --current 3 -y
```

模式参数也可以直接写数字 `0`–`3`：

| 模式 | 说明 |
|---|---|
| `0` / `custom` | 自定义电压（3.3–28 V，20 mV 步进） |
| `1` / `custom-current` | 自定义电压 + 电流（0.05–5 A） |
| `2` / `fixed` | 固定档位（5 / 9 / 12 / 15 / 20 / 28 V） |
| `3` / `fixed-current` | 固定档位 + 电流 |

其他选项：

```text
--dev /dev/hidrawX   指定设备
-v                   打印通信帧日志到 stderr
--emark / --no-emark 开关 E-Mark
--epr / --no-epr     开关 EPR
--voltage V          电压（V）
--current A          电流（A）
--dry-run            不实际写入
-y, --yes            不询问确认
```

评估某个目标电压/电流能否由充电器提供：

```bash
python3 pdc005.py caps --voltage 20 --current 3
```


## 适配联想 C170（20 V / 8.5 A）

C170 使用 `20 V / 8.5 A` 固定档位，并需要把随附的虚拟 E-Mark 数据写入 PDC005：

```bash
# 1. 先写入 C170 虚拟 E-Mark（66 字节，写入地址 0x0800F000）
sudo python3 pdc005.py write-emark "../03-虚拟Emark数据/联想C170 8.5A.wtemark"

# 2. 写入诱骗设置：固定档位 + 电流，20 V / 8.5 A，开启 E-Mark，关闭 EPR
sudo python3 pdc005.py write --mode fixed-current --voltage 20 --current 8.5 --emark --no-epr -y
```

也可以合并为一条命令：

```bash
sudo python3 pdc005.py write --mode fixed-current --voltage 20 --current 8.5 --emark --no-epr \
  --wtemark "../03-虚拟Emark数据/联想C170 8.5A.wtemark" -y
```

写入后可以用以下命令回读检查：

```bash
sudo python3 pdc005.py read
sudo python3 pdc005.py read-emark
sudo python3 pdc005.py info
```

> 注意：超过 5 A 属于非标准 PD 扩展档位，仅在充电器和数据线 E-Mark 都匹配时才能正常工作。

## 测试

使用安卓项目的 `vectors.json` 校验帧、配置编码、PDO 解析、覆盖判断和表单规范化：

```bash
python3 test_protocol.py
```

## 文件

- `pdc005.py`：主程序（协议实现 + hidraw 传输 + 命令行）
- `test_protocol.py`：协议向量测试
- `99-pdc005.rules`：udev 权限规则
