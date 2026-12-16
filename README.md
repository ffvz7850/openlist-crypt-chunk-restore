# OpenList 的 Crypt 和分块文件名还原工具

把 OpenList（AList 同源）**Crypt 驱动 + 分块 Chunk 驱动**挂载下的乱码文件名还原成原来的名字；反过来，也能把明文名字重新算成那个挂载能直接读的「乱码」。

纯本地计算，不联网、不依赖 rclone / OpenList 本体。带图形界面，也能命令行批处理整个目录。

---

## 它解决的具体问题

某些网盘的第三方客户端/同步工具会把已经加密过的目录**改回明文**（或者只还原了目录、把文件名写坏了）。这时 OpenList 那个挂载就读不出来：名字对不上，Crypt 解不开，分块的块文件也拼不回去。

这个工具做的事就是：**按原挂载的规则，把名字重新算一遍**，让你把算好的名字放回云盘，挂载立刻恢复可读。

---

## 原理：分块在上，Crypt 在下

一个文件在云盘上真实的样子是两层叠加的结果，顺序不能弄反：

```text
明文            demo_video.mp4
  ↓ ① 分块驱动先改名（加前缀，变成一个"文件夹"）
                [openlist_chunk]demo_video.mp4
  ↓ ② Crypt 再把这一整串名字混淆（前缀一起参与），内容加密
云盘上          248.[MNCLJGQR_AFSLI]BCKM_TGBCM.KN2/
                  211.7.vBs1   ← 第 0 块（0.jpg4 混淆后）
                  212.9.wCt2   ← 第 1 块
                  213.1.xDu3   ← 第 2 块
```

所以：

- **文件**：`分块前缀 + 文件名` 作为一个整体交给 Crypt 混淆；块名是先拼 `0 + 自定义扩展名` 再混淆。
- **文件夹**：只混淆名字，**绝不套分块前缀**（套了就永远补不回来）。
- 混淆模式下 `[ ]`、`_` 这类 ASCII 标点不会被替换，所以云盘上还能看到 `[…]` 原样留着。

### 两层的算法/参数

| 层 | 关键点 |
| --- | --- |
| Crypt | scrypt(n=16384,r=8,p=1) 派生 nameKey；内容 XSalsa20-Poly1305，块 65536 字节；文件名混淆（obfuscate）用「字符码求和 % 256」做位移种子 |
| 分块 | 一个被分块的文件 = 一个文件夹，名 = `前缀 + 文件名`；块 = `序号 + 自定义扩展名`；可选 `hash_<算法>_<值>` 小文件（1 字节内容） |

Crypt 驱动**没有**「内容分块」这个参数，算法内部的 64 KiB 是固定的。

---

## 支持的参数

| 本工具 | OpenList 挂载里的对应项 | 备注 |
| --- | --- | --- |
| 密码 / 盐值 | Crypt：密码、Salt | 盐值留空 = 用内置默认盐，不等于没盐 |
| 文件名加密 | Filename encryption | `off` / `standard` / `obfuscate` |
| 文件夹名也加密 | Directory name encryption | 关掉的话文件夹名不动 |
| 加密后缀 | Encrypted suffix | 只在 `off` 模式下生效 |
| 启用分块 | 是否挂分块驱动 | 不挂就只算 Crypt 那一层 |
| 分块大小 | Part size | 例如 209715200（200 MiB），也可写 `200M` |
| 分块前缀 | Chunk prefix | 例如 `[openlist_chunk]` |
| 自定义扩展名 | Custom ext | 例如 `.jpg4`，影响块名、哈希名、文件夹形态 |
| 仅对大文件分块 | ChunkLargeFileOnly | 开：只有超过分块大小的才分块 |
| 写哈希文件 | StoreHash | 有就勾，没有不勾也能读 |

---

## 快速开始

### 方式一：直接用 exe

到 [Releases](https://github.com/ffvz7850/openlist-crypt-chunk-restore/releases) 下载 `OpenList-Crypt-Chunk-Restore_v4.2.exe`（单文件，约 15 MB），双击即用，不需要装 Python。

- 不写注册表、不装服务；唯一会写的是记住参数的 `%APPDATA%\云盘乱码还原工具\config.json`（密码只做 base64 编码，多人机器请取消勾选「记住密码」）。
- 首次启动会自解压到临时目录，比源码版慢 1～2 秒，正常。

### 方式二：源码运行

```bash
python -m pip install pynacl pycryptodome
python crypt_restore_tool.py          # 打开界面
```

需要 Python 3.10+，Windows / macOS / Linux 都能跑（界面用 tkinter）。

---

## 图形界面怎么用

| 页签 | 做什么 |
| --- | --- |
| ① Crypt 参数 | 填密码、盐值、文件名加密方式、是否加密文件夹名 |
| ② 分块 | 分块大小、前缀、自定义扩展名，以及两个可选开关 |
| ③ 文件名还原成乱码 | 输一个名字 → 立刻显示云盘上该叫什么、里面块叫什么、反向校验是否自洽 |
| ④ 整批还原成乱码 | 选一个明文目录 → 输出目录，按规则把整棵树重建好，并生成「原名 / 云盘上的名字 / 是文件还是目录 / 字节数」对照表 |
| ⑤ 反向：乱码还原成明文 | 把云盘上拉下来的东西解密、按块拼回，用来验证参数是否真的对 |
| ⑥ 样本对照 | 贴一对「明文名 + 云盘上的乱码名」，判断错的是钥匙还是名字 |

③ 里有几个省事的小开关：

- **文件 / 文件夹**：文件夹不套分块前缀，选错就会多出一个前缀。
- **默认后缀名**：只敲 `demo_video` 也会自动补成 `demo_video.mp4`。
- **复制后清空输入**：点「复制结果」后输入框自动清空，方便连着输下一个。

---

## 命令行

```bash
# 一个文件名 → 云盘上的文件夹名（含块名）
python crypt_restore_tool.py name "demo_video.mp4" \
    -p demo-pass -s demo-salt --mode obfuscate \
    --part-size 209715200 --chunk-prefix "[openlist_chunk]" --custom-ext .jpg4

# 文件夹名（只混淆，不套前缀）
python crypt_restore_tool.py name "电影/花絮" -p demo-pass -s demo-salt --mode obfuscate --dir

# 乱码名反推明文
python crypt_restore_tool.py dename "248.[MNCLJGQR_AFSLI]BCKM_TGBCM.KN2" \
    -p demo-pass -s demo-salt --mode obfuscate

# 一对样本验参数
python crypt_restore_tool.py verify "demo_video.mp4" "248.[MNCLJGQR_AFSLI]BCKM_TGBCM.KN2" \
    -p demo-pass -s demo-salt --mode obfuscate --custom-ext .jpg4

# 整批：明文目录 → 密文目录；反过来也行
python crypt_restore_tool.py encrypt "D:/明文" "D:/输出" -p demo-pass -s demo-salt --mode obfuscate
python crypt_restore_tool.py decrypt "D:/密文" "D:/输出" -p demo-pass -s demo-salt --mode obfuscate

# 自检（5 组，含内容加解密与分块拼回）
python crypt_restore_tool.py selftest
```

不给 `-p/-s` 时会依次读环境变量 `CRYPT_RESTORE_PW` / `CRYPT_RESTORE_SALT` 和界面里记住的配置。

---

## 验证做到哪一步

| 项目 | 结果 |
| --- | --- |
| rclone v1.76.1 交叉验证（standard / obfuscate 名字向量） | 一致 |
| 内容加解密往返（0 B、1 B、65535 / 65536 / 65537 B、跨块） | 一致 |
| 分块布局（块名、块大小、哈希文件、仅大文件分块） | 一致 |
| 真实挂载样本（私有参数，本地另有回归用例） | 一字不差 |
| 整批目录端到端往返（含空目录） | SHA256 三份一致 |

跑 `python crypt_restore_tool.py selftest` 可以自己复现公开的那部分。

---

## 自己打包 exe

```bash
python -m pip install -U pyinstaller
python -m PyInstaller --noconfirm --clean --onefile --windowed \
    --name "OpenList-Crypt-Chunk-Restore_v4.2" --icon app.ico crypt_restore_tool.py
```

Windows 上也可以直接双击 `build_exe.bat`。

---

## 已知限制

- 只实现 OpenList「分块」驱动的命名规则，**不是** rclone chunker（那套是 `name_format` + 元数据 JSON）。
- `base32768` 文件名编码未实现（`base64` / `base32` 已实现）。
- 混淆名里可能出现生僻字和空格，个别网盘会拒收某些字符，那是网盘侧限制。
- 工具只改「名字」和「按块切分/拼回」，**不做内容层面的重新加密猜测**：参数不对就是解不开，没有后门。

---

## 免责声明

仅供自己备份恢复、找回被误改的目录结构使用。密码/盐值只在你本机参与运算，工具不联网、不上传任何数据。因参数填错、误覆盖云端文件造成的损失，请自行先在小样本上验证再批量操作。
