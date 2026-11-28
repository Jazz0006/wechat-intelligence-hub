# 第二台机器建立套件 · WeChat 每日导出

把这套流程搬到**另一台 Windows 电脑**上,让它也能每天自动导出当天聊天记录。

## 为什么不能直接拷配置

工具只读它**所在机器本地**的微信数据库。密钥(`reader-keys.json`)和配置(`config.json`)是**按机器 / 按数据库**绑定的——即使是同一个微信账号,另一台电脑上本地库的 SQLCipher 密钥也不同,路径也不同。所以每台机器都要**各自取一次密钥、各建一份配置**,再各挂一个计划任务。

> 你**不需要**专门去找某个特定版本(如 4.1.15.56)的微信安装包。套件会识别目标机器实际的微信构建并尝试适配;只有通过真实数据库页头 HMAC 校验的密钥才会被接受,换构建最坏只是"没找到",不会给出错误密钥。去不可信来源下载旧版安装包反而有风险,不建议。

## 前置条件(目标机器)

1. **Windows x64**。
2. **Python 3.11 / 3.12 / 3.14**(x64),并安装依赖:
   ```powershell
   python -m pip install --only-binary=:all: sqlcipher3==0.6.2 zstandard==0.25.0
   ```
3. **这个仓库**整体拷到目标机器(套件依赖 `projects/rion-wechat-reader/` 里的 Reader 模块;本套件自带审阅过的取密钥工具,无需联网下载)。
4. 微信**已登录本人账号**并同步了要导出的聊天;找到该账号的 `db_storage` 目录,通常形如
   `...\xwechat_files\<账号>\db_storage`。

## 第一步:拿到那台机器的密钥 + 配置

有两种情况,二选一。

### 情况 A — 已有授权密钥材料(最省事)

如果你那台机器已经有合法的 `all_keys.json` / schema-2 材料,直接导入,不用扫内存:
```powershell
python .\projects\rion-wechat-reader\rion_wechat_reader.py `
  --config "C:\Users\<你>\WeChatDailyExport\config-cipher\config.json" `
  setup --database-root "<那台的 db_storage>" --keys-file "<你的材料路径>"
```

### 情况 B — 现场取密钥

微信保持正常登录、打开目标聊天(**不要**以管理员身份重启微信),然后:

```powershell
# 1) 找主微信进程(取最大的那个):
Get-Process Weixin,WeChat | Sort-Object WorkingSet64 -Descending | Select-Object -First 1 Id

# 2) 取密钥并自动写出 config.json(把 <PID> 和 db_storage 换成实际值):
python .\second-machine-kit\acquire_keys.py --pid <PID> `
  --database-root "<那台的 db_storage>" `
  --out "C:\Users\<你>\WeChatDailyExport\config-cipher"
```

`acquire_keys.py` 会:绑定同一用户的那个进程 → 有界只读扫描内存(默认 110 秒、累计 4 GiB 上限)→ 用本项目独立 HMAC 校验候选 → 写出 `material.json`、`reader-keys.json`、`config.json`、`identity.json` 到私有目录。它**不写入/不注入/不重启微信/不提权**,扫描后会核对进程未变。

- 若输出 `state=material_verified` 且有 `config_file`:成功,进入第二步。
- 若输出 `state=no_verified_keys`:当前 Config.Cipher 规则没在这台的微信构建里找到密钥。**不要循环重试**。把 `identity.json` 里的 `dll_version` / `dll_sha256`(即这台实际的微信构建)发给维护者,看是否需要为该构建核对内存布局;或改用情况 A。

> 注:仓库自带的实验性 `windows-acquire` 命令默认只认旧式 raw-literal,对微信 4.1.x 常返回 `no_verified_keys`——所以这里用的是 `acquire_keys.py`(Config.Cipher 路线)。

**先验证读得通**再继续:
```powershell
python .\projects\rion-wechat-reader\rion_wechat_reader.py `
  --config "C:\Users\<你>\WeChatDailyExport\config-cipher\config.json" --pretty doctor
```
应看到 `live_database_read_ok: true`。

## 第二步:挂每日计划任务

```powershell
.\second-machine-kit\setup_task.ps1 `
  -Config "C:\Users\<你>\WeChatDailyExport\config-cipher\config.json" `
  -Base   "C:\Users\<你>\WeChatDailyExport" `
  -Time   "23:00"
```

任务为**仅本人登录时运行**(不存密码、不提权),每天 `-Time` 执行,错过会在下次可用时补跑。立即试跑一次:
```powershell
Start-ScheduledTask -TaskName RionWeChatDailyExport
```
产物在 `C:\Users\<你>\WeChatDailyExport\archives\wechat-YYYYMMDD.zip`(私有 ACL,内含**明文**聊天,别放进会同步到云/公开仓库的位置),日志在 `export.log`。

## 行为说明

- 导出范围:当天 00:00 → 运行时刻;每个聊天最多 20000 条/天。
- 跳过**公众号(gh_)**和折叠占位项,只导真人单聊与群聊。
- 纯文本导出干净;视频号/卡片保留原始 XML;图片/语音/视频只导引用,不含文件本身。
- 两台机器各自独立运行、各写各的 zip;若想汇总,可把目标机器的 `archives` 同步到一处(自理)。

## 文件清单

| 文件 | 作用 |
|---|---|
| `acquire_keys.py` | 情况 B:取密钥 + 写 `config.json`(有界只读内存扫描,HMAC 校验) |
| `daily_export.py` | 每日导出当天聊天 → 一个私有 zip(参数化 `--config` / `--base`) |
| `setup_task.ps1` | 注册每天的计划任务(仅登录时运行) |
| `reviewed-wcdb-key-tool/` | 审阅过的 MIT 取密钥工具源码(按哈希锁定),`acquire_keys.py` 调用 |

`reviewed-wcdb-key-tool/` 为第三方 MIT 项目,许可证见其 `LICENSE`。
