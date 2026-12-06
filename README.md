# FluxDown 迅雷兼容桥（fnOS 原生 FPK）

本应用为 DB Online 的迅雷集成实现本地兼容层：

```text
DB Online → http://192.168.1.2:2346（迅雷兼容 API）→ FluxDown 管理 API
```

它实现了 DB Online 实际使用的迅雷容器接口：`/drive/v1/about`、`/device/download_paths`、`/device/v1/get_config`、`/drive/v1/files`、`POST /drive/v1/resource/list`、`/drive/v1/tasks`、`POST /drive/v1/task`，以及暂停、继续、删除任务。兼容入口包含迅雷 Web UI 所需的 `/webman/3rdparty/pan-xunlei-com/index.cgi` 前缀。下载任务经 FluxDown `POST /api/v1/tasks` 创建；目录返回的 `phase` 使用字符串，规避资源站现有 Go 解码器把数值 `phase` 当成字符串解析时出错的问题。

## 安全与端口

- 默认 API 端口 **2346**，管理页端口 **2347**；不会占用或停止现有迅雷容器的 **2345**。
- 仅接受 `trustedCidrs` 中来源地址的 Thunder API 请求；默认允许回环、Docker 私网和 RFC1918 局域网。部署后建议把它收紧为 DB Online 容器所在的网段。
- 迅雷兼容访问 token 与 FluxDown token 不同。首页的 `uiauth(value)` 返回三段式 HS256 JWT PanAuth，包含 `key=UIAuth`、`exp`、`iat`、`nbf`，有效期 3 天；重新读取首页可刷新。服务验证签名和有效期，持久化的 `apiToken` 用作签名密钥。FluxDown 管理 token 只存于应用私有配置，不会返回给资源站或管理页。
- 安装向导中设置管理令牌（16–128 位英文字母、数字或 `._~-`），然后用该值打开 `http://192.168.1.2:2347/` 载入配置。它与 FluxDown token 是不同的凭据。
- 管理令牌还保存在应用私有 home 目录的 `admin-token.txt`，配置文件为同目录的 `bridge-config.json`。安装后对应 `/var/apps/fluxdown-thunder-bridge/home/`；读取这些文件需要相应的系统权限。
- 配置文件 `bridge-config.json` 中保存 FluxDown 地址、token、下载目录与信任网段。妥善保护应用数据目录。

## 部署

1. 在 fnOS 应用中心手动安装 FPK，并在安装向导设置管理令牌。安装过程不会修改现有的 2345 迅雷容器。
2. 打开管理页，输入安装时设置的管理令牌，点击「载入配置」，再填写：
   - FluxDown 地址，例如 `http://192.168.1.2:17800`（填写中间件可访问到的地址）；
   - FluxDown 管理访问令牌；
   - FluxDown 服务所在机器可见的下载保存目录；
   - 按实际环境收紧来源网段。
3. 管理页点击「保存配置」，再点「测试 FluxDown 连接」确认地址与 token 可用。
4. DB Online 设置 → 迅雷：
   - 服务地址：`192.168.1.2`
   - 端口：`2346`
   - HTTPS：否
   - 展开设备/目录，重新加载并选择 `FluxDown` 与桥接下载目录；保存。
5. 使用小型且安全的 URL 做一条测试下载，确认 FluxDown 出现新任务。不要把 FluxDown token 填入 DB Online。

管理页的“测试 FluxDown 连接”入口会请求 FluxDown 管理 API；DB Online 的迅雷“测试连接”主要验证兼容接口。请确认 FluxDown 管理 API 已启用且 token 有效。

## 本地测试与构建

```bash
node --test tests/*.test.mjs
bash scripts/build-fpk.sh
python3 scripts/verify-fpk.py dist/fnos-fluxdown-thunder-bridge_v0.1.0-7.fpk
```

构建需要 fnOS 官方 `fnpack` 和 Python 3。运行服务只依赖 fnOS 应用中心的 Node.js v24；不依赖 Docker。

构建产物位于 `dist/`，附带 SHA-256 校验文件。默认使用 `fnpack build --nosign` 生成供本机测试的未签名包；安装时需允许本地未签名应用。如果系统强制要求开发者签名，需提供自己的开发者证书后重新构建。脚本不会创建或修改证书；已有证书时可用 `FPK_SIGN=1 bash scripts/build-fpk.sh` 构建签名包。

`verify-fpk.py` 先检查外层包和内层应用文件的目录、普通文件及生命周期脚本权限，再在临时目录解包，使用随机回环端口验证安装初始化、升级配置保留、首页 JWT 鉴权、启动、状态、停止、私有配置权限和过期 PID 保护。此验证模拟生命周期脚本，不覆盖 fnOS 应用中心的实际升级事务、权限处理和回滚；不会安装到 fnOS 应用中心或创建真实下载任务。

## v0.1.0-7 ed2k 文件链接兼容

修复标准 `ed2k://|file|文件名|大小|MD4|/` 被通用 URL 解析器拒绝并返回 `invalid URL` 的问题。资源预解析和创建任务均按 ed2k 文件链接格式校验，识别文件名中的原始空格、中文及百分号编码；批量资源预解析保留 ed2k 文件名中的空格。链接只去掉两端空白，其余内容原样交给 FluxDown，避免改写文件标识或可选扩展字段。展示名称单独解码，无法按 UTF-8 解码时保留原值。

此修复覆盖桥接接口的解析与转发。资源预解析不会创建下载；实际 ed2k 下载仍依赖所用 FluxDown 版本的引擎支持和来源可用性。桥接器不会把 ed2k 的 MD4 当成通用文件校验和发送。升级包保留已有配置，无需卸载应用。

## v0.1.0-6 迅雷资源列表协议兼容

`POST /drive/v1/resource/list` 接收迅雷客户端使用的 `{page_size, urls}` 请求，其中 `urls` 是空格分隔字符串；响应资源放在 `list.resources`，每项包含 URL 级节点和 `meta.url`。每个解析节点的文件大小为未知的 `0`，不伪造 BT 子文件元数据，也不创建下载任务。

协议形状依据[公开迅雷 HTTP 客户端](https://github.com/moonlightMing/nas-xunlei-helper/blob/main/utils/xunleiApi.ts)中 `parseResources` 的请求和响应类型；该桥只提供 URL 级占位资源。BT 磁力仍需要迅雷服务端解析真实种子元数据；安装后请用实际下载流程验证。

## v0.1.0-5 迅雷资源预解析请求兼容

对 JSON 请求体中的嵌套 URL 做递归识别，并在无 URL 时提供脱敏字段形状。

## v0.1.0-4 迅雷资源预解析路由（初版响应格式）

初次添加 `POST /drive/v1/resource/list`。此版请求/响应形状与迅雷客户端实际契约不一致，已由 v0.1.0-6 更正为 `urls` 空格分隔字符串和 `list.resources`。

v0.1.0-6 的协议依据与能力边界见上文。

## v0.1.0-3 安装包权限兼容调整

构建时仅在暂存目录把公开目录设置为 `0755`、普通文件设置为 `0644`、生命周期脚本设置为 `0755`。旧包保留了构建账户的目录 `0700`、普通文件 `0600` 权限；如果系统在调整属主前用应用账户读取文件或执行升级脚本，就可能无法访问。新验证会拒绝这类包内权限。运行时的管理令牌和私有配置仍使用 `0600`，不会打入安装包。

v0.1.0-6 保留此前的 PanAuth 修复和安装包权限调整，应用标识不变，可覆盖升级旧版；现有配置无需重新填写。未签名包是否需要额外确认取决于 fnOS 版本和所用安装入口。

## v0.1.0-2 修复

修复 DB Online 报错「获取迅雷 PanAuth 失败：迅雷首页中的 PanAuth 格式无效」。旧版首页直接返回随机字符串，当前版本返回与迅雷首页格式一致的签名 JWT，并在兼容 API 接收该 JWT。

已安装 v0.1.0-1 的用户请覆盖升级并重启桥接应用，再重新点击 DB Online 迅雷设置里的「测试连接」。无需卸载或清空配置：原来的 FluxDown 地址、token、保存目录、管理令牌和 `apiToken` 都会保留；旧的直接 API 密钥调用方式仍兼容。首页不再直接暴露持久化的 `apiToken`。

## 当前边界

此桥接器只把 URL/磁力下载请求转成 FluxDown 创建任务，不会调用迅雷云服务。目标目录采用单一配置的 FluxDown 保存目录；多层迅雷目录树和云盘取回并不映射为 FluxDown 功能。当前 FluxDown REST 任务 DTO 不提供实时速度，因此迅雷兼容列表中的下载速度可能为 0；进度由已下载字节数和总字节数计算为整数百分比。

已完成本地模拟上游的接口测试及解包启动验证。v0.1.0-7 尚未在不同 DB Online 安装环境中验证；请求与响应结构依据公开迅雷客户端的 `parseResources`，但本桥只返回 URL 级节点，不生成真实 BT 子文件元数据。没有安装应用、修改 DB Online 设置或创建真实 FluxDown 下载。

迅雷资源列表协议形状参考[公开迅雷 HTTP 客户端](https://github.com/moonlightMing/nas-xunlei-helper/blob/main/utils/xunleiApi.ts)；其余兼容行为以本项目实现和测试为准。
