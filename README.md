# Rootless 容器卷权限迁移页（FastAPI + PAX 身份换算 + 启动目录操作演练）

把旧 rootless 宿主机上由 **GNU tar 打出的 PAX 格式 `tar.gz`** 与**两端的
`uid_map` / `gid_map`** 上传到本页面，服务按「旧机外层编号 → 容器内身份 →
新机外层编号」换算归档中普通文件/目录的数字属主、属组，以及 PAX 扩展头
`SCHILY.acl.access` / `SCHILY.acl.default`（访问 ACL 与默认 POSIX ACL）里的
数字用户和组；权限位、内容与其余 PAX 元数据原样保留。转换全程流式分块，
大文件内存有界；整包转换并回读校验通过后才原子替换「最新包」，映射失败会
整体拒绝并指出路径与编号，历史包始终可取。

把 rootless 卷里的子目录挂给应用之前，还可以在同一页面的**启动目录操作
演练**区预演容器启动时的「进入 / 新建目录」序列：选一个历史转换包与包内
挂载根，逐步填入相对路径和该步的非 root 容器 UID、主 GID、附加 GID；编号
按包的目标映射（`new_uid_map` / `new_gid_map`）对齐到新机外层后，用数字
POSIX ACL 与权限位逐级检查搜索权和建目录权；新建目录按 Linux 默认 ACL 与
setgid 规则推导权限与属组并供后续步骤使用；失败指出第一个受阻路径与原因，
后续步骤从已建成的目录状态继续；每次演练重新流式读取包内目录元数据，以包
的原始目录状态为起点。

## 需求对照

| 需求 | 实现 |
| --- | --- |
| FastAPI 迁移页 | `app/main.py` + 单文件中文页面 `app/web/index.html`（原生 JS，无外部依赖） |
| 上传旧机 GNU tar 的 PAX tar.gz + 两端 uid_map/gid_map | `POST /api/jobs`，5 个 multipart 文件字段；地图按 `/proc/<pid>/uid_map` 三列格式解析，支持多区间与 `#` 注释 |
| 归档只含普通文件和目录 | 转换时逐成员校验类型；符号链接/硬链接/设备/FIFO/稀疏文件等返回 `unsupported_member` 并给出路径 |
| 按容器内身份换算数字属主/属组 | `app/maps.py` 两跳桥接：旧 map 反查外层→容器内，新 map 正查容器内→新机外层；同时重写 PAX `uid`/`gid` 覆盖关键字 |
| 换算 PAX 访问/默认 ACL 的数字用户组 | `app/acl.py` 解析 GNU tar 实际产出的换行分隔 ACE（兼容逗号、短标签、命名条目），user ACE 走 uid 链、group ACE 走 gid 链 |
| 保留权限与文件内容 | 仅改身份字段与 ACL 数字；mode/mtime/路径/链接等保留；载荷按 `TarInfo.size` 精确分块复制，测试用 SHA-256 比对 |
| 大文件内存有界 | `gzip` + `tarfile` `r|`/`w|` 流式，1 MiB 复制块；300 MiB 实测峰值 RSS ≈ 30 MiB |
| 整包转好才替换下载文件 | 先写 `jobs/<id>/result.tar.gz.tmp`，转换 + 回读校验成功后 `os.replace` 到 `packages/<id>.tar.gz`，再以同目录硬链接暂存 + `os.replace` 原子换 `packages/latest.tar.gz` |
| 无法映射时指出路径和编号 | `UnmappedIdentity` 结构化错误：`path / field / ace / identity / map / stage`，任务状态 `failed`，页面红框逐条展示 |
| 上份包照常可取 | 每个成功任务的 `<job_id>.tar.gz` 永久保留；失败不触碰 `packages/`；`/download/latest` 与 `/download/jobs/<id>` 均可下载 |
| Docker Compose 启动 | `Dockerfile`（python:3.11-slim，非 root 用户，健康检查）+ `docker-compose.yml`（命名卷 `migrate-data`，默认 `127.0.0.1:8080:8000`） |
| 网页可试转样例并下载 | `POST /api/samples?kind=success|reject` 服务端生成与 GNU tar PAX/ACL 同形的样例（含异偏移地图、ACL、长路径、2 MiB 文件）和一个必失败的拒绝样例 |
| 交付前核对、成功/拒绝试跑、说明与未完成项 | 见下文「测试与实测结果」「未完成项」 |

## 启动目录操作演练需求对照（新增）

| 需求 | 实现 |
| --- | --- |
| 选历史里的转换包和包内挂载根 | 页面演练区列出 `/api/packages` 历史包；`GET /api/packages/{job_id}/dirs` 流式列出包内目录（mode/属主/setgid/ACL 标记）供选择挂载根 |
| 依次填入进入或新建的相对路径 | 演练步骤表逐行填写：`op=enter|mkdir` + 相对挂载根的路径；服务端校验相对路径（拒绝绝对路径、`..` 逃逸、超深/超长） |
| 每步的非 root 容器 UID、主 GID、附加 GID | 每步独立身份：`uid`（强制 ≥1，非 root）、`gid`、`supplementary_gids` 数组 |
| 按包的目标映射对齐编号 | 步骤里的容器内编号经该包 `new_uid_map`/`new_gid_map`（取自包元数据 `maps`，缺失时回退任务留档地图文件）换算到新机外层再检查；无法映射时该步失败并指出编号与地图 |
| 数字 POSIX ACL + 权限位逐级检查 | `app/rehearse.py` 实现 Linux `posix_acl_permission()` 语义：属主 → 命名用户（受 mask 限制）→ 属组/命名组（任一匹配条目放行）→ 其他人；进入逐级查 `x`，新建在父目录查 `wx` |
| 新建时填 mode 和 umask，按默认 ACL 与 setgid 规则推导 | 父目录有默认 ACL：继承为访问+默认 ACL，权限位 = 请求 mode 与默认 ACL 条目交集（umask 不生效）；否则 `mode & ~umask`；父目录 setgid：属组继承父目录且新目录同样置 setgid，否则取进程主 gid |
| 失败指出第一个受阻路径和原因，后续步骤从已建成状态继续 | 每步记录逐级判定表；整体结果给 `first_failure`（步骤号、路径、所需权限、判定来源、实有权限、目录属主/ACL）；失败不回滚，后续步骤继续使用已建目录 |
| 流式读取归档元数据，重跑从原始状态开始 | `load_archive_index()` 以 `r|gz` 顺序流式扫包，只留目录/文件元数据（4 万成员 ≈2.5 s）；每次演练请求重新读包，不缓存、不残留上次新建的目录 |
| 能看出继承权限影响下一步的样例 | `POST /api/samples?kind=rehearse` 生成演练样例包（setgid + 默认 ACL 的 `data/shared`），`GET /api/rehearsals/sample-plan` 给出 8 步配套步骤：第 4 步靠第 3 步继承的命名用户 ACL 才能继续建目录，第 6 步被继承的命名组 `r-x` 挡住 |

## 映射语义（重要）

地图文件使用标准格式，每行一个连续区间：

```text
<容器内起始编号> <宿主机外层起始编号> <长度>
0 100000 65536
```

表示容器内 `[0, 65536)` 与宿主机外层 `[100000, 165536)` 一一对应；多行表示
多个区间（如 `0 1000 1` + `1 100000 65535`，模拟宿主普通用户占 1 号、子 uid
段从 100000 开始）。

**默认模式 `id_space=old_outer`** 假设归档里的数字编号是旧机宿主机外层 ID
（即在旧机宿主侧对 rootless 卷 `_data` 目录执行 GNU tar 的常见迁移方式）：

```text
归档 ID(旧外层) --旧 map 反查--> 容器内身份 --新 map 正查--> 新机外层 ID
```

输出包携带的是**新机外层 ID**，在新宿主机上把包还原进新 rootless 卷目录后，
新容器的 uid_map/gid_map 会把它们呈现为原来的容器内身份。样例地图两端偏移
不同（uid 旧 `1000/100000` → 新 `2000/200000`，gid 旧 `1000/100000` → 新
`3000/300000`），可证明换算经过容器内 pivot 而不是简单加固定差值。

如果归档是**在旧容器 / 其 user namespace 内**打包的（编号本身已是容器内
ID），上传表单里把「归档内数字编号所在空间」切到 `inner`：此时只用新机 map
把容器内编号映射到新机外层，旧 map 仍需上传、解析并存档但不参与换算。
API 对应表单字段 `id_space=inner`，CLI 对应 `--id-space inner`。

> 工具只换算**数字**身份；ACL 中的符号用户名/组名（如 `user:alice:r--`）与
> `uname/gname` 原样保留，因为输入中没有两端名称数据库，且需求只要求数字
> 换算。建议还原时使用 `tar --numeric-owner --acls`。

## 目录结构

```text
/workspace
├── app/
│   ├── main.py          # FastAPI 路由：页面、上传/样例任务、状态、下载、目录演练
│   ├── config.py        # 数据目录等配置（MIGRATE_DATA_DIR）
│   ├── maps.py          # uid/gid_map 解析、区间校验、两跳桥接、Bridge 策略
│   ├── acl.py           # PAX SCHILY.acl.access/default 数字 ID 重写
│   ├── converter.py     # 流式 tar.gz(PAX) 转换引擎 + 输出回读校验
│   ├── rehearse.py      # 启动目录操作演练：目录索引流式扫描、POSIX ACL 判定、mkdir 继承规则
│   ├── jobs.py          # 后台线程任务、JSON 快照、原子发布、包历史
│   ├── samples.py       # 成功/拒绝/演练样例包、配套地图与演练步骤计划
│   ├── cli.py           # `python -m app.cli convert` 命令行
│   └── web/index.html   # 中文迁移页面（单文件、零外部依赖）
├── tests/               # pytest：地图/ACL/引擎/API/CLI/目录演练，共 75 个用例
├── scripts/
│   ├── smoke_e2e.py             # 对运行中的服务做 25 项 HTTP 端到端检查（纯标准库）
│   ├── gnu_tar_crosscheck.sh    # 用真实 GNU tar + setfacl 做交叉验证
│   └── measure_rss.py          # 大文件转换峰值 RSS/吞吐测量
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── requirements-dev.txt
└── .dockerignore / .gitignore
```

运行期数据（容器内为命名卷 `/data`）：

```text
$MIGRATE_DATA_DIR/
├── jobs/<job_id>/input.tar.gz          # 上传/生成的归档
├── jobs/<job_id>/maps/<label>.map      # 四份地图留档
├── jobs/<job_id>/result.tar.gz.tmp     # 进行中的输出（从不提供下载）
├── jobs/<job_id>/job.json              # 任务快照（重启后可恢复终态列表）
└── packages/
    ├── <job_id>.tar.gz                # 每个成功任务的不可变整包
    ├── <job_id>.json                  # 元数据（统计、地图、下载文件名）
    ├── latest.tar.gz                  # 当前最新包（原子替换，硬链接发布）
    └── latest.json                    # latest 指针
```

## 快速开始

### 方式一：Docker Compose（推荐，交付目标方式）

```bash
cd /workspace
docker compose up --build -d
# 浏览器打开 http://127.0.0.1:8080
# 停止：docker compose down        （加 -v 会删除数据卷与已发布包）
```

- 端口默认只绑定本机回环 `127.0.0.1:8080`；可用 `MIGRATION_PORT=9090 docker compose up -d`
  改宿主端口。
- 数据保存在命名卷 `rootless-volume-migration-data`（容器内 `/data`），容器以
  非 root 用户 `app(uid 10001)` 运行，镜像内置 `/api/health` 健康检查。
- 页面上点「生成成功样例并试转」即可看到进度、结果与下载；点「生成拒绝样例」
  可看到 `data/acl-bad.conf` 中编号 `999999` 无法映射的结构化报错。
- 页面下方「启动目录操作演练」区点「生成演练样例包并填入样例步骤」，再点
  「开始演练」，可看到 8 步逐级判定：第 3 步新建的 `data/shared/team` 继承
  默认 ACL 与 setgid 属组（权限 `2770`），第 4 步正是靠继承来的命名用户
  `user:200001:rwx` 才能继续往下建，第 6 步被继承来的命名组
  `group:300005:r-x`（无写权限）挡住，成为第一个受阻点。

### 方式二：本地 Python 运行

```bash
python3 -m pip install -r requirements.txt
PYTHONPATH=. python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
# 打开 http://127.0.0.1:8000
```

### 命令行（不经过网页）

```bash
python3 -m app.cli convert \
  --archive old-volume.tar.gz \
  --old-uid-map old_uid.map --old-gid-map old_gid.map \
  --new-uid-map new_uid.map --new-gid-map new_gid.map \
  --output new-volume.tar.gz --json
# 成功 exit 0；存在无法映射身份时 exit 2，stderr 输出结构化错误，半成品输出自动删除
# 归档本身已是容器内编号时加 --id-space inner
```

### 下载后还原到新宿主机卷

```bash
VOL_DIR="$HOME/.local/share/containers/storage/volumes/myapp-data/_data"
sudo tar --numeric-owner --acls --xattrs -xzf rootless-volume-migrated.tar.gz -C "$VOL_DIR"
# 或在 rootless 运行时的 user namespace 内：
# podman unshare tar --numeric-owner --acls -xzf rootless-volume-migrated.tar.gz -C "$VOL_DIR"
```

## HTTP API 摘要

| 方法与路径 | 说明 |
| --- | --- |
| `GET /` | 迁移页面 |
| `GET /api/health` | 健康检查与数据目录 |
| `GET /api/map-format` | 地图格式说明与内置样例地图 |
| `POST /api/jobs` | multipart 上传：`archive` + `old_uid_map/old_gid_map/new_uid_map/new_gid_map`（文件）+ 可选表单字段 `id_space=old_outer|inner`；返回 `job_id` |
| `POST /api/samples?kind=success\|reject\|rehearse` | 服务端生成样例并建任务（`rehearse` 为演练样例包） |
| `GET /api/jobs` / `GET /api/jobs/{id}` | 任务列表 / 状态与结构化错误 |
| `GET /api/packages` | 已发布包历史与 `latest_job_id` |
| `GET /api/packages/{id}/dirs` | 流式列出包内目录（路径、属主、权限位、setgid、是否带访问/默认 ACL），供选择挂载根；超过 5000 条截断并标记 |
| `POST /api/rehearsals` | 启动目录操作演练。JSON：`{job_id, mount_root, steps:[{op, path, uid, gid, supplementary_gids, mode, umask}]}`；返回逐级判定表、新建目录推导结果与 `first_failure` |
| `GET /api/rehearsals/sample-plan` | 与 `rehearse` 样例包配套的 8 步演练步骤计划 |
| `GET /download/latest` | 下载当前最新整包（固定下载名 `rootless-volume-migrated.tar.gz`） |
| `GET /download/jobs/{job_id}` | 下载指定历史任务包（下载名 `<来源名>.remapped.tar.gz`） |

任务状态：`queued → running → succeeded | failed`。失败响应/任务错误体：

```json
{
  "code": "unmapped_identity",
  "message": "身份编号 999999 无法通过 old_uid_map（旧机外层编号 -> 容器内身份）换算，归档路径: data/acl-bad.conf，位置: SCHILY.acl.access.user:999999:r--",
  "details": [{
    "path": "data/acl-bad.conf",
    "field": "SCHILY.acl.access",
    "ace": "user:999999:r--",
    "identity": 999999,
    "map": "old_uid_map",
    "stage": "旧机外层编号 -> 容器内身份"
  }]
}
```

## 实现要点

1. **流式 PAX 重写**：输入 `gzip.GzipFile` + `tarfile.open(mode="r|")`，输出
   `gzip.GzipFile(mtime=0)` + `tarfile.open(mode="w|", format=PAX_FORMAT,
   copybufsize=1MiB)`；普通文件用 `extractfile()` 句柄直接交给 `addfile()`，
   按 `TarInfo.size` 精确复制。只改写身份字段，PAX 中的 `path/mtime/atime/
   ctime/SCHILY.xattr.*` 等记录随 `pax_headers` 原样保留。
2. **PAX uid/gid 一致性**：PAX 扩展头里的 `uid/gid` 关键字在解包时优先于
   ustar 头，因此除了改 `TarInfo.uid/gid`，还同步重写 `pax_headers["uid"]/
   ["gid"]`；超大编号（超出 ustar 8 位八进制）仍由 PAX 承载，测试覆盖
   300 万/400 万级 ID。
3. **ACL 文法**：以真实 GNU tar 1.34 产物为基准（ACE 以 `\n` 分隔且带尾换行，
   形如 `user:100001:r--`），同时兼容逗号分隔、`u/g` 短标签与无 ID 基条
   目；分隔符风格与尾分隔保持不变。
4. **原子发布**：转换在临时文件完成后，先整包回读（`verify_archive` 遍历全部
   成员并流式读完载荷），再 `os.replace` 发布任务包、写元数据、硬链接暂存后
   `os.replace` 切换 `latest.tar.gz`；失败只删 tmp，不动 `packages/`。
5. **任务与持久化**：`ThreadPoolExecutor(max_workers=2)` 后台执行，进度按压缩
   字节与分块回调更新；任务快照落 `jobs/<id>/job.json`，重启后终态任务与包
   历史仍可查询（中断的运行中任务标记为 `interrupted`）。
6. **安全与边界**：下载的 `job_id` 严格匹配 32 位十六进制并校验解析路径在
   `packages/` 内；上传先做 gzip 魔数与地图格式校验（400）；页面无任何外部
   脚本/CDN 引用。
7. **目录演练引擎**（`app/rehearse.py`）：纯 Python 无外部依赖。ACL 判定复刻
   Linux `posix_acl_permission()` 顺序；mkdir 推导复刻内核规则（默认 ACL
   继承时 umask 不生效、权限位取请求 mode 与默认 ACL 条目交集；setgid 父目录
   的属组继承与 setgid 传播；`mkdir(2)` 只保留 `0777` 位）。演练在请求线程
   内同步完成，状态只存在于内存中的索引副本上，转换包与 `packages/` 不会被
   修改。

## 测试与实测结果（本环境 2026-12-08，目录演练功能复测）

测试环境：Linux 7.0（容器内）、Python 3.11.2、GNU tar 1.34（带 libacl）、
8 CPU / 16 GiB；FastAPI 0.165.2、Starlette 1.10、pytest 9.2、httpx 0.29。

- **单元/集成测试**：`PYTHONPATH=/tmp/pylibs:/workspace python3 -m pytest tests -q`
  → **75 passed**（基线 47 + 演练新增 28）。新增覆盖：GNU 形态 ACL 解析与
  回写、命名用户/命名组/mask/其他人判定、组类「任一条目放行」语义、默认 ACL
  继承与请求 mode 交集、setgid 属组继承、umask 路径、步骤参数校验（root uid、
  `..`、绝对路径、坏八进制）、挂载根搜索检查、进入缺失目录/普通文件、无法
  对齐的容器编号（步级失败而非 400）、流式目录索引、演练样例 8 步全链路
  （继承链 `[✓✓✓✓✓✗✗✓]`、首个受阻点 `data/shared/team/docs/deep` 需 `wx`）、
  **重跑从包原始状态开始**（同一请求两次结果一致且目录被重新创建）、成功样例
  包上的演练、multipart 上传包上的演练、各类 400/404。
- **HTTP 端到端冒烟**：用 `uvicorn app.main:app`（与 Docker CMD 同一入口）
  起服务后运行 `python3 scripts/smoke_e2e.py --base http://127.0.0.1:18081`
  → **27/27 checks passed**（页面/健康、成功样例全编号断言、拒绝样例、
  原子替换、历史指针等基线 20 项 + 演练 7 项：演练样例包转换、目录列表
  setgid/默认 ACL 元数据、样例步骤计划、8 步继承链结果、新建目录
  `2770/300004` 断言、首个受阻点步骤 6、重跑回到原始状态）。冒烟脚本另有
  5 项 `--real-archive` 真实 GNU tar 夹具检查，依赖预设 fixture，本轮未复跑
  （转换代码路径未改动，上一轮实测见下）。
- **目录索引流式扫描**：4 万成员（2 万目录 + 2 万文件）的 tar.gz 构建目录
  索引耗时 **2.53 s**，峰值 RSS **58 MiB**（含解释器与依赖基线），只保留
  元数据、不读文件载荷；`/dirs` 接口超过 5000 条截断并标记。

以下为转换引擎在本环境（2026-12-07）的既有实测，本次改动未触碰转换路径，
复测结果不变：
- **真实 GNU tar 交叉验证**：`PATH` 中加入本地 `setfacl` 后执行
  `WORKDIR=/tmp/gnu-crosscheck-final bash scripts/gnu_tar_crosscheck.sh`
  → **GNU TAR CROSS-CHECK PASSED**。用 `setfacl` 造数字 ACL，`tar
  --format=pax --acls --numeric-owner` 打包，CLI 转换，再用 `tar --acls
  --numeric-owner` 解包、`getfacl -p` 核对，实际输出：
  `user:200001:r--`、`group:300002:r-x`、`default:user:200003:rwx`、
  `default:group:300004:r-x`，文件内容 `cmp` 一致。
- **大文件内存有界**：300 MiB 确定性载荷（GNU tar PAX gzip，压缩后约 1 MiB）
  经 `scripts/measure_rss.py`（1 MiB 块，交付代码复测）转换：耗时 **3.58 s**、
  吞吐 **83.8 MiB/s**、进程峰值 RSS **29.7 MiB**（含解释器基线）、304 次进度
  回调；输出成员 `uid=2000 gid=3000 mode=0o600 size=314572800`，输出载荷
  SHA-256 与原文件完全一致。
- **重启持久化**：在同一 `MIGRATE_DATA_DIR` 重启 uvicorn 后，`/api/jobs`
  恢复 3 个任务（2 成功 1 拒绝），`/api/packages` 列出 2 个包且
  `latest.json` 指针恢复，`/download/latest` 仍返回 200。
- **静态校验**：`docker-compose.yml` 经 YAML 解析通过；`python -m compileall
  app tests scripts` 通过；页面内联 JS 经 `node --check` 通过；页面无外部
  URL 引用；演练区 JS 用到的 36 个元素 id 与页面 HTML 逐一核对无缺失。

## 未完成项 / 限制（如实说明）

1. **本沙箱没有容器运行时**（无 `docker`/`podman`/`dockerd`，也无 sudo），
   因此**没有实际执行 `docker compose build/up`**；已做的替代验证是：compose
   YAML 解析、Dockerfile 指令与上下文路径核对，以及用 Dockerfile 中完全相同
   的 `uvicorn app.main:app --host 0.0.0.0 --port 8000` 命令在本机跑通全部
   HTTP 流程。目标宿主机上 `docker compose up --build` 应可直接构建（依赖均
   有 cp311 manylinux wheel，镜像内置 HEALTHCHECK），但镜像构建本身留待有
   Docker 的环境确认。
2. 页面未做浏览器截图/真实点击自动化；前端逻辑通过 `node --check` 与后端
   27 项 HTTP 冒烟（覆盖页面 HTML 与全部接口）间接验证。
3. 服务无登录鉴权与 TLS；compose 默认只绑定 `127.0.0.1`，如需跨机访问请放在
   反向代理/内网之后并自行加鉴权。
4. 按需求只支持普通文件与目录；特殊成员会被明确拒绝而非尝试转换。
5. 不换算 ACL/`uname` 中的符号名称（只处理数字身份）；不处理 xattr/SELinux
   上下文（PAX 中的 `SCHILY.xattr.*` 等记录原样透传）。
6. 任务在进程内线程执行：服务重启后，运行中任务不会续跑（会在列表中标记为
   `interrupted`），但已发布的包与元数据、历史下载不受影响。
7. 未对上传大小设硬上限（上传内容由 Starlette 临时文件/作业目录落盘，转换
   内存有界）；超大归档需要数据盘同时容纳输入与输出（输出为另一份 gzip，
   发布时同文件系统 `rename`，不额外占整包空间）。
8. 目录演练是**纯模拟**：不真正解包、不触碰宿主机文件系统；每次演练同步
   流式扫一遍包（大包需数秒），结果中的新建目录只存在于当次演练状态里，
   不落盘、不回写转换包。演练假定包内目录成员齐全（GNU tar 对目录树打包
   的常态）；若归档缺少中间目录成员，缺失层级会按「不存在」处理（enter
   失败 / mkdir 现场创建）。ACL 判定按 Linux 单机语义模拟，不覆盖
   NFS/overlayfs 等文件系统差异。
