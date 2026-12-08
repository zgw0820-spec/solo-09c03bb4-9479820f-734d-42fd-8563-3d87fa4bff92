"""Deterministic sample bundles for the web "try it" buttons.

The success sample is a small but realistic rootless volume tree whose
numeric ids deliberately cross two *different* mapping layouts
(old outer starts 1000/100000, new outer starts 2000/200000 for uid and
1000/100000 -> 3000/300000 for gid), so a correct conversion must pivot
through the container inner id rather than apply a constant delta.

The reject sample contains an identity outside every old-map extent, giving
the page a reproducible failure with path + number.
"""

from __future__ import annotations

import io
import tarfile
from dataclasses import dataclass
from pathlib import Path

from .maps import (
    NEW_GID,
    NEW_UID,
    OLD_GID,
    OLD_UID,
)

#: Fixed mtime so generated samples are reproducible.
MTIME = 1_700_000_000

OLD_UID_MAP = """\
# 旧宿主机 uid_map（/proc/<容器进程>/uid_map 格式）
# 列含义：容器内起始编号  旧宿主机外层起始编号  区间长度
# 宿主机普通用户 1000 -> 容器内 0；子 uid 段 100000 起共 65535 个
0 1000 1
1 100000 65535
"""

NEW_UID_MAP = """\
# 新宿主机 uid_map：子 uid 段从 200000 开始（与旧机不同）
0 2000 1
1 200000 65535
"""

OLD_GID_MAP = """\
# 旧宿主机 gid_map
0 1000 1
1 100000 65535
"""

NEW_GID_MAP = """\
# 新宿主机 gid_map：子 gid 段从 300000 开始
0 3000 1
1 300000 65535
"""

SAMPLE_MAPS: dict[str, str] = {
    OLD_UID: OLD_UID_MAP,
    OLD_GID: OLD_GID_MAP,
    NEW_UID: NEW_UID_MAP,
    NEW_GID: NEW_GID_MAP,
}

# Expected bridged ids (used by tests and the README walkthrough):
#   old outer 1000    -> inner 0     -> new uid 2000 / gid 3000
#   old outer 100000  -> inner 1     -> new uid 200000 / gid 300000
#   old outer 101000  -> inner 1001  -> new uid 201000
#   old outer 101001  -> inner 1002  -> new uid 201001
#   old ACL uid 100001-> inner 2     -> new uid 200001
#   old ACL gid 100002-> inner 3     -> new gid 300002
#   old default uid 100003 -> inner 4 -> new uid 200003
#   old default gid 100004 -> inner 5 -> new gid 300004


def _acl_access_app_conf() -> str:
    # Byte-shaped like GNU tar's SCHILY.acl.access (newline separated,
    # trailing newline).
    return (
        "user::rw-\n"
        "user:100001:r--\n"
        "group::r--\n"
        "group:100002:r-x\n"
        "mask::r-x\n"
        "other::---\n"
    )


def _acl_access_dir() -> str:
    return "user::rwx\ngroup::r-x\nother::---\n"


def _acl_default_run() -> str:
    return (
        "user::rwx\n"
        "user:100003:rwx\n"
        "group::r-x\n"
        "group:100004:r-x\n"
        "mask::rwx\n"
        "other::---\n"
    )


def _blob(seed: int, size: int) -> bytes:
    """Deterministic non-trivial payload (repeating patterned blocks)."""
    block = (
        f"rootless-volume-sample-block seed={seed} ".encode()
        + bytes(((i * 31 + seed) & 0xFF) for i in range(256))
        + b"\n"
    )
    repeats = size // len(block) + 1
    return (block * repeats)[:size]


@dataclass
class SampleBundle:
    kind: str
    archive_path: Path
    source_filename: str
    maps: dict[str, str]


def _add_dir(tf: tarfile.TarFile, name: str, uid: int, gid: int, mode: int,
             pax: dict[str, str] | None = None) -> None:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.DIRTYPE
    info.mode = mode & 0o7777
    info.uid = uid
    info.gid = gid
    info.mtime = MTIME
    if pax:
        info.pax_headers.update(pax)
    tf.addfile(info)


def _add_file(tf: tarfile.TarFile, name: str, uid: int, gid: int, mode: int,
              content: bytes, pax: dict[str, str] | None = None) -> None:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.REGTYPE
    info.mode = mode & 0o7777
    info.uid = uid
    info.gid = gid
    info.size = len(content)
    info.mtime = MTIME
    if pax:
        info.pax_headers.update(pax)
    tf.addfile(info, io.BytesIO(content))


def build_success_sample(bundle_dir: str | Path) -> SampleBundle:
    bundle_dir = Path(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    maps_dir = bundle_dir / "maps"
    maps_dir.mkdir(exist_ok=True)
    for label, text in SAMPLE_MAPS.items():
        (maps_dir / f"{label}.map").write_text(text, encoding="utf-8")

    archive_path = bundle_dir / "sample-success.tar.gz"
    with tarfile.open(archive_path, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "data", 100000, 100000, 0o755)
        _add_file(
            tf,
            "data/README.txt",
            1000,
            1000,
            0o644,
            "rootless 卷迁移样例\n"
            "此文件属主为旧机外层 uid/gid 1000（普通宿主用户区间）。\n"
            "转换后应为新机外层 uid 2000 / gid 3000。\n".encode(),
        )
        _add_file(
            tf,
            "data/app.conf",
            101000,
            100000,
            0o640,
            (
                "[app]\n"
                "bind=0.0.0.0:8080\n"
                "data_dir=/var/lib/app\n"
                "owner=container-user-1000\n"
            ).encode(),
            pax={"SCHILY.acl.access": _acl_access_app_conf()},
        )
        _add_dir(
            tf,
            "data/run",
            100000,
            100000,
            0o750,
            pax={
                "SCHILY.acl.access": _acl_access_dir(),
                "SCHILY.acl.default": _acl_default_run(),
            },
        )
        _add_file(
            tf,
            "data/run/service.log",
            101001,
            100000,
            0o644,
            (b"2026-12-07T00:00:00Z service started\n" * 200),
        )
        # A component name longer than the ustar 100-byte field forces a PAX
        # path record; the converter must preserve it.
        long_dir = "data/this-is-a-very-long-directory-component-" + "d" * 48
        _add_dir(tf, long_dir, 100000, 100000, 0o755)
        long_name = long_dir + "/another-very-long-filename-" + "f" * 40 + ".txt"
        _add_file(
            tf,
            long_name,
            101000,
            100000,
            0o644,
            b"long path / name preservation check\n",
        )
        # A ~2 MiB patterned blob keeps the sample meaningful for streaming
        # and content-hash verification.
        _add_file(
            tf,
            "data/blob.bin",
            101000,
            100000,
            0o600,
            _blob(seed=7, size=2_000_000),
        )

    return SampleBundle(
        kind="success",
        archive_path=archive_path,
        source_filename="sample-success.tar.gz",
        maps=dict(SAMPLE_MAPS),
    )


def build_reject_sample(bundle_dir: str | Path) -> SampleBundle:
    """Build a sample that fails mapping on an ACL numeric id."""
    bundle_dir = Path(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    maps_dir = bundle_dir / "maps"
    maps_dir.mkdir(exist_ok=True)
    for label, text in SAMPLE_MAPS.items():
        (maps_dir / f"{label}.map").write_text(text, encoding="utf-8")

    archive_path = bundle_dir / "sample-reject.tar.gz"
    bad_acl = (
        "user::rw-\n"
        "user:999999:r--\n"  # outside old uid_map extents -> unmappable
        "group::r--\n"
        "other::---\n"
    )
    with tarfile.open(archive_path, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "data", 100000, 100000, 0o755)
        _add_file(
            tf,
            "data/ok.txt",
            1000,
            1000,
            0o644,
            b"this member is mappable\n",
        )
        _add_file(
            tf,
            "data/acl-bad.conf",
            100000,
            100000,
            0o640,
            b"acl references uid 999999 which no map covers\n",
            pax={"SCHILY.acl.access": bad_acl},
        )
        _add_file(
            tf,
            "data/owner-bad.txt",
            888888,  # also unmappable, but the ACL member is encountered first
            100000,
            0o600,
            b"owner 888888 is also unmappable\n",
        )

    return SampleBundle(
        kind="reject",
        archive_path=archive_path,
        source_filename="sample-reject.tar.gz",
        maps=dict(SAMPLE_MAPS),
    )


def build_sample(bundle_dir: str | Path, kind: str) -> SampleBundle:
    if kind == "success":
        return build_success_sample(bundle_dir)
    if kind == "reject":
        return build_reject_sample(bundle_dir)
    if kind == "rehearse":
        return build_rehearsal_sample(bundle_dir)
    raise ValueError(f"unknown sample kind: {kind!r}")


# ---------------------------------------------------------------------------
# Rehearsal sample: a package shaped for the startup-directory dry run
# ---------------------------------------------------------------------------
#
# Converted with the same SAMPLE_MAPS, so in the published package (new-host
# outer space) the interesting identities are:
#   owner uid 200000 / gid 300000            (container inner 1 / 1)
#   named user 200001 in ACLs                (container inner 2)
#   owning gid of data/shared 300004         (container inner 5)
#   named group 300005 in ACLs               (container inner 6)
#   data/locked owner 200001:200001          (container inner 2)
#
# The tree is built so that permissions *inherited* by a directory created in
# one step decide the outcome of the next step:
#   data/shared  setgid + default ACL (named user 200001:rwx, named group
#                300005:r-x) -> a mkdir below it inherits the ACL and the
#                group, which then lets uid 2 create one level deeper and
#                lets a process with supplementary gid 6 search but not write.


def _acl_access_shared() -> str:
    return (
        "user::rwx\n"
        "user:100001:r-x\n"   # inner 2 -> new uid 200001: may search, not write
        "group::r-x\n"
        "group:100005:r-x\n"  # inner 6 -> new gid 300005: search only
        "mask::rwx\n"
        "other::---\n"
    )


def _acl_default_shared() -> str:
    return (
        "user::rwx\n"
        "user:100001:rwx\n"   # inner 2 -> new uid 200001: full access one level down
        "group::r-x\n"
        "group:100005:r-x\n"  # inner 6 -> new gid 300005: search only
        "mask::rwx\n"
        "other::---\n"
    )


def build_rehearsal_sample(bundle_dir: str | Path) -> SampleBundle:
    """Build a package tailored for the startup-directory rehearsal demo."""
    bundle_dir = Path(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    maps_dir = bundle_dir / "maps"
    maps_dir.mkdir(exist_ok=True)
    for label, text in SAMPLE_MAPS.items():
        (maps_dir / f"{label}.map").write_text(text, encoding="utf-8")

    archive_path = bundle_dir / "sample-rehearse.tar.gz"
    with tarfile.open(archive_path, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "data", 100000, 100000, 0o755)
        _add_dir(
            tf,
            "data/app",
            100000,
            100000,
            0o750,
            pax={"SCHILY.acl.access": _acl_access_dir()},
        )
        _add_file(
            tf,
            "data/app/seed.txt",
            100000,
            100000,
            0o640,
            b"seed config for the rehearsal sample\n",
        )
        _add_dir(
            tf,
            "data/shared",
            100000,
            100004,  # owning group inner 5 -> new gid 300004
            0o2750,  # setgid: children inherit the group and the bit
            pax={
                "SCHILY.acl.access": _acl_access_shared(),
                "SCHILY.acl.default": _acl_default_shared(),
            },
        )
        _add_dir(tf, "data/locked", 100001, 100001, 0o700)

    return SampleBundle(
        kind="rehearse",
        archive_path=archive_path,
        source_filename="sample-rehearse.tar.gz",
        maps=dict(SAMPLE_MAPS),
    )


#: Step plan matching the rehearsal sample package (container-inner ids).
#: Steps 4-6 only behave as intended because of what steps 3-4 inherited.
REHEARSAL_SAMPLE_PLAN: dict = {
    "mount_root": "data",
    "summary": (
        "演练样例包（sample-rehearse）：data/shared 带 setgid 与默认 ACL"
        "（命名用户 容器内2:rwx、命名组 容器内6:r-x）。第 3 步新建的目录会"
        "继承这套 ACL 与属组，第 4 步正是靠继承来的命名用户条目才能继续"
        "往下建；第 5/6 步展示附加 gid 命中命名组只能搜索、不能新建。"
    ),
    "steps": [
        {"op": "enter", "path": "app", "uid": 1, "gid": 1,
         "supplementary_gids": []},
        {"op": "mkdir", "path": "app/logs", "uid": 1, "gid": 1,
         "supplementary_gids": [], "mode": "0755", "umask": "022"},
        {"op": "mkdir", "path": "shared/team", "uid": 1, "gid": 1,
         "supplementary_gids": [], "mode": "0770", "umask": "027"},
        {"op": "mkdir", "path": "shared/team/docs", "uid": 2, "gid": 2,
         "supplementary_gids": [], "mode": "0755", "umask": "022"},
        {"op": "enter", "path": "shared/team/docs", "uid": 9, "gid": 9,
         "supplementary_gids": [6]},
        {"op": "mkdir", "path": "shared/team/docs/deep", "uid": 9, "gid": 9,
         "supplementary_gids": [6], "mode": "0755", "umask": "022"},
        {"op": "enter", "path": "locked", "uid": 1, "gid": 1,
         "supplementary_gids": []},
        {"op": "mkdir", "path": "app/logs/2026", "uid": 1, "gid": 1,
         "supplementary_gids": [], "mode": "0700", "umask": "077"},
    ],
    "notes": [
        "第 3 步：父目录 data/shared 有默认 ACL，umask 027 不生效；新目录继承默认 ACL，属组随 setgid 变为容器内 5。",
        "第 4 步：容器内 uid 2 之所以能在 shared/team 下继续建目录，靠的是第 3 步继承来的命名用户 ACL user:200001:rwx。",
        "第 5 步：附加 gid 6 命中继承来的命名组 group:300005:r-x，可以搜索进入。",
        "第 6 步：同一身份只有 r-x、没有 w，新建被拒绝 —— 这是本组步骤的第一个受阻点。",
        "第 7 步：data/locked 属主是容器内 uid 2、权限 0700，uid 1 作为其他人 --- 被拒。",
        "第 8 步：父目录无默认 ACL，mode 0700 & ~umask 077 = 0700，展示 umask 生效路径。",
    ],
}
