"""启动目录操作演练：在已发布的转换包上预演容器启动时的目录操作。

把 rootless 卷里的子目录挂给应用之前，先用历史转换包（编号已处于新机
外层空间）流式重建目录索引，再按用户给出的步骤序列逐步模拟容器启动时
的「进入 / 新建目录」操作：

* 进入（enter）：从包内挂载根出发，逐级检查搜索（x）权限；
* 新建（mkdir）：对缺失的每一级，先检查父目录的写+搜索（wx）权限，
  再按 Linux 规则推导新目录的属主、属组、权限位与 ACL，供后续步骤
  继续使用：
    - 属主 = 进程 uid；
    - 父目录带 setgid → 属组继承父目录属组，且新目录（目录）同样置
      setgid；否则属组 = 进程主 gid；
    - 父目录有默认 ACL → 新目录把默认 ACL 同时继承为访问 ACL 与默认
      ACL，权限位取「请求 mode」与默认 ACL 对应条目的交集，umask 不
      生效；
    - 父目录无默认 ACL → 权限位 = mode & ~umask，不生成 ACL。

权限判定使用数字 POSIX ACL（PAX ``SCHILY.acl.access``）与权限位，语义
同 Linux ``posix_acl_permission()``：属主 → 命名用户（受 mask 限制）→
属组/命名组（任一匹配条目放行即可，均受 mask 限制）→ 其他人。

步骤里的容器内编号（uid / 主 gid / 附加 gid）先按包的目标映射
（``new_uid_map`` / ``new_gid_map``）换算到新机外层编号再参与检查；
每一步可以使用不同的容器身份。某一步失败不会回滚已建成的目录：后续
步骤从已建成的目录状态继续，整体结果指出第一个受阻的路径与原因。
每次演练都重新流式读取归档元数据，即以包里的原始目录状态为起点。
"""

from __future__ import annotations

import re
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ArchiveFormatError, MigrationError, UnmappedIdentity
from .maps import NEW_GID, NEW_UID, IdMap

PERM_READ = 4
PERM_WRITE = 2
PERM_EXEC = 1

#: Request-shape guard rails for the rehearsal endpoint.
MAX_STEPS = 64
MAX_COMPONENTS = 64
MAX_PATH_LEN = 1024

_PERM_CHARS = ((PERM_READ, "r"), (PERM_WRITE, "w"), (PERM_EXEC, "x"))


def perm_str(perm: int) -> str:
    """Render 0..7 as the classic ``rwx`` triple (``-`` for missing bits)."""
    return "".join(ch if perm & bit else "-" for bit, ch in _PERM_CHARS)


def need_str(need: int) -> str:
    return perm_str(need).replace("-", "")


# ---------------------------------------------------------------------------
# POSIX ACL model (numeric entries only, GNU tar SCHILY.acl.* text shape)
# ---------------------------------------------------------------------------

_TAG_ALIASES = {
    "u": "user", "user": "user",
    "g": "group", "group": "group",
    "m": "mask", "mask": "mask",
    "o": "other", "other": "other",
}

_ACE_3 = re.compile(r"^([^:]+):([^:]*):([rwxX-]{1,3})$")
_ACE_2 = re.compile(r"^([^:]+):([rwxX-]{1,3})$")
_NUMERIC_ID = re.compile(r"^\d+$")


def _parse_perms(text: str) -> int | None:
    text = text.strip()
    if not 1 <= len(text) <= 3:
        return None
    perm = 0
    for ch in text:
        if ch == "-":
            continue
        if ch == "r":
            perm |= PERM_READ
        elif ch == "w":
            perm |= PERM_WRITE
        elif ch in ("x", "X"):
            perm |= PERM_EXEC
        else:
            return None
    return perm


@dataclass
class Acl:
    """A numeric POSIX ACL (access or default)."""

    user_obj: int = 0
    group_obj: int = 0
    other: int = 0
    mask: int | None = None
    named_users: dict[int, int] = field(default_factory=dict)
    named_groups: dict[int, int] = field(default_factory=dict)

    @property
    def has_named(self) -> bool:
        return bool(self.named_users or self.named_groups)

    def effective_mask(self) -> int:
        """Mask applied to named entries and the owning group."""
        return self.mask if self.mask is not None else self.group_obj

    def group_class_perm(self) -> int:
        """The group-class permission that surfaces in the file mode bits."""
        if self.has_named or self.mask is not None:
            return self.effective_mask()
        return self.group_obj

    def mode_bits(self) -> int:
        """Permission bits (0..0o777) equivalent to this ACL's base class."""
        return (self.user_obj << 6) | (self.group_class_perm() << 3) | self.other

    def allows(
        self,
        owner_uid: int,
        owner_gid: int,
        uid: int,
        gids: set[int],
        need: int,
    ) -> tuple[bool, str, int]:
        """Linux ``posix_acl_permission()`` evaluation order.

        Returns ``(allowed, via, granted)`` where ``via`` is a machine token
        (``owner`` / ``named_user:<id>`` / ``group:<labels>`` / ``other``)
        and ``granted`` the permission bits visible through that class.
        """
        if uid == owner_uid:
            return (self.user_obj & need) == need, "owner", self.user_obj
        if uid in self.named_users:
            granted = self.named_users[uid] & self.effective_mask()
            return (granted & need) == need, f"named_user:{uid}", granted
        matched: list[tuple[str, int]] = []
        mask = self.effective_mask()
        if owner_gid in gids:
            matched.append((f"group:{owner_gid}", self.group_obj & mask))
        for gid in sorted(gids):
            if gid in self.named_groups:
                matched.append((f"named_group:{gid}", self.named_groups[gid] & mask))
        if matched:
            allowed = any((perm & need) == need for _label, perm in matched)
            granted = 0
            for _label, perm in matched:
                granted |= perm
            return allowed, "+".join(label for label, _ in matched), granted
        return (self.other & need) == need, "other", self.other

    def to_text(self) -> str:
        """Serialize in GNU tar's SCHILY.acl.* shape (newline + trailing)."""
        lines = [f"user::{perm_str(self.user_obj)}"]
        for uid in sorted(self.named_users):
            lines.append(f"user:{uid}:{perm_str(self.named_users[uid])}")
        lines.append(f"group::{perm_str(self.group_obj)}")
        for gid in sorted(self.named_groups):
            lines.append(f"group:{gid}:{perm_str(self.named_groups[gid])}")
        if self.has_named or self.mask is not None:
            lines.append(f"mask::{perm_str(self.effective_mask())}")
        lines.append(f"other::{perm_str(self.other)}")
        return "\n".join(lines) + "\n"

    def inherit_for_mkdir(self, requested_mode: int) -> "Acl":
        """Access ACL of a new directory created under a default-ACL parent.

        The parent's default ACL is copied, then the three base entries are
        intersected with the requested mkdir mode (the umask is *not*
        applied in this case, per Linux).
        """
        inherited = Acl(
            user_obj=self.user_obj & ((requested_mode >> 6) & 7),
            group_obj=self.group_obj,
            other=self.other & (requested_mode & 7),
            mask=None,
            named_users=dict(self.named_users),
            named_groups=dict(self.named_groups),
        )
        if self.has_named or self.mask is not None:
            inherited.mask = self.effective_mask() & ((requested_mode >> 3) & 7)
        else:
            inherited.group_obj &= (requested_mode >> 3) & 7
        return inherited


def parse_acl_text(raw: str | None) -> Acl | None:
    """Parse GNU tar SCHILY.acl.* text into an :class:`Acl` (numeric ids).

    Accepts newline or comma separators and tolerates a ``default:`` prefix
    on entries.  Returns ``None`` when the input is empty or carries no
    recognizable ACE.  Unknown tags are skipped (GNU tar only emits the
    four base tags plus named user/group entries).
    """
    if not raw:
        return None
    acl = Acl()
    seen = False
    for piece in re.split(r"[\n,]", raw):
        ace = piece.strip()
        if not ace:
            continue
        if ace.startswith("default:"):
            ace = ace[len("default:"):]
        match = _ACE_3.match(ace)
        if match:
            tag, id_field, perms_text = match.groups()
        else:
            match2 = _ACE_2.match(ace)
            if not match2:
                continue
            tag, perms_text = match2.groups()
            id_field = ""
        tag = _TAG_ALIASES.get(tag.strip().lower())
        perm = _parse_perms(perms_text)
        if tag is None or perm is None:
            continue
        seen = True
        id_field = id_field.strip()
        if tag == "mask":
            acl.mask = perm
        elif tag == "other":
            acl.other = perm
        elif tag == "user":
            if id_field and _NUMERIC_ID.match(id_field):
                acl.named_users[int(id_field)] = perm
            elif not id_field:
                acl.user_obj = perm
        elif tag == "group":
            if id_field and _NUMERIC_ID.match(id_field):
                acl.named_groups[int(id_field)] = perm
            elif not id_field:
                acl.group_obj = perm
    return acl if seen else None


def mode_allows(
    mode: int,
    owner_uid: int,
    owner_gid: int,
    uid: int,
    gids: set[int],
    need: int,
) -> tuple[bool, str, int]:
    """Plain permission-bit check (no ACL): owner / group / other."""
    if uid == owner_uid:
        granted = (mode >> 6) & 7
        via = "owner"
    elif owner_gid in gids:
        granted = (mode >> 3) & 7
        via = "group"
    else:
        granted = mode & 7
        via = "other"
    return (granted & need) == need, via, granted


# ---------------------------------------------------------------------------
# Directory index streamed from a published package
# ---------------------------------------------------------------------------


@dataclass
class DirNode:
    """One directory in the rehearsal state (archive member or created)."""

    path: str
    uid: int  # new-host outer id (package space)
    gid: int  # new-host outer id (package space)
    mode: int  # permission bits including setgid/sticky (0..0o7777)
    acl_access: Acl | None = None
    acl_default: Acl | None = None
    origin: str = "archive"  # archive | created

    @property
    def setgid(self) -> bool:
        return bool(self.mode & 0o2000)

    def check(self, uid: int, gids: set[int], need: int) -> tuple[bool, str, int]:
        if self.acl_access is not None:
            return self.acl_access.allows(self.uid, self.gid, uid, gids, need)
        return mode_allows(self.mode, self.uid, self.gid, uid, gids, need)


@dataclass
class ArchiveIndex:
    dirs: dict[str, DirNode]
    files: set[str]
    members: int = 0


def normalize_member_name(name: str) -> str:
    """Normalize a tar member name to a clean relative path ("" if none)."""
    parts: list[str] = []
    for piece in name.replace("\\", "/").split("/"):
        if piece in ("", "."):
            continue
        parts.append(piece)
    return "/".join(parts)


def load_archive_index(package_path: str | Path) -> ArchiveIndex:
    """Stream a converted package and index only directory/file metadata.

    The gzip stream is read sequentially (``r|gz``); member payloads are
    never touched, so memory stays bounded to the directory metadata.
    """
    package_path = Path(package_path)
    dirs: dict[str, DirNode] = {}
    files: set[str] = set()
    members = 0
    try:
        with tarfile.open(package_path, mode="r|gz") as tf:
            for member in tf:
                members += 1
                name = normalize_member_name(member.name)
                if not name:
                    continue
                if member.isdir():
                    pax = member.pax_headers
                    dirs[name] = DirNode(
                        path=name,
                        uid=int(member.uid),
                        gid=int(member.gid),
                        mode=int(member.mode) & 0o7777,
                        acl_access=parse_acl_text(pax.get("SCHILY.acl.access")),
                        acl_default=parse_acl_text(pax.get("SCHILY.acl.default")),
                    )
                elif member.isreg():
                    files.add(name)
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        raise ArchiveFormatError(
            f"读取转换包目录元数据失败: {type(exc).__name__}: {exc}"
        ) from exc
    return ArchiveIndex(dirs=dirs, files=files, members=members)


# ---------------------------------------------------------------------------
# Step specs and credential alignment
# ---------------------------------------------------------------------------


@dataclass
class StepSpec:
    op: str  # "enter" | "mkdir"
    path: str
    uid: int  # container-inner, non-root
    gid: int  # container-inner primary gid
    supplementary_gids: tuple[int, ...] = ()
    mode: int = 0o777  # requested mkdir mode (kernel masks to 0o777)
    umask: int = 0o022


def _parse_octal(value: Any, label: str, step_no: int) -> int:
    """Accept an octal string ("0755") or an int already holding the bits."""
    if isinstance(value, bool):
        raise MigrationError(
            f"第 {step_no} 步的 {label} 不是有效的八进制权限值。",
            details=[{"step": step_no, "field": label, "reason": "bool_not_allowed"}],
        )
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            result = int(text, 8)
        except ValueError:
            raise MigrationError(
                f"第 {step_no} 步的 {label} 应为八进制字符串（如 \"0755\"），收到 {value!r}。",
                details=[{"step": step_no, "field": label, "reason": "bad_octal"}],
            ) from None
    else:
        raise MigrationError(
            f"第 {step_no} 步的 {label} 类型无法识别。",
            details=[{"step": step_no, "field": label, "reason": "bad_type"}],
        )
    if not 0 <= result <= 0o7777:
        raise MigrationError(
            f"第 {step_no} 步的 {label} 超出范围（0..07777）。",
            details=[{"step": step_no, "field": label, "reason": "out_of_range"}],
        )
    return result


def _parse_int(value: Any, label: str, step_no: int, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise MigrationError(
            f"第 {step_no} 步的 {label} 应为整数，收到 {value!r}。",
            details=[{"step": step_no, "field": label, "reason": "not_an_int"}],
        )
    if value < minimum:
        raise MigrationError(
            f"第 {step_no} 步的 {label} 不能小于 {minimum}，收到 {value}。",
            details=[{"step": step_no, "field": label, "reason": "out_of_range"}],
        )
    return value


def split_relative_path(raw: Any, step_no: int) -> list[str]:
    """Validate and split a step path into components (may be empty)."""
    if not isinstance(raw, str):
        raise MigrationError(
            f"第 {step_no} 步的相对路径应为字符串。",
            details=[{"step": step_no, "field": "path", "reason": "not_a_string"}],
        )
    text = raw.strip()
    if len(text) > MAX_PATH_LEN:
        raise MigrationError(
            f"第 {step_no} 步的相对路径超过 {MAX_PATH_LEN} 字符。",
            details=[{"step": step_no, "field": "path", "reason": "too_long"}],
        )
    if text.startswith("/"):
        raise MigrationError(
            f"第 {step_no} 步应填相对路径（相对包内挂载根），收到绝对路径 {text!r}。",
            details=[{"step": step_no, "field": "path", "reason": "absolute_path"}],
        )
    parts: list[str] = []
    for piece in text.split("/"):
        if piece in ("", "."):
            continue
        if piece == "..":
            raise MigrationError(
                f"第 {step_no} 步的相对路径不允许包含 '..'（不能越过挂载根）: {text!r}。",
                details=[{"step": step_no, "field": "path", "reason": "parent_escape"}],
            )
        parts.append(piece)
    if len(parts) > MAX_COMPONENTS:
        raise MigrationError(
            f"第 {step_no} 步的相对路径层级超过 {MAX_COMPONENTS}。",
            details=[{"step": step_no, "field": "path", "reason": "too_deep"}],
        )
    return parts


def parse_step_spec(raw: Any, index: int) -> StepSpec:
    """Validate one raw step object from the request body."""
    step_no = index + 1
    if not isinstance(raw, dict):
        raise MigrationError(
            f"第 {step_no} 步不是对象。",
            details=[{"step": step_no, "reason": "not_an_object"}],
        )
    op = raw.get("op")
    if op not in ("enter", "mkdir"):
        raise MigrationError(
            f"第 {step_no} 步的操作 op 只能是 enter（进入）或 mkdir（新建），收到 {op!r}。",
            details=[{"step": step_no, "field": "op", "reason": "bad_op"}],
        )
    components = split_relative_path(raw.get("path", ""), step_no)
    uid = _parse_int(raw.get("uid"), "uid（非 root 容器 UID）", step_no, minimum=1)
    gid = _parse_int(raw.get("gid"), "主 gid", step_no, minimum=0)
    sup_raw = raw.get("supplementary_gids", [])
    if not isinstance(sup_raw, list):
        raise MigrationError(
            f"第 {step_no} 步的 supplementary_gids 应为数组。",
            details=[{"step": step_no, "field": "supplementary_gids", "reason": "not_a_list"}],
        )
    supplementary = tuple(
        _parse_int(g, "附加 gid", step_no, minimum=0) for g in sup_raw[:64]
    )
    mode = _parse_octal(raw.get("mode", "0777"), "mode", step_no)
    umask = _parse_octal(raw.get("umask", "022"), "umask", step_no)
    return StepSpec(
        op=op,
        path="/".join(components),
        uid=uid,
        gid=gid,
        supplementary_gids=supplementary,
        mode=mode,
        umask=umask,
    )


# ---------------------------------------------------------------------------
# Rehearsal engine
# ---------------------------------------------------------------------------

_VIA_LABELS = {
    "owner": "属主",
    "group": "属组",
    "other": "其他人",
}


def via_label(via: str) -> str:
    if via in _VIA_LABELS:
        return _VIA_LABELS[via]
    if via.startswith("named_user:"):
        return f"命名用户 ACL user:{via.split(':', 1)[1]}"
    if via.startswith("named_group:"):
        return f"命名组 ACL group:{via.split(':', 1)[1]}"
    if "+" in via:
        return "、".join(via_label(part) for part in via.split("+"))
    if via.startswith("group:"):
        return f"属组 {via.split(':', 1)[1]}"
    return via


def _node_brief(node: DirNode) -> dict[str, Any]:
    return {
        "path": node.path,
        "uid": node.uid,
        "gid": node.gid,
        "mode": f"{node.mode:04o}",
        "setgid": node.setgid,
        "acl_access": node.acl_access.to_text() if node.acl_access else None,
        "acl_default": node.acl_default.to_text() if node.acl_default else None,
        "origin": node.origin,
    }


def _mkdir_child(
    parent: DirNode,
    path: str,
    outer_uid: int,
    outer_gid: int,
    step: StepSpec,
) -> tuple[DirNode, list[str]]:
    """Create one directory under ``parent`` following Linux semantics."""
    notes: list[str] = []
    requested = step.mode & 0o777  # the kernel keeps only 0777 for mkdir(2)
    if parent.acl_default is not None:
        access = parent.acl_default.inherit_for_mkdir(requested)
        default = Acl(
            user_obj=parent.acl_default.user_obj,
            group_obj=parent.acl_default.group_obj,
            other=parent.acl_default.other,
            mask=parent.acl_default.mask,
            named_users=dict(parent.acl_default.named_users),
            named_groups=dict(parent.acl_default.named_groups),
        )
        mode_bits = access.mode_bits()
        notes.append(
            "父目录有默认 ACL：umask 不生效，新目录把默认 ACL 继承为访问 ACL "
            "与默认 ACL，权限位 = 请求 mode 与默认 ACL 条目的交集"
        )
    else:
        access = None
        default = None
        mode_bits = requested & ~step.umask & 0o777
        notes.append(
            f"父目录无默认 ACL：权限位 = mode {requested:04o} & ~umask "
            f"{step.umask:04o} = {mode_bits:04o}"
        )
    if parent.setgid:
        gid = parent.gid
        mode_bits |= 0o2000
        notes.append(
            f"父目录带 setgid：属组继承父目录属组 {parent.gid}，新目录同样置 setgid"
        )
    else:
        gid = outer_gid
        notes.append(f"父目录无 setgid：属组取进程主 gid（外层 {outer_gid}）")
    node = DirNode(
        path=path,
        uid=outer_uid,
        gid=gid,
        mode=mode_bits,
        acl_access=access,
        acl_default=default,
        origin="created",
    )
    return node, notes


def _failure(
    *,
    path: str,
    reason: str,
    need: int | None = None,
    via: str | None = None,
    granted: int | None = None,
    node: DirNode | None = None,
) -> dict[str, Any]:
    failure: dict[str, Any] = {"path": path, "reason": reason}
    if need is not None:
        failure["need"] = need_str(need)
    if via is not None:
        failure["via"] = via
        failure["via_label"] = via_label(via)
    if granted is not None:
        failure["granted"] = perm_str(granted)
    if node is not None:
        failure["node"] = _node_brief(node)
    return failure


def _run_step(
    step_index: int,
    step: StepSpec,
    dirs: dict[str, DirNode],
    files: set[str],
    mount_root: str,
    uid_map: IdMap,
    gid_map: IdMap,
) -> dict[str, Any]:
    levels: list[dict[str, Any]] = []
    created: list[dict[str, Any]] = []
    failure: dict[str, Any] | None = None

    creds: dict[str, Any] = {
        "uid": step.uid,
        "gid": step.gid,
        "supplementary_gids": list(step.supplementary_gids),
    }
    # Align the container-inner ids with the package's target mapping.
    try:
        outer_uid = uid_map.inner_to_outer(step.uid)
        outer_gid = gid_map.inner_to_outer(step.gid)
        outer_sup = tuple(gid_map.inner_to_outer(g) for g in step.supplementary_gids)
    except UnmappedIdentity as exc:
        failure = _failure(
            path=(mount_root + "/" + step.path).strip("/"),
            reason=(
                f"步骤身份编号无法按包目标映射对齐：{exc.message}。"
                "请确认填写的容器内 uid/gid 在该包 new_uid_map/new_gid_map 的区间内。"
            ),
        )
        creds.update({"alignment_error": exc.details[0] if exc.details else None})
        return {
            "index": step_index,
            "op": step.op,
            "path": step.path,
            "abs_path": (mount_root + "/" + step.path).strip("/"),
            "creds": creds,
            "ok": False,
            "levels": levels,
            "created": created,
            "failure": failure,
        }

    creds.update(
        {
            "outer_uid": outer_uid,
            "outer_gid": outer_gid,
            "outer_supplementary_gids": list(outer_sup),
        }
    )
    gids = {outer_gid, *outer_sup}

    def record_level(node: DirNode, check: str, need: int) -> bool:
        ok, via, granted = node.check(outer_uid, gids, need)
        levels.append(
            {
                "path": node.path,
                "check": check,
                "need": need_str(need),
                "ok": ok,
                "via": via,
                "via_label": via_label(via),
                "granted": perm_str(granted),
            }
        )
        return ok

    current = dirs[mount_root]
    abs_target = (mount_root + "/" + step.path).strip("/")

    # Level 0: search permission on the mount root itself.
    if not record_level(current, "search", PERM_EXEC):
        failure = _failure(
            path=current.path,
            reason=(
                f"对挂载根 {current.path} 缺少搜索（x）权限：判定来源 "
                f"{via_label(levels[-1]['via'])}，实有 {levels[-1]['granted']}。"
            ),
            need=PERM_EXEC,
            via=levels[-1]["via"],
            granted=None,
            node=current,
        )
        failure["granted"] = levels[-1]["granted"]

    components = step.path.split("/") if step.path else []
    prefix = mount_root
    while failure is None and components:
        comp = components.pop(0)
        child_path = f"{prefix}/{comp}"
        node = dirs.get(child_path)
        if node is None and child_path in files:
            failure = _failure(
                path=child_path,
                reason=f"{child_path} 在包内是普通文件，不能作为目录进入或下穿。",
                node=None,
            )
            break
        if node is None:
            if step.op == "enter":
                failure = _failure(
                    path=child_path,
                    reason=(
                        f"目录 {child_path} 在包内不存在；进入（enter）操作不会"
                        "新建目录，可改用 mkdir 步骤。"
                    ),
                )
                break
            # mkdir: need write+search on the parent directory first.
            if not record_level(current, "mkdir_in_parent", PERM_WRITE | PERM_EXEC):
                failure = _failure(
                    path=child_path,
                    reason=(
                        f"在父目录 {current.path} 中新建 {comp} 需要写+搜索（wx）"
                        f"权限：判定来源 {via_label(levels[-1]['via'])}，"
                        f"实有 {levels[-1]['granted']}。"
                    ),
                    need=PERM_WRITE | PERM_EXEC,
                    via=levels[-1]["via"],
                    node=current,
                )
                failure["granted"] = levels[-1]["granted"]
                failure["parent"] = current.path
                break
            node, notes = _mkdir_child(current, child_path, outer_uid, outer_gid, step)
            dirs[child_path] = node
            brief = _node_brief(node)
            brief["notes"] = notes
            created.append(brief)
        else:
            if not record_level(node, "search", PERM_EXEC):
                failure = _failure(
                    path=child_path,
                    reason=(
                        f"对目录 {child_path} 缺少搜索（x）权限：判定来源 "
                        f"{via_label(levels[-1]['via'])}，实有 {levels[-1]['granted']}；"
                        f"目录属主 {node.uid}:{node.gid}，权限 {node.mode:04o}"
                        + ("（含访问 ACL）" if node.acl_access else "")
                        + "。"
                    ),
                    need=PERM_EXEC,
                    via=levels[-1]["via"],
                    node=node,
                )
                failure["granted"] = levels[-1]["granted"]
                break
        current = node
        prefix = child_path

    return {
        "index": step_index,
        "op": step.op,
        "path": step.path,
        "abs_path": abs_target,
        "creds": creds,
        "ok": failure is None,
        "levels": levels,
        "created": created,
        "already_existed": step.op == "mkdir" and failure is None and not created,
        "failure": failure,
    }


def run_rehearsal(
    index: ArchiveIndex,
    *,
    mount_root: str,
    steps: list[StepSpec],
    uid_map: IdMap,
    gid_map: IdMap,
) -> dict[str, Any]:
    """Run the whole step sequence against a fresh archive index.

    The directory state built by earlier steps (created directories) is
    visible to later steps; a failed step never rolls state back.  The
    caller passes a freshly streamed :class:`ArchiveIndex`, so every run
    starts from the package's original directory state.
    """
    mount_root = normalize_member_name(mount_root or "")
    if not mount_root:
        raise MigrationError(
            "请填写包内挂载根（包内某个目录的相对路径，如 data）。",
            details=[{"field": "mount_root", "reason": "empty"}],
        )
    if mount_root not in index.dirs:
        hint = sorted(p for p in index.dirs if "/" not in p)[:8]
        raise MigrationError(
            f"挂载根 {mount_root!r} 不是包内目录。",
            details=[
                {
                    "field": "mount_root",
                    "reason": "not_a_directory_in_package",
                    "top_level_dirs": hint,
                }
            ],
        )

    # Work on a private copy so the caller's index stays pristine.
    dirs = dict(index.dirs)
    step_results: list[dict[str, Any]] = []
    created_dirs: list[dict[str, Any]] = []
    first_failure: dict[str, Any] | None = None

    for step_index, step in enumerate(steps):
        result = _run_step(step_index, step, dirs, index.files, mount_root,
                           uid_map, gid_map)
        step_results.append(result)
        for brief in result["created"]:
            created_dirs.append(brief)
        if first_failure is None and result["failure"] is not None:
            first_failure = {
                "step_index": step_index,
                "op": step.op,
                **result["failure"],
            }

    return {
        "ok": first_failure is None,
        "mount_root": mount_root,
        "id_alignment": (
            "步骤中的容器内 uid/gid/附加 gid 已按包目标映射 new_uid_map / "
            "new_gid_map 换算为新机外层编号后再逐级检查。"
        ),
        "steps": step_results,
        "first_failure": first_failure,
        "created_dirs": created_dirs,
        "stats": {
            "members": index.members,
            "archive_dirs": len(index.dirs),
            "archive_files": len(index.files),
            "steps": len(steps),
            "steps_ok": sum(1 for r in step_results if r["ok"]),
            "created_dirs": len(created_dirs),
        },
    }
