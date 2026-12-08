"""FastAPI application: upload migration page, job API and downloads."""

from __future__ import annotations

import shutil
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Body, File, Form, Query, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.exception_handlers import http_exception_handler
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .config import APP_TITLE, DEFAULT_DATA_DIR
from .errors import JobNotFound, MapParseError, MigrationError
from .jobs import JobManager
from .maps import (
    ID_SPACE_MODES,
    ID_SPACE_OLD_OUTER,
    MAP_LABELS,
    NEW_GID,
    NEW_UID,
    OLD_GID,
    OLD_UID,
    IdMap,
    IdRange,
    MapSet,
    parse_map_file,
    parse_map_text,
)
from .rehearse import (
    MAX_STEPS,
    load_archive_index,
    parse_step_spec,
    run_rehearsal,
)
from .samples import REHEARSAL_SAMPLE_PLAN, SAMPLE_MAPS, build_sample

_WEB_INDEX = Path(__file__).parent / "web" / "index.html"

_MAP_UPLOAD_FIELDS = (
    (OLD_UID, "old_uid_map"),
    (OLD_GID, "old_gid_map"),
    (NEW_UID, "new_uid_map"),
    (NEW_GID, "new_gid_map"),
)

#: Cap on the directory listing returned by the mount-root picker endpoint.
_DIRS_LISTING_CAP = 5000


def _idmap_from_describe(label: str, entries) -> IdMap:
    """Rebuild an IdMap from the ``maps.describe()`` payload in package meta."""
    try:
        ranges = tuple(
            IdRange(
                inner=int(item["inner_start"]),
                outer=int(item["outer_start"]),
                length=int(item["length"]),
            )
            for item in entries
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise MigrationError(
            f"包元数据中的 {label} 目标映射无法解析: {exc}",
            details=[{"map": label, "reason": "bad_describe_payload"}],
        ) from exc
    if not ranges:
        raise MigrationError(
            f"包元数据中的 {label} 目标映射为空。",
            details=[{"map": label, "reason": "empty_describe_payload"}],
        )
    return IdMap(label=label, ranges=ranges)


def _target_maps(manager: JobManager, job_id: str) -> tuple[IdMap, IdMap]:
    """The package's target mapping (new_uid_map / new_gid_map).

    Primary source is the published package metadata; fall back to the map
    files archived with the job directory for robustness.
    """
    meta = manager.package_meta(job_id) or {}
    described = meta.get("maps") or {}
    if described.get(NEW_UID) and described.get(NEW_GID):
        return (
            _idmap_from_describe(NEW_UID, described[NEW_UID]),
            _idmap_from_describe(NEW_GID, described[NEW_GID]),
        )
    job = manager.get(job_id)
    if job is not None:
        uid_file = job.dir / "maps" / f"{NEW_UID}.map"
        gid_file = job.dir / "maps" / f"{NEW_GID}.map"
        if uid_file.is_file() and gid_file.is_file():
            return (
                parse_map_file(uid_file, NEW_UID),
                parse_map_file(gid_file, NEW_GID),
            )
    raise MigrationError(
        "找不到该包的目标映射（new_uid_map/new_gid_map），无法对齐演练编号。",
        details=[{"job_id": job_id, "reason": "target_maps_missing"}],
    )


def create_app(data_dir: str | Path | None = None) -> FastAPI:
    manager = JobManager(data_dir or DEFAULT_DATA_DIR)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        manager.shutdown()

    app = FastAPI(title=APP_TITLE, version=__version__, lifespan=lifespan)
    app.state.manager = manager

    @app.exception_handler(MigrationError)
    async def _migration_error_handler(_request, exc: MigrationError):
        return JSONResponse(status_code=exc.http_status, content=exc.to_dict())

    @app.exception_handler(StarletteHTTPException)
    async def _http_error_handler(request, exc: StarletteHTTPException):
        # Keep the default shape for normal HTTP errors.
        return await http_exception_handler(request, exc)

    # ------------------------------------------------------------ page
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index() -> HTMLResponse:
        return HTMLResponse(_WEB_INDEX.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict:
        return {
            "ok": True,
            "service": "rootless-volume-migration",
            "version": __version__,
            "data_dir": str(manager.data_dir),
            "latest_available": manager.latest_path() is not None,
        }

    @app.get("/api/map-format")
    def map_format() -> dict:
        return {
            "format": "<container-inner-start> <host-outer-start> <length>",
            "example": "0 100000 65536",
            "comments": "Lines starting with # and blank lines are ignored; "
            "multiple extents are supported.",
            "labels": list(MAP_LABELS),
            "sample_maps": SAMPLE_MAPS,
        }

    @app.get("/api/packages")
    def packages_overview() -> dict:
        return manager.packages_overview()

    @app.get("/api/jobs")
    def list_jobs() -> dict:
        return {"jobs": [job.snapshot() for job in manager.list_jobs()]}

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str) -> dict:
        job = manager.get(job_id)
        if job is None:
            raise JobNotFound(job_id)
        return job.snapshot()

    # ------------------------------------------------------------ upload
    @app.post("/api/jobs")
    def create_upload_job(
        archive: UploadFile = File(..., description="旧机 GNU tar 打出的 PAX tar.gz"),
        old_uid_map: UploadFile = File(...),
        old_gid_map: UploadFile = File(...),
        new_uid_map: UploadFile = File(...),
        new_gid_map: UploadFile = File(...),
        id_space: str = Form(ID_SPACE_OLD_OUTER,
                             description="old_outer=归档编号为旧机外层(默认)；inner=容器内编号"),
    ) -> dict:
        if id_space not in ID_SPACE_MODES:
            raise MapParseError(
                f"id_space 只能是 {', '.join(ID_SPACE_MODES)}，收到 {id_space!r}。"
            )
        source_name = Path(archive.filename or "archive.tar.gz").name
        job = manager.create_job(kind="upload", source_filename=source_name)
        archive_path = job.dir / "input.tar.gz"
        try:
            # Stream the spooled upload to the job directory (bounded memory).
            with open(archive_path, "wb") as out:
                shutil.copyfileobj(archive.file, out, length=1 << 20)

            map_texts: dict[str, str] = {}
            uploads = {
                OLD_UID: old_uid_map,
                OLD_GID: old_gid_map,
                NEW_UID: new_uid_map,
                NEW_GID: new_gid_map,
            }
            for label, _field in _MAP_UPLOAD_FIELDS:
                upload = uploads[label]
                raw = upload.file.read()
                if not raw:
                    raise MigrationError(
                        f"{label} 上传内容为空，请上传两端的 uid_map/gid_map 文件。",
                        details=[{"field": label, "reason": "empty"}],
                    )
                try:
                    text = raw.decode("utf-8-sig")
                except UnicodeDecodeError as exc:
                    raise MigrationError(
                        f"{label} 不是 UTF-8 文本文件: {exc}",
                        details=[{"field": label, "reason": "not_utf8"}],
                    ) from exc
                map_texts[label] = text
                (job.dir / "maps" / f"{label}.map").write_bytes(raw)

            # Early gzip magic validation for a friendly 400.
            with open(archive_path, "rb") as fh:
                if fh.read(2) != b"\x1f\x8b":
                    raise MigrationError(
                        "归档不是 gzip 压缩流（tar.gz）；请确认上传的是 GNU tar "
                        "生成的 .tar.gz / .tgz，而不是未压缩的 .tar。",
                        details=[{"field": "archive", "reason": "bad_gzip_magic"}],
                    )
            if archive_path.stat().st_size == 0:
                raise MigrationError("归档文件为空。", details=[{"field": "archive"}])

            maps = MapSet(
                old_uid=parse_map_text(map_texts[OLD_UID], OLD_UID),
                old_gid=parse_map_text(map_texts[OLD_GID], OLD_GID),
                new_uid=parse_map_text(map_texts[NEW_UID], NEW_UID),
                new_gid=parse_map_text(map_texts[NEW_GID], NEW_GID),
            )
        except MigrationError:
            # Validation failed before the worker started: drop the job dir.
            manager.forget(job.id)
            raise

        manager.submit(job, archive_path, maps, id_space=id_space)
        return {"job_id": job.id, "status": job.status, "kind": "upload",
                "id_space": id_space}

    # ------------------------------------------------------------ samples
    @app.post("/api/samples")
    def create_sample_job(
        kind: str = Query("success", pattern="^(success|reject|rehearse)$"),
    ) -> dict:
        source_name = f"sample-{kind}.tar.gz"
        job = manager.create_job(kind=f"sample-{kind}", source_filename=source_name)
        try:
            bundle = build_sample(job.dir, kind)
            maps = MapSet(
                old_uid=parse_map_text(bundle.maps[OLD_UID], OLD_UID),
                old_gid=parse_map_text(bundle.maps[OLD_GID], OLD_GID),
                new_uid=parse_map_text(bundle.maps[NEW_UID], NEW_UID),
                new_gid=parse_map_text(bundle.maps[NEW_GID], NEW_GID),
            )
        except Exception:
            manager.forget(job.id)
            raise
        manager.submit(job, bundle.archive_path, maps)
        return {"job_id": job.id, "status": job.status, "kind": kind}

    # ------------------------------------------------------------ rehearsal
    @app.get("/api/packages/{job_id}/dirs")
    def package_dirs(job_id: str) -> dict:
        """Stream the package and list its directories (mount-root picker)."""
        path = manager.package_path(job_id)
        if path is None:
            raise JobNotFound(job_id)
        index = load_archive_index(path)
        nodes = sorted(index.dirs.values(), key=lambda n: n.path)
        truncated = len(nodes) > _DIRS_LISTING_CAP
        return {
            "job_id": job_id,
            "members": index.members,
            "dir_count": len(index.dirs),
            "file_count": len(index.files),
            "truncated": truncated,
            "dirs": [
                {
                    "path": n.path,
                    "uid": n.uid,
                    "gid": n.gid,
                    "mode": f"{n.mode:04o}",
                    "setgid": n.setgid,
                    "has_access_acl": n.acl_access is not None,
                    "has_default_acl": n.acl_default is not None,
                }
                for n in nodes[:_DIRS_LISTING_CAP]
            ],
        }

    @app.get("/api/rehearsals/sample-plan")
    def rehearsal_sample_plan() -> dict:
        """Step plan matching the built-in ``rehearse`` sample package."""
        return REHEARSAL_SAMPLE_PLAN

    @app.post("/api/rehearsals")
    def create_rehearsal(payload: dict = Body(...)) -> dict:
        """Dry-run startup directory operations against a published package."""
        if not isinstance(payload, dict):
            raise MigrationError(
                "请求体应为 JSON 对象。",
                details=[{"field": "body", "reason": "not_an_object"}],
            )
        job_id = str(payload.get("job_id") or "")
        package_path = manager.package_path(job_id)
        if package_path is None:
            raise JobNotFound(job_id)
        uid_map, gid_map = _target_maps(manager, job_id)

        mount_root = payload.get("mount_root")
        if not isinstance(mount_root, str) or not mount_root.strip():
            raise MigrationError(
                "请填写包内挂载根 mount_root（包内某个目录的相对路径，如 data）。",
                details=[{"field": "mount_root", "reason": "empty"}],
            )
        raw_steps = payload.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise MigrationError(
                "steps 应为非空数组，每个元素是一步进入或新建操作。",
                details=[{"field": "steps", "reason": "empty"}],
            )
        if len(raw_steps) > MAX_STEPS:
            raise MigrationError(
                f"一次演练最多 {MAX_STEPS} 步，收到 {len(raw_steps)} 步。",
                details=[{"field": "steps", "reason": "too_many"}],
            )
        steps = [parse_step_spec(raw, i) for i, raw in enumerate(raw_steps)]

        # Fresh streaming pass per run: the rehearsal always starts from the
        # package's original directory state.
        index = load_archive_index(package_path)
        result = run_rehearsal(
            index,
            mount_root=mount_root,
            steps=steps,
            uid_map=uid_map,
            gid_map=gid_map,
        )
        result["job_id"] = job_id
        return result

    # ------------------------------------------------------------ downloads
    @app.get("/download/latest")
    def download_latest() -> FileResponse:
        path = manager.latest_path()
        if path is None:
            from fastapi import HTTPException

            raise HTTPException(
                status_code=404,
                detail="还没有成功转换的整包；请先完成一次转换。",
            )
        return FileResponse(
            path,
            media_type="application/gzip",
            filename="rootless-volume-migrated.tar.gz",
        )

    @app.get("/download/jobs/{job_id}")
    def download_job_package(job_id: str) -> FileResponse:
        path = manager.package_path(job_id)
        if path is None:
            raise JobNotFound(job_id)
        meta = manager.package_meta(job_id) or {}
        filename = meta.get("download_filename") or f"{job_id}.tar.gz"
        return FileResponse(path, media_type="application/gzip", filename=filename)

    return app


#: Module-level ASGI app used by ``uvicorn app.main:app`` and the Docker image.
app = create_app()
