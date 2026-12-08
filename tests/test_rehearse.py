"""Tests for the startup-directory rehearsal engine and API."""

from __future__ import annotations

import pytest

from app.errors import MigrationError
from app.maps import NEW_GID, NEW_UID
from app.rehearse import (
    Acl,
    ArchiveIndex,
    DirNode,
    _mkdir_child,
    load_archive_index,
    mode_allows,
    parse_acl_text,
    parse_step_spec,
    perm_str,
    run_rehearsal,
    StepSpec,
)
from tests.conftest import (
    Entry,
    build_archive,
    multipart_upload,
    simple_map_set,
    wait_for_job,
)

# ---------------------------------------------------------------------------
# ACL parsing / evaluation
# ---------------------------------------------------------------------------

REAL_ACCESS = (
    "user::rwx\n"
    "user:200001:r-x\n"
    "group::r-x\n"
    "group:300005:r-x\n"
    "mask::rwx\n"
    "other::---\n"
)


def test_parse_real_gnu_acl_and_roundtrip():
    acl = parse_acl_text(REAL_ACCESS)
    assert acl is not None
    assert acl.user_obj == 7 and acl.group_obj == 5 and acl.other == 0
    assert acl.mask == 7
    assert acl.named_users == {200001: 5}
    assert acl.named_groups == {300005: 5}
    assert acl.to_text() == REAL_ACCESS


def test_parse_acl_tolerates_commas_short_tags_and_default_prefix():
    acl = parse_acl_text("u::rwx,g::rx,default:o::---")
    assert acl is not None
    assert acl.user_obj == 7 and acl.group_obj == 5 and acl.other == 0
    assert acl.mask is None and not acl.has_named
    assert parse_acl_text("") is None
    assert parse_acl_text(None) is None


def test_acl_allows_owner_named_user_group_other():
    acl = parse_acl_text(REAL_ACCESS)
    # owner
    assert acl.allows(200000, 300000, 200000, {300000}, 7)[0] is True
    # named user through mask
    ok, via, granted = acl.allows(200000, 300000, 200001, {300008}, 5)
    assert ok and via == "named_user:200001" and granted == 5
    # named user lacks w
    assert acl.allows(200000, 300000, 200001, {300008}, 2)[0] is False
    # named group via supplementary gid
    ok, via, _ = acl.allows(200000, 300000, 200009, {300009, 300005}, 1)
    assert ok and via == "named_group:300005"
    # owning group
    ok, via, _ = acl.allows(200000, 300000, 200009, {300000}, 5)
    assert ok and via == "group:300000"
    # other gets nothing
    ok, via, granted = acl.allows(200000, 300000, 200009, {300009}, 1)
    assert not ok and via == "other" and granted == 0


def test_acl_mask_limits_named_entries():
    acl = parse_acl_text(
        "user::rwx\nuser:200001:rwx\ngroup::r-x\nmask::r-x\nother::---\n"
    )
    ok, _via, granted = acl.allows(200000, 300000, 200001, {1}, 7)
    assert not ok and granted == 5  # rwx & mask(r-x) = r-x


def test_acl_group_class_any_matching_entry_grants():
    acl = parse_acl_text(
        "user::rwx\n"
        "group::r--\n"
        "group:300005:-w-\n"
        "group:300006:--x\n"
        "mask::rwx\n"
        "other::---\n"
    )
    # No single entry grants rwx, but each need is granted by some entry.
    assert acl.allows(200000, 300000, 200009, {300000, 300005, 300006}, 4)[0]
    assert acl.allows(200000, 300000, 200009, {300000, 300005, 300006}, 2)[0]
    assert acl.allows(200000, 300000, 200009, {300000, 300005, 300006}, 1)[0]
    # wx needs one entry with both bits -> denied.
    assert not acl.allows(200000, 300000, 200009, {300005, 300006}, 3)[0]


def test_mode_allows_without_acl():
    assert mode_allows(0o750, 10, 20, 10, {20}, 7) == (True, "owner", 7)
    assert mode_allows(0o750, 10, 20, 11, {20}, 5) == (True, "group", 5)
    assert mode_allows(0o750, 10, 20, 11, {20}, 2) == (False, "group", 5)
    assert mode_allows(0o750, 10, 20, 11, {99}, 1) == (False, "other", 0)


def test_inherit_for_mkdir_intersects_requested_mode():
    parent_default = parse_acl_text(REAL_ACCESS)
    inherited = parent_default.inherit_for_mkdir(0o750)
    assert inherited.user_obj == 7
    assert inherited.mask == 5  # mask rwx & group bits of 0750 (r-x)
    assert inherited.other == 0
    assert inherited.named_users == {200001: 5}  # entries kept, mask limits
    assert inherited.mode_bits() == 0o750


def test_inherit_for_mkdir_without_mask_uses_group_obj():
    parent_default = parse_acl_text("user::rwx\ngroup::rwx\nother::r-x\n")
    inherited = parent_default.inherit_for_mkdir(0o700)
    assert inherited.mask is None
    assert inherited.group_obj == 0
    assert inherited.other == 0
    assert inherited.mode_bits() == 0o700


def test_perm_str():
    assert perm_str(7) == "rwx"
    assert perm_str(5) == "r-x"
    assert perm_str(0) == "---"


# ---------------------------------------------------------------------------
# mkdir semantics
# ---------------------------------------------------------------------------


def _step(**kw) -> StepSpec:
    base = dict(op="mkdir", path="x", uid=1, gid=1, supplementary_gids=(),
                mode=0o777, umask=0o022)
    base.update(kw)
    return StepSpec(**base)


def test_mkdir_child_no_default_acl_applies_umask():
    parent = DirNode(path="data", uid=200000, gid=300000, mode=0o755)
    node, notes = _mkdir_child(parent, "data/new", 200000, 300000,
                               _step(mode=0o777, umask=0o027))
    assert node.mode == 0o750
    assert node.uid == 200000 and node.gid == 300000
    assert node.acl_access is None and node.acl_default is None
    assert any("umask" in n for n in notes)


def test_mkdir_child_default_acl_ignores_umask_and_inherits():
    parent = DirNode(
        path="data/shared", uid=200000, gid=300004, mode=0o2750,
        acl_access=parse_acl_text(REAL_ACCESS),
        acl_default=parse_acl_text(REAL_ACCESS),
    )
    node, notes = _mkdir_child(parent, "data/shared/team", 200000, 300000,
                               _step(mode=0o770, umask=0o027))
    # setgid parent -> group inherited + setgid propagated
    assert node.gid == 300004 and node.setgid
    assert node.mode == 0o2770
    # default ACL inherited as both access and default ACL; umask ignored
    assert node.acl_access is not None and node.acl_default is not None
    assert node.acl_access.named_users == {200001: 5}
    assert node.acl_default.named_users == {200001: 5}
    assert any("umask 不生效" in n for n in notes)
    assert any("setgid" in n for n in notes)


# ---------------------------------------------------------------------------
# Step spec validation
# ---------------------------------------------------------------------------


def test_parse_step_spec_rejects_bad_shapes():
    with pytest.raises(MigrationError):
        parse_step_spec({"op": "delete", "path": "a", "uid": 1, "gid": 1}, 0)
    with pytest.raises(MigrationError):  # root uid not allowed
        parse_step_spec({"op": "enter", "path": "a", "uid": 0, "gid": 1}, 0)
    with pytest.raises(MigrationError):  # parent escape
        parse_step_spec({"op": "enter", "path": "../x", "uid": 1, "gid": 1}, 0)
    with pytest.raises(MigrationError):  # absolute path
        parse_step_spec({"op": "enter", "path": "/etc", "uid": 1, "gid": 1}, 0)
    with pytest.raises(MigrationError):  # bad octal
        parse_step_spec({"op": "mkdir", "path": "a", "uid": 1, "gid": 1,
                         "mode": "999"}, 0)


def test_parse_step_spec_accepts_octal_strings_and_ints():
    spec = parse_step_spec(
        {"op": "mkdir", "path": "a/b", "uid": 2, "gid": 3,
         "supplementary_gids": [4, 5], "mode": "0750", "umask": "027"}, 0)
    assert spec.mode == 0o750 and spec.umask == 0o027
    assert spec.supplementary_gids == (4, 5)
    spec2 = parse_step_spec(
        {"op": "mkdir", "path": "a", "uid": 1, "gid": 1, "mode": 0o700}, 0)
    assert spec2.mode == 0o700


# ---------------------------------------------------------------------------
# Engine on a hand-built index
# ---------------------------------------------------------------------------


def _index() -> ArchiveIndex:
    # Simple fixture maps: container inner N -> new outer 20000N / 30000N.
    dirs = {
        "data": DirNode(path="data", uid=200001, gid=300001, mode=0o755),
        "data/locked": DirNode(path="data/locked", uid=200002, gid=300002,
                               mode=0o700),
    }
    return ArchiveIndex(dirs=dirs, files={"data/locked/f.txt"}, members=3)


def _maps():
    maps = simple_map_set()
    return maps.new_uid, maps.new_gid


def test_engine_enter_and_first_failure_continuation():
    uid_map, gid_map = _maps()
    steps = [
        StepSpec(op="enter", path="locked", uid=1, gid=1),       # denied
        StepSpec(op="mkdir", path="newdir", uid=1, gid=1, mode=0o700),  # ok
        StepSpec(op="enter", path="newdir", uid=1, gid=1),       # ok, sees created
    ]
    result = run_rehearsal(_index(), mount_root="data", steps=steps,
                           uid_map=uid_map, gid_map=gid_map)
    assert result["ok"] is False
    assert result["first_failure"]["step_index"] == 0
    assert result["first_failure"]["path"] == "data/locked"
    assert result["first_failure"]["via"] == "other"
    # Later steps still ran from the already-built state.
    assert result["steps"][1]["ok"] is True
    assert result["steps"][2]["ok"] is True
    assert result["steps"][1]["created"][0]["mode"] == "0700"
    assert result["stats"]["steps_ok"] == 2


def test_engine_enter_missing_and_file_component():
    uid_map, gid_map = _maps()
    steps = [
        StepSpec(op="enter", path="nope", uid=1, gid=1),
        StepSpec(op="enter", path="locked/f.txt", uid=2, gid=2),
        StepSpec(op="mkdir", path="locked/f.txt/sub", uid=2, gid=2),
    ]
    result = run_rehearsal(_index(), mount_root="data", steps=steps,
                           uid_map=uid_map, gid_map=gid_map)
    assert "不存在" in result["steps"][0]["failure"]["reason"]
    assert "普通文件" in result["steps"][1]["failure"]["reason"]
    assert "普通文件" in result["steps"][2]["failure"]["reason"]


def test_engine_unmapped_step_identity_is_step_failure_not_400():
    uid_map, gid_map = _maps()
    steps = [StepSpec(op="enter", path="", uid=70000, gid=1)]  # outside new map
    result = run_rehearsal(_index(), mount_root="data", steps=steps,
                           uid_map=uid_map, gid_map=gid_map)
    step = result["steps"][0]
    assert step["ok"] is False
    assert "目标映射" in step["failure"]["reason"]
    assert step["creds"]["alignment_error"]["identity"] == 70000


def test_engine_mount_root_search_checked():
    uid_map, gid_map = _maps()
    steps = [StepSpec(op="enter", path="", uid=1, gid=1)]
    result = run_rehearsal(_index(), mount_root="data/locked", steps=steps,
                           uid_map=uid_map, gid_map=gid_map)
    assert result["steps"][0]["ok"] is False
    assert result["steps"][0]["levels"][0]["path"] == "data/locked"


def test_engine_unknown_mount_root_raises():
    uid_map, gid_map = _maps()
    with pytest.raises(MigrationError) as excinfo:
        run_rehearsal(_index(), mount_root="elsewhere",
                      steps=[StepSpec(op="enter", path="", uid=1, gid=1)],
                      uid_map=uid_map, gid_map=gid_map)
    assert "挂载根" in excinfo.value.message


# ---------------------------------------------------------------------------
# Streaming archive index
# ---------------------------------------------------------------------------


def test_load_archive_index_reads_metadata_only(tmp_path):
    archive = build_archive(tmp_path / "vol.tar.gz", [
        Entry("data", kind="dir", uid=200000, gid=300000, mode=0o755),
        Entry("data/shared", kind="dir", uid=200000, gid=300004, mode=0o2750,
              pax={"SCHILY.acl.access": REAL_ACCESS,
                   "SCHILY.acl.default": REAL_ACCESS}),
        Entry("data/shared/big.bin", uid=200000, gid=300000, mode=0o600,
              content=b"z" * 1_000_000),
    ])
    index = load_archive_index(archive)
    assert index.members == 3
    assert set(index.dirs) == {"data", "data/shared"}
    assert index.files == {"data/shared/big.bin"}
    shared = index.dirs["data/shared"]
    assert shared.setgid and shared.mode == 0o2750
    assert shared.acl_default is not None
    assert shared.acl_default.named_users == {200001: 5}


# ---------------------------------------------------------------------------
# API end-to-end
# ---------------------------------------------------------------------------


def _make_package(client, kind="rehearse"):
    resp = client.post(f"/api/samples?kind={kind}")
    assert resp.status_code == 200, resp.text
    job = wait_for_job(client, resp.json()["job_id"], timeout=30)
    assert job["status"] == "succeeded", job.get("error")
    return job["job_id"]


def test_package_dirs_endpoint(client):
    job_id = _make_package(client)
    resp = client.get(f"/api/packages/{job_id}/dirs")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    by_path = {d["path"]: d for d in data["dirs"]}
    assert set(by_path) == {"data", "data/app", "data/shared", "data/locked"}
    shared = by_path["data/shared"]
    assert shared["mode"] == "2750" and shared["setgid"] is True
    assert shared["has_default_acl"] is True and shared["has_access_acl"] is True
    assert by_path["data/locked"]["mode"] == "0700"
    assert data["file_count"] == 1  # data/app/seed.txt


def test_package_dirs_unknown_job_404(client):
    resp = client.get(f"/api/packages/{'0' * 32}/dirs")
    assert resp.status_code == 404


def test_rehearsal_sample_plan_endpoint(client):
    plan = client.get("/api/rehearsals/sample-plan").json()
    assert plan["mount_root"] == "data"
    assert len(plan["steps"]) == 8
    assert plan["steps"][3]["op"] == "mkdir"


def test_rehearsal_full_sample_plan_inheritance_chain(client):
    job_id = _make_package(client)
    plan = client.get("/api/rehearsals/sample-plan").json()
    resp = client.post("/api/rehearsals", json={
        "job_id": job_id,
        "mount_root": plan["mount_root"],
        "steps": plan["steps"],
    })
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["ok"] is False
    steps = result["steps"]
    assert [s["ok"] for s in steps] == [True, True, True, True, True,
                                        False, False, True]

    # Step 3 (index 2): inherited default ACL + setgid from data/shared.
    team = steps[2]["created"][0]
    assert team["path"] == "data/shared/team"
    assert team["mode"] == "2770"          # 0770 from ACL ∩ mode, + setgid
    assert team["uid"] == 200000           # outer id of container uid 1
    assert team["gid"] == 300004           # inherited from setgid parent
    assert "user:200001:rwx" in team["acl_access"]
    assert "group:300005:r-x" in team["acl_default"]

    # Step 4 (index 3) succeeds *because* team inherited the named-user ACL.
    assert steps[3]["ok"] is True
    docs = steps[3]["created"][0]
    assert docs["mode"] == "2750"          # mask rwx & 0755 group bits -> r-x
    assert docs["gid"] == 300004
    mk = [lv for lv in steps[3]["levels"] if lv["check"] == "mkdir_in_parent"]
    assert mk and mk[0]["via"] == "named_user:200001"

    # Step 5 (index 4): supplementary gid 6 matches the inherited named group.
    assert steps[4]["ok"] is True
    assert any(lv["via"] == "named_group:300005" for lv in steps[4]["levels"])

    # Step 6 (index 5): first blocked point - named group has r-x, no write.
    ff = result["first_failure"]
    assert ff["step_index"] == 5
    assert ff["path"] == "data/shared/team/docs/deep"
    assert ff["need"] == "wx"
    assert ff["via"] == "named_group:300005"
    assert ff["granted"] == "r-x"

    # Step 7 (index 6): other --- on data/locked.
    assert steps[6]["failure"]["via"] == "other"

    # Step 8 (index 7): umask path on a directory created in step 2.
    assert steps[7]["created"][0]["mode"] == "0700"

    # Created state accumulated across steps; stats line up.
    assert [d["path"] for d in result["created_dirs"]] == [
        "data/app/logs", "data/shared/team",
        "data/shared/team/docs", "data/app/logs/2026",
    ]
    assert result["stats"]["steps_ok"] == 6
    # Credentials were aligned through the package target mapping.
    assert steps[3]["creds"]["outer_uid"] == 200001
    assert steps[4]["creds"]["outer_supplementary_gids"] == [300005]


def test_rehearsal_rerun_starts_from_original_state(client):
    job_id = _make_package(client)
    plan = client.get("/api/rehearsals/sample-plan").json()
    body = {"job_id": job_id, "mount_root": "data", "steps": plan["steps"]}
    first = client.post("/api/rehearsals", json=body).json()
    second = client.post("/api/rehearsals", json=body).json()
    # Identical outcomes: the second run did not see step-3's directory as
    # already existing (it re-created it from the original package state).
    assert first["first_failure"] == second["first_failure"]
    assert [s["ok"] for s in first["steps"]] == [s["ok"] for s in second["steps"]]
    assert second["steps"][2]["created"][0]["path"] == "data/shared/team"
    assert second["steps"][2]["already_existed"] is False


def test_rehearsal_on_success_sample_package(client):
    job_id = _make_package(client, kind="success")
    resp = client.post("/api/rehearsals", json={
        "job_id": job_id,
        "mount_root": "data",
        "steps": [
            {"op": "enter", "path": "run", "uid": 1, "gid": 1,
             "supplementary_gids": []},
            {"op": "enter", "path": "run", "uid": 2, "gid": 2,
             "supplementary_gids": []},
        ],
    })
    assert resp.status_code == 200, resp.text
    steps = resp.json()["steps"]
    assert steps[0]["ok"] is True           # owner rwx on data/run
    assert steps[1]["ok"] is False          # other --- on data/run
    assert steps[1]["failure"]["path"] == "data/run"


def test_rehearsal_request_validation(client):
    job_id = _make_package(client)
    base = {"job_id": job_id, "mount_root": "data",
            "steps": [{"op": "enter", "path": "app", "uid": 1, "gid": 1}]}

    assert client.post("/api/rehearsals",
                       json={**base, "job_id": "0" * 32}).status_code == 404
    assert client.post("/api/rehearsals",
                       json={**base, "mount_root": "nope"}).status_code == 400
    assert client.post("/api/rehearsals",
                       json={**base, "mount_root": "data/app/seed.txt"}
                       ).status_code == 400
    bad_steps = [
        {"op": "enter", "path": "../escape", "uid": 1, "gid": 1},
        {"op": "enter", "path": "app", "uid": 0, "gid": 1},
        {"op": "jump", "path": "app", "uid": 1, "gid": 1},
    ]
    for bad in bad_steps:
        resp = client.post("/api/rehearsals", json={**base, "steps": [bad]})
        assert resp.status_code == 400, (bad, resp.text)
    assert client.post("/api/rehearsals",
                       json={**base, "steps": []}).status_code == 400


def test_rehearsal_unmapped_identity_is_step_failure(client):
    job_id = _make_package(client)
    resp = client.post("/api/rehearsals", json={
        "job_id": job_id,
        "mount_root": "data",
        "steps": [{"op": "enter", "path": "app", "uid": 70000, "gid": 1}],
    })
    assert resp.status_code == 200, resp.text
    step = resp.json()["steps"][0]
    assert step["ok"] is False
    assert "目标映射" in step["failure"]["reason"]


def test_rehearsal_upload_flow_package(client, tmp_path):
    """Rehearsal also works on a package published via multipart upload."""
    # old outer 100001 -> container inner 1 -> new outer 200001 / 300001.
    archive = build_archive(tmp_path / "vol.tar.gz", [
        Entry("data", kind="dir", uid=100001, gid=100001, mode=0o755),
        Entry("data/svc", kind="dir", uid=100001, gid=100001, mode=0o750),
    ])
    resp = client.post("/api/jobs", files=multipart_upload(archive))
    assert resp.status_code == 200, resp.text
    job = wait_for_job(client, resp.json()["job_id"])
    assert job["status"] == "succeeded"

    resp = client.post("/api/rehearsals", json={
        "job_id": job["job_id"],
        "mount_root": "data",
        "steps": [
            {"op": "mkdir", "path": "svc/cache", "uid": 1, "gid": 1,
             "mode": "0700", "umask": "022"},
        ],
    })
    assert resp.status_code == 200, resp.text
    step = resp.json()["steps"][0]
    assert step["ok"] is True
    created = step["created"][0]
    # Simple fixture maps: inner 1 -> new uid 200001 / gid 300001.
    assert created["uid"] == 200001 and created["gid"] == 300001
    assert created["mode"] == "0700"
