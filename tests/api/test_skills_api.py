"""Tests for the Skills HTTP API: list, read, save, upload .md, delete, RBAC, and owner isolation (T13.5.2)."""
from __future__ import annotations


def test_skills_api_crud_upload_and_rbac(client):
    # Every signed-in user can list built-in skills
    r = client("ana").get("/api/skills")
    assert r.status_code == 200
    slugs = {item["slug"] for item in r.json()}
    assert {"web-recon", "idor-audit", "auth-session-audit", "cve-triage", "network-baseline", "purple-exercise"} <= slugs

    # Admin creates a shared skill via PUT and another via multipart .md upload
    put_shared = client("root").put(
        "/api/skills/shared/custom-sqli",
        json={"markdown": "---\ntitle: Custom SQLi\ndescription: Team SQLi checklist\n---\nCheck error messages."},
    )
    assert put_shared.status_code == 200
    assert put_shared.json()["title"] == "Custom SQLi" and put_shared.json()["scope"] == "shared"

    up_shared = client("root").post(
        "/api/skills/shared/upload",
        files={"file": ("jwt-checks.md", b"---\ntitle: JWT Checks\n---\nInspect alg header.", "text/markdown")},
    )
    assert up_shared.status_code == 201
    assert up_shared.json()["slug"] == "jwt-checks" and up_shared.json()["title"] == "JWT Checks"

    # Student and viewer CANNOT write or upload or delete shared skills
    assert client("ana").put("/api/skills/shared/custom-sqli", json={"markdown": "# nope"}).status_code == 403
    assert client("ana").delete("/api/skills/shared/custom-sqli").status_code == 403
    assert client("vic").put("/api/skills/personal/vic-one", json={"markdown": "# nope"}).status_code == 403
    assert client("vic").post(
        "/api/skills/personal/upload",
        files={"file": ("vic.md", b"# nope", "text/markdown")},
    ).status_code == 403

    # Student creates and uploads personal skills, isolated from other students (N2)
    ana_put = client("ana").put(
        "/api/skills/personal/my-recon",
        json={"markdown": "# My Recon\nPrivate notes for Ana."},
    )
    assert ana_put.status_code == 200
    assert ana_put.json()["editable"] is True

    # Ben cannot see or delete Ana's personal skill
    assert client("ben").get("/api/skills/personal/my-recon").status_code == 404
    assert client("ben").delete("/api/skills/personal/my-recon").status_code == 404

    # Oversized upload (> 16 KB) rejected cleanly
    big = client("ana").post(
        "/api/skills/personal/upload",
        files={"file": ("huge.md", b"A" * 20_000, "text/markdown")},
    )
    assert big.status_code == 400 and big.json()["code"] == "skill_too_large"

    # Non-.md extension or traversal filename rejected cleanly
    bad = client("ana").post(
        "/api/skills/personal/upload",
        files={"file": ("../evil.md", b"# bad", "text/markdown")},
    )
    assert bad.status_code == 400

    # Built-in skills are read-only even for admin
    assert client("root").put("/api/skills/builtin/web-recon", json={"markdown": "# overwrite"}).status_code == 403
    assert client("root").delete("/api/skills/builtin/web-recon").status_code == 403

    # Owner can read and delete own personal skill; admin can delete shared skill
    assert client("ana").get("/api/skills/personal/my-recon").status_code == 200
    assert client("ana").delete("/api/skills/personal/my-recon").status_code == 204
    assert client("ana").get("/api/skills/personal/my-recon").status_code == 404
    assert client("root").delete("/api/skills/shared/custom-sqli").status_code == 204


def test_supervisor_shared_skills_api_and_viewer_readonly(client):
    # Supervisor can create, upload, and delete shared skills
    put_res = client("sam").put(
        "/api/skills/shared/team-purple",
        json={"markdown": "---\ntitle: Team Purple\ndescription: Coordinated drill\n---\nStep 1."},
    )
    assert put_res.status_code == 200
    assert put_res.json()["editable"] is True

    up_res = client("sam").post(
        "/api/skills/shared/upload",
        files={"file": ("blue-handoff.md", b"---\ntitle: Blue Handoff\n---\nShare IOCs.", "text/markdown")},
    )
    assert up_res.status_code == 201
    assert up_res.json()["slug"] == "blue-handoff"

    # Viewer remains strictly read-only on shared skills too
    assert client("vic").put("/api/skills/shared/team-purple", json={"markdown": "# nope"}).status_code == 403
    assert client("vic").delete("/api/skills/shared/team-purple").status_code == 403
    assert client("vic").post(
        "/api/skills/shared/upload",
        files={"file": ("vic-shared.md", b"# nope", "text/markdown")},
    ).status_code == 403

    # Supervisor can delete shared skills
    assert client("sam").delete("/api/skills/shared/team-purple").status_code == 204
    assert client("sam").delete("/api/skills/shared/blue-handoff").status_code == 204
