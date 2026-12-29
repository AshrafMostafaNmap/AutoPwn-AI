"""Unit tests for U3 web/TLS adapters (`httpx`, `katana`, `ffuf`, `tlsx`) and `nuclei.templates_dir`."""
from __future__ import annotations

import json

import pytest

from autopwn.adapters import AdapterJob, get, nuclei, runner
from autopwn.adapters.ffuf import resolve_wordlist
from autopwn.adapters.runner import CommandResult
from autopwn.domain import Limits


def test_new_web_binaries_are_allowlisted_in_runner():
    assert {"httpx", "katana", "ffuf", "tlsx"} <= runner.ALLOWED_BINARIES


def test_nuclei_templates_dir_prefers_env_then_bundled(monkeypatch, tmp_path):
    custom = tmp_path / "custom-templates"
    custom.mkdir()
    monkeypatch.setenv("AUTOPWN_NUCLEI_TEMPLATES", str(custom))
    assert nuclei.templates_dir() == custom

    monkeypatch.delenv("AUTOPWN_NUCLEI_TEMPLATES", raising=False)
    bundled = tmp_path / "bundled"
    bundled.mkdir()
    monkeypatch.setattr(nuclei, "BUNDLED_TEMPLATES_DIR", bundled)
    assert nuclei.templates_dir() == bundled


def test_httpx_adapter_argv_and_parse():
    adapter = get("httpx")
    job = AdapterJob(["http://10.0.0.5"], {"proxy": "«secret:proxy.abc»"})
    argv = adapter.build_argv(job, Limits())
    assert "-http-proxy" in argv and "«secret:proxy.abc»" in argv
    assert "-follow-redirects" in argv
    assert adapter.stdin(job) == "http://10.0.0.5\n"

    # Without proxy, redirects stay off
    argv_direct = adapter.build_argv(AdapterJob(["http://10.0.0.5"]), Limits())
    assert "-follow-redirects" not in argv_direct

    row = json.dumps({
        "url": "http://10.0.0.5/", "status_code": 200, "title": "DVWA",
        "webserver": "Apache/2.4", "tech": ["PHP", "Apache"], "content_length": 4120,
    })
    res = adapter.parse(CommandResult(ok=True, binary="httpx", returncode=0, stdout=row + "\n"), job)
    assert len(res.rows) == 1
    assert res.rows[0]["title"] == "DVWA" and "PHP" in res.rows[0]["tech"]


def test_katana_adapter_argv_and_dedup_parse():
    adapter = get("katana")
    job = AdapterJob(["http://10.0.0.5"], {"proxy": "«secret:proxy.xyz»", "depth": 9})
    argv = adapter.build_argv(job, Limits())
    assert argv[argv.index("-d") + 1] == "3"  # depth clamped to 3
    assert "-proxy" in argv and "«secret:proxy.xyz»" in argv

    lines = "\n".join([
        json.dumps({"request": {"method": "GET", "endpoint": "http://10.0.0.5/api/v1/users", "source": "http://10.0.0.5/app.js"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"method": "GET", "endpoint": "http://10.0.0.5/api/v1/users", "source": "http://10.0.0.5/app.js"}, "response": {"status_code": 200}}),
    ])
    res = adapter.parse(CommandResult(ok=True, binary="katana", returncode=0, stdout=lines), job)
    assert len(res.rows) == 1 and res.rows[0]["endpoint"] == "http://10.0.0.5/api/v1/users"


def test_ffuf_adapter_enforces_allowlisted_wordlists_and_parses_results():
    assert resolve_wordlist("web-common").name == "web-common.txt"
    with pytest.raises(ValueError, match="not allow-listed"):
        resolve_wordlist("/etc/passwd")
    with pytest.raises(ValueError, match="not allow-listed"):
        resolve_wordlist("../secrets.txt")

    adapter = get("ffuf")
    job = AdapterJob(["http://10.0.0.5"], {"proxy": "«secret:proxy.1»", "wordlist": "web-common"})
    argv = adapter.build_argv(job, Limits())
    assert argv[argv.index("-u") + 1] == "http://10.0.0.5/FUZZ"
    assert "-x" in argv and "«secret:proxy.1»" in argv

    payload = json.dumps({"results": [{"url": "http://10.0.0.5/robots.txt", "status": 200, "length": 48, "input": {"FUZZ": "robots.txt"}}]})
    res = adapter.parse(CommandResult(ok=True, binary="ffuf", returncode=0, stdout=payload), job)
    assert len(res.rows) == 1 and res.rows[0]["path"] == "robots.txt" and res.rows[0]["status"] == 200


def test_tlsx_argv_has_no_conflicting_probe_flags():
    """tlsx refuses `-san`/`-cn` combined with other probes ('san or cn flag cannot be used with other probes');
    `-json` already emits subject_cn/subject_an, so those flags must be dropped or every run fails."""
    argv = get("tlsx").build_argv(AdapterJob(["10.0.0.5:443"]), Limits())
    assert "-san" not in argv and "-cn" not in argv
    assert "-json" in argv and "-expired" in argv and "-self-signed" in argv and "-tv" in argv


def test_tlsx_adapter_extracts_tls_findings():
    adapter = get("tlsx")
    job = AdapterJob(["10.0.0.5:443"])
    argv = adapter.build_argv(job, Limits())
    assert "-expired" in argv and "-self-signed" in argv and "-tv" in argv

    line = json.dumps({
        "host": "web.lab", "ip": "10.0.0.5", "port": "443", "tls_version": "tls10",
        "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA", "subject_cn": "web.lab", "subject_an": ["web.lab"],
        "not_after": "2020-01-01T00:00:00Z", "expired": True, "self_signed": True, "mismatched": False,
    })
    res = adapter.parse(CommandResult(ok=True, binary="tlsx", returncode=0, stdout=line + "\n"), job)
    assert len(res.rows) == 1
    rules = {f.rule_id for f in res.findings}
    assert {"tlsx:expired-cert", "tlsx:self-signed-cert", "tlsx:weak-tls-version"} <= rules


def test_ffuf_validates_match_codes_and_adds_auto_calibrate():
    adapter = get("ffuf")
    argv = adapter.build_argv(AdapterJob(["http://10.0.0.5"], {"match_codes": "200,403"}), Limits())
    assert "-ac" in argv
    argv_no_ac = adapter.build_argv(AdapterJob(["http://10.0.0.5"], {"auto_calibrate": False}), Limits())
    assert "-ac" not in argv_no_ac
    with pytest.raises(ValueError, match="match_codes"):
        adapter.build_argv(AdapterJob(["http://10.0.0.5"], {"match_codes": "200,-o"}), Limits())


def test_nuclei_validates_csv_options():
    adapter = get("nuclei")
    for field in ("protocols", "tags", "severity", "ids"):
        with pytest.raises(ValueError, match=field):
            adapter.build_argv(AdapterJob(["http://10.0.0.5"], {field: "-duc,http"}), Limits())


def test_ffuf_supports_api_and_params_wordlists_param_mode_extensions_and_headers():
    assert resolve_wordlist("api-common").name == "api-common.txt"
    assert resolve_wordlist("params-common").name == "params-common.txt"

    adapter = get("ffuf")
    argv_param = adapter.build_argv(
        AdapterJob(["http://10.0.0.5/api/users"], {
            "wordlist": "params-common",
            "mode": "param",
            "headers": {"Cookie": "«secret:cookie.1»"},
        }),
        Limits(),
    )
    assert argv_param[argv_param.index("-u") + 1] == "http://10.0.0.5/api/users?FUZZ=1"
    assert "-H" in argv_param and "Cookie: «secret:cookie.1»" in argv_param

    argv_param_q = adapter.build_argv(
        AdapterJob(["http://10.0.0.5/api/users?page=1"], {"wordlist": "params-common", "mode": "param"}),
        Limits(),
    )
    assert argv_param_q[argv_param_q.index("-u") + 1] == "http://10.0.0.5/api/users?page=1&FUZZ=1"

    argv_ext = adapter.build_argv(
        AdapterJob(["http://10.0.0.5"], {"wordlist": "api-common", "extensions": ".json,.bak"}),
        Limits(),
    )
    assert argv_ext[argv_ext.index("-e") + 1] == ".json,.bak"

    with pytest.raises(ValueError, match="extensions"):
        adapter.build_argv(AdapterJob(["http://10.0.0.5"], {"extensions": "-o"}), Limits())
    with pytest.raises(ValueError, match="header"):
        adapter.build_argv(AdapterJob(["http://10.0.0.5"], {"headers": {"X-Bad": "a\r\nb"}}), Limits())
    with pytest.raises(ValueError, match="header"):
        adapter.build_argv(AdapterJob(["http://10.0.0.5"], {"headers": {"Host": "evil.example"}}), Limits())


def test_quiet_profile_uses_rps_two_without_floor_of_five():
    from autopwn.domain import profile_named

    quiet = Limits(profile_named("quiet"))
    httpx_argv = get("httpx").build_argv(AdapterJob(["http://10.0.0.5"]), quiet)
    assert httpx_argv[httpx_argv.index("-rl") + 1] == "2"

    katana_argv = get("katana").build_argv(AdapterJob(["http://10.0.0.5"]), quiet)
    assert katana_argv[katana_argv.index("-rl") + 1] == "2"
    assert katana_argv[katana_argv.index("-c") + 1] == "1"

    ffuf_argv = get("ffuf").build_argv(AdapterJob(["http://10.0.0.5"]), quiet)
    assert ffuf_argv[ffuf_argv.index("-rate") + 1] == "2"
    assert ffuf_argv[ffuf_argv.index("-t") + 1] == "1"


@pytest.mark.parametrize("bad_proxy", ["-x", "http://p:8080\n-evil", "ftp://proxy:21", "http://p:8080 extra", "http://p:8080\x00"])
@pytest.mark.parametrize("name", ["httpx", "katana", "ffuf"])
def test_web_adapters_reject_invalid_proxy(name, bad_proxy):
    with pytest.raises(ValueError, match="proxy"):
        get(name).build_argv(AdapterJob(["http://10.0.0.5"], {"proxy": bad_proxy}), Limits())


@pytest.mark.parametrize("name", ["httpx", "katana", "ffuf", "tlsx", "subfinder", "dnsx", "gau"])
def test_web_and_passive_adapters_handle_empty_targets_cleanly(name, monkeypatch):
    monkeypatch.setattr(runner, "which", lambda b: f"/usr/bin/{b}")
    adapter = get(name)
    res = adapter.run(AdapterJob([]))
    assert not res.ok and res.error
    with pytest.raises(ValueError, match="target"):
        adapter.build_argv(AdapterJob([]), Limits())


@pytest.mark.parametrize("bad_url", ["ftp://10.0.0.5", "file:///etc/passwd", "10.0.0.5", "http://", "http://10.0.0.5/a b"])
def test_ffuf_fuzz_url_requires_http_or_https(bad_url):
    from autopwn.adapters.ffuf import _fuzz_url

    with pytest.raises(ValueError, match="http"):
        _fuzz_url(bad_url)


def test_ffuf_and_katana_respect_concurrency_and_timeout_overrides():
    from autopwn.domain import profile_named

    custom = Limits(profile_named("balanced"), overrides=(("ffuf", 17.0), ("katana", 19.0)))
    ffuf_argv = get("ffuf").build_argv(AdapterJob(["http://10.0.0.5"]), custom)
    assert ffuf_argv[ffuf_argv.index("-t") + 1] == "2"
    assert ffuf_argv[ffuf_argv.index("-maxtime") + 1] == "17"

    katana_argv = get("katana").build_argv(AdapterJob(["http://10.0.0.5"]), custom)
    assert katana_argv[katana_argv.index("-c") + 1] == "2"
    assert katana_argv[katana_argv.index("-ct") + 1] == "19s"


def test_tlsx_enforces_concurrency_and_rate_cap():
    from autopwn.domain import profile_named

    quiet_argv = get("tlsx").build_argv(AdapterJob(["10.0.0.5:443"]), Limits(profile_named("quiet")))
    assert quiet_argv[quiet_argv.index("-c") + 1] == "1"
    assert quiet_argv[quiet_argv.index("-delay") + 1] == "500ms"

    capped_argv = get("tlsx").build_argv(
        AdapterJob(["10.0.0.5:443"], {"concurrency": 999, "rate_limit": 999}),
        Limits(profile_named("balanced")),
    )
    assert int(capped_argv[capped_argv.index("-c") + 1]) <= 10
    assert "-delay" in capped_argv
