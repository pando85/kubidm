"""Upstream Kanidm (pykanidm) drop-in compatibility: import paths, env vars, config paths and headers"""

import importlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib
from typing import Any, Dict, Optional
import zipfile

import pytest
from pytest_mock import MockerFixture

import kubidm
import kubidm.exceptions
import kubidm.models.group
import kubidm.models.oauth2_rs
import kubidm.models.person
import kubidm.models.service_account
import kubidm.openapi
import kubidm.openapi_codegen
import kubidm.radius
import kubidm.radius.radiusd
import kubidm.radius.utils
import kubidm.tokens
import kubidm.types
import kubidm.utils
import kubidm_openapi_client
import kubidm_openapi_client.api.auth_api
import kubidm_openapi_client.models.entry
from kubidm import KubidmClient
from kubidm.compat import LEGACY_PACKAGES, write_legacy_shim
from kubidm.types import ClientResponse, KubidmClientConfig, RadiusTokenGroup
from kubidm.utils import getenv_compat, load_config, setenv_compat

PYKUBIDM_DIR = Path(__file__).resolve().parents[1]

# every module upstream pykanidm 1.12.x ships
UPSTREAM_KANIDM_MODULES = [
    "kanidm",
    "kanidm.exceptions",
    "kanidm.models",
    "kanidm.models.group",
    "kanidm.models.oauth2_rs",
    "kanidm.models.person",
    "kanidm.models.service_account",
    "kanidm.openapi",
    "kanidm.openapi_codegen",
    "kanidm.radius",
    "kanidm.radius.radiusd",
    "kanidm.radius.utils",
    "kanidm.tokens",
    "kanidm.types",
    "kanidm.utils",
]


def _openapi_client_modules() -> list[str]:
    modules = []
    package_dir = PYKUBIDM_DIR / "kubidm_openapi_client"
    for module_file in sorted(package_dir.rglob("*.py")):
        parts = list(module_file.relative_to(package_dir).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        modules.append(".".join(["kanidm_openapi_client", *parts]))
    return modules


# ---------------------------------------------------------------- import shim


@pytest.mark.parametrize("legacy_name", UPSTREAM_KANIDM_MODULES)
def test_kanidm_module_is_kubidm_module(legacy_name: str) -> None:
    """every upstream kanidm module imports, and is the very same object as the kubidm module"""
    target_name = "kubidm" + legacy_name[len("kanidm") :]
    assert importlib.import_module(legacy_name) is importlib.import_module(target_name)


def test_kanidm_openapi_client_modules_are_kubidm_modules() -> None:
    """every kanidm_openapi_client module imports, and is the same object as the kubidm_openapi_client module"""
    modules = _openapi_client_modules()
    assert len(modules) > 100
    for legacy_name in modules:
        target_name = "kubidm_openapi_client" + legacy_name[len("kanidm_openapi_client") :]
        assert importlib.import_module(legacy_name) is importlib.import_module(target_name), legacy_name


def test_kanidm_object_identity() -> None:
    """upstream Kanidm-prefixed names are aliases of the kubidm objects, not copies"""
    import kanidm
    import kanidm.exceptions
    import kanidm.radius.utils
    import kanidm_openapi_client
    from kanidm import KanidmClient
    from kanidm.exceptions import AuthCredFailed, NoMatchingEntries
    from kanidm.openapi import openapi_client_from_kanidm_client
    from kanidm.types import KanidmClientConfig
    from kanidm_openapi_client.api.auth_api import AuthApi
    from kanidm_openapi_client.models.entry import Entry

    assert kanidm is kubidm
    assert KanidmClient is kubidm.KubidmClient
    assert kanidm.KubidmClient is kubidm.KubidmClient
    assert KanidmClientConfig is kubidm.types.KubidmClientConfig
    assert openapi_client_from_kanidm_client is kubidm.openapi.openapi_client_from_kubidm_client
    assert NoMatchingEntries is kubidm.exceptions.NoMatchingEntries
    assert AuthCredFailed is kubidm.exceptions.AuthCredFailed
    assert kanidm.radius.utils.check_vlan is kubidm.radius.utils.check_vlan
    assert kanidm.K_AUTH_SESSION_ID == kubidm.K_AUTH_SESSION_ID
    assert kanidm_openapi_client is kubidm_openapi_client
    assert AuthApi is kubidm_openapi_client.api.auth_api.AuthApi
    assert Entry is kubidm_openapi_client.models.entry.Entry

    # exceptions raised by kubidm code are caught by upstream-style handlers
    with pytest.raises(NoMatchingEntries):
        raise kubidm.exceptions.NoMatchingEntries("nope")

    client = KanidmClient(uri="https://idm.example.com")
    assert isinstance(client, kubidm.KubidmClient)
    assert isinstance(client.config, KanidmClientConfig)


def test_kanidm_missing_submodule_raises() -> None:
    """the alias finder doesn't invent modules"""
    import kanidm  # noqa: F401

    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("kanidm.does_not_exist")
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("kanidm_openapi_client.models.does_not_exist")


def test_upstream_check_vlan_kwarg() -> None:
    """upstream passes the client as check_vlan(..., kanidm_client=...)"""
    from kanidm.radius.utils import check_vlan

    config = KubidmClientConfig.parse_toml(
        """
    uri='https://idm.example.com'
    radius_groups = [{ spn = "crabz@example.com", "vlan" = 1234 }]
    """
    )
    client = KubidmClient(config=config)
    group = RadiusTokenGroup(spn="crabz@example.com", uuid="crabz")
    assert check_vlan(acc=1, group=group, kanidm_client=client) == 1234
    assert check_vlan(acc=1, group=group, kubidm_client=client) == 1234


@pytest.mark.parametrize("legacy, target", sorted(LEGACY_PACKAGES.items()))
def test_legacy_shim_files_are_up_to_date(tmp_path: Path, legacy: str, target: str) -> None:
    """the checked-in alias packages mirror every kubidm module (regenerate with `uv run python -m kubidm.compat`)"""
    expected_dir = tmp_path / legacy
    write_legacy_shim(PYKUBIDM_DIR / target, expected_dir, package_name=target, legacy_name=legacy)

    def tree(root: Path) -> Dict[str, bytes]:
        return {
            path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file() and "__pycache__" not in path.parts
        }

    actual_dir = PYKUBIDM_DIR / legacy
    assert actual_dir.is_dir() and not actual_dir.is_symlink()
    assert tree(actual_dir) == tree(expected_dir)


def test_pyproject_includes_legacy_packages() -> None:
    """the wheel ships the alias packages"""
    pyproject = tomllib.loads((PYKUBIDM_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    includes = pyproject["tool"]["pdm"]["build"]["includes"]
    for package in ["kubidm", "kubidm_openapi_client", "kanidm", "kanidm_openapi_client"]:
        assert package in includes
    assert pyproject["project"]["scripts"]["kanidm_openapi_codegen"] == "kubidm.openapi_codegen:main"


def test_built_wheel_provides_kanidm(tmp_path: Path) -> None:
    """build the wheel offline and import the legacy names from it (skipped if uv can't build offline)"""
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv not available")
    result = subprocess.run(
        [uv, "build", "--wheel", "--offline", "--quiet", "-o", str(tmp_path / "dist"), str(PYKUBIDM_DIR)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip(f"couldn't build the wheel offline: {result.stderr[-500:]}")
    wheels = list((tmp_path / "dist").glob("*.whl"))
    assert len(wheels) == 1

    site_dir = tmp_path / "site"
    with zipfile.ZipFile(wheels[0]) as wheel:
        names = set(wheel.namelist())
        for required in [
            "kanidm/__init__.py",
            "kanidm/py.typed",
            "kanidm/types.py",
            "kanidm/radius/utils.py",
            "kanidm_openapi_client/__init__.py",
            "kanidm_openapi_client/py.typed",
            "kanidm_openapi_client/models/entry.py",
        ]:
            assert required in names
        wheel.extractall(site_dir)

    script = (
        "import kubidm, kanidm, kanidm.radius.utils, kanidm_openapi_client.models.entry as e;"
        "from kanidm import KanidmClient;"
        "from kanidm.types import KanidmClientConfig;"
        "assert kanidm is kubidm and KanidmClient is kubidm.KubidmClient;"
        "assert kanidm.radius.utils is sys.modules['kubidm.radius.utils'];"
        "assert e is sys.modules['kubidm_openapi_client.models.entry'];"
        "print(kubidm.__file__)"
    )
    env = dict(os.environ, PYTHONPATH=str(site_dir))
    run = subprocess.run(
        [sys.executable, "-c", "import sys;" + script],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=env,
        timeout=120,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip().startswith(str(site_dir))


# ---------------------------------------------------------------- environment variables


def test_getenv_compat_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    """KUBIDM_* wins, KANIDM_* is used when KUBIDM_* is unset, then the default"""
    monkeypatch.delenv("KUBIDM_TEST_COMPAT", raising=False)
    monkeypatch.delenv("KANIDM_TEST_COMPAT", raising=False)
    assert getenv_compat("KUBIDM_TEST_COMPAT") is None
    assert getenv_compat("KUBIDM_TEST_COMPAT", "default") == "default"

    monkeypatch.setenv("KANIDM_TEST_COMPAT", "legacy")
    assert getenv_compat("KUBIDM_TEST_COMPAT", "default") == "legacy"

    monkeypatch.setenv("KUBIDM_TEST_COMPAT", "new")
    assert getenv_compat("KUBIDM_TEST_COMPAT", "default") == "new"

    # set-but-empty still counts as set
    monkeypatch.setenv("KUBIDM_TEST_COMPAT", "")
    assert getenv_compat("KUBIDM_TEST_COMPAT", "default") == ""


def test_setenv_compat_sets_both(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KUBIDM_TEST_COMPAT", raising=False)
    monkeypatch.delenv("KANIDM_TEST_COMPAT", raising=False)
    setenv_compat("KUBIDM_TEST_COMPAT", "value")
    assert os.environ["KUBIDM_TEST_COMPAT"] == "value"
    assert os.environ["KANIDM_TEST_COMPAT"] == "value"


@pytest.mark.parametrize(
    "kubidm_value, kanidm_value, expected",
    [
        (None, None, None),
        (None, "/legacy/config", "/legacy/config"),
        ("/new/config", "/legacy/config", "/new/config"),
        ("/new/config", None, "/new/config"),
    ],
)
def test_radius_config_file_env(
    monkeypatch: pytest.MonkeyPatch,
    kubidm_value: Optional[str],
    kanidm_value: Optional[str],
    expected: Optional[str],
) -> None:
    """the radius module reads KUBIDM_CONFIG_FILE, falling back to KANIDM_CONFIG_FILE"""
    for name, value in [("KUBIDM_CONFIG_FILE", kubidm_value), ("KANIDM_CONFIG_FILE", kanidm_value)]:
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    if expected is None:
        with pytest.raises(KeyError):
            kubidm.radius.utils.config_file_from_env()
    else:
        assert kubidm.radius.utils.config_file_from_env() == expected


def test_radius_check_vlan_reads_legacy_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """check_vlan without a client loads the config named by the legacy KANIDM_CONFIG_FILE"""
    config_file = tmp_path / "radius.toml"
    config_file.write_text(
        """
uri = "https://idm.example.com"
radius_groups = [{ spn = "crabz@example.com", vlan = 4321 }]
""",
        encoding="utf-8",
    )
    monkeypatch.delenv("KUBIDM_CONFIG_FILE", raising=False)
    monkeypatch.setenv("KANIDM_CONFIG_FILE", str(config_file))
    group = RadiusTokenGroup(spn="crabz@example.com", uuid="crabz")
    assert kubidm.radius.utils.check_vlan(1, group) == 4321


def test_radius_instantiate_sets_both_env_vars(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """instantiate exports the config path under both names"""
    config_file = tmp_path / "radius.toml"
    config_file.write_text('uri = "https://idm.example.com"\nauth_token = "token"\n', encoding="utf-8")
    monkeypatch.setattr(kubidm.radius, "CONFIG_PATHS", [str(config_file)])
    monkeypatch.delenv("KUBIDM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KANIDM_CONFIG_FILE", raising=False)
    assert kubidm.radius.instantiate(None) == kubidm.radius.radiusd.RLM_MODULE_OK
    assert os.environ["KUBIDM_CONFIG_FILE"] == config_file.as_posix()
    assert os.environ["KANIDM_CONFIG_FILE"] == config_file.as_posix()


@pytest.mark.parametrize(
    "kubidm_value, kanidm_value, expected",
    [
        (None, None, kubidm.radius.CONTAINER_CONFIG_FILE_PATH),
        (None, "/legacy/radius.toml", "/legacy/radius.toml"),
        ("/new/radius.toml", "/legacy/radius.toml", "/new/radius.toml"),
    ],
)
def test_radius_rlm_config_env(
    monkeypatch: pytest.MonkeyPatch,
    kubidm_value: Optional[str],
    kanidm_value: Optional[str],
    expected: str,
) -> None:
    """KUBIDM_RLM_CONFIG wins over KANIDM_RLM_CONFIG for the first radius config path"""
    for name, value in [("KUBIDM_RLM_CONFIG", kubidm_value), ("KANIDM_RLM_CONFIG", kanidm_value)]:
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    try:
        importlib.reload(kubidm.radius)
        assert kubidm.radius.CONFIG_PATHS[0] == expected
    finally:
        monkeypatch.undo()
        importlib.reload(kubidm.radius)


def test_openapi_codegen_legacy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """codegen options fall back to the KANIDM_* variables"""
    for suffix in ["OPENAPI_SPEC_URL", "OPENAPI_GENERATOR_IMAGE", "OPENAPI_LIBRARY"]:
        monkeypatch.delenv(f"KUBIDM_{suffix}", raising=False)
    monkeypatch.setenv("KANIDM_OPENAPI_SPEC_URL", "https://legacy.example.com/openapi.json")
    monkeypatch.setenv("KANIDM_OPENAPI_GENERATOR_IMAGE", "legacy/image")
    monkeypatch.setenv("KUBIDM_OPENAPI_LIBRARY", "new-library")
    monkeypatch.setenv("KANIDM_OPENAPI_LIBRARY", "legacy-library")
    args = kubidm.openapi_codegen.build_parser().parse_args([])
    assert args.spec_url == "https://legacy.example.com/openapi.json"
    assert args.generator_image == "legacy/image"
    assert args.library == "new-library"


# ---------------------------------------------------------------- configuration paths


def test_radius_config_paths() -> None:
    """kubidm paths first, then every upstream Kanidm path"""
    paths = kubidm.radius.CONFIG_PATHS
    for upstream in ["~/.config/radius.toml", "/etc/kanidm/radius.toml", "../examples/radius.toml", "/data/kanidm"]:
        assert upstream in paths
    assert "/etc/kubidm/radius.toml" in paths
    assert paths.index("/etc/kubidm/radius.toml") < paths.index("/etc/kanidm/radius.toml")
    assert paths.index("/data/kubidm") < paths.index("/data/kanidm")


def test_default_config_path_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """/etc/kubidm/config is preferred, /etc/kanidm/config is used when the former doesn't exist"""
    new_path = tmp_path / "kubidm" / "config"
    legacy_path = tmp_path / "kanidm" / "config"
    monkeypatch.setattr(kubidm.utils, "DEFAULT_CONFIG_PATH", str(new_path))
    monkeypatch.setattr(kubidm.utils, "LEGACY_CONFIG_PATH", str(legacy_path))

    # neither exists: report the kubidm path
    assert kubidm.utils.default_config_path() == new_path
    with pytest.raises(FileNotFoundError, match="kubidm"):
        load_config()

    legacy_path.parent.mkdir()
    legacy_path.write_text('uri = "https://legacy.example.com"\n', encoding="utf-8")
    assert kubidm.utils.default_config_path() == legacy_path
    assert load_config()["uri"] == "https://legacy.example.com"

    new_path.parent.mkdir()
    new_path.write_text('uri = "https://new.example.com"\n', encoding="utf-8")
    assert kubidm.utils.default_config_path() == new_path
    assert load_config()["uri"] == "https://new.example.com"


def test_token_path_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """the legacy kanidm_tokens cache is read and written when kubidm_tokens doesn't exist"""
    new_path = tmp_path / "kubidm_tokens"
    legacy_path = tmp_path / "kanidm_tokens"
    monkeypatch.setattr(kubidm.tokens, "TOKEN_PATH", new_path)
    monkeypatch.setattr(kubidm.tokens, "LEGACY_TOKEN_PATH", legacy_path)

    assert kubidm.tokens.default_token_path() == new_path
    legacy_path.write_text('{"instances": {}}', encoding="utf-8")
    assert kubidm.tokens.default_token_path() == legacy_path
    kubidm.tokens.TokenStore.model_validate({}).load()  # reads the legacy file without error

    # writes go back to the legacy file, so it stays shared with the upstream kanidm CLI
    kubidm.tokens.TokenStore.model_validate({}).save()
    assert not new_path.exists()
    assert "instances" in legacy_path.read_text(encoding="utf-8")

    # once a kubidm token cache exists it takes precedence for reads and writes
    legacy_path.unlink()
    kubidm.tokens.TokenStore.model_validate({}).save()
    assert new_path.exists()
    legacy_path.write_text('{"instances": {}}', encoding="utf-8")
    assert kubidm.tokens.default_token_path() == new_path


def test_upstream_config_fields_accepted() -> None:
    """every field of the upstream KanidmClientConfig is still a KubidmClientConfig field"""
    upstream_fields = {
        "uri",
        "auth_token",
        "verify_hostnames",
        "verify_certificate",
        "ca_path",
        "verify_ca",
        "username",
        "password",
        "radius_cert_path",
        "radius_key_path",
        "radius_ca_path",
        "radius_ca_dir",
        "radius_required_groups",
        "radius_default_vlan",
        "radius_groups",
        "radius_clients",
        "connect_timeout",
    }
    assert upstream_fields <= set(KubidmClientConfig.model_fields)


# ---------------------------------------------------------------- HTTP headers


@pytest.mark.parametrize(
    "headers, expected",
    [
        ({"X-KUBIDM-AUTH-SESSION-ID": "new"}, "new"),
        ({"x-kanidm-auth-session-id": "legacy"}, "legacy"),
        ({"X-KANIDM-AUTH-SESSION-ID": "legacy", "X-KUBIDM-AUTH-SESSION-ID": "new"}, "new"),
        ({}, None),
    ],
)
def test_session_id_header(headers: Dict[str, Any], expected: Optional[str]) -> None:
    assert KubidmClient._session_id_header(headers) == expected


@pytest.mark.parametrize("header_name", ["x-kubidm-auth-session-id", "x-kanidm-auth-session-id"])
async def test_auth_begin_accepts_either_session_header(mocker: MockerFixture, header_name: str) -> None:
    """auth_begin takes the session ID from either header and exposes it under both names"""
    client = KubidmClient(uri="https://idm.example.com")
    response = ClientResponse[Any](
        content="{}",
        data={"state": {"continue": ["password"]}},
        headers={header_name: "session-123"},
        status_code=200,
    )
    post = mocker.patch.object(client, "_auth_post_compat", return_value=response)
    result = await client.auth_begin(method="password", sessionid="init-session")

    # the request still uses the kubidm header
    assert post.call_args.kwargs["headers"] == {kubidm.K_AUTH_SESSION_ID: "init-session"}
    assert result.data is not None
    assert result.data["sessionid"] == "session-123"
    assert result.headers[kubidm.K_AUTH_SESSION_ID] == "session-123"
    assert result.headers[kubidm.K_AUTH_SESSION_ID_LEGACY] == "session-123"


@pytest.mark.parametrize("header_name", ["x-kubidm-opid", "x-kanidm-opid"])
async def test_radius_token_not_found_reads_either_opid(mocker: MockerFixture, header_name: str) -> None:
    client = KubidmClient(uri="https://idm.example.com")
    response = ClientResponse[Any](content=None, data=None, headers={header_name: "opid-42"}, status_code=404)
    mocker.patch.object(client, "_openapi_call_to_client_response", return_value=response)
    mocker.patch("kubidm.AccountApi")
    with pytest.raises(kubidm.exceptions.NoMatchingEntries, match="opid-42"):
        await client.get_radius_token("someone")
