import pytest

from arcane_mcp.config import ConfigError, load_settings


def test_defaults():
    s = load_settings({"ARCANE_URL": "https://arcane.lan", "ARCANE_API_KEY": "k" * 10})
    assert (s.default_env, s.host, s.port, s.readonly) == ("0", "0.0.0.0", 8080, False)
    assert (s.max_output_chars, s.default_timeout_s, s.long_timeout_s) == (40000, 120, 1800)
    assert s.auth_token is None


@pytest.mark.parametrize(
    "env,msg",
    [
        ({}, "ARCANE_URL"),
        ({"ARCANE_URL": "arcane.lan", "ARCANE_API_KEY": "k"}, "http"),
        ({"ARCANE_URL": "http://a"}, "ARCANE_API_KEY"),
        ({"ARCANE_URL": "http://a", "ARCANE_API_KEY": "k", "MCP_PORT": "abc"}, "integer"),
        ({"ARCANE_URL": "http://a", "ARCANE_API_KEY": "k", "LONG_TIMEOUT_S": "0"}, "positive"),
        ({"ARCANE_URL": "https://docker.example.com/dashboard", "ARCANE_API_KEY": "k"}, "web UI path"),
        ({"ARCANE_URL": "https://docker.example.com/dashboard/", "ARCANE_API_KEY": "k"}, "web UI path"),
    ],
)
def test_invalid(env, msg):
    with pytest.raises(ConfigError, match=msg):
        load_settings(env)


@pytest.mark.parametrize("value,expected", [("true", True), ("1", True), ("TRUE", True), ("false", False), ("", False)])
def test_readonly_parsing(value, expected):
    s = load_settings({"ARCANE_URL": "http://a", "ARCANE_API_KEY": "k", "ARCANE_MCP_READONLY": value})
    assert s.readonly is expected


def test_api_key_file(tmp_path):
    f = tmp_path / "key"
    f.write_text("arc_from_file\n")
    s = load_settings({"ARCANE_URL": "http://a", "ARCANE_API_KEY_FILE": str(f)})
    assert s.arcane_api_key == "arc_from_file"


def test_logs_settings():
    base = {"ARCANE_URL": "http://a", "ARCANE_API_KEY": "k"}
    s = load_settings(base)
    assert s.logs_enabled is True and s.logs_exclude == ()
    s = load_settings({**base, "LOGS_ENABLED": "false", "LOGS_EXCLUDE": " Vaultwarden, oauth2-proxy ,"})
    assert s.logs_enabled is False and s.logs_exclude == ("vaultwarden", "oauth2-proxy")


def test_approval_forms_default_off_until_the_known_issue_is_fixed():
    base = {"ARCANE_URL": "http://a", "ARCANE_API_KEY": "k"}
    assert load_settings(base).approval_forms == "off"
    assert load_settings({**base, "APPROVAL_FORMS": ""}).approval_forms == "off"
    assert load_settings({**base, "APPROVAL_FORMS": "Auto"}).approval_forms == "auto"


def test_env_fill_forms_is_separate_from_approval_forms():
    base = {"ARCANE_URL": "http://a", "ARCANE_API_KEY": "k"}
    s = load_settings(base)
    assert (s.approval_forms, s.env_fill_forms) == ("off", "auto")
    assert load_settings({**base, "ENV_FILL_FORMS": "OFF"}).env_fill_forms == "off"
    with pytest.raises(ConfigError, match="ENV_FILL_FORMS"):
        load_settings({**base, "ENV_FILL_FORMS": "sometimes"})


# --- Dual mode (MCP_AUTH_TOKEN_WITH_ACCESS) ------------------------------------------------------------

ACCESS = {"ARCANE_URL": "http://a", "ARCANE_API_KEY": "k", "CF_ACCESS_TEAM_DOMAIN": "myteam",
          "CF_ACCESS_AUD": "a" * 64}
GOOD_TOKEN = "f" * 40  # placeholder-shaped test value, long enough to pass the checks


def test_dual_mode_is_off_by_default_and_access_ignores_short_tokens_as_before():
    s = load_settings({**ACCESS, "MCP_AUTH_TOKEN": "short"})  # unchanged: not checked when it isn't used
    assert (s.auth_token_with_access, s.auth_token_user, s.auth_token_readonly, s.dual_auth) == (
        False, "bearer-token", False, False)


def test_dual_mode_settings():
    s = load_settings({**ACCESS, "MCP_AUTH_TOKEN": GOOD_TOKEN, "MCP_AUTH_TOKEN_WITH_ACCESS": "true",
                       "MCP_AUTH_TOKEN_USER": "hermes", "MCP_AUTH_TOKEN_READONLY": "true"})
    assert s.dual_auth and s.auth_token_user == "hermes" and s.auth_token_readonly and not s.readonly
    assert GOOD_TOKEN not in repr(s)


@pytest.mark.parametrize("env,msg", [
    ({"ARCANE_URL": "http://a", "ARCANE_API_KEY": "k", "MCP_AUTH_TOKEN": GOOD_TOKEN,
      "MCP_AUTH_TOKEN_WITH_ACCESS": "true"}, "needs Cloudflare Access"),
    ({**ACCESS, "MCP_AUTH_TOKEN_WITH_ACCESS": "true"}, "needs MCP_AUTH_TOKEN"),
    ({**ACCESS, "MCP_AUTH_TOKEN_WITH_ACCESS": "true", "MCP_AUTH_TOKEN": "tooshort"}, "at least"),
    ({**ACCESS, "MCP_AUTH_TOKEN_WITH_ACCESS": "true", "MCP_AUTH_TOKEN": "replace_with_a_long_random_string"},
     "placeholder"),
    ({**ACCESS, "MCP_AUTH_TOKEN_WITH_ACCESS": "true", "MCP_AUTH_TOKEN": "changeme"}, "placeholder"),
    ({**ACCESS, "MCP_AUTH_TOKEN_WITH_ACCESS": "true", "MCP_AUTH_TOKEN": GOOD_TOKEN,
      "MCP_AUTH_TOKEN_USER": "hermes@example.com"}, "MCP_AUTH_TOKEN_USER"),
])
def test_dual_mode_config_errors(env, msg):
    with pytest.raises(ConfigError, match=msg):
        load_settings(env)


def test_dual_mode_options_without_the_flag_warn_and_do_nothing(caplog):
    with caplog.at_level("WARNING", logger="arcane_mcp"):
        s = load_settings({**ACCESS, "MCP_AUTH_TOKEN": GOOD_TOKEN, "MCP_AUTH_TOKEN_USER": "hermes",
                           "MCP_AUTH_TOKEN_READONLY": "true"})
    assert not s.dual_auth and not s.auth_token_readonly
    assert "MCP_AUTH_TOKEN_WITH_ACCESS" in caplog.text and GOOD_TOKEN not in caplog.text
