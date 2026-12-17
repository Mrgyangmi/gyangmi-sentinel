"""Source key handling of the `ship` command (no network needed)."""

import pytest

from app.cli import main, resolve_source_key

VALID = "gsk_" + "A" * 32


def test_key_from_option_wins(monkeypatch):
    monkeypatch.setenv("SENTINEL_SOURCE_KEY", "gsk_" + "B" * 32)
    assert resolve_source_key(VALID) == VALID


def test_key_from_environment(monkeypatch):
    monkeypatch.setenv("SENTINEL_SOURCE_KEY", f"  {VALID}\n")
    assert resolve_source_key(None) == VALID


@pytest.mark.parametrize("bad", ["gsk_...", "gsk_", "PASTE_THE_KEY_HERE", "gsk_abc"])
def test_placeholders_are_rejected(bad):
    with pytest.raises(ValueError, match="starts with gsk_"):
        resolve_source_key(bad)


def test_missing_key_without_terminal(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("SENTINEL_SOURCE_KEY", raising=False)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    sample = tmp_path / "a.log"
    sample.write_text("Dec 12 10:00:00 host sshd[1]: test\n")
    assert main(["ship", str(sample)]) == 2
    assert "SENTINEL_SOURCE_KEY" in capsys.readouterr().err


def test_only_http_urls_are_used(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("SENTINEL_SOURCE_KEY", VALID)
    sample = tmp_path / "a.log"
    sample.write_text("Dec 12 10:00:00 host sshd[1]: test\n")
    assert main(["ship", "--url", "file:///etc/passwd", str(sample)]) == 2
    assert "http://" in capsys.readouterr().err
