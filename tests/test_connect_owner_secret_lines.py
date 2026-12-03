"""`chutes connect` owner-secrets panel: every secret prints as ``name: value``; the
JupyterLab URL hint appears only when 8888 is among the job's declared ports."""

from chutes.entrypoint import confidential


def test_pairs_only_without_a_declared_port_set():
    lines = confidential._owner_secret_lines(
        {"jupyter_token": "tok", "other": "v"}, "10.66.0.1", None
    )
    assert lines == ["jupyter_token: tok", "other: v"]


def test_url_hint_when_8888_is_declared():
    lines = confidential._owner_secret_lines(
        {"jupyter_token": "tok"}, "10.66.0.1", {2202, 8888}
    )
    assert lines == ["jupyter_token: tok", "  http://10.66.0.1:8888/?token=tok"]


def test_no_url_hint_when_8888_is_not_declared():
    lines = confidential._owner_secret_lines(
        {"jupyter_token": "tok"}, "10.66.0.1", {2202}
    )
    assert lines == ["jupyter_token: tok"]
    assert confidential._owner_secret_lines(
        {"jupyter_token": "tok"}, "10.66.0.1", set()
    ) == ["jupyter_token: tok"]


def test_declared_ports_from_job_data():
    assert confidential._job_declared_ports(None) is None
    assert confidential._job_declared_ports({"job_id": "j"}) is None
    assert confidential._job_declared_ports(
        {"ports": [{"port": 8888, "proto": "http"}, {"port": "2202"}, {"bad": 1}, 9000]}
    ) == {8888, 2202, 9000}
