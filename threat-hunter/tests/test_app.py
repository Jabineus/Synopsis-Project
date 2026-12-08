"""Headless UI test of the Streamlit app (offline: Claude toggle switched off)."""

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "app.py")


def test_app_sample_flow_offline():
    at = AppTest.from_file(APP, default_timeout=600).run()
    assert not at.exception
    at.radio[0].set_value("Sample data").run()
    at.toggle[0].set_value(False).run()
    at.button[0].click().run()
    assert not at.exception
    assert any("IOCs" == m.label for m in at.metric)
    assert at.session_state["result"].iocs
