from pathlib import Path

from streamlit.testing.v1 import AppTest


APP_FILE = Path(__file__).resolve().parents[1] / "app.py"


def test_dashboard_renders_upload_form_without_running_analysis() -> None:
    app = AppTest.from_file(str(APP_FILE)).run()

    assert not app.exception
    assert app.title[0].value == "PacketScope"
    assert app.get("file_uploader")
    assert app.button[0].label == "Analyze capture"
    assert any(element.value == "Custom PCAP rules" for element in app.header)


def test_dashboard_reports_missing_capture_file() -> None:
    app = AppTest.from_file(str(APP_FILE)).run()

    app.button[0].click().run()

    assert app.error[0].value == "Choose a capture file before starting analysis."
