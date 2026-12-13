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


def test_dashboard_adds_suricata_signature_and_offers_jsonl_export() -> None:
    app = AppTest.from_file(str(APP_FILE)).run()
    rule_editor = next(widget for widget in app.text_area if widget.label == "Rule")
    rule_editor.set_value(
        'alert http $HOME_NET any -> $EXTERNAL_NET any '
        '(msg:"Example"; flow: to_server,established; content:"/sample"; '
        'nocase; http_uri; sid:1000001; rev:1;)'
    )
    add_button = next(button for button in app.button if button.label == "Add signature")

    app = add_button.click().run()

    assert not app.exception
    assert any("Added 1 signature" in success.value for success in app.success)
    assert any(
        button.label == "Download parsed rules JSONL"
        for button in app.get("download_button")
    )
