import json
import os
import subprocess
import tempfile
from collections.abc import Iterator

from .models import PacketRecord


class ParserError(RuntimeError):
    """Base error for invoking the Rust capture parser."""


class ParserLaunchError(ParserError):
    """The Rust parser process could not be started."""


class ParserExecutionError(ParserError):
    """The Rust parser exited unsuccessfully."""


class ParserOutputError(ParserError):
    """The Rust parser emitted output that violates the JSONL contract."""


class RustPcapParser:
    def __init__(self, executable: str | os.PathLike[str]) -> None:
        self._executable = os.fspath(executable)

    def iter_records(
        self, capture_path: str | os.PathLike[str]
    ) -> Iterator[PacketRecord]:
        command = [self._executable, os.fspath(capture_path)]
        stderr_file = tempfile.TemporaryFile(mode="w+t", encoding="utf-8")
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                text=True,
                encoding="utf-8",
            )
        except OSError as error:
            stderr_file.close()
            raise ParserLaunchError(
                f"could not start Rust parser: {self._executable}"
            ) from error

        try:
            if process.stdout is None:
                raise ParserLaunchError("Rust parser stdout was not available")

            try:
                for line_number, line in enumerate(process.stdout, start=1):
                    if not line.strip():
                        raise ParserOutputError(
                            f"empty parser output on line {line_number}"
                        )
                    try:
                        payload = json.loads(line)
                    except json.JSONDecodeError as error:
                        raise ParserOutputError(
                            f"invalid JSON on parser output line {line_number}"
                        ) from error
                    try:
                        yield PacketRecord.from_json_value(payload)
                    except ValueError as error:
                        raise ParserOutputError(
                            f"invalid parser record on line {line_number}: {error}"
                        ) from error
            except UnicodeDecodeError as error:
                raise ParserOutputError("parser output is not valid UTF-8") from error

            return_code = process.wait()
            stderr_file.seek(0)
            error_output = stderr_file.read().strip()
            if return_code != 0:
                detail = f": {error_output}" if error_output else ""
                raise ParserExecutionError(
                    f"Rust parser exited with status {return_code}{detail}"
                )
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            if process.stdout is not None:
                process.stdout.close()
            stderr_file.close()
