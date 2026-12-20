"""Tests for deployment-time Linux native target building."""
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import native_build  # noqa: E402


@pytest.fixture
def linux_builder(monkeypatch, tmp_path):
    outputs = (tmp_path / "build" / "libappmon.so", tmp_path / "build" / "leaky_target")
    monkeypatch.setattr(native_build.sys, "platform", "linux")
    monkeypatch.setattr(native_build, "LINUX_OUTPUTS", outputs)
    monkeypatch.setattr(native_build, "_INITIALIZED", False)
    monkeypatch.setattr(native_build, "_BUILD_INPUT_SIGNATURE", None)
    monkeypatch.setattr(native_build, "BUILD_INPUTS", ())
    monkeypatch.setattr(native_build.os, "access", lambda path, mode: True)
    return outputs


def write_valid_outputs(outputs):
    outputs[0].parent.mkdir(parents=True, exist_ok=True)
    outputs[0].write_bytes(b"\x7fELFshared-library")
    outputs[1].write_bytes(b"\x7fELFexecutable")


def test_build_is_linux_only(monkeypatch):
    monkeypatch.setattr(native_build.sys, "platform", "win32")
    monkeypatch.setattr(
        native_build.subprocess, "run",
        lambda *args, **kwargs: pytest.fail("build should not run on Windows"),
    )

    native_build.ensure_linux_native_components()


def test_make_checks_freshness_once_and_valid_outputs_are_reused(
        monkeypatch, linux_builder):
    outputs = linux_builder
    write_valid_outputs(outputs)
    calls = []

    def make(command, cwd, **kwargs):
        calls.append((command, cwd, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(native_build.subprocess, "run", make)

    native_build.ensure_linux_native_components()
    native_build.ensure_linux_native_components()

    assert len(calls) == 1
    assert calls[0][0:2] == (["make", "all"], native_build.ROOT)
    assert calls[0][2]["timeout"] == 180


def test_changed_build_input_triggers_freshness_check(monkeypatch, linux_builder, tmp_path):
    outputs = linux_builder
    write_valid_outputs(outputs)
    source = tmp_path / "source.c"
    source.write_text("initial")
    monkeypatch.setattr(native_build, "BUILD_INPUTS", (source,))
    calls = []
    monkeypatch.setattr(
        native_build.subprocess, "run",
        lambda command, **kwargs: (
            calls.append(command),
            subprocess.CompletedProcess(command, 0, stdout="", stderr=""),
        )[1],
    )

    native_build.ensure_linux_native_components()
    source.write_text("source changed")
    native_build.ensure_linux_native_components()

    assert calls == [["make", "all"], ["make", "all"]]


@pytest.mark.parametrize("missing_index", [0, 1], ids=["shared-library", "demo"])
def test_missing_output_triggers_make(monkeypatch, linux_builder, missing_index):
    outputs = linux_builder
    write_valid_outputs(outputs)
    outputs[missing_index].unlink()
    calls = []

    def make(command, cwd, **kwargs):
        calls.append(command)
        write_valid_outputs(outputs)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(native_build.subprocess, "run", make)

    native_build.ensure_linux_native_components()

    assert calls == [["make", "all"]]
    assert native_build._outputs_are_valid()


@pytest.mark.parametrize(
    ("invalid_output", "contents", "executable", "message"),
    [
        (0, b"", True, "libappmon.so"),
        (0, b"not an ELF", True, "valid Linux ELF"),
        (1, b"\x7fELFtarget", False, "not executable"),
        (1, b"not an ELF", True, "valid Linux ELF"),
    ],
)
def test_invalid_outputs_are_rejected_after_make(
        monkeypatch, linux_builder, invalid_output, contents, executable, message):
    outputs = linux_builder
    write_valid_outputs(outputs)
    outputs[invalid_output].write_bytes(contents)
    monkeypatch.setattr(
        native_build.os, "access",
        lambda path, mode: executable if path == outputs[1] else True,
    )
    calls = []
    monkeypatch.setattr(
        native_build.subprocess, "run",
        lambda command, **kwargs: (
            calls.append(command),
            subprocess.CompletedProcess(command, 0, stdout="", stderr=""),
        )[1],
    )

    with pytest.raises(native_build.NativeBuildError, match=message):
        native_build.ensure_linux_native_components()
    assert calls == [["make", "all"]]


def test_build_failure_is_reported(monkeypatch, linux_builder):
    monkeypatch.setattr(
        native_build.subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 2, stdout="", stderr="compiler error"),
    )

    with pytest.raises(native_build.NativeBuildError, match="compiler error"):
        native_build.ensure_linux_native_components()


def test_missing_output_after_make_is_reported(monkeypatch, linux_builder):
    monkeypatch.setattr(
        native_build.subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""),
    )

    with pytest.raises(native_build.NativeBuildError, match="valid required output"):
        native_build.ensure_linux_native_components()


def test_directory_is_not_accepted_as_output(monkeypatch, linux_builder):
    outputs = linux_builder
    outputs[0].mkdir(parents=True)
    outputs[1].parent.mkdir(parents=True, exist_ok=True)
    outputs[1].write_bytes(b"\x7fELFexecutable")
    monkeypatch.setattr(
        native_build.subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""),
    )

    with pytest.raises(native_build.NativeBuildError, match="libappmon.so"):
        native_build.ensure_linux_native_components()
