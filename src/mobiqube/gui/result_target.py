"""Identify the target of a displayed workspace report."""
import os
from pathlib import Path


def target_path(value: str) -> str:
    if not value.strip():
        return ""
    try:
        return str(Path(value.strip()).resolve())
    except (OSError, ValueError, RuntimeError):
        return ""


def same_target(left: str, right: str) -> bool:
    return bool(left and right and os.path.normcase(left) == os.path.normcase(right))


def update_result_notice(label, result: str, current: str, has_report: bool) -> None:
    label.setVisible(has_report)
    if has_report:
        message = f"Displayed report: {result}" if result else "Displayed report: target unknown"
        if result and not same_target(result, target_path(current)):
            message += " (different from the current target)"
        label.setText(message)
