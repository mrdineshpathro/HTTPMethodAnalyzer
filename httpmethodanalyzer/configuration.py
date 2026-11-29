"""Reusable YAML scan configuration with strict keys and CLI precedence."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import yaml


class ConfigurationFileError(ValueError):
    """Raised when a reusable YAML configuration is invalid."""


KEY_TO_DEST = {
    "targets_files": "targets_file",
    "verification_methods": "verify",
    "custom_methods": "custom_methods",
    "verify_custom_methods": "verify_custom_methods",
    "allow_unknown_method_verification": "allow_unknown_method_verification",
    "headers": "header",
    "token_file": "token_file",
    "auth_scheme": "auth_scheme",
    "compare_auth": "compare_auth",
    "openapi_file": "openapi",
    "openapi_paths": "openapi_path",
    "cors_origin": "cors_origin",
    "cors_method": "cors_method",
    "repeat": "repeat",
    "proxy": "proxy",
    "timeout": "timeout",
    "insecure": "insecure",
    "ca_bundle": "ca_bundle",
    "follow_redirects": "follow_redirects",
    "allow_cross_host_redirects": "allow_cross_host_redirects",
    "max_redirects": "max_redirects",
    "concurrency": "concurrency",
    "rate_limit": "rate_limit",
    "retries": "retries",
    "retry_backoff": "retry_backoff",
    "progress": "progress",
    "save_baseline": "save_baseline",
    "compare_baseline": "compare_baseline",
    "fail_on_change": "fail_on_change",
    "fail_on": "fail_on",
    "findings_exit_code": "findings_exit_code",
    "json_report": "json_report",
    "csv_report": "csv_report",
    "html_report": "html_report",
    "history_db": "history_db",
    "log_level": "log_level",
    "log_file": "log_file",
    "no_color": "no_color",
}
SPECIAL_KEYS = {"config_version", "targets", "token"}
LIST_DESTS = {
    "targets_file",
    "verify",
    "custom_methods",
    "header",
    "openapi_path",
    "fail_on",
}
BOOLEAN_DESTS = {
    "verify_custom_methods",
    "allow_unknown_method_verification",
    "compare_auth",
    "insecure",
    "follow_redirects",
    "allow_cross_host_redirects",
    "progress",
    "fail_on_change",
    "no_color",
}


def load_yaml_configuration(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigurationFileError(
            f"could not read configuration file: {exc}"
        ) from exc
    except yaml.YAMLError as exc:
        raise ConfigurationFileError(f"configuration is not valid YAML: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigurationFileError("configuration root must be a mapping")
    unknown = sorted(set(data) - set(KEY_TO_DEST) - SPECIAL_KEYS)
    if unknown:
        raise ConfigurationFileError(
            "unknown configuration key(s): " + ", ".join(str(key) for key in unknown)
        )
    version = data.get("config_version", 1)
    if version != 1:
        raise ConfigurationFileError("config_version must be 1")
    if "token" in data:
        raise ConfigurationFileError(
            "tokens must not be stored in YAML; use token_file or --token"
        )
    return data


def _option_was_supplied(action: argparse.Action, argv: list[str]) -> bool:
    for option in action.option_strings:
        if any(
            argument == option or argument.startswith(option + "=") for argument in argv
        ):
            return True
    return False


def _coerce_action_value(
    action: argparse.Action, value: Any, base_directory: Path
) -> Any:
    if action.dest in BOOLEAN_DESTS:
        if not isinstance(value, bool):
            raise ConfigurationFileError(f"{action.dest} must be true or false")
        return value
    if action.dest in LIST_DESTS:
        values = value if isinstance(value, list) else [value]
        if action.dest == "header" and isinstance(value, dict):
            values = [f"{name}: {header_value}" for name, header_value in value.items()]
        converted = [
            action.type(str(item)) if action.type else str(item) for item in values
        ]
        if action.type is Path:
            converted = [
                item if item.is_absolute() else base_directory / item
                for item in converted
            ]
        if action.choices:
            invalid = [item for item in converted if item not in action.choices]
            if invalid:
                raise ConfigurationFileError(
                    f"invalid {action.dest} value(s): {', '.join(map(str, invalid))}"
                )
        return converted
    if isinstance(value, (dict, list)):
        raise ConfigurationFileError(f"{action.dest} must be a scalar value")
    try:
        converted = action.type(str(value)) if action.type else value
    except (argparse.ArgumentTypeError, ValueError, TypeError) as exc:
        raise ConfigurationFileError(f"invalid {action.dest}: {exc}") from exc
    if isinstance(converted, Path) and not converted.is_absolute():
        converted = base_directory / converted
    if action.choices and converted not in action.choices:
        raise ConfigurationFileError(
            f"invalid {action.dest}; choose from {', '.join(map(str, action.choices))}"
        )
    return converted


def apply_yaml_configuration(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    argv: list[str],
    path: Path,
) -> list[str]:
    """Apply YAML only where a command-line option did not explicitly override it."""
    data = load_yaml_configuration(path)
    actions = {action.dest: action for action in parser._actions}
    target_file_action = actions["targets_file"]
    cli_target_scope = args.target is not None or _option_was_supplied(
        target_file_action, argv
    )
    for key, destination in KEY_TO_DEST.items():
        if key not in data:
            continue
        if key == "targets_files" and cli_target_scope:
            continue
        action = actions.get(destination)
        if action is None:
            raise ConfigurationFileError(
                f"configuration key {key} is not supported by this tool version"
            )
        if _option_was_supplied(action, argv):
            continue
        setattr(
            args,
            destination,
            _coerce_action_value(action, data[key], path.parent),
        )

    configured_targets = data.get("targets", [])
    if not isinstance(configured_targets, list) or not all(
        isinstance(target, str) for target in configured_targets
    ):
        raise ConfigurationFileError("targets must be a list of absolute URL strings")
    if cli_target_scope:
        return []
    return list(configured_targets)
