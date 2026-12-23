# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""Validate the entire inline buildspec before provisioning. Run 0.2 in one shell."""
import re
import shlex

import yaml

PHASES = ("install", "pre_build", "build", "post_build")
RESERVED = {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_ENDPOINT_URL"}


def _only(mapping, name, allowed):
    if not isinstance(mapping, dict):
        raise ValueError(f"Expected a mapping for {name}")
    for key in mapping:
        if key not in allowed:
            raise ValueError(f"Unsupported {name}.{key}")
    return mapping


class _Loader(yaml.BaseLoader):
    # Keep unquoted shell words like true, yes and false as strings.
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        if len(result) != len(node.value):
            raise ValueError("Duplicate buildspec key")
        return result


def parse(project):
    source = _only(project["source"], "source", ("type", "buildspec"))
    if source["type"] != "NO_SOURCE":
        raise ValueError("Unsupported source.type, expected NO_SOURCE")
    for field, default in (("cache", "NO_CACHE"), ("artifacts", "NO_ARTIFACTS")):
        if project.get(field) and project[field] != {"type": default}:
            raise ValueError(f"Unsupported {field}")
    if "buildBatchConfig" in project:
        raise ValueError("Unsupported buildBatchConfig")
    for key in ("secondarySources", "secondarySourceVersions", "secondaryArtifacts", "fileSystemLocations",
                "autoRetryLimit", "sourceVersion", "debugSessionEnabled"):
        if project.get(key):
            raise ValueError(f"Unsupported {key}")
    logs = _only(project.get("logsConfig", {}), "logsConfig", ("cloudWatchLogs", "s3Logs"))
    if logs.get("s3Logs", {}).get("status") == "ENABLED":
        raise ValueError("Unsupported logsConfig.s3Logs")
    environment = _only(project["environment"], "environment", (
        "type", "computeType", "image", "privilegedMode", "environmentVariables", "imagePullCredentialsType"))
    if not isinstance(environment.get("privilegedMode", False), bool):
        raise ValueError("Expected boolean privilegedMode")
    if environment.get("imagePullCredentialsType", "CODEBUILD") != "CODEBUILD":
        raise ValueError("Unsupported imagePullCredentialsType")
    raw = source.get("buildspec")
    if not raw:
        raise ValueError("Expected an inline buildspec")
    spec = _only(yaml.load(raw, Loader=_Loader), "buildspec", ("version", "env", "phases"))
    if spec.get("version") != "0.2":
        raise ValueError("Expected buildspec version 0.2")
    env = _only(spec.get("env", {}), "env", ("variables", "shell"))
    shell = env.get("shell", "/bin/sh")
    if shell not in ("/bin/sh", "bash", "/bin/bash", "sh"):
        raise ValueError(f"Unsupported env.shell {shell}")
    variables = env.get("variables", {})
    if not isinstance(variables, dict):
        raise ValueError("Expected env.variables mapping")
    for item in environment.get("environmentVariables", []):
        if item.get("type", "PLAINTEXT") != "PLAINTEXT":
            raise ValueError(f"Unsupported environment variable type {item['type']}")
        variables[item["name"]] = item["value"]
    for name, value in variables.items():
        if (not re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", name) or not isinstance(value, str)
                or name.startswith("CODEBUILD_") or name in RESERVED):
            raise ValueError(f"Invalid or reserved variable {name}")
    phases = _only(spec.get("phases"), "phases", PHASES)
    for name, phase in phases.items():
        _only(phase, name, ("commands", "finally", "on-failure"))
        if phase.get("on-failure", "ABORT") not in ("CONTINUE", "ABORT"):
            raise ValueError(f"Unsupported {name}.on-failure")
        for key in ("commands", "finally"):
            commands = phase.get(key, [])
            if not isinstance(commands, list) or not all(isinstance(c, str) for c in commands):
                raise ValueError(f"Expected a list of strings for {name}.{key}")
    if not any(p.get("commands") or p.get("finally") for p in phases.values()):
        raise ValueError("No commands in buildspec")
    return shell, variables, phases


def script(phases):
    # Keep command output on stdout and control records on a separate Docker stream.
    lines = ['exec 3>&2 2>&1', 'export CODEBUILD_BUILD_SUCCEEDING=1',
             """fail() {
    CODEBUILD_BUILD_SUCCEEDING=0
    phase_failed=1
    echo "FAIL $1 $2 $3" >&3
}"""]
    for name in PHASES:
        phase = phases.get(name, {})
        lines.extend([f"echo {name.upper()} >&3", "phase_failed=0"])
        lines.append("cleanup_phase() { :")
        for index, command in enumerate(phase.get("finally", [])):
            lines.append(f'eval {shlex.quote(command)} || fail finally {index} "$?"')
        lines.append("}")
        for index, command in enumerate(phase.get("commands", [])):
            # exit inside eval ends this shell. Preserve the command status
            # and run the phase cleanup even when normal control cannot resume.
            lines.extend(['if [ "$phase_failed" = 0 ]; then',
                          f"""trap 'rc=$?; if [ "$rc" != 0 ]; then fail commands {index} "$rc"; fi; cleanup_phase; echo DONE >&3' EXIT""",
                          # Not "eval || fail", which would switch off a build's own set -e.
                          f"eval {shlex.quote(command)}", "rc=$?", "trap - EXIT",
                          f'[ "$rc" = 0 ] || fail commands {index} "$rc"', "fi"])
        lines.append("cleanup_phase")
        # post_build runs after a failed build phase unless the buildspec says ABORT.
        if phase.get("on-failure", "CONTINUE" if name == "build" else "ABORT") != "CONTINUE":
            lines.append('if [ "$phase_failed" = 1 ]; then echo DONE >&3; exit 1; fi')
    lines.append("echo DONE >&3")
    return "\n".join(lines)
