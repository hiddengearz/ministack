# Copyright (c) 2026 MiniStack Contributors. SPDX-License-Identifier: MIT
"""One container per isolated CodeBuild build. Never call the host-socket agent."""
import io
import logging
import tarfile
import threading
import time
from contextlib import closing
from pathlib import Path

from ministack.core import codebuild_runner, container_reaper, tls, vpc_network
from ministack.core.responses import new_uuid
from ministack.core.vpc_gateway import ExecutionRole

logger = logging.getLogger("codebuild")
_ROOT = "/opt/codebuild"
_CA = _ROOT + "/ca.pem"
_TRUST = ("SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "PIP_CERT", "AWS_CA_BUNDLE", "CURL_CA_BUNDLE")

# Only the OCI process and its private /dev see the CA. BuildKit never gets
# a Dockerfile instruction, build argument or change to the root filesystem.
_RUNC = '''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if "run" in args or "create" in args:
    bundle = "."
    for i, arg in enumerate(args):
        if arg in ("--bundle", "-b"):
            bundle = args[i+1]
        elif arg.startswith("--bundle="):
            bundle = arg.split("=", 1)[1]
    path = os.path.join(bundle, "config.json")
    with open(path) as f:
        spec = json.load(f)
    target = "/dev/codebuild-ca.pem"
    spec["mounts"].append(dict(destination=target, type="bind", source="/opt/codebuild/ca.pem",
                               options=["bind", "ro", "nosuid", "noexec", "nodev"]))
    keys = %r
    env = spec["process"]["env"]
    env[:] = [e for e in env if e.partition("=")[0] not in keys] + [k+"="+target for k in keys]
    with open(path, "w") as f:
        json.dump(spec, f)
os.environ["PATH"] = ":".join(p for p in os.environ["PATH"].split(":") if p != "/opt/codebuild/bin")
os.execvp("runc", ["runc", *args])
''' % (_TRUST,)


def _files(container, phases, privileged):
    cert, _ = tls.resolve_tls_material()
    bundle = tls.ca_bundle_path(cert) or tls.public_cert_path(cert)
    if not bundle:
        raise RuntimeError("Cannot prepare the VPC CA bundle")
    files = {"ca.pem": Path(bundle).read_bytes(), "run": codebuild_runner.script(phases).encode()}
    if privileged:
        files["bin/runc"] = _RUNC.encode()
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, data in files.items():
            item = tarfile.TarInfo("opt/codebuild/" + name)
            item.mode = 0o755 if name == "bin/runc" else 0o644
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
    if not container.put_archive("/", archive.getvalue()):
        raise RuntimeError("Cannot copy build files")


def _image(client, env, info, role):
    from ministack.services import ecr
    name = env["image"]
    ref = name
    arch = ecr._DOCKER_ARCHITECTURES.get(info["Architecture"], info["Architecture"])
    if ecr._held_image(name):
        if not ecr.held_image_readable(name, role):
            raise RuntimeError(f"{name}: the repository policy does not allow this account to pull it")
        ref = ecr.load_held_image(client, name, arch)
        if not ref:
            raise RuntimeError(f"{name} unavailable in MiniStack ECR for architecture {arch}")
    try:
        image = client.images.get(ref)
    except Exception as exc:
        if name.startswith("aws/codebuild/"):
            raise RuntimeError(f"Build {name} locally from https://github.com/aws/aws-codebuild-docker-images "
                               f"and tag it {name} before starting this build") from exc
        raise
    if image.attrs["Architecture"] != arch or image.attrs["Os"] != "linux":
        raise RuntimeError(f"{name} is {image.attrs['Os']}/{image.attrs['Architecture']}, expected linux/{arch}")
    return image


def _limits(env, info):
    arm = env["type"] == "ARM_CONTAINER"
    if not arm and env["type"] != "LINUX_CONTAINER":
        raise ValueError(f"Unsupported environment.type {env['type']}")
    sizes = {"SMALL": (2, 4), "MEDIUM": (4, 8), "LARGE": (8, 16),
             "XLARGE": (32, 64) if arm else (36, 72), "2XLARGE": (48, 96) if arm else (72, 144)}
    compute = env["computeType"]
    if compute not in {"BUILD_GENERAL1_" + size for size in sizes}:
        raise ValueError(f"Unsupported computeType {compute}")
    cpu, ram = sizes[compute.split("_")[-1]]
    return dict(nano_cpus=min(info["NCPU"], cpu) * 10**9, mem_limit=min(info["MemTotal"], ram << 30))


def _end(build, status="SUCCEEDED", message=None):
    phase = build["phases"][-1]
    now = int(time.time())
    phase.update(phaseStatus=status, endTime=now, durationInSeconds=now - phase["startTime"])
    if message:
        phase.setdefault("contexts", []).append(dict(statusCode=status, message=message))


def _begin(build, phase):
    previous = build["phases"][-1]
    if "endTime" not in previous:
        _end(build, "FAILED" if previous.get("contexts") else "SUCCEEDED")
    build["currentPhase"] = phase
    build["phases"].append(dict(phaseType=phase, startTime=int(time.time())))


def complete(build, status, message=None):
    if message or "endTime" not in build["phases"][-1]:
        _end(build, status if message else "SUCCEEDED", message)
    _begin(build, "COMPLETED")
    _end(build, status)
    build.update(endTime=int(time.time()), buildStatus=status, buildComplete=True)


class Job:
    def __init__(self, project, build):
        self.project = project
        self.build = build
        self.container = self.workload = self.cancelled = None
        self.done = threading.Event()
        logs = project.get("logsConfig", {}).get("cloudWatchLogs", {})
        self.logging = logs.get("status") != "DISABLED"
        prefix = logs.get("streamName")
        stream = build["id"].split(":")[-1]
        build["logs"].update(groupName=logs.get("groupName") or build["logs"]["groupName"],
                             streamName=f"{prefix}/{stream}" if prefix else stream)

    def stop(self, status="STOPPED"):
        self.cancelled = self.cancelled or status
        box = self.container
        if box:
            try:
                box.kill()
            except Exception:
                logger.debug("Build container already stopped", exc_info=True)
        if status == "STOPPED":
            self.done.wait()

    def _check(self):
        if self.cancelled:
            raise RuntimeError(self.cancelled)

    def run(self):
        from ministack.services import codebuild as cb

        build = self.build
        timer = threading.Timer(cb._timeout_seconds(self.project), self.stop, ("TIMED_OUT",))
        timer.start()
        status, error = "FAULT", None
        try:
            _begin(build, "PROVISIONING")
            shell, variables, phases = codebuild_runner.parse(self.project)
            self.emit = cb._log_sink(build) if self.logging else lambda line: None
            self._provision(cb._get_docker(), variables, phases)
            self._check()
            _begin(build, "DOWNLOAD_SOURCE")
            status = self._execute(shell, phases)
            _begin(build, "UPLOAD_ARTIFACTS")
            _begin(build, "FINALIZING")
        except (Exception, SystemExit) as exc:
            error = str(exc) or type(exc).__name__
            if not self.cancelled:
                logger.exception("Isolated build %s failed", build["id"])
        finally:
            timer.cancel()
            try:
                if self.container:
                    self.container.remove(force=True, v=True)
            except Exception as exc:
                status, error = "FAULT", f"Container cleanup failed: {exc}"
            finally:
                try:
                    if self.workload:
                        self.workload.close()
                except Exception as exc:
                    status, error = "FAULT", f"VPC cleanup failed: {exc}"
                complete(build, self.cancelled or status, self.cancelled or error)
                self.done.set()

    def _provision(self, client, variables, phases):
        from ministack.services import ec2

        if not client:
            raise RuntimeError("Docker unavailable for VPC build")
        build = self.build
        vpc, env = build["vpcConfig"], build["environment"]
        if any(ec2._subnets[s]["VpcId"] != vpc["vpcId"] for s in vpc["subnets"]):
            raise ValueError("Subnet outside vpcConfig.vpcId")
        info = client.info()
        kwargs = _limits(env, info)
        # Refuses another account's role before its name can grant an image pull.
        role = ExecutionRole(build["serviceRole"], build["arn"])
        image = _image(client, env, info, build["serviceRole"])
        config = image.attrs["Config"]
        defaults = dict(pair.split("=", 1) for pair in config.get("Env") or [])
        for key in codebuild_runner.RESERVED:
            if key in defaults:
                raise ValueError(f"Reserved image variable {key}")
        credential = new_uuid()
        labels = container_reaper.own_labels("codebuild")
        self._check()
        workload = self.workload = vpc_network.Workload(
            client, vpc["subnets"], vpc["securityGroupIds"], "CodeBuild " + build["id"], "interface", labels)
        workload.role = role
        workload.metadata.update(_credentials_id=credential, build_role=role)
        build["networkInterface"] = dict(subnetId=workload.eni["SubnetId"],
                                         networkInterfaceId=workload.eni["NetworkInterfaceId"])
        src = "/codebuild/output/src"
        variables.update(CODEBUILD_BUILD_ID=build["id"], CODEBUILD_BUILD_ARN=build["arn"],
                         CODEBUILD_BUILD_IMAGE=env["image"], CODEBUILD_BUILD_NUMBER=str(build["buildNumber"]),
                         CODEBUILD_BUILD_SUCCEEDING="1", CODEBUILD_PROJECT_ARN=self.project["arn"],
                         CODEBUILD_INITIATOR=build["initiator"], CODEBUILD_KMS_KEY_ID=build["encryptionKey"],
                         CODEBUILD_START_TIME=str(build["startTime"] * 1000), CODEBUILD_SRC_DIR=src,
                         AWS_CONTAINER_CREDENTIALS_RELATIVE_URI="/v2/credentials/" + credential)
        variables.update(dict.fromkeys(_TRUST, _CA))
        kwargs.update(labels={**labels, "ministack.codebuild.build": build["id"]}, environment=variables,
                      cgroupns="private", command=["sleep", "infinity"], healthcheck={"test": ["NONE"]})
        workload.configure(kwargs)
        privileged = env.get("privilegedMode", False)
        if privileged:
            variables["PATH"] = _ROOT + "/bin:" + defaults.get("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
            variables["DOCKER_HOST"] = "unix:///var/run/docker.sock"
            from docker.types import Mount
            # The buildspec's root controls this container. A Dockerfile's RUN steps don't, and
            # the inner Docker confines them. Docker's outer seccomp filter would block runc's
            # pivot_root and keyctl, AppArmor its mounts, and no-new-privileges is inherited by
            # RUN steps, where it breaks sudo.
            kwargs.update(cap_add=["SYS_ADMIN", "NET_ADMIN"], cap_drop=[],
                          security_opt=["seccomp=unconfined", "apparmor=unconfined"],
                          mounts=[Mount(target="/var/lib/docker", source="", type="volume")])
            if config.get("Entrypoint") == ["dockerd-entrypoint.sh"]:
                kwargs["command"] = ["dockerd", "--host=unix:///var/run/docker.sock"]
            # Docker supplies a read-only cgroup mount even in a private
            # namespace. DinD creates its init cgroup before starting dockerd.
            if info.get("CgroupVersion") != "2":
                raise RuntimeError("Docker builds require private cgroup v2")
            kwargs["command"] = [*(config.get("Entrypoint") or []), *kwargs["command"]]
            kwargs["entrypoint"] = ["sh", "-ec", """
mount -o bind /proc/sys/net /proc/sys/net
for dir in /sys/fs/cgroup /proc/sys/net; do
    mount -o remount,bind,rw,nosuid,nodev,noexec "$dir" "$dir"
done
exec "$@"
""", "sh"]
        self._check()
        self.container = client.containers.create(image.id, **kwargs)
        if any(m["Type"] != "volume" for m in self.container.attrs["Mounts"]):
            raise RuntimeError("Unexpected non-volume mount in CodeBuild container")
        _files(self.container, phases, privileged)
        self._check()
        self.container.start()
        self._check()
        setup = 'mkdir -p "$CODEBUILD_SRC_DIR"'
        if privileged:
            setup += """
command -v python3 || { echo "Python 3 required for nested TLS"; exit 1; }
runc --version
i=0
until docker info >/dev/null 2>&1; do
    i=$((i+1))
    if [ "$i" -gt 60 ]; then docker info; exit 1; fi
    sleep 1
done"""
        try:
            code, output = self.container.exec_run(["sh", "-ec", setup])
        except Exception as exc:
            code, output = 1, str(exc).encode()
        if code:
            detail = self.container.logs(tail=12) + output
            raise RuntimeError("Build setup failed: " + detail.decode(errors="replace")[-1500:])

    def _execute(self, shell, phases):
        from docker.utils.socket import frames_iter
        _, stream = self.container.exec_run([shell, _ROOT + "/run"], socket=True,
                                            workdir="/codebuild/output/src")
        # docker-py's streaming generator does not close its owning HTTP response.
        with closing(getattr(stream, "_response", stream)):
            return self._read(frames_iter(stream, tty=False), phases)

    def _read(self, frames, phases):
        build = self.build
        status, done, pending, text = "SUCCEEDED", False, b"", b""
        # The build's shell can write control records too. A real build sends a few per command.
        records = 10 + 2 * sum(len(p.get(k, [])) for p in phases.values() for k in ("commands", "finally"))
        for channel, data in frames:
            if channel == 1:
                *lines, text = (text + data).split(b"\n")
                for line in lines:
                    self.emit(line.decode(errors="replace").rstrip("\r"))
                if len(text) > 65536:
                    self.emit(text.decode(errors="replace"))
                    text = b""
            else:
                pending += data
                while b"\n" in pending:
                    raw, pending = pending.split(b"\n", 1)
                    records -= 1
                    if records < 0:
                        raise RuntimeError("Too many build control records")
                    event = raw.decode()
                    if event == "DONE":
                        done = True
                    elif event.startswith("FAIL "):
                        _, key, index, code = event.split()
                        command = phases[build["currentPhase"].lower()][key][int(index)]
                        build["phases"][-1].setdefault("contexts", []).append(dict(
                            statusCode="COMMAND_EXECUTION_ERROR",
                            message=f"Error while executing command: {command}. Reason: exit status {code}"))
                        status = "FAILED"
                    elif event.lower() in codebuild_runner.PHASES:
                        _begin(build, event)
                    else:
                        raise RuntimeError("Unknown build control record " + event[:200])
                if len(pending) > 4096:
                    raise RuntimeError("Build control record too long")
        if text:
            self.emit(text.decode(errors="replace"))
        if not done:
            raise RuntimeError("Build shell exited unexpectedly")
        return status
