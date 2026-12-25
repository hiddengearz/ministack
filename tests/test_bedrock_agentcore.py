"""Amazon Bedrock AgentCore emulator tests.

Covers the v1 surface: agent-runtime CRUD, runtime-endpoint CRUD,
InvokeAgentRuntime (deterministic echo), region isolation, and validation.
"""
import asyncio
import base64
import datetime
import json
import os
import re
import subprocess
import sys
import threading
import time
import types
import urllib.request
import uuid as _uuid_mod
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import boto3
import pytest
from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.utils import parse_timestamp

from ministack.core.responses import StreamingResponse
from ministack.services import bedrock_agentcore as agentcore

ENDPOINT = os.environ.get("MINISTACK_ENDPOINT", "http://localhost:4566")

_ARTIFACT = {"containerConfiguration": {"containerUri": "0.dkr.ecr.us-east-1.amazonaws.com/agent:latest"}}
_ROLE = "arn:aws:iam::000000000000:role/agentcore"
_NET = {"networkMode": "PUBLIC"}
_AUTH_ENABLED = os.environ.get("AUTH", "").lower() == "true"


def _client(service, region="us-east-1", access_key="test"):
    return boto3.client(
        service,
        endpoint_url=ENDPOINT,
        aws_access_key_id=access_key,
        aws_secret_access_key="test",
        region_name=region,
        config=Config(region_name=region, retries={"mode": "standard"}),
    )


_CODE_ARTIFACT = {"codeConfiguration": {
    "code": {"s3": {"bucket": "agent-code", "prefix": "agent.zip"}},
    "runtime": "PYTHON_3_12", "entryPoint": ["main.py"]}}


def _create(ctl, name, artifact=_ARTIFACT):
    return ctl.create_agent_runtime(
        agentRuntimeName=name, agentRuntimeArtifact=artifact,
        roleArn=_ROLE, networkConfiguration=_NET,
    )


def _collect_pages(operation, result_key, **request):
    items = []
    token = None
    while True:
        if token:
            request["nextToken"] = token
        page = operation(**request)
        items.extend(page[result_key])
        token = page.get("nextToken")
        if not token:
            return items


def test_agentcore_runtime_lifecycle():
    ctl = _client("bedrock-agentcore-control")
    name = f"rt_{_uuid_mod.uuid4().hex[:8]}"
    created = _create(ctl, name)
    rid = created["agentRuntimeId"]
    assert created["status"] == "CREATING"
    assert created["agentRuntimeVersion"] == "1"
    assert created["agentRuntimeArn"] == f"arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/{rid}"
    assert created["workloadIdentityDetails"]["workloadIdentityArn"]
    try:
        got = ctl.get_agent_runtime(agentRuntimeId=rid)
        assert got["status"] == "READY"
        assert got["agentRuntimeName"] == name
        assert got["roleArn"] == _ROLE

        ids = [r["agentRuntimeId"] for r in ctl.list_agent_runtimes()["agentRuntimes"]]
        assert rid in ids

        updated = ctl.update_agent_runtime(
            agentRuntimeId=rid, agentRuntimeArtifact=_CODE_ARTIFACT,
            roleArn=_ROLE, networkConfiguration=_NET,
        )
        assert updated["agentRuntimeVersion"] == "2"
        assert updated["status"] == "UPDATING"
        assert updated["agentRuntimeArn"] == created["agentRuntimeArn"]
        default = ctl.get_agent_runtime_endpoint(agentRuntimeId=rid, endpointName="DEFAULT")
        assert (default["liveVersion"], default["targetVersion"]) == ("2", "2")
        assert ctl.get_agent_runtime(agentRuntimeId=rid)["agentRuntimeVersion"] == "2"
        assert ctl.get_agent_runtime(agentRuntimeId=rid, agentRuntimeVersion="1")[
            "agentRuntimeArtifact"
        ] == _ARTIFACT
        assert ctl.get_agent_runtime(agentRuntimeId=rid, agentRuntimeVersion="2")[
            "agentRuntimeArtifact"
        ] == _CODE_ARTIFACT

        first_page = ctl.list_agent_runtime_versions(
            agentRuntimeId=rid, maxResults=1
        )
        assert first_page["agentRuntimes"][0]["agentRuntimeVersion"] == "2"
        second_page = ctl.list_agent_runtime_versions(
            agentRuntimeId=rid, maxResults=1, nextToken=first_page["nextToken"]
        )
        assert second_page["agentRuntimes"][0]["agentRuntimeVersion"] == "1"
    finally:
        deleted = ctl.delete_agent_runtime(agentRuntimeId=rid)
        assert deleted["status"] == "DELETING"

    with pytest.raises(ClientError) as exc:
        ctl.get_agent_runtime(agentRuntimeId=rid)
    assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"


def test_agentcore_runtime_and_endpoint_lists_paginate():
    ctl = _client("bedrock-agentcore-control")
    suffix = _uuid_mod.uuid4().hex[:8]
    runtimes = []
    try:
        for index in range(2):
            runtime = _create(ctl, f"page_{suffix}_{index}")
            runtimes.append(runtime["agentRuntimeId"])

        endpoint_names = [f"ep_{suffix}_{index}" for index in range(2)]
        for name in endpoint_names:
            ctl.create_agent_runtime_endpoint(
                agentRuntimeId=runtimes[0], name=name,
            )

        assert ctl.list_agent_runtimes(maxResults=1).get("nextToken")
        assert ctl.list_agent_runtime_endpoints(
            agentRuntimeId=runtimes[0], maxResults=1,
        ).get("nextToken")

        listed_runtimes = _collect_pages(
            ctl.list_agent_runtimes, "agentRuntimes", maxResults=1,
        )
        listed_runtime_ids = [
            runtime["agentRuntimeId"] for runtime in listed_runtimes
        ]
        assert len(listed_runtime_ids) == len(set(listed_runtime_ids))
        assert set(runtimes).issubset(listed_runtime_ids)

        listed_endpoints = _collect_pages(
            ctl.list_agent_runtime_endpoints,
            "runtimeEndpoints", agentRuntimeId=runtimes[0], maxResults=1,
        )
        listed_endpoint_names = [endpoint["name"] for endpoint in listed_endpoints]
        assert sorted(listed_endpoint_names) == sorted(["DEFAULT", *endpoint_names])
    finally:
        for runtime_id in runtimes:
            ctl.delete_agent_runtime(agentRuntimeId=runtime_id)


@pytest.mark.parametrize("query_params", [
    {"maxResults": ["0"]},
    {"maxResults": ["101"]},
    {"maxResults": ["invalid"]},
    {"nextToken": ["invalid!"]},
    {"nextToken": ["//8"]},
])
def test_agentcore_list_pagination_rejects_invalid_query(query_params):
    status, _, _ = asyncio.run(agentcore.handle_request(
        "POST", "/runtimes", {}, b"", query_params,
    ))
    assert status == 400
def test_agentcore_invocation_uses_endpoint_version(monkeypatch):
    runtime_id = None
    observed_runtimes = []

    def capture(runtime, headers, body):
        observed_runtimes.append(runtime)
        return 200, {"Content-Type": "application/json"}, b"{}"

    monkeypatch.setattr(agentcore, "_invoke_agent_runtime_in_owner", capture)
    monkeypatch.setattr(agentcore, "_resource_policy_allows_invocation", lambda *args: True)

    with agentcore.request_scope("000000000000", "us-east-1"):
        status, _, payload = agentcore._create_agent_runtime(json.dumps({
            "agentRuntimeName": f"version_{_uuid_mod.uuid4().hex[:8]}",
            "agentRuntimeArtifact": _CODE_ARTIFACT,
            "roleArn": _ROLE,
            "networkConfiguration": _NET,
        }).encode())
        assert status == 200
        runtime = json.loads(payload)
        runtime_id = runtime["agentRuntimeId"]
        arn = runtime["agentRuntimeArn"]
        try:
            status, _, _ = agentcore._create_agent_runtime_endpoint(
                runtime_id, json.dumps({"name": "prod", "agentRuntimeVersion": "1"}).encode()
            )
            assert status == 200
            status, _, _ = agentcore._update_agent_runtime(runtime_id, json.dumps({
                "agentRuntimeArtifact": _ARTIFACT,
                "roleArn": _ROLE,
                "networkConfiguration": _NET,
            }).encode())
            assert status == 200

            status, _, v1_payload = asyncio.run(agentcore.handle_request(
                "GET", f"/runtimes/{runtime_id}", {}, b"", {"version": ["1"]}
            ))
            assert status == 200
            assert json.loads(v1_payload)["agentRuntimeArtifact"] == _CODE_ARTIFACT

            status, _, first_payload = asyncio.run(agentcore.handle_request(
                "POST", f"/runtimes/{runtime_id}/versions", {}, b"",
                {"maxResults": ["1"]},
            ))
            first_page = json.loads(first_payload)
            assert status == 200
            assert first_page["agentRuntimes"][0]["agentRuntimeVersion"] == "2"
            status, _, second_payload = asyncio.run(agentcore.handle_request(
                "POST", f"/runtimes/{runtime_id}/versions", {}, b"",
                {"maxResults": ["1"], "nextToken": [first_page["nextToken"]]},
            ))
            second_page = json.loads(second_payload)
            assert status == 200
            assert second_page["agentRuntimes"][0]["agentRuntimeVersion"] == "1"

            agentcore._invoke_agent_runtime(arn, {}, b"{}", {"qualifier": ["prod"]})
            agentcore._invoke_agent_runtime(arn, {}, b"{}", {})
            assert [item["agentRuntimeVersion"] for item in observed_runtimes] == ["1", "2"]
            assert observed_runtimes[0]["agentRuntimeArtifact"] == _CODE_ARTIFACT
            assert observed_runtimes[1]["agentRuntimeArtifact"] == _ARTIFACT

            status, _, _ = agentcore._update_agent_runtime_endpoint(
                runtime_id, "prod", json.dumps({"agentRuntimeVersion": "2"}).encode()
            )
            assert status == 200
            agentcore._invoke_agent_runtime(arn, {}, b"{}", {"qualifier": ["prod"]})
            assert [item["agentRuntimeVersion"] for item in observed_runtimes] == ["1", "2", "2"]
            assert observed_runtimes[-1]["agentRuntimeArtifact"] == _ARTIFACT
        finally:
            agentcore._delete_agent_runtime(runtime_id)


def test_agentcore_version_errors_and_state_restore():
    original_state = agentcore.get_state()
    runtime_id = None
    try:
        with agentcore.request_scope("000000000000", "us-east-1"):
            status, _, payload = agentcore._create_agent_runtime(json.dumps({
                "agentRuntimeName": f"restore_{_uuid_mod.uuid4().hex[:8]}",
                "agentRuntimeArtifact": _CODE_ARTIFACT,
                "roleArn": _ROLE,
                "networkConfiguration": _NET,
            }).encode())
            assert status == 200
            runtime_id = json.loads(payload)["agentRuntimeId"]
            status, _, _ = agentcore._update_agent_runtime(runtime_id, json.dumps({
                "agentRuntimeArtifact": _ARTIFACT,
                "roleArn": _ROLE,
                "networkConfiguration": _NET,
            }).encode())
            assert status == 200

            saved_state = agentcore.get_state()
            agentcore.load_persisted_state(saved_state)
            status, _, versions_payload = agentcore._list_agent_runtime_versions(runtime_id, {})
            assert status == 200
            assert [item["agentRuntimeVersion"] for item in json.loads(versions_payload)[
                "agentRuntimes"
            ]] == ["2", "1"]

            legacy_state = agentcore.get_state()
            legacy_runtime = legacy_state["runtimes"].get_scoped(
                "000000000000", "us-east-1", runtime_id
            )
            legacy_runtime.pop("_versions")
            agentcore.load_persisted_state(legacy_state)
            status, _, versions_payload = agentcore._list_agent_runtime_versions(runtime_id, {})
            assert status == 200
            versions = json.loads(versions_payload)["agentRuntimes"]
            assert [item["agentRuntimeVersion"] for item in versions] == ["2"]

            status, _, _ = agentcore._get_agent_runtime(runtime_id, {"version": ["99"]})
            assert status == 404
            status, _, _ = agentcore._create_agent_runtime_endpoint(
                runtime_id, json.dumps({"name": "missing", "agentRuntimeVersion": "99"}).encode()
            )
            assert status == 400
            _, error = agentcore._paginate_agentcore_results([], {"maxResults": ["101"]})
            assert error[0] == 400
            _, error = agentcore._paginate_agentcore_results([], {"nextToken": ["invalid!"]})
            assert error[0] == 400
    finally:
        if runtime_id is not None:
            with agentcore.request_scope("000000000000", "us-east-1"):
                agentcore._delete_agent_runtime(runtime_id)
        agentcore.load_persisted_state(original_state)


def test_agentcore_endpoint_lifecycle():
    ctl = _client("bedrock-agentcore-control")
    name = f"rt_{_uuid_mod.uuid4().hex[:8]}"
    rid = _create(ctl, name)["agentRuntimeId"]
    try:
        ep = ctl.create_agent_runtime_endpoint(
            agentRuntimeId=rid, name="prod", agentRuntimeVersion="1"
        )
        assert ep["endpointName"] == "prod"
        assert ep["status"] == "CREATING"
        assert ep["agentRuntimeEndpointArn"] == (
            f"arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/{rid}/runtime-endpoint/prod")

        got = ctl.get_agent_runtime_endpoint(agentRuntimeId=rid, endpointName="prod")
        assert got["status"] == "READY"
        assert got["name"] == "prod"
        assert got["liveVersion"] == got["targetVersion"] == "1"

        names = [e["name"] for e in
                 ctl.list_agent_runtime_endpoints(agentRuntimeId=rid)["runtimeEndpoints"]]
        assert sorted(names) == ["DEFAULT", "prod"]

        ctl.update_agent_runtime(
            agentRuntimeId=rid, agentRuntimeArtifact=_CODE_ARTIFACT,
            roleArn=_ROLE, networkConfiguration=_NET,
        )
        got = ctl.get_agent_runtime_endpoint(agentRuntimeId=rid, endpointName="prod")
        assert got["liveVersion"] == got["targetVersion"] == "1"

        upd = ctl.update_agent_runtime_endpoint(
            agentRuntimeId=rid, endpointName="prod",
            agentRuntimeVersion="2", description="live",
        )
        assert upd["status"] == "UPDATING"
        assert (upd["liveVersion"], upd["targetVersion"]) == ("2", "2")

        assert ctl.delete_agent_runtime_endpoint(
            agentRuntimeId=rid, endpointName="prod")["status"] == "DELETING"
        with pytest.raises(ClientError):
            ctl.get_agent_runtime_endpoint(agentRuntimeId=rid, endpointName="prod")
    finally:
        ctl.delete_agent_runtime(agentRuntimeId=rid)


def test_agentcore_invoke_returns_deterministic_echo():
    ctl = _client("bedrock-agentcore-control")
    rt = _client("bedrock-agentcore")
    # A code artifact never starts a container, so this echoes with or without Docker.
    rid_resp = _create(ctl, f"rt_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    arn = rid_resp["agentRuntimeArn"]
    try:
        resp = rt.invoke_agent_runtime(
            agentRuntimeArn=arn, payload=json.dumps({"prompt": "hello"}).encode())
        assert resp["contentType"] == "application/json"
        body = json.loads(resp["response"].read())
        assert body["agentRuntimeArn"] == arn
        assert body["input"] == {"prompt": "hello"}

        with pytest.raises(ClientError) as exc:
            rt.invoke_agent_runtime(
                agentRuntimeArn="arn:aws:bedrock-agentcore:us-east-1:000000000000:"
                                "agent/00000000-0000-0000-0000-000000000000:1",
                payload=b"{}")
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
    finally:
        ctl.delete_agent_runtime(agentRuntimeId=rid_resp["agentRuntimeId"])


@pytest.mark.skipif(
    not _AUTH_ENABLED,
    reason="resource-policy authorization requires a MiniStack server with AUTH=true",
)
def test_agentcore_resource_policy_cross_account_requires_runtime_and_endpoint():
    owner = "111111111111"
    caller = "222222222222"
    ctl = _client("bedrock-agentcore-control", access_key=owner)
    caller_iam = _client("iam", access_key=caller)
    caller_sts = _client("sts", access_key=caller)
    created = _create(ctl, f"policy_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    runtime_arn = created["agentRuntimeArn"]
    runtime_id = created["agentRuntimeId"]
    role_name = f"worker_{_uuid_mod.uuid4().hex[:8]}"
    role_arn = f"arn:aws:iam::{caller}:role/{role_name}"
    worker_rt = None
    try:
        endpoint = ctl.create_agent_runtime_endpoint(
            agentRuntimeId=runtime_id, name="prod"
        )
        endpoint_arn = endpoint["agentRuntimeEndpointArn"]

        caller_iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{caller}:root"},
                    "Action": "sts:AssumeRole",
                }],
            }),
        )

        def identity_policy(resources):
            return json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "bedrock-agentcore:InvokeAgentRuntime",
                    "Resource": resources,
                }],
            })

        caller_iam.put_role_policy(
            RoleName=role_name,
            PolicyName="invoke-runtime",
            PolicyDocument=identity_policy([runtime_arn, endpoint_arn]),
        )
        credentials = caller_sts.assume_role(
            RoleArn=role_arn, RoleSessionName="investigator"
        )["Credentials"]
        worker_rt = boto3.client(
            "bedrock-agentcore",
            endpoint_url=ENDPOINT,
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            region_name="us-east-1",
            config=Config(region_name="us-east-1", retries={"mode": "standard"}),
        )

        def policy(resource):
            return json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": role_arn},
                    "Action": "bedrock-agentcore:InvokeAgentRuntime",
                    "Resource": resource,
                }],
            })

        assert ctl.put_resource_policy(
            resourceArn=runtime_arn, policy=policy(runtime_arn)
        )["policy"] == policy(runtime_arn)
        ctl.put_resource_policy(
            resourceArn=endpoint_arn, policy=policy(endpoint_arn)
        )

        response = worker_rt.invoke_agent_runtime(
            agentRuntimeArn=runtime_arn,
            qualifier="prod",
            payload=b"{}",
        )
        assert json.loads(response["response"].read())["agentRuntimeArn"] == runtime_arn

        ctl.delete_resource_policy(resourceArn=endpoint_arn)
        with pytest.raises(ClientError) as exc:
            worker_rt.invoke_agent_runtime(
                agentRuntimeArn=runtime_arn, qualifier="prod", payload=b"{}"
            )
        assert exc.value.response["Error"]["Code"] == "AccessDeniedException"

        ctl.put_resource_policy(
            resourceArn=endpoint_arn, policy=policy(endpoint_arn)
        )
        caller_iam.put_role_policy(
            RoleName=role_name,
            PolicyName="invoke-runtime",
            PolicyDocument=identity_policy([runtime_arn]),
        )
        with pytest.raises(ClientError) as exc:
            worker_rt.invoke_agent_runtime(
                agentRuntimeArn=runtime_arn, qualifier="prod", payload=b"{}"
            )
        assert exc.value.response["Error"]["Code"] == "AccessDeniedException"
        caller_iam.put_role_policy(
            RoleName=role_name,
            PolicyName="invoke-runtime",
            PolicyDocument=identity_policy([runtime_arn, endpoint_arn]),
        )
        assert ctl.get_resource_policy(resourceArn=runtime_arn)["policy"]
        ctl.delete_resource_policy(resourceArn=runtime_arn)
        with pytest.raises(ClientError) as exc:
            worker_rt.invoke_agent_runtime(
                agentRuntimeArn=runtime_arn, qualifier="prod", payload=b"{}"
            )
        assert exc.value.response["Error"]["Code"] == "AccessDeniedException"
    finally:
        for resource_arn in (
            locals().get("endpoint_arn"),
            locals().get("runtime_arn"),
        ):
            if resource_arn:
                try:
                    ctl.delete_resource_policy(resourceArn=resource_arn)
                except ClientError:
                    pass
        try:
            caller_iam.delete_role_policy(
                RoleName=role_name, PolicyName="invoke-runtime"
            )
            caller_iam.delete_role(RoleName=role_name)
        except ClientError:
            pass
        ctl.delete_agent_runtime(agentRuntimeId=runtime_id)


_SESSION_OPS = {
    # operation -> (IAM action, call, error code once the authorization gate has been passed). The test
    # runtime has a code artifact, so a command that clears the gate fails for want of a container (424)
    # and a stop for want of a session (404).
    "command": ("bedrock-agentcore:InvokeAgentRuntimeCommand",
                lambda rt, arn, qualifier: rt.invoke_agent_runtime_command(
                    agentRuntimeArn=arn, qualifier=qualifier, runtimeSessionId=_SESSION_A,
                    contentType="application/json", accept="application/vnd.amazon.eventstream",
                    body={"command": "ls"}),
                "RuntimeClientError"),
    "stop": ("bedrock-agentcore:StopRuntimeSession",
             lambda rt, arn, qualifier: rt.stop_runtime_session(
                 agentRuntimeArn=arn, qualifier=qualifier, runtimeSessionId=_SESSION_A),
             "ResourceNotFoundException"),
}


@pytest.mark.skipif(
    not _AUTH_ENABLED,
    reason="resource-policy authorization requires a MiniStack server with AUTH=true",
)
@pytest.mark.parametrize("operation", sorted(_SESSION_OPS))
def test_agentcore_session_calls_enforce_resource_policies_across_accounts(operation):
    action, call, reached = _SESSION_OPS[operation]
    owner, caller = "111111111111", "222222222222"
    ctl = _client("bedrock-agentcore-control", access_key=owner)
    caller_iam = _client("iam", access_key=caller)
    caller_sts = _client("sts", access_key=caller)
    created = _create(ctl, f"sess_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    runtime_arn, runtime_id = created["agentRuntimeArn"], created["agentRuntimeId"]
    endpoint_arn = ctl.create_agent_runtime_endpoint(
        agentRuntimeId=runtime_id, name="prod")["agentRuntimeEndpointArn"]
    role_name = f"worker_{_uuid_mod.uuid4().hex[:8]}"
    role_arn = f"arn:aws:iam::{caller}:role/{role_name}"

    def code(rt):
        with pytest.raises(ClientError) as exc:
            call(rt, runtime_arn, "prod")
        return exc.value.response["Error"]["Code"]

    def allow_actions(actions):
        caller_iam.put_role_policy(RoleName=role_name, PolicyName="p", PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": [runtime_arn, endpoint_arn]}]}))

    def resource_policy(resource, effect="Allow"):
        ctl.put_resource_policy(resourceArn=resource, policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": effect, "Principal": {"AWS": role_arn}, "Action": action,
                           "Resource": resource}]}))

    try:
        caller_iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{caller}:root"},
                           "Action": "sts:AssumeRole"}]}))
        credentials = caller_sts.assume_role(RoleArn=role_arn, RoleSessionName="session1")["Credentials"]
        rt = boto3.client("bedrock-agentcore", endpoint_url=ENDPOINT, region_name="us-east-1",
                          aws_access_key_id=credentials["AccessKeyId"],
                          aws_secret_access_key=credentials["SecretAccessKey"],
                          aws_session_token=credentials["SessionToken"],
                          config=Config(region_name="us-east-1", retries={"mode": "standard"}))

        allow_actions([action])
        assert code(rt) == "AccessDeniedException"          # no resource policy on the runtime
        resource_policy(runtime_arn)
        assert code(rt) == "AccessDeniedException"          # the endpoint's policy is required too
        resource_policy(endpoint_arn)
        assert code(rt) == reached                          # both allow: past the gate
        allow_actions(["bedrock-agentcore:InvokeAgentRuntime"])
        assert code(rt) == "AccessDeniedException"          # identity policy lacks this action
        allow_actions([action])
        assert code(rt) == reached
        resource_policy(endpoint_arn, effect="Deny")
        assert code(rt) == "AccessDeniedException"          # explicit deny on the endpoint
    finally:
        for resource_arn in (endpoint_arn, runtime_arn):
            try:
                ctl.delete_resource_policy(resourceArn=resource_arn)
            except ClientError:
                pass
        try:
            caller_iam.delete_role_policy(RoleName=role_name, PolicyName="p")
            caller_iam.delete_role(RoleName=role_name)
        except ClientError:
            pass
        ctl.delete_agent_runtime(agentRuntimeId=runtime_id)


@pytest.mark.skipif(
    not _AUTH_ENABLED,
    reason="resource-policy authorization requires a MiniStack server with AUTH=true",
)
def test_agentcore_resource_policy_rejects_wildcard_resource():
    ctl = _client("bedrock-agentcore-control")
    created = _create(ctl, f"invalid_policy_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    runtime_arn = created["agentRuntimeArn"]
    try:
        policy = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "bedrock-agentcore:InvokeAgentRuntime",
                "Resource": "*",
            }],
        })
        with pytest.raises(ClientError) as exc:
            ctl.put_resource_policy(resourceArn=runtime_arn, policy=policy)
        assert exc.value.response["Error"]["Code"] == "ValidationException"
    finally:
        ctl.delete_agent_runtime(agentRuntimeId=created["agentRuntimeId"])


@pytest.mark.skipif(
    not _AUTH_ENABLED,
    reason="resource-policy authorization requires a MiniStack server with AUTH=true",
)
def test_agentcore_resource_policy_explicit_deny_overrides_identity_allow():
    ctl = _client("bedrock-agentcore-control")
    rt = _client("bedrock-agentcore")
    created = _create(ctl, f"deny_policy_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    runtime_arn = created["agentRuntimeArn"]
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": "*",
            "Action": "bedrock-agentcore:InvokeAgentRuntime",
            "Resource": runtime_arn,
        }],
    })
    try:
        ctl.put_resource_policy(resourceArn=runtime_arn, policy=policy)
        with pytest.raises(ClientError) as exc:
            rt.invoke_agent_runtime(agentRuntimeArn=runtime_arn, payload=b"{}")
        assert exc.value.response["Error"]["Code"] == "AccessDeniedException"
    finally:
        ctl.delete_resource_policy(resourceArn=runtime_arn)
        ctl.delete_agent_runtime(agentRuntimeId=created["agentRuntimeId"])


def test_agentcore_runtimes_are_region_scoped():
    east = _client("bedrock-agentcore-control", "us-east-1")
    west = _client("bedrock-agentcore-control", "us-west-2")
    name = f"shared_{_uuid_mod.uuid4().hex[:8]}"
    e = _create(east, name)
    w = _create(west, name)
    try:
        east_ids = {r["agentRuntimeId"] for r in east.list_agent_runtimes()["agentRuntimes"]}
        west_ids = {r["agentRuntimeId"] for r in west.list_agent_runtimes()["agentRuntimes"]}
        assert e["agentRuntimeId"] in east_ids and e["agentRuntimeId"] not in west_ids
        assert w["agentRuntimeId"] in west_ids and w["agentRuntimeId"] not in east_ids
        assert ":us-east-1:" in e["agentRuntimeArn"]
        assert ":us-west-2:" in w["agentRuntimeArn"]
        with pytest.raises(ClientError):
            west.get_agent_runtime(agentRuntimeId=e["agentRuntimeId"])
    finally:
        east.delete_agent_runtime(agentRuntimeId=e["agentRuntimeId"])
        west.delete_agent_runtime(agentRuntimeId=w["agentRuntimeId"])


def test_agentcore_create_validation():
    ctl = _client("bedrock-agentcore-control")
    with pytest.raises(ClientError) as exc:
        ctl.create_agent_runtime(
            agentRuntimeName="bad name!", agentRuntimeArtifact=_ARTIFACT,
            roleArn=_ROLE, networkConfiguration=_NET)
    assert exc.value.response["Error"]["Code"] == "ValidationException"


def _raw(method, path, body=None):
    """The wire bytes, not boto3's parse: botocore accepts a number for an
    iso8601 timestamp, so only the raw JSON shows what the SDKs actually get."""
    request = urllib.request.Request(
        f"{ENDPOINT}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Content-Type": "application/json",
            "Authorization": "AWS4-HMAC-SHA256 Credential=test/20260101/"
                             "us-east-1/bedrock-agentcore/aws4_request",
        },
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read() or b"{}")


def test_agentcore_timestamps_are_iso8601_strings_on_the_wire():
    """DateTimestamp carries timestampFormat iso8601, so every timestamp this
    service answers is an RFC 3339 string. A JSON number fails the Go SDK's
    deserializer outright, so Terraform cannot record the resource."""
    ctl = _client("bedrock-agentcore-control")
    name = f"rt_{_uuid_mod.uuid4().hex[:8]}"
    created = _raw("PUT", "/runtimes", {
        "agentRuntimeName": name, "roleArn": _ROLE,
        "networkConfiguration": _NET, "agentRuntimeArtifact": _ARTIFACT,
    })
    rid = created["agentRuntimeId"]
    try:
        def check(payload, *fields, where=""):
            for field in fields:
                value = payload[field]
                assert isinstance(value, str), f"{where}{field} is {type(value).__name__}"
                # botocore parses what it is handed; a float would also parse,
                # so the type assertion above is the one that matters.
                assert parse_timestamp(value).tzinfo is not None, f"{where}{field}"

        check(created, "createdAt", where="CreateAgentRuntime.")
        check(_raw("GET", f"/runtimes/{rid}"), "createdAt", "lastUpdatedAt",
              where="GetAgentRuntime.")
        listed = _raw("POST", "/runtimes?maxResults=10", {})["agentRuntimes"]
        check(next(r for r in listed if r["agentRuntimeId"] == rid),
              "lastUpdatedAt", where="ListAgentRuntimes.")
        updated = _raw("PUT", f"/runtimes/{rid}", {
            "roleArn": _ROLE, "networkConfiguration": _NET,
            "agentRuntimeArtifact": _ARTIFACT,
        })
        check(updated, "createdAt", "lastUpdatedAt", where="UpdateAgentRuntime.")

        endpoint = _raw("PUT", f"/runtimes/{rid}/runtime-endpoints", {"name": "ep1"})
        check(endpoint, "createdAt", where="CreateAgentRuntimeEndpoint.")
        check(_raw("GET", f"/runtimes/{rid}/runtime-endpoints/ep1"),
              "createdAt", "lastUpdatedAt", where="GetAgentRuntimeEndpoint.")
        eps = _raw("POST", f"/runtimes/{rid}/runtime-endpoints?maxResults=10", {})
        check(eps["runtimeEndpoints"][0], "createdAt", "lastUpdatedAt",
              where="ListAgentRuntimeEndpoints.")
    finally:
        ctl.delete_agent_runtime(agentRuntimeId=rid)


# --- InvokeAgentRuntime against the runtime container (in-process) ---

def _runtime(name="container_test", image="example.local/worker:1", **extra):
    status, _, body = agentcore._create_agent_runtime(json.dumps({
        **extra,
        "agentRuntimeName": name,
        "agentRuntimeArtifact": {"containerConfiguration": {"containerUri": image}},
        "roleArn": "arn:aws:iam::000000000000:role/agentcore",
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "environmentVariables": {"WORKER_MODE": "test"},
    }).encode())
    assert status == 200
    return json.loads(body)


def _invoke(arn, headers=None, body=b"{}"):
    return asyncio.run(agentcore.handle_request(
        "POST", f"/runtimes/{arn}/invocations",
        headers or {"content-type": "application/json"}, body, {},
    ))


def _fake_docker(monkeypatch, port, *, fail=False, network=None, networks=None,
                 fail_on_start=False, fail_after_create=False, missing_image=False):
    started = []
    removed = []
    created = []
    pulled = []

    class ImageNotFound(Exception):
        pass

    class Container:
        id = "fake-agentcore-container"
        status = "running"

        def __init__(self):
            self.id = _uuid_mod.uuid4().hex

        attrs = {"NetworkSettings": {
            "Ports": {"8080/tcp": [{"HostPort": str(port)}]},
            "Networks": networks or ({network: {"IPAddress": "127.0.0.1"}} if network else {}),
        }}

        def reload(self):
            pass

        def start(self):
            if fail_on_start:
                raise TimeoutError("Docker start timed out")

        def put_archive(self, _path, _data):
            return True

        def remove(self, force=False, v=False):
            removed.append(force)

    class Volumes:
        def __init__(self):
            self.live = []

        def create(self, labels=None):
            volume = types.SimpleNamespace(name=_uuid_mod.uuid4().hex, labels=labels)
            volume.remove = lambda: self.live.remove(volume)
            self.live.append(volume)
            return volume

    volumes = Volumes()

    class Containers:
        def get(self, _name):
            if not network:
                raise RuntimeError("MiniStack is not in Docker")
            return Container()

        def create(self, image, **kwargs):
            if fail:
                raise RuntimeError("image unavailable")
            if missing_image and not pulled:
                raise ImageNotFound(image)
            started.append((image, kwargs))
            container = Container()
            created.append(container)
            if fail_after_create:
                raise TimeoutError("Docker create timed out after allocation")
            return container

        def list(self, **_kwargs):
            return created

    fake_docker = types.SimpleNamespace(
        errors=types.SimpleNamespace(ImageNotFound=ImageNotFound),
        types=types.SimpleNamespace(Mount=lambda target, source, **kwargs: {"Target": target, "Source": source}),
        from_env=lambda **_kwargs: types.SimpleNamespace(
            containers=Containers(),
            volumes=volumes,
            images=types.SimpleNamespace(pull=lambda image: pulled.append(image)),
            ping=lambda: True,
        ),
    )
    monkeypatch.setitem(sys.modules, "docker", fake_docker)
    from ministack.services import bedrock_agentcore
    monkeypatch.setattr(bedrock_agentcore, "_docker", None)
    return started, removed


@pytest.fixture
def startup(monkeypatch):
    from ministack.services import lambda_svc

    started, removed = _fake_docker(monkeypatch, 8080)
    monkeypatch.setattr(lambda_svc, "_wire_cognito_issuer_host", lambda *args, **kwargs: None)
    runtime = agentcore._runtimes[_runtime("startup")["agentRuntimeId"]]
    clock = types.SimpleNamespace(now=0)

    def advance(seconds):
        clock.now += seconds

    clock.time = agentcore.time.time
    clock.monotonic = lambda: clock.now
    clock.sleep = advance
    monkeypatch.setattr(agentcore, "time", clock)
    monkeypatch.setattr(agentcore, "_ensure_vpc_expiry", lambda: None)
    monkeypatch.setattr(agentcore, "_attach_session", lambda *_: types.SimpleNamespace(holder=None, close=lambda: None))

    def configure(isolated, ping):
        monkeypatch.setattr(agentcore, "_isolated", lambda _: isolated)
        monkeypatch.setattr(agentcore.vpc_service, "Response", ping)
        monkeypatch.setattr(agentcore, "_local_open", ping)

    try:
        yield runtime, configure, clock, started, removed
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def _ping_response(status):
    from io import BytesIO

    response = BytesIO()
    response.status = status
    return response


@pytest.mark.parametrize("isolated", [True, False])
@pytest.mark.parametrize("failure", [TimeoutError, ConnectionResetError, 503])
def test_startup_retries(startup, isolated, failure):
    runtime, configure, clock, started, _ = startup

    def ping(*args, **kwargs):
        if not clock.now:
            clock.now = 31
            if failure != 503:
                raise failure()
            return _ping_response(503)
        return _ping_response(200)

    configure(isolated, ping)
    agentcore._runtime_container(runtime)
    assert clock.now > 31
    assert len(started) == 1


@pytest.mark.parametrize("isolated", [True, False])
def test_startup_deadline(startup, isolated):
    runtime, configure, clock, _, removed = startup

    def ping(*args, **kwargs):
        clock.now += 1
        raise ConnectionRefusedError()

    configure(isolated, ping)
    status, headers, body = _invoke(runtime["agentRuntimeArn"])
    assert status == 424
    assert headers["x-amzn-errortype"] == "RuntimeClientError"
    assert json.loads(body)["message"] == (
        "Runtime initialization time exceeded. Please make sure that initialization completes in 120s.")
    assert 120 <= clock.now < 121
    assert removed == [True]


def test_startup_exit(startup, monkeypatch):
    from unittest.mock import Mock

    runtime, configure, clock, _, removed = startup
    containers = agentcore._docker_client().containers
    create = containers.create

    def exited(*args, **kwargs):
        container = create(*args, **kwargs)
        container.status = "exited"
        return container

    monkeypatch.setattr(containers, "create", exited)
    ping = Mock(side_effect=ConnectionRefusedError)
    configure(False, ping)
    with pytest.raises(RuntimeError, match="Could not start runtime image.*Container did not become ready"):
        agentcore._runtime_container(runtime)
    ping.assert_not_called()
    assert clock.now == 0
    assert removed == [True]


@pytest.mark.parametrize("isolated", [True, False])
def test_startup_other_session(startup, isolated):
    from concurrent.futures import ThreadPoolExecutor

    runtime, configure, _, started, removed = startup
    waiting = threading.Event()
    release = threading.Event()

    def ping(*args, **kwargs):
        if not waiting.is_set():
            waiting.set()
            assert release.wait(5)
            raise TimeoutError()
        return _ping_response(200)

    configure(isolated, ping)
    with ThreadPoolExecutor(3) as pool:
        first = pool.submit(agentcore._runtime_container, runtime, "first")
        try:
            assert waiting.wait(2)
            same = pool.submit(agentcore._runtime_container, runtime, "first")
            other = pool.submit(agentcore._runtime_container, runtime, "other")
            other.result(timeout=2)
            assert not same.done()
        finally:
            release.set()
        assert first.result() is same.result()
    assert len(started) == 2
    assert not removed


def _worker(response_status=200):
    requests = []

    class Worker(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/ping" else 404)
            self.end_headers()

        def do_POST(self):
            requests.append((self.path, dict(self.headers),
                             self.rfile.read(int(self.headers["Content-Length"]))))
            payload = b'{"evidence":[{"id":"deployment-1"}]}'
            self.send_response(response_status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Worker)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, requests


async def _discard(_message):
    pass


def test_container_image_invoked_and_removed(monkeypatch):
    server, thread, requests = _worker()
    started, removed = _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime()
    try:
        headers = {"content-type": "application/json", "authorization": "secret",
                   "x-amzn-bedrock-agentcore-runtime-session-id": "session-1"}
        status, response_headers, body = _invoke(runtime["agentRuntimeArn"], headers,
                                                 b'{"prompt":"why?"}')
        assert status == 200
        assert isinstance(body, StreamingResponse)
        messages = []

        async def send(message):
            messages.append(message)

        asyncio.run(body.runner(send, None))
        assert json.loads(b"".join(m["body"] for m in messages)) == {
            "evidence": [{"id": "deployment-1"}]}
        assert response_headers["x-amzn-bedrock-agentcore-runtime-session-id"] == "session-1"
        assert started[0][0] == "example.local/worker:1"
        assert started[0][1]["ports"] == {"8080/tcp": ("127.0.0.1", None)}
        assert started[0][1]["environment"]["WORKER_MODE"] == "test"
        from ministack.core.container_reaper import INSTANCE_LABEL
        assert started[0][1]["labels"]["ministack"] == "agentcore"
        assert INSTANCE_LABEL in started[0][1]["labels"]
        path, forwarded, payload = requests[0]
        assert path == "/invocations" and payload == b'{"prompt":"why?"}'
        assert "authorization" not in {key.lower() for key in forwarded}
        # The same session reuses its container.
        _, _, second_body = _invoke(runtime["agentRuntimeArn"], headers)
        asyncio.run(second_body.runner(_discard, None))
        assert len(started) == 1
        version_two = dict(agentcore._runtimes[runtime["agentRuntimeId"]])
        version_two["agentRuntimeVersion"] = "2"
        agentcore._container_invocations_url(version_two)
        assert len(started) == 2
        assert [item[1]["labels"]["ministack.agentcore.runtime-version"]
                for item in started] == ["1", "2"]
        assert started[0][1]["labels"]["ministack.agentcore.session"] == "session-1"
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()
    assert removed == [True, True]


def _healthy(monkeypatch):
    class Healthy:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

    monkeypatch.setattr(agentcore, "_local_open", lambda *_args, **_kwargs: Healthy())


def test_container_reaches_ministack_by_endpoint_and_emulated_hostnames(monkeypatch):
    """The runtime container gets AWS_ENDPOINT_URL, as Lambda and ECS containers do, and an
    API's AWS invoke hostname resolves to MiniStack rather than to AWS."""
    from conftest import GATEWAY_PORT

    from ministack.services import apigateway_v1

    monkeypatch.delenv("USE_SSL", raising=False)
    monkeypatch.setattr("ministack.core.emulated_hosts._containers", {})
    started, _ = _fake_docker(monkeypatch, 8080)
    _healthy(monkeypatch)
    status, _h, body = apigateway_v1._create_rest_api({"name": "agentcore-model-proxy"})
    api_host = f"{json.loads(body)['id']}.execute-api.us-east-1.amazonaws.com"
    runtime = _runtime("emulated_hosts_test")
    try:
        agentcore._container_invocations_url(agentcore._runtimes[runtime["agentRuntimeId"]])
        kwargs = started[0][1]
        assert kwargs["environment"]["AWS_ENDPOINT_URL"] == f"http://host.docker.internal:{GATEWAY_PORT}"
        assert kwargs["environment"]["WORKER_MODE"] == "test"
        assert kwargs["extra_hosts"][api_host] == "host-gateway"
        assert kwargs["extra_hosts"]["host.docker.internal"] == "host-gateway"
        # The runtime's stored environment is not changed.
        assert agentcore._runtimes[runtime["agentRuntimeId"]]["environmentVariables"] == {"WORKER_MODE": "test"}
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        apigateway_v1._delete_rest_api(json.loads(body)["id"])


def test_container_on_ministack_network_reaches_its_address(monkeypatch):
    from conftest import GATEWAY_PORT

    from ministack.services import apigateway_v1

    monkeypatch.delenv("USE_SSL", raising=False)
    monkeypatch.setattr("ministack.core.emulated_hosts._containers", {})
    started, _ = _fake_docker(monkeypatch, 8080, network="ministack-net")
    _healthy(monkeypatch)
    status, _h, body = apigateway_v1._create_rest_api({"name": "agentcore-model-proxy"})
    api_host = f"{json.loads(body)['id']}.execute-api.us-east-1.amazonaws.com"
    runtime = _runtime("emulated_hosts_net_test")
    try:
        agentcore._container_invocations_url(agentcore._runtimes[runtime["agentRuntimeId"]])
        kwargs = started[0][1]
        # The fake reports 127.0.0.1 as MiniStack's own address on ministack-net.
        assert kwargs["environment"]["AWS_ENDPOINT_URL"] == f"http://127.0.0.1:{GATEWAY_PORT}"
        assert kwargs["extra_hosts"][api_host] == "127.0.0.1"
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        apigateway_v1._delete_rest_api(json.loads(body)["id"])


@pytest.mark.parametrize("advertised,expect_host", [
    ("ministack", "ministack"), ("ministack:4566", "ministack"), ("localhost", None), ("10.1.2.3", None), ("", None)])
def test_container_on_ministack_network_reaches_it_by_its_advertised_name(monkeypatch, advertised, expect_host):
    """With MINISTACK_HOST a DNS name (a network alias, say), the runtime calls MiniStack by that name, as a Lambda
    container given MiniStack's name does, so a URL it builds from AWS_ENDPOINT_URL works in any container that
    resolves the name. A hosts entry makes the name resolve here whatever the network's aliases."""
    from conftest import GATEWAY_PORT

    monkeypatch.delenv("USE_SSL", raising=False)
    monkeypatch.setenv("MINISTACK_HOST", advertised)
    monkeypatch.setattr("ministack.core.emulated_hosts._containers", {})
    started, _ = _fake_docker(monkeypatch, 8080, network="ministack-net")
    _healthy(monkeypatch)
    runtime = _runtime("advertised_name_test")
    try:
        agentcore._container_invocations_url(agentcore._runtimes[runtime["agentRuntimeId"]])
        kwargs = started[0][1]
        host = expect_host or "127.0.0.1"
        assert kwargs["environment"]["AWS_ENDPOINT_URL"] == f"http://{host}:{GATEWAY_PORT}"
        if expect_host:
            assert kwargs["extra_hosts"][expect_host] == "127.0.0.1"
        else:
            assert not {"ministack", "localhost"} & set(kwargs.get("extra_hosts") or {})
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_container_joins_ministack_network(monkeypatch):
    started, _ = _fake_docker(monkeypatch, 8080, network="ministack-net")
    class Healthy:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

    monkeypatch.setattr(agentcore, "_local_open", lambda *_args, **_kwargs: Healthy())
    runtime = _runtime("network_test")
    try:
        url = agentcore._container_invocations_url(agentcore._runtimes[runtime["agentRuntimeId"]])
        assert url == "http://127.0.0.1:8080/invocations"
        assert started[0][1]["network"] == "ministack-net"
        assert "ports" not in started[0][1]
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_container_joins_docker_network_when_ministack_has_several(monkeypatch):
    """With DOCKER_NETWORK set, a session container joins that network, as Lambda and code interpreter containers
    do, not whichever of MiniStack's networks Docker lists first (another session's network, which MiniStack leaves
    when that session ends)."""
    started, _ = _fake_docker(monkeypatch, 8080, network="home", networks={
        "another-session": {"IPAddress": "10.9.0.2"}, "home": {"IPAddress": "127.0.0.1"}})

    class Healthy:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

    monkeypatch.setattr(agentcore, "_local_open", lambda *_args, **_kwargs: Healthy())
    monkeypatch.setenv("DOCKER_NETWORK", "home")
    runtime = _runtime("docker_network_test")
    try:
        url = agentcore._container_invocations_url(agentcore._runtimes[runtime["agentRuntimeId"]])
        assert started[0][1]["network"] == "home"
        assert url == "http://127.0.0.1:8080/invocations"
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_worker_error_is_runtime_client_error(monkeypatch):
    server, thread, _ = _worker(400)
    _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("worker_error")
    try:
        status, headers, body = _invoke(runtime["agentRuntimeArn"])
        assert status == 424
        assert headers["x-amzn-errortype"] == "RuntimeClientError"
        assert json.loads(body)["__type"] == "RuntimeClientError"
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()


def test_container_start_failure_is_not_echo(monkeypatch):
    _fake_docker(monkeypatch, 1, fail=True)
    runtime = _runtime("image_failure")
    try:
        status, headers, body = _invoke(runtime["agentRuntimeArn"])
        assert status == 424
        assert headers["x-amzn-errortype"] == "RuntimeClientError"
        assert b"image unavailable" in body
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_container_is_removed_if_start_times_out(monkeypatch):
    _, removed = _fake_docker(monkeypatch, 1, fail_on_start=True)
    runtime = _runtime("start_timeout")
    try:
        status, _, _ = _invoke(runtime["agentRuntimeArn"])
        assert status == 424
        assert removed == [True]
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_missing_image_is_pulled_then_started(monkeypatch):
    server, thread, _ = _worker()
    started, _ = _fake_docker(monkeypatch, server.server_port, missing_image=True)
    runtime = _runtime("pull_image")
    try:
        status, _, response = _invoke(runtime["agentRuntimeArn"])
        assert status == 200
        asyncio.run(response.runner(_discard, None))
        assert [image for image, _ in started] == ["example.local/worker:1"]
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


# --- Per-session containers, InvokeAgentRuntimeCommand, StopRuntimeSession ---

_SESSION_A = "session-a-" + "0" * 30   # runtimeSessionId is 33-256 characters
_SESSION_B = "session-b-" + "0" * 30


def _session_headers(session_id):
    return {"content-type": "application/json",
            "x-amzn-bedrock-agentcore-runtime-session-id": session_id}


def _run_stream(body):
    messages = []

    async def send(message):
        messages.append(message)

    asyncio.run(body.runner(send, None))
    return b"".join(m["body"] for m in messages)


def _events(raw):
    from botocore.eventstream import EventStreamBuffer
    buffer = EventStreamBuffer()
    buffer.add_data(raw)
    return [(event.headers[":event-type"], json.loads(event.payload)) for event in buffer]


def _command(arn, command, session_id=_SESSION_A, **extra):
    body = json.dumps({"command": command, **extra}).encode()
    return asyncio.run(agentcore.handle_request(
        "POST", f"/runtimes/{arn}/commands", _session_headers(session_id), body, {}))


def _stop(arn, session_id=_SESSION_A):
    return asyncio.run(agentcore.handle_request(
        "POST", f"/runtimes/{arn}/stopruntimesession", _session_headers(session_id), b"{}", {}))


def _fake_exec(script, exit_code=0):
    """Give the fake Docker client the low-level exec API; `script` yields (stdout, stderr) chunks."""
    calls = []
    release = threading.Event()

    class Api:
        def exec_create(self, container, cmd, **kwargs):
            calls.append((container, cmd, kwargs))
            return {"Id": f"exec-{len(calls)}"}

        def exec_start(self, exec_id, stream=False, demux=False, **_kwargs):
            if exec_id != "exec-1":  # the kill that follows a timeout
                release.set()
                return iter(())
            assert stream and demux
            return script(release)

        def exec_inspect(self, exec_id):
            return {"ExitCode": exit_code, "Running": False}

    agentcore._docker_client().api = Api()
    return calls


def test_each_runtime_session_gets_its_own_container(monkeypatch):
    server, thread, _ = _worker()
    started, removed = _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("session_containers")
    arn = runtime["agentRuntimeArn"]
    try:
        for session in (_SESSION_A, _SESSION_B, _SESSION_A):
            _, _, body = _invoke(arn, _session_headers(session))
            asyncio.run(body.runner(_discard, None))
        assert [item[1]["labels"]["ministack.agentcore.session"] for item in started] == [
            _SESSION_A, _SESSION_B]
        # No session id keeps the earlier behaviour: one shared container per version.
        for _ in range(2):
            _, _, body = _invoke(arn, {"content-type": "application/json"})
            asyncio.run(body.runner(_discard, None))
        assert len(started) == 3
        assert "ministack.agentcore.session" not in started[2][1]["labels"]
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()
    assert removed == [True, True, True]


def test_command_streams_stdout_stderr_and_exit_code(monkeypatch):
    server, thread, _ = _worker()
    started, _ = _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("command_stream")
    arn = runtime["agentRuntimeArn"]
    try:
        _invoke(arn, _session_headers(_SESSION_A))
        calls = _fake_exec(lambda _release: iter([(b"hello ", None), (None, b"oops"), (b"world\n", None)]),
                           exit_code=3)
        status, headers, body = _command(arn, "echo   hello; exit 3", timeout=5)
        assert status == 200
        assert headers["Content-Type"] == "application/vnd.amazon.eventstream"
        assert headers["x-amzn-bedrock-agentcore-runtime-session-id"] == _SESSION_A
        events = _events(_run_stream(body))
        assert {name for name, _ in events} == {"chunk"}
        chunks = [payload for _, payload in events]
        assert chunks[0] == {"contentStart": {}}
        assert [c["contentDelta"] for c in chunks[1:-1]] == [
            {"stdout": "hello "}, {"stderr": "oops"}, {"stdout": "world\n"}]
        assert chunks[-1] == {"contentStop": {"exitCode": 3, "status": "COMPLETED"}}
        # The command runs in the session's own container, split on whitespace with no shell (recorded on AWS).
        assert calls[0][1] == ["echo", "hello;", "exit", "3"]
        assert len(started) == 1
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()


def test_command_over_its_timeout_is_killed_and_reported(monkeypatch):
    server, thread, _ = _worker()
    _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("command_timeout")
    arn = runtime["agentRuntimeArn"]
    try:
        def hang(release):
            release.wait(10)
            return
            yield

        calls = _fake_exec(hang, exit_code=137)
        _, _, body = _command(arn, "sleep 600", timeout=1)
        chunks = [payload for _, payload in _events(_run_stream(body))]
        assert chunks[0] == {"contentStart": {}}
        # Recorded on AWS: a timeout is exitCode -1, not the 137 a SIGKILLed process would report.
        assert chunks[-1] == {"contentStop": {"exitCode": -1, "status": "TIMED_OUT"}}
        assert not any("contentDelta" in c for c in chunks)
        assert len(calls) == 2 and "kill" in calls[1][1][-1]
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()

def test_command_is_not_run_through_a_shell(monkeypatch):
    """Recorded on AWS: `echo one; echo two $HOME | tr a-z A-Z` printed itself, so `;`, `|` and `$HOME` are literal."""
    server, thread, _ = _worker()
    _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("command_no_shell")
    arn = runtime["agentRuntimeArn"]
    try:
        _invoke(arn, _session_headers(_SESSION_A))
        calls = _fake_exec(lambda _release: iter([(b"one; echo two $HOME | tr a-z A-Z\n", None)]))
        _, _, body = _command(arn, "echo one; echo two $HOME | tr a-z A-Z")
        chunks = [payload for _, payload in _events(_run_stream(body))]
        assert calls[0][1] == ["echo", "one;", "echo", "two", "$HOME", "|", "tr", "a-z", "A-Z"]
        assert chunks[1] == {"contentDelta": {"stdout": "one; echo two $HOME | tr a-z A-Z\n"}}
        assert chunks[-1] == {"contentStop": {"exitCode": 0, "status": "COMPLETED"}}
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()


def test_command_whose_executable_cannot_start_is_a_runtime_client_error(monkeypatch):
    """Not a shell's exit 127: the botocore model gives the operation RuntimeClientError (HTTP 424)."""
    server, thread, _ = _worker()
    _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("command_missing_exe")
    arn = runtime["agentRuntimeArn"]
    try:
        _invoke(arn, _session_headers(_SESSION_A))
        _fake_exec(lambda _release: iter(()))

        def refuse(exec_id, **_kwargs):
            raise RuntimeError('OCI runtime exec failed: exec: "nope": executable file not found in $PATH')

        agentcore._docker_client().api.exec_start = refuse
        status, _, body = _command(arn, "nope --flag")
        assert status == 424
        assert json.loads(body)["__type"] == "RuntimeClientError"
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()



@pytest.mark.parametrize("session_id,body,message", [
    ("short", {"command": "ls"}, "runtimeSessionId"),
    (_SESSION_A, {}, "command"),
    (_SESSION_A, {"command": ""}, "command"),
    (_SESSION_A, {"command": "   "}, "command"),
    (_SESSION_A, {"command": "ls", "timeout": 0}, "timeout"),
    (_SESSION_A, {"command": "ls", "timeout": 3601}, "timeout"),
])
def test_command_validates_input(session_id, body, message):
    runtime = _runtime("command_validation")
    try:
        status, headers, response = asyncio.run(agentcore.handle_request(
            "POST", f"/runtimes/{runtime['agentRuntimeArn']}/commands",
            _session_headers(session_id), json.dumps(body).encode(), {}))
        assert status == 400
        assert headers["x-amzn-errortype"] == "ValidationException"
        assert message in json.loads(response)["message"]
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_command_and_stop_on_unknown_runtime_are_not_found():
    arn = "arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/nope-0000000000"
    for call in (lambda: _command(arn, "ls"), lambda: _stop(arn)):
        status, headers, _ = call()
        assert status == 404
        assert headers["x-amzn-errortype"] == "ResourceNotFoundException"


def test_stop_runtime_session_discards_only_that_session(monkeypatch):
    server, thread, _ = _worker()
    started, removed = _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("stop_session")
    arn = runtime["agentRuntimeArn"]
    try:
        for session in (_SESSION_A, _SESSION_B):
            _, _, body = _invoke(arn, _session_headers(session))
            asyncio.run(body.runner(_discard, None))
        status, headers, _ = _stop(arn, _SESSION_A)
        assert status == 200
        assert headers["x-amzn-bedrock-agentcore-runtime-session-id"] == _SESSION_A
        assert removed == [True]
        # The stopped session starts from a fresh container; the other keeps its own.
        for session in (_SESSION_A, _SESSION_B):
            _, _, body = _invoke(arn, _session_headers(session))
            asyncio.run(body.runner(_discard, None))
        assert [item[1]["labels"]["ministack.agentcore.session"] for item in started] == [
            _SESSION_A, _SESSION_B, _SESSION_A]
        # A session that is not running is not found, as AWS reports it.
        assert _stop(arn, _SESSION_A[:-1] + "1")[0] == 404
        assert _stop(arn, "short")[0] == 400
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()


def test_idle_and_max_lifetime_end_a_session(monkeypatch):
    server, thread, _ = _worker()
    started, removed = _fake_docker(monkeypatch, server.server_port)
    now = [1000.0]
    monkeypatch.setattr(agentcore, "_session_clock", lambda: now[0])
    runtime = _runtime("session_lifecycle", lifecycleConfiguration={
        "idleRuntimeSessionTimeout": 60, "maxLifetime": 300})
    runtime_id = runtime["agentRuntimeId"]
    arn = runtime["agentRuntimeArn"]

    def invoke():
        _, _, body = _invoke(arn, _session_headers(_SESSION_A))
        asyncio.run(body.runner(_discard, None))

    try:
        _, _, pending = _invoke(arn, _session_headers(_SESSION_A))
        now[0] += 61
        agentcore._reap_expired_sessions()
        assert not removed
        asyncio.run(pending.runner(_discard, None))
        now[0] += 50
        invoke()                      # used within the idle window: same container
        assert len(started) == 1
        now[0] += 61
        invoke()                      # idle for 61s > 60s: replaced
        assert len(started) == 2 and removed == [True]
        for _ in range(6):            # kept busy, but past maxLifetime (300s)
            now[0] += 55
            invoke()
        assert len(started) == 3
    finally:
        agentcore._delete_agent_runtime(runtime_id)
        server.shutdown()
        server.server_close()
        thread.join()
        server.shutdown()
        server.server_close()
        thread.join()


def test_orphan_is_removed_if_create_times_out(monkeypatch):
    _, removed = _fake_docker(monkeypatch, 1, fail_after_create=True)
    runtime = _runtime("create_timeout")
    try:
        status, _, _ = _invoke(runtime["agentRuntimeArn"])
        assert status == 424
        assert removed == [True]
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_connection_reset_maps_to_runtime_client_error(monkeypatch):
    server, thread, _ = _worker()
    _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("connection_reset")
    try:
        agentcore._container_invocations_url(agentcore._runtimes[runtime["agentRuntimeId"]])
        monkeypatch.setattr(agentcore, "_local_open", lambda *_args, **_kwargs:
                            (_ for _ in ()).throw(ConnectionResetError("peer reset")))
        status, headers, _ = _invoke(runtime["agentRuntimeArn"])
        assert status == 424
        assert headers["x-amzn-errortype"] == "RuntimeClientError"
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()


def test_stream_failure_leaves_response_truncated(monkeypatch):
    class BrokenResponse:
        status = 200
        headers = {"Content-Type": "text/event-stream"}
        closed = False
        reads = 0

        def read1(self, _size):
            self.reads += 1
            if self.reads == 1:
                return b"first\n"
            raise ConnectionResetError("stream interrupted")

        def close(self):
            self.closed = True

    response = BrokenResponse()
    monkeypatch.setattr(agentcore, "_local_open", lambda *_args, **_kwargs: response)
    status, _, stream = agentcore._invoke_container(
        "http://127.0.0.1:8080/invocations", b"{}", {}, "application/json", "session-1")
    assert status == 200
    frames = []

    async def send(frame):
        frames.append(frame)

    asyncio.run(stream.runner(send, None))
    assert frames == [{"type": "http.response.body", "body": b"first\n", "more_body": True}]
    assert response.closed


def test_update_restarts_image(monkeypatch):
    server, thread, _ = _worker()
    started, removed = _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("update_image")
    try:
        status, _, response = _invoke(runtime["agentRuntimeArn"])
        assert status == 200
        asyncio.run(response.runner(_discard, None))
        agentcore._update_agent_runtime(runtime["agentRuntimeId"], json.dumps({
            "agentRuntimeArtifact": {"containerConfiguration": {"containerUri": "example.local/worker:2"}},
            "roleArn": "arn:aws:iam::000000000000:role/agentcore",
            "networkConfiguration": {"networkMode": "PUBLIC"},
        }).encode())
        assert removed == [True]
        current = agentcore._runtimes[runtime["agentRuntimeId"]]
        status, _, response = _invoke(current["agentRuntimeArn"])
        assert status == 200
        assert [image for image, _ in started] == ["example.local/worker:1", "example.local/worker:2"]
        asyncio.run(response.runner(_discard, None))
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()


def test_without_docker_the_invocation_echoes(monkeypatch):
    monkeypatch.setitem(sys.modules, "docker", None)
    monkeypatch.setattr(agentcore, "_docker", None)
    runtime = _runtime(name="no_docker_echo")
    try:
        status, _, body = _invoke(runtime["agentRuntimeArn"], body=b'{"prompt":"hi"}')
        assert status == 200
        assert json.loads(body)["input"] == {"prompt": "hi"}
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_agentcore_resource_policy_survives_update_and_default_endpoint_takes_one():
    ctl = _client("bedrock-agentcore-control")
    created = _create(ctl, f"rt_{_uuid_mod.uuid4().hex[:8]}")
    rid, arn = created["agentRuntimeId"], created["agentRuntimeArn"]
    default_arn = f"{arn}/runtime-endpoint/DEFAULT"

    def policy(resource):
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"},
            "Action": "bedrock-agentcore:InvokeAgentRuntime", "Resource": resource}]})

    try:
        ctl.put_resource_policy(resourceArn=arn, policy=policy(arn))
        ctl.put_resource_policy(resourceArn=default_arn, policy=policy(default_arn))
        ctl.update_agent_runtime(agentRuntimeId=rid, agentRuntimeArtifact=_ARTIFACT,
                                 roleArn=_ROLE, networkConfiguration=_NET)
        assert ctl.get_resource_policy(resourceArn=arn)["policy"] == policy(arn)
        assert ctl.get_resource_policy(resourceArn=default_arn)["policy"] == policy(default_arn)
    finally:
        ctl.delete_agent_runtime(agentRuntimeId=rid)


def test_agentcore_state_with_legacy_arns_moves_to_aws_arns():
    from ministack.core.responses import AccountRegionScopedDict
    from ministack.services import bedrock_agentcore as svc

    runtimes, endpoints = AccountRegionScopedDict(), AccountRegionScopedDict()
    runtimes.set_scoped("000000000000", "us-east-1", "old-AbCdEfGhIj", {
        "agentRuntimeId": "old-AbCdEfGhIj", "agentRuntimeVersion": "3",
        "agentRuntimeArn": "arn:aws:bedrock-agentcore:us-east-1:000000000000:agent/1234:3",
        "_uuid": "1234",
    })
    endpoints.set_scoped("000000000000", "us-east-1", "old-AbCdEfGhIj", {"prod": {
        "name": "prod", "agentRuntimeArn": "x",
        "agentRuntimeEndpointArn": "arn:aws:bedrock-agentcore:us-east-1:000000000000:agentEndpoint/5678",
    }})
    saved = svc.get_state()
    try:
        svc.load_persisted_state({"runtimes": runtimes, "endpoints": endpoints})
        runtime_arn = "arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/old-AbCdEfGhIj"
        record = svc._runtimes.get_scoped("000000000000", "us-east-1", "old-AbCdEfGhIj")
        assert record["agentRuntimeArn"] == runtime_arn and "_uuid" not in record
        eps = svc._endpoints.get_scoped("000000000000", "us-east-1", "old-AbCdEfGhIj")
        assert eps["prod"]["agentRuntimeEndpointArn"] == f"{runtime_arn}/runtime-endpoint/prod"
        assert eps["DEFAULT"]["agentRuntimeEndpointArn"] == f"{runtime_arn}/runtime-endpoint/DEFAULT"
        assert eps["DEFAULT"]["liveVersion"] == "3"
    finally:
        svc.load_persisted_state(saved)


def test_agentcore_memory_lifecycle_and_pagination():
    control = _client("bedrock-agentcore-control")
    name = f"memory_{_uuid_mod.uuid4().hex[:8]}"
    created = control.create_memory(name=name, eventExpiryDuration=30, tags={"team": "a"})
    memory_id = created["memory"]["id"]
    assert created["memory"]["status"] == "CREATING"
    assert isinstance(created["memory"]["createdAt"], datetime.datetime)
    second_memory_id = None

    try:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        assert memory["name"] == name
        assert memory["eventExpiryDuration"] == 30

        second = control.create_memory(
            name=f"memory_{_uuid_mod.uuid4().hex[:8]}", eventExpiryDuration=14
        )
        second_memory_id = second["memory"]["id"]
        assert control.list_memories(maxResults=1)["nextToken"]

        updated = control.update_memory(
            memoryId=memory_id,
            description="Explicit long-term records",
            eventExpiryDuration=60,
            addIndexedKeys=[{"key": "source", "type": "STRING"}],
            namespaceKeys=[{"key": "tenant"}],
        )["memory"]
        assert updated["status"] == "UPDATING"
        memory = control.get_memory(memoryId=memory_id)["memory"]
        assert memory["description"] == "Explicit long-term records"
        assert memory["eventExpiryDuration"] == 60
        assert memory["indexedKeys"] == [{"key": "source", "type": "STRING"}]
        assert memory["namespaceKeys"] == [{"key": "tenant"}]

        with pytest.raises(ClientError) as exc:
            control.update_memory(
                memoryId=memory_id,
                eventExpiryDuration=90,
                memoryStrategies={
                    "deleteMemoryStrategies": [{"memoryStrategyId": "missing_strategy-abcdefghij"}]
                },
            )
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
        assert control.get_memory(memoryId=memory_id)["memory"][
            "eventExpiryDuration"
        ] == 60
        with pytest.raises(ClientError) as exc:
            control.get_memory(memoryId=created["memory"]["arn"])
        assert exc.value.response["Error"]["Code"] == "ValidationException"
    finally:
        control.delete_memory(memoryId=memory_id)
        if second_memory_id:
            control.delete_memory(memoryId=second_memory_id)


def test_agentcore_memory_strategies_are_recorded():
    control = _client("bedrock-agentcore-control")
    memory = control.create_memory(
        name=f"memory_{_uuid_mod.uuid4().hex[:8]}",
        eventExpiryDuration=7,
        memoryStrategies=[{"semanticMemoryStrategy": {
            "name": "facts", "namespaces": ["/facts/{actorId}"],
        }}],
    )["memory"]
    try:
        [strategy] = memory["strategies"]
        assert strategy["type"] == "SEMANTIC"
        assert strategy["name"] == "facts"
        assert strategy["namespaces"] == ["/facts/{actorId}"]
        assert strategy["status"] == "ACTIVE"
        assert re.fullmatch(r"facts-[a-zA-Z0-9]{10}", strategy["strategyId"])

        updated = control.update_memory(memoryId=memory["id"], memoryStrategies={
            "modifyMemoryStrategies": [{
                "memoryStrategyId": strategy["strategyId"], "description": "changed",
            }],
            "addMemoryStrategies": [{"summaryMemoryStrategy": {"name": "summary"}}],
        })["memory"]
        assert [(s["type"], s.get("description")) for s in updated["strategies"]] == [
            ("SEMANTIC", "changed"), ("SUMMARIZATION", None)]

        control.update_memory(memoryId=memory["id"], memoryStrategies={
            "deleteMemoryStrategies": [{"memoryStrategyId": strategy["strategyId"]}],
        })
        remaining = control.get_memory(memoryId=memory["id"])["memory"]["strategies"]
        assert [s["type"] for s in remaining] == ["SUMMARIZATION"]
    finally:
        control.delete_memory(memoryId=memory["id"])


# --- Memory data plane (bedrock-agentcore) ---

def _memory(control, **overrides):
    args = {"name": f"memory_{_uuid_mod.uuid4().hex[:8]}",
            "eventExpiryDuration": 30}
    args.update(overrides)
    return control.create_memory(**args)["memory"]


_TS = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


def _convo(role, text):
    return {"conversational": {"role": role, "content": {"text": text}}}


def test_agentcore_memory_events_data_plane():
    control = _client("bedrock-agentcore-control")
    dp = _client("bedrock-agentcore")
    memory = _memory(control)
    memory_id = memory["id"]
    try:
        with pytest.raises(ClientError) as exc:
            dp.create_event(
                memoryId=f"missing-{_uuid_mod.uuid4().hex[:10]}",
                actorId="user-1", eventTimestamp=_TS, payload=[_convo("USER", "hi")])
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"

        resp = dp.create_event(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            eventTimestamp=_TS, payload=[_convo("USER", "hello")],
            metadata={"source": {"stringValue": "test"}},
        )
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 201
        event = resp["event"]
        assert re.fullmatch(r"[0-9]+#[a-fA-F0-9]+", event["eventId"])
        assert event["sessionId"] == "s1" and event["actorId"] == "user-1"
        assert event["metadata"] == {"source": {"stringValue": "test"}}

        # A repeated clientToken replays the stored event.
        once = dp.create_event(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            eventTimestamp=_TS, payload=[_convo("USER", "dup")],
            clientToken="tok-1")["event"]
        twice = dp.create_event(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            eventTimestamp=_TS, payload=[_convo("USER", "dup")],
            clientToken="tok-1")["event"]
        assert twice["eventId"] == once["eventId"]

        # No sessionId generates one.
        auto = dp.create_event(
            memoryId=memory_id, actorId="user-2", eventTimestamp=_TS,
            payload=[_convo("USER", "x")])["event"]
        assert auto["sessionId"]

        branched = dp.create_event(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            eventTimestamp=_TS, payload=[_convo("ASSISTANT", "alt reply")],
            branch={"name": "alt", "rootEventId": event["eventId"]})["event"]

        # The memory ARN is accepted where the id is.
        via_arn = dp.create_event(
            memoryId=memory["arn"], actorId="user-1", sessionId="s2",
            eventTimestamp=_TS, payload=[_convo("USER", "arn path")])["event"]
        assert via_arn["memoryId"] == memory_id

        listed = dp.list_events(
            memoryId=memory_id, actorId="user-1", sessionId="s1")["events"]
        ids = [e["eventId"] for e in listed]
        assert ids == [event["eventId"], once["eventId"], branched["eventId"]]

        without = dp.list_events(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            includePayloads=False)["events"]
        assert all("payload" not in e for e in without)

        only_branch = dp.list_events(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            filter={"branch": {"name": "alt"}})["events"]
        assert [e["eventId"] for e in only_branch] == [branched["eventId"]]
        with_parents = dp.list_events(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            filter={"branch": {"name": "alt", "includeParentBranches": True}})["events"]
        assert {e["eventId"] for e in with_parents} == {
            event["eventId"], branched["eventId"]}

        filtered = dp.list_events(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            filter={"eventMetadata": [
                {"left": {"metadataKey": "source"}, "operator": "EQUALS_TO",
                 "right": {"metadataValue": {"stringValue": "test"}}}]})["events"]
        assert [e["eventId"] for e in filtered] == [event["eventId"]]

        got = dp.get_event(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            eventId=event["eventId"])["event"]
        assert got["payload"][0]["conversational"]["role"] == "USER"

        sessions = dp.list_sessions(
            memoryId=memory_id, actorId="user-1")["sessionSummaries"]
        assert [s["sessionId"] for s in sessions] == ["s1", "s2"]
        assert all(isinstance(s["createdAt"], datetime.datetime) for s in sessions)

        actors = {a["actorId"] for a in
                  dp.list_actors(memoryId=memory_id)["actorSummaries"]}
        assert {"user-1", "user-2"} <= actors

        assert dp.delete_event(
            memoryId=memory_id, actorId="user-1", sessionId="s1",
            eventId=branched["eventId"])["eventId"] == branched["eventId"]
        with pytest.raises(ClientError) as exc:
            dp.get_event(
                memoryId=memory_id, actorId="user-1", sessionId="s1",
                eventId=branched["eventId"])
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
    finally:
        control.delete_memory(memoryId=memory_id)


def test_agentcore_memory_records_data_plane():
    control = _client("bedrock-agentcore-control")
    dp = _client("bedrock-agentcore")
    memory = _memory(control, memoryStrategies=[{"semanticMemoryStrategy": {
        "name": "facts", "namespaces": ["/facts"]}}])
    memory_id = memory["id"]
    strategy_id = memory["strategies"][0]["strategyId"]
    try:
        created = dp.batch_create_memory_records(
            memoryId=memory_id,
            records=[
                {"requestIdentifier": "r1", "namespaces": ["/facts/user-1"],
                 "content": {"text": "the user likes dogs"},
                 "timestamp": _TS, "memoryStrategyId": strategy_id,
                 "metadata": {"kind": {"stringValue": "fact"}}},
                {"requestIdentifier": "r2", "namespaces": ["/facts/user-2"],
                 "content": {"text": "the user prefers cats"},
                 "timestamp": _TS, "memoryStrategyId": strategy_id},
                {"requestIdentifier": "bad id!", "namespaces": ["/x"],
                 "content": {"text": "y"}, "timestamp": _TS},
            ])
        assert [r["status"] for r in created["successfulRecords"]] == [
            "SUCCEEDED", "SUCCEEDED"]
        assert [r["status"] for r in created["failedRecords"]] == ["FAILED"]
        ids = {r["requestIdentifier"]: r["memoryRecordId"]
               for r in created["successfulRecords"]}
        assert all(re.fullmatch(r"mem-.{40}", rid) for rid in ids.values())
        assert created["ResponseMetadata"]["HTTPStatusCode"] == 201

        got = dp.get_memory_record(
            memoryId=memory_id, memoryRecordId=ids["r1"])["memoryRecord"]
        assert got["content"]["text"] == "the user likes dogs"
        assert got["namespaces"] == ["/facts/user-1"]
        assert got["metadata"] == {"kind": {"stringValue": "fact"}}

        listed = dp.list_memory_records(memoryId=memory_id)["memoryRecordSummaries"]
        assert len(listed) == 2
        one_ns = dp.list_memory_records(
            memoryId=memory_id, namespace="/facts/user-1")["memoryRecordSummaries"]
        assert [r["memoryRecordId"] for r in one_ns] == [ids["r1"]]
        wild = dp.list_memory_records(
            memoryId=memory_id, namespace="/facts/*")["memoryRecordSummaries"]
        assert len(wild) == 2
        by_meta = dp.list_memory_records(
            memoryId=memory_id,
            metadataFilters=[{"left": {"metadataKey": "kind"},
                              "operator": "EQUALS_TO",
                              "right": {"metadataValue": {"stringValue": "fact"}}}],
        )["memoryRecordSummaries"]
        assert [r["memoryRecordId"] for r in by_meta] == [ids["r1"]]

        hits = dp.retrieve_memory_records(
            memoryId=memory_id, namespace="/facts/*",
            searchCriteria={"searchQuery": "dogs",
                            "memoryStrategyId": strategy_id},
        )["memoryRecordSummaries"]
        assert [r["memoryRecordId"] for r in hits] == [ids["r1"]]
        assert hits[0]["score"] > 0

        updated = dp.batch_update_memory_records(
            memoryId=memory_id,
            records=[{"memoryRecordId": ids["r1"], "timestamp": _TS,
                      "content": {"text": "the user likes dogs and cats"}}])
        assert updated["successfulRecords"][0]["status"] == "SUCCEEDED"
        assert dp.get_memory_record(
            memoryId=memory_id, memoryRecordId=ids["r1"]
        )["memoryRecord"]["content"]["text"] == "the user likes dogs and cats"
        missing = dp.batch_update_memory_records(
            memoryId=memory_id,
            records=[{"memoryRecordId": "mem-" + "0" * 40, "timestamp": _TS}])
        assert missing["failedRecords"][0]["status"] == "FAILED"

        assert dp.delete_memory_record(
            memoryId=memory_id, memoryRecordId=ids["r2"]
        )["memoryRecordId"] == ids["r2"]
        deleted = dp.batch_delete_memory_records(
            memoryId=memory_id, records=[{"memoryRecordId": ids["r1"]}])
        assert deleted["successfulRecords"][0]["status"] == "SUCCEEDED"
        assert dp.list_memory_records(
            memoryId=memory_id)["memoryRecordSummaries"] == []
        with pytest.raises(ClientError) as exc:
            dp.get_memory_record(memoryId=memory_id, memoryRecordId=ids["r1"])
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
    finally:
        control.delete_memory(memoryId=memory_id)


def test_agentcore_memory_extraction_jobs_and_region_scope():
    control = _client("bedrock-agentcore-control")
    dp = _client("bedrock-agentcore")
    memory = _memory(control)
    memory_id = memory["id"]
    try:
        # Only FAILED extractions are listed and restartable; none ever run here.
        with pytest.raises(ClientError) as exc:
            dp.start_memory_extraction_job(
                memoryId=memory_id, extractionJob={"jobId": "job-1"})
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
        assert dp.list_memory_extraction_jobs(memoryId=memory_id)["jobs"] == []

        west = _client("bedrock-agentcore", "us-west-2")
        with pytest.raises(ClientError) as exc:
            west.list_actors(memoryId=memory_id)
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
    finally:
        control.delete_memory(memoryId=memory_id)


def test_agentcore_memory_delete_purges_data_plane_state():
    control = _client("bedrock-agentcore-control")
    dp = _client("bedrock-agentcore")
    memory = _memory(control)
    memory_id = memory["id"]
    dp.create_event(
        memoryId=memory_id, actorId="user-1", sessionId="s1",
        eventTimestamp=_TS, payload=[_convo("USER", "bye")])
    control.delete_memory(memoryId=memory_id)
    with pytest.raises(ClientError) as exc:
        dp.list_events(memoryId=memory_id, actorId="user-1", sessionId="s1")
    assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"


@pytest.mark.skipif(
    not _AUTH_ENABLED,
    reason="cross-account authorization requires a MiniStack server with AUTH=true",
)
def test_agentcore_memory_arn_from_another_account_is_denied():
    """Memory takes no resource policy, so another account's ARN is refused."""
    control = _client("bedrock-agentcore-control", access_key="111111111111")
    memory = _memory(control)
    try:
        other = _client("bedrock-agentcore", access_key="222222222222")
        with pytest.raises(ClientError) as exc:
            other.list_actors(memoryId=memory["arn"])
        assert exc.value.response["Error"]["Code"] == "AccessDeniedException"
        owner = _client("bedrock-agentcore", access_key="111111111111")
        assert owner.list_actors(memoryId=memory["arn"])["actorSummaries"] == []
    finally:
        control.delete_memory(memoryId=memory["id"])


# ---------------------------------------------------------------------------
# Code Interpreter control plane (custom code interpreters)
# ---------------------------------------------------------------------------

_CI_NET = {"networkMode": "SANDBOX"}


def _create_ci(ctl, name, **extra):
    return ctl.create_code_interpreter(
        name=name, networkConfiguration=_CI_NET, **extra)


def test_agentcore_summaries_omit_description_when_unset():
    """Measured on AWS: a code interpreter or runtime version summary has no description key when none is set,
    and a code interpreter summary has no networkConfiguration."""
    ctl = _client("bedrock-agentcore-control")
    cid = _create_ci(ctl, f"ci_{_uuid_mod.uuid4().hex[:8]}")["codeInterpreterId"]
    runtime = ctl.create_agent_runtime(
        agentRuntimeName=f"rt_{_uuid_mod.uuid4().hex[:8]}", roleArn=_ROLE,
        networkConfiguration={"networkMode": "PUBLIC"},
        agentRuntimeArtifact={"containerConfiguration": {
            "containerUri": "000000000000.dkr.ecr.us-east-1.amazonaws.com/agent:v1"}})
    rid = runtime["agentRuntimeId"]
    try:
        listed = ctl.list_code_interpreters(type="CUSTOM")["codeInterpreterSummaries"]
        summary = next(s for s in listed if s["codeInterpreterId"] == cid)
        assert "description" not in summary and "networkConfiguration" not in summary
        versions = ctl.list_agent_runtime_versions(agentRuntimeId=rid)["agentRuntimes"]
        assert [v["agentRuntimeVersion"] for v in versions] == ["1"]
        assert "description" not in versions[0]
    finally:
        ctl.delete_code_interpreter(codeInterpreterId=cid)
        ctl.delete_agent_runtime(agentRuntimeId=rid)


def test_agentcore_code_interpreter_lifecycle():
    ctl = _client("bedrock-agentcore-control")
    name = f"ci_{_uuid_mod.uuid4().hex[:8]}"
    created = _create_ci(
        ctl, name, description="sandbox", executionRoleArn=_ROLE,
        tags={"env": "test"})
    cid = created["codeInterpreterId"]
    assert re.fullmatch(rf"{name}-[a-zA-Z0-9]{{10}}", cid)
    assert created["status"] == "CREATING"
    assert created["codeInterpreterArn"] == (
        f"arn:aws:bedrock-agentcore:us-east-1:000000000000:code-interpreter-custom/{cid}")
    try:
        got = ctl.get_code_interpreter(codeInterpreterId=cid)
        assert got["status"] == "READY"
        assert got["name"] == name
        assert got["description"] == "sandbox"
        assert got["executionRoleArn"] == _ROLE
        assert got["networkConfiguration"] == _CI_NET
        assert got["codeInterpreterArn"] == created["codeInterpreterArn"]
        assert got["createdAt"] <= got["lastUpdatedAt"]

        listed = ctl.list_code_interpreters()["codeInterpreterSummaries"]
        summary = next(s for s in listed if s["codeInterpreterId"] == cid)
        assert summary["name"] == name
        assert summary["status"] == "READY"
        assert summary["description"] == "sandbox"
        # AWS lists its built-in aws.codeinterpreter.v1 here; Ministack cannot run it, so none is listed.
        assert not ctl.list_code_interpreters(type="SYSTEM")["codeInterpreterSummaries"]
        custom = ctl.list_code_interpreters(type="CUSTOM")["codeInterpreterSummaries"]
        assert cid in [s["codeInterpreterId"] for s in custom]
    finally:
        deleted = ctl.delete_code_interpreter(codeInterpreterId=cid)
        assert deleted["status"] == "DELETING"
        assert deleted["codeInterpreterId"] == cid

    with pytest.raises(ClientError) as exc:
        ctl.get_code_interpreter(codeInterpreterId=cid)
    assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
    with pytest.raises(ClientError) as exc:
        ctl.delete_code_interpreter(codeInterpreterId=cid)
    assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"


def test_agentcore_code_interpreter_validation():
    ctl = _client("bedrock-agentcore-control")
    with pytest.raises(ClientError) as exc:
        _create_ci(ctl, "9starts-with-digit")
    assert exc.value.response["Error"]["Code"] == "ValidationException"

    # A VPC code interpreter needs the VPC configuration the model documents.
    with pytest.raises(ClientError) as exc:
        ctl.create_code_interpreter(
            name=f"ci_{_uuid_mod.uuid4().hex[:8]}",
            networkConfiguration={"networkMode": "VPC"})
    assert exc.value.response["Error"]["Code"] == "ValidationException"

    name = f"ci_{_uuid_mod.uuid4().hex[:8]}"
    cid = _create_ci(ctl, name)["codeInterpreterId"]
    try:
        with pytest.raises(ClientError) as exc:
            _create_ci(ctl, name)
        assert exc.value.response["Error"]["Code"] == "ConflictException"
    finally:
        ctl.delete_code_interpreter(codeInterpreterId=cid)


def test_agentcore_code_interpreter_list_paginates():
    ctl = _client("bedrock-agentcore-control")
    suffix = _uuid_mod.uuid4().hex[:8]
    ids = [_create_ci(ctl, f"cip_{suffix}_{i}")["codeInterpreterId"] for i in range(2)]
    try:
        first = ctl.list_code_interpreters(maxResults=1)
        assert len(first["codeInterpreterSummaries"]) == 1
        assert first.get("nextToken")
        seen = {s["codeInterpreterId"] for s in _collect_pages(
            ctl.list_code_interpreters, "codeInterpreterSummaries", maxResults=1)}
        assert set(ids) <= seen
    finally:
        for cid in ids:
            ctl.delete_code_interpreter(codeInterpreterId=cid)


# ---------------------------------------------------------------------------
# Code Interpreter sessions: Start/Get/List/StopCodeInterpreterSession and InvokeCodeInterpreter.
# Shapes and messages below are the ones a real AWS account (us-east-1) answered for a custom
# SANDBOX code interpreter.
# ---------------------------------------------------------------------------

_CI_JSON = {"content-type": "application/json"}


def _ci_record(network=None, name=None):
    status, _, body = agentcore._create_code_interpreter(json.dumps({
        "name": name or f"ci_{_uuid_mod.uuid4().hex[:8]}",
        "networkConfiguration": network or {"networkMode": "SANDBOX"},
    }).encode())
    assert status == 202
    return json.loads(body)["codeInterpreterId"]


def _ci(method, path, body=None, headers=None, query=None):
    status, response_headers, payload = asyncio.run(agentcore.handle_request(
        method, path, headers or _CI_JSON,
        b"" if body is None else json.dumps(body).encode(), query or {}))
    return status, response_headers, payload


def _ci_start(cid, **body):
    return _ci("PUT", f"/code-interpreters/{cid}/sessions/start", {"name": "session", **body})


def _ci_session(cid, **body):
    status, _, payload = _ci_start(cid, **body)
    assert status == 200, payload
    return json.loads(payload)["sessionId"]


def _ci_get(cid, sid):
    return _ci("GET", f"/code-interpreters/{cid}/sessions/get", query={"sessionId": [sid]})


def _ci_stop(cid, sid):
    return _ci("PUT", f"/code-interpreters/{cid}/sessions/stop", {}, query={"sessionId": [sid]})


def _ci_tool(cid, sid, name, arguments=None):
    body = {"name": name, **({"arguments": arguments} if arguments is not None else {})}
    status, headers, payload = _ci("POST", f"/code-interpreters/{cid}/tools/invoke", body,
                                   {**_CI_JSON, "x-amzn-code-interpreter-session-id": sid})
    if status != 200:
        return status, json.loads(payload)
    assert headers["Content-Type"] == "application/vnd.amazon.eventstream"
    assert headers["x-amzn-code-interpreter-session-id"] == sid
    events = _events(_run_stream(payload) if isinstance(payload, StreamingResponse) else payload)
    assert [kind for kind, _ in events] == ["result"]
    return status, events[0][1]


def _ci_error(response):
    status, headers, payload = response
    return status, headers["x-amzn-errortype"], json.loads(payload)["message"]


def _fake_ci_docker(monkeypatch, ministack_network=None):
    """A Docker client that records containers, execs and archives, and runs nothing. With `ministack_network`,
    MiniStack itself runs in a container on that network."""
    created, removed, execs, archives = [], [], [], []
    networks = []
    me = types.SimpleNamespace(id="ministack-self", reload=lambda: None, attrs={"Image": "sha256:gateway", "NetworkSettings": {"Networks": {
        ministack_network: {"IPAddress": "172.30.0.2"}}}})

    class Network:
        def __init__(self, name, kwargs):
            self.name, self.kwargs, self.connected, self.disconnected, self.removed = name, kwargs, [], [], False

        def connect(self, container, **kwargs):
            self.connected.append((getattr(container, "id", container), kwargs))

        def disconnect(self, container, **kwargs):
            self.disconnected.append(getattr(container, "id", container))

        def remove(self):
            self.removed = True

    def create_network(name, **kwargs):
        network = Network(name, kwargs)
        networks.append(network)
        return network

    class Container:
        status = "running"

        def __init__(self, kwargs):
            self.id = _uuid_mod.uuid4().hex
            self.kwargs = kwargs

        def start(self):
            pass

        def reload(self):
            pass

        def remove(self, force=False, v=False):
            assert v
            removed.append(self.id)

        def put_archive(self, path, data):
            archives.append((self.id, path, data))
            return True

    class Containers:
        def get(self, _name):
            if not ministack_network:
                raise RuntimeError("MiniStack is not in Docker")
            return me

        def create(self, image, **kwargs):
            container = Container({"image": image, **kwargs})
            created.append(container)
            return container

        def list(self, **_kwargs):
            return []

    class Api:
        def exec_create(self, container, cmd, **kwargs):
            execs.append((container, cmd, kwargs))
            return {"Id": f"exec-{len(execs)}"}

        def exec_start(self, exec_id, stream=False, **_kwargs):
            # The session's setup reports the shell it found; a command's output is not read here.
            return iter(()) if stream else b"/bin/bash\n"

        def exec_inspect(self, exec_id):
            return {"ExitCode": 0, "Running": False}

    client = types.SimpleNamespace(containers=Containers(), api=Api(), ping=lambda: True,
                                   images=types.SimpleNamespace(pull=lambda image: None),
                                   networks=types.SimpleNamespace(create=create_network))
    _fake_ci_docker.networks = networks
    monkeypatch.setitem(sys.modules, "docker", types.SimpleNamespace(
        errors=types.SimpleNamespace(ImageNotFound=type("ImageNotFound", (Exception,), {})),
        from_env=lambda **_kwargs: client))
    monkeypatch.setattr(agentcore, "_docker", None)
    return created, removed, execs, archives


def test_ci_session_lifecycle_matches_aws_shapes(monkeypatch):
    created, removed, _, _ = _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        status, _, payload = _ci_start(cid, name="ministack-session", sessionTimeoutSeconds=900)
        assert status == 200
        started = json.loads(payload)
        assert set(started) == {"codeInterpreterIdentifier", "sessionId", "createdAt"}
        assert started["codeInterpreterIdentifier"] == cid
        sid = started["sessionId"]
        assert re.fullmatch(r"[0-9A-Z]{26}", sid)
        assert len(created) == 1

        status, _, payload = _ci_get(cid, sid)
        assert status == 200
        assert json.loads(payload) == {
            "codeInterpreterIdentifier": cid, "sessionId": sid, "name": "ministack-session",
            "createdAt": started["createdAt"], "sessionTimeoutSeconds": 900, "status": "READY"}

        status, _, payload = _ci("POST", f"/code-interpreters/{cid}/sessions/list", {})
        assert status == 200
        items = json.loads(payload)["items"]
        assert items == [{"codeInterpreterIdentifier": cid, "sessionId": sid, "name": "ministack-session",
                          "status": "READY", "createdAt": started["createdAt"],
                          "lastUpdatedAt": started["createdAt"]}]

        status, _, payload = _ci_stop(cid, sid)
        assert status == 200
        stopped = json.loads(payload)
        assert set(stopped) == {"codeInterpreterIdentifier", "sessionId", "lastUpdatedAt"}
        assert removed == [created[0].id]
        assert json.loads(_ci_get(cid, sid)[2])["status"] == "TERMINATED"

        assert _ci_error(_ci_stop(cid, sid)) == (409, "ConflictException", f"Session already terminated: {sid}")
        assert _ci_tool(cid, sid, "getTask", {"taskId": "x"}) == (400, {
            "__type": "ValidationException", "message": f"Code interpreter session {sid} is not active"})

        def listed(status_filter):
            return [i["sessionId"] for i in json.loads(_ci(
                "POST", f"/code-interpreters/{cid}/sessions/list", {"status": status_filter})[2])["items"]]
        assert listed("READY") == [] and listed("TERMINATED") == [sid]
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_session_timeout_defaults_to_900_seconds_and_ends_the_session(monkeypatch):
    created, removed, _, _ = _fake_ci_docker(monkeypatch)
    now = [1_000_000.0]
    monkeypatch.setattr(agentcore, "_ci_clock", lambda: now[0])
    cid = _ci_record()
    try:
        sid = _ci_session(cid)
        assert json.loads(_ci_get(cid, sid)[2])["sessionTimeoutSeconds"] == 900
        now[0] += 899
        assert json.loads(_ci_get(cid, sid)[2])["status"] == "READY"
        now[0] += 2
        assert json.loads(_ci_get(cid, sid)[2])["status"] == "TERMINATED"
        assert removed == [created[0].id]
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_expired_session_ends_on_any_agentcore_call(monkeypatch):
    created, removed, _, _ = _fake_ci_docker(monkeypatch)
    now = [1_000_000.0]
    monkeypatch.setattr(agentcore, "_ci_clock", lambda: now[0])
    cid = _ci_record()
    try:
        _ci_session(cid, sessionTimeoutSeconds=60)
        now[0] += 61
        assert _ci("POST", "/runtimes", {})[0] == 200
        assert removed == [created[0].id]
        assert created[0].id not in agentcore._live_container_ids()
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_client_token_returns_the_same_session(monkeypatch):
    created, _, _, _ = _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    token = "a" * 47
    try:
        sid = _ci_session(cid, clientToken=token)
        assert _ci_session(cid, clientToken=token) == sid
        assert len(created) == 1
        assert _ci_error(_ci_start(cid, name="other", clientToken=token)) == (
            409, "ConflictException",
            f"Same client token used with different request parameters for resource id: {sid}")
        _ci_stop(cid, sid)
        # A stopped session still answers its token, as AWS does.
        assert _ci_session(cid, clientToken=token) == sid
        assert len(created) == 1
    finally:
        agentcore._delete_code_interpreter(cid)


@pytest.mark.parametrize("network,expect", [
    ({"networkMode": "SANDBOX"}, {"network_mode": "none"}),
    ({"networkMode": "VPC", "vpcConfig": {"subnets": ["subnet-1"], "securityGroups": ["sg-1"]}},
     {"network_mode": "none"}),
    ({"networkMode": "PUBLIC"}, {}),
])
def test_ci_session_container_follows_the_network_mode(monkeypatch, network, expect):
    created, _, _, _ = _fake_ci_docker(monkeypatch)
    monkeypatch.delenv("DOCKER_NETWORK", raising=False)
    cid = _ci_record(network)
    try:
        _ci_session(cid)
        kwargs = created[0].kwargs
        assert kwargs.get("network_mode") == expect.get("network_mode")
        assert "network" not in kwargs
    finally:
        agentcore._delete_code_interpreter(cid)


@pytest.mark.parametrize("network,expect", [
    ({"networkMode": "SANDBOX"}, {"network_mode": "none"}),
    ({"networkMode": "PUBLIC"}, {"network": "ministack-net"}),
])
def test_ci_session_network_when_ministack_runs_in_docker(monkeypatch, network, expect):
    """MiniStack's own network reaches every container on it and the internet, which a SANDBOX session must not
    (a real one could not resolve example.com): it gets no network even when MiniStack is in Docker. Only PUBLIC
    joins MiniStack's network."""
    created, _, _, _ = _fake_ci_docker(monkeypatch, ministack_network="ministack-net")
    monkeypatch.delenv("DOCKER_NETWORK", raising=False)
    cid = _ci_record(network)
    try:
        _ci_session(cid)
        kwargs = created[0].kwargs
        assert {key: kwargs[key] for key in ("network", "network_mode", "dns") if key in kwargs} == expect
    finally:
        agentcore._delete_code_interpreter(cid)


_CI_VPC = {"networkMode": "VPC", "vpcConfig": {"subnets": ["subnet-1"], "securityGroups": ["sg-1"]}}


def test_ci_vpc_session_gets_an_internal_network_shared_only_with_ministack(monkeypatch):
    """On AWS a VPC session reaches S3 through the customer's VPC (an endpoint or a NAT). Here its own internal
    network holds only it and MiniStack, under MiniStack's advertised host name; the network goes with the session."""
    created, removed, _, _ = _fake_ci_docker(monkeypatch, ministack_network="ministack-net")
    monkeypatch.setenv("HOSTNAME", "ministack-self")
    monkeypatch.setenv("MINISTACK_HOST", "ministack")
    cid = _ci_record(_CI_VPC)
    try:
        sid = _ci_session(cid)
        [network] = _fake_ci_docker.networks
        assert network.name == f"ministack-ci-{sid.lower()}"
        assert network.kwargs["internal"] is True and network.kwargs["driver"] == "bridge"
        assert network.kwargs["labels"]["ministack.agentcore.code-interpreter-session"] == sid
        assert network.connected == [("ministack-self", {"aliases": ["ministack"]})]
        kwargs = created[0].kwargs
        assert kwargs["network"] == network.name and "network_mode" not in kwargs
        assert _ci_stop(cid, sid)[0] == 200
        assert removed == [created[0].id]
        assert network.disconnected == ["ministack-self"] and network.removed
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_vpc_session_has_no_network_when_ministack_runs_on_the_host(monkeypatch):
    created, _, _, _ = _fake_ci_docker(monkeypatch)
    cid = _ci_record(_CI_VPC)
    try:
        _ci_session(cid)
        assert created[0].kwargs["network_mode"] == "none" and _fake_ci_docker.networks == []
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_vpc_network_goes_when_the_interpreter_is_deleted(monkeypatch):
    _fake_ci_docker(monkeypatch, ministack_network="ministack-net")
    monkeypatch.setenv("HOSTNAME", "ministack-self")
    cid = _ci_record(_CI_VPC)
    _ci_session(cid)
    agentcore._delete_code_interpreter(cid)
    [network] = _fake_ci_docker.networks
    assert network.removed


def test_ci_public_session_joins_docker_network(monkeypatch):
    created, _, _, _ = _fake_ci_docker(monkeypatch)
    monkeypatch.setenv("DOCKER_NETWORK", "ministack-net")
    cid = _ci_record({"networkMode": "PUBLIC"})
    try:
        _ci_session(cid)
        assert created[0].kwargs["network"] == "ministack-net"
        assert "network_mode" not in created[0].kwargs
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_session_container_image_user_and_labels(monkeypatch):
    created, _, execs, _ = _fake_ci_docker(monkeypatch)
    monkeypatch.setenv("AGENTCORE_CODE_INTERPRETER_IMAGE", "example.local/interpreter:1")
    monkeypatch.setenv("MINISTACK_IMAGE_PREFIX", "mirror.local")
    cid = _ci_record()
    try:
        sid = _ci_session(cid)
        kwargs = created[0].kwargs
        assert kwargs["image"] == "mirror.local/example.local/interpreter:1"
        assert kwargs["labels"]["ministack"] == "agentcore"
        assert kwargs["labels"]["ministack.agentcore.code-interpreter"] == cid
        assert kwargs["labels"]["ministack.agentcore.code-interpreter-session"] == sid
        _ci_tool(cid, sid, "startCommandExecution", {"command": "echo hi"})
        command = execs[-1]
        assert command[0] == created[0].id
        assert command[1] == ["/bin/bash", "-c", "echo hi"]
        assert command[2]["user"] == "991:991"
        assert command[2]["workdir"] == "/opt/amazon/genesis1p-tools/var"
        assert command[2]["environment"]["HOME"] == "/opt/amazon/genesis1p-tools/var"
        assert command[2]["tty"] is True
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_default_image(monkeypatch):
    created, _, _, _ = _fake_ci_docker(monkeypatch)
    monkeypatch.delenv("AGENTCORE_CODE_INTERPRETER_IMAGE", raising=False)
    monkeypatch.delenv("MINISTACK_IMAGE_PREFIX", raising=False)
    cid = _ci_record()
    try:
        _ci_session(cid)
        assert created[0].kwargs["image"] == "public.ecr.aws/docker/library/node:24-bookworm"
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_write_files_sends_an_archive_owned_by_the_session_user(monkeypatch):
    import io
    import tarfile
    _, _, _, archives = _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        sid = _ci_session(cid)
        status, result = _ci_tool(cid, sid, "writeFiles", {"content": [
            {"path": ".tu/run/a.txt", "blob": base64.b64encode(b"from blob\n").decode()},
            {"path": "b.txt", "text": "from text\n"}]})
        assert status == 200
        assert result == {"content": [{"type": "text", "text": "Successfully wrote all 2 files"}],
                          "isError": False}
        _, path, data = archives[-1]
        assert path == "/opt/amazon/genesis1p-tools/var"
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            members = {m.name: m for m in tar.getmembers()}
            assert tar.extractfile(members[".tu/run/a.txt"]).read() == b"from blob\n"
            assert tar.extractfile(members["b.txt"]).read() == b"from text\n"
            assert members[".tu"].isdir() and members[".tu/run"].isdir()
            assert {(m.uid, m.gid) for m in members.values()} == {(991, 991)}
    finally:
        agentcore._delete_code_interpreter(cid)


@pytest.mark.parametrize("path", ["/tmp/abs.txt", "../escape.txt", "a/../../escape.txt"])
def test_ci_write_files_refuses_paths_outside_the_working_directory(monkeypatch, path):
    _, _, _, archives = _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        sid = _ci_session(cid)
        status, result = _ci_tool(cid, sid, "writeFiles", {"content": [{"path": path, "text": "x"}]})
        assert status == 200
        assert result == {"content": [{"type": "text", "text": (
            "Error executing tool write_files: Invalid file path: potential path traversal detected")}],
            "isError": True}
        assert archives == []
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_tool_errors_match_aws(monkeypatch):
    _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        sid = _ci_session(cid)
        assert _ci_tool(cid, sid, "writeFiles", {}) == (400, {
            "__type": "ValidationException", "message": "content field is required in argument."})
        assert _ci_tool(cid, sid, "startCommandExecution", {"command": ""}) == (200, {
            "content": [{"type": "text", "text": "Error executing tool start_command_execution: Command is required"}],
            "isError": True})
        task = "00000000-0000-0000-0000-000000000000"
        for name, tool in (("getTask", "get_task"), ("stopTask", "stop_task")):
            assert _ci_tool(cid, sid, name, {"taskId": task}) == (200, {
                "content": [{"type": "text", "text": f"Error executing tool {tool}: Task not found: {task}"}],
                "isError": True})
        status, body = _ci_tool(cid, sid, "notATool", {})
        assert status == 400 and body["__type"] == "ValidationException"
        assert _ci_tool(cid, "0" * 26, "getTask", {"taskId": task}) == (404, {
            "__type": "ResourceNotFoundException",
            "message": f"Session not found for code interpreter: {cid}"})
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_unknown_session_and_interpreter_are_not_found(monkeypatch):
    _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        missing = "0" * 26
        assert _ci_error(_ci_get(cid, missing)) == (404, "ResourceNotFoundException", f"Session not found: {missing}")
        assert _ci_error(_ci_stop(cid, missing))[:2] == (404, "ResourceNotFoundException")
    finally:
        agentcore._delete_code_interpreter(cid)
    for response in (_ci_start(cid), _ci_get(cid, "0" * 26),
                     _ci("POST", f"/code-interpreters/{cid}/sessions/list", {})):
        assert _ci_error(response)[:2] == (404, "ResourceNotFoundException")


@pytest.mark.parametrize("body,field", [
    ({"sessionTimeoutSeconds": 0}, "sessionTimeoutSeconds"),
    ({"sessionTimeoutSeconds": 28801}, "sessionTimeoutSeconds"),
    ({"name": "x" * 101}, "name"),
    ({"name": ""}, "name"),
    ({"clientToken": "short"}, "clientToken"),
])
def test_ci_start_validates_input(monkeypatch, body, field):
    created, _, _, _ = _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        status, error, message = _ci_error(_ci("PUT", f"/code-interpreters/{cid}/sessions/start", body))
        assert (status, error) == (400, "ValidationException") and field in message
        assert created == []
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_session_id_pattern_is_validated(monkeypatch):
    _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        assert _ci_error(_ci_get(cid, "not-a-session"))[:2] == (400, "ValidationException")
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_restored_sessions_are_terminated(monkeypatch):
    _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        sid = _ci_session(cid)
        state = agentcore.get_state()
        agentcore.load_persisted_state(state)
        # The container did not survive the restart, so neither did the session.
        assert json.loads(_ci_get(cid, sid)[2])["status"] == "TERMINATED"
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_deleting_the_interpreter_ends_its_sessions(monkeypatch):
    created, removed, _, _ = _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    _ci_session(cid)
    agentcore._delete_code_interpreter(cid)
    assert removed == [created[0].id]
    assert created[0].id not in agentcore._live_container_ids()


def test_ci_session_containers_are_live_for_the_reaper(monkeypatch):
    created, _, _, _ = _fake_ci_docker(monkeypatch)
    cid = _ci_record()
    try:
        _ci_session(cid)
        assert created[0].id in agentcore._live_container_ids()
    finally:
        agentcore._delete_code_interpreter(cid)


def test_ci_start_without_docker_is_an_internal_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "docker", None)
    monkeypatch.setattr(agentcore, "_docker", None)
    cid = _ci_record()
    try:
        assert _ci_error(_ci_start(cid))[:2] == (500, "InternalServerException")
    finally:
        agentcore._delete_code_interpreter(cid)


# --- the same tools against a real container (needs Docker) ---

def _docker_available():
    try:
        import docker
        docker.from_env(timeout=5).ping()
        return True
    except Exception:
        return False


_CI_TEST_IMAGE = "public.ecr.aws/docker/library/python:3.13-slim"


@pytest.mark.parametrize("failure", [None, "host", "volume", "helper", "attach", "create", "copy", "start", "prepare"])
def test_ci_disk_lifecycle(monkeypatch, caplog, failure):
    import docker
    from unittest.mock import Mock
    from ministack.services import lambda_svc

    created, removed, _, _ = _fake_ci_docker(monkeypatch, None if failure == "host" else "bridge")
    monkeypatch.setenv("HOSTNAME", "gateway")
    sys.modules["docker"].types = docker.types
    client = agentcore._docker_client()
    volume = Mock(attrs={"Mountpoint": "/vol/data"})
    volume.name = "backing"
    client.volumes = Mock()
    client.volumes.list.return_value = []
    client.volumes.create.return_value = volume
    helper = Mock()
    helper.exec_run.return_value = (0, b"")
    client.containers.create_helper = Mock(return_value=helper)
    if failure == "volume":
        client.volumes.create.side_effect = RuntimeError("volume")
    if failure == "helper":
        helper.start.side_effect = RuntimeError("helper")
    if failure == "attach":
        helper.exec_run.return_value = (1, b"no loop")
    create = client.containers.create
    attempts = []

    def make(image, **kwargs):
        if kwargs.get("privileged"):
            return client.containers.create_helper(image, **kwargs)
        attempts.append(kwargs)
        if failure == "create" and len(attempts) == 1:
            raise RuntimeError("volume mount failed")
        container = create(image, **kwargs)
        if failure == "start" and len(attempts) == 1:
            container.start = Mock(side_effect=RuntimeError("volume mount failed"))
        return container

    client.containers.create = make
    monkeypatch.setattr(lambda_svc, "_wire_cognito_issuer_host",
                        lambda *args, copies, **kw: copies.append(("target", "source")))
    copy = Mock(side_effect=RuntimeError("copy") if failure == "copy" else None)
    monkeypatch.setattr(lambda_svc, "_docker_cp_file", copy)
    if failure == "prepare":
        monkeypatch.setattr(agentcore, "_ci_root_exec", lambda *args: (1, "prepare"))
    record = {"codeInterpreterId": "ci", "networkConfiguration": {"networkMode": "SANDBOX"}}
    if failure in ("prepare", "copy"):
        with pytest.raises(RuntimeError, match=failure):
            agentcore._ci_start_container(record, "sid")
    else:
        container = agentcore._ci_start_container(record, "sid")
        agentcore._remove_container(container)
        if failure:
            assert "shared disk" in caplog.text and "mounts" not in attempts[-1]
    assert removed == [c.id for c in created]
    if failure in ("host", "volume"):
        assert not client.containers.create_helper.called
        return
    args, kw = client.containers.create_helper.call_args
    assert args == ("sha256:gateway",) and kw["network_mode"] == "none"
    assert kw["labels"] == client.volumes.create.call_args.kwargs["labels"]
    helper.remove.assert_called_once_with(force=True, v=True)
    volume.remove.assert_called_once()
    if failure not in ("helper", "attach"):
        mount, = attempts[0]["mounts"]
        assert mount["Target"] == agentcore._CI_HOME and not mount.get("Source")
        assert mount["VolumeOptions"]["DriverConfig"] == {
            "Name": "local", "Options": {"type": "ext4", "device": "/vol/data/device"}}
        assert "losetup" in str(helper.exec_run.call_args)


@pytest.mark.data_plane
@pytest.mark.skipif(not _docker_available(), reason="needs a Docker daemon")
def test_ci_private_disks(monkeypatch):
    monkeypatch.setenv("AGENTCORE_CODE_INTERPRETER_IMAGE", _CI_TEST_IMAGE)
    monkeypatch.setattr(agentcore, "_docker", None)
    client = agentcore._docker_client()
    try:
        image = agentcore.vpc_network._own_image(client)
    except Exception:
        pytest.skip("requires MiniStack running in Docker")
    cid = _ci_record()
    label = f"ministack.agentcore.code-interpreter={cid}"

    def usage(sid, write=False):
        command = ("dd if=/dev/zero of=payload bs=1M count=300 status=none && " if write else "")
        command += "test ! -e lost+found && df -B1 . | tail -1"
        task = _ci_tool(cid, sid, "startCommandExecution", {"command": command})[1]["structuredContent"]
        result = _poll_task(cid, sid, task["taskId"])["structuredContent"]
        assert result["exitCode"] == 0
        _, size, used, *_ = result["stdout"].split()
        assert 9 * 2**30 < int(size) <= 10 * 2**30
        return int(used)

    try:
        a, b = _ci_session(cid), _ci_session(cid)
        first, second = usage(a), usage(b)
        volumes = client.volumes.list(filters={"label": label})
        assert len(volumes) == 2
        paths = [v.attrs["Options"]["device"].rsplit("/", 1)[0] for v in volumes]
        assert usage(a, True) >= first + 300 * 2**20
        assert usage(b) == second
        for sid in (a, b):
            assert _ci_stop(cid, sid)[0] == 200
        assert not client.volumes.list(filters={"label": label})
        backing = client.containers.run(image, network_mode="none",
                                        entrypoint=["sh", "-c"], command=["cat /sys/block/loop*/loop/backing_file || :"],
                                        remove=True).decode()
        assert all(path not in backing for path in paths)
    finally:
        agentcore._delete_code_interpreter(cid)


@pytest.mark.data_plane
@pytest.mark.skipif(not _docker_available(), reason="needs a Docker daemon")
def test_ci_vpc_session_reaches_only_ministack_by_name(monkeypatch):
    """A container stands in for MiniStack (HOSTNAME names it, as inside MiniStack's own container). A VPC session
    reaches it as `ministack`, and neither a public host nor a container beside it."""
    import docker
    client = docker.from_env()
    serve = ["python3", "-m", "http.server", "4566"]
    standin = client.containers.run(_CI_TEST_IMAGE, serve, detach=True, remove=True,
                                    labels={"ministack-test": "ci-standin"})
    peer = client.containers.run(_CI_TEST_IMAGE, serve, detach=True, remove=True,
                                 labels={"ministack-test": "ci-peer"})
    monkeypatch.setenv("AGENTCORE_CODE_INTERPRETER_IMAGE", _CI_TEST_IMAGE)
    monkeypatch.setenv("HOSTNAME", standin.id)
    monkeypatch.setenv("MINISTACK_HOST", "ministack")
    monkeypatch.setattr(agentcore, "_docker", None)
    cid = _ci_record(_CI_VPC)
    try:
        peer.reload()
        peer_address = next(iter(peer.attrs["NetworkSettings"]["Networks"].values()))["IPAddress"]
        sid = _ci_session(cid)

        def outcome(code):
            _, started = _ci_tool(cid, sid, "startCommandExecution", {"command": f'python3 -c "{code}"'})
            return _poll_task(cid, sid, started["structuredContent"]["taskId"])["structuredContent"]["taskStatus"]

        for _ in range(20):  # the stand-in's server may still be starting
            if outcome("import urllib.request; urllib.request.urlopen('http://ministack:4566/', timeout=3)") == "completed":
                break
            time.sleep(0.5)
        else:
            raise AssertionError("the VPC session did not reach MiniStack by name")
        assert outcome("import socket; socket.getaddrinfo('example.com', 443)") == "failed"
        assert outcome(f"import socket; socket.create_connection(('{peer_address}', 4566), timeout=3)") == "failed"
        network = f"ministack-ci-{sid.lower()}"
        assert _ci_stop(cid, sid)[0] == 200
        assert client.networks.list(names=[network]) == []
        standin.reload()
        assert network not in standin.attrs["NetworkSettings"]["Networks"]
    finally:
        agentcore._delete_code_interpreter(cid)
        standin.remove(force=True)
        peer.remove(force=True)


def _poll_task(cid, sid, task_id, limit=60):
    for _ in range(limit):
        status, result = _ci_tool(cid, sid, "getTask", {"taskId": task_id})
        assert status == 200
        if result.get("structuredContent", {}).get("taskStatus") not in ("submitted", "working"):
            return result
        time.sleep(0.5)
    raise AssertionError("task did not finish")


@pytest.mark.data_plane
@pytest.mark.skipif(not _docker_available(), reason="needs a Docker daemon")
def test_ci_tools_run_in_a_real_session_container(monkeypatch):
    monkeypatch.setenv("AGENTCORE_CODE_INTERPRETER_IMAGE", _CI_TEST_IMAGE)
    monkeypatch.setattr(agentcore, "_docker", None)
    cid = _ci_record()
    try:
        sid = _ci_session(cid)
        status, result = _ci_tool(cid, sid, "writeFiles", {"content": [
            {"path": ".tu/capture/a.txt", "blob": base64.b64encode(b"hello from blob\n").decode()},
            {"path": "b.txt", "text": "hello from text\n"}]})
        assert result["isError"] is False

        status, started = _ci_tool(cid, sid, "startCommandExecution", {"command": (
            "cat .tu/capture/a.txt b.txt; pwd; id -u; echo HOME=$HOME; echo a | tr a b; echo err >&2; "
            "touch .tu/capture/new && echo writable")})
        assert started["content"] == [{"type": "text", "text": "Successfully started a command execution task"}]
        task = started["structuredContent"]
        assert task["taskStatus"] == "submitted" and task["stdout"] == "" and task["stderr"] == ""
        done = _poll_task(cid, sid, task["taskId"])
        expected = ("hello from blob\r\nhello from text\r\n/opt/amazon/genesis1p-tools/var\r\n991\r\n"
                    "HOME=/opt/amazon/genesis1p-tools/var\r\nb\r\nerr\r\nwritable\r\n")
        assert done["content"] == [{"type": "text", "text": expected}]
        assert done["isError"] is False
        structured = done["structuredContent"]
        assert (structured["taskStatus"], structured["stdout"], structured["stderr"], structured["exitCode"]) == (
            "completed", expected, "", 0)
        assert isinstance(structured["executionTime"], float)

        _, failing = _ci_tool(cid, sid, "startCommandExecution", {"command": "echo out; exit 3"})
        failed = _poll_task(cid, sid, failing["structuredContent"]["taskId"])
        assert failed["isError"] is True
        assert (failed["structuredContent"]["taskStatus"], failed["structuredContent"]["stdout"],
                failed["structuredContent"]["stderr"], failed["structuredContent"]["exitCode"]) == (
            "failed", "", "out\r\n", 3)

        _, net = _ci_tool(cid, sid, "startCommandExecution", {"command": (
            "python3 -c \"import socket; socket.getaddrinfo('example.com', 443)\"")})
        assert _poll_task(cid, sid, net["structuredContent"]["taskId"])["structuredContent"]["taskStatus"] == "failed"
        import docker
        peer = docker.from_env().containers.run(_CI_TEST_IMAGE, ["python3", "-m", "http.server", "8080"],
                                                detach=True, remove=True, labels={"ministack-test": "ci-peer"})
        try:
            peer.reload()
            address = next(iter(peer.attrs["NetworkSettings"]["Networks"].values()))["IPAddress"]
            _, reach = _ci_tool(cid, sid, "startCommandExecution", {"command": (
                f"python3 -c \"import socket; socket.create_connection(('{address}', 8080), timeout=3)\"")})
            assert _poll_task(cid, sid, reach["structuredContent"]["taskId"])["structuredContent"]["taskStatus"] == "failed"
            # The peer itself answers from outside the session, so the refusal is the session's network.
            assert peer.exec_run(["python3", "-c", "import socket; socket.create_connection(('127.0.0.1', 8080), timeout=3)"]).exit_code == 0
        finally:
            peer.remove(force=True)

        _, sleeping = _ci_tool(cid, sid, "startCommandExecution", {"command": "sleep 60; echo done"})
        task_id = sleeping["structuredContent"]["taskId"]
        time.sleep(0.5)
        _, working = _ci_tool(cid, sid, "getTask", {"taskId": task_id})
        assert working == {"content": [{"type": "text", "text": "Task is working"}],
                           "structuredContent": {"taskStatus": "working", "stdout": "", "stderr": ""},
                           "isError": False}
        _, stopped = _ci_tool(cid, sid, "stopTask", {"taskId": task_id})
        assert stopped == {"content": [{"type": "text", "text": "Successfully canceled a command execution task"}],
                           "isError": False}
        _, canceled = _ci_tool(cid, sid, "getTask", {"taskId": task_id})
        assert canceled == {"content": [{"type": "text", "text": "Task is canceled"}],
                            "structuredContent": {"taskStatus": "canceled", "stdout": "", "stderr": ""},
                            "isError": False}
        _, again = _ci_tool(cid, sid, "stopTask", {"taskId": task_id})
        assert again == {"content": [{"type": "text", "text": (
            "Error executing tool stop_task: Task cannot be canceled (current status: TaskStatus.CANCELED)")}],
            "isError": True}
        # The cancelled command's processes are gone (the bracket keeps this command from matching itself).
        _, check = _ci_tool(cid, sid, "startCommandExecution", {"command": (
            "for f in /proc/[0-9]*/cmdline; do tr '\\0' ' ' < $f; echo; done 2>/dev/null | grep -c 'sle[e]p 60'")})
        assert _poll_task(cid, sid, check["structuredContent"]["taskId"])["content"][0]["text"] == "0\r\n"
        assert _ci_stop(cid, sid)[0] == 200
    finally:
        agentcore._delete_code_interpreter(cid)


@pytest.mark.data_plane
def test_ci_sdk_round_trip():
    """The SDK parses the session calls and the InvokeCodeInterpreter event stream."""
    ctl = _client("bedrock-agentcore-control")
    data = _client("bedrock-agentcore")
    cid = _create_ci(ctl, f"ci_{_uuid_mod.uuid4().hex[:8]}")["codeInterpreterId"]
    try:
        started = data.start_code_interpreter_session(
            codeInterpreterIdentifier=cid, name="sdk", sessionTimeoutSeconds=300)
        sid = started["sessionId"]
        assert isinstance(started["createdAt"], datetime.datetime)

        def tool(name, arguments):
            response = data.invoke_code_interpreter(
                codeInterpreterIdentifier=cid, sessionId=sid, name=name, arguments=arguments)
            assert response["sessionId"] == sid
            events = list(response["stream"])
            assert len(events) == 1
            return events[0]["result"]

        assert tool("writeFiles", {"content": [{"path": "in.txt", "blob": b"sdk\n"}]})["isError"] is False
        task_id = tool("startCommandExecution", {"command": "cat in.txt"})["structuredContent"]["taskId"]
        for _ in range(120):
            result = tool("getTask", {"taskId": task_id})
            if result["structuredContent"]["taskStatus"] not in ("submitted", "working"):
                break
            time.sleep(0.5)
        assert result["structuredContent"]["taskStatus"] == "completed"
        assert result["structuredContent"]["stdout"] == "sdk\r\n"

        got = data.get_code_interpreter_session(codeInterpreterIdentifier=cid, sessionId=sid)
        assert got["status"] == "READY" and got["sessionTimeoutSeconds"] == 300
        listed = data.list_code_interpreter_sessions(codeInterpreterIdentifier=cid)["items"]
        assert [i["sessionId"] for i in listed] == [sid]
        stopped = data.stop_code_interpreter_session(codeInterpreterIdentifier=cid, sessionId=sid)
        assert isinstance(stopped["lastUpdatedAt"], datetime.datetime)
        assert data.get_code_interpreter_session(
            codeInterpreterIdentifier=cid, sessionId=sid)["status"] == "TERMINATED"
    finally:
        ctl.delete_code_interpreter(codeInterpreterId=cid)


def test_ci_sdk_errors():
    ctl = _client("bedrock-agentcore-control")
    data = _client("bedrock-agentcore")
    cid = _create_ci(ctl, f"ci_{_uuid_mod.uuid4().hex[:8]}")["codeInterpreterId"]
    try:
        with pytest.raises(ClientError) as exc:
            data.get_code_interpreter_session(codeInterpreterIdentifier=cid, sessionId="0" * 26)
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
        assert exc.value.response["ResponseMetadata"]["HTTPStatusCode"] == 404
        with pytest.raises(ClientError) as exc:
            data.invoke_code_interpreter(codeInterpreterIdentifier=cid, sessionId="0" * 26,
                                         name="getTask", arguments={"taskId": "x"})
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
        assert data.list_code_interpreter_sessions(codeInterpreterIdentifier=cid)["items"] == []
    finally:
        ctl.delete_code_interpreter(codeInterpreterId=cid)
    with pytest.raises(ClientError) as exc:
        data.start_code_interpreter_session(codeInterpreterIdentifier=cid, name="gone")
    assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"


# ---------------------------------------------------------------------------
# CloudFormation: AWS::BedrockAgentCore::Runtime / CodeInterpreterCustom
# ---------------------------------------------------------------------------

def _cfn_stack(cfn, name, resources, outputs=None, action="create"):
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {k: {"Value": v} for k, v in (outputs or {}).items()},
    })
    getattr(cfn, f"{action}_stack")(StackName=name, TemplateBody=body)
    waiter = "stack_create_complete" if action == "create" else "stack_update_complete"
    try:
        cfn.get_waiter(waiter).wait(StackName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 30})
    except Exception:
        pass
    stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    return stack, {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _cfn_delete(cfn, name):
    cfn.delete_stack(StackName=name)
    try:
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 30})
    except Exception:
        pass


def _runtime_resource(**props):
    base = {
        "AgentRuntimeName": props.pop("name"),
        "AgentRuntimeArtifact": {"ContainerConfiguration": {
            "ContainerUri": "000000000000.dkr.ecr.us-east-1.amazonaws.com/agent:v1"}},
        "RoleArn": _ROLE,
        "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
    }
    base.update(props)
    return {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": base}


_RUNTIME_OUTPUTS = {
    "Ref": {"Ref": "Rt"},
    "Arn": {"Fn::GetAtt": ["Rt", "AgentRuntimeArn"]},
    "Id": {"Fn::GetAtt": ["Rt", "AgentRuntimeId"]},
    "Version": {"Fn::GetAtt": ["Rt", "AgentRuntimeVersion"]},
    "Status": {"Fn::GetAtt": ["Rt", "Status"]},
    "CreatedAt": {"Fn::GetAtt": ["Rt", "CreatedAt"]},
    "LastUpdatedAt": {"Fn::GetAtt": ["Rt", "LastUpdatedAt"]},
}


def test_cfn_agentcore_runtime_create_update_delete():
    cfn = _client("cloudformation")
    ctl = _client("bedrock-agentcore-control")
    stack_name = f"cfn-rt-{_uuid_mod.uuid4().hex[:8]}"
    rt_name = f"rt_{_uuid_mod.uuid4().hex[:8]}"
    full = dict(
        name=rt_name,
        Description="first",
        ProtocolConfiguration="MCP",
        EnvironmentVariables={"LOG_level": "debug"},
        LifecycleConfiguration={"IdleRuntimeSessionTimeout": 900, "MaxLifetime": 3600},
        RequestHeaderConfiguration={"RequestHeaderAllowlist": ["X-Amzn-Bedrock-AgentCore-Runtime-Custom-A"]},
        AuthorizerConfiguration={"CustomJWTAuthorizer": {
            "DiscoveryUrl": "https://idp.example.com/.well-known/openid-configuration",
            "AllowedAudience": ["aud"], "AllowedClients": ["client"]}},
        Tags={"env": "test"},
    )
    stack, out = _cfn_stack(cfn, stack_name, {"Rt": _runtime_resource(**full)}, _RUNTIME_OUTPUTS)
    try:
        assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
        rid = out["Id"]
        assert re.fullmatch(rf"{rt_name}-[a-zA-Z0-9]{{10}}", rid)
        # Ref is the runtime id (measured on AWS); AgentRuntimeArn is the ARN.
        assert out["Ref"] == rid
        assert out["Arn"] == f"arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/{rid}"
        assert out["Version"] == "1"
        assert out["Status"] == "READY"
        assert out["CreatedAt"] and out["LastUpdatedAt"]

        got = ctl.get_agent_runtime(agentRuntimeId=rid)
        assert got["agentRuntimeName"] == rt_name
        assert got["agentRuntimeArtifact"] == {"containerConfiguration": {
            "containerUri": "000000000000.dkr.ecr.us-east-1.amazonaws.com/agent:v1"}}
        assert got["roleArn"] == _ROLE
        assert got["networkConfiguration"] == {"networkMode": "PUBLIC"}
        assert got["description"] == "first"
        assert got["protocolConfiguration"] == {"serverProtocol": "MCP"}
        assert got["environmentVariables"] == {"LOG_level": "debug"}
        assert got["lifecycleConfiguration"] == {
            "idleRuntimeSessionTimeout": 900, "maxLifetime": 3600}
        assert got["requestHeaderConfiguration"] == {
            "requestHeaderAllowlist": ["X-Amzn-Bedrock-AgentCore-Runtime-Custom-A"]}
        assert got["authorizerConfiguration"]["customJWTAuthorizer"]["allowedClients"] == ["client"]

        # An in-place property creates a new runtime version under the same id.
        updated = dict(full, Description="second", EnvironmentVariables={"LOG_level": "info"})
        updated.pop("ProtocolConfiguration")
        stack, out = _cfn_stack(cfn, stack_name, {"Rt": _runtime_resource(**updated)},
                                _RUNTIME_OUTPUTS, action="update")
        assert stack["StackStatus"] == "UPDATE_COMPLETE", stack.get("StackStatusReason")
        assert out["Id"] == rid and out["Ref"] == rid
        assert out["Version"] == "2"
        got = ctl.get_agent_runtime(agentRuntimeId=rid)
        assert got["agentRuntimeVersion"] == "2"
        assert got["description"] == "second"
        assert got["environmentVariables"] == {"LOG_level": "info"}
        assert "protocolConfiguration" not in got  # dropped from the template
        assert ctl.get_agent_runtime(agentRuntimeId=rid, agentRuntimeVersion="1")[
            "description"] == "first"

        # AgentRuntimeName is replacement-only: a rename creates a new runtime
        # and removes the old one.
        renamed = dict(updated, name=f"{rt_name}x")
        stack, out = _cfn_stack(cfn, stack_name, {"Rt": _runtime_resource(**renamed)},
                                _RUNTIME_OUTPUTS, action="update")
        assert stack["StackStatus"] == "UPDATE_COMPLETE", stack.get("StackStatusReason")
        assert out["Id"] != rid
        assert out["Version"] == "1"
        assert ctl.get_agent_runtime(agentRuntimeId=out["Id"])["agentRuntimeName"] == f"{rt_name}x"
        with pytest.raises(ClientError) as exc:
            ctl.get_agent_runtime(agentRuntimeId=rid)
        assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"
        rid = out["Id"]
    finally:
        _cfn_delete(cfn, stack_name)
    with pytest.raises(ClientError) as exc:
        ctl.get_agent_runtime(agentRuntimeId=rid)
    assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"


def _failed_stack_reason(cfn, stack_name):
    events = cfn.describe_stack_events(StackName=stack_name)["StackEvents"]
    return " ".join(e.get("ResourceStatusReason", "") for e in events)


def _failed_reason(cfn, stack_name, logical_id):
    events = cfn.describe_stack_events(StackName=stack_name)["StackEvents"]
    return next(e["ResourceStatusReason"] for e in events
                if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "CREATE_FAILED")


def test_cfn_agentcore_runtime_requires_network_configuration():
    """AWS refuses a Runtime without NetworkConfiguration although the resource reference lists it as
    "Required: No" (measured: CREATE_FAILED, HandlerErrorCode InvalidRequest, stack ROLLBACK_COMPLETE)."""
    cfn = _client("cloudformation")
    stack_name = f"cfn-rtn-{_uuid_mod.uuid4().hex[:8]}"
    minimal = _runtime_resource(name=f"rt_{_uuid_mod.uuid4().hex[:8]}")
    minimal["Properties"].pop("NetworkConfiguration")
    stack, _ = _cfn_stack(cfn, stack_name, {"Rt": minimal})
    try:
        assert stack["StackStatus"] == "ROLLBACK_COMPLETE"
        assert re.fullmatch(
            r'Resource handler returned message: "Invalid request provided: NetworkConfiguration is required '
            r'\(Service: BedrockAgentCoreControl, Status Code: 400, Request ID: [0-9a-f-]{36}\) '
            r'\(SDK Attempt Count: 1\)" \(RequestToken: [0-9a-f-]{36}, HandlerErrorCode: InvalidRequest\)',
            _failed_reason(cfn, stack_name, "Rt"))
    finally:
        _cfn_delete(cfn, stack_name)


def test_agentcore_runtime_network_configuration_is_required_on_create_and_update():
    ctl = _client("bedrock-agentcore-control")
    name = f"rt_{_uuid_mod.uuid4().hex[:8]}"
    request = dict(agentRuntimeArtifact={"containerConfiguration": {
        "containerUri": "000000000000.dkr.ecr.us-east-1.amazonaws.com/agent:v1"}}, roleArn=_ROLE)
    with pytest.raises(ClientError) as exc:
        ctl.create_agent_runtime(agentRuntimeName=name, **request)
    assert exc.value.response["Error"]["Code"] == "ValidationException"
    assert exc.value.response["Error"]["Message"] == "NetworkConfiguration is required"
    created = ctl.create_agent_runtime(
        agentRuntimeName=name, networkConfiguration={"networkMode": "PUBLIC"}, **request)
    try:
        with pytest.raises(ClientError) as exc:
            ctl.update_agent_runtime(agentRuntimeId=created["agentRuntimeId"], **request)
        assert exc.value.response["Error"]["Code"] == "ValidationException"
        assert exc.value.response["Error"]["Message"] == "NetworkConfiguration is required"
    finally:
        ctl.delete_agent_runtime(agentRuntimeId=created["agentRuntimeId"])


def test_cfn_agentcore_runtime_workload_identity_attributes():
    """AWS rejects the nested WorkloadIdentityDetails.WorkloadIdentityArn (not a read-only schema property)
    and resolves the plain WorkloadIdentityDetails to an object, which no String target accepts."""
    cfn = _client("cloudformation")
    ctl = _client("bedrock-agentcore-control")
    resource = _runtime_resource(name=f"rt_{_uuid_mod.uuid4().hex[:8]}")

    nested = f"cfn-rtw-{_uuid_mod.uuid4().hex[:8]}"
    stack, _ = _cfn_stack(cfn, nested, {"Rt": resource}, {
        "Workload": {"Fn::GetAtt": ["Rt", "WorkloadIdentityDetails.WorkloadIdentityArn"]}})
    try:
        assert stack["StackStatus"] == "ROLLBACK_COMPLETE"
        assert ("Requested attribute WorkloadIdentityDetails.WorkloadIdentityArn must be a readonly "
                "property in schema for AWS::BedrockAgentCore::Runtime") in _failed_stack_reason(cfn, nested)
    finally:
        _cfn_delete(cfn, nested)

    plain = f"cfn-rtw-{_uuid_mod.uuid4().hex[:8]}"
    stack, _ = _cfn_stack(cfn, plain, {"Rt": resource}, {
        "Workload": {"Fn::GetAtt": ["Rt", "WorkloadIdentityDetails"]}})
    try:
        # The attribute resolves (it is not reported as missing); an Output must be a String.
        assert stack["StackStatus"] == "ROLLBACK_COMPLETE"
        reason = _failed_stack_reason(cfn, plain)
        assert "does not exist in schema" not in reason
        assert "must evaluate to a String" in reason
    finally:
        _cfn_delete(cfn, plain)


def test_agentcore_runtime_workload_identity_details_attribute_is_an_object():
    from ministack.services.cloudformation.engine import _resolve_refs
    from ministack.services.cloudformation.provisioners import _agentcore_runtime_attrs
    record = {
        "agentRuntimeArn": "arn", "agentRuntimeId": "id", "agentRuntimeVersion": "1", "status": "READY",
        "createdAt": 0, "lastUpdatedAt": 0,
        "workloadIdentityDetails": {"workloadIdentityArn": "wi-arn"},
    }
    resources = {"Rt": {"PhysicalResourceId": "id", "Attributes": _agentcore_runtime_attrs(record)}}
    resolved = _resolve_refs({"Fn::GetAtt": ["Rt", "WorkloadIdentityDetails"]}, resources, {}, {}, {}, "s", "sid")
    assert resolved == {"WorkloadIdentityArn": "wi-arn"}


def test_cfn_agentcore_runtime_vpc_network_and_code_artifact():
    cfn = _client("cloudformation")
    ctl = _client("bedrock-agentcore-control")
    stack_name = f"cfn-rtv-{_uuid_mod.uuid4().hex[:8]}"
    rt_name = f"rtv_{_uuid_mod.uuid4().hex[:8]}"
    resource = _runtime_resource(
        name=rt_name,
        AgentRuntimeArtifact={"CodeConfiguration": {
            "Code": {"S3": {"Bucket": "agent-code", "Prefix": "agent.zip"}},
            "Runtime": "PYTHON_3_12", "EntryPoint": ["main.py"]}},
        NetworkConfiguration={"NetworkMode": "VPC", "NetworkModeConfig": {
            "Subnets": ["subnet-0123456789abcdef0"],
            "SecurityGroups": ["sg-0123456789abcdef0"]}},
    )
    stack, out = _cfn_stack(cfn, stack_name, {"Rt": resource}, _RUNTIME_OUTPUTS)
    try:
        assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
        got = ctl.get_agent_runtime(agentRuntimeId=out["Id"])
        assert got["agentRuntimeArtifact"] == _CODE_ARTIFACT
        assert got["networkConfiguration"] == {
            "networkMode": "VPC",
            "networkModeConfig": {"subnets": ["subnet-0123456789abcdef0"],
                                  "securityGroups": ["sg-0123456789abcdef0"]}}
    finally:
        _cfn_delete(cfn, stack_name)


def test_cfn_agentcore_code_interpreter_custom():
    cfn = _client("cloudformation")
    ctl = _client("bedrock-agentcore-control")
    stack_name = f"cfn-ci-{_uuid_mod.uuid4().hex[:8]}"
    ci_name = f"ci_{_uuid_mod.uuid4().hex[:8]}"

    def resource(description, tags):
        return {"Type": "AWS::BedrockAgentCore::CodeInterpreterCustom", "Properties": {
            "Name": ci_name, "Description": description,
            "ExecutionRoleArn": _ROLE,
            "NetworkConfiguration": {"NetworkMode": "SANDBOX"},
            "Tags": tags}}

    outputs = {
        "Ref": {"Ref": "Ci"},
        "Arn": {"Fn::GetAtt": ["Ci", "CodeInterpreterArn"]},
        "Id": {"Fn::GetAtt": ["Ci", "CodeInterpreterId"]},
        "Status": {"Fn::GetAtt": ["Ci", "Status"]},
        "CreatedAt": {"Fn::GetAtt": ["Ci", "CreatedAt"]},
        "LastUpdatedAt": {"Fn::GetAtt": ["Ci", "LastUpdatedAt"]},
    }
    stack, out = _cfn_stack(cfn, stack_name, {"Ci": resource("one", {"env": "a"})}, outputs)
    try:
        assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
        cid = out["Id"]
        assert re.fullmatch(rf"{ci_name}-[a-zA-Z0-9]{{10}}", cid)
        assert out["Ref"] == cid
        assert out["Arn"] == (
            f"arn:aws:bedrock-agentcore:us-east-1:000000000000:code-interpreter-custom/{cid}")
        assert out["Status"] == "READY"
        assert out["CreatedAt"] and out["LastUpdatedAt"]
        got = ctl.get_code_interpreter(codeInterpreterId=cid)
        assert (got["name"], got["description"], got["executionRoleArn"]) == (ci_name, "one", _ROLE)
        assert got["networkConfiguration"] == {"networkMode": "SANDBOX"}

        # Tags update in place and keep the resource.
        stack, out = _cfn_stack(cfn, stack_name, {"Ci": resource("one", {"env": "b"})},
                                outputs, action="update")
        assert stack["StackStatus"] == "UPDATE_COMPLETE", stack.get("StackStatusReason")
        assert out["Id"] == cid

        # Description is replacement-only; AWS refuses it for a custom name.
        stack, _ = _cfn_stack(cfn, stack_name, {"Ci": resource("two", {"env": "b"})},
                              outputs, action="update")
        assert stack["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE"
        assert ctl.get_code_interpreter(codeInterpreterId=cid)["description"] == "one"
    finally:
        _cfn_delete(cfn, stack_name)
    with pytest.raises(ClientError) as exc:
        ctl.get_code_interpreter(codeInterpreterId=cid)
    assert exc.value.response["Error"]["Code"] == "ResourceNotFoundException"


def test_cfn_agentcore_code_interpreter_vpc_and_certificates():
    cfn = _client("cloudformation")
    ctl = _client("bedrock-agentcore-control")
    stack_name = f"cfn-civ-{_uuid_mod.uuid4().hex[:8]}"
    secret = "arn:aws:secretsmanager:us-east-1:000000000000:secret:ca-bundle-AbCdEf"
    resource = {"Type": "AWS::BedrockAgentCore::CodeInterpreterCustom", "Properties": {
        "Name": f"civ_{_uuid_mod.uuid4().hex[:8]}",
        "NetworkConfiguration": {"NetworkMode": "VPC", "VpcConfig": {
            "Subnets": ["subnet-0123456789abcdef0"],
            "SecurityGroups": ["sg-0123456789abcdef0"]}},
        "Certificates": [{"CertificateLocation": {"SecretArn": secret}}]}}
    stack, out = _cfn_stack(cfn, stack_name, {"Ci": resource},
                            {"Id": {"Fn::GetAtt": ["Ci", "CodeInterpreterId"]}})
    try:
        assert stack["StackStatus"] == "CREATE_COMPLETE", stack.get("StackStatusReason")
        got = ctl.get_code_interpreter(codeInterpreterId=out["Id"])
        assert got["networkConfiguration"] == {"networkMode": "VPC", "vpcConfig": {
            "subnets": ["subnet-0123456789abcdef0"],
            "securityGroups": ["sg-0123456789abcdef0"]}}
        assert got["certificates"] == [{"location": {"secretsManager": {"secretArn": secret}}}]
    finally:
        _cfn_delete(cfn, stack_name)


def test_cfn_agentcore_tags_are_kept_on_the_records():
    """Neither resource's tags can be read back through the API in this service
    (no TagResource/ListTagsForResource), so check the records directly."""
    from ministack.services.cloudformation import provisioners as prov
    runtime_props = _runtime_resource(name="tagrt", Tags={"a": "1", "b": "2"})["Properties"]
    ci_props = {"Name": "tagci", "NetworkConfiguration": {"NetworkMode": "SANDBOX"},
                "Tags": {"a": "1"}}
    agentcore.reset()
    try:
        rid, _ = prov._agentcore_runtime_create("Rt", runtime_props, "stack")
        assert agentcore._runtimes[rid]["_tags"] == {"a": "1", "b": "2"}
        prov._agentcore_runtime_update(
            rid, runtime_props, dict(runtime_props, Tags={"b": "3"}), "stack", "Rt")
        assert agentcore._runtimes[rid]["_tags"] == {"b": "3"}

        cid, _ = prov._agentcore_code_interpreter_create("Ci", ci_props, "stack")
        assert agentcore._code_interpreters[cid]["_tags"] == {"a": "1"}
        prov._agentcore_code_interpreter_update(
            cid, ci_props, dict(ci_props, Tags={"c": "4"}), "stack", "Ci")
        assert agentcore._code_interpreters[cid]["_tags"] == {"c": "4"}
    finally:
        agentcore.reset()


def _docker_reachable():
    try:
        import docker
        return docker.from_env().ping()
    except Exception:
        return False


_FIXTURE_SERVER = (
    "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
    "class H(BaseHTTPRequestHandler):\n"
    "    def do_GET(self):\n        self.send_response(200); self.end_headers()\n"
    "    def do_POST(self):\n        self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
    "HTTPServer(('', 8080), H).serve_forever()\n")


# Prints how many processes have the given argv[0], so the test needs no shell pipeline.
_FIXTURE_COUNT = (
    "import glob, sys\n"
    "print(sum(open(p, 'rb').read().split(b'\\0')[0] == sys.argv[1].encode()\n"
    "          for p in glob.glob('/proc/[0-9]*/cmdline')))\n")


@pytest.mark.skipif(not _docker_reachable(), reason="needs Docker to run the runtime image")
def test_sessions_and_commands_against_a_real_container():
    """A user-supplied image: each session has its own filesystem, and StopRuntimeSession discards it."""
    import io
    import tarfile
    import docker

    client = docker.from_env()
    image = "ministack-agentcore-session-test:1"
    dockerfile = ("FROM python:3-slim\nCOPY server.py /server.py\nCOPY count.py /count.py\nCMD [\"python\", \"/server.py\"]\n").encode()
    context = io.BytesIO()
    with tarfile.open(fileobj=context, mode="w") as tar:
        for name, data in (("Dockerfile", dockerfile), ("server.py", _FIXTURE_SERVER.encode()),
                           ("count.py", _FIXTURE_COUNT.encode())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    context.seek(0)
    subprocess.run(["docker", "build", "-q", "-t", image, "-"], input=context.getvalue(), check=True,
                   capture_output=True, timeout=300)
    runtime = _runtime("real_sessions", image)
    arn = runtime["agentRuntimeArn"]

    def run(command, session):
        status, _, body = _command(arn, command, session)
        assert status == 200, body
        chunks = [payload for _, payload in _events(_run_stream(body))]
        out = "".join(c["contentDelta"].get("stdout", "") for c in chunks if "contentDelta" in c)
        err = "".join(c["contentDelta"].get("stderr", "") for c in chunks if "contentDelta" in c)
        return out, err, chunks[-1]["contentStop"]

    try:
        assert run("echo hi", _SESSION_A) == ("hi\n", "", {"exitCode": 0, "status": "COMPLETED"})
        out, err, stop = run("ls /no-such-dir", _SESSION_A)
        assert out == "" and "No such file" in err and stop == {"exitCode": 2, "status": "COMPLETED"}
        # No shell: `;` and `$HOME` reach echo as plain arguments.
        assert run("echo a; echo $HOME", _SESSION_A)[0] == "a; echo $HOME\n"
        run("touch /tmp/marker", _SESSION_A)
        assert run("ls /tmp/marker", _SESSION_A)[0] == "/tmp/marker\n"
        assert run("ls /tmp/marker", _SESSION_B)[2]["exitCode"] != 0   # B does not see A's file
        started = time.monotonic()
        status, _, body = _command(arn, "sleep 30", _SESSION_B, timeout=1)
        stop = [payload for _, payload in _events(_run_stream(body))][-1]["contentStop"]
        assert stop == {"exitCode": -1, "status": "TIMED_OUT"} and time.monotonic() - started < 15
        # The timeout kills the process, not just the stream (whether AWS does is unrecorded).
        assert run("python /count.py sleep", _SESSION_B)[0] == "0\n"
        assert run("echo still-up", _SESSION_B)[0] == "still-up\n"
        assert _stop(arn, _SESSION_A)[0] == 200
        assert run("ls /tmp/marker", _SESSION_A)[2]["exitCode"] != 0   # A starts fresh
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        client.images.remove(image, force=True)


_SESSION_STORAGE = [{"sessionStorage": {"mountPath": "/mnt/workspace"}}]


@pytest.mark.skipif(not _docker_reachable(), reason="needs Docker to run the runtime image")
def test_session_storage_survives_a_stop_in_a_real_container():
    """filesystemConfigurations.sessionStorage: only files under the mount path outlive the session's compute."""
    import docker

    client = docker.from_env()
    image = "ministack-agentcore-storage-test:1"
    # A non-root image, as agent images are: the mount has to be writable by it.
    dockerfile = "FROM python:3-slim\nRUN echo '%s' | base64 -d > /server.py\nUSER 1000\nCMD [\"python\", \"/server.py\"]\n" % (
        base64.b64encode(_FIXTURE_SERVER.encode()).decode())
    subprocess.run(["docker", "build", "-q", "-t", image, "-"], input=dockerfile.encode(), check=True,
                   capture_output=True, timeout=300)
    runtime = _runtime("real_storage", image, filesystemConfigurations=_SESSION_STORAGE)
    runtime_id, arn = runtime["agentRuntimeId"], runtime["agentRuntimeArn"]

    def run(command, session=_SESSION_A):
        status, _, body = _command(arn, command, session)
        assert status == 200, body
        chunks = [payload for _, payload in _events(_run_stream(body))]
        return ("".join(c["contentDelta"].get("stdout", "") for c in chunks if "contentDelta" in c),
                chunks[-1]["contentStop"]["exitCode"])

    def volumes():
        return client.volumes.list(filters={"label": f"ministack.agentcore.runtime={runtime_id}"})

    try:
        assert run("ls -A /mnt/workspace") == ("", 0)              # empty on the first call
        assert run("touch /mnt/workspace/kept /tmp/lost")[1] == 0
        assert _stop(arn, _SESSION_A)[0] == 200
        assert run("ls -A /mnt/workspace") == ("kept\n", 0)
        assert run("ls /tmp/lost")[1] != 0
        assert run("ls -A /mnt/workspace", _SESSION_B) == ("", 0)  # another session has its own storage
        assert len(volumes()) == 2
        status, _, _ = agentcore._update_agent_runtime(runtime_id, json.dumps({
            "agentRuntimeArtifact": {"containerConfiguration": {"containerUri": image}}, "roleArn": _ROLE,
            "networkConfiguration": _NET}).encode())
        assert status == 200
        assert run("ls -A /mnt/workspace") == ("", 0)              # a new version starts with fresh storage
    finally:
        agentcore._delete_agent_runtime(runtime_id)
        left = volumes()
        client.images.remove(image, force=True)
    assert left == []


def test_session_storage_outlives_idle_compute_for_fourteen_days(monkeypatch):
    server, thread, _ = _worker()
    started, _ = _fake_docker(monkeypatch, server.server_port)
    now = [1000.0]
    monkeypatch.setattr(agentcore, "_session_clock", lambda: now[0])
    runtime = _runtime("storage_expiry", filesystemConfigurations=_SESSION_STORAGE)
    arn = runtime["agentRuntimeArn"]

    def mounted(session=_SESSION_A):
        _, _, body = _invoke(arn, _session_headers(session))
        asyncio.run(body.runner(_discard, None))
        return started[-1][1]["mounts"][0]

    try:
        first = mounted()
        assert first["Target"] == "/mnt/workspace"
        now[0] += 1000                       # past the default idle timeout: new container, same storage
        assert mounted() == first and len(started) == 2
        now[0] += 14 * 86400 - 1
        assert mounted() == first            # each call restarts the fourteen days
        now[0] += 14 * 86400 + 1
        mounted(_SESSION_B)                  # any call reclaims storage nobody resumed
        assert len(agentcore._docker_client().volumes.live) == 1
        assert mounted() != first
        agentcore.reset()
        assert agentcore._docker_client().volumes.live == []
    finally:
        agentcore.reset()
        server.shutdown()
        server.server_close()
        thread.join()


def test_no_session_storage_without_the_configuration_or_a_session(monkeypatch):
    server, thread, _ = _worker()
    started, _ = _fake_docker(monkeypatch, server.server_port)
    plain = _runtime("storage_none")
    configured = _runtime("storage_no_session", filesystemConfigurations=_SESSION_STORAGE)
    try:
        for arn, headers in ((plain["agentRuntimeArn"], _session_headers(_SESSION_A)),
                             (configured["agentRuntimeArn"], None)):
            _, _, body = _invoke(arn, headers)
            asyncio.run(body.runner(_discard, None))
        assert [kwargs.get("mounts") for _, kwargs in started] == [None, None]
    finally:
        agentcore.reset()
        server.shutdown()
        server.server_close()
        thread.join()


def test_idle_timeout_defaults_to_max_lifetime_when_that_is_shorter(monkeypatch):
    # AWS lifecycle docs: only maxLifetime given and <= 900s -> it is used for both.
    server, thread, _ = _worker()
    _fake_docker(monkeypatch, server.server_port)
    runtime = _runtime("short_lifetime", lifecycleConfiguration={"maxLifetime": 120})
    try:
        container = agentcore._runtime_container(
            agentcore._runtimes[runtime["agentRuntimeId"]], _SESSION_A)
        assert (container._ministack_idle_timeout, container._ministack_max_lifetime) == (120, 120)
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("lifecycle", [
    {"idleRuntimeSessionTimeout": "900"},
    {"maxLifetime": 59},
    {"idleRuntimeSessionTimeout": 59},
    {"maxLifetime": 28801},
    {"idleRuntimeSessionTimeout": True},
    {"maxLifetime": 1.5},
    {"idleRuntimeSessionTimeout": 3600, "maxLifetime": 1800},
])
def test_invalid_lifecycle_configuration_is_rejected(lifecycle):
    # The lifecycleConfiguration model and runtime-lifecycle-settings guide: integers 60-28800 for microVM
    # runtimes, and idleRuntimeSessionTimeout no greater than maxLifetime.
    runtime = _runtime("lifecycle_valid")
    try:
        status, headers, body = agentcore._update_agent_runtime(runtime["agentRuntimeId"], json.dumps({
            "agentRuntimeArtifact": _ARTIFACT, "roleArn": _ROLE, "networkConfiguration": _NET,
            "lifecycleConfiguration": lifecycle}).encode())
        assert status == 400 and headers["x-amzn-errortype"] == "ValidationException"
        assert "lifecycleConfiguration" in json.loads(body)["message"]
        status, headers, _ = agentcore._create_agent_runtime(json.dumps({
            "agentRuntimeName": "lifecycle_invalid", "agentRuntimeArtifact": _ARTIFACT, "roleArn": _ROLE,
            "networkConfiguration": _NET, "lifecycleConfiguration": lifecycle}).encode())
        assert status == 400 and headers["x-amzn-errortype"] == "ValidationException"
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


def test_lifecycle_limits_of_a_capacity_provider_runtime_may_reach_fourteen_days():
    status, _, body = agentcore._create_agent_runtime(json.dumps({
        "agentRuntimeName": "lifecycle_instances", "agentRuntimeArtifact": _ARTIFACT, "roleArn": _ROLE,
        "networkConfiguration": _NET, "capacityProviderConfiguration": {"capacityProviderArn": "arn:x"},
        "lifecycleConfiguration": {"idleRuntimeSessionTimeout": 60, "maxLifetime": 1209600}}).encode())
    try:
        assert status == 200, body
    finally:
        agentcore._delete_agent_runtime(json.loads(body)["agentRuntimeId"])


def test_a_malformed_stored_lifecycle_cannot_break_session_reaping(monkeypatch):
    server, thread, _ = _worker()
    started, removed = _fake_docker(monkeypatch, server.server_port)
    now = [1000.0]
    monkeypatch.setattr(agentcore, "_session_clock", lambda: now[0])
    runtime = _runtime("lifecycle_corrupt")
    record = agentcore._runtimes[runtime["agentRuntimeId"]]
    record["lifecycleConfiguration"] = {"idleRuntimeSessionTimeout": "soon", "maxLifetime": None}
    try:
        # Records written before validation existed fall back to the AWS defaults.
        agentcore._runtime_container(record, _SESSION_A)
        agentcore._runtime_container(record, _SESSION_B)
        container_a = next(c for k, c in agentcore._containers.items() if k[4] == _SESSION_A)
        assert (container_a._ministack_idle_timeout, container_a._ministack_max_lifetime) == (900, 28800)
        # One entry that cannot be evaluated must not stop the others from being reaped.
        container_a._ministack_last_used = None
        now[0] += 901
        agentcore._runtime_container(record, "session-c-" + "0" * 30)
        assert [k[4] for k in agentcore._containers] == [_SESSION_A, "session-c-" + "0" * 30]
        assert removed == [True]
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])
        server.shutdown()
        server.server_close()
        thread.join()


def test_cfn_runtime_with_invalid_lifecycle_fails_the_resource():
    from ministack.services.cloudformation import provisioners
    props = _runtime_resource(name="cfn_lifecycle", LifecycleConfiguration={"MaxLifetime": 10})["Properties"]
    with pytest.raises(ValueError, match="lifecycleConfiguration.maxLifetime"):
        provisioners._agentcore_runtime_create("Rt", props, "stack")


# ---------------------------------------------------------------------------
# One parser for the authorization gate and the handler
# ---------------------------------------------------------------------------

_DIFF_ARN = "arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/rt-example"
_DIFF_ENCODED = _DIFF_ARN.replace(":", "%3A").replace("/", "%2F")
_DIFF_ACTIONS = {"invocations": "InvokeAgentRuntime", "commands": "InvokeAgentRuntimeCommand",
                 "stopruntimesession": "StopRuntimeSession"}


def _handler_route(monkeypatch, path):
    """(operation, runtime ARN) the handler dispatches this POST to, or None when it does not."""
    seen = []

    def recorder(name):
        def record(arn, headers, body, query_params=None):
            seen.append((name, arn))
            return 200, {}, b"{}"
        return record

    monkeypatch.setattr(agentcore, "_invoke_agent_runtime", recorder("invocations"))
    monkeypatch.setattr(agentcore, "_invoke_agent_runtime_command", recorder("commands"))
    monkeypatch.setattr(agentcore, "_stop_runtime_session", recorder("stopruntimesession"))
    asyncio.run(agentcore.handle_request("POST", path, {}, b"{}", {}))
    return seen[0] if seen else None


@pytest.mark.parametrize("suffix", sorted(_DIFF_ACTIONS))
@pytest.mark.parametrize("template", [
    "/runtimes/{arn}/{suffix}",
    "//runtimes/{arn}/{suffix}",
    "///runtimes/{arn}/{suffix}///",
    "/runtimes/{arn}/{suffix}//",
    "/runtimes/{encoded}/{suffix}",
    "//runtimes/{encoded}/{suffix}/",
])
def test_agentcore_gate_authorizes_what_the_handler_routes(monkeypatch, template, suffix):
    from ministack.core.iam_actions import extract_iam_action, extract_resource_arn

    path = template.format(arn=_DIFF_ARN, encoded=_DIFF_ENCODED, suffix=suffix)
    routed = _handler_route(monkeypatch, path)
    assert routed == (suffix, _DIFF_ARN)
    headers = {"authorization": "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20260101/us-east-1/bedrock-agentcore/aws4_request"}
    assert extract_iam_action("bedrock-agentcore", "POST", path, headers, b"{}", {}) == (
        f"bedrock-agentcore:{_DIFF_ACTIONS[suffix]}")
    assert extract_resource_arn("bedrock-agentcore", "POST", path, headers, b"{}", {},
                                "us-east-1", "000000000000") == _DIFF_ARN


@pytest.mark.parametrize("path", [
    "/runtimes/commands",
    "/runtimes//commands",
    "//runtimes//stopruntimesession//",
    f"/runtimes/{_DIFF_ARN}/comm%61nds",
    f"/runtimes/{_DIFF_ARN}/stopruntimesession%2F",
])
def test_agentcore_gate_denies_a_session_call_it_cannot_parse(monkeypatch, path):
    """A POST under /runtimes ending in commands or stopruntimesession that no parser maps to a runtime is
    authorized as that action on '*', which a policy naming runtimes does not allow, instead of skipped."""
    from ministack.core.iam_actions import extract_iam_action, extract_resource_arn

    assert _handler_route(monkeypatch, path) is None
    headers = {"authorization": "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20260101/us-east-1/bedrock-agentcore/aws4_request"}
    action = extract_iam_action("bedrock-agentcore", "POST", path, headers, b"{}", {})
    assert action in ("bedrock-agentcore:InvokeAgentRuntimeCommand", "bedrock-agentcore:StopRuntimeSession")
    assert extract_resource_arn("bedrock-agentcore", "POST", path, headers, b"{}", {},
                                "us-east-1", "000000000000") == "*"


# Forms the handler routes to the runtime: the gate must authorize them as that runtime.
_ODD_ROUTED_PATHS = [
    "//runtimes/{arn}/{suffix}",
    "/runtimes/{arn}/{suffix}//",
    "///runtimes/{encoded}/{suffix}///",
    "/runtimes/{encoded}/{suffix}/",
]
# Forms the handler does not route: refused by the gate or not routed (400, 404), never run.
_ODD_UNROUTED_PATHS = ["/runtimes//{suffix}", "/runtimes/{arn}/comm%61nds"]


@pytest.mark.skipif(
    not _AUTH_ENABLED,
    reason="authorization requires a MiniStack server with AUTH=true",
)
@pytest.mark.parametrize("suffix", sorted(_DIFF_ACTIONS))
def test_agentcore_odd_path_forms_never_skip_the_identity_policy(iam_user, suffix):
    """A caller allowed on one runtime cannot reach another through a path form only the handler normalizes."""
    import http.client
    from urllib.parse import quote, urlsplit

    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    from conftest import second_access_key

    ctl = _client("bedrock-agentcore-control")
    allowed = _create(ctl, f"odd_ok_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    target = _create(ctl, f"odd_no_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    actions = [f"bedrock-agentcore:{action}" for action in _DIFF_ACTIONS.values()]
    user = iam_user(policy={"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": [
            allowed["agentRuntimeArn"], f"{allowed['agentRuntimeArn']}/runtime-endpoint/DEFAULT"]}]})
    host = urlsplit(ENDPOINT)

    def post(path, key, secret):
        request = AWSRequest(method="POST", url=f"{ENDPOINT}{path}", data=b"{}", headers={
            "Content-Type": "application/json",
            "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": _SESSION_A})
        SigV4Auth(Credentials(key, secret), "bedrock-agentcore", "us-east-1").add_auth(request)
        conn = http.client.HTTPConnection(host.hostname, host.port, timeout=10)
        try:
            conn.request("POST", path, b"{}", dict(request.headers))
            response = conn.getresponse()
            return response.status, response.read().decode()
        finally:
            conn.close()

    try:
        with second_access_key(user) as (key, secret):
            arn = target["agentRuntimeArn"]
            # Control: the plain form for the runtime the policy names gets past the gate.
            status, _ = post(f"/runtimes/{quote(allowed['agentRuntimeArn'], safe='')}/{suffix}", key, secret)
            assert status != 403
            plain, _ = post(f"/runtimes/{quote(arn, safe='')}/{suffix}", key, secret)
            assert plain == 403
            for template in _ODD_ROUTED_PATHS:
                path = template.format(arn=arn, encoded=quote(arn, safe=""), suffix=suffix)
                status, text = post(path, key, secret)
                assert status == 403 and "AccessDenied" in text, (path, status, text)
            for template in _ODD_UNROUTED_PATHS:
                path = template.format(arn=arn, suffix=suffix)
                status, text = post(path, key, secret)
                assert status in (400, 403, 404), (path, status, text)
    finally:
        for created in (allowed, target):
            ctl.delete_agent_runtime(agentRuntimeId=created["agentRuntimeId"])


# ---------------------------------------------------------------------------
# An explicit Deny in the identity policy is never overridden by a resource policy
# ---------------------------------------------------------------------------

_DENY_OPS = {
    "invoke": lambda rt, arn: rt.invoke_agent_runtime(agentRuntimeArn=arn, payload=b"{}"),
    "command": lambda rt, arn: rt.invoke_agent_runtime_command(
        agentRuntimeArn=arn, runtimeSessionId=_SESSION_A, contentType="application/json",
        accept="application/vnd.amazon.eventstream", body={"command": "ls"}),
    "stop": lambda rt, arn: rt.stop_runtime_session(agentRuntimeArn=arn, runtimeSessionId=_SESSION_A),
}


@pytest.mark.skipif(
    not _AUTH_ENABLED,
    reason="authorization requires a MiniStack server with AUTH=true",
)
@pytest.mark.parametrize("denied_resource", ["runtime", "default-endpoint"])
@pytest.mark.parametrize("operation", sorted(_DENY_OPS))
def test_agentcore_identity_explicit_deny_beats_a_same_account_resource_allow(iam_user, operation, denied_resource):
    """IAM policy evaluation logic: an explicit Deny in any applicable policy always wins, so the
    same-account resource-policy Allow only stands in for an identity policy that is silent."""
    ctl = _client("bedrock-agentcore-control")
    created = _create(ctl, f"deny_id_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    runtime_arn, runtime_id = created["agentRuntimeArn"], created["agentRuntimeId"]
    default_arn = f"{runtime_arn}/runtime-endpoint/DEFAULT"
    denied_arn = runtime_arn if denied_resource == "runtime" else default_arn
    user = iam_user(policy={"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Action": "bedrock-agentcore:*", "Resource": denied_arn}]})
    try:
        for resource_arn in (runtime_arn, default_arn):
            ctl.put_resource_policy(resourceArn=resource_arn, policy=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"AWS": user.arn},
                               "Action": "bedrock-agentcore:*", "Resource": resource_arn}]}))
        with pytest.raises(ClientError) as exc:
            _DENY_OPS[operation](user.client("bedrock-agentcore"), runtime_arn)
        assert exc.value.response["Error"]["Code"] == "AccessDeniedException"
    finally:
        for resource_arn in (runtime_arn, default_arn):
            try:
                ctl.delete_resource_policy(resourceArn=resource_arn)
            except ClientError:
                pass
        ctl.delete_agent_runtime(agentRuntimeId=runtime_id)


@pytest.mark.skipif(
    not _AUTH_ENABLED,
    reason="authorization requires a MiniStack server with AUTH=true",
)
@pytest.mark.parametrize("suffix", sorted(_DIFF_ACTIONS))
def test_agentcore_deny_check_uses_the_endpoint_the_handler_resolves(iam_user, suffix):
    """A form-encoded body that names a qualifier does not move the endpoint the Deny is checked on: the
    handler reads the qualifier from the query string only, so DEFAULT is the endpoint in use."""
    import http.client
    from urllib.parse import quote, urlsplit

    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    from conftest import second_access_key

    ctl = _client("bedrock-agentcore-control")
    created = _create(ctl, f"deny_q_{_uuid_mod.uuid4().hex[:8]}", _CODE_ARTIFACT)
    runtime_arn, runtime_id = created["agentRuntimeArn"], created["agentRuntimeId"]
    default_arn = f"{runtime_arn}/runtime-endpoint/DEFAULT"
    prod_arn = ctl.create_agent_runtime_endpoint(agentRuntimeId=runtime_id, name="prod")["agentRuntimeEndpointArn"]
    user = iam_user(policy={"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Action": "bedrock-agentcore:*", "Resource": default_arn}]})
    host = urlsplit(ENDPOINT)
    try:
        for resource_arn in (runtime_arn, default_arn, prod_arn):
            ctl.put_resource_policy(resourceArn=resource_arn, policy=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"AWS": user.arn},
                               "Action": "bedrock-agentcore:*", "Resource": resource_arn}]}))
        with second_access_key(user) as (key, secret):
            path = f"/runtimes/{quote(runtime_arn, safe='')}/{suffix}"
            body = b"qualifier=prod"
            request = AWSRequest(method="POST", url=f"{ENDPOINT}{path}", data=body, headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": _SESSION_A})
            SigV4Auth(Credentials(key, secret), "bedrock-agentcore", "us-east-1").add_auth(request)
            conn = http.client.HTTPConnection(host.hostname, host.port, timeout=10)
            try:
                conn.request("POST", path, body, dict(request.headers))
                response = conn.getresponse()
                status, text = response.status, response.read().decode()
            finally:
                conn.close()
        assert status == 403 and "AccessDenied" in text, (status, text)
    finally:
        for resource_arn in (runtime_arn, default_arn, prod_arn):
            try:
                ctl.delete_resource_policy(resourceArn=resource_arn)
            except ClientError:
                pass
        ctl.delete_agent_runtime(agentRuntimeId=runtime_id)


def test_container_trusts_the_gateway_under_use_ssl(monkeypatch, tmp_path):
    """Under USE_SSL the runtime container gets an https AWS_ENDPOINT_URL and the gateway's trust files,
    copied in world-readable, never the gateway's own 0600 certificate file."""
    import stat
    import tempfile

    from ministack.services import lambda_svc

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("USE_SSL", "1")
    monkeypatch.delenv("MINISTACK_SSL_CERT", raising=False)
    monkeypatch.delenv("MINISTACK_SSL_KEY", raising=False)
    monkeypatch.setattr("ministack.core.emulated_hosts._containers", {})
    copied = {}
    monkeypatch.setattr(lambda_svc, "_docker_cp_file", lambda _c, source, target: copied.__setitem__(target, source))
    started, _ = _fake_docker(monkeypatch, 8080, network="ministack-net")
    _healthy(monkeypatch)
    runtime = _runtime("use_ssl_trust_test")
    try:
        agentcore._container_invocations_url(agentcore._runtimes[runtime["agentRuntimeId"]])
        environment = started[0][1]["environment"]
        assert environment["AWS_ENDPOINT_URL"].startswith("https://127.0.0.1:")
        assert environment["NODE_EXTRA_CA_CERTS"] == "/var/ministack/ministack-ca.pem"
        for var in ("AWS_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"):
            assert environment[var] == "/var/ministack/ca-bundle.pem"
        assert set(copied) == {"/var/ministack/ministack-ca.pem", "/var/ministack/ca-bundle.pem"}
        for source in copied.values():
            assert stat.S_IMODE(os.stat(source).st_mode) == 0o644, source
    finally:
        agentcore._delete_agent_runtime(runtime["agentRuntimeId"])


@pytest.mark.parametrize("isolated", [False, True])
@pytest.mark.parametrize("gap", [False, True], ids=["headers", "between_chunks"])
@pytest.mark.parametrize("outcome", ["success", "timeout", "disconnect"])
def test_invocation_wait(monkeypatch, isolated, gap, outcome):
    import socket
    import struct

    from ministack import app

    service = agentcore.vpc_service
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        client = socket.create_connection(listener.getsockname())
        peer, _ = listener.accept()

    # Scale the old and new limits down to 20 and 300 milliseconds.
    def scaled(timeout):
        if outcome == "disconnect":
            return 0.3
        return {30: 0.02, 900: 0.3}[timeout]

    monkeypatch.setattr(service, "HEADER_TIMEOUT", scaled(service.HEADER_TIMEOUT))
    if isolated:
        url = object.__new__(agentcore.vpc_network.Workload)
        url.holder = types.SimpleNamespace(exec_run=lambda *a, **kw: (0, client))

        def frame(data):
            return struct.pack("!B3xII", 1, len(data) + 4, len(data)) + data

        peer.sendall(struct.pack("!B3xI", 1, 1) + b"R")
        first = frame(b'[200, {}]') + frame(b"a")
        last = frame(b"b") + frame(b"")
    else:
        url = "http://127.0.0.1:8080/invocations"

        def connect(address, timeout, *args):
            client.settimeout(scaled(timeout) if timeout in (30, 900) else timeout)
            return client

        monkeypatch.setattr(socket, "create_connection", connect)
        first = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na"
        last = b"b"

    def invoke(*args):
        return agentcore._invoke_container(url, b"{}", {}, "application/json", "session")

    monkeypatch.setattr(agentcore, "_invoke_agent_runtime", invoke)
    frames = []
    messages = asyncio.Queue()
    messages.put_nowait({"type": "http.request", "body": b"{}"})

    async def send(message):
        frames.append(message)

    async def run():
        scope = {"type": "http", "method": "POST", "path": "/runtimes/test/invocations",
                 "headers": [(b"authorization", b"AWS4-HMAC-SHA256 Credential=test/20260101/us-east-1/bedrock-agentcore/aws4_request")]}
        if gap:
            peer.sendall(first)
        task = asyncio.create_task(app.app(scope, messages.get, send))
        try:
            peer.setblocking(False)
            await asyncio.wait_for(asyncio.get_running_loop().sock_recv(peer, 4096), 1)
            if gap:
                while not frames or frames[-1].get("body") != b"a":
                    assert not task.done()
                    await asyncio.sleep(0.001)
            if outcome == "disconnect":
                messages.put_nowait({"type": "http.disconnect"})
                await asyncio.wait_for(task, 0.1)
            else:
                await asyncio.sleep(0.06)
                assert not task.done()
                if outcome == "success":
                    peer.sendall(last if gap else first + last)
                await asyncio.wait_for(task, 0.6)
                if outcome == "timeout" and not gap:
                    assert frames[0]["status"] == 424
                else:
                    assert frames[0]["status"] == 200
                    assert b"".join(f.get("body", b"") for f in frames) == (b"ab" if outcome == "success" else b"a")
                    assert frames[-1]["more_body"] == (outcome == "timeout")
            assert client.fileno() == -1
        finally:
            peer.close()

    with client, peer:
        asyncio.run(asyncio.wait_for(run(), 2))
