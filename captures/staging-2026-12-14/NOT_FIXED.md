# Remaining staging differences

The AWS captures are from the staging account in `us-east-1` on 2026-12-14.

| Fork PR | Capture | Remaining difference |
| --- | --- | --- |
| #19 | `pr19-lambda-image-runtime-api.json` | Five captured names remain unset by MiniStack. `AWS_EXECUTION_ENV` requires a runtime identifier that arbitrary images do not declare. The recording gives no value for `AWS_LAMBDA_TLS_PROFILE` and MiniStack has no Lambda TLS profile. There is no X-Ray daemon for `AWS_XRAY_DAEMON_ADDRESS`, `_AWS_XRAY_DAEMON_ADDRESS` or `_AWS_XRAY_DAEMON_PORT`. Docker supplies `HOME` and `HOSTNAME`. MiniStack keeps `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_S3` and `AWS_DISABLE_HOST_PREFIX_INJECTION` for local SDK routing. The metadata address may use `host.docker.internal` to reach the host listener. |
| #23 | `pr23-lambda-response-streaming.json` | The captured trace names `Runtime.handler` on line 16. The checked-in probe throws on line 15 and the Docker context shim calls an anonymous function. The warm worker also lacks the AWS runtime frame. Stack traces reflect the code actually executed. |
| #24 | `pr24-apigateway-http-proxy.json` | The AWS-owned STS endpoint returns a 302. MiniStack routes the STS hostname to its own gateway for both REST and HTTP proxies. Obtaining the public redirect would require changing the local AWS-host routing policy or synthesizing a redirect for a locally emulated service. |
| #30 | `pr20-30-data-api.json` | The staging probe did not stop or disconnect the shared cluster writer. There is no captured response for unreachable compute to replay. The unknown-cluster response already matches. |
