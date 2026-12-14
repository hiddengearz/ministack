# Remaining staging differences

The AWS captures are from the staging account in `us-east-1` on 2026-12-14.

| Fork PR | Capture | Remaining difference |
| --- | --- | --- |
| #19 | `pr19-lambda-image-runtime-api.json` | The image environment still includes MiniStack's invocation fields. The capture lists names only for `AWS_EXECUTION_ENV`, the Lambda metadata API and TLS profile, and the X-Ray variables. A custom image has no configured Lambda language runtime, and the metadata API, TLS profile and X-Ray daemon would require platform support before MiniStack could advertise usable values. |
| #23 | `pr23-lambda-response-streaming.json` | Real-time delivery is implemented for the warm Node.js worker. Docker's Runtime Interface Emulator path still reads the response through completion and reads errors from container logs afterward. Matching delivery and terminal events on that path requires carrying streaming data and failure metadata through the Docker invocation path. |
| #23 | `pr23-lambda-response-streaming.json` | `InvokeComplete.ErrorDetails` uses compact JSON and maps the handler filename to `/var/task`. The recorded AWS runtime frame has no counterpart in the local worker. The checked-in probe also throws on line 15, while the AWS capture reports line 16. |
| #24 | `pr24-apigateway-http-proxy.json` | The AWS-owned STS endpoint returns a 302. MiniStack routes the STS hostname to its own gateway for both REST and HTTP proxies. Obtaining the public redirect would require changing the local AWS-host routing policy or synthesizing a redirect for a locally emulated service. |
| #30 | `pr20-30-data-api.json` | The staging probe did not stop or disconnect the shared cluster writer. There is no captured response for unreachable compute to replay. The unknown-cluster response already matches. |
