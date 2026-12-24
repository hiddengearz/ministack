# Isolated ECS tasks, AgentCore sessions, Lambda functions and CodeBuild builds

Set `MINISTACK_VPC_NETWORK=1` on the Docker gateway and choose an IPv4
subnet. For ECS, use `awsvpc`. To use CloudWatch Logs, create an interface
endpoint for `com.amazonaws.us-east-1.logs` in the same VPC, enable private
DNS and allow TCP 443 out of the workload and into the endpoint. The SDK can
then use `logs.us-east-1.amazonaws.com`. Without private DNS the endpoint's
own Regional and zonal names still resolve. The endpoint needs no running
workload when created.

## Connecting AgentCore and Lambda

The same flag, Docker gateway and Linux bridge requirements apply to all
three services. With the flag unset, existing networking and executor
selection stay unchanged.

* For [AgentCore Runtime and Code Interpreter](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agentcore-vpc.html),
  set `networkConfiguration.networkMode` to `VPC`. Set `subnets` and
  `securityGroups` under `networkModeConfig` for a runtime or `vpcConfig`
  for an interpreter. PUBLIC and SANDBOX keep their usual behavior.
* For [Lambda](https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html),
  set `VpcConfig.SubnetIds` and `VpcConfig.SecurityGroupIds`. Use
  `LAMBDA_EXECUTOR=docker` for Zip functions. MiniStack refuses local
  workers, subprocesses and proxy execution for isolated functions, and
  ignores `LAMBDA_DOCKER_FLAGS` for them. An unavailable Docker daemon fails the invocation.
  Functions without subnets keep their existing executor.
* Each container uses one requester-managed interface in the owner's
  account and Region. MiniStack chooses a configured subnet with the
  fewest allocated interfaces. A warm Lambda container keeps its address.
  AWS can share interfaces across compatible AgentCore resources and across
  Lambda functions with the same subnet and groups. MiniStack uses separate
  interfaces so it can enforce source identity. The interface types are
  `agentic_ai` and `lambda`. Descriptions identify the resource locally.
* Only the holder joins the bridge. The service starts customer code in
  that network namespace after the rules and interface are in place.
  A failed attachment aborts startup. Stopping or expiring a session,
  deleting its resource, evicting a warm container or resetting the stack
  releases the interface and clears its tracked connections.
* Clients use AWS DNS names and the gateway certificate bundle. MiniStack
  supplies no `AWS_ENDPOINT_URL`, gateway hosts entry or published port.
  Lambda receives temporary execution-role credentials in the environment.
  An AgentCore session with an execution role can use
  [microVM metadata](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/security-credentials-management.html)
  at `169.254.169.254`. Only the role name and its temporary credentials
  under `/latest/meta-data/iam/security-credentials/` are available.
  A token from `PUT /latest/api/token` belongs to one interface. MiniStack
  requires it when [requireMMDSV2](https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_RuntimeMetadataConfiguration.html)
  is true. Code Interpreter sessions always require it, and their metadata
  names the role `execution_role`. ECS and Lambda have no access to that address. ECS
  and CodeBuild use the ECS credential address. Only ECS has task metadata.

### Service calls

MiniStack starts a separate Docker exec in the trusted holder for each
AgentCore health check or invocation and each Lambda Zip request to
the Runtime Interface Emulator (RIE). It opens one connection to `127.0.0.1:8080` in that namespace.
These calls need no service listener on the gateway and no routing by a
workload-supplied identifier. The helper cannot follow redirects. Each
response frame requires a credit from the gateway and carries at most
64 KiB. Header parsing, wire bytes, response size and elapsed time are
bounded. AgentCore allows 30 seconds for headers and up to 100 MiB over
one hour for an invocation, with a 30-second idle timeout. Lambda uses its function timeout and a
6 MiB response ceiling for buffered calls or 200 MiB for streaming calls.
A failed AgentCore stream ends without a success frame.
Commands and file transfers still use Docker exec and copy.

Security groups govern separate connections over the VPC, including
connections to port 8080 over the private IP. They do not govern service
calls over loopback. A workload that listens on all interfaces can also
receive traffic permitted by its security groups.

Lambda images use the [Runtime API](https://docs.aws.amazon.com/lambda/latest/dg/runtimes-api.html).
The runtime polls `127.0.0.1:9001` inside its own network namespace. The
metadata API uses the same address. Images need no RIE or port 8080.
A private Docker exec in the holder carries up to eight connections to
that environment's Runtime API on the gateway's loopback interface.
It adds no route to the gateway. If the channel closes during an invocation,
the invocation fails and MiniStack discards the environment.

Zip functions still use RIE. The Node.js streaming callback is disabled
for isolated Zip functions. RIE may buffer output and drop error trailers.

## Running CodeBuild in a VPC

Set both `MINISTACK_CODEBUILD_EXECUTE=1` and `MINISTACK_VPC_NETWORK=1`.
Give the project a [VPC configuration](https://docs.aws.amazon.com/codebuild/latest/userguide/vpc-support.html)
with `vpcId`, `subnets` and `securityGroupIds`. Each build gets its own
requester-managed interface in one of those subnets. The bridge filters
traffic outside the build, including traffic from nested Docker networks.
A Dockerfile's host network is the build's network. No host socket, bind
mount, host network or `CODEBUILD_DOCKER_FLAGS` goes into the build.
Setup failures end in `FAULT` with a phase context. Without a VPC or with
VPC networking off, execution still uses the AWS local agent and host
socket. With execution off, builds still record metadata only.

* Load the exact Linux image on the Docker host or store it in MiniStack
  ECR. This provisioning step happens outside the VPC. The image must
  match the daemon architecture. For `aws/codebuild/standard:7.0`, follow
  the [AWS image build instructions](https://github.com/aws/aws-codebuild-docker-images)
  and tag the result locally. MiniStack does not substitute a public image.
* Use `NO_SOURCE`, `NO_ARTIFACTS` and an inline
  [version 0.2 buildspec](https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html).
  One sh or bash runs install, pre_build, build and post_build. Each accepts
  commands, finally and on-failure ABORT or CONTINUE. A failure skips the
  remaining commands in that phase, runs its cleanup and leaves the build
  failed even if it continues. post_build also runs after a failed build
  phase, unless that phase says ABORT. An explicit shell exit terminates that shell.
  Unsupported features such as run-as, batch, caches, reports, artifacts,
  secret references and runtime installation fail before commands run.
* Plain variables from StartBuild override project variables, which override
  `env.variables`. The [build environment](https://docs.aws.amazon.com/codebuild/latest/userguide/build-env-ref-env-vars.html)
  includes build and project identifiers, image, number, initiator, key,
  start time, source directory, success flag and Region. The service role
  uses `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` on 169.254.170.2. Only the
  owning interface can request that session. No static keys or endpoint URL
  are injected. The AgentCore metadata address is unavailable.
* The gateway streams command output directly into the CloudWatch Logs
  group and stream prefix in `logsConfig.cloudWatchLogs`, unless disabled.
  This bypasses the Logs endpoint policy. A Logs API call made by a build
  goes through the endpoint and its policy. For pulls and pushes within
  the build, configure both ECR endpoints as described below.
* Linux and ARM container builds use the
  [on-demand general purpose CPU and memory limits](https://docs.aws.amazon.com/codebuild/latest/userguide/build-env-ref-compute-types.html)
  up to the Docker host's capacity. Stop, timeout, reset and completion
  remove the container, anonymous volume, role session and interface. The
  boot sweep removes orphans for the same MiniStack instance. Keep
  `MINISTACK_HOSTNAME` and gateway port stable across replacements.

### Docker inside the build

With `privilegedMode=false` the build has the normal workload capability
drops and no Docker service from MiniStack. Use an entrypoint that can
stay running without dockerd. With `privilegedMode=true`, use a root image
with a dockerd entrypoint, sh, mount, Python 3, Docker CLI and runc on PATH.
The host needs cgroup v2. A short bootstrap makes the private cgroup tree
and network sysctls writable for DinD and its nested interfaces, then
executes the image entrypoint. Docker's stock DinD entrypoint gets a
Unix-only daemon command. Storage under `/var/lib/docker` is disposable.

The build adds two capabilities to Docker's defaults.

* SYS_ADMIN permits the private cgroup and network mounts, overlay
  mounts and nested namespaces. Without a writable private tree, DinD
  failed to create `/sys/fs/cgroup/init`.
* NET_ADMIN permits the inner bridge, veth pairs, routing and iptables.
  The separate VPC bridge still checks source identity and group rules.
* Docker's default set is also the set requested by nested runc. Dropping
  NET_RAW failed at the RUN step with `unable to apply caps`. On the
  ARM64 Docker Desktop test host the effective and bounding sets were
  `a82435fb`. In addition to the two capabilities above, this includes
  CHOWN, DAC_OVERRIDE, FOWNER, FSETID, MKNOD and SETFCAP for file and
  image operations, SETUID, SETGID and SETPCAP for process credentials,
  SYS_CHROOT for filesystem roots, KILL for process control, NET_RAW
  and NET_BIND_SERVICE for sockets, and AUDIT_WRITE for audit messages.

There is no full privilege or host device mapping, but root in the build
container itself (the buildspec's commands) should be treated as root on
the Docker host. SYS_ADMIN allows that, so Docker's seccomp filter,
AppArmor profile and no-new-privileges are off for it. RUN steps in a
Dockerfile are different. They run under the inner Docker's own seccomp
filter and default capabilities, without SYS_ADMIN or NET_ADMIN. Run only
buildspecs you trust, or use a dedicated VM. The separate, short-lived privileged VPC attachment
helper runs only MiniStack's link setup code.

The outer shell and daemon use a copy of the gateway CA bundle. For
BuildKit RUN steps a runc wrapper adds a read-only mount inside the
process's temporary `/dev` and sets CA variables in its OCI process
environment. This requires the daemon's local
runc-based builder. A remote builder, a custom runtime, or a client
that ignores CA variables may need its own trust configuration. The
platform does not write the bundle into image layers or config. Commands
that explicitly copy it or record their environment can still do so.

## What the network allows

* [Amazon DNS](https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html)
  listens at the VPC base plus two and 169.254.169.253. The holder uses the
  first address. DNS support can be disabled. The resolver reads local
  records only. Unknown names return NXDOMAIN even when explicitly allowed.
  This is a deliberate isolation constraint. It never asks an upstream server.
* [DNS Firewall](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-overview.html)
  checks association priority before rule priority. The first matching
  [domain list](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-domain-lists.html)
  and query type determine the [action](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-rule-actions.html).
  ALERT writes to the gateway log. Evaluation errors return SERVFAIL unless
  the VPC explicitly enables fail open. DNS filtering cannot revoke cached
  answers or stop a caller that already knows an address.
* [Interface endpoints](https://docs.aws.amazon.com/vpc/latest/privatelink/privatelink-access-aws-services.html)
  use one requester-managed ENI per selected subnet. The network namespace
  owns those addresses and accepts connections only on TCP 443. Logs,
  ECR API, ECR registry and API Gateway invocation have dedicated checks.
  Only Logs, ECR, CodeArtifact, S3 and API Gateway invocation are served. An
  endpoint for another service is recorded but gets no name or address in the VPC.
  MiniStack serves [ECR](https://docs.aws.amazon.com/AmazonECR/latest/userguide/vpc-endpoints.html) layer URLs through its registry endpoint. AWS stores image layers in S3. Set up both `ecr.api` and
  `ecr.dkr` to fetch layers.
* [CodeArtifact](https://docs.aws.amazon.com/codeartifact/latest/ug/create-vpc-endpoints.html)
  uses two interface endpoints. Enable private DNS on both. Use
  `codeartifact.api` for `codeartifact.<region>.amazonaws.com` and
  `codeartifact.repositories` for `*.d.codeartifact.<region>.amazonaws.com`.
  `GetRepositoryEndpoint` returns
  `https://<domain>-<owner>.d.codeartifact.<region>.amazonaws.com/<format>/<repository>/`.
  MiniStack accepts its temporary token as Bearer or Basic credentials.
  For [npm](https://docs.aws.amazon.com/codeartifact/latest/ug/npm-auth.html),
  set the registry to that URL and scope the bearer token to its host and path.
  For [pip](https://docs.aws.amazon.com/codeartifact/latest/ug/python-configure-pip.html),
  use the PyPI URL with `simple/` appended and Basic credentials (user `aws`,
  password the token). See [package downloads](#package-downloads).
* The [S3 gateway endpoint](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html)
  uses an address in the regional managed prefix list. Associate the
  subnet's effective route table and allow outbound TCP 443 to that prefix
  list or an encompassing CIDR. A DNS answer alone gives no connectivity.
* Security groups do not filter the resolver or the
  [ECS task endpoint](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-metadata-endpoint-v4.html).
  The source interface selects the task. Only its role document and its
  registered v4 paths are served on 169.254.170.2. The isolated namespace
  hosts this listener in place of the shared-network credentials forwarder.
  Both use the same credentials-only lookup.

## Package downloads

Connect a repository to `public:npmjs` or `public:pypi`. To use both, put
each connection on a separate repository and add both as upstreams of the
repository the task reads. The gateway makes the public requests. The task
still needs only the private endpoint. HTTPS requests go directly to
`registry.npmjs.org`, `pypi.org` and `files.pythonhosted.org`. The gateway
checks TLS, accepts only same-host HTTPS redirects and sends no client
credentials to a registry.

A version lookup checks the requested repository, then its upstreams in
[priority order](https://docs.aws.amazon.com/codeartifact/latest/ug/repo-upstream-search-order.html)
(depth first, at most 10 direct upstreams and 25 repositories), then its
external connection. Only the requested repository needs read permission.
The requester and the repository with the connection
[retain the version](https://docs.aws.amazon.com/codeartifact/latest/ug/repo-upstream-behavior.html)
when a file is fetched. Removing an upstream leaves those copies available.
AWS copies every file of a Python release at once. Here the other files, up
to 256, are kept as references with their hashes and fetched when first
asked for. An outage leaves stored files available. Missing packages return 404 and upstream failures or invalid hashes return 502.

The gateway checks each download against the registry hashes before serving
it. It stores verified files by SHA-256 in a temporary directory or, with
`PERSIST_STATE=1`, under `STATE_DIR/codeartifact-blobs`. A reset clears the
store. Deleting a repository removes its references. At
2 GiB the gateway drops the files served longest ago and fetches them again
when needed. It refuses new entries with 507 when every stored file was
served in the last 10 minutes, or at 64 MiB of retained file records. In-flight temporary files are separate.

Public metadata expires after 30 minutes. The cache holds up to 256 indexes
and 64 MiB measured by response size. A registry response can contain up to
48 MiB of metadata or 128 MiB per asset. The gateway allows 12 simultaneous
fetches, up to four per account and access key. Each metadata fetch has 10
seconds, a file has 45 seconds and resolving a request has 90 seconds.

The [origin defaults](https://docs.aws.amazon.com/codeartifact/latest/ug/package-origin-controls.html)
for ingested packages apply throughout (upstream allowed, publishing blocked).
Custom origin rules, publishing, npm audit, search and whoami, the PyPI project
list and separate wheel metadata files are unsupported. Other package formats
return 404. These package routes exist only on the repositories VPC endpoint.

## Isolation and limits

The namespace has IP forwarding disabled and no link to another network.
A non-root process in that namespace accepts connections and uses only its
Docker exec stream to reach MiniStack. The gateway binds the stream to the
VPC and uses the accepted socket's addresses to identify the workload and
endpoint. A separate ASGI entry point checks every request, including
HTTP/2 streams, against the current binding and the selected handler. It
cannot dispatch to the administration routes.

Each VPC allows 256 TCP connections and 512 pending UDP DNS queries.
A source IP can hold 64 connections and 128 queries. TLS handshakes time
out after eight seconds. A connection with no progress in either direction
expires after two minutes. Each direction has four credits per connection,
each worth up to 64 KiB. The receiver returns credit after draining the
destination socket. This limits outstanding framed data to 256 KiB per
direction per stream and 64 MiB per direction per VPC. Socket buffers,
TLS, HTTP request bodies and service storage are separate. In particular,
MiniStack still assembles a PUT body in memory.

If the exec channel dies, existing endpoint connections drop. The gateway
tries to start a replacement listener in the same namespace. Retry requests
after recovery. If startup fails, the gateway logs the router ID and error.
Stop all workloads in that VPC and start them again to recreate the namespace.

Endpoint TLS uses the gateway certificate even when its public port is
plain HTTP. With VPC networking enabled the generated certificate covers
`MINISTACK_REGION` (default `us-east-1`) and any comma-separated regions
in `MINISTACK_VPC_TLS_REGIONS`. Set these before starting MiniStack. Workload
attachment fails with a configuration error in an uncovered region. The
generator rejects a list too large for a small TLS handshake. MiniStack
leaves `MINISTACK_SSL_CERT` and `MINISTACK_SSL_KEY` unchanged. If you
supply them, include the DNS names your clients use.

Custom private zone aliases, dotted virtual-hosted bucket names,
IP literals and unlisted regional names may require a supplied certificate.
Use path-style addressing for dotted buckets. Private zones support ordinary
address, CNAME, MX, NS, PTR, SOA, SRV and simple TXT records. Advanced
routing policies and AWS-managed public DNS resolution are outside this model.

## Access policies

A supplied [endpoint policy](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html)
must allow each request in both AUTH modes. An explicit deny wins. When an
action or resource cannot be identified, a policy blocks the request.
`aws:SourceVpc` and `aws:SourceVpce` come from the connection. Resource
ownership comes from the ARN or local owner record. A caller cannot set
`aws:PrincipalServiceName` through headers, credentials or query parameters.

`AUTH=true` retains the normal identity and resource permission checks.
With AUTH off, the caller identity is only as trustworthy as the access
key. MiniStack uses its normal account, IAM key and STS session resolution
without verifying the signature. A presigned S3 URL names its signer.
An unsigned request has `aws:PrincipalAccount` set to `anonymous`.

* [API Gateway](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-vpc-endpoint-policies.html)
  checks `execute-api:Invoke` on
  `arn:aws:execute-api:<region>:<account>:<api>/<stage>/<METHOD>/<path>`
  for every method authorization type. A bearer token alone is anonymous
  for the endpoint check. MiniStack already stored REST endpoint types and
  resource policies, but ordinary invocation does not enforce PRIVATE
  network reachability and its policy checks depend on AUTH. On the
  endpoint path a PRIVATE REST API requires an allowing resource policy.
  A REST policy restricting `aws:SourceVpce` must allow the actual endpoint
  even with AUTH off. The `execute-api:/*` shorthand is supported. This
  does not change the public gateway path.
* With a policy, Logs and ECR API requests are limited to the operations and
  resource fields in `_JSON_RESOURCES` (`ministack/core/vpc_gateway.py`).
  ECR also supports `DescribeRepositories`. The policy must allow every
  named repository, or `*` if no names are supplied. Other operations are refused.
* A request signed for another region is refused. So is a
  request that repeats a query parameter, except to API Gateway. An S3
  access point needs a policy that allows both the access point and its
  bucket. With a policy, address an access point by its alias.
* ECR manifest reads use `BatchGetImage`, blob GET uses
  `GetDownloadUrlForLayer` and blob HEAD uses `BatchCheckLayerAvailability`.
  Uploads use the corresponding layer upload and `PutImage` actions.
  Scope these actions to the repository ARN. Tokens issued through
  `ecr.api` identify their caller on `ecr.dkr`. The `/v2/` version
  check Docker clients send first is always answered. Other unmapped
  operations are refused with a custom policy.
* A pull through an ECR endpoint fills a [pull-through cache](https://docs.aws.amazon.com/AmazonECR/latest/userguide/pull-through-cache-iam.html)
  only when the caller's own permissions and the endpoint policy both allow
  `ecr:BatchImportUpstreamImage` on the repository, and `ecr:CreateRepository`
  if it does not exist yet. This holds with AUTH off too, because the image name
  and tag leave the VPC. The caller must log in with a token issued to an IAM
  user or role. MiniStack's default keys and the account root are refused,
  though AWS lets the root import. A deny in the registry policy counts, but an
  allow there is not enough. Anyone else gets what the cache already holds.
  The [ECR endpoint guide](https://docs.aws.amazon.com/AmazonECR/latest/userguide/vpc-endpoints.html)
  says the first pull needs a route to the internet. On AWS, a CodeBuild
  build in a VPC without a NAT or internet gateway made that first pull through
  its endpoint, and CloudTrail recorded ECR creating and filling the repository.
* The [CodeArtifact policy example](https://docs.aws.amazon.com/codeartifact/latest/ug/create-vpc-endoint-policy.html)
  lists four permissions. MiniStack checks `codeartifact:GetAuthorizationToken`
  on the domain and `sts:GetServiceBearerToken` on `*` when issuing a
  token. Endpoint lookup requires `codeartifact:GetRepositoryEndpoint`
  on the repository. Package reads require `codeartifact:ReadFromRepository`
  on that repository through the repositories endpoint. Temporary package
  and registry token bindings do not survive a gateway restart.

Use separate permissions to restrict what an allowed AWS service or API
integration may do. Network isolation alone does not sandbox a Docker host
against [privileged code](https://docs.docker.com/reference/cli/docker/container/run/#privileged). Use an isolated host or VM for untrusted workloads.

These behaviors are based on AWS documentation, botocore shapes and local
tests. They have not been compared against a live AWS account.
