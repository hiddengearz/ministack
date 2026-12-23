# Isolated ECS tasks

Set `MINISTACK_VPC_NETWORK=1` on the Docker gateway. Run an `awsvpc` task in
an IPv4 subnet. To use CloudWatch Logs, for example, create an interface
endpoint for `com.amazonaws.us-east-1.logs` in the same VPC, enable private
DNS and allow TCP 443 out of the task and into the endpoint. The SDK can
then use `logs.us-east-1.amazonaws.com`. Without private DNS the endpoint's
own Regional and zonal names still resolve. The endpoint needs no running
task when created.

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
VPC and uses the accepted socket's addresses to identify the task and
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
Stop all tasks in that VPC and start them again to recreate the namespace.

Endpoint TLS uses the gateway certificate even when its public port is
plain HTTP. With VPC networking enabled the generated certificate covers
`MINISTACK_REGION` (default `us-east-1`) and any comma-separated regions
in `MINISTACK_VPC_TLS_REGIONS`. Set these before starting MiniStack. Task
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
  Others are refused.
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
