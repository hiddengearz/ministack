import http from 'node:http';
const [host, port] = process.env.AWS_LAMBDA_RUNTIME_API.split(':');
const obs = (k, v) => console.log('OBS ' + JSON.stringify({ k, v }));
function call(method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body));
    const r = http.request({ host, port, method, path, headers: data === undefined ? headers : { 'Content-Length': Buffer.byteLength(data), ...headers } }, (res) => {
      let b = ''; res.on('data', (c) => (b += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: b }));
    });
    r.on('error', reject);
    if (data !== undefined) r.write(data);
    r.end();
  });
}
const strip = (x) => ({ status: x.status, headers: x.headers, body: x.body });
obs('env_names', Object.keys(process.env).sort());
obs('runtime_api_shape', { hasScheme: /^[a-z]+:\/\//.test(process.env.AWS_LAMBDA_RUNTIME_API), hostIsIp: /^[0-9.]+$/.test(host), port });
for (let n = 0; ; n++) {
  const t0 = Date.now();
  const next = await call('GET', '/2018-06-01/runtime/invocation/next');
  const id = next.headers['lambda-runtime-aws-request-id'];
  const deadline = Number(next.headers['lambda-runtime-deadline-ms']);
  obs('next', { n, status: next.status, headers: next.headers, body: next.body, deadlineDeltaMs: deadline - Date.now() });
  let ev = {}; try { ev = JSON.parse(next.body); } catch {}
  if (ev.mode === 'error') {
    const r = await call('POST', `/2018-06-01/runtime/invocation/${id}/error`,
      { errorMessage: 'probe failure', errorType: 'ProbeError', stackTrace: ['at probe (rt.mjs:1:1)'] },
      { 'Lambda-Runtime-Function-Error-Type': 'ProbeError' });
    obs('error_post', strip(r));
    continue;
  }
  if (ev.mode === 'bareerror') {
    const r = await call('POST', `/2018-06-01/runtime/invocation/${id}/error`, 'not json');
    obs('bareerror_post', strip(r));
    continue;
  }
  obs('bogus_response', strip(await call('POST', '/2018-06-01/runtime/invocation/00000000-0000-0000-0000-000000000000/response', '{"a":1}')));
  obs('bogus_error', strip(await call('POST', '/2018-06-01/runtime/invocation/00000000-0000-0000-0000-000000000000/error', { errorMessage: 'x', errorType: 'T' })));
  obs('init_error_after_init', strip(await call('POST', '/2018-06-01/runtime/init/error', { errorMessage: 'x', errorType: 'T' })));
  obs('next_wrong_path', strip(await call('GET', '/2018-06-01/runtime/invocation/nextx')));
  obs('response_get', strip(await call('GET', `/2018-06-01/runtime/invocation/${id}/response`)));
  const ok = await call('POST', `/2018-06-01/runtime/invocation/${id}/response`, { ok: true, n, echoed: ev });
  obs('response_post', strip(ok));
  obs('response_post_again', strip(await call('POST', `/2018-06-01/runtime/invocation/${id}/response`, { ok: 'again' })));
  obs('error_post_after_response', strip(await call('POST', `/2018-06-01/runtime/invocation/${id}/error`, { errorMessage: 'late', errorType: 'Late' })));
  obs('elapsedMs', Date.now() - t0);
}
