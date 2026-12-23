const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
exports.handler = awslambda.streamifyResponse(async (event, stream, context) => {
  const q = event.queryStringParameters || {};
  const mode = event.mode || q.mode || 'chunks';
  const t0 = Date.now();
  if (mode === 'noprelude') {
    stream.write('a\n'); await sleep(1000); stream.write('b\n'); stream.end(); return;
  }
  if (mode === 'echo') {
    stream = awslambda.HttpResponseStream.from(stream, { statusCode: 200, headers: { 'Content-Type': 'application/json' } });
    stream.write(JSON.stringify(event)); stream.end(); return;
  }
  stream = awslambda.HttpResponseStream.from(stream, { statusCode: 201, headers: { 'Content-Type': 'text/plain', 'X-Probe': 'one' } });
  for (let i = 0; i < 3; i++) { stream.write(`chunk${i} t=${Date.now() - t0}\n`); await sleep(1000); }
  if (mode === 'fail') throw new Error('boom after write');
  stream.end();
});
