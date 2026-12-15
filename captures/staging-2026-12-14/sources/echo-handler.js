const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
exports.handler = async (event) => {
  const q = event.queryStringParameters || {};
  if (q.sleep) await sleep(Number(q.sleep));
  return { statusCode: 200, headers: { 'content-type': 'application/json', 'x-probe': 'echo' }, body: JSON.stringify({ mode: q.mode || 'echo', event }) };
};
