const fs = require('node:fs');
const tls = require('node:tls');

const [port, cert, key] = process.argv.slice(2);
const server = tls.createServer({
  cert: fs.readFileSync(cert),
  key: fs.readFileSync(key),
  minVersion: 'TLSv1.2',
}, socket => socket.end());
server.on('tlsClientError', () => {});
server.listen(Number(port), '127.0.0.1');
