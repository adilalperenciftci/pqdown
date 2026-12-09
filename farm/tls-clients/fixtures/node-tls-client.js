const fs = require('node:fs');
const tls = require('node:tls');

const socket = tls.connect({
  host: '127.0.0.1',
  port: Number(process.argv[2]),
  servername: 'localhost',
  ca: fs.readFileSync(process.argv[3]),
  minVersion: 'TLSv1.2',
  rejectUnauthorized: true,
}, () => {
  console.log(socket.getProtocol(), socket.getCipher().name);
  socket.end();
});
socket.on('error', (error) => {
  console.error(error.message);
  process.exitCode = 1;
});
