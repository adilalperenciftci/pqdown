const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const child = require('node:child_process');
const { chromium, firefox } = require('playwright');

const [browserName, port, ca, leaf] = process.argv.slice(2);
const certutil = '/srv/pqdown/matrix/dist/Release/bin/certutil';
const certEnv = { ...process.env, LD_LIBRARY_PATH: '/srv/pqdown/matrix/dist/Release/lib' };
const profile = fs.mkdtempSync(path.join(os.tmpdir(), `pqdown-${browserName}-`));
const databases = browserName === 'chromium'
  ? [path.join(os.homedir(), '.pki', 'nssdb'), profile] : [profile];
const nickname = `pqdown-${port}`;
const systemCA = '/usr/local/share/ca-certificates/pqdown-current.crt';
const spki = browserName === 'chromium' && leaf ? child.execFileSync('openssl', ['x509', '-in', leaf, '-pubkey', '-noout']) : null;
const spkiDer = spki ? child.execFileSync('openssl', ['pkey', '-pubin', '-outform', 'DER'], { input: spki }) : null;
const spkiPin = spkiDer ? require('node:crypto').createHash('sha256').update(spkiDer).digest('base64') : null;
for (const database of databases) {
  fs.mkdirSync(database, { recursive: true });
  if (!fs.existsSync(path.join(database, 'cert9.db'))) {
    child.execFileSync(certutil, ['-N', '-d', `sql:${database}`, '--empty-password'], { env: certEnv });
  }
  child.execFileSync(certutil, ['-A', '-d', `sql:${database}`, '-n', nickname, '-t', 'C,,', '-i', ca], { env: certEnv });
}
if (browserName === 'chromium' && process.env.PQDOWN_SYSTEM_CA === '1') {
  child.execFileSync('sudo', ['-n', 'cp', ca, systemCA]);
  child.execFileSync('sudo', ['-n', 'update-ca-certificates'], { stdio: 'ignore' });
}

(async () => {
  let context;
  try {
    const browser = browserName === 'chromium' ? chromium : firefox;
    context = await browser.launchPersistentContext(profile, {
      headless: true,
      ignoreHTTPSErrors: false,
      channel: browserName === 'chromium' ? 'chromium' : undefined,
      args: browserName === 'chromium' ? ['--no-sandbox', '--use-system-cert-verifier', `--ignore-certificate-errors-spki-list=${spkiPin}`] : [],
    });
    console.log(browserName, context.browser().version());
    const page = await context.newPage();
    await page.goto(`https://localhost:${port}/`, { timeout: 5000 });
  } catch (error) {
    console.error(String(error));
    process.exitCode = 1;
  } finally {
    if (context) await context.close();
    for (const database of databases) {
      child.execFileSync(certutil, ['-D', '-d', `sql:${database}`, '-n', nickname], { env: certEnv });
    }
    if (browserName === 'chromium' && process.env.PQDOWN_SYSTEM_CA === '1') {
      child.execFileSync('sudo', ['-n', 'rm', '-f', systemCA]);
      child.execFileSync('sudo', ['-n', 'update-ca-certificates'], { stdio: 'ignore' });
    }
    fs.rmSync(profile, { recursive: true, force: true });
  }
})();
