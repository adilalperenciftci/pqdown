using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

var policy = new X509ChainPolicy {
    TrustMode = X509ChainTrustMode.CustomRootTrust,
    RevocationMode = X509RevocationMode.NoCheck
};
policy.CustomTrustStore.Add(X509CertificateLoader.LoadCertificateFromFile(args[1]));
var options = new SslClientAuthenticationOptions {
    TargetHost = "localhost",
    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
    CertificateChainPolicy = policy
};
using var tcp = new TcpClient();
await tcp.ConnectAsync("127.0.0.1", int.Parse(args[0]));
using var stream = new SslStream(tcp.GetStream());
await stream.AuthenticateAsClientAsync(options);
Console.WriteLine($"{stream.SslProtocol} {stream.NegotiatedCipherSuite}");
