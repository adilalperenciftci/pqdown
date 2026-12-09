using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

var port = int.Parse(args[0]);
using var cert = X509Certificate2.CreateFromPemFile(args[1], args[2]);
var listener = new TcpListener(IPAddress.Loopback, port);
listener.Start();
while (true)
{
    var client = await listener.AcceptTcpClientAsync();
    _ = Task.Run(async () =>
    {
        using (client)
        using (var stream = new SslStream(client.GetStream(), false))
        {
            try
            {
                await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                });
            }
            catch (Exception) { }
        }
    });
}
