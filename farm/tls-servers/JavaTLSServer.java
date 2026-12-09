import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.Security;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public final class JavaTLSServer {
    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        char[] password = args[2].toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (FileInputStream stream = new FileInputStream(args[1])) {
            keys.load(stream, password);
        }
        KeyManagerFactory km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(keys, password);
        boolean bc = args.length > 3 && args[3].equals("bc");
        if (bc) {
            Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
            Security.addProvider(new org.bouncycastle.jsse.provider.BouncyCastleJsseProvider());
        }
        SSLContext context = bc ? SSLContext.getInstance("TLS", "BCJSSE") : SSLContext.getInstance("TLS");
        context.init(km.getKeyManagers(), null, new java.security.SecureRandom());
        try (SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(port, 50, java.net.InetAddress.getByName("127.0.0.1"))) {
            server.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
            while (true) {
                SSLSocket socket = (SSLSocket) server.accept();
                Thread.startVirtualThread(() -> {
                    try (socket) {
                        socket.startHandshake();
                        Thread.sleep(500);
                    } catch (Exception ignored) {
                    }
                });
            }
        }
    }
}
