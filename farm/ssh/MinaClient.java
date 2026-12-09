import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.keyverifier.AcceptAllServerKeyVerifier;
import org.apache.sshd.client.session.ClientSession;

public final class MinaClient {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: MinaClient PORT");
        }
        int port = Integer.parseInt(args[0]);
        SshClient client = SshClient.setUpDefaultClient();
        client.setServerKeyVerifier(AcceptAllServerKeyVerifier.INSTANCE);
        client.start();
        try (ClientSession session = client.connect("nobody", "127.0.0.1", port)
                .verify(5000).getSession()) {
            session.auth().verify(5000);
            System.out.println("authentication completed");
        } finally {
            client.stop();
        }
    }
}
