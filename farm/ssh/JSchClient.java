import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

public final class JSchClient {
    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            throw new IllegalArgumentException("usage: JSchClient PORT KEX");
        }
        int port = Integer.parseInt(args[0]);
        JSch client = new JSch();
        Session session = client.getSession("nobody", "127.0.0.1", port);
        session.setConfig("StrictHostKeyChecking", "no");
        session.setConfig("PreferredAuthentications", "none");
        session.setConfig("kex", args[1]);
        session.setConfig("mlkem768", "com.jcraft.jsch.bc.MLKEM768");
        session.setConfig("mlkem1024", "com.jcraft.jsch.bc.MLKEM1024");
        try {
            session.connect(5000);
            System.out.println("session established");
        } finally {
            session.disconnect();
        }
    }
}
