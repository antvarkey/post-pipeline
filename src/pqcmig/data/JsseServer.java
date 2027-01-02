import java.io.FileInputStream;
import java.net.InetAddress;
import java.security.KeyStore;
import javax.net.ssl.*;

/** A Java TLS server with the protocols and cipher suites of a Kafka config. Arguments: keystore, password, protocols, suites. */
public class JsseServer {
    public static void main(String[] args) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(args[0])) {
            store.load(in, args[1].toCharArray());
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, args[1].toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getLoopbackAddress());
        server.setEnabledProtocols(args[2].split(","));
        if (!args[3].isEmpty()) server.setEnabledCipherSuites(args[3].split(","));
        System.out.println("PORT " + server.getLocalPort());
        while (true) {
            try (SSLSocket client = (SSLSocket) server.accept()) {
                client.setSoTimeout(5000);
                client.startHandshake();
                client.getInputStream().read();
            } catch (java.io.IOException refused) {
                // the client reports what happened
            }
        }
    }
}
