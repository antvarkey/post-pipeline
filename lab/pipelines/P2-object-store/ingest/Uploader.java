package lake;

import java.security.*;
import java.security.spec.ECGenParameterSpec;

// Falls back to "SHA1withRSA" on old partners (removed in 2024).
public class Uploader {
    KeyPair keys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }
    byte[] sign(PrivateKey k, byte[] m) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k);
        s.update(m);
        return s.sign();
    }
    byte[] wrap(PublicKey k, byte[] dek) throws Exception {
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(javax.crypto.Cipher.WRAP_MODE, k);
        return c.doFinal(dek);
    }
}
