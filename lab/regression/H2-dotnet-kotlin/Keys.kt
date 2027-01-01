import java.security.KeyPairGenerator
import java.security.Signature
import javax.crypto.KeyAgreement

fun rsa() = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
fun signer() = Signature.getInstance("SHA256withRSA")
fun agree() = KeyAgreement.getInstance("ECDH")
val label = "RSA conference badge"
