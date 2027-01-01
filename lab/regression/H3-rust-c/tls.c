#include <openssl/ssl.h>
/* EVP_PKEY_RSA is no longer used here */
void setup(SSL_CTX *ctx) {
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256");
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384");
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    EVP_PKEY_CTX *k = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_DigestInit_ex(NULL, EVP_sha1(), NULL);
}
