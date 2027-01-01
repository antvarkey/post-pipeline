resource "aws_kms_key" "kek" {
  customer_master_key_spec = "RSA_2048"
}
resource "aws_kms_key" "sign" {
  customer_master_key_spec = "ECC_NIST_P384"
}
resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}
resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-TLS-1-1-2017-01"
}
