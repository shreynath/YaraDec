/* Benign interoperability harness only. Fixed public TEST keys are not production secrets. */
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  const EVP_CIPHER *cipher = NULL;
  if (!strcmp(argv[1], "A128GCM")) cipher = EVP_aes_128_gcm();
  if (!strcmp(argv[1], "A256GCM")) cipher = EVP_aes_256_gcm();
  if (!strcmp(argv[1], "C20P")) cipher = EVP_chacha20_poly1305();
  if (!cipher) return 2;
  unsigned char key[32] = {0}, nonce[12] = {0}, tag[16];
  const unsigned char aad[] = "phase25";
  const unsigned char plain[] = "OpenSSL independent benign AEAD control";
  unsigned char input[4096], output[4096];
  int n = 0, total = 0, ok = 0;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return 3;
  if (!strcmp(argv[2], "encrypt")) {
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, key, nonce) != 1) goto done;
    if (EVP_EncryptUpdate(ctx, NULL, &n, aad, sizeof(aad)-1) != 1) goto done;
    if (EVP_EncryptUpdate(ctx, output, &n, plain, sizeof(plain)-1) != 1) goto done;
    total = n;
    if (EVP_EncryptFinal_ex(ctx, output+total, &n) != 1) goto done;
    total += n;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1) goto done;
    memcpy(output+total, tag, 16); total += 16;
  } else if (!strcmp(argv[2], "decrypt")) {
    size_t size = fread(input, 1, sizeof(input), stdin);
    if (size < 16 || size == sizeof(input)) goto done;
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, key, nonce) != 1) goto done;
    if (EVP_DecryptUpdate(ctx, NULL, &n, aad, sizeof(aad)-1) != 1) goto done;
    if (EVP_DecryptUpdate(ctx, output, &n, input, (int)size-16) != 1) goto done;
    total = n;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, input+size-16) != 1) goto done;
    if (EVP_DecryptFinal_ex(ctx, output+total, &n) != 1) goto done;
    total += n;
  } else goto done;
  for (int i = 0; i < total; ++i) printf("%02x", output[i]);
  puts(""); ok = 1;
done:
  EVP_CIPHER_CTX_free(ctx);
  return ok ? 0 : 3;
}
