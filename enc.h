
// #include <openssl/conf.h>

#define AES_BLK_SIZE 16

void generate_aes_key(unsigned char *key);
void generate_aes_iv(unsigned char *iv);
int encrypt(const unsigned char *plaintext, int plaintext_len, unsigned char *key,
            unsigned char *iv, unsigned char *ciphertext);
int decrypt(const unsigned char *ciphertext, int ciphertext_len, unsigned char *key,
            unsigned char *iv, unsigned char *plaintext);