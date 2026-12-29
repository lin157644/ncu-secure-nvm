
// #include <openssl/conf.h>

#define AES_BLK_SIZE 16

// PKCS#7 padding always adds 1 to AES_BLK_SIZE bytes
#define AES_CIPHERTEXT_LEN(len) (((len) / AES_BLK_SIZE + 1) * AES_BLK_SIZE)

#define KDF_SALT_LEN 16
#define KDF_ITERATIONS 600000

void generate_salt(unsigned char *salt);
void derive_key(const char *password, const unsigned char *salt, unsigned char *key);
void generate_aes_key(unsigned char *key);
void generate_aes_iv(unsigned char *iv);
int encrypt(const unsigned char *plaintext, int plaintext_len, unsigned char *key,
            unsigned char *iv, unsigned char *ciphertext);
int decrypt(const unsigned char *ciphertext, int ciphertext_len, unsigned char *key,
            unsigned char *iv, unsigned char *plaintext);