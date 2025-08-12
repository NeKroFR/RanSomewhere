#include "decrypt.h"
#include "utils.h"
#include "common.h"
#include "aes.h"

static void free_key_dup(char *dup, size_t len) {
    if (!dup)
        return;
    zero_memory(dup, len);
    free(dup);
}

int rsa_decrypt(const unsigned char *encrypted, size_t encrypted_len, BCRYPT_KEY_HANDLE h_key, unsigned char *decrypted, size_t *decrypted_len) {
    int err = ERR_SUCCESS;
    if (!encrypted || encrypted_len == 0 || !h_key || !decrypted || !decrypted_len) {
        err = ERR_INVALID_ARG;
        return err;
    }
    ULONG out_len = (ULONG)*decrypted_len;
    BCRYPT_OAEP_PADDING_INFO padding_info = { BCRYPT_SHA256_ALGORITHM, NULL, 0 };
    NTSTATUS status = BCryptDecrypt(h_key, (PUCHAR)encrypted, (ULONG)encrypted_len, &padding_info,
                                    NULL, 0, decrypted, out_len, &out_len, BCRYPT_PAD_OAEP);
    if (!BCRYPT_SUCCESS(status)) {
        err = ERR_CRYPTO_OP;
    } else {
        *decrypted_len = out_len;
    }
    return err;
}

BCRYPT_KEY_HANDLE import_rsa_private_key(const char *privkey_hex) {
    if (!privkey_hex)
        return NULL;
    BCRYPT_ALG_HANDLE h_alg = NULL;
    BCRYPT_KEY_HANDLE h_key = NULL;
    BCRYPT_RSAKEY_BLOB *key_blob = NULL;
    size_t blob_size = 0;
    size_t cb_prime1 = RSA_PRIME_SIZE;
    size_t cb_prime2 = RSA_PRIME_SIZE;
    unsigned char n_bytes[RSA_MODULUS_SIZE] = {0};
    unsigned char d_bytes[RSA_MODULUS_SIZE] = {0};
    unsigned char p_bytes[RSA_PRIME_SIZE] = {0};
    unsigned char q_bytes[RSA_PRIME_SIZE] = {0};
    unsigned char dp_bytes[RSA_PRIME_SIZE] = {0};
    unsigned char dq_bytes[RSA_PRIME_SIZE] = {0};
    unsigned char qinv_bytes[RSA_PRIME_SIZE] = {0};
    char *components[7] = {0};
    NTSTATUS status = 0;
    size_t dup_len = strlen(privkey_hex);
    char *dup = _strdup(privkey_hex);
    if (!dup)
        return NULL;
    char *token = strtok(dup, "-");
    size_t num_components = 0;
    while (token && num_components < 7) {
        components[num_components++] = token;
        token = strtok(NULL, "-");
    }
    if (num_components < 7 || token != NULL)
        goto cleanup;
    if (hex_to_bytes(components[0], n_bytes, sizeof(n_bytes)) != ERR_SUCCESS ||
        hex_to_bytes(components[1], d_bytes, sizeof(d_bytes)) != ERR_SUCCESS ||
        hex_to_bytes(components[2], p_bytes, cb_prime1) != ERR_SUCCESS ||
        hex_to_bytes(components[3], q_bytes, cb_prime2) != ERR_SUCCESS ||
        hex_to_bytes(components[4], dp_bytes, cb_prime1) != ERR_SUCCESS ||
        hex_to_bytes(components[5], dq_bytes, cb_prime2) != ERR_SUCCESS ||
        hex_to_bytes(components[6], qinv_bytes, cb_prime1) != ERR_SUCCESS)
        goto cleanup;
    status = BCryptOpenAlgorithmProvider(&h_alg, BCRYPT_RSA_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(status))
        goto cleanup;
    blob_size = sizeof(BCRYPT_RSAKEY_BLOB) + RSA_EXPONENT_BYTES + RSA_MODULUS_SIZE +
                cb_prime1 + cb_prime2 + cb_prime1 + cb_prime2 + cb_prime1 + RSA_MODULUS_SIZE;
    key_blob = (BCRYPT_RSAKEY_BLOB *)malloc(blob_size);
    if (!key_blob)
        goto cleanup;
    key_blob->Magic = BCRYPT_RSAFULLPRIVATE_MAGIC;
    key_blob->BitLength = RSA_BIT_LENGTH;
    key_blob->cbPublicExp = RSA_EXPONENT_BYTES;
    key_blob->cbModulus = RSA_MODULUS_SIZE;
    key_blob->cbPrime1 = cb_prime1;
    key_blob->cbPrime2 = cb_prime2;
    unsigned char exponent[RSA_EXPONENT_BYTES] = {0x01, 0x00, 0x01};
    unsigned char *ptr = (unsigned char *)key_blob + sizeof(BCRYPT_RSAKEY_BLOB);
    memcpy(ptr, exponent, RSA_EXPONENT_BYTES);
    ptr += RSA_EXPONENT_BYTES;
    memcpy(ptr, n_bytes, RSA_MODULUS_SIZE);
    ptr += RSA_MODULUS_SIZE;
    memcpy(ptr, p_bytes, cb_prime1);
    ptr += cb_prime1;
    memcpy(ptr, q_bytes, cb_prime2);
    ptr += cb_prime2;
    memcpy(ptr, dp_bytes, cb_prime1);
    ptr += cb_prime1;
    memcpy(ptr, dq_bytes, cb_prime2);
    ptr += cb_prime2;
    memcpy(ptr, qinv_bytes, cb_prime1);
    ptr += cb_prime1;
    memcpy(ptr, d_bytes, RSA_MODULUS_SIZE);
    status = BCryptImportKeyPair(h_alg, NULL, BCRYPT_RSAFULLPRIVATE_BLOB, &h_key, (PUCHAR)key_blob, (ULONG)blob_size, 0);
    if (!BCRYPT_SUCCESS(status))
        goto cleanup;
    zero_memory(n_bytes, sizeof(n_bytes));
    zero_memory(d_bytes, sizeof(d_bytes));
    zero_memory(p_bytes, sizeof(p_bytes));
    zero_memory(q_bytes, sizeof(q_bytes));
    zero_memory(dp_bytes, sizeof(dp_bytes));
    zero_memory(dq_bytes, sizeof(dq_bytes));
    zero_memory(qinv_bytes, sizeof(qinv_bytes));
    zero_memory(key_blob, blob_size);
    free(key_blob);
    BCryptCloseAlgorithmProvider(h_alg, 0);
    free_key_dup(dup, dup_len);
    return h_key;
cleanup:
    zero_memory(n_bytes, sizeof(n_bytes));
    zero_memory(d_bytes, sizeof(d_bytes));
    zero_memory(p_bytes, sizeof(p_bytes));
    zero_memory(q_bytes, sizeof(q_bytes));
    zero_memory(dp_bytes, sizeof(dp_bytes));
    zero_memory(dq_bytes, sizeof(dq_bytes));
    zero_memory(qinv_bytes, sizeof(qinv_bytes));
    if (key_blob) {
        zero_memory(key_blob, blob_size);
        free(key_blob);
    }
    if (h_key)
        BCryptDestroyKey(h_key);
    if (h_alg)
        BCryptCloseAlgorithmProvider(h_alg, 0);
    free_key_dup(dup, dup_len);
    return NULL;
}

// Decrypts a file using AES-CBC, verifying HMAC integrity first.
// Process: Read IV, compute HMAC over IV+ciphertext, verify, then decrypt chunks.
int decrypt_file_aes_cbc(const char *filepath, const unsigned char *key) {
    int err = ERR_SUCCESS;
    if (!filepath || !key) {
        err = ERR_INVALID_ARG;
        return err;
    }
    HANDLE h_input = INVALID_HANDLE_VALUE;
    HANDLE h_output = INVALID_HANDLE_VALUE;
    BCRYPT_ALG_HANDLE h_alg = NULL;
    BCRYPT_KEY_HANDLE h_key = NULL;
    BCRYPT_ALG_HANDLE h_hmac_alg = NULL;
    BCRYPT_HASH_HANDLE h_hmac = NULL;
    unsigned char iv[IV_SIZE];
    unsigned char file_hmac[HMAC_SIZE];
    BOOL success = FALSE;
    BOOL first_chunk = TRUE;
    DWORD bytes_read = 0, bytes_written = 0;
    unsigned char buffer[BUFFER_CHUNK_SIZE];
    ULONG decrypted_len = 0;
    NTSTATUS status;
    char temp_file[MAX_PATH] = {0};
    unsigned char hmac_key[HMAC_SIZE];
    if (derive_hmac_key(key, hmac_key) != ERR_SUCCESS) {
        zero_memory(hmac_key, sizeof(hmac_key));
        err = ERR_CRYPTO_OP;
        return err;
    }
    h_input = CreateFileA(filepath, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h_input == INVALID_HANDLE_VALUE) {
        err = ERR_FILE_OPEN;
        goto cleanup;
    }
    success = ReadFile(h_input, iv, sizeof(iv), &bytes_read, NULL);
    if (!success || bytes_read != sizeof(iv)) {
        err = ERR_GENERAL;
        goto cleanup;
    }
    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(h_input, &file_size)) {
        err = ERR_GENERAL;
        goto cleanup;
    }
    size_t total_len = (size_t)file_size.QuadPart;
    if (total_len < sizeof(iv) + HMAC_SIZE) {
        err = ERR_GENERAL;
        goto cleanup;
    }
    size_t cipher_len = total_len - sizeof(iv) - HMAC_SIZE;
    status = BCryptOpenAlgorithmProvider(&h_hmac_alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!BCRYPT_SUCCESS(status)) {
        err = ERR_CRYPTO_OP;
        goto cleanup;
    }
    status = BCryptCreateHash(h_hmac_alg, &h_hmac, NULL, 0, hmac_key, HMAC_SIZE, 0);
    if (!BCRYPT_SUCCESS(status)) {
        err = ERR_CRYPTO_OP;
        goto cleanup;
    }
    status = BCryptHashData(h_hmac, iv, sizeof(iv), 0);
    if (!BCRYPT_SUCCESS(status)) {
        err = ERR_CRYPTO_OP;
        goto cleanup;
    }
    size_t remaining = cipher_len;
    while (remaining > 0) {
        DWORD to_read = (DWORD) min(sizeof(buffer), remaining);
        success = ReadFile(h_input, buffer, to_read, &bytes_read, NULL);
        if (!success || bytes_read != to_read) {
            err = ERR_GENERAL;
            goto cleanup;
        }
        status = BCryptHashData(h_hmac, buffer, bytes_read, 0);
        if (!BCRYPT_SUCCESS(status)) {
            err = ERR_CRYPTO_OP;
            goto cleanup;
        }
        remaining -= bytes_read;
    }
    success = ReadFile(h_input, file_hmac, sizeof(file_hmac), &bytes_read, NULL);
    if (!success || bytes_read != sizeof(file_hmac)) {
        err = ERR_GENERAL;
        goto cleanup;
    }
    unsigned char computed_hmac[HMAC_SIZE];
    status = BCryptFinishHash(h_hmac, computed_hmac, sizeof(computed_hmac), 0);
    if (!BCRYPT_SUCCESS(status)) {
        err = ERR_CRYPTO_OP;
        goto cleanup;
    }
    if (constant_time_compare(computed_hmac, file_hmac, HMAC_SIZE) != 0) {
        err = ERR_INTEGRITY_FAIL;
        goto cleanup;
    }
    if (SetFilePointer(h_input, sizeof(iv), NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) {
        err = ERR_GENERAL;
        goto cleanup;
    }
    if (make_temp_path(filepath, "rsd", temp_file, sizeof(temp_file)) != ERR_SUCCESS) {
        err = ERR_GENERAL;
        goto cleanup;
    }
    h_output = CreateFileA(temp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h_output == INVALID_HANDLE_VALUE) {
        DeleteFileA(temp_file);
        err = ERR_FILE_OPEN;
        goto cleanup;
    }
    status = BCryptOpenAlgorithmProvider(&h_alg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(status)) {
        err = ERR_CRYPTO_OP;
        goto cleanup;
    }
    status = BCryptSetProperty(h_alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
    if (!BCRYPT_SUCCESS(status)) {
        err = ERR_CRYPTO_OP;
        goto cleanup;
    }
    status = BCryptGenerateSymmetricKey(h_alg, &h_key, NULL, 0, (PUCHAR)key, AES_KEY_SIZE, 0);
    if (!BCRYPT_SUCCESS(status)) {
        err = ERR_CRYPTO_OP;
        goto cleanup;
    }
    size_t left = cipher_len;
    while (left > 0) {
        DWORD to_read = (DWORD) min(sizeof(buffer), left);
        success = ReadFile(h_input, buffer, to_read, &bytes_read, NULL);
        if (!success || bytes_read != to_read) {
            err = ERR_GENERAL;
            goto cleanup;
        }
        left -= bytes_read;
        ULONG flags = (left == 0) ? BCRYPT_BLOCK_PADDING : 0;
        unsigned char *decrypted = malloc(bytes_read);
        if (!decrypted) {
            err = ERR_MEMORY_ALLOC;
            goto cleanup;
        }
        status = BCryptDecrypt(h_key, buffer, bytes_read, NULL,
                               first_chunk ? iv : NULL,
                               first_chunk ? sizeof(iv) : 0,
                               decrypted, bytes_read, &decrypted_len, flags);
        if (!BCRYPT_SUCCESS(status)) {
            err = ERR_CRYPTO_OP;
            free(decrypted);
            goto cleanup;
        }
        first_chunk = FALSE;
        success = WriteFile(h_output, decrypted, decrypted_len, &bytes_written, NULL);
        free(decrypted);
        if (!success || bytes_written != decrypted_len) {
            err = ERR_GENERAL;
            goto cleanup;
        }
    }
    if (!FlushFileBuffers(h_output)) {
        err = ERR_GENERAL;
        goto cleanup;
    }
    if (h_input != INVALID_HANDLE_VALUE) {
        CloseHandle(h_input);
        h_input = INVALID_HANDLE_VALUE;
    }
    if (h_output != INVALID_HANDLE_VALUE) {
        CloseHandle(h_output);
        h_output = INVALID_HANDLE_VALUE;
    }
    if (!MoveFileExA(temp_file, filepath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileA(temp_file);
        err = ERR_GENERAL;
        goto cleanup;
    }
    goto cleanup;
cleanup:
    zero_memory(hmac_key, sizeof(hmac_key));
    if (h_hmac) {
        BCryptDestroyHash(h_hmac);
    }
    if (h_hmac_alg) {
        BCryptCloseAlgorithmProvider(h_hmac_alg, 0);
    }
    if (h_key) {
        BCryptDestroyKey(h_key);
    }
    if (h_alg) {
        BCryptCloseAlgorithmProvider(h_alg, 0);
    }
    if (h_input != INVALID_HANDLE_VALUE) {
        CloseHandle(h_input);
    }
    if (h_output != INVALID_HANDLE_VALUE) {
        CloseHandle(h_output);
        DeleteFileA(temp_file);
    }
    return err;
}
