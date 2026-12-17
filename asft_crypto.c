#define _GNU_SOURCE

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <stdbool.h>

#include "asft.h"

#define CHACHA_KEY_SIZE 32
#define CHACHA_IV_SIZE  16

/* IETF ChaCha20 IV layout: 32-bit block counter followed by a 96-bit nonce. */
#define CHACHA_COUNTER_SIZE 4

/*
 * OpenSSL's ChaCha20 IV is 128 bits: a 32-bit block counter followed by a
 * 96-bit nonce. Data packets put their packet counter in the rightmost nonce
 * byte; the key exchange uses the 12-byte MAC as the whole nonce.
 */

/* The packet counter is the only nonce byte (inside the ChaCha20 96-bit nonce) */
#define COUNTER_MAX      255

#define SESSION_KEY_SIZE 32
#define SESSION_ID_LEN   8

/* See ASFT_COUNTER_RETRY_MAX in asft.h: the gateway's first attempt plus its
 * retries bound how far a node's accepted packet counter can advance. */

/*
 * Number of ping/pong nonces the node remembers after answering pings. The
 * gateway normally sends the X448 request immediately after the pong, but a
 * pong can be delayed or lost, so several recent nonces may be outstanding.
 * A matching X448 request clears the whole ring, so every nonce is good for
 * exactly one key exchange.
 *
 * Ten is sufficient for the intended channel: on a half-duplex serial link an
 * attacker sharing the medium cannot inject while either endpoint is
 * transmitting without corrupting the frame, and only one or two frames fit
 * between the pong and the X448 request. At 1200 baud a full frame already
 * takes about 720 ms. Revisit this bound if the deployment uses a
 * buffered/high-latency modem or gives an attacker a high-speed local path to
 * the node.
 */
#define XNONCE_RING_SIZE 10

struct asft_crypto_ctx {
    /*
     * Packet counter, 1..COUNTER_MAX, used as the nonce. Gateway: counter of
     * the last request sent. Node: counter of the last request accepted.
     * 0 means no packet yet in this session.
     */
    uint8_t counter;
    uint8_t msg_key[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE];
    uint8_t msg_hdr_key[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE];
    uint8_t kex_enc_key[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE];
    uint8_t kex_mac_key[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE];
    uint8_t ping_mac_key[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE];

    /* Session key, installed by the gateway on accept and by the node on respond. */
    bool session_valid;
    uint8_t pkt_enc_key[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE];
    uint8_t pkt_mac_key[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE];
    /* Wire representation of the counter: keyed permutation of byte values and its inverse */
    uint8_t ctr_fwd[ASFT_MSG_DIR_COUNT][256];
    uint8_t ctr_inv[ASFT_MSG_DIR_COUNT][256];

    /* Gateway: current ping nonce, then the pong-confirmed xnonce */
    uint8_t ping_nonce1[ASFT_PING_NONCE_LEN];
    bool ping_nonce1_valid;
    uint8_t pending_xnonce[ASFT_XNONCE_LEN];
    bool pending_xnonce_valid;

    /* Node: recent ping/pong nonces, oldest overwritten */
    uint8_t xnonce_ring[XNONCE_RING_SIZE][ASFT_XNONCE_LEN];
    size_t xnonce_ring_idx;
    size_t xnonce_ring_cnt;

    /* Gateway: key exchange request waiting for its response */
    EVP_PKEY *kex_pkey;
    uint8_t kex_pub[ASFT_X448_KEY_LEN];
};

static const char *const msg_key_info[ASFT_MSG_DIR_COUNT] = {
    "asft-message-key-request",
    "asft-message-key-response",
};

static const char *const msg_hdr_key_info[ASFT_MSG_DIR_COUNT] = {
    "asft-message-header-key-request",
    "asft-message-header-key-response",
};

static const char *const kex_enc_key_info[ASFT_MSG_DIR_COUNT] = {
    "asft-key-exchange-encryption-key-request",
    "asft-key-exchange-encryption-key-response",
};

static const char *const kex_mac_key_info[ASFT_MSG_DIR_COUNT] = {
    "asft-key-exchange-mac-key-request",
    "asft-key-exchange-mac-key-response",
};

static const char *const ping_mac_key_info[ASFT_MSG_DIR_COUNT] = {
    "asft-ping-mac-key-request",
    "asft-ping-mac-key-response",
};

static const char *const pkt_enc_info[ASFT_MSG_DIR_COUNT] = {
    "asft-packet-encryption-key-request",
    "asft-packet-encryption-key-response",
};

static const char *const pkt_mac_info[ASFT_MSG_DIR_COUNT] = {
    "asft-packet-mac-key-request",
    "asft-packet-mac-key-response",
};

static const char *const ctr_perm_info[ASFT_MSG_DIR_COUNT] = {
    "asft-counter-permutation-request",
    "asft-counter-permutation-response",
};

static int HKDF(
    void *key,
    size_t key_len,
    void *keymat,
    size_t keymat_len,
    void *salt,
    size_t salt_len,
    const char *info
) {
    int rv = 1;
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[5], *p = params;

    if (!key || !keymat || !salt || !info || !key_len || !keymat_len || !salt_len)
        goto error;

    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf)
        goto error;

    kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx)
        goto error;

    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, SN_blake2b512, strlen(SN_blake2b512));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, keymat, keymat_len);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, salt_len);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *) info, strlen(info));
    *p = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, key, key_len, params) != 1)
        goto error;

    rv = 0;

error:

    if (kctx)
        EVP_KDF_CTX_free(kctx);
    if (kdf)
        EVP_KDF_free(kdf);

    return rv;
}

/*
 * Build a ChaCha20 IV with the packet counter in the nonce area. The 32-bit
 * block counter stays zero and OpenSSL advances it for every 64-byte block.
 * The counter goes into the rightmost byte of the 128-bit IV.
 */
static void chacha20_iv_counter(unsigned char iv[CHACHA_IV_SIZE], uint8_t counter)
{
    iv[CHACHA_IV_SIZE - 1] = counter;
}

static int chacha20(
    unsigned char *out,
    unsigned char *in,
    size_t len,
    unsigned char *key,
    unsigned char *iv
)
{
    int rv = 1;
    int tmplen;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        goto error;

    if (EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, key, iv) != 1)
        goto error;

    if (EVP_EncryptUpdate(ctx, out, &tmplen, in, len) != 1)
        goto error;

    if (EVP_EncryptFinal_ex(ctx, out + tmplen, &tmplen) != 1)
        goto error;

    rv = 0;

error:

    if (ctx)
        EVP_CIPHER_CTX_free(ctx);

    return rv;
}

static int blake2s_mac(
    unsigned char *out,
    size_t out_len,
    unsigned char *key,
    unsigned char *data,
    size_t data_len,
    unsigned char *additional_data,
    size_t additional_data_len
)
{
    int rv = -1;
    size_t output_len = 0;
    unsigned char output[CHACHA_KEY_SIZE] = {0};

    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *ctx = NULL;

    mac = EVP_MAC_fetch(NULL, "BLAKE2SMAC", "provider=default");
    if (!mac) {
        asft_error("MAC is not supported\n");
        goto error;
    }

    ctx = EVP_MAC_CTX_new(mac);
    if (!ctx) {
        asft_error("Cannot create MAC context\n");
        goto error;
    }

    // From OpenSSL doc:
    // BLAKE2SMAC max key size == chacha20 key size (32 bytes)

    if (EVP_MAC_init(ctx, key, CHACHA_KEY_SIZE, NULL) != 1) {
        asft_error("Cannot initialize MAC\n");
        goto error;
    }

    if (EVP_MAC_update(ctx, data, data_len) != 1) {
        asft_error("Cannot update MAC\n");
        goto error;
    }

    if (additional_data && additional_data_len > 0) {
        if (EVP_MAC_update(ctx, additional_data, additional_data_len) != 1) {
            asft_error("Cannot update MAC of additional data\n");
            goto error;
        }
    }

    if (EVP_MAC_final(ctx, output, &output_len, CHACHA_KEY_SIZE) != 1) {
        asft_error("Cannot finalize MAC\n");
        goto error;
    }
    memcpy(out, output, out_len);

    rv = 0;

error:

    OPENSSL_cleanse(output, sizeof(output));

    if (ctx)
        EVP_MAC_CTX_free(ctx);
    if (mac)
        EVP_MAC_free(mac);

    return rv;
}

int asft_crypto_generate_key(char *out, size_t out_len)
{
    unsigned char key[ASFT_KEY_LEN];
    int n;
    int rv = 1;

    if (out_len < ASFT_KEY_B64_LEN + 1)
        return 1;

    if (RAND_bytes(key, sizeof(key)) != 1)
        goto error;

    n = EVP_EncodeBlock((unsigned char *)out, key, sizeof(key));
    if (n != ASFT_KEY_B64_LEN)
        goto error;

    out[n] = '\0';
    rv = 0;

error:

    OPENSSL_cleanse(key, sizeof(key));

    return rv;
}

/*
 * Decode a base64 key of exactly ASFT_KEY_LEN bytes.
 * Returns 0 on success, 1 on any format error.
 */
int asft_crypto_key_decode(const char *b64, uint8_t out[ASFT_KEY_LEN])
{
    /* EVP_DecodeBlock writes up to 33 bytes for 44 characters and counts padding */
    uint8_t buf[ASFT_KEY_LEN + 1];
    size_t len;
    size_t pad = 0;
    int n;
    int rv = 1;

    if (!b64)
        return 1;

    len = strlen(b64);
    if (len != ASFT_KEY_B64_LEN)
        return 1;

    if (b64[len - 1] == '=')
        pad++;
    if (b64[len - 2] == '=')
        pad++;

    n = EVP_DecodeBlock(buf, (const unsigned char *)b64, (int)len);
    if (n < 0 || (size_t)n < pad || (size_t)n - pad != ASFT_KEY_LEN)
        goto error;

    memcpy(out, buf, ASFT_KEY_LEN);
    rv = 0;

error:

    OPENSSL_cleanse(buf, sizeof(buf));

    return rv;
}

int asft_crypto_key_valid(const char *b64)
{
    uint8_t key[ASFT_KEY_LEN];
    int rv = asft_crypto_key_decode(b64, key);

    OPENSSL_cleanse(key, sizeof(key));

    return rv;
}

/*
 * Keys and network_id values used in the *.conf.example files. They are
 * public, so accepting them would silently give every user of an unedited
 * example the same keys. The configuration parser rejects them; use
 * ./asft -g to generate real values.
 */
static const char *const example_keys[] = {
    /* network_id example */
    "t5HnXmRvNrLLm69yae8q3U5JjWQiCS/p5Jb84+bdwWY=",
    /* node01 link key example */
    "6LQyTr8KrKbsHa+zkcvEsmL24EiDCbmho7eISrpWHWw=",
    /* node02 link key example */
    "5SQaWtmKF03/JABqXRYg0wsXHCa1MG8J0gi5ipNkOX8=",
    /* node03 link key example */
    "cKgTGG5sTZREDqy9p3qetpTPwUAjT5YpNjYe8OjBXZE=",
};

int asft_crypto_key_is_example(const char *b64)
{
    uint8_t key[ASFT_KEY_LEN];
    uint8_t example[ASFT_KEY_LEN];
    int rv = 0;

    if (!b64 || asft_crypto_key_decode(b64, key))
        return 0;

    for (size_t i = 0; i < sizeof(example_keys) / sizeof(example_keys[0]); i++) {
        if (!asft_crypto_key_decode(example_keys[i], example) &&
            !memcmp(key, example, ASFT_KEY_LEN)) {
            rv = 1;
            break;
        }
    }

    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(example, sizeof(example));

    return rv;
}

struct asft_crypto_ctx *asft_crypto_ctx_init(const char *key_b64, const char *network_id_b64)
{
    struct asft_crypto_ctx *ctx;

    ctx = malloc(sizeof(*ctx));
    if (!ctx)
        return NULL;
    memset(ctx, 0, sizeof(*ctx));

    /* peer key is the input keying material, network_id is the HKDF salt */
    uint8_t key[ASFT_KEY_LEN];
    uint8_t salt[ASFT_KEY_LEN];
    int rv = 1;

    if (asft_crypto_key_decode(key_b64, key))
        goto error;
    if (asft_crypto_key_decode(network_id_b64, salt))
        goto error;

    for (int dir = 0; dir < ASFT_MSG_DIR_COUNT; dir++) {
        rv = HKDF(
            ctx->msg_key[dir], sizeof(ctx->msg_key[dir]),
            key, sizeof(key),
            salt, sizeof(salt),
            msg_key_info[dir]
        );
        if (rv)
            goto error;

        rv = HKDF(
            ctx->msg_hdr_key[dir], sizeof(ctx->msg_hdr_key[dir]),
            key, sizeof(key),
            salt, sizeof(salt),
            msg_hdr_key_info[dir]
        );
        if (rv)
            goto error;

        rv = HKDF(
            ctx->kex_enc_key[dir], sizeof(ctx->kex_enc_key[dir]),
            key, sizeof(key),
            salt, sizeof(salt),
            kex_enc_key_info[dir]
        );
        if (rv)
            goto error;

        rv = HKDF(
            ctx->kex_mac_key[dir], sizeof(ctx->kex_mac_key[dir]),
            key, sizeof(key),
            salt, sizeof(salt),
            kex_mac_key_info[dir]
        );
        if (rv)
            goto error;

        rv = HKDF(
            ctx->ping_mac_key[dir], sizeof(ctx->ping_mac_key[dir]),
            key, sizeof(key),
            salt, sizeof(salt),
            ping_mac_key_info[dir]
        );
        if (rv)
            goto error;
    }

    rv = 0;

error:

    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(salt, sizeof(salt));

    if (rv) {
        explicit_bzero(ctx, sizeof(*ctx));
        free(ctx);
        return NULL;
    }

    return ctx;
}

int asft_crypto_fingerprint(struct asft_crypto_ctx *ctx, char *out, size_t out_len)
{
    static const char hex[] = "0123456789abcdef";
    int rv = 1;
    EVP_MD *md = NULL;
    EVP_MD_CTX *mdctx = NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;

    if (!ctx || !out || out_len < ASFT_FINGERPRINT_HEX_LEN + 1)
        return 1;

    md = EVP_MD_fetch(NULL, "BLAKE2B-512", NULL);
    if (!md) {
        asft_error("Fingerprint digest is not supported\n");
        goto error;
    }

    mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        asft_error("Cannot create fingerprint digest context\n");
        goto error;
    }

    if (EVP_DigestInit_ex2(mdctx, md, NULL) != 1 ||
        EVP_DigestUpdate(mdctx, ctx->kex_enc_key, sizeof(ctx->kex_enc_key)) != 1 ||
        EVP_DigestUpdate(mdctx, ctx->kex_mac_key, sizeof(ctx->kex_mac_key)) != 1 ||
        EVP_DigestUpdate(mdctx, ctx->msg_key, sizeof(ctx->msg_key)) != 1 ||
        EVP_DigestUpdate(mdctx, ctx->msg_hdr_key, sizeof(ctx->msg_hdr_key)) != 1 ||
        EVP_DigestFinal_ex(mdctx, digest, &digest_len) != 1) {
        asft_error("Cannot compute fingerprint\n");
        goto error;
    }

    if (digest_len < ASFT_FINGERPRINT_LEN) {
        asft_error("Fingerprint digest is too short\n");
        goto error;
    }

    for (size_t i = 0; i < ASFT_FINGERPRINT_LEN; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out[ASFT_FINGERPRINT_HEX_LEN] = '\0';

    rv = 0;

error:

    if (mdctx)
        EVP_MD_CTX_free(mdctx);
    if (md)
        EVP_MD_free(md);

    OPENSSL_cleanse(digest, sizeof(digest));

    if (rv)
        out[0] = '\0';

    return rv;
}

static int derive_pkt_key(uint8_t out[CHACHA_KEY_SIZE], const uint8_t key[SESSION_KEY_SIZE], const char *info)
{
    static char salt[] = "asft-session";

    return HKDF(out, CHACHA_KEY_SIZE, (void *) key, SESSION_KEY_SIZE, salt, sizeof(salt) - 1, info);
}

/*
 * Keyed permutation of the byte values (Fisher-Yates shuffle driven by HKDF
 * output) and its inverse. The counter is sent as fwd[counter] so that the
 * sequence of counters is not visible on the line.
 */
static int derive_ctr_perm(
    uint8_t fwd[256],
    uint8_t inv[256],
    const uint8_t key[SESSION_KEY_SIZE],
    const char *info
) {
    static char salt[] = "asft-session";
    uint8_t rnd[2 * 255];
    int rv = 1;

    if (HKDF(rnd, sizeof(rnd), (void *) key, SESSION_KEY_SIZE, salt, sizeof(salt) - 1, info))
        goto error;

    for (int i = 0; i < 256; i++)
        fwd[i] = i;

    for (int i = 255; i > 0; i--) {
        const uint8_t *r = &rnd[2 * (255 - i)];
        int j = ((r[0] << 8) | r[1]) % (i + 1);
        uint8_t t = fwd[i];

        fwd[i] = fwd[j];
        fwd[j] = t;
    }

    for (int i = 0; i < 256; i++)
        inv[fwd[i]] = i;

    rv = 0;

error:

    OPENSSL_cleanse(rnd, sizeof(rnd));

    return rv;
}

/* Make key the session key: derive the packet keys and restart the counter. */
static int session_set(struct asft_crypto_ctx *ctx, const uint8_t key[SESSION_KEY_SIZE])
{
    uint8_t enc[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE] = {0};
    uint8_t mac[ASFT_MSG_DIR_COUNT][CHACHA_KEY_SIZE] = {0};
    uint8_t fwd[ASFT_MSG_DIR_COUNT][256] = {0};
    uint8_t inv[ASFT_MSG_DIR_COUNT][256] = {0};
    int rv = 1;

    for (int dir = 0; dir < ASFT_MSG_DIR_COUNT; dir++) {
        if (derive_pkt_key(enc[dir], key, pkt_enc_info[dir]) ||
            derive_pkt_key(mac[dir], key, pkt_mac_info[dir]) ||
            derive_ctr_perm(fwd[dir], inv[dir], key, ctr_perm_info[dir]))
            goto error;
    }

    memcpy(ctx->pkt_enc_key, enc, sizeof(enc));
    memcpy(ctx->pkt_mac_key, mac, sizeof(mac));
    memcpy(ctx->ctr_fwd, fwd, sizeof(fwd));
    memcpy(ctx->ctr_inv, inv, sizeof(inv));
    ctx->counter = 0;
    ctx->session_valid = true;

    rv = 0;

error:

    OPENSSL_cleanse(enc, sizeof(enc));
    OPENSSL_cleanse(mac, sizeof(mac));
    OPENSSL_cleanse(fwd, sizeof(fwd));
    OPENSSL_cleanse(inv, sizeof(inv));

    return rv;
}

bool asft_crypto_session_exhausted(struct asft_crypto_ctx *ctx)
{
    return ctx->counter >= COUNTER_MAX;
}

/*
 * Packet protection: encrypt-then-MAC.
 *
 * Wire layout is tag | wire counter | flags | data, where the wire counter is
 * the counter passed through a keyed permutation (see derive_ctr_perm), with
 * a different permutation for each direction. flags and data are encrypted
 * with ChaCha20 (nonce = real counter, in the rightmost byte of the IV;
 * the 32-bit block counter stays zero), then the tag is the BLAKE2s-MAC over
 * counter and the ciphertext, truncated to ASFT_TAG_LEN. Keys are per session
 * and per direction. A response reuses the counter of the request it answers.
 */

#define PKT_BODY_OFFSET offsetof(asft_pkt, flags)

static int pkt_seal(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    asft_pkt *cpkt,
    asft_pkt *pkt,
    size_t pkt_len
) {
    unsigned char iv[CHACHA_IV_SIZE] = {0};

    if (!ctx->session_valid || pkt_len <= PKT_BODY_OFFSET)
        return 1;

    cpkt->counter = ctx->ctr_fwd[dir][ctx->counter];
    chacha20_iv_counter(iv, ctx->counter);

    if (chacha20(&cpkt->flags, &pkt->flags, pkt_len - PKT_BODY_OFFSET, ctx->pkt_enc_key[dir], iv))
        return 1;

    if (blake2s_mac(cpkt->tag, ASFT_TAG_LEN, ctx->pkt_mac_key[dir],
                    &cpkt->counter, pkt_len - ASFT_TAG_LEN, NULL, 0))
        return 1;

    return 0;
}

static int pkt_verify(uint8_t *mac_key, asft_pkt *cpkt, size_t cpkt_len)
{
    unsigned char tag[CHACHA_KEY_SIZE];

    if (cpkt_len <= PKT_BODY_OFFSET)
        return 1;

    if (blake2s_mac(tag, ASFT_TAG_LEN, mac_key, &cpkt->counter, cpkt_len - ASFT_TAG_LEN, NULL, 0))
        return 1;

    return CRYPTO_memcmp(tag, cpkt->tag, ASFT_TAG_LEN) != 0;
}

/* Packet must be verified first */
static int pkt_decrypt(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    asft_pkt *pkt,
    asft_pkt *cpkt,
    size_t cpkt_len,
    uint8_t counter
) {
    unsigned char iv[CHACHA_IV_SIZE] = {0};

    chacha20_iv_counter(iv, counter);

    return chacha20(&pkt->flags, &cpkt->flags, cpkt_len - PKT_BODY_OFFSET, ctx->pkt_enc_key[dir], iv);
}

int asft_encrypt_req(
    struct asft_crypto_ctx *ctx,
    asft_pkt *cpkt,
    asft_pkt *pkt,
    size_t pkt_len
) {
    /* The gateway starts a new session before the counter runs out */
    if (!ctx->session_valid || asft_crypto_session_exhausted(ctx))
        return 1;

    ctx->counter++;

    return pkt_seal(ctx, ASFT_MSG_DIR_REQUEST, cpkt, pkt, pkt_len);
}

int asft_decrypt_req(
    struct asft_crypto_ctx *ctx,
    asft_pkt *pkt,
    asft_pkt *cpkt,
    size_t cpkt_len
) {
    if (!ctx->session_valid || cpkt_len <= PKT_BODY_OFFSET)
        return 1;

    if (pkt_verify(ctx->pkt_mac_key[ASFT_MSG_DIR_REQUEST], cpkt, cpkt_len))
        return 1;

    uint8_t counter = ctx->ctr_inv[ASFT_MSG_DIR_REQUEST][cpkt->counter];

    if (counter <= ctx->counter ||
        (unsigned int) counter > (unsigned int) ctx->counter + ASFT_COUNTER_RETRY_MAX) {
        asft_error("Replay detected\n");
        return 1;
    }

    if (pkt_decrypt(ctx, ASFT_MSG_DIR_REQUEST, pkt, cpkt, cpkt_len, counter))
        return 1;

    ctx->counter = counter;

    return 0;
}

int asft_encrypt_resp(
    struct asft_crypto_ctx *ctx,
    asft_pkt *cpkt,
    asft_pkt *pkt,
    size_t pkt_len
) {
    return pkt_seal(ctx, ASFT_MSG_DIR_RESPONSE, cpkt, pkt, pkt_len);
}

int asft_decrypt_resp(
    struct asft_crypto_ctx *ctx,
    asft_pkt *pkt,
    asft_pkt *cpkt,
    size_t cpkt_len
) {
    if (!ctx->session_valid || cpkt_len <= PKT_BODY_OFFSET)
        return 1;

    /* Verify before comparing the counter, so nothing about the session's
     * counter permutation is exposed to unauthenticated packets. */
    if (pkt_verify(ctx->pkt_mac_key[ASFT_MSG_DIR_RESPONSE], cpkt, cpkt_len))
        return 1;

    /* Only a response to the last request is acceptable */
    if (cpkt->counter != ctx->ctr_fwd[ASFT_MSG_DIR_RESPONSE][ctx->counter])
        return 1;

    return pkt_decrypt(ctx, ASFT_MSG_DIR_RESPONSE, pkt, cpkt, cpkt_len, ctx->counter);
}

int asft_sign_msg(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    void *mac,
    size_t mac_len,
    void *msg,
    size_t msg_len
) {
    if (blake2s_mac(mac, mac_len, ctx->msg_key[dir], msg, msg_len, NULL, 0)) {
        asft_error("Message MAC calculation failed\n");
        return 1;
    }

    return 0;
}

int asft_verify_msg(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    void *mac,
    size_t mac_len,
    void *msg,
    size_t msg_len
) {
    unsigned char actual_mac[CHACHA_KEY_SIZE];
    if (blake2s_mac(actual_mac, mac_len, ctx->msg_key[dir], msg, msg_len, NULL, 0)) {
        asft_error("Message actual MAC calculation failed\n");
        return 1;
    }

    if (CRYPTO_memcmp(actual_mac, mac, mac_len))
        return 1;

    return 0;
}

int asft_sign_msg_hdr(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    void *mac,
    size_t mac_len,
    void *msg_hdr,
    size_t msg_hdr_len
) {
    if (blake2s_mac(mac, mac_len, ctx->msg_hdr_key[dir], msg_hdr, msg_hdr_len, NULL, 0)) {
        asft_error("Message header MAC calculation failed\n");
        return 1;
    }

    return 0;
}

int asft_verify_msg_hdr(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    void *mac,
    size_t mac_len,
    void *msg_hdr,
    size_t msg_hdr_len
) {
    unsigned char actual_mac[CHACHA_KEY_SIZE];
    if (blake2s_mac(actual_mac, mac_len, ctx->msg_hdr_key[dir], msg_hdr, msg_hdr_len, NULL, 0)) {
        asft_error("Message header actual MAC calculation failed\n");
        return 1;
    }

    if (CRYPTO_memcmp(actual_mac, mac, mac_len))
        return 1;

    return 0;
}

/*
 * Freshness ping/pong and session key exchange.
 *
 * A ping carries a 32-bit random nonce and a 48-bit MAC; a pong carries its
 * own nonce and a MAC over both. The resulting xnonce (xnonce1 || xnonce2) is
 * included in the X448 MAC, so a key exchange request only verifies against a
 * pong the node has recently sent. The node keeps the recent xnonces in a
 * small ring and clears the whole ring when one of them matches.
 *
 * Both X448 packets carry only an ephemeral public key (56 bytes) and a
 * 96-bit MAC (12 bytes), so the packet is identified by its length. The
 * per-direction key exchange encryption and MAC keys are derived from the
 * link key during context initialization, so only a holder of the peer key
 * can build or read them.
 *
 * The sender computes the MAC over the public key and the xnonce, then
 * encrypts the public key with ChaCha20 using that MAC in the 96-bit nonce
 * area of the 128-bit IV, after a zero 32-bit block counter. The receiver
 * decrypts with the received MAC and verifies the MAC over the recovered
 * public key. The response MAC also covers the request public key, binding it
 * to the request.
 *
 * The session key is HKDF over the X448 shared secret, salted with both
 * public keys. The gateway installs it when it accepts the response; the node
 * installs it when it builds the response.
 */

_Static_assert(CHACHA_COUNTER_SIZE + ASFT_KEY_MAC_LEN == CHACHA_IV_SIZE,
               "key exchange MAC must fill the ChaCha20 nonce");

static int kex_seal(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    asft_key_pkt *pkt,
    const uint8_t pub[ASFT_X448_KEY_LEN],
    uint8_t *ad,
    size_t ad_len
) {
    int rv = 1;
    uint8_t iv[CHACHA_IV_SIZE] = {0};
    uint8_t plain[ASFT_X448_KEY_LEN] = {0};

    memcpy(plain, pub, sizeof(plain));

    if (blake2s_mac(pkt->mac, sizeof(pkt->mac), ctx->kex_mac_key[dir],
                    plain, sizeof(plain),
                    ad, ad_len))
        goto error;

    /* The MAC authenticates the key and fills the ChaCha20 nonce. */
    memcpy(iv + CHACHA_COUNTER_SIZE, pkt->mac, sizeof(pkt->mac));
    if (chacha20(pkt->X448_pubkey, plain, sizeof(plain), ctx->kex_enc_key[dir], iv))
        goto error;

    rv = 0;

error:

    OPENSSL_cleanse(plain, sizeof(plain));

    return rv;
}

/* Decrypt the peer public key using the received MAC as the ChaCha20 nonce. */
static int kex_decrypt(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    uint8_t pub[ASFT_X448_KEY_LEN],
    const asft_key_pkt *pkt
) {
    uint8_t iv[CHACHA_IV_SIZE] = {0};

    memcpy(iv + CHACHA_COUNTER_SIZE, pkt->mac, sizeof(pkt->mac));

    return chacha20(pub, (uint8_t *) pkt->X448_pubkey, ASFT_X448_KEY_LEN,
                    ctx->kex_enc_key[dir], iv);
}

/* Returns 0 if the MAC matches, 1 otherwise, -1 on internal error. */
static int kex_verify(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    const uint8_t pub[ASFT_X448_KEY_LEN],
    const uint8_t mac[ASFT_KEY_MAC_LEN],
    const uint8_t *ad,
    size_t ad_len
) {
    uint8_t actual[ASFT_KEY_MAC_LEN] = {0};
    int rv;

    if (blake2s_mac(actual, sizeof(actual), ctx->kex_mac_key[dir],
                    (uint8_t *) pub, ASFT_X448_KEY_LEN,
                    (uint8_t *) ad, ad_len)) {
        rv = -1;
        goto error;
    }

    rv = CRYPTO_memcmp(actual, mac, sizeof(actual)) != 0;

error:

    OPENSSL_cleanse(actual, sizeof(actual));

    return rv;
}

/* Returns 1 if the packet does not authenticate, -1 on internal error. */
static int kex_open(
    struct asft_crypto_ctx *ctx,
    enum asft_msg_dir dir,
    uint8_t pub[ASFT_X448_KEY_LEN],
    const asft_key_pkt *pkt,
    uint8_t *ad,
    size_t ad_len
) {
    int rv;

    if (kex_decrypt(ctx, dir, pub, pkt))
        return -1;

    rv = kex_verify(ctx, dir, pub, pkt->mac, ad, ad_len);
    if (rv)
        OPENSSL_cleanse(pub, ASFT_X448_KEY_LEN);

    return rv;
}

static EVP_PKEY *kex_keygen(uint8_t pub[ASFT_X448_KEY_LEN])
{
    size_t len = ASFT_X448_KEY_LEN;
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "X448");

    if (!pkey)
        return NULL;

    if (EVP_PKEY_get_raw_public_key(pkey, pub, &len) != 1 || len != ASFT_X448_KEY_LEN) {
        EVP_PKEY_free(pkey);
        return NULL;
    }

    return pkey;
}

/* Derive the session key from our private key and the other side's public key. */
static int kex_derive_session_key(
    uint8_t out[SESSION_KEY_SIZE],
    uint8_t session_id[SESSION_ID_LEN],
    EVP_PKEY *pkey,
    const uint8_t peer_pub[ASFT_X448_KEY_LEN],
    const uint8_t *req_pub,
    const uint8_t *resp_pub
) {
    int rv = 1;
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    uint8_t shared[ASFT_X448_KEY_LEN] = {0};
    size_t shared_len = sizeof(shared);
    uint8_t transcript[2 * ASFT_X448_KEY_LEN];
    uint8_t hash[CHACHA_KEY_SIZE] = {0};
    uint8_t *t = transcript;

    peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X448, NULL, peer_pub, ASFT_X448_KEY_LEN);
    if (!peer)
        goto error;

    pctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!pctx)
        goto error;

    /* Fails for low-order peer points (all-zero shared secret) */
    if (EVP_PKEY_derive_init(pctx) != 1 ||
        EVP_PKEY_derive_set_peer(pctx, peer) != 1 ||
        EVP_PKEY_derive(pctx, shared, &shared_len) != 1 ||
        shared_len != sizeof(shared))
        goto error;

    memcpy(t, req_pub, ASFT_X448_KEY_LEN);   t += ASFT_X448_KEY_LEN;
    memcpy(t, resp_pub, ASFT_X448_KEY_LEN);

    if (HKDF(out, SESSION_KEY_SIZE, shared, sizeof(shared),
             transcript, sizeof(transcript), "asft-session-key"))
        goto error;

    /*
     * Session identifier for debug logs only: a short hash of the public
     * transcript. Both ends derive the same value for the same exchange, but
     * it is not derived from the session key and reveals nothing secret.
     */
    if (EVP_Q_digest(NULL, "BLAKE2S-256", NULL, transcript, sizeof(transcript), hash, NULL) != 1)
        goto error;
    memcpy(session_id, hash, SESSION_ID_LEN);

    rv = 0;

error:

    OPENSSL_cleanse(hash, sizeof(hash));
    OPENSSL_cleanse(transcript, sizeof(transcript));
    OPENSSL_cleanse(shared, sizeof(shared));
    if (pctx)
        EVP_PKEY_CTX_free(pctx);
    if (peer)
        EVP_PKEY_free(peer);

    return rv;
}

static void kex_clear_pending(struct asft_crypto_ctx *ctx)
{
    if (ctx->kex_pkey)
        EVP_PKEY_free(ctx->kex_pkey);
    ctx->kex_pkey = NULL;
}

void asft_crypto_kex_abort(struct asft_crypto_ctx *ctx)
{
    if (!ctx)
        return;

    kex_clear_pending(ctx);
    ctx->pending_xnonce_valid = false;
}

void asft_crypto_ctx_free(struct asft_crypto_ctx *ctx)
{
    if (!ctx)
        return;

    /* Free the pending X448 private key, then wipe all derived keys */
    kex_clear_pending(ctx);
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    free(ctx);
}

int asft_crypto_ping_build(struct asft_crypto_ctx *ctx, asft_ping_pkt *ping)
{
    if (!ctx || !ping)
        return -1;

    /* A new ping replaces any unfinished exchange */
    asft_crypto_kex_abort(ctx);

    if (RAND_bytes(ctx->ping_nonce1, sizeof(ctx->ping_nonce1)) != 1) {
        asft_error("Cannot generate ping nonce\n");
        return -1;
    }
    ctx->ping_nonce1_valid = true;

    memcpy(ping->nonce, ctx->ping_nonce1, sizeof(ping->nonce));

    if (blake2s_mac(ping->mac, sizeof(ping->mac),
                    ctx->ping_mac_key[ASFT_MSG_DIR_REQUEST],
                    ctx->ping_nonce1, sizeof(ctx->ping_nonce1), NULL, 0))
        return -1;

    return 0;
}

int asft_crypto_pong_verify(struct asft_crypto_ctx *ctx, const asft_ping_pkt *pong)
{
    uint8_t data[ASFT_XNONCE_LEN];
    uint8_t mac[CHACHA_KEY_SIZE] = {0};
    int rv = -1;

    if (!ctx || !pong || !ctx->ping_nonce1_valid)
        return 1;

    memcpy(data, ctx->ping_nonce1, ASFT_PING_NONCE_LEN);
    memcpy(data + ASFT_PING_NONCE_LEN, pong->nonce, ASFT_PING_NONCE_LEN);

    if (blake2s_mac(mac, sizeof(pong->mac),
                    ctx->ping_mac_key[ASFT_MSG_DIR_RESPONSE],
                    data, sizeof(data), NULL, 0))
        goto error;

    if (CRYPTO_memcmp(mac, pong->mac, sizeof(pong->mac))) {
        rv = 1;
        goto error;
    }

    memcpy(ctx->pending_xnonce, data, sizeof(data));
    ctx->pending_xnonce_valid = true;
    rv = 0;

error:

    OPENSSL_cleanse(mac, sizeof(mac));
    OPENSSL_cleanse(data, sizeof(data));

    return rv;
}

int asft_crypto_ping_respond(struct asft_crypto_ctx *ctx, asft_ping_pkt *pong,
                             const asft_ping_pkt *ping)
{
    uint8_t data[ASFT_XNONCE_LEN];
    uint8_t mac[CHACHA_KEY_SIZE] = {0};
    int rv = -1;

    if (!ctx || !pong || !ping)
        return -1;

    if (blake2s_mac(mac, sizeof(ping->mac),
                    ctx->ping_mac_key[ASFT_MSG_DIR_REQUEST],
                    (uint8_t *) ping->nonce, sizeof(ping->nonce), NULL, 0))
        goto error;

    if (CRYPTO_memcmp(mac, ping->mac, sizeof(ping->mac))) {
        rv = 1;
        goto error;
    }

    if (RAND_bytes(pong->nonce, sizeof(pong->nonce)) != 1) {
        asft_error("Cannot generate pong nonce\n");
        goto error;
    }

    memcpy(data, ping->nonce, ASFT_PING_NONCE_LEN);
    memcpy(data + ASFT_PING_NONCE_LEN, pong->nonce, ASFT_PING_NONCE_LEN);

    if (blake2s_mac(pong->mac, sizeof(pong->mac),
                    ctx->ping_mac_key[ASFT_MSG_DIR_RESPONSE],
                    data, sizeof(data), NULL, 0))
        goto error;

    memcpy(ctx->xnonce_ring[ctx->xnonce_ring_idx], data, sizeof(data));
    ctx->xnonce_ring_idx = (ctx->xnonce_ring_idx + 1) % XNONCE_RING_SIZE;
    if (ctx->xnonce_ring_cnt < XNONCE_RING_SIZE)
        ctx->xnonce_ring_cnt++;

    rv = 0;

error:

    OPENSSL_cleanse(mac, sizeof(mac));
    OPENSSL_cleanse(data, sizeof(data));

    return rv;
}

size_t asft_crypto_xnonce_clear(struct asft_crypto_ctx *ctx)
{
    size_t discarded;

    if (!ctx)
        return 0;

    discarded = ctx->xnonce_ring_cnt;
    if (!discarded)
        return 0;

    /*
     * A successfully authenticated data packet proves that this session is
     * live. Any nonce still buffered was answered before that packet and its
     * key exchange never followed, so it can only come from a forged or
     * replayed ping.
     */
    asft_debug("Discarding %zu forged or replayed ping/pong nonce(s) after data packet\n",
               discarded);

    OPENSSL_cleanse(ctx->xnonce_ring, sizeof(ctx->xnonce_ring));
    ctx->xnonce_ring_idx = 0;
    ctx->xnonce_ring_cnt = 0;

    return discarded;
}

int asft_crypto_kex_request(struct asft_crypto_ctx *ctx, asft_key_pkt *req)
{
    uint8_t pub[ASFT_X448_KEY_LEN];
    EVP_PKEY *pkey;

    if (!ctx || !req || !ctx->pending_xnonce_valid)
        return 1;

    kex_clear_pending(ctx);

    pkey = kex_keygen(pub);
    if (!pkey) {
        asft_error("Cannot generate X448 key\n");
        return 1;
    }

    /* The request is bound to the nonce from the latest ping/pong */
    if (kex_seal(ctx, ASFT_MSG_DIR_REQUEST, req, pub,
                 ctx->pending_xnonce, sizeof(ctx->pending_xnonce))) {
        asft_error("Cannot build key exchange request\n");
        EVP_PKEY_free(pkey);
        return 1;
    }

    ctx->kex_pkey = pkey;
    memcpy(ctx->kex_pub, pub, sizeof(pub));

    return 0;
}

int asft_crypto_kex_accept(struct asft_crypto_ctx *ctx, const asft_key_pkt *resp)
{
    uint8_t resp_pub[ASFT_X448_KEY_LEN] = {0};
    uint8_t key[SESSION_KEY_SIZE] = {0};
    uint8_t session_id[SESSION_ID_LEN] = {0};
    uint8_t ad[ASFT_XNONCE_LEN + ASFT_X448_KEY_LEN] = {0};
    int rv = 1;

    if (!ctx || !resp || !ctx->kex_pkey || !ctx->pending_xnonce_valid)
        goto error;

    memcpy(ad, ctx->pending_xnonce, ASFT_XNONCE_LEN);
    memcpy(ad + ASFT_XNONCE_LEN, ctx->kex_pub, ASFT_X448_KEY_LEN);

    /* The response is bound to the pong nonce and the request public key */
    if (kex_open(ctx, ASFT_MSG_DIR_RESPONSE, resp_pub, resp, ad, sizeof(ad)))
        goto error;

    if (kex_derive_session_key(key, session_id, ctx->kex_pkey, resp_pub,
                               ctx->kex_pub, resp_pub)) {
        asft_error("Cannot derive session key\n");
        goto error;
    }

    asft_debug_dump(session_id, sizeof(session_id), "Session id (gateway)");
    if (session_set(ctx, key)) {
        asft_error("Cannot set session key\n");
        goto error;
    }

    kex_clear_pending(ctx);
    ctx->pending_xnonce_valid = false;
    ctx->ping_nonce1_valid = false;
    rv = 0;

error:

    OPENSSL_cleanse(session_id, sizeof(session_id));
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(ad, sizeof(ad));

    return rv;
}

int asft_crypto_kex_respond(struct asft_crypto_ctx *ctx, asft_key_pkt *resp, const asft_key_pkt *req)
{
    uint8_t req_pub[ASFT_X448_KEY_LEN] = {0};
    uint8_t pub[ASFT_X448_KEY_LEN] = {0};
    uint8_t key[SESSION_KEY_SIZE] = {0};
    uint8_t session_id[SESSION_ID_LEN] = {0};
    uint8_t xnonce[ASFT_XNONCE_LEN] = {0};
    uint8_t ad[ASFT_XNONCE_LEN + ASFT_X448_KEY_LEN] = {0};
    EVP_PKEY *pkey = NULL;
    bool matched = false;
    int rv;

    if (!ctx || !resp || !req)
        return -1;

    if (kex_decrypt(ctx, ASFT_MSG_DIR_REQUEST, req_pub, req)) {
        rv = -1;
        goto error;
    }

    /* Try the recent pong nonces, newest first */
    for (size_t k = 0; k < ctx->xnonce_ring_cnt; k++) {
        size_t i = (ctx->xnonce_ring_idx + XNONCE_RING_SIZE - 1 - k) % XNONCE_RING_SIZE;

        rv = kex_verify(ctx, ASFT_MSG_DIR_REQUEST, req_pub, req->mac,
                        ctx->xnonce_ring[i], ASFT_XNONCE_LEN);
        if (rv < 0)
            goto error;
        if (rv == 0) {
            memcpy(xnonce, ctx->xnonce_ring[i], sizeof(xnonce));
            matched = true;
            break;
        }
    }

    if (!matched) {
        asft_debug("Key exchange request: no matching nonce\n");
        rv = 1;
        goto error;
    }

    /* Each pong nonce authorizes exactly one key exchange */
    OPENSSL_cleanse(ctx->xnonce_ring, sizeof(ctx->xnonce_ring));
    ctx->xnonce_ring_idx = 0;
    ctx->xnonce_ring_cnt = 0;

    pkey = kex_keygen(pub);
    if (!pkey) {
        asft_error("Cannot generate X448 key\n");
        rv = -1;
        goto error;
    }

    memcpy(ad, xnonce, ASFT_XNONCE_LEN);
    memcpy(ad + ASFT_XNONCE_LEN, req_pub, ASFT_X448_KEY_LEN);

    /* The response is bound to the pong nonce and the request public key */
    if (kex_seal(ctx, ASFT_MSG_DIR_RESPONSE, resp, pub, ad, sizeof(ad))) {
        asft_error("Cannot build key exchange response\n");
        rv = -1;
        goto error;
    }

    if (kex_derive_session_key(key, session_id, pkey, req_pub,
                               req_pub, pub)) {
        asft_error("Cannot derive session key\n");
        rv = -1;
        goto error;
    }

    asft_debug_dump(session_id, sizeof(session_id), "Session id (node)");

    /* The fresh pong bound this exchange, so the key can be installed now */
    if (session_set(ctx, key)) {
        asft_error("Cannot set session key\n");
        rv = -1;
        goto error;
    }
    asft_debug("Session key established\n");

    rv = 0;

error:

    OPENSSL_cleanse(session_id, sizeof(session_id));
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(xnonce, sizeof(xnonce));
    OPENSSL_cleanse(ad, sizeof(ad));
    OPENSSL_cleanse(req_pub, sizeof(req_pub));
    if (pkey)
        EVP_PKEY_free(pkey);

    return rv;
}
