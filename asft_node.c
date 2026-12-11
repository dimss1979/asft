#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif /*_GNU_SOURCE*/

#include <stdio.h>
#include <stdbool.h>

#include "asft.h"

static struct asft_peer gw = { 0 };

static int gateway_init(void)
{
    if (!gw.label) {
        asft_error("Gateway not specified\n");
        goto error;
    }
    if (!gw.crypto_ctx) {
        asft_error("Gateway crypto context not initialized\n");
        goto error;
    }
    if (asprintf(&gw.upload_dir, "to_%s", gw.label) < 0)
        goto error;
    if (asprintf(&gw.download_dir, "from_%s", gw.label) < 0)
        goto error;

    gw.msg_tx.crypto_ctx = gw.crypto_ctx;
    gw.msg_rx.crypto_ctx = gw.crypto_ctx;
    gw.msg_tx.dir = ASFT_MSG_DIR_RESPONSE;
    gw.msg_rx.dir = ASFT_MSG_DIR_REQUEST;

    return 0;

error:

    return -1;
}

int asft_node_init_crypto(char *network_id)
{
    if (!gw.label) {
        asft_error("Gateway not specified\n");
        return -1;
    }
    if (!gw.key[0]) {
        asft_error("Gateway key not specified\n");
        return -1;
    }

    gw.crypto_ctx = asft_crypto_ctx_init(gw.key, network_id);
    if (!gw.crypto_ctx)
        return -1;

    asft_peer_clear_key(&gw);

    return 0;
}

void asft_node_deinit_crypto(void)
{
    asft_crypto_ctx_free(gw.crypto_ctx);
    gw.crypto_ctx = NULL;
    gw.msg_tx.crypto_ctx = NULL;
    gw.msg_rx.crypto_ctx = NULL;
}

int asft_node_print_peers(void)
{
    char fingerprint[ASFT_FINGERPRINT_HEX_LEN + 1];

    if (asft_crypto_fingerprint(gw.crypto_ctx, fingerprint, sizeof(fingerprint))) {
        asft_error("Cannot compute fingerprint for peer '%s'\n", gw.label);
        return 1;
    }

    asft_info("%s %s\n", fingerprint, gw.label);

    return 0;
}

static void process_req_data(asft_pkt *req, struct asft_pkt_flags *req_flags, asft_pkt *resp, size_t *resp_len, struct asft_pkt_flags *resp_flags, bool have_data)
{
    if (have_data) {
        if (asft_msg_rx_receive(&gw.msg_rx, req_flags->seq, req->data, gw.download_dir)) {
            asft_error("Error while processing data packet\n");

            asft_msg_tx_cancel(&gw.msg_tx);
            asft_msg_rx_cancel(&gw.msg_rx);
            gw.ready = false;
            *resp_len = sizeof(asft_pkt) - ASFT_BLOCK_LEN;
            resp_flags->rst = 1;
            resp_flags->err = 1;
            return;
        }
    }

    asft_msg_tx_ack(&gw.msg_tx, req_flags->ack);
    asft_msg_tx_init(&gw.msg_tx, gw.upload_dir);

    if (gw.msg_tx.msg) {
        *resp_len = sizeof(asft_pkt);

        asft_msg_tx_send(&gw.msg_tx, &resp_flags->seq, resp->data);
    } else {
        *resp_len = sizeof(asft_pkt) - ASFT_BLOCK_LEN;
    }
    asft_msg_rx_get_ack(&gw.msg_rx, &resp_flags->ack);
}

int asft_node_loop(void)
{
    if (gateway_init()) {
        asft_error("Initialization failed\n");
        return 1;
    }

    while (1) {
        int rv = 0;
        asft_pkt pkt = {0}, resp = {0}, cresp = {0};
        asft_ping_pkt ping_resp = {0};
        asft_pkt *cpkt = NULL;
        size_t pkt_len = 0, resp_len = 0;
        void *tx_buf = &cresp;

        rv = asft_serial_receive((unsigned char**) &cpkt, &pkt_len);
        if (rv < 0) {
            asft_error("Cannot receive packet\n");
            return 1;
        }
        if (!rv || !cpkt ||
            (pkt_len != sizeof(asft_ping_pkt) &&
             pkt_len != sizeof(asft_key_pkt) &&
             pkt_len != sizeof(asft_pkt) - ASFT_BLOCK_LEN &&
             pkt_len != sizeof(asft_pkt))) {
            continue;
        }

        asft_debug("Received %u bytes\n", pkt_len);

        bool is_ping = false;
        bool is_key_exchange = false;

        if (pkt_len == sizeof(asft_ping_pkt)) {
            rv = asft_crypto_ping_respond(gw.crypto_ctx, &ping_resp, (asft_ping_pkt *) cpkt);
            if (rv) {
                if (rv < 0)
                    asft_error("Ping response failed\n");
                else
                    asft_debug("Ping rejected\n");
                continue;
            }
            is_ping = true;
        } else if (pkt_len == sizeof(asft_key_pkt)) {
            rv = asft_crypto_kex_respond(gw.crypto_ctx, (asft_key_pkt *) &cresp, (asft_key_pkt *) cpkt);
            if (rv) {
                if (rv < 0)
                    asft_error("Key exchange failed\n");
                else
                    asft_debug("Key exchange request rejected\n");
                continue;
            }
            is_key_exchange = true;
        }

        if (!is_ping && !is_key_exchange) {
            rv = asft_decrypt_req(gw.crypto_ctx, &pkt, cpkt, pkt_len);
            if (rv) {
                asft_debug("Decryption failed\n");
                continue;
            }

            /* A live session makes any buffered ping/pong nonce stale */
            asft_crypto_xnonce_clear(gw.crypto_ctx);
        }

        if (is_ping) {
            asft_debug("Ping\n");
            resp_len = sizeof(asft_ping_pkt);
            tx_buf = &ping_resp;
        } else if (is_key_exchange) {
            asft_debug("Key exchange request\n");
            resp_len = sizeof(asft_key_pkt);
        } else {
            asft_debug("Regular request\n");
            struct asft_pkt_flags resp_flags = {0}, req_flags;

            asft_pkt_flags_decode(&req_flags, pkt.flags);

            if (req_flags.rst) {
                asft_debug("Reset requested\n");
                asft_msg_tx_cancel(&gw.msg_tx);
                asft_msg_rx_cancel(&gw.msg_rx);
                gw.ready = true;
                resp_len = sizeof(asft_pkt) - ASFT_BLOCK_LEN;
            } else if (!gw.ready) {
                asft_debug("Not ready\n");
                resp_len = sizeof(asft_pkt) - ASFT_BLOCK_LEN;
                resp_flags.rst = 1;
            } else if (pkt_len == sizeof(asft_pkt) - ASFT_BLOCK_LEN) {
                process_req_data(&pkt, &req_flags, &resp, &resp_len, &resp_flags, false);
            } else {
                process_req_data(&pkt, &req_flags, &resp, &resp_len, &resp_flags, true);
            }

            if (resp_len) {
                resp.flags = asft_pkt_flags_encode(&resp_flags);

                if (asft_encrypt_resp(gw.crypto_ctx, &cresp, &resp, resp_len)) {
                    asft_error("Response encryption failed\n");
                    return 1;
                }
            }
        }

        if (resp_len) {
            asft_debug("Sending response %u bytes\n", resp_len);

            if (asft_serial_send((unsigned char*) tx_buf, resp_len) < 0) {
                asft_error("Cannot send response\n");
                return 1;
            }
        } else {
            asft_error("No response. Invalid request?\n");
        }
    }
}

int asft_node_set_gateway(char *label, char *key)
{
    return asft_peer_set_label_key(&gw, label, key);
}
