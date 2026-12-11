// gcc -o asft -Wall -Werror -std=gnu11 *.c -lcrypto
//
// or
//
// clang -o asft -Wall -Werror -std=gnu11 *.c -lcrypto

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif /*_GNU_SOURCE*/

#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <unistd.h>

#include "asft.h"
#include <time.h>

typedef enum {
    OM_UNKNOWN,
    OM_GATEWAY,
    OM_NODE
} op_mode_t;

static op_mode_t op_mode = OM_UNKNOWN;
static char *network_id = NULL;
static bool config_check = false;

/*
 * Every key in the configuration is recorded here as decoded bytes, so that
 * duplicates are detected whatever their base64 spelling. The network_id is
 * recorded too: it is the HKDF salt and must not equal any peer key.
 */
struct cfg_key {
    char *name;   /* for messages, e.g. "node node01" */
    char *label;  /* node label, used for duplicate checks; NULL otherwise */
    uint8_t key[ASFT_KEY_LEN];
};

static struct cfg_key *cfg_keys = NULL;
static size_t cfg_keys_cnt = 0;

static int cfg_key_add(const char *name, const char *label, const char *b64)
{
    struct cfg_key *tmp, *k;

    tmp = realloc(cfg_keys, (cfg_keys_cnt + 1) * sizeof(*cfg_keys));
    if (!tmp)
        return 1;
    cfg_keys = tmp;

    k = &cfg_keys[cfg_keys_cnt];
    memset(k, 0, sizeof(*k));

    if (asft_crypto_key_decode(b64, k->key))
        return 1;

    if (label) {
        if (asprintf(&k->name, "node %s", label) < 0)
            return 1;
        k->label = strdup(label);
        if (!k->label)
            return 1;
    } else {
        k->name = strdup(name);
        if (!k->name)
            return 1;
    }

    cfg_keys_cnt++;
    return 0;
}

static void cfg_keys_free(void)
{
    for (size_t i = 0; i < cfg_keys_cnt; i++) {
        free(cfg_keys[i].name);
        free(cfg_keys[i].label);
        explicit_bzero(cfg_keys[i].key, sizeof(cfg_keys[i].key));
    }
    free(cfg_keys);
    cfg_keys = NULL;
    cfg_keys_cnt = 0;
}

/* Returns 0 if all keys are distinct and node labels are unique, 1 otherwise. */
static int cfg_keys_check(void)
{
    for (size_t i = 0; i < cfg_keys_cnt; i++) {
        for (size_t j = i + 1; j < cfg_keys_cnt; j++) {
            if (!memcmp(cfg_keys[i].key, cfg_keys[j].key, ASFT_KEY_LEN)) {
                asft_error("%s and %s use the same key\n",
                           cfg_keys[i].name, cfg_keys[j].name);
                return 1;
            }
            if (cfg_keys[i].label && cfg_keys[j].label &&
                !strcmp(cfg_keys[i].label, cfg_keys[j].label)) {
                asft_error("Node label '%s' is used more than once\n",
                           cfg_keys[i].label);
                return 1;
            }
        }
    }

    return 0;
}

static int read_config_file(char *filename)
{
    FILE *f = NULL;
    int rv = 1, line_number = 0;
    char buf[512];
    char *token;
    char delimiters[] = { ' ', '\t', '\n', '\r', 0 };

    f = fopen(filename, "r");
    if (!f) {
        asft_error("Cannot open file\n");
        goto error;
    }

    while (fgets(buf, sizeof(buf), f)) {
        line_number++;
        token = strtok(buf, delimiters);
        if (!token)
            continue;

        if (token[0] == '#') {
            continue;
        } else if (!strcmp(token, "debug")) {
            char *debug = strtok(NULL, delimiters);
            if (!debug) {
                asft_error("No debug level specified on line %i\n", line_number);
                goto error;
            }
            asft_set_debug(atoi(debug));
        } else if (!strcmp(token, "mode")) {
            char *mode = strtok(NULL, delimiters);
            if (!mode) {
                asft_error("No mode specified on line %i\n", line_number);
                goto error;
            }
            if (!strcmp(mode, "gateway")) {
                op_mode = OM_GATEWAY;
            } else if (!strcmp(mode, "node")) {
                op_mode = OM_NODE;
            } else {
                asft_error("Invalid mode on line %i: %s\n", line_number, mode);
                goto error;
            }
        } else if (!strcmp(token, "network_id")) {
            char *id = strtok(NULL, delimiters);
            if (!id) {
                asft_error("No network_id specified on line %i\n", line_number);
                goto error;
            }
            if (network_id) {
                asft_error("network_id specified more than once on line %i\n", line_number);
                goto error;
            }
            if (asft_crypto_key_valid(id)) {
                asft_error("Invalid network_id on line %i: expected base64 256 bit key\n", line_number);
                goto error;
            }
            if (asft_crypto_key_is_example(id)) {
                asft_error("network_id on line %i is an example value; don't use example, generate a real one yourself with ./asft -g\n", line_number);
                goto error;
            }
            network_id = strdup(id);
            if (!network_id) {
                asft_error("Cannot allocate network_id on line %i\n", line_number);
                goto error;
            }
            if (cfg_key_add("network_id", NULL, id)) {
                asft_error("Cannot record network_id on line %i\n", line_number);
                goto error;
            }
        } else if (!strcmp(token, "port")) {
            char *device_name, *baudrate;
            device_name = strtok(NULL, delimiters);
            if (!device_name) {
                asft_error("No serial device name specified on line %i\n", line_number);
                goto error;
            }
            baudrate = strtok(NULL, delimiters);
            if (!baudrate) {
                asft_error("No baudrate specified on line %i\n", line_number);
                goto error;
            }
            if (!config_check && asft_serial_init(device_name, baudrate, sizeof(asft_pkt))) {
                asft_error("Cannot initialize serial port on line %i\n", line_number);
                goto error;
            }
        } else if (!strcmp(token, "retry_timeout")) {
            char *retry_timeout = strtok(NULL, delimiters);
            if (!retry_timeout) {
                asft_error("No retry timeout specified on line %i\n", line_number);
                goto error;
            }
            asft_gateway_set_retry_timeout(atoi(retry_timeout));
        } else if (!strcmp(token, "retry_timeout_ping")) {
            char *retry_timeout = strtok(NULL, delimiters);
            if (!retry_timeout) {
                asft_error("No ping retry timeout specified on line %i\n", line_number);
                goto error;
            }
            asft_gateway_set_retry_timeout_ping(atoi(retry_timeout));
        } else if (!strcmp(token, "retry_timeout_kex")) {
            char *retry_timeout = strtok(NULL, delimiters);
            if (!retry_timeout) {
                asft_error("No key exchange retry timeout specified on line %i\n", line_number);
                goto error;
            }
            asft_gateway_set_retry_timeout_kex(atoi(retry_timeout));
        } else if (!strcmp(token, "backoff_time_max")) {
            char *backoff_time_max = strtok(NULL, delimiters);
            if (!backoff_time_max) {
                asft_error("No backoff time max specified on line %i\n", line_number);
                goto error;
            }
            asft_gateway_set_backoff_time_max(atoi(backoff_time_max));
        } else if (!strcmp(token, "serial_packet_loss")) {
            char *packet_loss = strtok(NULL, delimiters);
            if (!packet_loss) {
                asft_error("No packet loss probability specified on line %i\n", line_number);
                goto error;
            }
            double prob = atof(packet_loss);
            if (prob < 0.0 || prob > 1.0) {
                asft_error("Packet loss probability must be between 0.0 and 1.0 on line %i\n", line_number);
                goto error;
            }
            asft_serial_set_packet_loss(prob);
        } else if (!strcmp(token, "node")) {
            char *label = strtok(NULL, delimiters);
            if (!label) {
                asft_error("Node label not specified on line %i\n", line_number);
                goto error;
            }
            char *key = strtok(NULL, delimiters);
            if (!key) {
                asft_error("Node key not specified on line %i\n", line_number);
                goto error;
            }
            if (asft_crypto_key_valid(key)) {
                asft_error("Invalid node key on line %i: expected base64 256 bit key\n", line_number);
                goto error;
            }
            if (asft_crypto_key_is_example(key)) {
                asft_error("node key on line %i is an example value; don't use example, generate a real one yourself with ./asft -g\n", line_number);
                goto error;
            }
            if (cfg_key_add("node", label, key)) {
                asft_error("Cannot record node key on line %i\n", line_number);
                goto error;
            }
            if (asft_gateway_add_node(label, key)) {
                asft_error("Cannot add node on line %i\n", line_number);
                goto error;
            }
        } else if (!strcmp(token, "gateway")) {
            char *label = strtok(NULL, delimiters);
            if (!label) {
                asft_error("Gateway label not specified on line %i\n", line_number);
                goto error;
            }
            char *key = strtok(NULL, delimiters);
            if (!key) {
                asft_error("Gateway key not specified on line %i\n", line_number);
                goto error;
            }
            if (asft_crypto_key_valid(key)) {
                asft_error("Invalid gateway key on line %i: expected base64 256 bit key\n", line_number);
                goto error;
            }
            if (asft_crypto_key_is_example(key)) {
                asft_error("gateway key on line %i is an example value; don't use example, generate a real one yourself with ./asft -g\n", line_number);
                goto error;
            }
            if (cfg_key_add("gateway", NULL, key)) {
                asft_error("Cannot record gateway key on line %i\n", line_number);
                goto error;
            }
            if (asft_node_set_gateway(label, key)) {
                asft_error("Cannot set gateway on line %i\n", line_number);
                goto error;
            }
        } else {
            asft_error("Unknown option on line %i: %s\n", line_number, token);
            goto error;
        }
    }

    if (!network_id) {
        asft_error("network_id not specified\n");
        goto error;
    }

    if (cfg_keys_check()) {
        asft_error("Invalid configuration: keys and labels must be unique, and network_id must differ from every peer key\n");
        goto error;
    }

    rv = 0;

error:

    cfg_keys_free();

    if (rv) {
        free(network_id);
        network_id = NULL;
    }

    if (f)
        fclose(f);

    return rv;
}

int main(int argc, char **argv)
{
    int rv = 0;
    bool verify_only = false;
    bool generate_key = false;
    int opt;

    while ((opt = getopt(argc, argv, "cg")) != -1) {
        switch (opt) {
            case 'c':
                verify_only = true;
                break;
            case 'g':
                generate_key = true;
                break;
            default:
                asft_error("Usage: %s [-c] <config_file>\n", argv[0]);
                asft_error("       %s -g\n", argv[0]);
                return 1;
        }
    }

    if (generate_key) {
        char key[ASFT_KEY_B64_LEN + 1];

        if (verify_only || optind < argc) {
            asft_error("Option -g takes no other arguments\n");
            asft_error("Usage: %s -g\n", argv[0]);
            return 1;
        }

        if (asft_crypto_generate_key(key, sizeof(key))) {
            asft_error("Key generation failed\n");
            return 1;
        }

        asft_info("%s\n", key);
        return 0;
    }

    if (optind >= argc) {
        asft_error("Usage: %s [-c] <config_file>\n", argv[0]);
        asft_error("       %s -g\n", argv[0]);
        return 1;
    }
    if (optind + 1 < argc) {
        asft_error("Too many arguments\n");
        asft_error("Usage: %s [-c] <config_file>\n", argv[0]);
        asft_error("       %s -g\n", argv[0]);
        return 1;
    }

    srand(time(NULL));

    config_check = verify_only;

    if (read_config_file(argv[optind])) {
        asft_error("Error while reading configuration file\n");
        return 1;
    }

    switch (op_mode) {
        case OM_GATEWAY:
            if (asft_gateway_init_crypto(network_id)) {
                asft_error("Key derivation failed\n");
                rv = 1;
                goto out;
            }
            break;
        case OM_NODE:
            if (asft_node_init_crypto(network_id)) {
                asft_error("Key derivation failed\n");
                rv = 1;
                goto out;
            }
            break;
        default:
            asft_error("Operation mode not specified\n");
            rv = 1;
            goto out;
    }

    if (verify_only) {
        switch (op_mode) {
            case OM_GATEWAY:
                rv = asft_gateway_print_peers();
                break;
            case OM_NODE:
                rv = asft_node_print_peers();
                break;
            default:
                break;
        }

        goto out;
    }

    switch (op_mode) {
        case OM_GATEWAY:
            rv = asft_gateway_loop();
            break;
        case OM_NODE:
            rv = asft_node_loop();
            break;
        default:
            break;
    }

out:

    if (op_mode == OM_GATEWAY)
        asft_gateway_deinit_crypto();
    else if (op_mode == OM_NODE)
        asft_node_deinit_crypto();

    free(network_id);
    return !!rv;
}
