#include "rsdf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 4 || (strcmp(argv[2], "sm3") && strcmp(argv[2], "sha256"))) {
        fprintf(stderr, "Usage: rsdf-digest PORT sm3|sha256 TEXT\n");
        return 2;
    }
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end || port < 1 || port > 65535) {
        fprintf(stderr, "Invalid port\n");
        return 2;
    }
    uint8_t digest[32];
    uint8_t algorithm = !strcmp(argv[2], "sm3") ? RSDF_SM3 : RSDF_SHA256;
    int rc = rsdf_digest((uint16_t)port, algorithm, (const uint8_t *)argv[3],
                         strlen(argv[3]), digest);
    if (rc != RSDF_OK) {
        fprintf(stderr, "rsdf_digest failed with status %d\n", rc);
        return 1;
    }
    for (size_t i = 0; i < sizeof(digest); ++i) printf("%02x", (unsigned)digest[i]);
    putchar('\n');
    return 0;
}
