#include "keygen.h"
#include "config.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include "common.h"

// Retrieves ID and RSA public modulus from the remote server via TCP.
int get_key(int *id, char *key, size_t key_size) {
    if (!id || !key || key_size <= 2 * RSA_MODULUS_SIZE)
        return ERR_INVALID_ARG;
    int err = ERR_SUCCESS;
    char* external_ip = get_config_value("external_ip");
    char* keygen_port_str = get_config_value("keygen_port");
    if (!external_ip || !keygen_port_str) {
        if (external_ip)
            free(external_ip);
        if (keygen_port_str)
            free(keygen_port_str);
        err = ERR_GENERAL;
        return err;
    }
    int keygen_port = atoi(keygen_port_str);
    free(keygen_port_str);
    if (keygen_port < 1 || keygen_port > 65535) {
        free(external_ip);
        return ERR_INVALID_ARG;
    }
    WSADATA wsa_data;
    SOCKET sock_fd = INVALID_SOCKET;
    struct addrinfo *result = NULL, hints = {0};
    char port_str[6] = {0};
    if (_snprintf_s(port_str, sizeof(port_str), _TRUNCATE, "%d", keygen_port) == -1) {
        free(external_ip);
        return ERR_GENERAL;
    }
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        free(external_ip);
        return ERR_NETWORK;
    }
    if (getaddrinfo(external_ip, port_str, &hints, &result) != 0) {
        free(external_ip);
        WSACleanup();
        return ERR_NETWORK;
    }
    free(external_ip);
    sock_fd = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (sock_fd == INVALID_SOCKET) {
        freeaddrinfo(result);
        WSACleanup();
        return ERR_NETWORK;
    }
    DWORD timeout = 15000;
    setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(sock_fd, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));
    if (connect(sock_fd, result->ai_addr, (int)result->ai_addrlen) == SOCKET_ERROR) {
        closesocket(sock_fd);
        freeaddrinfo(result);
        WSACleanup();
        return ERR_NETWORK;
    }
    freeaddrinfo(result);
    char buffer[1024] = {0};
    int total = 0;
    while (total < (int)sizeof(buffer) - 1) {
        int bytes_read = recv(sock_fd, buffer + total, (int)sizeof(buffer) - 1 - total, 0);
        if (bytes_read == SOCKET_ERROR) {
            closesocket(sock_fd);
            WSACleanup();
            return ERR_NETWORK;
        }
        if (bytes_read == 0)
            break;
        total += bytes_read;
        buffer[total] = '\0';
        char *first_nl = strchr(buffer, '\n');
        if (first_nl && strchr(first_nl + 1, '\n'))
            break;
    }
    closesocket(sock_fd);
    WSACleanup();
    if (total == 0) {
        err = ERR_NETWORK;
        return err;
    }
    char *id_str = strtok(buffer, "\n");
    char *key_str = strtok(NULL, "\n");
    if (!id_str || !key_str || strtok(NULL, "\n") != NULL) {
        err = ERR_GENERAL;
        return err;
    }
    if (strlen(key_str) != 2 * RSA_MODULUS_SIZE) {
        err = ERR_GENERAL;
        return err;
    }
    *id = atoi(id_str);
    if (strncpy_s(key, key_size, key_str, _TRUNCATE) != 0)
        err = ERR_GENERAL;
    return err;
}
