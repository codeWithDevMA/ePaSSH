#define _GNU_SOURCE
#define PAM_SM_AUTH

#include <errno.h>
#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#define DEFAULT_SOCK_PATH "/run/epassh/pam.sock"
#define IPC_BUF_SIZE 4096

static void secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static size_t json_escape(const char *src, char *dst, size_t dst_cap) {
    size_t j = 0;
    if (!src || dst_cap == 0) {
        return 0;
    }
    for (size_t i = 0; src[i] != '\0' && j + 7 < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        switch (c) {
        case '"':
            dst[j++] = '\\';
            dst[j++] = '"';
            break;
        case '\\':
            dst[j++] = '\\';
            dst[j++] = '\\';
            break;
        case '\n':
            dst[j++] = '\\';
            dst[j++] = 'n';
            break;
        case '\r':
            dst[j++] = '\\';
            dst[j++] = 'r';
            break;
        case '\t':
            dst[j++] = '\\';
            dst[j++] = 't';
            break;
        default:
            if (c < 0x20) {
                j += (size_t)snprintf(dst + j, dst_cap - j, "\\u%04x", c);
            } else {
                dst[j++] = (char)c;
            }
            break;
        }
    }
    dst[j] = '\0';
    return j;
}

static int json_get_string(const char *json, const char *key, char *out, size_t out_cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *start = strstr(json, pat);
    if (!start) {
        return -1;
    }
    start += strlen(pat);
    size_t j = 0;
    for (const char *p = start; *p != '\0' && *p != '"' && j + 1 < out_cap; p++) {
        if (*p == '\\' && *(p + 1) != '\0') {
            p++;
        }
        out[j++] = *p;
    }
    out[j] = '\0';
    return 0;
}

static int json_is_ok(const char *json) {
    return strstr(json, "\"ok\":true") != NULL;
}

static void base64url_encode(const unsigned char *in, size_t len, char *out, size_t out_cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t j = 0;
    for (size_t i = 0; i < len && j + 5 < out_cap; i += 3) {
        unsigned int b0 = in[i];
        unsigned int b1 = (i + 1 < len) ? in[i + 1] : 0;
        unsigned int b2 = (i + 2 < len) ? in[i + 2] : 0;
        unsigned int triple = (b0 << 16) | (b1 << 8) | b2;

        out[j++] = tbl[(triple >> 18) & 0x3F];
        out[j++] = tbl[(triple >> 12) & 0x3F];
        if (i + 1 < len) {
            out[j++] = tbl[(triple >> 6) & 0x3F];
        }
        if (i + 2 < len) {
            out[j++] = tbl[triple & 0x3F];
        }
    }
    out[j] = '\0';
}

static int ipc_exchange(const char *sock_path, const char *req_json, char *resp_buf, size_t resp_cap) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    size_t req_len = strlen(req_json);
    ssize_t sent = 0;
    while ((size_t)sent < req_len) {
        ssize_t n = write(fd, req_json + sent, req_len - (size_t)sent);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        sent += n;
    }

    size_t total = 0;
    while (total + 1 < resp_cap) {
        ssize_t n = read(fd, resp_buf + total, resp_cap - 1 - total);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
        if (memchr(resp_buf, '\n', total) != NULL) {
            break;
        }
    }
    resp_buf[total] = '\0';
    close(fd);
    return total > 0 ? 0 : -1;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)flags;

    const char *sock_path = DEFAULT_SOCK_PATH;
    int debug = 0;
    for (int i = 0; i < argc; i++) {
        if (strncmp(argv[i], "socket=", 7) == 0) {
            sock_path = argv[i] + 7;
        } else if (strcmp(argv[i], "debug") == 0) {
            debug = 1;
        }
    }

    const char *user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || user[0] == '\0') {
        return PAM_USER_UNKNOWN;
    }

    const void *rhost_void = NULL;
    const void *service_void = NULL;
    (void)pam_get_item(pamh, PAM_RHOST, &rhost_void);
    (void)pam_get_item(pamh, PAM_SERVICE, &service_void);
    const char *rhost = rhost_void ? (const char *)rhost_void : "";
    const char *service = service_void ? (const char *)service_void : "sshd";

    char esc_user[256], esc_rhost[256], esc_service[128];
    json_escape(user, esc_user, sizeof(esc_user));
    json_escape(rhost, esc_rhost, sizeof(esc_rhost));
    json_escape(service, esc_service, sizeof(esc_service));

    char req[1024];
    snprintf(req, sizeof(req),
             "{\"op\":\"begin\",\"user\":\"%s\",\"rhost\":\"%s\",\"service\":\"%s\"}\n",
             esc_user, esc_rhost, esc_service);

    char resp[IPC_BUF_SIZE];
    if (ipc_exchange(sock_path, req, resp, sizeof(resp)) != 0 || !json_is_ok(resp)) {
        pam_syslog(pamh, LOG_ERR, "pam_epassh: failed begin IPC against %s", sock_path);
        return PAM_AUTHINFO_UNAVAIL;
    }

    char challenge_id[128] = {0};
    char public_url[1024] = {0};
    if (json_get_string(resp, "challenge_id", challenge_id, sizeof(challenge_id)) != 0 || challenge_id[0] == '\0') {
        pam_syslog(pamh, LOG_ERR, "pam_epassh: missing challenge_id in IPC response");
        return PAM_AUTHINFO_UNAVAIL;
    }
    (void)json_get_string(resp, "public_url", public_url, sizeof(public_url));

    char b64_url[1536] = {0};
    if (public_url[0] != '\0') {
        base64url_encode((const unsigned char *)public_url, strlen(public_url), b64_url, sizeof(b64_url));
    }

    char prompt[2048];
    snprintf(prompt, sizeof(prompt),
             "[EPASSH-CHALLENGE:v1:%s:%s] ePassh handoff token: ",
             challenge_id, b64_url);

    char *token = NULL;
    int prc = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &token, "%s", prompt);
    if (prc != PAM_SUCCESS || !token || token[0] == '\0') {
        if (token) {
            secure_zero(token, strlen(token));
            free(token);
        }
        return PAM_AUTH_ERR;
    }

    char esc_cid[256], esc_tok[512];
    json_escape(challenge_id, esc_cid, sizeof(esc_cid));
    json_escape(token, esc_tok, sizeof(esc_tok));
    secure_zero(token, strlen(token));
    free(token);

    char vreq[1280];
    snprintf(vreq, sizeof(vreq),
             "{\"op\":\"verify\",\"challenge_id\":\"%s\",\"user\":\"%s\",\"handoff_token\":\"%s\"}\n",
             esc_cid, esc_user, esc_tok);
    secure_zero(esc_tok, sizeof(esc_tok));

    char vresp[IPC_BUF_SIZE];
    int ipc_ok = ipc_exchange(sock_path, vreq, vresp, sizeof(vresp));
    secure_zero(vreq, sizeof(vreq));

    if (ipc_ok != 0 || !json_is_ok(vresp)) {
        if (debug) {
            pam_syslog(pamh, LOG_WARNING, "pam_epassh: verification rejected for user=%s", user);
        }
        return PAM_AUTH_ERR;
    }

    if (debug) {
        pam_syslog(pamh, LOG_INFO, "pam_epassh: authenticated user=%s", user);
    }
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
