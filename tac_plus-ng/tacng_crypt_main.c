/*
 * Custom encryption routines for tac_plus-ng
 *
 * Build: cc -std=c99 -Wall -Wextra -O2 tacng_crypt.c -lcrypto -o tacng_crypt
 * Usage: tacng_crypt [ -v ( 1 | 2 | 3 | 4 ) ] ( -e | -d ) [ masterkey [ secret ] ]
 */

#define _DEFAULT_SOURCE
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "tacng_crypt.h"

static char *encrypt_tacng(const char *plain, const char *master, char version)
{
    size_t n = strlen(plain), total = TACNG_CRYPT_HEADER + n + TACNG_CRYPT_TAG;
    unsigned char key[32], *buf = NULL;
    char *result = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int a = 0, b = 0, t = 0;
    if (n > TACNG_CRYPT_MAX_SECRET || !*master)
	goto done;
    buf = malloc(total);
    ctx = EVP_CIPHER_CTX_new();
    if (!buf || !ctx || RAND_bytes(buf, TACNG_CRYPT_HEADER) != 1 || !derive(master, buf, key, version))
	goto done;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
	EVP_EncryptInit_ex(ctx, NULL, NULL, key, buf + 16) != 1 ||
	EVP_EncryptUpdate(ctx, NULL, &t, (const unsigned char *) TACNG_CRYPT_PREFIX, TACNG_CRYPT_PREFIX_LEN) != 1 ||
	EVP_EncryptUpdate(ctx, NULL, &t, (const unsigned char *) &version, 1) != 1 ||
	EVP_EncryptUpdate(ctx, NULL, &t, (const unsigned char *) TACNG_CRYPT_SUFFIX, TACNG_CRYPT_SUFFIX_LEN) != 1 ||
	EVP_EncryptUpdate(ctx, buf + TACNG_CRYPT_HEADER, &a, (const unsigned char *) plain, (int) n) != 1 ||
	EVP_EncryptFinal_ex(ctx, buf + TACNG_CRYPT_HEADER + a, &b) != 1 || (size_t) (a + b) != n ||
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TACNG_CRYPT_TAG, buf + TACNG_CRYPT_HEADER + n) != 1)
	goto done;
    // EVP_EncodeBlock() writes the NUL after the base64 data
    result = malloc(TACNG_CRYPT_DATA_OFFSET + 4 * ((total + 2) / 3) + 1);
    if (result) {
	memcpy(result, TACNG_CRYPT_PREFIX, TACNG_CRYPT_PREFIX_LEN);
	result[TACNG_CRYPT_VERSION_OFFSET] = version;
	memcpy(result + TACNG_CRYPT_SUFFIX_OFFSET, TACNG_CRYPT_SUFFIX, TACNG_CRYPT_SUFFIX_LEN);
	EVP_EncodeBlock((unsigned char *) result + TACNG_CRYPT_DATA_OFFSET, buf, (int) total);
    }
  done:
    OPENSSL_cleanse(key, sizeof key);
    free(buf);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

static int is_cc(const struct termios *t, int i, unsigned char c)
{
    return t->c_cc[i] != _POSIX_VDISABLE && c == t->c_cc[i];
}

static struct termios saved_termios;
static const int restore_signals[] = { SIGHUP, SIGINT, SIGPIPE, SIGQUIT, SIGTERM };

// a signal during read_line() gives the terminal its settings back before the program ends
static void restore_termios(int sig)
{
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_termios);
    signal(sig, SIG_DFL);
    raise(sig);
}

static int is_blank(char c)
{
    return c == ' ' || c == '\t';
}

// a line from the terminal without echo; NULL at the end of input, at the interrupt character, or above max bytes
static char *read_line(const char *prompt, size_t max)
{
    struct termios old, raw;
    struct sigaction sa = {.sa_handler = restore_termios }, prev[sizeof restore_signals / sizeof *restore_signals];
    char *buf = malloc(max + 1);
    if (!buf || tcgetattr(STDIN_FILENO, &old)) {
	free(buf);
	return NULL;
    }
    saved_termios = old;
    for (size_t i = 0; i < sizeof restore_signals / sizeof *restore_signals; i++)
	sigaction(restore_signals[i], &sa, &prev[i]);
    // without ICANON the line limit of the terminal does not cut the input, so the erase characters are done here;
    // without IXON the terminal does not take ^S and ^Q out of the input
    raw = old;
    raw.c_lflag &= ~(ECHO | ICANON | ISIG | IEXTEN);
    raw.c_iflag &= ~IXON;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
#ifdef IUTF8
    int utf8 = (old.c_iflag & IUTF8) != 0;
#else
    int utf8 = 0;
#endif
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw)) {
	for (size_t i = 0; i < sizeof restore_signals / sizeof *restore_signals; i++)
	    sigaction(restore_signals[i], &prev[i], NULL);
	free(buf);
	return NULL;
    }
    fputs(prompt, stderr);
    size_t len = 0;
    int line = 0, over = 0, nul = 0;
    unsigned char c;
    while (read(STDIN_FILENO, &c, 1) == 1 && !is_cc(&old, VEOF, c) && !is_cc(&old, VINTR, c)) {
	if (c == '\n' || c == '\r') {
	    line = 1;
	    break;
	}
	if (is_cc(&old, VERASE, c) || c == 0x7f || c == '\b') {
	    while (utf8 && len && (buf[len - 1] & 0xC0) == 0x80)	// UTF-8 continuation bytes
		len--;
	    if (len)
		len--;
	} else if (is_cc(&old, VWERASE, c)) {
	    while (len && is_blank(buf[len - 1]))
		len--;
	    while (len && !is_blank(buf[len - 1]))
		len--;
	} else if (is_cc(&old, VKILL, c))
	    len = 0;
	else if (!c)
	    nul = 1;
	else if (len == max)
	    over = 1;
	else
	    buf[len++] = (char) c;
    }
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    for (size_t i = 0; i < sizeof restore_signals / sizeof *restore_signals; i++)
	sigaction(restore_signals[i], &prev[i], NULL);
    fputc('\n', stderr);
    if (!line || over || nul) {
	fputs(!line ? "No input\n" : over ? "Input too long\n" : "Input with a NUL byte\n", stderr);
	OPENSSL_cleanse(buf, max + 1);
	free(buf);
	return NULL;
    }
    buf[len] = 0;
    OPENSSL_cleanse(buf + len, max + 1 - len);
    return buf;
}

// a copy of the argument, which is wiped, else a line from the terminal
static char *get_input(char *arg, const char *prompt, size_t max)
{
    if (arg) {
	// the same limit as for the terminal, so a value of the command line can also be typed
	size_t len = strlen(arg);
	char *s = len > max ? NULL : strdup(arg);
	OPENSSL_cleanse(arg, len);
	if (len > max)
	    fputs("Input too long\n", stderr);
	return s;
    }
    if (!isatty(STDIN_FILENO)) {
	fputs("Interactive terminal required\n", stderr);
	return NULL;
    }
    return read_line(prompt, max);
}

static void wipe_free(char *s)
{
    if (s) {
	OPENSSL_cleanse(s, strlen(s));
	free(s);
    }
}

int main(int argc, char **argv)
{
    char version = '4';
    char *prog = argv[0];

    if (argc > 3 && !strcmp(argv[1], "-v")) {
	version = argv[2][0] && !argv[2][1] ? argv[2][0] : 0;	// one digit
	argc -= 2;
	argv += 2;
    }

    if (version < TACNG_CRYPT_VERSION_FIRST || version > TACNG_CRYPT_VERSION_LAST || argc < 2 || argc > 4
	|| (strcmp(argv[1], "-e") && strcmp(argv[1], "-d"))) {
	fprintf(stderr, "Usage: %s [ -v <n> ] ( -e | -d ) [ <masterkey> [ <secret> ] ]\n"
		"\nOptions:\n"
		" -v <n>    sets the number of iterations PKCS5_PBKDF2_HMAC() will use when\n"
		"           encrypting. <n> can be a number from 1 to 4 and defaults to 4.\n"
		"           n=1: %d, n=2: %d, n=3: %d, n=4: %d iterations.\n"
		"           The output will reflect this number after the \"$tacng$\" prefix.\n\n"
		" -e        encrypts\n\n"
		" -d        decrypts\n\n"
		" <masterkey> and <secret> can be set interactively or via the command line.\n",
		prog, 37500 << 1, 37500 << 2, 37500 << 3, 37500 << 4);
	return 1;
    }
    int decrypt = !strcmp(argv[1], "-d");
    char *master = get_input(argc > 2 ? argv[2] : NULL, "Master key: ", TACNG_CRYPT_MAX_SECRET);
    char *input = master ? get_input(argc > 3 ? argv[3] : NULL, decrypt ? "Encoded secret: " : "Cleartext secret: ",
				     decrypt ? TACNG_CRYPT_MAX_ENCODED : TACNG_CRYPT_MAX_SECRET) : NULL;
    char *out = input ? (decrypt ? decrypt_tacng(input, master) : encrypt_tacng(input, master, version)) : NULL;
    int failed = input && !out;	// before the free: the value of a freed pointer is indeterminate
    tacng_crypt_forget();
    wipe_free(master);
    wipe_free(input);
    if (!out) {
	if (failed)
	    fputs("Operation failed\n", stderr);
	return 1;
    }
    int written = puts(out) != EOF && !fflush(stdout);
    wipe_free(out);
    if (!written) {
	fputs("Cannot write the result\n", stderr);
	return 1;
    }
    return 0;
}
