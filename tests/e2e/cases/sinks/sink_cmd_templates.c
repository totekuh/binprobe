/* Command injection template recovery — CWE-78 format string test cases.
 * Exercises string_value extraction from snprintf/sprintf format args. */
#include "../sink.h"

/* --- TIER 1: same-function format string recovery --- */

/* Single snprintf builds command with injectable %s. Template expected. */
E2E_CASE long pos_cmd_template_single(int fd, char *user)
{
    char cmd[256];
    snprintf(cmd, 256, "useradd %s", user);
    return system(cmd);
}

/* sprintf (no size arg) — format at arg index 1. Template expected. */
E2E_CASE long pos_cmd_template_sprintf(char *iface)
{
    char cmd[512];
    sprintf(cmd, "ifconfig %s up", iface);
    return system(cmd);
}

/* Multiple sequential snprintf calls building one command.
 * Like oal_wan_initBpa: 3 appends to same buffer. All templates expected. */
E2E_CASE long pos_cmd_template_multi_snprintf(char *host, char *user, char *pass)
{
    char cmd[512];
    int off = 0;
    off += snprintf(cmd + off, 512 - off, "curl -u ");
    off += snprintf(cmd + off, 512 - off, "%s:%s ", user, pass);
    off += snprintf(cmd + off, 512 - off, "https://%s/api", host);
    return system(cmd);
}

/* snprintf with format string containing quotes (like authserver "%s").
 * Tests that escaped quotes in string_value survive. */
E2E_CASE long pos_cmd_template_quoted_args(char *server, char *domain)
{
    char cmd[512];
    snprintf(cmd, 512, "login --server \"%s\" --domain \"%s\"", server, domain);
    return system(cmd);
}

/* popen instead of system — same template recovery. */
E2E_CASE long pos_cmd_template_popen(char *path)
{
    char cmd[256];
    snprintf(cmd, 256, "cat %s | head -20", path);
    return (long)popen(cmd, "r");
}

/* __snprintf_chk (FORTIFY_SOURCE) — format at arg index 4. */
E2E_CASE long pos_cmd_template_fortify(char *target)
{
    char cmd[256];
    __snprintf_chk(cmd, 256, 0, 256, "ping -c 4 %s", target);
    return system(cmd);
}

/* --- COMPLEX PATTERNS --- */

/* snprintf writes tainted data, but format string itself is constant.
 * Template shows the shell command structure even though args are variable. */
E2E_CASE long pos_cmd_template_iptables(char *iface, int port)
{
    char cmd[512];
    snprintf(cmd, 512,
        "iptables -A INPUT -i %s -p tcp --dport %d -j ACCEPT",
        iface, port);
    return system(cmd);
}

/* Two independent commands to same buffer, two system() calls.
 * Each should get its own template. */
E2E_CASE long pos_cmd_template_two_commands(char *user, char *path)
{
    char cmd[256];
    snprintf(cmd, 256, "adduser %s", user);
    system(cmd);
    snprintf(cmd, 256, "rm -rf %s", path);
    return system(cmd);
}

/* --- NEGATIVES --- */

/* Constant command string — no finding, no template needed. */
E2E_CASE long neg_cmd_template_constant(void)
{
    char cmd[64];
    snprintf(cmd, 64, "date +%%Y-%%m-%%d");
    return system(cmd);
}
