/* Minimal PTY bridge for the MatePadRoot on-demand root shell.
 *
 * The 31339 listener (tiny_rshd) execs /system/bin/sh on a socket, which has
 * no controlling terminal.  Once the kernel module makes the SELinux policy
 * permissive, this binary is pushed to /data/local/tmp and executed from that
 * shell; it allocates a real pty, starts /system/bin/sh -i on it and relays
 * bytes between the socket stdio and the pty master.  The result is a real
 * interactive terminal (line editing, signals, job control) over the same
 * connection.
 *
 * Build:
 *   aarch64-linux-android24-clang -O2 -static mp_pty.c -o mp_pty
 */
#include <errno.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int write_all(int fd, const char *buf, size_t len) {
    while (len) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

int main(int argc, char **argv) {
    int rows = 40, cols = 120;
    if (argc > 1) rows = atoi(argv[1]);
    if (argc > 2) cols = atoi(argv[2]);
    if (rows < 4 || rows > 500) rows = 40;
    if (cols < 20 || cols > 1000) cols = 120;

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)rows;
    ws.ws_col = (unsigned short)cols;

    int master = -1, slave = -1;
    if (openpty(&master, &slave, NULL, NULL, &ws) < 0) {
        perror("openpty");
        return 1;
    }
    ioctl(master, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        close(master);
        setsid();
        ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, STDIN_FILENO);
        dup2(slave, STDOUT_FILENO);
        dup2(slave, STDERR_FILENO);
        if (slave > STDERR_FILENO) close(slave);

        char *argv_sh[] = { (char *)"/system/bin/sh", (char *)"-i", NULL };
        char *envp[] = {
            (char *)"PATH=/system/bin:/vendor/bin:/system/xbin",
            (char *)"HOME=/data/local/tmp",
            (char *)"TERM=xterm-256color",
            NULL
        };
        execve("/system/bin/sh", argv_sh, envp);
        _exit(127);
    }

    close(slave);

    struct pollfd fds[2];
    fds[0].fd = STDIN_FILENO;
    fds[0].events = POLLIN;
    fds[1].fd = master;
    fds[1].events = POLLIN;
    char buf[8192];
    int stdin_open = 1;

    for (;;) {
        fds[0].fd = stdin_open ? STDIN_FILENO : -1;
        int pr = poll(fds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n <= 0) {
                stdin_open = 0;
            } else {
                if (write_all(master, buf, (size_t)n) < 0) break;
            }
        }
        if (fds[1].revents & POLLIN) {
            ssize_t n = read(master, buf, sizeof(buf));
            if (n <= 0) break;
            if (write_all(STDOUT_FILENO, buf, (size_t)n) < 0) break;
        }
        if (fds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            /* Drain any final pty bytes before exiting. */
            ssize_t n = read(master, buf, sizeof(buf));
            if (n > 0) write_all(STDOUT_FILENO, buf, (size_t)n);
            break;
        }
    }

    close(master);
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 0;
}
