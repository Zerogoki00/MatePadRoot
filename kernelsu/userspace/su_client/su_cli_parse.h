/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KernelSU/libsu is compatible with command line parsing header files (pure function, supports user mode single testing)
 */

#ifndef _HBN_SU_CLI_PARSE_H
#define _HBN_SU_CLI_PARSE_H

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum su_cli_action {
	SU_ACT_EXEC = 0,
	SU_ACT_INFO,
	SU_ACT_LIST,
	SU_ACT_ALLOW,
	SU_ACT_DENY,
	SU_ACT_AUDIT,
	SU_ACT_POLICY_STATUS,
	SU_ACT_POLICY_REBIND,
	SU_ACT_POLICY_RESTORE,
	SU_ACT_POLICY_AVCBACK,
	SU_ACT_VERSION,
	SU_ACT_VERSION_CODE,
	SU_ACT_HELP,
};

struct su_cli_opts {
	enum su_cli_action action;
	uint32_t uid_arg;
	uint64_t addr_arg;
	int mount_master;
	int login_shell;
	int preserve_env;
	const char *shell_path;
	const char *context_arg;
	int cmd_mode; /* 0 = interactive shell, 1 = -c command, 2 = direct positional command */
	int cmd_argc;
	char **cmd_argv;
};

static inline int su_is_target_user_token(const char *s)
{
	if (!s || !s[0])
		return 0;
	if (strcmp(s, "root") == 0)
		return 1;
	for (const char *p = s; *p; p++) {
		if (!isdigit((unsigned char)*p))
			return 0;
	}
	return 1;
}

/*
 * Parse su command line parameters, fully compatible with official manager / libsu / Magisk calling habits:
 * - Private management: --info, --list, --allow <uid>, --deny <uid>
 * - Version and help: -h/--help, -v/--version, -V
 * - Mount namespace: -M, -mm, --mount-master
 * - Execution mode: -c/--command, -s/--shell, -l/-/--login, -p/-m/--preserve-environment, --
 * - Target user: 0/root (can continue with options or location commands)
 */
static inline int su_parse_args(int argc, char **argv, struct su_cli_opts *opts)
{
	int i;
	int seen_user = 0;

	if (!opts)
		return -EINVAL;

	memset(opts, 0, sizeof(*opts));
	opts->action = SU_ACT_EXEC;
	opts->cmd_mode = 0;

	if (argc >= 2) {
		if (strcmp(argv[1], "--info") == 0) {
			opts->action = SU_ACT_INFO;
			return 0;
		}
		if (strcmp(argv[1], "--list") == 0) {
			opts->action = SU_ACT_LIST;
			return 0;
		}
		if (strcmp(argv[1], "--allow") == 0) {
			if (argc < 3)
				return -EINVAL;
			opts->action = SU_ACT_ALLOW;
			opts->uid_arg = (uint32_t)strtoul(argv[2], NULL, 10);
			return 0;
		}
		if (strcmp(argv[1], "--deny") == 0) {
			if (argc < 3)
				return -EINVAL;
			opts->action = SU_ACT_DENY;
			opts->uid_arg = (uint32_t)strtoul(argv[2], NULL, 10);
			return 0;
		}
		if (strcmp(argv[1], "--audit") == 0) {
			opts->action = SU_ACT_AUDIT;
			return 0;
		}
		if (strcmp(argv[1], "--policy-status") == 0) {
			opts->action = SU_ACT_POLICY_STATUS;
			return 0;
		}
		if (strcmp(argv[1], "--policy-rebind") == 0) {
			char *endp = NULL;
			unsigned long long val;

			if (argc < 3 || !argv[2] || !argv[2][0])
				return -EINVAL;
			errno = 0;
			val = strtoull(argv[2], &endp, 16);
			if (errno != 0 || !endp || *endp != '\0')
				return -EINVAL;
			opts->action = SU_ACT_POLICY_REBIND;
			opts->addr_arg = (uint64_t)val;
			return 0;
		}
		if (strcmp(argv[1], "--policy-restore") == 0) {
			opts->action = SU_ACT_POLICY_RESTORE;
			return 0;
		}
		if (strcmp(argv[1], "--policy-avcback") == 0) {
			opts->action = SU_ACT_POLICY_AVCBACK;
			return 0;
		}
	}

	for (i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "--") == 0) {
			if (i + 1 < argc) {
				opts->cmd_mode = 2;
				opts->cmd_argc = argc - (i + 1);
				opts->cmd_argv = &argv[i + 1];
			}
			break;
		}

		if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			opts->action = SU_ACT_HELP;
			return 0;
		}
		if (strcmp(a, "-v") == 0 || strcmp(a, "--version") == 0) {
			opts->action = SU_ACT_VERSION;
			return 0;
		}
		if (strcmp(a, "-V") == 0) {
			opts->action = SU_ACT_VERSION_CODE;
			return 0;
		}

		if (strcmp(a, "-M") == 0 || strcmp(a, "-mm") == 0 ||
		    strcmp(a, "--mount-master") == 0) {
			opts->mount_master = 1;
			continue;
		}

		if (strcmp(a, "-") == 0 || strcmp(a, "-l") == 0 ||
		    strcmp(a, "--login") == 0) {
			opts->login_shell = 1;
			continue;
		}

		if (strcmp(a, "-p") == 0 || strcmp(a, "-m") == 0 ||
		    strcmp(a, "--preserve-environment") == 0) {
			opts->preserve_env = 1;
			continue;
		}

		if (strcmp(a, "-s") == 0 || strcmp(a, "--shell") == 0) {
			if (i + 1 >= argc)
				return -EINVAL;
			opts->shell_path = argv[++i];
			continue;
		}
		if (strncmp(a, "--shell=", 8) == 0) {
			opts->shell_path = a + 8;
			continue;
		}

		if (strcmp(a, "-cn") == 0 || strcmp(a, "--context") == 0 ||
		    strcmp(a, "-Z") == 0 ||
		    strcmp(a, "-g") == 0 || strcmp(a, "--group") == 0 ||
		    strcmp(a, "-G") == 0 || strcmp(a, "--supp-group") == 0) {
			if (i + 1 >= argc)
				return -EINVAL;
			if (strcmp(a, "-cn") == 0 || strcmp(a, "--context") == 0 ||
			    strcmp(a, "-Z") == 0)
				opts->context_arg = argv[i + 1];
			i++;
			continue;
		}

		if (strcmp(a, "-c") == 0 || strcmp(a, "--command") == 0) {
			if (i + 1 >= argc)
				return -EINVAL;
			opts->cmd_mode = 1;
			opts->cmd_argc = argc - (i + 1);
			opts->cmd_argv = &argv[i + 1];
			break;
		}
		if (strncmp(a, "--command=", 10) == 0) {
			opts->cmd_mode = 1;
			opts->cmd_argc = 1;
			/* The argv slot is reused or parsed directly by the caller. The pointer to the string here needs to be processed by the caller. */
			argv[i] = (char *)(a + 10);
			opts->cmd_argv = &argv[i];
			break;
		}

		/* Unknown option refuses to be executed as an executable program */
		if (a[0] == '-')
			return -EINVAL;

		/* Only the first non-option positional argument is allowed as the target user (root/0) */
		if (!seen_user && su_is_target_user_token(a)) {
			seen_user = 1;
			if (strcmp(a, "root") != 0 && strtoul(a, NULL, 10) != 0UL)
				return -EPERM;
			continue;
		}

		/* The remaining positional parameters are considered as a whole as the command to be executed and its parameters. */
		opts->cmd_mode = 2;
		opts->cmd_argc = argc - i;
		opts->cmd_argv = &argv[i];
		break;
	}

	return 0;
}

#endif /* _HBN_SU_CLI_PARSE_H */
