// SPDX-License-Identifier: GPL-2.0
#include <linux/kprobes.h>
#include <linux/module.h>

#include "hook.h"

#define USER_ACCESS_PROBE(name, addr, size, direction)			\
static int pre_##name(struct kprobe *probe, struct pt_regs *regs)	\
{									\
	hook_record(addr, size, direction);				\
	return 0;							\
}									\
NOKPROBE_SYMBOL(pre_##name)

USER_ACCESS_PROBE(_copy_from_user, regs->si, regs->dx, COPY_FROM_USER);
USER_ACCESS_PROBE(_copy_to_user, regs->di, regs->dx, COPY_TO_USER);

/* x86 getuser.S and putuser.S use private calling conventions. */
#define SCALAR_PROBES(width)						\
	USER_ACCESS_PROBE(__get_user_##width, regs->ax, width, COPY_FROM_USER); \
	USER_ACCESS_PROBE(__put_user_##width, regs->cx, width, COPY_TO_USER)

SCALAR_PROBES(1);
SCALAR_PROBES(2);
SCALAR_PROBES(4);
SCALAR_PROBES(8);

#define PROBE(name) { .symbol_name = #name, .pre_handler = pre_##name }

static struct kprobe probes[] = {
	PROBE(_copy_from_user), PROBE(_copy_to_user),
	PROBE(__get_user_1), PROBE(__put_user_1),
	PROBE(__get_user_2), PROBE(__put_user_2),
	PROBE(__get_user_4), PROBE(__put_user_4),
	PROBE(__get_user_8), PROBE(__put_user_8),
};

static int __init hook_init(void)
{
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(probes); i++) {
		ret = register_kprobe(&probes[i]);
		if (ret) {
			pr_err("hook: cannot register %s: %d\n", probes[i].symbol_name, ret);
			goto unwind;
		}
	}
	ret = hook_interface_init();
	if (!ret)
		return 0;
unwind:
	while (i)
		unregister_kprobe(&probes[--i]);
	return ret;
}

static void __exit hook_exit(void)
{
	unsigned int i;

	hook_interface_exit();
	for (i = 0; i < ARRAY_SIZE(probes); i++)
		unregister_kprobe(&probes[i]);
}

module_init(hook_init);
module_exit(hook_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Weiteng Chen");
MODULE_DESCRIPTION("SyzGen user access tracing");
