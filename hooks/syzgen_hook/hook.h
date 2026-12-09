/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SYZGEN_HOOK_H
#define _SYZGEN_HOOK_H

#include <linux/ioctl.h>

#define HOOK_ENABLE	_IO('c', 100)
#define HOOK_DISABLE	_IO('c', 101)
#define HOOK_INIT	_IOR('c', 1, unsigned long)
#define HOOK_TEST	_IO('c', 111)
#define HOOK_FD		_IO('c', 112)

enum hook_direction {
	COPY_FROM_USER = 1,
	COPY_TO_USER = 2,
};

struct hook_entry {
	unsigned long addr;
	unsigned int size;
	unsigned int id;
};

struct fd_operations {
	unsigned long fd, read, write, unlocked_ioctl, compat_ioctl, open;
};

void hook_record(unsigned long addr, unsigned int size, enum hook_direction id);
int hook_interface_init(void);
void hook_interface_exit(void);

#endif
