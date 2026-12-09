// SPDX-License-Identifier: GPL-2.0
#include <linux/debugfs.h>
#include <linux/file.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/security.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "hook.h"

struct hook_buffer {
	unsigned long count;
	struct hook_entry entries[];
};

static struct dentry *hook_file;
static DEFINE_MUTEX(session_lock);
static bool attached;
static unsigned long capacity;
static struct hook_buffer *buffer;

/* The probe cannot sleep. Clearing owner under this lock drains writers. */
static DEFINE_RAW_SPINLOCK(record_lock);
static struct pid *owner;

void hook_record(unsigned long addr, unsigned int size, enum hook_direction id)
{
	unsigned long flags, pos;

	if (in_interrupt() || READ_ONCE(owner) != task_pid(current))
		return;

	raw_spin_lock_irqsave(&record_lock, flags);
	if (owner == task_pid(current)) {
		pos = READ_ONCE(buffer->count);
		if (pos < capacity) {
			buffer->entries[pos] = (struct hook_entry){ addr, size, id };
			smp_store_release(&buffer->count, pos + 1);
		}
	}
	raw_spin_unlock_irqrestore(&record_lock, flags);
}
NOKPROBE_SYMBOL(hook_record);

static void stop_recording(void)
{
	unsigned long flags;
	struct pid *old;

	raw_spin_lock_irqsave(&record_lock, flags);
	old = owner;
	WRITE_ONCE(owner, NULL);
	raw_spin_unlock_irqrestore(&record_lock, flags);
	put_pid(old);
}

static int hook_open(struct inode *inode, struct file *file)
{
	int ret = -EBUSY;

	mutex_lock(&session_lock);
	if (!attached) {
		ret = nonseekable_open(inode, file);
		attached = !ret;
	}
	mutex_unlock(&session_lock);
	return ret;
}

static int hook_release(struct inode *inode, struct file *file)
{
	mutex_lock(&session_lock);
	stop_recording();
	vfree(buffer);
	buffer = NULL;
	capacity = 0;
	attached = false;
	mutex_unlock(&session_lock);
	return 0;
}

static int hook_mmap(struct file *file, struct vm_area_struct *vma)
{
	size_t len = vma->vm_end - vma->vm_start;
	struct hook_buffer *new;
	int ret = -EINVAL;

	mutex_lock(&session_lock);
	if (!capacity || buffer || vma->vm_pgoff || !(vma->vm_flags & VM_SHARED) ||
	    len != PAGE_ALIGN(struct_size(buffer, entries, capacity)))
		goto out;
	new = vmalloc_user(len);
	if (!new) {
		ret = -ENOMEM;
		goto out;
	}
	vm_flags_set(vma, VM_DONTEXPAND);
	ret = remap_vmalloc_range(vma, new, 0);
	if (ret)
		vfree(new);
	else
		buffer = new;
out:
	mutex_unlock(&session_lock);
	return ret;
}

static long get_operations(void __user *arg)
{
	struct fd_operations ops;
	struct file *file;

	if (!capable(CAP_SYSLOG) || security_locked_down(LOCKDOWN_KCORE))
		return -EPERM;
	if (copy_from_user(&ops, arg, sizeof(ops)))
		return -EFAULT;
	if (ops.fd <= 2 || ops.fd > INT_MAX)
		return -EBADF;
	file = fget(ops.fd);
	if (!file)
		return -EBADF;
	ops.open = (unsigned long)file->f_op->open;
	ops.read = (unsigned long)file->f_op->read;
	ops.write = (unsigned long)file->f_op->write;
	ops.unlocked_ioctl = (unsigned long)file->f_op->unlocked_ioctl;
	ops.compat_ioctl = (unsigned long)file->f_op->compat_ioctl;
	fput(file);
	return copy_to_user(arg, &ops, sizeof(ops)) ? -EFAULT : 0;
}

static long hook_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	unsigned long flags;
	int value;
	long ret = 0;

	if (cmd == HOOK_FD)
		return get_operations((void __user *)arg);
	if (cmd == HOOK_TEST)
		return copy_from_user(&value, (void __user *)arg, sizeof(value));

	mutex_lock(&session_lock);
	switch (cmd) {
	case HOOK_INIT:
		if (capacity)
			ret = -EBUSY;
		else if (arg < 2 || arg > INT_MAX / sizeof(unsigned long))
			ret = -EINVAL;
		else
			capacity = arg;
		break;
	case HOOK_ENABLE:
		if (!buffer || owner) {
			ret = -EINVAL;
			break;
		}
		raw_spin_lock_irqsave(&record_lock, flags);
		WRITE_ONCE(buffer->count, 0);
		WRITE_ONCE(owner, get_pid(task_pid(current)));
		raw_spin_unlock_irqrestore(&record_lock, flags);
		break;
	case HOOK_DISABLE:
		if (!capacity)
			ret = -EINVAL;
		else
			stop_recording();
		break;
	default:
		ret = -ENOTTY;
	}
	mutex_unlock(&session_lock);
	return ret;
}

static const struct file_operations hook_fops = {
	.owner = THIS_MODULE,
	.open = hook_open,
	.release = hook_release,
	.mmap = hook_mmap,
	.unlocked_ioctl = hook_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = hook_ioctl,
#endif
};

int hook_interface_init(void)
{
	/* Direct file operations are needed for mmap. Open files pin the module. */
	hook_file = debugfs_create_file_unsafe("hook", 0600, NULL, NULL, &hook_fops);
	return PTR_ERR_OR_ZERO(hook_file);
}

void hook_interface_exit(void)
{
	debugfs_remove(hook_file);
}
