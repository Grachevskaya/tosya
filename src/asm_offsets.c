// SPDX-License-Identifier: GPL-2.0
/*
 * asm_offsets.c - emit exact per-KMI struct offsets for hooks_asm.S.
 *
 * Compiled to assembly only (never linked) by src/Makefile to generate
 * kmi_offsets.h in each KMI's staging directory.
 */
#include <linux/fs.h>
#include <linux/kbuild.h>
#include <linux/sched.h>

#include "callsite.h"
#include "tosya.h"

int tosya_asm_offsets(void);

int tosya_asm_offsets(void)
{
	OFFSET(OFF_DENTRY_INODE, dentry, d_inode);
	OFFSET(OFF_INODE_IOP, inode, i_op);
	OFFSET(OFF_INODE_IFOP, inode, i_fop);
	OFFSET(OFF_INODE_IMODE, inode, i_mode);
	OFFSET(OFF_INODE_ISB, inode, i_sb);
	OFFSET(OFF_FOP_OPEN, file_operations, open);
	OFFSET(OFF_SB_DEV, super_block, s_dev);
	OFFSET(OFF_HOOK_ORIG, tosya_callsite_hook, orig);
	DEFINE(SIZEOF_HOOK, sizeof(struct tosya_callsite_hook));
	return 0;
}
