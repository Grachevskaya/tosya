// SPDX-License-Identifier: GPL-2.0
/*
 * asm_offsets.c - emit exact per-KMI struct offsets for hooks_asm.S.
 *
 * Compiled to assembly only (never linked) by src/Makefile to generate
 * kmi_offsets.h in each KMI's staging directory.
 */
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kbuild.h>
#include <linux/sched.h>

#include "callsite.h"
#include "tosya.h"

int tosya_asm_offsets(void);

int tosya_asm_offsets(void)
{
	OFFSET(OFF_TASK_CRED, task_struct, cred);
	OFFSET(OFF_CRED_FSUID, cred, fsuid);
	OFFSET(OFF_DENTRY_INODE, dentry, d_inode);
	OFFSET(OFF_INODE_IOP, inode, i_op);
	OFFSET(OFF_INODE_IFOP, inode, i_fop);
	OFFSET(OFF_INODE_IMODE, inode, i_mode);
	OFFSET(OFF_INODE_ISB, inode, i_sb);
	OFFSET(OFF_FOP_OPEN, file_operations, open);
	OFFSET(OFF_SB_DEV, super_block, s_dev);
	OFFSET(OFF_FAST_ORIG, tosya_fast, orig);
	OFFSET(OFF_FAST_DIR_POOL_BYTES, tosya_fast, dir_pool_bytes);
	OFFSET(OFF_FAST_ND_DENTRY_OFF, tosya_fast, nd_dentry_off);
	OFFSET(OFF_FAST_DIR_HAS_WILD, tosya_fast, dir_has_wild);
	return 0;
}
