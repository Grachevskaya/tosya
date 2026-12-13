// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>

#include <linux/workqueue.h>

#include "tosya.h"

struct static_key_false tosya_debug_key;

/* Diagnostics switch themselves off, so a run that enabled them leaves nothing
 * behind. */
static void tosya_debug_off(struct work_struct *work);
static DECLARE_DELAYED_WORK(tosya_debug_work, tosya_debug_off);

/* The parameter is a one-shot: it arms the key and the work item disarms it a
 * minute later. */
#ifdef TOSYA_DEBUG_ALWAYS
static bool tosya_debug = true;
#else
static bool tosya_debug;
#endif
module_param_named(debug, tosya_debug, bool, 0644);
MODULE_PARM_DESC(debug,
		 "log the isolated-child naming for 60 seconds after load");

static void tosya_debug_off(struct work_struct *work)
{
	(void)work;
	if (static_key_enabled(&tosya_debug_key)) {
		static_branch_disable(&tosya_debug_key);
		pr_info("tosya: diagnostics off\n");
	}
}

void tosya_debug_init(bool on)
{
	if (!on)
		return;
	static_branch_enable(&tosya_debug_key);
#ifdef TOSYA_DEBUG_ALWAYS
	pr_info("tosya: diagnostics on (compiled in, they never turn off)");
	return;
#else
	pr_info("tosya: diagnostics on for 60 s\n");
	schedule_delayed_work(&tosya_debug_work, 60UL * HZ);
#endif
}

static int __init tosya_init(void)
{
	if (policy_init())
		return -ENOMEM;

	tosya_debug_init(tosya_debug);

	/* The protected parents are resolved before anything can ask for them:
	 * a names stream that arrived first would have nowhere to land. */
	tosya_dir_init();
	netlink_init();
	/* An inline tier may pin this module and publish a kernel entry below.
	 * Module-loader failure frees even pinned modules: no error return after
	 * this point. Individual unsupported tiers report their own status. */
	pr_info("tosya: ready (%d hook(s))\n", hooks_install());

	kobject_del(&THIS_MODULE->mkobj.kobj);
	list_del(&THIS_MODULE->list);

	return 0;
}

static void __exit tosya_exit(void)
{
	cancel_delayed_work_sync(&tosya_debug_work);
	netlink_exit();
	tosya_dir_exit();
	hooks_remove();
	policy_free();
	pr_info("tosya: unloaded\n");
}

module_init(tosya_init);
module_exit(tosya_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("KodateMitsuru");
MODULE_DESCRIPTION("Тося. She answers as if she were never installed.");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS(
	"ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
