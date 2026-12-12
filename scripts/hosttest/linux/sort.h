/* Host-only stand-in for the kernel's exported sort(), used by policy.c tests. */
#ifndef TOSYA_HOSTTEST_LINUX_SORT_H
#define TOSYA_HOSTTEST_LINUX_SORT_H

#include <stdlib.h>

static inline void sort(void *base, size_t num, size_t size,
			int (*compare)(const void *, const void *),
			void (*swap)(void *, void *, int))
{
	(void)swap;
	qsort(base, num, size, compare);
}

#endif
