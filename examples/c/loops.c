// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <bpf/libbpf.h>
#include "loops.skel.h"

int main(void)
{
	struct loops_bpf *skel;
	int err;

	skel = loops_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	if (skel->rodata->unsupported_compiler) {
		fprintf(stderr, "The loops example requires Clang 13 or newer\n");
		err = -1;
		goto cleanup;
	}

	/* Only handle getpid() syscalls from this process. */
	skel->bss->my_pid = getpid();

	err = loops_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load BPF skeleton\n");
		goto cleanup;
	}

	err = loops_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton\n");
		goto cleanup;
	}

	/* Explicitly invoke the syscall to trigger the tracepoint. */
	if (syscall(SYS_getpid) < 0 || !skel->bss->done) {
		fprintf(stderr, "Failed to trigger BPF program\n");
		err = -1;
		goto cleanup;
	}

	printf("bpf_for: sum = %d\n", skel->bss->sum);
	printf("bpf_repeat: count = %d\n", skel->bss->repetitions);

cleanup:
	loops_bpf__destroy(skel);
	return err ? 1 : 0;
}
