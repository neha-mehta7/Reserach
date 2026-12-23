# Day 3: Final 120-Case Benchmark Summary (SecVulEval C/C++)

- **Total verified paired cases:** **120** (each has vulnerable + patched + renamed + raw CVE + redacted CVE)
- **Unique projects:** **108**
- **Unique CWEs:** **29**
- **CVE year range:** **2015-2024** (2022+: **74**, <=2021: **46**)
- **Median function length:** **49.5 lines** (min 12, max 120)
- **Cases with >=1 renamed local identifier:** **97/120**
- **Median vuln/fixed code similarity:** **0.993**

## Breakdown by Hint Level

- **HIGH**: 40
- **MEDIUM**: 40
- **LOW**: 40

## Breakdown by Patch Diff Type

- **modification**: 120

## Top 10 CWEs

- `CWE-787` (Out-of-bounds Write): 32
- `CWE-125` (Out-of-bounds Read): 12
- `CWE-120` (Buffer Copy without Checking Size of Input): 12
- `CWE-476` (NULL Pointer Dereference): 9
- `CWE-119` (Improper Restriction of Operations within the Bounds of a Memory Buffer): 7
- `CWE-190` (Integer Overflow or Wraparound): 7
- `CWE-22` (Path Traversal): 6
- `CWE-134` (Use of Externally-Controlled Format String): 3
- `CWE-416` (Use After Free): 3
- `CWE-843` (Type Confusion): 2

## Top 10 Projects

- `linux`: 9
- `vim`: 2
- `tensorflow`: 2
- `gpac`: 2
- `radare2`: 2
- `plasma-workspace`: 1
- `akashi`: 1
- `v4l2loopback`: 1
- `sslh`: 1
- `frr`: 1

## Sample Redaction Before / After (HIGH-Hint Cases)

### CVE-2024-36978 (`CWE-787`, `linux`, func=`multiq_tune`)
- **GT line(s):** `[18]` -> `removed = kmalloc(sizeof(*removed) * (q->max_bands - q->bands),`
- **Leaked tokens:** `['bands', 'kmalloc']`
- **RAW CVE:** In the Linux kernel, the following vulnerability has been resolved:

net: sched: sch_multiq: fix possible OOB write in multiq_tune()

q->bands will be assigned to qopt->bands to execute subsequent code logic
after kmalloc. So the old q->bands should not be use
- **REDACTED CVE:** In the Linux kernel, the following vulnerability has been resolved: net: sched: [IDENT]: fix possible OOB write in [FUNC]() [EXPR] will be assigned to [EXPR] to execute subsequent code logic after [IDENT]. So the old [EXPR] should not be used in [IDENT]. Other

### CVE-2024-46689 (`CWE-787`, `linux`, func=`cmd_db_dev_probe`)
- **GT line(s):** `[12]` -> `cmd_db_header = memremap(rmem->base, rmem->size, MEMREMAP_WB);`
- **Leaked tokens:** `['MEMREMAP_WB']`
- **RAW CVE:** In the Linux kernel, the following vulnerability has been resolved:

soc: qcom: cmd-db: Map shared memory as WC, not WB

Linux does not write into cmd-db region. This region of memory is write
protected by XPU. XPU may sometime falsely detect clean cache evict
- **REDACTED CVE:** In the Linux kernel, the following vulnerability has been resolved: soc: qcom: cmd-db: Map shared memory as WC, not WB Linux does not write into cmd-db region. This region of memory is write protected by XPU. XPU may sometime falsely detect clean cache evictio

### CVE-2024-26599 (`CWE-119`, `linux`, func=`of_pwm_single_xlate`)
- **GT line(s):** `[20]` -> `if (args->args_count == 2 && args->args[2] & PWM_POLARITY_INVERTED)`
- **Leaked tokens:** `['args', 'args_count']`
- **RAW CVE:** In the Linux kernel, the following vulnerability has been resolved:

pwm: Fix out-of-bounds access in of_pwm_single_xlate()

With args->args_count == 2 args->args[2] is not defined. Actually the
flags are contained in args->args[1].
- **REDACTED CVE:** In the Linux kernel, the following vulnerability has been resolved: pwm: Fix out-of-bounds access in [FUNC]() With [EXPR] == 2 [EXPR] is not defined. Actually the flags are contained in [EXPR].
