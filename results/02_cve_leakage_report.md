# Day 2: Official CVE Descriptions & Hint-Leakage Report

Checks how often the official CVE.org advisory **directly reveals** identifiers from the vulnerable code.

- **HIGH:** At least one non-generic identifier (variable, field, API call) from the *vulnerable line(s)* appears verbatim in the CVE description.
- **MEDIUM:** The vulnerable *function name* or *filename* appears, but no line-level identifier.
- **LOW:** Abstract description — no direct function, file, or vulnerable-line identifier leaked.

| Language | Total Pool | With CVE Desc | Leaks Func Name | Leaks File Name | HIGH Hint | MEDIUM Hint | LOW Hint |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| C/C++ | 110 | 110 | 17 (15.5%) | 24 (21.8%) | 21 (19.1%) | 21 (19.1%) | 68 (61.8%) |
| Java | 18 | 18 | 2 (11.1%) | 1 (5.6%) | 6 (33.3%) | 1 (5.6%) | 11 (61.1%) |
| **Combined** | **128** | **128** | **19 (14.8%)** | **25 (19.5%)** | **27 (21.1%)** | **22 (17.2%)** | **79 (61.7%)** |

## Sample HIGH-Hint Examples (Verbatim Leaks)

- **CVE-2024-46722** (C/C++, `CWE-125`, `amdgpu_atombios_init_mc_reg_table`) → leaked tokens: `["mc_data"]` — "In the Linux kernel, the following vulnerability has been resolved:  drm/amdgpu: fix mc_data out-of-bounds read warning  Clear warning that read mc_data[i-1] may out-of-bounds...."
- **CVE-2024-47679** (C/C++, `CWE-362`, `evict_inodes`) → leaked tokens: `["I_FREEING", "I_NEW", "I_WILL_FREE", "i_state", "inode"]` — "In the Linux kernel, the following vulnerability has been resolved:  vfs: fix race between evice_inodes() and find_inode()&iput()  Hi, all  Recently I noticed a bug[1] in btrfs, af..."
- **CVE-2024-44985** (C/C++, `CWE-416`, `ip6_xmit`) → leaked tokens: `["skb_expand_head"]` — "In the Linux kernel, the following vulnerability has been resolved:  ipv6: prevent possible UAF in ip6_xmit()  If skb_expand_head() returns NULL, skb has been freed and the associa..."
- **CVE-2024-41058** (C/C++, `CWE-416`, `cachefiles_withdraw_volumes`) → leaked tokens: `["cache_link", "cachefiles_volume", "list_del_init", "volume"]` — "In the Linux kernel, the following vulnerability has been resolved:  cachefiles: fix slab-use-after-free in fscache_withdraw_volume()  We got the following issue in our fault injec..."
- **CVE-2024-22667** (C/C++, `CWE-787`, `did_set_langmap`) → leaked tokens: `["sprintf"]` — "Vim before 9.0.2142 has a stack-based buffer overflow because did_set_langmap in map.c calls sprintf to write to the error buffer that is passed down to the option callback functio..."
- **CVE-2024-1433** (C/C++, `CWE-22`, `EventPluginsManager::loadPlugin`) → leaked tokens: `["pluginId"]` — "A vulnerability, which was classified as problematic, was found in KDE Plasma Workspace up to 5.93.0. This affects the function EventPluginsManager::enabledPlugins of the file comp..."