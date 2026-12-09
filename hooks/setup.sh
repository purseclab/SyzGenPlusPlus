#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'Usage: %s <linux-source-directory>\n' "$0" >&2
    exit 2
fi

source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/syzgen_hook"
target=$1
drivers=$target/drivers
kconfig=$drivers/Kconfig
makefile=$drivers/Makefile

if [[ ! -f "$target/Makefile" || ! -f "$kconfig" || ! -f "$makefile" ]]; then
    printf 'Invalid Linux source tree: %s\n' "$target" >&2
    exit 1
fi

files=(Kconfig Makefile hook.h interface.c probes.c)
for file in "${files[@]}"; do
    if [[ ! -f "$source_dir/$file" ]]; then
        printf 'Missing driver source: %s\n' "$source_dir/$file" >&2
        exit 1
    fi
done

destination=$drivers/syzgen_hook
mkdir -p -- "$destination"
for file in "${files[@]}"; do
    if ! cmp -s -- "$source_dir/$file" "$destination/$file"; then
        install -m 644 -- "$source_dir/$file" "$destination/$file"
    fi
done

# Kbuild takes precedence over Makefile. Retire the identical file from older installs.
if cmp -s -- "$source_dir/Makefile" "$destination/Kbuild"; then
    unlink "$destination/Kbuild"
fi

if ! grep -Eq '^[[:space:]]*source[[:space:]]+"drivers/syzgen_hook/Kconfig"([[:space:]]|$)' "$kconfig"; then
    # The last endmenu closes the Device Drivers menu.
    menu_end=$(awk '/^[[:space:]]*endmenu[[:space:]]*$/ { line = NR } END { print line }' "$kconfig")
    if [[ -n "$menu_end" ]]; then
        sed -i "${menu_end}i source \"drivers/syzgen_hook/Kconfig\"\n" "$kconfig"
    else
        printf '\nsource "drivers/syzgen_hook/Kconfig"\n' >> "$kconfig"
    fi
fi

if ! grep -Eq '^obj-\$\(CONFIG_SYZGEN_HOOK\)[[:space:]]*\+=[[:space:]]*syzgen_hook/([[:space:]]|$)' "$makefile"; then
    printf '\nobj-$(CONFIG_SYZGEN_HOOK)\t+= syzgen_hook/\n' >> "$makefile"
fi

printf 'Installed SyzGen hook in %s. Enable CONFIG_SYZGEN_HOOK=m and build the kernel modules.\n' "$destination"
